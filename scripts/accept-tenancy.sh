#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Gate: per-account service tenancy over the hub.
#
# Two accounts enrol two devices each through the real desk -> pinned invite ->
# enrolment responder -> join path. Devices in one account must reach each
# other; devices in different accounts must not; both accounts must keep their
# server and WAN paths. The desk's slice allocation is verified in the applied
# peer addresses, and the nft forwarding policy is converged away and back.
#
#   scripts/accept-tenancy.sh        # one command, no arguments, no secrets
#
# Nothing outside the namespaces is touched: no host routes, no host firewall,
# no VPS. An unprivileged user namespace supplies the CAP_NET_ADMIN the TUN and
# nft setup want; `sudo -n` is only the AppArmor fallback.
set -uo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
trap 'rc=$?; command -v cleanup >/dev/null 2>&1 && cleanup; "$REPO/scripts/verdict.sh" accept-tenancy "$([ "$rc" -eq 0 ] && echo passed || echo failed)" "${ASSERTIONS:-0}" "$0"' EXIT
ASSERTIONS=0

say() { echo "[tenancy] $*"; }
die() { echo "[tenancy] FAIL: $*" >&2; exit 1; }

say "building the release binary"
cargo build --release -p vallum >/dev/null 2>&1 \
    || die "cargo build --release -p vallum failed"
[ -x "$REPO/target/release/vallum" ] || die "no binary after build"
cd "$REPO"
command -v unshare >/dev/null 2>&1 || die "unshare (util-linux) is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required (the desk + API client)"

WORK=$(mktemp -d /tmp/vallum-tenancy.XXXXXX)
cleanup() { rm -rf -- "$WORK"; }

cat > "$WORK/inner.sh" <<'INNER'
set -uo pipefail
BIN=$1
WORK=$2
REPO=$3
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH

SRV_OUT=10.99.0.1
WAN_OUT=10.99.0.254
INNER_SRV=10.77.0.1
PORT=51990
DESK_PORT=8400
DESK_URL="http://127.0.0.1:$DESK_PORT"
export DESK_URL
# A 64-hex OIP-1 blind service hash. The closeout rehearsal passes a hash
# minted by the real `origin account --blind-only`; the fixed fallback keeps
# the gate reproducible where the Origin CLI is not installed.
OIP1_TOKEN=${OIP1_TOKEN:-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef}

say()  { printf '\n── %s\n' "$*"; }
ok()   { printf '   ok    %s\n' "$*"; }
bad()  { printf '   FAIL  %s\n' "$*" >&2; exit 1; }

mount -t tmpfs tmpfs /etc/vallum || exit 90
mount -t tmpfs tmpfs /run || exit 90
mkdir -p /run/vallum "$WORK/rt"
ip link set lo up

stop_all() {
    for f in "$WORK"/*.pid "$WORK"/ns/*.pid "$WORK"/ns/*.holder; do
        [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    chmod -R a+rwX "$WORK" 2>/dev/null || true
}
trap stop_all EXIT

mkdir -p "$WORK/ns"
start_ns() { # $1 name, $2 outer address
    local name=$1 addr=$2 holder="$WORK/ns/$1.holder"
    unshare -n sleep infinity & echo $! > "$holder"
    sleep 0.1
    ip link add "veth-s-$name" type veth peer name "veth-c-$name"
    ip link set "veth-s-$name" master br0 up
    ip link set "veth-c-$name" netns "$(cat "$holder")"
    nsenter -t "$(cat "$holder")" -n -- ip link set lo up
    nsenter -t "$(cat "$holder")" -n -- ip link set "veth-c-$name" up
    nsenter -t "$(cat "$holder")" -n -- ip addr add "$addr/24" dev "veth-c-$name"
}
in_ns() { # $1 namespace name, rest command
    local name=$1; shift
    nsenter -t "$(cat "$WORK/ns/$name.holder")" -n -- "$@"
}

# A device is a machine, and a machine is its filesystem: the fixture's
# network namespaces would otherwise share the lab's one /etc/vallum, which
# presents all four devices to the enrolment collision detector as a single
# machine — and the detector then correctly refuses what the fixture
# incorrectly asks. Each device command that touches /etc/vallum therefore
# runs with the device's own backing directory bind-mounted over it, so the
# detector (and the daemon) see exactly what a real separate machine sees.
# The backing directory lives under $WORK so the lab root can still read
# the enrolled configs for its assertions.
in_ns_private() { # $1 namespace name, rest command — with a device-private /etc/vallum
    local name=$1; shift
    local vdir="$WORK/ns/$name.vallum"
    mkdir -p "$vdir"
    nsenter -t "$(cat "$WORK/ns/$name.holder")" -n --         unshare -m --propagation private -- sh -c '
            mount --bind "$1" /etc/vallum || exit 91
            shift
            exec "$@"
        ' sh "$vdir" "$@"
}

crosses() { # $1 seconds, $2 namespace, rest: ping args — retry until one reply
    local wait=$1 ns=$2; shift 2
    local deadline=$((SECONDS + wait))
    until in_ns "$ns" ping -c1 -W2 -q "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -ge "$deadline" ] && return 1
        sleep 0.2
    done
}
silent() { # $1 seconds, $2 namespace, rest: ping args — no reply for the whole window
    local wait=$1 ns=$2; shift 2
    local deadline=$((SECONDS + wait))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if in_ns "$ns" ping -c1 -W1 -q "$@" >/dev/null 2>&1; then return 1; fi
        sleep 0.2
    done
    return 0
}

dump_state() {
    {
        echo "── $1: server config"; cat "$WORK/srv.toml" 2>/dev/null || true
        echo "── $1: tenancy map"; cat "$WORK/srv.tenancy.json" 2>/dev/null || true
        echo "── $1: nft table"; nft list table inet vallum 2>&1 || true
        echo "── $1: desk log"; tail -30 "$WORK/desk.log" 2>/dev/null || true
        echo "── $1: enrol log"; tail -20 "$WORK/enroll.log" 2>/dev/null || true
        echo "── $1: server log"; tail -20 "$WORK/server.log" 2>/dev/null || true
    } >&2
}

say "outer network: one bridge, four client namespaces, one WAN namespace"
ip link add br0 type bridge
ip link set br0 up
ip addr add "$SRV_OUT/24" dev br0
start_ns alpha1 10.99.0.11
start_ns alpha2 10.99.0.12
start_ns beta1  10.99.0.21
start_ns beta2  10.99.0.22
start_ns wan    "$WAN_OUT"
ping -c1 -W2 -q 10.99.0.11 >/dev/null || bad "alpha1 outer link is not up"
ping -c1 -W2 -q 10.99.0.22 >/dev/null || bad "beta2 outer link is not up"
ping -c1 -W2 -q "$WAN_OUT" >/dev/null || bad "wan outer link is not up"
ok "bridge network carries all four devices and the WAN"

echo 1 > /proc/sys/net/ipv4/ip_forward

say "server init in account-tenancy mode, then daemon + enrolment responder"
"$BIN" server init --config "$WORK/srv.toml" --name vallum0 \
    --address "$INNER_SRV/24" --listen "0.0.0.0:$PORT" --endpoint "$SRV_OUT:$PORT" \
    --control "$WORK/rt/srv.sock" --no-service --no-forward --no-firewall \
    --enroll --account-tenancy > "$WORK/init.log" 2>&1 \
    || { cat "$WORK/init.log" >&2; bad "server init failed"; }
grep -q '^account_tenancy = true' "$WORK/srv.toml" || bad "server init did not persist account_tenancy"
if grep -q '^client_isolation' "$WORK/srv.toml"; then bad "account tenancy also wrote legacy client_isolation"; fi
ok "server init persisted account_tenancy without the legacy all-or-nothing key"

setsid "$BIN" run --config "$WORK/srv.toml" > "$WORK/server.log" 2>&1 & echo $! > "$WORK/server.pid"
setsid "$BIN" enroll-serve --config "$WORK/srv.toml" > "$WORK/enroll.log" 2>&1 & echo $! > "$WORK/enroll.pid"
sleep 2
"$BIN" show --config "$WORK/srv.toml" --json > "$WORK/show.json" 2>/dev/null \
    || { tail -20 "$WORK/server.log" >&2; bad "server daemon did not answer"; }
ok "server daemon and enrolment responder are running"

say "desk startup: two signup codes, device cap five, real CLI tenancy surface"
printf 'alpha-code\nbeta-code\n' > "$WORK/codes.txt"
printf 'test-admin-token\n' > "$WORK/admin-token"
setsid python3 "$REPO/service/vallum-desk" \
    --config "$WORK/srv.toml" --state "$WORK/desk.sqlite" \
    --codes "$WORK/codes.txt" --admin-token-file "$WORK/admin-token" \
    --bind 127.0.0.1 --port "$DESK_PORT" --cli "$BIN" \
    --trial-days 14 --trial-bytes 1000000000 --device-cap 5 \
    > "$WORK/desk.log" 2>&1 & echo $! > "$WORK/desk.pid"
ready=1
for _ in $(seq 1 80); do
    if python3 -c "import urllib.request;urllib.request.urlopen('$DESK_URL/healthz',timeout=2)" 2>/dev/null; then
        ready=0; break
    fi
    sleep 0.25
done
[ "$ready" = 0 ] || { tail -30 "$WORK/desk.log" >&2; bad "the desk never came up"; }
ok "desk answers against the real daemon"

cat > "$WORK/api.py" <<'PY'
import os, sys, urllib.request, urllib.error
path, body = sys.argv[1], sys.argv[2]
req = urllib.request.Request(os.environ["DESK_URL"] + path, data=body.encode(),
                             headers={"Content-Type": "application/json"}, method="POST")
try:
    r = urllib.request.urlopen(req, timeout=30)
    sys.stdout.write(r.read().decode()); sys.exit(r.status)
except urllib.error.HTTPError as e:
    sys.stdout.write(e.read().decode()); sys.exit(e.code)
PY
api() { python3 "$WORK/api.py" "$1" "$2"; }
json_field() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1" 2>/dev/null; }

signup_post() { # $1 code, $2 json body -> writes $WORK/$1.token
    local out rc
    out=$(api /api/signup "$2"); rc=$?
    [ "$rc" = 200 ] || { printf '%s\n' "$out" >&2; bad "signup $1 rc=$rc"; }
    printf '%s' "$out" | json_field token > "$WORK/$1.token"
    [ -s "$WORK/$1.token" ] || bad "signup $1 returned no token"
}

signup_account() { # $1 code -> writes $WORK/$1.token
    signup_post "$1" "$(python3 -c 'import json,sys;print(json.dumps({"code":sys.argv[1]}))' "$1")"
}

signup_oip1_account() { # $1 code -> writes $WORK/$1.token
    signup_post "$1" "$(python3 -c 'import json,sys;print(json.dumps({"code":sys.argv[1],"oip1_account":sys.argv[2]}))' "$1" "$OIP1_TOKEN")"
    [ "$(cat "$WORK/$1.token")" = "$OIP1_TOKEN" ] || bad "the desk did not adopt the exact OIP-1 hash"
}

enrol_device() { # $1 account-code, $2 device name -> writes $WORK/$2.inner
    local ns=$2 key="$WORK/$2.key" line token body out rc ticket connect joinlog
    in_ns "$ns" "$BIN" keygen --key "$key" > "$WORK/$2.keygen.log" 2>&1 \
        || { cat "$WORK/$2.keygen.log" >&2; bad "keygen $ns failed"; }
    line=$(in_ns "$ns" "$BIN" pubkey --key "$key" 2>/dev/null)
    [ -n "$line" ] || bad "pubkey $ns failed"
    token=$(cat "$WORK/$1.token")
    body=$(python3 -c 'import json,sys;print(json.dumps({"token":sys.argv[1],"name":sys.argv[2],"public_key":sys.argv[3]}))' "$token" "$ns" "$line")
    out=$(api /api/devices "$body"); rc=$?
    [ "$rc" = 200 ] || { printf '%s\n' "$out" >&2; bad "add_device $ns rc=$rc"; }
    ticket=$(printf '%s' "$out" | json_field ticket)
    [ -n "$ticket" ] || bad "add_device $ns returned no ticket"
    connect=$(printf '%s' "$out" | json_field connect)
    printf '%s' "$connect" | grep -q '^vallum://join?' \
        || bad "add_device $ns returned no vallum://join connect URI"
    # Join with exactly what the desk minted — the connect URI is the one
    # derivation of the handoff grammar, and a parallel construction here
    # would stay green if the desk's grammar drifted. One rewrite is needed:
    # `_desk_origin` stamps https://+Host because production fronts the desk
    # with TLS, while this lab's desk is loopback HTTP (the deliberate
    # loopback exception in `vallum join`). The rewrite is legitimate only
    # for a loopback desk; anything else fails closed rather than silently
    # downgrading a real endpoint.
    python3 - "$connect" "$token" > "$WORK/$2.uri" <<'PY'
import sys, urllib.parse
connect, token = sys.argv[1], sys.argv[2]
parts = urllib.parse.urlsplit(connect)
query = urllib.parse.parse_qs(parts.query, strict_parsing=True)
assert query.get("account") == [token], "the connect URI carries a different account"
desk = query["desk"][0]
scheme, rest = desk.split("://", 1)
host = rest.split(":")[0]
assert scheme == "https" and host in ("127.0.0.1", "::1", "localhost"), desk
query["desk"] = ["http://" + rest]
print(urllib.parse.urlunsplit(parts._replace(
    query=urllib.parse.urlencode(query, doseq=True, quote_via=urllib.parse.quote))), end="")
PY
    # A failed assert above prints nothing; the traceback is already in the log.
    [ -s "$WORK/$2.uri" ] || bad "the desk connect URI failed the loopback scheme rewrite"
    joinlog="$WORK/$2.join.log"
    in_ns_private "$ns" bash -c "setsid $BIN join - --key '$key' --name '$ns' < '$WORK/$2.uri' > '$joinlog' 2>&1 & echo \$! > '$WORK/$2.join.pid'"
    # `join` finishes by proving a handshake through the machine's live
    # daemon. The config lands first; as soon as it does the daemon comes
    # up inside the 35-second proof window (the accept-agent-enrol pattern).
    for _ in $(seq 1 100); do
        [ -f "$WORK/ns/$ns.vallum/$ns.toml" ] && break
        kill -0 "$(cat "$WORK/$2.join.pid")" 2>/dev/null || break
        sleep 0.2
    done
    [ -f "$WORK/ns/$ns.vallum/$ns.toml" ] || { cat "$joinlog" >&2; bad "join $ns wrote no config"; }
    in_ns_private "$ns" bash -c "setsid $BIN run --config '/etc/vallum/$ns.toml' > '$WORK/$2.log' 2>&1 & echo \$! > '$WORK/$2.pid'"
    for _ in $(seq 1 200); do
        kill -0 "$(cat "$WORK/$2.join.pid")" 2>/dev/null || break
        sleep 0.2
    done
    grep -q "enrolled \`$ns\`" "$joinlog" || { cat "$joinlog" >&2; bad "join $ns did not enrol"; }
    grep -q 'ok    handshake with the server' "$joinlog" || { cat "$joinlog" >&2; bad "join $ns did not handshake"; }
    sleep 0.4
    python3 - "$ns" "$WORK" <<'PY' > "$WORK/$2.inner"
import re, sys
text = open(f'{sys.argv[2]}/ns/{sys.argv[1]}.vallum/{sys.argv[1]}.toml').read()
match = re.search(r'addresses = \["(10\.77\.0\.\d+)/24"\]', text)
if not match:
    match = re.search(r'address = "(10\.77\.0\.\d+)/24"', text)
print(match.group(1) if match else '')
PY
    [ -s "$WORK/$2.inner" ] || { cat "$WORK/ns/$ns.vallum/$ns.toml" >&2; bad "could not read $ns tunnel address"; }
}

signup_oip1_account alpha-code
signup_account beta-code
ok "two accounts exist before any device enrols; alpha adopted the exact 64-hex OIP-1 hash"

say "enrol alpha1/alpha2 and beta1/beta2 through pinned desk tickets"
enrol_device alpha-code alpha1
enrol_device alpha-code alpha2
enrol_device beta-code beta1
enrol_device beta-code beta2
A1=$(cat "$WORK/alpha1.inner")
A2=$(cat "$WORK/alpha2.inner")
B1=$(cat "$WORK/beta1.inner")
B2=$(cat "$WORK/beta2.inner")
printf 'alpha1=%s alpha2=%s beta1=%s beta2=%s\n' "$A1" "$A2" "$B1" "$B2"
[ "$A1" = "10.77.0.2" ] && [ "$A2" = "10.77.0.3" ] \
    || bad "alpha devices did not allocate inside the first account slice"
[ "$B1" = "10.77.0.7" ] && [ "$B2" = "10.77.0.8" ] \
    || bad "beta devices did not allocate inside the second account slice"
ok "desk slices constrained enrolment: alpha .2/.3, beta .7/.8"

# OIP-1 coherence (#50): the enrolment config must carry the exact 64-hex
# account and its loopback desk endpoint, and `vallum account` must read the
# live desk answer through that config. The account read runs in the outer
# namespace because that is where the loopback-only lab desk listens; the
# config and credential are the real enrolment output.
grep -q "token = \"$OIP1_TOKEN\"" "$WORK/ns/alpha1.vallum/alpha1.toml" \
    || { cat "$WORK/ns/alpha1.vallum/alpha1.toml" >&2; bad "alpha1 config did not seal the exact OIP-1 account"; }
grep -qF "endpoint = \"$DESK_URL\"" "$WORK/ns/alpha1.vallum/alpha1.toml" \
    || bad "alpha1 config did not record the desk endpoint"
"$BIN" account --config "$WORK/ns/alpha1.vallum/alpha1.toml" --json > "$WORK/account.json" 2>&1 \
    || { cat "$WORK/account.json" >&2; bad "vallum account failed for the OIP-1 enrolment"; }
python3 - "$WORK/account.json" <<'PY' || { cat "$WORK/account.json" >&2; bad "vallum account did not read the live desk account"; }
import json, sys
report = json.load(open(sys.argv[1]))
assert report["has_account"] is True, report
assert report["reachable"] is True, report
assert report["status"] == "active", report
assert any(d.get("label") == "alpha1" or d.get("peer") == "alpha1" for d in report["devices"]), report
PY
ok "the 64-hex OIP-1 account survived signup, enrolment, and the live account read"

# The account-only handoff is a separate surface: vallum://account records
# the same 64-hex credential client-side without enrolling a device. Headless
# is the script/operator path, so no confirmation prompt is needed.
export XDG_CONFIG_HOME="$WORK/xdg"
unset DISPLAY WAYLAND_DISPLAY
python3 "$REPO/service/vallum-uri" "vallum://account?token=$OIP1_TOKEN" \
    > "$WORK/account-uri.log" 2>&1 || { cat "$WORK/account-uri.log" >&2; bad "vallum://account handoff refused the OIP-1 token"; }
grep -q "token = \"$OIP1_TOKEN\"" "$WORK/xdg/vallum/account.toml" \
    || { cat "$WORK/xdg/vallum/account.toml" >&2; bad "vallum://account recorded the wrong token"; }
[ "$(stat -c %a "$WORK/xdg/vallum/account.toml")" = 600 ] || bad "account.toml is not mode 0600"
ok "vallum://account records the 64-hex token at 0600 without enrolling a device"
[ -f "$WORK/srv.tenancy.json" ] || bad "the desk did not write the tenancy map"
cp "$WORK/srv.tenancy.json" "$WORK/tenancy-good.json"
python3 - "$WORK/srv.tenancy.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
groups = sorted((g['name'], tuple(g['ranges'])) for g in doc['groups'])
assert len(groups) == 2, groups
assert any('10.77.0.2-10.77.0.6' in ranges for _, ranges in groups), groups
assert any('10.77.0.7-10.77.0.11' in ranges for _, ranges in groups), groups
PY
ok "tenancy map has two non-overlapping account slice groups"

# The widened client address is on the tunnel /24, so peer routes are direct.
# WAN traffic still needs the full-tunnel default this lab does not ask
# vallum-quick to install.
for ns in alpha1 alpha2 beta1 beta2; do
    iface=$(grep -m1 '^name' "$WORK/ns/$ns.vallum/$ns.toml" | cut -d'"' -f2)
    [ -n "$iface" ] || bad "$ns config names no interface"
    in_ns "$ns" ip route add default via "$INNER_SRV" dev "$iface" 2>/dev/null || true
done

say "intra-account forwarding: same account reaches itself through the hub"
crosses 12 alpha1 "$A2" || { dump_state "alpha intra"; bad "alpha1 cannot reach alpha2"; }
crosses 12 beta1 "$B2" || { dump_state "beta intra"; bad "beta1 cannot reach beta2"; }
ok "alpha1 reaches alpha2, and beta1 reaches beta2"

say "cross-account isolation: alpha and beta must not reach each other"
silent 6 alpha1 "$B1" || { dump_state "alpha->beta"; bad "alpha1 reached beta1 across accounts"; }
silent 6 beta1 "$A1" || { dump_state "beta->alpha"; bad "beta1 reached alpha1 across accounts"; }
silent 4 alpha2 "$B2" || { dump_state "alpha2->beta2"; bad "alpha2 reached beta2 across accounts"; }
ok "both cross-account directions stay silent"

say "tenancy does not break server or WAN forwarding"
crosses 10 alpha1 "$INNER_SRV" || { dump_state "alpha->server"; bad "alpha1 cannot reach the server"; }
crosses 10 beta1 "$INNER_SRV" || { dump_state "beta->server"; bad "beta1 cannot reach the server"; }
crosses 10 alpha1 "$WAN_OUT" || { dump_state "alpha->wan"; bad "alpha1 cannot reach the WAN"; }
crosses 10 beta1 "$WAN_OUT" || { dump_state "beta->wan"; bad "beta1 cannot reach the WAN"; }
ok "server input and masqueraded WAN forwarding remain up in both accounts"

say "convergence both ways: empty map fails closed, restored map reopens only the slices"
printf '%s\n' '{"version":1,"groups":[]}' > "$WORK/empty-tenancy.json"
"$BIN" tenancy apply --config "$WORK/srv.toml" --map "$WORK/empty-tenancy.json" --json \
    > "$WORK/apply-empty.json" 2>&1 || { cat "$WORK/apply-empty.json" >&2; bad "empty tenancy apply failed"; }
silent 5 alpha1 "$A2" || { dump_state "empty map"; bad "empty tenancy map still permitted intra-account traffic"; }
crosses 8 alpha1 "$WAN_OUT" || { dump_state "empty map wan"; bad "empty tenancy map broke WAN forwarding"; }
ok "an empty tenancy map drops tunnel-to-tunnel traffic while preserving WAN"
"$BIN" tenancy apply --config "$WORK/srv.toml" --map "$WORK/tenancy-good.json" --json \
    > "$WORK/apply-good.json" 2>&1 || { cat "$WORK/apply-good.json" >&2; bad "restoring tenancy apply failed"; }
crosses 10 alpha1 "$A2" || { dump_state "restored map"; bad "restored tenancy map did not reopen alpha intra-account traffic"; }
silent 4 alpha1 "$B1" || { dump_state "restored cross"; bad "restored tenancy map reopened cross-account traffic"; }
ok "restoring the desk map reconverges intra-account permission and cross-account denial"

printf '\n== PASS - account slices enrol through the desk; intra-account forwards, cross-account is isolated\n'
INNER

say "running the lab in an unprivileged user namespace (no docker, no VPS)"
LAB_OUT=$(unshare -Urnm bash "$WORK/inner.sh" "$REPO/target/release/vallum" "$WORK" "$REPO" 2>&1)
LAB_RC=$?
if [ "$LAB_RC" -ne 0 ]; then
    say "unprivileged namespaces unavailable - trying sudo -n (AppArmor fallback)"
    LAB_OUT2=$(sudo -n unshare -Urnm bash "$WORK/inner.sh" "$REPO/target/release/vallum" "$WORK" "$REPO" 2>&1)
    LAB_RC=$?
    if [ "$LAB_RC" -eq 0 ]; then LAB_OUT=$LAB_OUT2; else LAB_OUT="$LAB_OUT
$LAB_OUT2"; fi
fi
printf '%s\n' "$LAB_OUT"
ASSERTIONS=$(printf '%s\n' "$LAB_OUT" | grep -c '^   ok')
if [ "$LAB_RC" -ne 0 ]; then
    echo "== FAIL - the tenancy lab did not pass (see the FAIL line above)"
    exit 1
fi
echo "== PASS - account tenancy: desk slices, intra-account forwarding, cross-account isolation, WAN preserved"
