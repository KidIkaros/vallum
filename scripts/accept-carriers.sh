#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Gate: the ss, tls and quic carriers carry real tunnel traffic, end to end.
#
# Two `vallum run` daemons in two network namespaces joined by a veth pair —
# the same shape scripts/e2e-netns.sh uses, narrowed to the carrier matrix.
# For each carrier the gate proves:
#
#   1. both daemons resolve and start on a config naming the carrier;
#   2. a ping crosses the tunnel (the vallum handshake completed over the
#      carrier, and data flows both ways — the inner addresses exist only on
#      the two TUN interfaces, so nothing else can deliver it);
#   3. a burst of large pings crosses too: carriers that inflate datagrams
#      (ss by 56 bytes, quic by its envelope) must still fit the path, which
#      is what the per-carrier overhead accounting in the budget derivation
#      is for;
#   4. on the wire, no tunnel datagram exceeds the 1500-byte path MTU, and at
#      least one exceeds 1200 — large traffic genuinely flowed, inside the
#      budget, neither fragmented nor undersized. (For tls the cap is trivial
#      — TCP segments itself — but the carriage assertions are the point
#      there: real tunnel traffic inside a real TLS 1.3 session.)
#
#   scripts/accept-carriers.sh      # one command, no arguments, no secrets
#
# Nothing outside the namespaces is touched: no host routes, no host firewall.
# An unprivileged user namespace supplies the CAP_NET_ADMIN the TUN setup
# wants; `sudo -n` is only the AppArmor fallback.
set -uo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
trap 'rc=$?; command -v cleanup >/dev/null 2>&1 && cleanup; "$REPO/scripts/verdict.sh" accept-carriers "$([ "$rc" -eq 0 ] && echo passed || echo failed)" "${ASSERTIONS:-0}" "$0"' EXIT
ASSERTIONS=0

say() { echo "[carriers] $*"; }
die() { echo "[carriers] FAIL: $*" >&2; exit 1; }

say "building the release binary"
cargo build --release -p vallum >/dev/null 2>&1 \
    || die "cargo build --release -p vallum failed"
[ -x "$REPO/target/release/vallum" ] || die "no binary after build"
cd "$REPO"
command -v unshare >/dev/null 2>&1 || die "unshare (util-linux) is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required (the wire capture)"

WORK=$(mktemp -d /tmp/vallum-carriers.XXXXXX)
cleanup() { rm -rf -- "$WORK"; }

# The binary is normally under the home directory, which the user namespace
# cannot traverse (the uid is unmapped there) — stage a copy beside the lab.
install -m 0755 -- "$REPO/target/release/vallum" "$WORK/vallum"

cat > "$WORK/inner.sh" <<'INNER'
set -uo pipefail
BIN=$1
WORK=$2

OUTER_A=10.99.0.1
OUTER_B=10.99.0.2
INNER_A=10.7.0.1
INNER_B=10.7.0.2
PORT=51820
HOLDER_PIDFILE=$WORK/holder.pid

say()  { printf '\n── %s\n' "$*"; }
ok()   { printf '   ok    %s\n' "$*"; }
bad()  { printf '   FAIL  %s\n' "$*" >&2; exit 1; }

kill_pidfile() {
    [ -f "$1" ] || return 0
    kill ${2:--TERM} "$(cat "$1")" 2>/dev/null || true
}
wait_gone() { # $1 pidfile  $2 seconds
    local pid
    pid=$(cat "$1" 2>/dev/null) || return 0
    for _ in $(seq 1 "$(( ${2%.*} * 10 + 1 ))"); do
        kill -0 "$pid" 2>/dev/null || return 0
        sleep 0.1
    done
    return 1
}
stop_all() {
    kill_pidfile "$WORK/a.pid"
    kill_pidfile "$WORK/b.pid"
    kill_pidfile "$WORK/a.pid" -KILL
    kill_pidfile "$WORK/b.pid" -KILL
    kill_pidfile "$HOLDER_PIDFILE" -KILL
    wait 2>/dev/null || true
    chmod -R a+rwX "$WORK" 2>/dev/null || true
}
trap stop_all EXIT

# ── the outer network ────────────────────────────────────────────────

say "outer network: veth $OUTER_A <-> $OUTER_B, second end in its own namespace"
ip link set lo up
ip link add veth-a type veth peer name veth-b
ip link set veth-a up
ip addr add "$OUTER_A/24" dev veth-a

unshare -n sleep infinity &
echo $! > "$HOLDER_PIDFILE"
sleep 0.2
in_ns() { nsenter -t "$(cat "$HOLDER_PIDFILE")" -n -- "$@"; }

in_ns ip link set lo up
ip link set veth-b netns "$(cat "$HOLDER_PIDFILE")"
in_ns ip link set veth-b up
in_ns ip addr add "$OUTER_B/24" dev veth-b
ping -c1 -W3 -q "$OUTER_B" >/dev/null || bad "the outer network is not up"
ok "outer network is up"

crosses() { # $1 seconds, rest: ping args — retry until one reply
    local wait=$1; shift
    local deadline=$((SECONDS + wait))
    until ping -c1 -W2 -q "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -ge "$deadline" ] && return 1
        sleep 0.2
    done
}

# Capture UDP datagram sizes on veth-a toward the tunnel port for $1 seconds;
# prints "count max" — how many datagrams, and the largest full IP packet seen.
capture_sizes() { # $1 seconds  $2 output file
    python3 - "$1" "$PORT" <<'PY' > "$2" &
import socket, sys, time

deadline = time.time() + float(sys.argv[1])
port = int(sys.argv[2])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind(("veth-a", 0))
s.settimeout(0.2)
count = 0
largest = 0
while time.time() < deadline:
    try:
        frame, _ = s.recvfrom(65535)
    except socket.timeout:
        continue
    if frame[12:14] != b"\x08\x00":
        continue
    ip = frame[14:]
    ihl = (ip[0] & 0xF) * 4
    if ip[9] not in (6, 17):  # the carriers speak UDP or TCP
        continue
    dport = int.from_bytes(ip[ihl + 2 : ihl + 4], "big")
    sport = int.from_bytes(ip[ihl + 0 : ihl + 2], "big")
    if port not in (dport, sport):
        continue
    total = int.from_bytes(ip[2:4], "big")
    count += 1
    largest = max(largest, total)
print(count, largest)
PY
}

write_config() { # $1 name  $2 inner CIDR  $3 listen  $4 peer endpoint  $5 peer allowed  $6 peer public  $7 carrier
    local name=$1 addr=$2 listen=$3 endpoint=$4 allowed=$5 peer_public=$6 carrier=$7
    {
        printf '[interface]\n'
        printf 'name = "vallum0"\n'
        printf 'private_key = "%s.key"\n' "$name"
        printf 'address = "%s"\n' "$addr"
        printf 'listen = "%s"\n' "$listen"
        printf 'carrier = "%s"\n' "$carrier"
        printf '\n[log]\nlevel = "info"\n'
        printf '\n[[peer]]\nname = "peer"\n'
        printf 'public_key = "%s"\n' "$peer_public"
        if [ -n "$endpoint" ]; then
            printf 'endpoint = "%s"\n' "$endpoint"
        fi
        printf 'allowed_ips = ["%s"]\n' "$allowed"
        printf 'persistent_keepalive = 1\n'
    } > "$WORK/$name.toml"
}

# ── keys ─────────────────────────────────────────────────────────────

say "generating two keys with the CLI"
"$BIN" keygen --output "$WORK/a.key" --suite 3 > "$WORK/a.pub"
"$BIN" keygen --output "$WORK/b.key" --suite 3 > "$WORK/b.pub"
PUB_A=$(cat "$WORK/a.pub")
PUB_B=$(cat "$WORK/b.pub")
[ "$PUB_A" != "$PUB_B" ] || bad "keygen produced the same key twice"
ok "two distinct tri-hybrid keys"

stop_pair() {
    kill_pidfile "$WORK/a.pid"
    kill_pidfile "$WORK/b.pid"
    wait_gone "$WORK/a.pid" 5 || kill_pidfile "$WORK/a.pid" -KILL
    wait_gone "$WORK/b.pid" 5 || kill_pidfile "$WORK/b.pid" -KILL
    in_ns ip link del vallum0 2>/dev/null || true
    ip link del vallum0 2>/dev/null || true
    sleep 0.3
}

dump_state() {
    {
        echo "── $1: a.log"; tail -25 "$WORK/a.log" 2>/dev/null || true
        echo "── $1: b.log"; tail -25 "$WORK/b.log" 2>/dev/null || true
    } >&2
}

# ── the carrier matrix ───────────────────────────────────────────────

for CARRIER in ss tls quic; do
    say "carrier = $CARRIER: two daemons, one handshake, real traffic"
    write_config a "$INNER_A/24" "$OUTER_A:51820" "$OUTER_B:$PORT" "$INNER_B/32" "$PUB_B" "$CARRIER"
    write_config b "$INNER_B/24" "$OUTER_B:$PORT" ""              "$INNER_A/32" "$PUB_A" "$CARRIER"
    # A config names its key file relatively; each daemon starts from the
    # scratch directory so the relative path resolves.
    (cd "$WORK" && exec "$BIN" run --config "$WORK/a.toml") > "$WORK/a.log" 2>&1 &
    echo $! > "$WORK/a.pid"
    in_ns bash -c 'echo $$ > "$2"; exec "$1" run --config "$3"' \
        _ "$BIN" "$WORK/b.pid" "$WORK/b.toml" > "$WORK/b.log" 2>&1 &
    sleep 1
    kill -0 "$(cat "$WORK/a.pid")" 2>/dev/null || { dump_state "$CARRIER"; bad "daemon A exited at startup on carrier $CARRIER"; }
    [ -s "$WORK/b.pid" ] || bad "daemon B never wrote its pidfile on carrier $CARRIER"
    sleep 1
    B_PID=$(cat "$WORK/b.pid")
    kill -0 "$B_PID" 2>/dev/null || { dump_state "$CARRIER"; bad "daemon B exited at startup on carrier $CARRIER"; }
    ok "both daemons are up on carrier = $CARRIER"

    if crosses 25 "$INNER_B"; then
        ok "a ping crosses the tunnel over $CARRIER"
    else
        dump_state "$CARRIER"
        bad "the tunnel never carried over $CARRIER"
    fi

    # Large traffic near the derived inner MTU, captured on the wire: the
    # datagram carriers must fit the path whole, and large traffic must
    # genuinely flow — not collapse into small keepalive-sized chatter.
    capture_sizes 6 "$WORK/$CARRIER.cap"
    CPID=$!
    sleep 0.5
    LOST=0
    for i in 1 2 3 4 5 6 7 8; do
        ping -c1 -W2 -q -s 1300 "$INNER_B" >/dev/null 2>&1 || LOST=$((LOST + 1))
    done
    wait "$CPID"
    read -r COUNT LARGEST < "$WORK/$CARRIER.cap"
    [ "$LOST" -le 1 ] || { dump_state "$CARRIER"; bad "large pings blackholed over $CARRIER ($LOST of 8 lost)"; }
    ok "large pings cross over $CARRIER (at most one loss in eight)"
    [ "${COUNT:-0}" -ge 5 ] || bad "the capture saw only ${COUNT:-0} tunnel packets on $CARRIER — nothing flowed"
    [ "${LARGEST:-0}" -le 1500 ] || bad "a $LARGEST-byte packet hit the 1500-byte wire on $CARRIER: the budget overpromises"
    ok "no packet on the wire exceeds the path MTU on $CARRIER (largest ${LARGEST:-0})"
    if [ "$CARRIER" != tls ]; then
        [ "${LARGEST:-0}" -ge 1200 ] || bad "nothing larger than ${LARGEST:-0} bytes flowed on $CARRIER: the large traffic never made the wire"
        ok "datagrams near the path budget flowed whole on $CARRIER"
    fi

    stop_pair
done

printf '\n== PASS\n'
INNER

# `-U -r` lends an unprivileged caller CAP_NET_ADMIN inside the namespace; as
# real root it is dead weight, and on a host whose AppArmor forbids user
# namespaces the uid_map write is refused for root too.
ASSERTIONS=0
OUT=$(if [ "$(id -u)" = 0 ]; then
    unshare -n bash "$WORK/inner.sh" "$WORK/vallum" "$WORK" 2>&1
else
    unshare -Urn --map-root-user bash "$WORK/inner.sh" "$WORK/vallum" "$WORK" 2>&1
fi)
RC=$?
printf '%s\n' "$OUT"
ASSERTIONS=$(printf '%s\n' "$OUT" | grep -c '^   ok')
if [ "$RC" -ne 0 ]; then
    echo "== FAIL - the carrier matrix did not pass" >&2
    exit 1
fi
echo "== PASS - ss, tls and quic all carry real tunnel traffic"
