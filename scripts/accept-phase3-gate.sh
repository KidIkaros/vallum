#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Phase 3 Exit Gate (two kernel network namespaces joined by a veth pair):
#
#   1. Suite 0x0006 (`post-lattice-dual`) default + live peer key rotation/finalize + retired key refusal
#   2. Suite 0x0007 (`decaf448-dual`) opt-in two-node tunnel + large ICMP traffic
#   3. 5% packet loss (`tc netem loss 5%`) + narrow `outer_mtu = 1000` (segmented handshake) on 0x0006 and 0x0007
#   4. HTTP/1.1 Upgrade (`carrier = "tcp"`, `tcp_upgrade = "wingman.gold"`) tunnel + large ICMP traffic
#
#   scripts/accept-phase3-gate.sh      # one command, no arguments, no secrets
set -uo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
trap 'rc=$?; command -v cleanup >/dev/null 2>&1 && cleanup; "$REPO/scripts/verdict.sh" accept-phase3-gate "$([ "$rc" -eq 0 ] && echo passed || echo failed)" "${ASSERTIONS:-0}" "$0"' EXIT
ASSERTIONS=0

say() { echo "[phase3] $*"; }
die() { echo "[phase3] FAIL: $*" >&2; exit 1; }

say "building the release binary"
cargo build --release -p vallum >/dev/null 2>&1 \
    || die "cargo build --release -p vallum failed"
[ -x "$REPO/target/release/vallum" ] || die "no binary after build"
cd "$REPO"
command -v unshare >/dev/null 2>&1 || die "unshare (util-linux) is required"
command -v tc >/dev/null 2>&1 || die "tc (iproute2) is required for netem loss gate"

WORK=$(mktemp -d /tmp/vallum-phase3.XXXXXX)
cleanup() { rm -rf -- "$WORK"; }

# Stage beside the lab so the unmapped user namespace can execute the binary cleanly.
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

say "outer network: veth $OUTER_A <-> $OUTER_B"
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
ping -c1 -W3 -q "$OUTER_B" >/dev/null || bad "outer network failed"
ok "outer network is up"

crosses() { # $1 seconds, rest: ping args — retry until one reply
    local wait=$1; shift
    local deadline=$((SECONDS + wait))
    until ping -c1 -W2 -q "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -ge "$deadline" ] && return 1
        sleep 0.2
    done
}

write_cfg() {
    local name=$1 key=$2 addr=$3 listen=$4 endpoint=$5 allowed=$6 peer_pub=$7 carrier=$8
    local outer_mtu=${OUTER_MTU:-}
    local tcp_upgrade=${TCP_UPGRADE:-}
    {
        printf '[interface]\n'
        printf 'name = "vallum0"\n'
        printf 'private_key = "%s"\n' "$key"
        printf 'address = "%s"\n' "$addr"
        printf 'listen = "%s"\n' "$listen"
        printf 'carrier = "%s"\n' "$carrier"
        if [ -n "$outer_mtu" ]; then
            printf 'outer_mtu = %s\n' "$outer_mtu"
        fi
        if [ -n "$tcp_upgrade" ]; then
            printf 'tcp_upgrade = "%s"\n' "$tcp_upgrade"
        fi
        printf '\n[log]\nlevel = "info"\n'
        printf '\n[[peer]]\nname = "a"\n'
        printf 'public_key = "%s"\n' "$peer_pub"
        if [ -n "$endpoint" ]; then
            printf 'endpoint = "%s"\n' "$endpoint"
        fi
        printf 'allowed_ips = ["%s"]\n' "$allowed"
        printf 'persistent_keepalive = 1\n'
    } > "$WORK/$name.toml"
}

dump_logs() {
    {
        echo "── $1: a.log"; tail -25 "$WORK/a.log" 2>/dev/null || true
        echo "── $1: b.log"; tail -25 "$WORK/b.log" 2>/dev/null || true
    } >&2
}

start_pair() {
    in_ns ip link del vallum0 2>/dev/null || true
    ip link del vallum0 2>/dev/null || true
    rm -f "$WORK/a.pid" "$WORK/b.pid"
    (cd "$WORK" && exec "$BIN" run --config "$WORK/a.toml") > "$WORK/a.log" 2>&1 &
    echo $! > "$WORK/a.pid"
    in_ns bash -c 'echo $$ > "$2"; exec "$1" run --config "$3"' \
        _ "$BIN" "$WORK/b.pid" "$WORK/b.toml" > "$WORK/b.log" 2>&1 &
    sleep 1
    kill -0 "$(cat "$WORK/a.pid")" 2>/dev/null || { dump_logs "start-a"; bad "daemon A failed to start"; }
    [ -s "$WORK/b.pid" ] || { dump_logs "start-b-pid"; bad "daemon B wrote no pidfile"; }
    sleep 0.5
    kill -0 "$(cat "$WORK/b.pid")" 2>/dev/null || { dump_logs "start-b"; bad "daemon B failed to start"; }
}

stop_pair() {
    kill_pidfile "$WORK/a.pid"
    kill_pidfile "$WORK/b.pid"
    wait_gone "$WORK/a.pid" 5 || kill_pidfile "$WORK/a.pid" -KILL
    wait_gone "$WORK/b.pid" 5 || kill_pidfile "$WORK/b.pid" -KILL
    in_ns ip link del vallum0 2>/dev/null || true
    ip link del vallum0 2>/dev/null || true
    sleep 0.3
}

# ── 1. Suite 0x0006 default + peer rotation + retired key refusal ────
say "Suite 0x0006 default + key rotation/finalize"
"$BIN" keygen --output "$WORK/a6.key" > "$WORK/a6.pub" 2>/dev/null || bad "default 0x0006 keygen a failed"
"$BIN" keygen --output "$WORK/b6.key" > "$WORK/b6.pub" 2>/dev/null || bad "default 0x0006 keygen b failed"
PUB_A6=$(cat "$WORK/a6.pub")
PUB_B6=$(cat "$WORK/b6.pub")
case "$PUB_A6" in
    vallum1:0006:*) ok "default keygen minted Suite 0x0006" ;;
    *) bad "expected vallum1:0006: prefix, got $PUB_A6" ;;
esac

write_cfg a a6.key "$INNER_A/24" "$OUTER_A:$PORT" "$OUTER_B:$PORT" "$INNER_B/32" "$PUB_B6" udp
write_cfg b b6.key "$INNER_B/24" "$OUTER_B:$PORT" ""              "$INNER_A/32" "$PUB_A6" udp
start_pair
crosses 20 "$INNER_B" || { dump_logs "0x0006"; bad "Suite 0x0006 tunnel failed"; }
ok "Suite 0x0006 tunnel carried ping"
ping -c2 -W2 -s 1200 -q "$INNER_B" >/dev/null || { dump_logs "0x0006-large"; bad "Suite 0x0006 large ping failed"; }
ok "Suite 0x0006 carried large ICMP payload (1200B)"
stop_pair

cp "$WORK/a6.key" "$WORK/a6-old.key"
"$BIN" keygen --output "$WORK/a6-new.key" > "$WORK/a6-new.pub" 2>/dev/null || bad "new 0x0006 rotation keygen failed"
"$BIN" peer rotate a --config "$WORK/b.toml" --public-key-file "$WORK/a6-new.pub" --no-apply >/dev/null 2>&1 \
    || bad "peer rotate failed"
grep -q '^previous_public_key = ' "$WORK/b.toml" || bad "peer rotate did not retain previous_public_key"

start_pair
crosses 20 "$INNER_B" || { dump_logs "rotate-old"; bad "old key failed during rotation overlap"; }
ok "rotation overlap accepted old key"
stop_pair

cp "$WORK/a6-new.key" "$WORK/a6.key"
start_pair
crosses 20 "$INNER_B" || { dump_logs "rotate-new"; bad "new key failed before finalize"; }
ok "rotation accepted new key"
stop_pair

"$BIN" peer finalize a --config "$WORK/b.toml" --no-apply >/dev/null 2>&1 || bad "peer finalize failed"
start_pair
crosses 20 "$INNER_B" || { dump_logs "finalize"; bad "new key failed after finalize"; }
ok "tunnel works after peer finalize"
stop_pair

cp "$WORK/a6-old.key" "$WORK/a6.key"
start_pair
if ping -c1 -W2 -q "$INNER_B" >/dev/null 2>&1; then
    dump_logs "retired"
    bad "retired key still connected after finalize"
fi
ok "retired key refused after finalize"
stop_pair

# ── 2. Suite 0x0007 opt-in two-node tunnel ───────────────────────────
say "Suite 0x0007 (decaf448-dual) opt-in"
"$BIN" keygen --suite decaf448-dual --output "$WORK/a7.key" > "$WORK/a7.pub" 2>/dev/null || bad "0x0007 keygen a failed"
"$BIN" keygen --suite 0x0007        --output "$WORK/b7.key" > "$WORK/b7.pub" 2>/dev/null || bad "0x0007 keygen b failed"
PUB_A7=$(cat "$WORK/a7.pub")
PUB_B7=$(cat "$WORK/b7.pub")
case "$PUB_A7" in
    vallum1:0007:*) ok "opt-in keygen minted Suite 0x0007" ;;
    *) bad "expected vallum1:0007: prefix, got $PUB_A7" ;;
esac

write_cfg a a7.key "$INNER_A/24" "$OUTER_A:$PORT" "$OUTER_B:$PORT" "$INNER_B/32" "$PUB_B7" udp
write_cfg b b7.key "$INNER_B/24" "$OUTER_B:$PORT" ""              "$INNER_A/32" "$PUB_A7" udp
start_pair
crosses 20 "$INNER_B" || { dump_logs "0x0007"; bad "Suite 0x0007 tunnel failed"; }
ok "Suite 0x0007 tunnel carried ping"
ping -c2 -W2 -s 1200 -q "$INNER_B" >/dev/null || { dump_logs "0x0007-large"; bad "Suite 0x0007 large ping failed"; }
ok "Suite 0x0007 carried large ICMP payload (1200B)"
stop_pair

# ── 3. 5% packet loss + narrow outer MTU (1000B segmented handshake) ─
say "5% packet loss (netem) + outer_mtu = 1000 segmented handshake"
tc qdisc replace dev veth-a root netem loss 5% || bad "tc netem loss setup failed"

OUTER_MTU=1000 write_cfg a a6-new.key "$INNER_A/24" "$OUTER_A:$PORT" "$OUTER_B:$PORT" "$INNER_B/32" "$PUB_B6" udp
OUTER_MTU=1000 write_cfg b b6.key     "$INNER_B/24" "$OUTER_B:$PORT" ""              "$INNER_A/32" "$PUB_A6" udp
"$BIN" peer rotate a --config "$WORK/b.toml" --public-key-file "$WORK/a6-new.pub" --no-apply >/dev/null 2>&1 || true
"$BIN" peer finalize a --config "$WORK/b.toml" --no-apply >/dev/null 2>&1 || true
start_pair
crosses 30 "$INNER_B" || { tc qdisc del dev veth-a root 2>/dev/null || true; dump_logs "netem-0006"; bad "Suite 0x0006 failed under 5% loss + MTU 1000"; }
ok "Suite 0x0006 segmented handshake + traffic passed under 5% netem loss"
stop_pair

OUTER_MTU=1000 write_cfg a a7.key "$INNER_A/24" "$OUTER_A:$PORT" "$OUTER_B:$PORT" "$INNER_B/32" "$PUB_B7" udp
OUTER_MTU=1000 write_cfg b b7.key "$INNER_B/24" "$OUTER_B:$PORT" ""              "$INNER_A/32" "$PUB_A7" udp
start_pair
crosses 30 "$INNER_B" || { tc qdisc del dev veth-a root 2>/dev/null || true; dump_logs "netem-0007"; bad "Suite 0x0007 failed under 5% loss + MTU 1000"; }
ok "Suite 0x0007 segmented handshake + traffic passed under 5% netem loss"
stop_pair
tc qdisc del dev veth-a root 2>/dev/null || true

# ── 4. HTTP/1.1 Upgrade: vallum TCP carrier traversal ────────────────
say "HTTP/1.1 Upgrade: vallum (carrier = tcp, tcp_upgrade = wingman.gold)"
TCP_UPGRADE="wingman.gold" write_cfg a a6-new.key "$INNER_A/24" "$OUTER_A:$PORT" "$OUTER_B:$PORT" "$INNER_B/32" "$PUB_B6" tcp
write_cfg b b6.key     "$INNER_B/24" "$OUTER_B:$PORT" ""              "$INNER_A/32" "$(cat "$WORK/a6-new.pub")" tcp
start_pair
crosses 25 "$INNER_B" || { dump_logs "http-upgrade"; bad "TCP HTTP/1.1 Upgrade tunnel failed"; }
ok "HTTP/1.1 Upgrade TCP tunnel carried ping"
ping -c2 -W2 -s 1200 -q "$INNER_B" >/dev/null || { dump_logs "http-upgrade-large"; bad "HTTP/1.1 Upgrade large ping failed"; }
ok "HTTP/1.1 Upgrade TCP tunnel carried large ICMP payload (1200B)"
stop_pair

printf '\n== PASS\n'
INNER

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
    echo "== FAIL - Phase 3 multi-node kernel gate failed" >&2
    exit 1
fi
echo "== PASS - 0x0006, 0x0007, rotation, 5% netem + MTU 1000, and HTTP Upgrade all passed"
