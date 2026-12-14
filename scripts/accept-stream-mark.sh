#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Gate — the fwmark survives the privilege drop on stream carriers (#78).
#
# Two daemons in network namespaces on the remote host, peered over a direct
# veth pair, both configured with the TCP carrier, a nonzero fwmark, and a
# privilege drop to nobody. What this proves, and what it does not:
#
#   proves  — a daemon that has dropped to nobody can still establish a
#             peering whose outbound dials are marked: the ADR-0067 helper
#             holds exactly CAP_NET_ADMIN (the /proc CapEff evidence is part
#             of the output) and the tunnel carries. The pre-fix behavior is
#             a dial-time EPERM loop and no tunnel, reproduced in the issue.
#   does not — policy routing correctness (nothing here classifies by mark;
#             the kernel's EPERM is the proof the mark path executed), and
#             the UDP carriers, which never dial and need no helper.
#
#   scripts/accept-stream-mark.sh       # runs on $VPS over ssh
#
# Everything is removed on exit: namespaces, daemons, scratch configs.
set -uo pipefail

VPS=${VPS:-wingman-vps}
REPO=$(cd "$(dirname "$0")/.." && pwd)
BIN=${VALLUM_BIN:-$REPO/target/release/vallum}

if [ ! -x "$BIN" ]; then
  echo "accept-stream-mark: no binary at $BIN — build --release first" >&2
  exit 2
fi

HARNESS=$(mktemp -t accept-stream-mark.XXXXXX)
trap 'rm -f "$HARNESS"' EXIT
cat > "$HARNESS" <<'EOF'
#!/bin/bash
set -u
BIN=${1:-/tmp/vallum-smark}
WORK=/tmp/smark-work
rm -rf "$WORK"; mkdir -p "$WORK"
cleanup() {
  [ -f "$WORK/a.pid" ] && kill "$(cat "$WORK/a.pid")" 2>/dev/null
  [ -f "$WORK/b.pid" ] && kill "$(cat "$WORK/b.pid")" 2>/dev/null
  pkill -f 'vallum-smark run' 2>/dev/null
}
fail() { echo "FAIL: $*"; cleanup; exit 1; }
trap cleanup EXIT

unshare -n sh -c 'echo $$ > /tmp/smark-work/nsa.pid; exec sleep 60' &
sleep 0.3
unshare -n sh -c 'echo $$ > /tmp/smark-work/nsb.pid; exec sleep 60' &
sleep 0.5
NSA=$(cat "$WORK/nsa.pid" 2>/dev/null) || fail "ns a pid"
NSB=$(cat "$WORK/nsb.pid" 2>/dev/null) || fail "ns b pid"
kill -0 "$NSA" 2>/dev/null || fail "ns a not up"
kill -0 "$NSB" 2>/dev/null || fail "ns b not up"

ip link add vethsman type veth peer name vethsmbn || fail "veth pair"
ip link set vethsman netns "$NSA" || fail "move a"
ip link set vethsmbn netns "$NSB" || fail "move b"
nsenter -n -t "$NSA" ip addr add 10.200.0.1/30 dev vethsman || fail "addr a"
nsenter -n -t "$NSA" ip link set vethsman up
nsenter -n -t "$NSA" ip link set lo up
nsenter -n -t "$NSB" ip addr add 10.200.0.2/30 dev vethsmbn || fail "addr b"
nsenter -n -t "$NSB" ip link set vethsmbn up
nsenter -n -t "$NSB" ip link set lo up

mkdir -p "$WORK/a" "$WORK/b"
"$BIN" server init --config "$WORK/a/sma.toml" --address 10.99.0.1/24 \
  --listen 10.200.0.1:52901 --no-host --no-service >/dev/null 2>&1 || fail "init a"
"$BIN" server init --config "$WORK/b/smb.toml" --address 10.99.0.2/24 \
  --listen 10.200.0.2:52902 --no-host --no-service >/dev/null 2>&1 || fail "init b"
"$BIN" pubkey --private-key "$WORK/a/sma.key" > "$WORK/a.pub"
"$BIN" pubkey --private-key "$WORK/b/smb.key" > "$WORK/b.pub"
for f in "$WORK/a/sma.toml" "$WORK/b/smb.toml"; do
  sed -i 's|^fwmark = .*|fwmark = 7|' "$f"
  sed -i 's|^control = .*|control = "control.sock"|' "$f"
  sed -i 's|vallum0|x|g' "$f"
  sed -i '/^fwmark = /a user = "nobody"\ngroup = "nogroup"\ncarrier = "tcp"' "$f"
done
sed -i 's|^name = "x"|name = "sma"|' "$WORK/a/sma.toml"
sed -i 's|^name = "x"|name = "smb"|' "$WORK/b/smb.toml"
"$BIN" peer add b --config "$WORK/a/sma.toml" --public-key-file "$WORK/b.pub" \
  --endpoint 10.200.0.2:52902 --keepalive 1 --no-apply >/dev/null 2>&1 || fail "peer add a"
"$BIN" peer add a --config "$WORK/b/smb.toml" --public-key-file "$WORK/a.pub" \
  --endpoint 10.200.0.1:52901 --keepalive 1 --no-apply >/dev/null 2>&1 || fail "peer add b"
chown -R nobody:nogroup "$WORK/a" "$WORK/b"

nsenter -n -t "$NSA" sh -c "cd $WORK/a && exec $BIN run --config $WORK/a/sma.toml" > "$WORK/a.log" 2>&1 &
echo $! > "$WORK/a.pid"
nsenter -n -t "$NSB" sh -c "cd $WORK/b && exec $BIN run --config $WORK/b/smb.toml" > "$WORK/b.log" 2>&1 &
echo $! > "$WORK/b.pid"
sleep 3

ok=0
for i in $(seq 1 20); do
  if nsenter -n -t "$NSA" ping -c1 -W1 -q 10.99.0.2 >/dev/null 2>&1; then ok=1; break; fi
  sleep 0.5
done

helpers=0
for dpid in $(pgrep -f 'vallum-smark run'); do
  [ "$(ps -o user= -p "$dpid" 2>/dev/null | tr -d ' ')" = "nobody" ] || continue
  for cpid in $(ps --ppid "$dpid" -o pid= 2>/dev/null); do
    eff=$(grep CapEff /proc/"$cpid"/status 2>/dev/null | awk '{print $2}')
    if [ "$eff" = "0000000000001000" ]; then
      helpers=$((helpers + 1))
      echo "helper pid $cpid: CapEff=$eff (CAP_NET_ADMIN alone, as designed)"
    fi
  done
done

if [ "$ok" != 1 ]; then
  echo "FAIL: tunnel did not establish in 10s"
  tail -3 "$WORK/a.log"; tail -3 "$WORK/b.log"
  exit 1
fi
if [ "$helpers" -lt 2 ]; then
  echo "FAIL: tunnel established but $helpers/2 helpers show the exact capability posture"
  exit 1
fi
echo "PASS: tunnel established over tcp carrier with fwmark 7, daemons dropped, helpers at CAP_NET_ADMIN only"
EOF

scp -q "$BIN" "$VPS:/tmp/vallum-smark" || { echo "scp binary failed" >&2; exit 2; }
scp -q "$HARNESS" "$VPS:/tmp/smark-run.sh" || { echo "scp harness failed" >&2; exit 2; }
ssh "$VPS" "sudo -n bash /tmp/smark-run.sh /tmp/vallum-smark; rc=\$?; rm -f /tmp/smark-run.sh /tmp/vallum-smark; exit \$rc"
