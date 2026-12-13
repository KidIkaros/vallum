#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Pin the vallum-ops reach stdin contract: the dispatcher reads exactly four
# payload lines (target, role, name, rendezvous) and then execs `vallum reach`
# with stdin INHERITED — the rest of the pipe (the human's yes/no ceremony
# answer) belongs to the child. This is the property the console/GUI
# two-stage spark ceremony stands on: bash `read` on a pipe consumes one byte
# at a time, so nothing past the fourth newline is eaten. Also pinned:
# --confirm-stdin on argv, failure propagation (a rejected pairing must not
# fall through into setup), and input validation.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OPS="$HERE/../packaging/vallum-ops"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Mock vallum: answer --version, and for `reach` record argv + the stdin that
# survives the dispatcher's four payload reads. REACH_RC controls failure
# propagation tests. `setup` just records its argv.
cat > "$TMP/vallum" <<'MOCK'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then echo "vallum 1.15.0"; exit 0; fi
case "${1:-}" in
    reach)
        printf '%s\n' "$*" > "$CAP_REACH_ARGV"
        cat > "$CAP_REACH_STDIN"
        # Emulate the pairing writing the staged config on success only.
        if [ "${REACH_RC:-0}" = 0 ] || [ "${REACH_RC:-0}" = "0" ]; then
            # last-but-one --out argument parsing is overkill; write a fixed name.
            out=""
            while [ $# -gt 0 ]; do
                [ "$1" = "--out" ] && { out=$2; break; }
                shift
            done
            [ -n "$out" ] && printf '[peer]\n' > "$out"
        fi
        exit "${REACH_RC:-0}"
        ;;
    setup)
        printf '%s\n' "$*" > "$CAP_SETUP_ARGV"
        exit 0
        ;;
esac
exit 0
MOCK
chmod +x "$TMP/vallum"
export VALLUM_BIN="$TMP/vallum"
export CAP_REACH_ARGV="$TMP/reach-argv" CAP_REACH_STDIN="$TMP/reach-stdin"
export CAP_SETUP_ARGV="$TMP/setup-argv"

fail=0
check() {
    if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FAIL $3: got '$1' want '$2'"; fail=1; fi
}

# The happy path: four payload lines, then the ceremony answer still on the pipe.
printf '%s\nexit\nlaptop\nrv.example.com\nyes\n' "28-gravel-iris" | "$OPS" reach >/dev/null 2>&1
check "$(cat "$CAP_REACH_STDIN")" "yes" "the ceremony answer survives the payload reads and reaches the child"
argv=$(cat "$CAP_REACH_ARGV")
case "$argv" in *--confirm-stdin*) echo "ok   --confirm-stdin rides argv" ;; *) echo "FAIL --confirm-stdin missing: $argv"; fail=1;; esac
case "$argv" in *"--timeout 300"*) echo "ok   human-scale timeout rides argv" ;; *) echo "FAIL --timeout 300 missing: $argv"; fail=1;; esac
case "$argv" in *"--rendezvous rv.example.com"*) echo "ok   rendezvous line reaches argv" ;; *) echo "FAIL rendezvous missing: $argv"; fail=1;; esac
case "$argv" in *"reach 28-gravel-iris --role exit --name laptop"*) echo "ok   target/role/name ordering" ;; *) echo "FAIL argv ordering: $argv"; fail=1;; esac
grep -q 'client-config' "$CAP_SETUP_ARGV" && echo "ok   setup installs the staged config" || { echo "FAIL setup not invoked"; fail=1; }

# A rejected pairing must propagate the child's rc and never reach setup.
rm -f "$CAP_SETUP_ARGV"
set +e
printf '%s\nexit\nlaptop\n\nno\n' "28-gravel-iris" | REACH_RC=1 "$OPS" reach >/dev/null 2>&1
rc=$?
set -e
check "$rc" "1" "a rejected pairing propagates the child's exit code"
if [ -e "$CAP_SETUP_ARGV" ]; then echo "FAIL setup ran after a failed pairing"; fail=1; else echo "ok   a failed pairing never reaches setup"; fi

# Empty rendezvous line: no --rendezvous on argv at all.
rm -f "$CAP_REACH_ARGV"
printf '%s\nexit\nlaptop\n\nyes\n' "28-gravel-iris" | "$OPS" reach >/dev/null 2>&1
case "$(cat "$CAP_REACH_ARGV")" in *--rendezvous*) echo "FAIL empty rendezvous should not reach argv"; fail=1 ;; *) echo "ok   empty rendezvous stays off argv" ;; esac

# Validation refuses hostile input before the child ever runs.
rm -f "$CAP_REACH_ARGV"
if printf '%s\nexit\nlaptop\n\n' 'evil target;rm' | "$OPS" reach >/dev/null 2>&1; then
    echo "FAIL a metacharacter target should be refused"; fail=1
else
    echo "ok   a metacharacter target is refused"
fi
[ -e "$CAP_REACH_ARGV" ] && { echo "FAIL refused input still spawned the child"; fail=1; }
if printf '%s\noperator\nlaptop\n\n' "28-gravel-iris" | "$OPS" reach >/dev/null 2>&1; then
    echo "FAIL a non exit/mesh role should be refused"; fail=1
else
    echo "ok   a non exit/mesh role is refused"
fi

if [ "$fail" = 0 ]; then echo "PASS test_vallum_ops_reach (12 assertions)"; else echo "FAILED test_vallum_ops_reach"; exit 1; fi
