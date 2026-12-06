#!/bin/sh
# Mocked fault-injection test for norvi-vlan-ap steering fail-closed invariants.
set -eu

SCRIPT="${1:-overlay/norvi-vlan-ap}"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/bin" "$TMP/run" "$TMP/state"

cat > "$TMP/bin/wl" <<'M_WL'
#!/bin/sh
[ "$1" = "-i" ] || exit 1
IF="$2"; shift 2
CMD="$1"; shift
ST="$MOCK_STATE/$IF"
mkdir -p "$ST"
case "$CMD" in
  mac)
    if [ $# -eq 0 ]; then
      [ "${MOCK_FAIL_WL_READ:-0}" = "1" ] && exit 1
      if [ "${MOCK_CORRUPT_WL_READ:-0}" = "1" ]; then
        echo "mac NOT-A-MAC"
        exit 0
      fi
      awk '{print "mac " toupper($1)}' "$ST/macs" 2>/dev/null || true
      exit 0
    fi
    if [ "$1" = "none" ]; then
      [ "${MOCK_FAIL_WL_NONE:-0}" = "1" ] && exit 1
      : > "$ST/macs"
      echo "mac=none" >> "$ST/trace"
      exit 0
    fi
    [ "${MOCK_FAIL_WL_ADD:-0}" = "1" ] && exit 1
    for m in "$@"; do echo "$m" >> "$ST/macs"; done
    exit 0
    ;;
  macmode)
    if [ $# -eq 0 ]; then cat "$ST/macmode" 2>/dev/null || echo 0; exit 0; fi
    if [ "${MOCK_FAIL_MACMODE:-0}" = "1" ] && { [ -z "${MOCK_FAIL_IF:-}" ] || [ "${MOCK_FAIL_IF}" = "$IF" ]; }; then exit 1; fi
    echo "$1" > "$ST/macmode"
    echo "macmode=$1" >> "$ST/trace"
    exit 0
    ;;
  probresp_mac_filter)
    if [ $# -eq 0 ]; then cat "$ST/pr" 2>/dev/null || echo 0; exit 0; fi
    echo "$1" > "$ST/pr"; exit 0 ;;
  authresp_mac_filter)
    if [ $# -eq 0 ]; then cat "$ST/au" 2>/dev/null || echo 0; exit 0; fi
    echo "$1" > "$ST/au"; exit 0 ;;
  assoclist)
    if [ "${MOCK_FAIL_ASSOC:-0}" = "1" ]; then exit 1; fi
    if [ "${MOCK_FAIL_ASSOC_AFTER_DEAUTH:-0}" = "1" ] && [ -s "$ST/evicted" ]; then exit 1; fi
    cat "$ST/assoc" 2>/dev/null || true; exit 0 ;;
  deauthenticate)
    [ "${MOCK_FAIL_DEAUTH:-0}" = "1" ] && exit 1
    echo "$1" >> "$ST/evicted"
    if [ "${MOCK_STICKY_ASSOC:-0}" != "1" ] && [ -f "$ST/assoc" ]; then
      awk -v m="$(printf '%s' "$1" | tr 'A-F' 'a-f')" 'tolower($2) != m {print}' "$ST/assoc" > "$ST/assoc.tmp" && mv "$ST/assoc.tmp" "$ST/assoc"
    fi
    exit 0 ;;
  radio)
    [ "${MOCK_FAIL_RADIO:-0}" = "1" ] && exit 1
    cat "$ST/radio" 2>/dev/null || echo 0x0000; exit 0 ;;
  bss)
    if [ $# -eq 0 ]; then cat "$ST/bss" 2>/dev/null || echo up; exit 0; fi
    echo "$1" > "$ST/bss"
    echo "bss=$1" >> "$ST/trace"; exit 0 ;;
esac
exit 0
M_WL

cat > "$TMP/bin/hostapd_cli" <<'M_HAPD'
#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    -p|-i) shift 2 ;;
    *) break ;;
  esac
done
case "$1" in
  status) echo "state=ENABLED"; exit 0 ;;
  reload) [ "${MOCK_FAIL_HAPD_RELOAD:-0}" = "1" ] && exit 1; exit 0 ;;
  accept_acl|deny_acl)
    [ "${MOCK_FAIL_HAPD_SHOW:-0}" = "1" ] && { echo "FAIL"; exit 1; }
    [ "${MOCK_FAIL_HAPD_SHOW:-0}" = "rc0" ] && { echo "FAIL"; exit 0; }
    [ -n "${MOCK_HAPD_ACL_FILE:-}" ] && awk '{print $1 " VLAN_ID=0"}' "$MOCK_HAPD_ACL_FILE"
    exit 0 ;;
esac
exit 0
M_HAPD

cat > "$TMP/bin/ip" <<'M_IP'
#!/bin/sh
echo "$*" >> "$MOCK_STATE/ip.trace"
exit 0
M_IP

chmod +x "$TMP/bin/wl" "$TMP/bin/hostapd_cli" "$TMP/bin/ip"
if ! command -v sha256sum >/dev/null 2>&1; then
  printf '#!/bin/sh\nexec shasum -a 256 "$@"\n' > "$TMP/bin/sha256sum"
  chmod +x "$TMP/bin/sha256sum"
fi

export TMP_BIN="$TMP/bin"
export PATH="$TMP/bin:$PATH"
export MOCK_STATE="$TMP/state"
export NORVI_VLAN_RUNDIR="$TMP/run"
export RUNDIR="$TMP/run"

awk 'index($0, "case \"${1:-status}\" in") == 1 {exit} /^PATH=/ {print "PATH=\"" ENVIRON["TMP_BIN"] ":" ENVIRON["PATH"] "\""; next} {print}' "$SCRIPT" > "$TMP/lib.sh"

# Test 1: 20-MAC multi-chunk SHA-256 verification + failed read rejection on empty list
sh -eu -c '
  . "'"$TMP"'/lib.sh"
  i=1; while [ "$i" -le 20 ]; do printf "02:00:00:00:01:%02x\n" "$i"; i=$((i+1)); done > "'"$TMP"'/m20.mac"
  wl_apply_maclist wl0 "'"$TMP"'/m20.mac"
  [ "$(wc -l < "'"$TMP"'/state/wl0/macs" | tr -d " ")" -eq 20 ]
  : > "'"$TMP"'/empty.mac"
  if MOCK_FAIL_WL_READ=1 wl_apply_maclist wl0 "'"$TMP"'/empty.mac"; then exit 1; fi
  if MOCK_CORRUPT_WL_READ=1 wl_apply_maclist wl0 "'"$TMP"'/m20.mac"; then exit 1; fi
'
echo "PASS: test 1 (20-MAC chunked SHA-256 verification + failed read rejection)"

# Test 2: verify_hapd_acl passes on exact accept_acl/deny_acl match and rejects FAIL (rc=1 & rc=0)
sh -eu -c '
  . "'"$TMP"'/lib.sh"
  printf "aa:bb:cc:dd:ee:01\naa:bb:cc:dd:ee:02\n" > "'"$TMP"'/acl.mac"
  export MOCK_HAPD_ACL_FILE="'"$TMP"'/acl.mac" MOCK_FAIL_HAPD_SHOW=0
  verify_hapd_acl wl0.1 accept_acl "'"$TMP"'/acl.mac"
  verify_hapd_acl wl0.2 deny_acl "'"$TMP"'/acl.mac"
  export MOCK_FAIL_HAPD_SHOW=1
  if verify_hapd_acl wl0.1 accept_acl "'"$TMP"'/acl.mac"; then exit 1; fi
  : > "'"$TMP"'/empty.acl"
  if verify_hapd_acl wl0.1 accept_acl "'"$TMP"'/empty.acl"; then exit 1; fi
  export MOCK_FAIL_HAPD_SHOW=rc0
  if verify_hapd_acl wl0.2 deny_acl "'"$TMP"'/acl.mac"; then exit 1; fi
'
echo "PASS: test 2 (hostapd_cli accept_acl & deny_acl SHA-256 verification + rc=1/rc=0 FAIL rejection)"

# Test 3: wl_fail_closed sets macmode=2 BEFORE clearing list; falls back to bss down if macmode fails
sh -eu -c '
  . "'"$TMP"'/lib.sh"
  wl_fail_closed wl0.2
  first_two=$(head -n 2 "'"$TMP"'/state/wl0.2/trace" | tr "\n" " ")
  [ "$first_two" = "macmode=2 mac=none " ]
  rm -f "'"$TMP"'/state/wl0.2/trace"
  if MOCK_FAIL_MACMODE=1 wl_fail_closed wl0.2; then exit 1; fi
  grep -q "^bss=down$" "'"$TMP"'/state/wl0.2/trace"
  rm -f "'"$TMP"'/state/wl0/trace"
  if MOCK_FAIL_MACMODE=1 wl_fail_closed wl0; then exit 1; fi
  grep -q "^bss=down$" "'"$TMP"'/state/wl0/trace"
'
echo "PASS: test 3 (wl_fail_closed macmode=2 before mac=none + BSS-down fallback on primary & secondary)"

# ------------------------------------------------------------------------------
# TEST 4: Atomic ping-pong ebtables guard preserves populated INPUT/FORWARD hooks on rename failure + retry
# ------------------------------------------------------------------------------
EB_DIR="$TMP/eb_state"
mkdir -p "$EB_DIR"
: > "$EB_DIR/INPUT"
: > "$EB_DIR/FORWARD"
: > "$EB_DIR/gap_seen"

cat > "$TMP/bin/ebtables" <<'M_EB'
#!/bin/sh
ST="$EB_DIR"
[ "${1:-}" = "-t" ] && shift 2
has_active_guard() {
  _chain_file="$1"
  while IFS= read -r _line || [ -n "$_line" ]; do
    case "$_line" in
      "-j NORVI_VLAN_GUARD"*)
        _tgt="${_line#-j }"
        if [ -s "$ST/$_tgt" ] && grep -q -- "DROP" "$ST/$_tgt" 2>/dev/null; then
          return 0
        fi
        ;;
    esac
  done < "$_chain_file"
  return 1
}
check_nonempty() {
  if [ -f "$ST/armed" ]; then
    if ! has_active_guard "$ST/INPUT" || ! has_active_guard "$ST/FORWARD"; then
      echo "GAP_DETECTED: $*" >> "$ST/gap_seen"
    fi
  fi
}
case "$1" in
  -L)
    [ -f "$ST/$2" ] || exit 1
    cat "$ST/$2"
    exit 0 ;;
  -N)
    : > "$ST/$2"
    exit 0 ;;
  -F)
    [ -f "$ST/$2" ] && : > "$ST/$2"
    check_nonempty "after -F $2"
    exit 0 ;;
  -X)
    if grep -Fxq -- "-j $2" "$ST/INPUT" 2>/dev/null || grep -Fxq -- "-j $2" "$ST/FORWARD" 2>/dev/null; then
      echo "REF_DELETE_REJECTED: $2" >> "$ST/gap_seen"
      exit 1
    fi
    rm -f "$ST/$2"
    check_nonempty "after -X $2"
    exit 0 ;;
  -A)
    ch="$2"; shift 2
    echo "$*" >> "$ST/$ch"
    exit 0 ;;
  -I)
    ch="$2"; shift 3
    { echo "$*"; cat "$ST/$ch" 2>/dev/null; } > "$ST/$ch.tmp" && mv "$ST/$ch.tmp" "$ST/$ch"
    if has_active_guard "$ST/INPUT" && has_active_guard "$ST/FORWARD"; then
      : > "$ST/armed"
    fi
    exit 0 ;;
  -D)
    ch="$2"; shift 2
    pat="$*"
    grep -Fxq -- "$pat" "$ST/$ch" 2>/dev/null || exit 1
    awk -v p="$pat" '!done && $0==p {done=1; next} {print}' "$ST/$ch" > "$ST/$ch.tmp" && mv "$ST/$ch.tmp" "$ST/$ch"
    check_nonempty "after -D $ch $pat"
    exit 0 ;;
  -E)
    if [ -f "$ST/fail_rename_once" ]; then
      rm -f "$ST/fail_rename_once"
      exit 1
    fi
    [ -f "$ST/$2" ] || exit 1
    mv "$ST/$2" "$ST/$3"
    sed "s/-j $2$/-j $3/g" "$ST/INPUT" > "$ST/INPUT.tmp" && mv "$ST/INPUT.tmp" "$ST/INPUT"
    sed "s/-j $2$/-j $3/g" "$ST/FORWARD" > "$ST/FORWARD.tmp" && mv "$ST/FORWARD.tmp" "$ST/FORWARD"
    check_nonempty "after -E $2 $3"
    exit 0 ;;
esac
exit 0
M_EB
chmod +x "$TMP/bin/ebtables"
export EB_DIR

CONF="$TMP/eb_conf"
printf 'ENABLED=1\nGUEST_VAP|wl0|2|40|wpa23|1|0|ExampleWiFi|/data/norvi/keys/ge\n' > "$CONF"
mkdir -p "$TMP/eb_fn"
sed '/^case "\${1:-status}" in/,$d' "$SCRIPT" > "$TMP/eb_fn/lib.sh"
(
  . "$TMP/eb_fn/lib.sh"
  PATH="$TMP/bin:$PATH"
  GUARD_8021Q=1; UPLINK_IF=eth0; CONF="$TMP/eb_conf"; RUNDIR="$TMP/run"; LOGFILE="$TMP/run/t.log"
  ensure_ebtables_guard
) || { echo "FAIL: initial ensure_ebtables_guard failed" >&2; exit 1; }
: > "$EB_DIR/fail_rename_once"
if (
  . "$TMP/eb_fn/lib.sh"
  PATH="$TMP/bin:$PATH"
  GUARD_8021Q=1; UPLINK_IF=eth0; CONF="$TMP/eb_conf"; RUNDIR="$TMP/run"; LOGFILE="$TMP/run/t.log"
  ensure_ebtables_guard
); then
  echo "FAIL: ensure_ebtables_guard should fail when -E fails" >&2; exit 1
fi
grep -Fxq -- "-j NORVI_VLAN_GUARD_NEW" "$EB_DIR/INPUT" || { echo "FAIL: _NEW not hooked in INPUT" >&2; exit 1; }
grep -Fxq -- "-j NORVI_VLAN_GUARD_NEW" "$EB_DIR/FORWARD" || { echo "FAIL: _NEW not hooked in FORWARD" >&2; exit 1; }
(
  . "$TMP/eb_fn/lib.sh"
  PATH="$TMP/bin:$PATH"
  GUARD_8021Q=1; UPLINK_IF=eth0; CONF="$TMP/eb_conf"; RUNDIR="$TMP/run"; LOGFILE="$TMP/run/t.log"
  ensure_ebtables_guard
) || { echo "FAIL: recovery ensure_ebtables_guard failed" >&2; exit 1; }
[ ! -s "$EB_DIR/gap_seen" ] || { echo "FAIL: protection gap detected during recovery: $(cat "$EB_DIR/gap_seen")" >&2; exit 1; }
[ "$(wc -l < "$EB_DIR/INPUT" | tr -d ' ')" -eq 1 ] && grep -Fxq -- "-j NORVI_VLAN_GUARD" "$EB_DIR/INPUT" || { echo "FAIL: INPUT not single canonical jump: $(cat "$EB_DIR/INPUT")" >&2; exit 1; }
[ "$(wc -l < "$EB_DIR/FORWARD" | tr -d ' ')" -eq 1 ] && grep -Fxq -- "-j NORVI_VLAN_GUARD" "$EB_DIR/FORWARD" || { echo "FAIL: FORWARD not single canonical jump: $(cat "$EB_DIR/FORWARD")" >&2; exit 1; }
echo "PASS: test 4 (atomic ping-pong ebtables rename-failure recovery with zero INPUT/FORWARD gap)"

# ------------------------------------------------------------------------------
# TEST 5: direct-exec kernel flock(2) via norvi-flock (fd 9 inheritance across surviving
#         mutating descendants, 9>&- daemon isolation, -w timeout, O_NOFOLLOW), boot-lockdown
#         unsorted SHA, eviction verification, safe BSS recovery (incl. later admin radio disable),
#         and handoff-race / continuous empty-list protection (v1.0.9)
# ------------------------------------------------------------------------------
SCRIPT_DIR=$(cd "$(dirname "$SCRIPT")/.." && pwd)
CC_BIN=$(command -v cc || command -v gcc)
"$CC_BIN" -std=gnu11 -Wall -Wextra -Werror -O2 -o "$TMP/bin/norvi-flock" "$SCRIPT_DIR/src/norvi-flock.c"
"$TMP/bin/norvi-flock" --version | grep -q "^norvi-flock "
export NORVI_FLOCK_BIN="$TMP/bin/norvi-flock"

awk '/^PATH=/ {print "PATH=\"" ENVIRON["TMP_BIN"] ":" ENVIRON["PATH"] "\""; next} {print}' "$SCRIPT" > "$TMP/script_mock.sh"
SYS_MOCK="$TMP/sys_net"
mkdir -p "$SYS_MOCK/wl0" "$SYS_MOCK/wl1" "$SYS_MOCK/wl2"
export NORVI_SYS_NET_DIR="$SYS_MOCK"

# 5a: Unsorted + duplicate TRUSTED_MAC entries verify cleanly in boot-lockdown --once
cat > "$TMP/bl_unsorted.conf" <<'EOF_BL'
ENABLED=1
STEER_POLICY=default-guest
TRUSTED_MAC|02:00:00:00:cc:03
TRUSTED_MAC|02:00:00:00:aa:01
TRUSTED_MAC|02:00:00:00:bb:02
TRUSTED_MAC|02:00:00:00:AA:01
EOF_BL

rm -rf "$TMP/state/wl0" "$TMP/state/wl1" "$TMP/state/wl2" "$TMP/run"
mkdir -p "$TMP/run"
NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once
for r in wl0 wl1 wl2; do
  [ "$(cat "$TMP/state/$r/macmode")" = "2" ] || { echo "FAIL 5a: $r macmode != 2" >&2; exit 1; }
  [ "$(cat "$TMP/state/$r/pr")" = "1" ] || { echo "FAIL 5a: $r pr != 1" >&2; exit 1; }
  [ "$(cat "$TMP/state/$r/au")" = "1" ] || { echo "FAIL 5a: $r au != 1" >&2; exit 1; }
  [ "$(wc -l < "$TMP/state/$r/macs" | tr -d ' ')" -eq 3 ] || { echo "FAIL 5a: $r expected 3 deduped MACs" >&2; exit 1; }
done
if grep -q "ERR" "$TMP/run/vlan-ap.log"; then
  echo "FAIL 5a: unexpected ERR in boot-lockdown log: $(cat "$TMP/run/vlan-ap.log")" >&2; exit 1
fi

# 5b: Direct-exec kernel flock(2):
#   (i) contender blocked (rc=75) while worker holds lock, leaving ALL 3 radios untouched
#   (ii) SIGKILL of shell while foreground mutating descendant still alive MUST KEEP LOCK HELD
#        until descendant terminates (no unlocked surviving worker!)
#   (iii) background daemon closing fd 9 (9>&-, matching hostapd -B) does NOT retain lock
#   (iv) -w bounded wait returns 75 on timeout and 0 when released within timeout
#   (v) O_NOFOLLOW rejects symlink lockfile
rm -f "$TMP/state/wl0/trace" "$TMP/state/wl1/trace" "$TMP/state/wl2/trace" "$TMP/lock_ready" "$TMP/child.pid"
for r in wl0 wl1 wl2; do : > "$TMP/state/$r/macs"; done
"$NORVI_FLOCK_BIN" "$TMP/run/vlan-ap.lock" -- sh -c '
  sleep 30 &
  cpid=$!
  echo "$cpid" > "'"$TMP"'/child.pid"
  echo READY > "'"$TMP"'/lock_ready"
  wait "$cpid"
' &
WORKER_SH_PID=$!
w=0; while [ ! -f "$TMP/lock_ready" ] && [ "$w" -lt 50 ]; do sleep 0.1; w=$((w + 1)); done
[ -f "$TMP/lock_ready" ] || { echo "FAIL 5b: worker did not become ready" >&2; exit 1; }
DESC_PID=$(cat "$TMP/child.pid")

printf '02:00:00:00:aa:01\n' > "$TMP/one.mac"
one_sha=$(sha256sum "$TMP/one.mac" | awk '{print $1}')
set +e
"$NORVI_FLOCK_BIN" -n "$TMP/run/vlan-ap.lock" -- /bin/sh "$TMP/script_mock.sh" _boot_lockdown_pass "$TMP/one.mac" "$one_sha" 0
busy_rc=$?
set -e
[ "$busy_rc" -eq 75 ] || { echo "FAIL 5b(i): expected rc=75 while locked, got $busy_rc" >&2; exit 1; }
for r in wl0 wl1 wl2; do
  if [ -s "$TMP/state/$r/trace" ]; then
    echo "FAIL 5b(i): radio $r mutated while flock held!" >&2; exit 1
  fi
done

# (ii) SIGKILL the worker shell while its mutating descendant (DESC_PID) is still alive!
kill -9 "$WORKER_SH_PID" 2>/dev/null || true
wait "$WORKER_SH_PID" 2>/dev/null || true
kill -0 "$DESC_PID" 2>/dev/null || { echo "FAIL 5b(ii): descendant should still be alive" >&2; exit 1; }
set +e
"$NORVI_FLOCK_BIN" -n "$TMP/run/vlan-ap.lock" -- true
still_busy=$?
set -e
[ "$still_busy" -eq 75 ] || { kill -9 "$DESC_PID" 2>/dev/null || true; echo "FAIL 5b(ii): lock released while mutating descendant still alive (rc=$still_busy)!" >&2; exit 1; }

# Bounded -w 1 timeout while descendant holds lock must return 75
set +e
"$NORVI_FLOCK_BIN" -w 1 "$TMP/run/vlan-ap.lock" -- true
wait_to_rc=$?
set -e
[ "$wait_to_rc" -eq 75 ] || { kill -9 "$DESC_PID" 2>/dev/null || true; echo "FAIL 5b(iv): expected -w 1 timeout rc=75, got $wait_to_rc" >&2; exit 1; }

# Once descendant terminates, kernel MUST release flock (poll non-child PID exit deterministically)
kill -9 "$DESC_PID" 2>/dev/null || true
w=0; while kill -0 "$DESC_PID" 2>/dev/null && [ "$w" -lt 50 ]; do sleep 0.05; w=$((w + 1)); done
"$NORVI_FLOCK_BIN" -w 5 "$TMP/run/vlan-ap.lock" -- /bin/sh "$TMP/script_mock.sh" _boot_lockdown_pass "$TMP/one.mac" "$one_sha" 0
[ -s "$TMP/state/wl1/trace" ] || { echo "FAIL 5b(ii): lock not released after descendant exited" >&2; exit 1; }

# Bounded -w wait-then-succeed: acquire succeeds once short holder releases within timeout
rm -f "$TMP/short_ready"
"$NORVI_FLOCK_BIN" "$TMP/run/vlan-ap.lock" -- sh -c 'echo READY > "'"$TMP"'/short_ready"; sleep 0.5' &
SHORT_PID=$!
w=0; while [ ! -f "$TMP/short_ready" ] && [ "$w" -lt 50 ]; do sleep 0.05; w=$((w + 1)); done
"$NORVI_FLOCK_BIN" -w 5 "$TMP/run/vlan-ap.lock" -- true
wait "$SHORT_PID"

# (iii) Background daemon explicitly closing fd 9 (9>&-, as hostapd -B does) MUST NOT retain lock!
"$NORVI_FLOCK_BIN" "$TMP/run/vlan-ap.lock" -- sh -c 'sleep 30 </dev/null >/dev/null 2>&1 9>&- & echo $! > "'"$TMP"'/bg_daemon.pid"'
BG_PID=$(cat "$TMP/bg_daemon.pid")
kill -0 "$BG_PID" 2>/dev/null || { echo "FAIL 5b(iii): test daemon not alive" >&2; exit 1; }
"$NORVI_FLOCK_BIN" -n "$TMP/run/vlan-ap.lock" -- true || { kill -9 "$BG_PID" 2>/dev/null || true; echo "FAIL 5b(iii): daemon with 9>&- retained lock!" >&2; exit 1; }
kill -9 "$BG_PID" 2>/dev/null || true
wait "$BG_PID" 2>/dev/null || true

# (v) O_NOFOLLOW: symlink lockfile MUST be rejected
ln -s "$TMP/one.mac" "$TMP/run/symlink.lock"
if "$NORVI_FLOCK_BIN" -n "$TMP/run/symlink.lock" -- true 2>/dev/null; then
  echo "FAIL 5b(v): norvi-flock followed symlink lockfile!" >&2; exit 1
fi

# 5c: Enforcement & eviction failures return nonzero; fail-closed recovery honors initial
#     disabled state, LATER administrative radio disablement (wl radio != 0x0000), and reset gate.
rm -f "$TMP/state/wl0/trace" "$TMP/state/wl1/trace" "$TMP/state/wl2/trace" "$TMP/run"/fail_closed_*
for r in wl0 wl1 wl2; do echo "0x0000" > "$TMP/state/$r/radio"; done
echo "0" > "$TMP/state/wl1/macmode"
echo "up" > "$TMP/state/wl1/bss"
echo "0" > "$TMP/state/wl2/macmode"
echo "down" > "$TMP/state/wl2/bss"
if MOCK_FAIL_MACMODE=1 \
  NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once; then
  echo "FAIL 5c: boot-lockdown --once must return nonzero when enforcement fails" >&2; exit 1
fi
[ -f "$TMP/run/fail_closed_wl1" ] || { echo "FAIL 5c: fail_closed_wl1 marker missing" >&2; exit 1; }
[ "$(cat "$TMP/state/wl1/bss")" = "down" ] || { echo "FAIL 5c: wl1 not forced down" >&2; exit 1; }
[ ! -f "$TMP/run/fail_closed_wl2" ] || { echo "FAIL 5c: already-disabled wl2 marked fail_closed" >&2; exit 1; }

# Recovery restores wl1 only; disabled wl2 stays down
NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once
[ ! -f "$TMP/run/fail_closed_wl1" ] || { echo "FAIL 5c: fail_closed_wl1 not cleared" >&2; exit 1; }
[ "$(cat "$TMP/state/wl1/bss")" = "up" ] || { echo "FAIL 5c: wl1 not restored up" >&2; exit 1; }
[ "$(cat "$TMP/state/wl2/bss")" = "down" ] || { echo "FAIL 5c: disabled wl2 raised" >&2; exit 1; }

# Later administrative disablement (wl radio = 0x0001) while fail_closed_wl1 exists MUST NOT raise wl1!
echo "down" > "$TMP/state/wl1/bss"
echo "0x0001" > "$TMP/state/wl1/radio"
: > "$TMP/run/fail_closed_wl1"
NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once
[ ! -f "$TMP/run/fail_closed_wl1" ] || { echo "FAIL 5c: fail_closed_wl1 not cleared for admin-disabled radio" >&2; exit 1; }
[ "$(cat "$TMP/state/wl1/bss")" = "down" ] || { echo "FAIL 5c: later admin-disabled wl1 was brought up!" >&2; exit 1; }
echo "0x0000" > "$TMP/state/wl1/radio"
echo "up" > "$TMP/state/wl1/bss"

# Failed or garbage wl radio query MUST retain fail_closed marker, leave BSS down, and return nonzero!
echo "down" > "$TMP/state/wl1/bss"
: > "$TMP/run/fail_closed_wl1"
if MOCK_FAIL_RADIO=1 \
  NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once; then
  echo "FAIL 5c: failed wl radio must return nonzero" >&2; exit 1
fi
[ -f "$TMP/run/fail_closed_wl1" ] || { echo "FAIL 5c: failed wl radio cleared marker!" >&2; exit 1; }
[ "$(cat "$TMP/state/wl1/bss")" = "down" ] || { echo "FAIL 5c: failed wl radio brought wl1 up!" >&2; exit 1; }
echo "ERR_GARBAGE" > "$TMP/state/wl1/radio"
if NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once; then
  echo "FAIL 5c: garbage wl radio must return nonzero" >&2; exit 1
fi
[ -f "$TMP/run/fail_closed_wl1" ] || { echo "FAIL 5c: garbage wl radio cleared marker!" >&2; exit 1; }
[ "$(cat "$TMP/state/wl1/bss")" = "down" ] || { echo "FAIL 5c: garbage wl radio brought wl1 up!" >&2; exit 1; }
echo "0x0000" > "$TMP/state/wl1/radio"
NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once
[ "$(cat "$TMP/state/wl1/bss")" = "up" ] || { echo "FAIL 5c: wl1 not restored once wl radio=0x0000" >&2; exit 1; }

# Eviction failure modes: (a) initial assoclist fail, (b) deauth rc=1, (c) deauth rc=0 sticky station, (d) post-deauth assoclist fail
echo "up" > "$TMP/state/wl0/bss"
if MOCK_FAIL_ASSOC=1 \
  NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once; then
  echo "FAIL 5c(a): initial assoclist failure must return nonzero" >&2; exit 1
fi
[ "$(cat "$TMP/state/wl0/bss")" = "down" ] || { echo "FAIL 5c(a): wl0 not forced down on assoclist failure" >&2; exit 1; }
echo "up" > "$TMP/state/wl0/bss"; rm -f "$TMP/run/fail_closed_wl0" "$TMP/state/wl0/evicted"

echo "assoclist de:ad:be:ef:00:99" > "$TMP/state/wl0/assoc"
if MOCK_FAIL_DEAUTH=1 \
  NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once; then
  echo "FAIL 5c(b): failed deauth must return nonzero" >&2; exit 1
fi
[ "$(cat "$TMP/state/wl0/bss")" = "down" ] || { echo "FAIL 5c(b): wl0 not forced down on deauth failure" >&2; exit 1; }
echo "up" > "$TMP/state/wl0/bss"; rm -f "$TMP/run/fail_closed_wl0" "$TMP/state/wl0/evicted"

if MOCK_STICKY_ASSOC=1 \
  NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once; then
  echo "FAIL 5c(c): sticky station after rc=0 deauth must return nonzero" >&2; exit 1
fi
[ "$(cat "$TMP/state/wl0/bss")" = "down" ] || { echo "FAIL 5c(c): wl0 not forced down on sticky station" >&2; exit 1; }
echo "up" > "$TMP/state/wl0/bss"; rm -f "$TMP/run/fail_closed_wl0" "$TMP/state/wl0/evicted"

if MOCK_FAIL_ASSOC_AFTER_DEAUTH=1 \
  NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once; then
  echo "FAIL 5c(d): post-deauth assoclist failure must return nonzero" >&2; exit 1
fi
[ "$(cat "$TMP/state/wl0/bss")" = "down" ] || { echo "FAIL 5c(d): wl0 not forced down on post-deauth assoclist failure" >&2; exit 1; }

: > "$TMP/state/wl0/assoc"
NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once
[ "$(cat "$TMP/state/wl0/bss")" = "up" ] || { echo "FAIL 5c: wl0 not restored after eviction cleared" >&2; exit 1; }

# reset_primary_steer_filters gate: refuses to restore fail_closed_wl1 if macmode=0 fails
echo "2" > "$TMP/state/wl1/macmode"
echo "down" > "$TMP/state/wl1/bss"
: > "$TMP/run/fail_closed_wl1"
sh -eu -c '
  . "'"$TMP"'/lib.sh"
  SYS_NET_DIR="'"$SYS_MOCK"'"
  RUNDIR="'"$TMP"'/run"
  MOCK_FAIL_MACMODE=1 reset_primary_steer_filters
'
[ "$(cat "$TMP/state/wl1/bss")" = "down" ] || { echo "FAIL 5c: reset_primary_steer_filters restored wl1 despite failed macmode=0!" >&2; exit 1; }
sh -eu -c '
  . "'"$TMP"'/lib.sh"
  SYS_NET_DIR="'"$SYS_MOCK"'"
  RUNDIR="'"$TMP"'/run"
  reset_primary_steer_filters
'
[ "$(cat "$TMP/state/wl1/bss")" = "up" ] || { echo "FAIL 5c: reset_primary_steer_filters did not restore wl1 after verified macmode=0" >&2; exit 1; }

# 5d: Handoff race safety (boot-lockdown starting after boot_synced exists must NOT delete it
#     or force radios down) + empty TRUSTED_MAC continuous guard against late S95 radio creation
date +%s > "$TMP/run/boot_synced"
rm -f "$TMP/run/boot_lockdown.pid"
echo "up" > "$TMP/state/wl0/bss"
NORVI_VLAN_CONF="$TMP/bl_unsorted.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" NORVI_BOOT_LOCKDOWN_MAX_WAIT=2 \
  sh "$TMP/script_mock.sh" boot-lockdown
[ -f "$TMP/run/boot_synced" ] || { echo "FAIL 5d: boot-lockdown deleted existing boot_synced!" >&2; exit 1; }
[ "$(cat "$TMP/state/wl0/bss")" = "up" ] || { echo "FAIL 5d: boot-lockdown downed wl0 despite existing boot_synced!" >&2; exit 1; }

cat > "$TMP/bl_empty.conf" <<'EOF_BLE'
ENABLED=1
STEER_POLICY=default-guest
EOF_BLE
rm -rf "$SYS_MOCK/wl1" "$TMP/run"/fail_closed_* "$TMP/run/boot_synced" "$TMP/run/boot_lockdown.pid"
echo "up" > "$TMP/state/wl0/bss"
if NORVI_VLAN_CONF="$TMP/bl_empty.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" \
  sh "$TMP/script_mock.sh" boot-lockdown --once; then
  echo "FAIL 5d: empty TRUSTED_MAC --once should fail closed (rc=1)" >&2; exit 1
fi
[ "$(cat "$TMP/state/wl0/bss")" = "down" ] || { echo "FAIL 5d: wl0 not forced down on empty TRUSTED_MAC" >&2; exit 1; }

NORVI_VLAN_CONF="$TMP/bl_empty.conf" NORVI_VLAN_RUNDIR="$TMP/run" NORVI_SYS_NET_DIR="$SYS_MOCK" NORVI_BOOT_LOCKDOWN_MAX_WAIT=10 \
  sh "$TMP/script_mock.sh" boot-lockdown &
BL_BG_PID=$!
sleep 1
mkdir -p "$SYS_MOCK/wl1"
echo "up" > "$TMP/state/wl1/bss"
w=0; while [ "$(cat "$TMP/state/wl1/bss" 2>/dev/null)" != "down" ] && [ "$w" -lt 40 ]; do sleep 0.2; w=$((w + 1)); done
[ "$(cat "$TMP/state/wl1/bss")" = "down" ] || { kill "$BL_BG_PID" 2>/dev/null || true; echo "FAIL 5d: late-created wl1 NOT forced down by continuous empty-list monitor" >&2; exit 1; }
date +%s > "$TMP/run/boot_synced"
wait "$BL_BG_PID" || true
echo "PASS: test 5 (direct-exec flock(2) descendant survival/9>&- daemon isolation/-w/O_NOFOLLOW, eviction verify, safe BSS recovery & handoff/empty-list guards)"


# ------------------------------------------------------------------------------
# TEST 6: ensure_vlan_input_guard (INPUT-only, never FORWARD) +
#                        ensure_l3_isolation (ip_forward=0, iptables/ip6tables)
# ------------------------------------------------------------------------------
EB6="$TMP/eb6_state"
IPT6="$TMP/ipt6_state"
PSYS6="$TMP/procsys6"
mkdir -p "$EB6" "$IPT6/v4" "$IPT6/v6" "$PSYS6/net/ipv4" "$PSYS6/net/ipv6/conf/all"
: > "$EB6/INPUT"; : > "$EB6/FORWARD"; : > "$EB6/gap_seen"
: > "$IPT6/v4/INPUT"; : > "$IPT6/v4/FORWARD"
: > "$IPT6/v6/INPUT"; : > "$IPT6/v6/FORWARD"
echo "1" > "$PSYS6/net/ipv4/ip_forward"
echo "1" > "$PSYS6/net/ipv6/conf/all/forwarding"

cat > "$TMP/bin/sysctl" <<'M_SYSCTL'
#!/bin/sh
[ "$1" = "-w" ] && shift
kv="$1"
k="${kv%%=*}"
v="${kv#*=}"
if [ "${MOCK_FAIL_SYSCTL:-0}" = "1" ] && [ "$k" = "net.ipv4.ip_forward" ]; then
  exit 1
fi
rel=$(printf '%s' "$k" | tr '.' '/')
if [ -n "${NORVI_PROC_SYS_DIR:-}" ] && [ -d "$(dirname "$NORVI_PROC_SYS_DIR/$rel")" ]; then
  printf '%s
' "$v" > "$NORVI_PROC_SYS_DIR/$rel"
fi
exit 0
M_SYSCTL

cat > "$TMP/bin/fc" <<'M_FC'
#!/bin/sh
echo "fc $*" >> "$MOCK_STATE/fc.trace"
exit 0
M_FC

cat > "$TMP/bin/iptables" <<'M_IPT'
#!/bin/sh
ST="${IPT_MOCK_DIR:?}"
case "$1" in
  -L|-S)
    [ -f "$ST/$2" ] || exit 1
    cat "$ST/$2"
    exit 0 ;;
  -N) : > "$ST/$2"; exit 0 ;;
  -F) [ -f "$ST/$2" ] && : > "$ST/$2"; exit 0 ;;
  -X) rm -f "$ST/$2"; exit 0 ;;
  -A) ch="$2"; shift 2; echo "$*" >> "$ST/$ch"; exit 0 ;;
  -I) ch="$2"; shift 3; { echo "$*"; cat "$ST/$ch" 2>/dev/null; } > "$ST/$ch.tmp" && mv "$ST/$ch.tmp" "$ST/$ch"; exit 0 ;;
  -D)
    ch="$2"; shift 2; pat="$*"
    grep -Fxq -- "$pat" "$ST/$ch" 2>/dev/null || exit 1
    awk -v p="$pat" '!done && $0==p {done=1; next} {print}' "$ST/$ch" > "$ST/$ch.tmp" && mv "$ST/$ch.tmp" "$ST/$ch"
    exit 0 ;;
  -E)
    [ -f "$ST/$2" ] || exit 1
    mv "$ST/$2" "$ST/$3"
    sed "s/-j $2$/-j $3/g" "$ST/INPUT" > "$ST/INPUT.tmp" && mv "$ST/INPUT.tmp" "$ST/INPUT"
    sed "s/-j $2$/-j $3/g" "$ST/FORWARD" > "$ST/FORWARD.tmp" && mv "$ST/FORWARD.tmp" "$ST/FORWARD"
    exit 0 ;;
esac
exit 0
M_IPT

cat > "$TMP/bin/ip6tables" <<'M_IP6T'
#!/bin/sh
IPT_MOCK_DIR="${IPT6_MOCK_DIR:?}" exec "$TMP_BIN/iptables" "$@"
M_IP6T
chmod +x "$TMP/bin/sysctl" "$TMP/bin/fc" "$TMP/bin/iptables" "$TMP/bin/ip6tables"

cat > "$TMP/f01.conf" <<'EOF_F01'
ENABLED=1
UPLINK_IF=eth0
GUARD_8021Q=1
VLAN|30
VLAN|40
STEER_VAP|wl0|1|30|wpa23|1|0|ExampleWiFi|/data/norvi/keys/ge
GUEST_VAP|wl1|2|40|wpa23|1|0|ExampleWiFi|/data/norvi/keys/ge
LANPORT|eth4.0|30
EOF_F01

# 6a: ensure_vlan_input_guard hooks ONLY INPUT (never FORWARD) and drops wl0.1, wl1.2, eth0.30, eth0.40, eth4.0
(
  export EB_DIR="$EB6"
  . "$TMP/eb_fn/lib.sh"
  PATH="$TMP/bin:$PATH"
  UPLINK_IF=eth0; CONF="$TMP/f01.conf"; RUNDIR="$TMP/run"; LOGFILE="$TMP/run/f01.log"
  ensure_vlan_input_guard
) || { echo "FAIL 6a: ensure_vlan_input_guard failed" >&2; exit 1; }
grep -Fxq -- "-j NORVI_VLAN_INPUT_GUARD" "$EB6/INPUT" || { echo "FAIL 6a: NORVI_VLAN_INPUT_GUARD missing from INPUT" >&2; exit 1; }
if grep -q "NORVI_VLAN_INPUT_GUARD" "$EB6/FORWARD"; then
  echo "FAIL 6a: NORVI_VLAN_INPUT_GUARD MUST NEVER be hooked in FORWARD!" >&2; exit 1
fi
for etype in 0x888e 0x886c 0x890d; do
  grep -Fxq -- "-i wl+ -p $etype -j RETURN" "$EB6/NORVI_VLAN_INPUT_GUARD" || { echo "FAIL 6a: missing -i wl+ -p $etype -j RETURN" >&2; exit 1; }
done
head -n 3 "$EB6/NORVI_VLAN_INPUT_GUARD" | grep -q -- "-p 0x888e -j RETURN" || { echo "FAIL 6a: EAPOL RETURN must precede VAP DROPs" >&2; exit 1; }
for iface in wl0.1 wl1.2 eth0.30 eth0.40 eth4.0; do
  grep -Fxq -- "-i $iface -j DROP" "$EB6/NORVI_VLAN_INPUT_GUARD" || { echo "FAIL 6a: missing -i $iface -j DROP" >&2; exit 1; }
done
if grep -qE -- "-i (eth0|wl0|wl1|wl2|br0) -j DROP" "$EB6/NORVI_VLAN_INPUT_GUARD"; then
  echo "FAIL 6a: management/primary interface erroneously added to NORVI_VLAN_INPUT_GUARD!" >&2; exit 1
fi

# 6b: ensure_l3_isolation fails closed when ip_forward cannot be disabled
if (
  export NORVI_PROC_SYS_DIR="$PSYS6" MOCK_FAIL_SYSCTL=1 IPT_MOCK_DIR="$IPT6/v4" IPT6_MOCK_DIR="$IPT6/v6"
  . "$TMP/eb_fn/lib.sh"
  PATH="$TMP/bin:$PATH"
  PROC_SYS_DIR="$PSYS6"; CONF="$TMP/f01.conf"; RUNDIR="$TMP/run"; LOGFILE="$TMP/run/f01.log"
  ensure_l3_isolation
); then
  echo "FAIL 6b: ensure_l3_isolation MUST fail when ip_forward stays 1" >&2; exit 1
fi

# 6c: ensure_l3_isolation succeeds, zeroes ip_forward & ipv6.forwarding, installs L3_IN and L3_FWD (with same-bridge RETURN!)
(
  export NORVI_PROC_SYS_DIR="$PSYS6" IPT_MOCK_DIR="$IPT6/v4" IPT6_MOCK_DIR="$IPT6/v6"
  . "$TMP/eb_fn/lib.sh"
  PATH="$TMP/bin:$PATH"
  PROC_SYS_DIR="$PSYS6"; CONF="$TMP/f01.conf"; RUNDIR="$TMP/run"; LOGFILE="$TMP/run/f01.log"
  ensure_l3_isolation
) || { echo "FAIL 6c: ensure_l3_isolation failed" >&2; exit 1; }
[ "$(cat "$PSYS6/net/ipv4/ip_forward")" = "0" ] || { echo "FAIL 6c: ip_forward != 0" >&2; exit 1; }
[ "$(cat "$PSYS6/net/ipv6/conf/all/forwarding")" = "0" ] || { echo "FAIL 6c: ipv6.forwarding != 0" >&2; exit 1; }
for fam in v4 v6; do
  grep -Fxq -- "-j NORVI_VLAN_L3_IN" "$IPT6/$fam/INPUT" || { echo "FAIL 6c: $fam missing L3_IN hook" >&2; exit 1; }
  grep -Fxq -- "-j NORVI_VLAN_L3_FWD" "$IPT6/$fam/FORWARD" || { echo "FAIL 6c: $fam missing L3_FWD hook" >&2; exit 1; }
  for vid in 30 40; do
    grep -Fxq -- "-i br${vid} -j DROP" "$IPT6/$fam/NORVI_VLAN_L3_IN" || { echo "FAIL 6c: $fam missing -i br${vid} DROP" >&2; exit 1; }
    grep -Fxq -- "-i br${vid} -o br${vid} -j RETURN" "$IPT6/$fam/NORVI_VLAN_L3_FWD" || { echo "FAIL 6c: $fam missing same-bridge RETURN for br${vid}" >&2; exit 1; }
    grep -Fxq -- "-i br${vid} -j DROP" "$IPT6/$fam/NORVI_VLAN_L3_FWD" || { echo "FAIL 6c: $fam missing -i br${vid} FWD DROP" >&2; exit 1; }
    grep -Fxq -- "-o br${vid} -j DROP" "$IPT6/$fam/NORVI_VLAN_L3_FWD" || { echo "FAIL 6c: $fam missing -o br${vid} FWD DROP" >&2; exit 1; }
  done
done
echo "PASS: test 6 (F-01 L2 INPUT-only guard + L3 ip_forward=0 + iptables/ip6tables cross-bridge guard)"

# ------------------------------------------------------------------------------
# TEST 7: sync_steer_filters under default-guest with empty
#                        steer_trusted.mac MUST fail closed, never open primary!
# ------------------------------------------------------------------------------
rm -rf "$TMP/state/wl0" "$TMP/state/wl1" "$TMP/state/wl2" "$TMP/run7"
mkdir -p "$TMP/run7" "$TMP/sys7/wl0" "$TMP/sys7/wl1" "$TMP/sys7/wl2" "$TMP/state/wl0"
: > "$TMP/run7/steer_trusted.mac"
echo "assoclist de:ad:be:ef:00:42" > "$TMP/state/wl0/assoc"
set +e
(
  . "$TMP/eb_fn/lib.sh"
  PATH="$TMP/bin:$PATH"
  STEER_POLICY="default-guest"
  SYS_NET_DIR="$TMP/sys7"
  RUNDIR="$TMP/run7"
  LOGFILE="$TMP/run7/t7.log"
  sync_steer_filters
)
t7_rc=$?
set -e
[ "$t7_rc" -ne 0 ] || { echo "FAIL 7: sync_steer_filters MUST return nonzero on empty default-guest allowlist" >&2; exit 1; }
for r in wl0 wl1 wl2; do
  [ "$(cat "$TMP/state/$r/macmode" 2>/dev/null)" = "2" ] || { echo "FAIL 7: $r macmode != 2 (fail-open regression!)" >&2; exit 1; }
  [ "$(wc -l < "$TMP/state/$r/macs" 2>/dev/null | tr -d ' ')" -eq 0 ] || { echo "FAIL 7: $r allowlist not empty" >&2; exit 1; }
done
grep -qi "de:ad:be:ef:00:42" "$TMP/state/wl0/evicted" || { echo "FAIL 7: station on primary wl0 was not evicted" >&2; exit 1; }
echo "PASS: test 7 (F-10 default-guest empty allowlist fails closed on primary radios)"

# ------------------------------------------------------------------------------
# TEST 8: norvi-ap-ctl-ssh --role=ops rejects --persist,
#        ops clear/unblock leaves persistent files untouched, ratelimit-reconcile
#        preserves runtime overrides & detects tc failures, cmd_health verifies F-01
# ------------------------------------------------------------------------------
CTL_SCRIPT="$SCRIPT_DIR/overlay/norvi-ap-ctl"
SSH_SCRIPT="$SCRIPT_DIR/overlay/norvi-ap-ctl-ssh"

# 8a: norvi-ap-ctl-ssh --role=ops rejects --persist on all runtime commands
for pcmd in "led off --persist" "block aa:bb:cc:dd:ee:01 --persist" "ratelimit-vap wl1.2 50000 50000 --persist" "ratelimit-client aa:bb:cc:dd:ee:01 10000 10000 --persist"; do
  set +e
  pout=$(SSH_ORIGINAL_COMMAND="$pcmd" sh "$SSH_SCRIPT" --role=ops 2>&1)
  prc=$?
  set -e
  if [ "$prc" -ne 126 ] || ! printf '%s' "$pout" | grep -q -- "--persist not allowed for ops role"; then
    echo "FAIL 8a: ops role failed to reject --persist for '$pcmd' (rc=$prc out=$pout)" >&2; exit 1
  fi
done

# Mock tc for norvi-ap-ctl tests
TC_DIR="$TMP/tc_state"
mkdir -p "$TC_DIR"
cat > "$TMP/bin/tc" <<'M_TC'
#!/bin/sh
ST="${TC_MOCK_DIR:?}"
[ "${MOCK_FAIL_TC:-0}" = "1" ] && exit 1
case "$1:$2" in
  qdisc:add)
    dev="$4"
    case "$*" in
      *" htb "*) echo "qdisc htb 1: root" >> "$ST/${dev}.qdisc" ;;
      *" ingress"*) echo "qdisc ingress ffff:" >> "$ST/${dev}.qdisc" ;;
    esac
    exit 0 ;;
  qdisc:del)
    dev="$4"
    rm -f "$ST/${dev}.qdisc"
    exit 0 ;;
  qdisc:show)
    dev="$4"
    cat "$ST/${dev}.qdisc" 2>/dev/null || true
    exit 0 ;;
  filter:add)
    dev="$4"
    echo "$*" >> "$ST/${dev}.filters"
    exit 0 ;;
esac
exit 0
M_TC
chmod +x "$TMP/bin/tc"

# Wrap norvi-ap-ctl with test PATH so mock tc/ebtables/iptables/fc are first
awk '/^PATH=/ {print "PATH=\"" ENVIRON["TMP_BIN"] ":" ENVIRON["PATH"] "\""; next} {print}' "$CTL_SCRIPT" > "$TMP/ctl_mock.sh"
chmod +x "$TMP/ctl_mock.sh"

DATA8="$TMP/data8"; RL8="$TMP/rl8"; CTL8="$TMP/ctl8"; SYS8="$TMP/sys8"; EB8="$TMP/eb8"
mkdir -p "$DATA8" "$RL8" "$CTL8" "$SYS8/wl1.2" "$EB8"
: > "$EB8/INPUT"; : > "$EB8/FORWARD"
printf 'VAP|wl1.2|50000|50000
' > "$DATA8/ratelimits.conf"
printf 'aa:bb:cc:dd:ee:99
' > "$DATA8/blocklist.txt"

# 8b: ratelimit-reconcile seeds on first boot, then preserves runtime override on subsequent calls
out1=$(NORVI_DATA_DIR="$DATA8" NORVI_RL_DIR="$RL8" NORVI_CTL_DIR="$CTL8" NORVI_SYS_NET_DIR="$SYS8"   NORVI_FLOCK_BIN="$NORVI_FLOCK_BIN" EB_DIR="$EB8" TC_MOCK_DIR="$TC_DIR"   sh "$TMP/ctl_mock.sh" ratelimit-reconcile)
printf '%s' "$out1" | grep -q '"ok":true' || { echo "FAIL 8b: first ratelimit-reconcile failed: $out1" >&2; exit 1; }
printf '%s' "$out1" | grep -q '"seeded":true' || { echo "FAIL 8b: expected seeded:true on boot: $out1" >&2; exit 1; }
grep -qx 'VAP|wl1.2|50000|50000' "$RL8/rules.db" || { echo "FAIL 8b: rules.db not seeded" >&2; exit 1; }

# Runtime override (no --persist) to 25000/25000, then reconcile MUST preserve 25000 (NOT revert to 50000!)
NORVI_DATA_DIR="$DATA8" NORVI_RL_DIR="$RL8" NORVI_CTL_DIR="$CTL8" NORVI_SYS_NET_DIR="$SYS8"   NORVI_FLOCK_BIN="$NORVI_FLOCK_BIN" EB_DIR="$EB8" TC_MOCK_DIR="$TC_DIR"   sh "$TMP/ctl_mock.sh" ratelimit-vap wl1.2 25000 25000 | grep -q '"ok":true'
out2=$(NORVI_DATA_DIR="$DATA8" NORVI_RL_DIR="$RL8" NORVI_CTL_DIR="$CTL8" NORVI_SYS_NET_DIR="$SYS8"   NORVI_FLOCK_BIN="$NORVI_FLOCK_BIN" EB_DIR="$EB8" TC_MOCK_DIR="$TC_DIR"   sh "$TMP/ctl_mock.sh" ratelimit-reconcile)
printf '%s' "$out2" | grep -q '"seeded":false' || { echo "FAIL 8b: expected seeded:false on re-reconcile: $out2" >&2; exit 1; }
grep -qx 'VAP|wl1.2|25000|25000' "$RL8/rules.db" || { echo "FAIL 8b: ratelimit-reconcile clobbered runtime override!" >&2; exit 1; }

# 8c: tc failure MUST return nonzero and ok:false
if MOCK_FAIL_TC=1 NORVI_DATA_DIR="$DATA8" NORVI_RL_DIR="$RL8" NORVI_CTL_DIR="$CTL8" NORVI_SYS_NET_DIR="$SYS8"   NORVI_FLOCK_BIN="$NORVI_FLOCK_BIN" EB_DIR="$EB8" TC_MOCK_DIR="$TC_DIR"   sh "$TMP/ctl_mock.sh" ratelimit-reconcile >/dev/null 2>&1; then
  echo "FAIL 8c: ratelimit-reconcile reported ok=true despite tc failure!" >&2; exit 1
fi

# 8d: NORVI_SSH_ROLE=ops clear/unblock is runtime-only (NEVER edits /data/norvi/ratelimits.conf or blocklist.txt)
out_ops_rl=$(NORVI_SSH_ROLE=ops NORVI_DATA_DIR="$DATA8" NORVI_RL_DIR="$RL8" NORVI_CTL_DIR="$CTL8" NORVI_SYS_NET_DIR="$SYS8"   NORVI_FLOCK_BIN="$NORVI_FLOCK_BIN" EB_DIR="$EB8" TC_MOCK_DIR="$TC_DIR"   sh "$TMP/ctl_mock.sh" ratelimit-vap-clear wl1.2)
printf '%s' "$out_ops_rl" | grep -q '"persisted_modified":false' || { echo "FAIL 8d: ops ratelimit-vap-clear modified persistent file: $out_ops_rl" >&2; exit 1; }
grep -qx 'VAP|wl1.2|50000|50000' "$DATA8/ratelimits.conf" || { echo "FAIL 8d: ops clear wiped persistent ratelimits.conf!" >&2; exit 1; }

out_ops_ub=$(NORVI_SSH_ROLE=ops NORVI_DATA_DIR="$DATA8" NORVI_RL_DIR="$RL8" NORVI_CTL_DIR="$CTL8" NORVI_SYS_NET_DIR="$SYS8"   NORVI_FLOCK_BIN="$NORVI_FLOCK_BIN" EB_DIR="$EB8" TC_MOCK_DIR="$TC_DIR"   sh "$TMP/ctl_mock.sh" unblock aa:bb:cc:dd:ee:99)
printf '%s' "$out_ops_ub" | grep -q '"persisted_modified":false' || { echo "FAIL 8d: ops unblock modified persistent file: $out_ops_ub" >&2; exit 1; }
grep -qx 'aa:bb:cc:dd:ee:99' "$DATA8/blocklist.txt" || { echo "FAIL 8d: ops unblock wiped persistent blocklist.txt!" >&2; exit 1; }

# 8e: cmd_health detects l3_isolation_guard accurately (true when all invariants hold, false when ip_forward=1)
echo "-j NORVI_VLAN_GUARD" >> "$EB6/INPUT"
echo "-j NORVI_VLAN_GUARD" >> "$EB6/FORWARD"
echo "-i wl+ -p 802_1Q -j DROP" > "$EB6/NORVI_VLAN_GUARD"
h_ok=$(NORVI_DATA_DIR="$DATA8" NORVI_VLAN_CONF="$TMP/f01.conf" NORVI_PROC_SYS_DIR="$PSYS6"   EB_DIR="$EB6" IPT_MOCK_DIR="$IPT6/v4" IPT6_MOCK_DIR="$IPT6/v6"   sh "$TMP/ctl_mock.sh" health)
printf '%s' "$h_ok" | grep -q '"l3_isolation_guard":true' || { echo "FAIL 8e: expected l3_isolation_guard:true, got: $h_ok" >&2; exit 1; }
echo "1" > "$PSYS6/net/ipv4/ip_forward"
h_bad=$(NORVI_DATA_DIR="$DATA8" NORVI_VLAN_CONF="$TMP/f01.conf" NORVI_PROC_SYS_DIR="$PSYS6"   EB_DIR="$EB6" IPT_MOCK_DIR="$IPT6/v4" IPT6_MOCK_DIR="$IPT6/v6"   sh "$TMP/ctl_mock.sh" health)
printf '%s' "$h_bad" | grep -q '"l3_isolation_guard":false' || { echo "FAIL 8e: expected l3_isolation_guard:false when ip_forward=1, got: $h_bad" >&2; exit 1; }
printf '%s' "$h_bad" | grep -q '"ok":false' || { echo "FAIL 8e: expected ok:false when l3_isolation_guard=false, got: $h_bad" >&2; exit 1; }

# 8f: Record-scoped tc filter verifiers reject cross-record VAP police bleed and swapped CLIENT classids
sh -eu -c '
  . "'"$TMP"'/eb_fn/lib.sh"
  # Negative A: pref 50 u32 has NO police, while pref 10 flower HAS police -> MUST FAIL
  bad_vap_up="filter protocol all pref 10 flower chain 0
  src_mac aa:bb:cc:dd:ee:01
  action order 1: police 0x1 rate 10000Kbit burst 64Kb
filter protocol all pref 50 u32 chain 0
  match 00000000/00000000 at 0"
  if tc_filter_has_vap_uplink "$bad_vap_up"; then
    echo "FAIL 8f(A): accepted VAP uplink without police in pref 50 record!" >&2; exit 1
  fi
  good_vap_up="filter protocol all pref 50 u32 chain 0
  match 00000000/00000000 at 0
  action order 1: police 0x2 rate 50000Kbit burst 128Kb"
  tc_filter_has_vap_uplink "$good_vap_up" || { echo "FAIL 8f(A): rejected valid VAP uplink!" >&2; exit 1; }
  narrow_vap_up="filter protocol all pref 50 u32 chain 0
  match 0a000001/ffffffff at 12
  action order 1: police 0x3 rate 50000Kbit burst 128Kb"
  if tc_filter_has_vap_uplink "$narrow_vap_up"; then
    echo "FAIL 8f(A): accepted narrow u32 VAP uplink selector!" >&2; exit 1
  fi

  # Negative B: swapped client classids (client A -> 1:11, client B -> 1:10) -> MUST FAIL
  swapped_dn="filter protocol all pref 10 flower chain 0 handle 0x1 classid 1:11
  dst_mac aa:bb:cc:dd:ee:01
filter protocol all pref 10 flower chain 0 handle 0x2 classid 1:10
  dst_mac aa:bb:cc:dd:ee:02"
  if tc_filter_has_client_down "$swapped_dn" "aa:bb:cc:dd:ee:01" "1:10"; then
    echo "FAIL 8f(B): accepted swapped client downlink classid!" >&2; exit 1
  fi
  tc_filter_has_client_down "$swapped_dn" "aa:bb:cc:dd:ee:01" "1:11" || { echo "FAIL 8f(B): rejected matching client downlink!" >&2; exit 1; }
  # Client uplink without drop/continue MUST fail (would bypass prio 50 VAP aggregate policer!)
  if tc_filter_has_client_up "$bad_vap_up" "aa:bb:cc:dd:ee:01"; then
    echo "FAIL 8f(C): accepted client uplink without drop/continue!" >&2; exit 1
  fi
  good_client_up="filter protocol all pref 10 flower chain 0
  src_mac aa:bb:cc:dd:ee:01
  action order 1: police 0x1 rate 10000Kbit burst 64Kb action drop/continue"
  tc_filter_has_client_up "$good_client_up" "aa:bb:cc:dd:ee:01" || { echo "FAIL 8f(C): rejected valid drop/continue client uplink!" >&2; exit 1; }
  if tc_filter_has_client_up "$good_client_up" "aa:bb:cc:dd:ee:02"; then
    echo "FAIL 8f(C): accepted missing client uplink!" >&2; exit 1
  fi
'

# 8g: Combined CLIENT + VAP uplink test: client rate clamped to VAP cap AND uses conform-exceed drop/continue before prio 50 VAP policer
rm -f "$TC_DIR/wl1.2.filters"
printf 'VAP|wl1.2|50000|50000\nCLIENT|aa:bb:cc:dd:ee:01|80000|80000\n' > "$RL8/rules.db"
NORVI_DATA_DIR="$DATA8" NORVI_RL_DIR="$RL8" NORVI_CTL_DIR="$CTL8" NORVI_SYS_NET_DIR="$SYS8" \
  NORVI_FLOCK_BIN="$NORVI_FLOCK_BIN" EB_DIR="$EB8" TC_MOCK_DIR="$TC_DIR" \
  sh "$TMP/ctl_mock.sh" ratelimit-reconcile | grep -q '"ok":true'
grep -q 'prio 10 flower src_mac aa:bb:cc:dd:ee:01 action police rate 50000kbit .* conform-exceed drop/continue' "$TC_DIR/wl1.2.filters" || {
  echo "FAIL 8g: combined CLIENT+VAP uplink missing clamped drop/continue filter: $(cat "$TC_DIR/wl1.2.filters")" >&2; exit 1
}
grep -q 'prio 50 u32 match u32 0 0 action police rate 50000kbit' "$TC_DIR/wl1.2.filters" || {
  echo "FAIL 8g: combined CLIENT+VAP uplink missing prio 50 VAP aggregate policer!" >&2; exit 1
}
echo "PASS: test 8 (F-11/F-12/F-13 ops runtime-only, ratelimit-reconcile, strict tc check, cmd_health F-01 verification)"
