#!/bin/bash
# Install the web filter. Run on the child's Mac, from an admin account:
#   sudo ./install.sh --user CHILD_ACCOUNT
# Add --dry-run (no sudo needed) to print the steps without doing them.
set -euo pipefail
umask 022
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "$(dirname "$0")"

ROOT=/Library/WebFilter
DAEMONS=/Library/LaunchDaemons
ACCOUNT=_webfilter
CHILD="" PYTHON="" DRY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --user) CHILD="${2:-}"; shift 2 ;;
    --python) PYTHON="${2:-}"; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    *) echo "usage: sudo ./install.sh --user CHILD_ACCOUNT [--python PATH] [--dry-run]"; exit 2 ;;
  esac
done

fail() { echo "Not installed: $*" >&2; [ $DRY = 1 ] || exit 1; }
run() { if [ $DRY = 1 ]; then printf '+'; printf ' %q' "$@"; echo; else "$@"; fi; }

# --- Checks, before anything changes ---
[ "$(uname)" = Darwin ] || { echo "This installer is for macOS."; exit 1; }
[ $DRY = 1 ] || [ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
[ -n "$CHILD" ] || { echo "Say which account to filter: --user CHILD_ACCOUNT"; exit 2; }
CHILD_UID=$(id -u "$CHILD" 2>/dev/null) || { CHILD_UID=99999; fail "there is no account called $CHILD"; }
[ "$CHILD_UID" -ge 501 ] || fail "$CHILD is not a normal user account"
if dseditgroup -o checkmember -m "$CHILD" admin >/dev/null 2>&1; then
  fail "$CHILD is an admin and could remove the filter. Make it a standard account first."
fi

# Only use a Python that the child can't change.
if [ -z "$PYTHON" ]; then
  for candidate in /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
                   /Library/Developer/CommandLineTools/usr/bin/python3; do
    if [ -x "$candidate" ]; then PYTHON=$candidate; break; fi
  done
fi
[ -n "$PYTHON" ] && [ -x "$PYTHON" ] || { echo "Install Python 3 from python.org first, then run this again."; exit 1; }
"$PYTHON" -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "Python 3.9 or newer is needed."; exit 1; }
BASE=$("$PYTHON" -I -c 'import os, sys; print(os.path.realpath(sys.base_prefix))')
LOOSE=$(find "$BASE" ! -type l \( -user "$CHILD_UID" -o -perm -0002 -o \( -perm -0020 ! -group wheel ! -group admin \) \) -print 2>/dev/null | head -1 || true)
[ -z "$LOOSE" ] || fail "a non-admin could change this Python: $LOOSE. Install Python from python.org instead."
if [ $DRY = 0 ]; then
  parent=$BASE
  while [ "$parent" != / ]; do
    parent=$(dirname "$parent")
    if sudo -u "$CHILD" test -w "$parent"; then fail "$CHILD can change $parent"; fi
  done
fi
echo "Filtering account $CHILD, using Python at $BASE"
trap 'echo "Install did not finish. Fix the problem above and run it again, or run: sudo ./uninstall.sh" >&2' ERR

# --- Service account ---
if ! dscl . -read /Users/$ACCOUNT >/dev/null 2>&1; then
  id=300
  while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx $id ||
        dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx $id; do id=$((id + 1)); done
  run dscl . -create /Groups/$ACCOUNT PrimaryGroupID $id
  run dscl . -create /Groups/$ACCOUNT Password '*'
  run dscl . -create /Users/$ACCOUNT UniqueID $id
  run dscl . -create /Users/$ACCOUNT PrimaryGroupID $id
  run dscl . -create /Users/$ACCOUNT Password '*'
  run dscl . -create /Users/$ACCOUNT RealName "Web Filter"
  run dscl . -create /Users/$ACCOUNT NFSHomeDirectory /var/empty
  run dscl . -create /Users/$ACCOUNT UserShell /usr/bin/false
  run dscl . -create /Users/$ACCOUNT IsHidden 1
fi

# --- Files. A reinstall keeps the settings, site lists and secret. ---
for name in helper service; do
  if launchctl print system/com.webfilter.$name >/dev/null 2>&1; then
    run launchctl bootout system/com.webfilter.$name
  fi
done
run install -d -o root -g wheel -m 755 $ROOT $ROOT/bin $ROOT/etc
run install -d -o root -g wheel -m 700 $ROOT/backup
run install -d -o root -g $ACCOUNT -m 750 $ROOT/secret $ROOT/run
run install -d -o $ACCOUNT -g $ACCOUNT -m 700 $ROOT/state
run install -d -o $ACCOUNT -g $ACCOUNT -m 750 $ROOT/logs
run rm -rf $ROOT/app $ROOT/venv
run install -d -o root -g wheel -m 755 $ROOT/app $ROOT/app/webfilter $ROOT/app/webfilter/web
run install -o root -g wheel -m 644 main.py $ROOT/app/
run install -o root -g wheel -m 644 webfilter/*.py $ROOT/app/webfilter/
run install -o root -g wheel -m 644 webfilter/web/* $ROOT/app/webfilter/web/
run install -o root -g wheel -m 755 webfilter.sh $ROOT/bin/webfilter
for list in allowlist.txt blocklist.txt; do
  [ -e $ROOT/etc/$list ] || run install -o root -g wheel -m 644 $list $ROOT/etc/
done
run "$PYTHON" -I -m venv $ROOT/venv
run $ROOT/venv/bin/python -I -m pip install --quiet --disable-pip-version-check --no-cache-dir \
  --no-index --no-deps --require-hashes --find-links vendor -r vendor/requirements.txt
run chown -R root:wheel $ROOT/venv
run chmod -R go-w $ROOT/venv
run $ROOT/bin/webfilter configure "$CHILD_UID"
run $ROOT/bin/webfilter check
for name in helper service; do
  owner=root; [ $name = helper ] || owner=$ACCOUNT
  [ -e /var/log/webfilter-$name.log ] || run install -o $owner -g wheel -m 640 /dev/null /var/log/webfilter-$name.log
done

# --- Secret ---
[ $DRY = 0 ] && [ -e $ROOT/secret/secret.json ] || run $ROOT/bin/webfilter setup

# --- Start, and only then change the network settings ---
for name in service helper; do
  run install -o root -g wheel -m 644 launchd/com.webfilter.$name.plist $DAEMONS/
done
start() {
  [ $DRY = 0 ] || { run launchctl bootstrap system "$DAEMONS/com.webfilter.$1.plist"; return; }
  for _ in 1 2 3 4 5; do  # a just-stopped job can take a moment to clear
    launchctl bootstrap system "$DAEMONS/com.webfilter.$1.plist" 2>/dev/null && return
    sleep 2
  done
  launchctl bootstrap system "$DAEMONS/com.webfilter.$1.plist"
}
run launchctl enable system/com.webfilter.service
run launchctl enable system/com.webfilter.helper
start service
if [ $DRY = 0 ]; then
  up=0
  for _ in $(seq 20); do
    if curl -fs --noproxy '*' -o /dev/null http://127.0.0.1:8081/status; then up=1; break; fi
    sleep 1
  done
  if [ $up = 0 ]; then
    echo "The service didn't start. See /var/log/webfilter-service.log" >&2
    false
  fi
fi
run $ROOT/bin/webfilter proxy-apply ||
  echo "Warning: a network service couldn't be set (see above). The firewall still blocks $CHILD on it."
start helper
if [ $DRY = 0 ]; then
  sleep 5
  if ! pfctl -a com.apple/webfilter -s rules 2>/dev/null | grep -q "user = $CHILD_UID"; then
    echo "The firewall rule is missing. See /var/log/webfilter-helper.log" >&2
    false
  fi
fi
trap - ERR
if [ $DRY = 1 ]; then echo "Dry run: nothing was changed."; exit 0; fi
echo "Installed. Restart the Mac, then work through CHECKLIST.md."
