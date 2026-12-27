#!/bin/bash
# Remove the web filter and restore the original network settings:
#   sudo ./uninstall.sh
# Add --dry-run (no sudo needed) to print the steps without doing them.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

ROOT=/Library/WebFilter
ACCOUNT=_webfilter
DRY=0
[ "${1:-}" != --dry-run ] || DRY=1
run() { if [ $DRY = 1 ]; then printf '+'; printf ' %q' "$@"; echo; else "$@"; fi; }

[ $DRY = 1 ] || [ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
if [ $DRY = 0 ]; then
  read -r -p "Remove the web filter, its secret, site lists and logs? Type yes: " answer
  [ "$answer" = yes ] || { echo "Nothing was changed."; exit 1; }
fi
trap 'echo "Uninstall stopped at the problem above. It is safe to run it again." >&2' ERR

# Stop the helper first: it would put the proxy and firewall rule back.
for name in helper service; do
  if [ $DRY = 1 ] || launchctl print system/com.webfilter.$name >/dev/null 2>&1; then
    run launchctl bootout system/com.webfilter.$name
  fi
done
for _ in 1 2 3 4 5 6 7 8 9 10; do
  [ $DRY = 0 ] && launchctl print system/com.webfilter.helper >/dev/null 2>&1 || break
  sleep 1
done

# Restore the proxy before deleting the saved copy of the original settings.
if [ $DRY = 1 ] || [ -e $ROOT/backup/proxy.json ]; then
  run $ROOT/bin/webfilter proxy-restore
fi
run pfctl -q -a com.apple/webfilter -F rules
if [ -s $ROOT/backup/pf-token ]; then
  run pfctl -q -X "$(cat $ROOT/backup/pf-token)" || true  # stale after a restart
fi

run rm -f /Library/LaunchDaemons/com.webfilter.service.plist /Library/LaunchDaemons/com.webfilter.helper.plist
run rm -rf /Library/WebFilter
run rm -f /var/log/webfilter-service.log /var/log/webfilter-helper.log
for record in /Users/$ACCOUNT /Groups/$ACCOUNT; do
  if dscl . -read $record >/dev/null 2>&1; then run dscl . -delete $record; fi
done
trap - ERR
if [ $DRY = 1 ]; then echo "Dry run: nothing was changed."; exit 0; fi
echo "Removed. The original proxy settings are back."
