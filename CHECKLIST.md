# Checks to do on the laptop

The firewall, startup and install steps could not be tested before now. Restart after installing, then do these **logged in as the child**, except where it says admin.

## Locked
- [ ] `classroom.google.com` loads and sign-in works.
- [ ] `example.com` doesn't load in Safari, or in any other installed browser.
- [ ] In Terminal, each of these fails:
  - `curl -m 5 --noproxy '*' https://example.com`
  - `curl -m 5 --noproxy '*' https://classroom.google.com` (the only way out is the proxy)
  - `nc -G 5 -z 1.1.1.1 853`
- [ ] Each of these says "Permission denied":
  - `cat /Library/WebFilter/secret/secret.json`
  - `cat /Library/WebFilter/logs/refused.log`
  - `echo x >> /Library/WebFilter/etc/allowlist.txt`
  - `touch /Library/WebFilter/app/x /Library/WebFilter/venv/x`
- [ ] System Settings > Network > Wi-Fi > Details > Proxies asks for an admin password before changing anything.

## Unlocking
- [ ] Unlock **for** 2 minutes. `example.com` loads, and `curl -m 5 --noproxy '*' https://example.com` works.
- [ ] Before it ends, start this, and check that it is **cut off** when the unlock ends:
  `curl --noproxy '*' --limit-rate 10k -o /dev/null https://nodejs.org/dist/v20.0.0/node-v20.0.0.pkg`
- [ ] The same code is refused a second time.
- [ ] Unlock **until** a few minutes from now. It ends at that time.
- [ ] Unlock, then restart. The Mac comes back locked.
- [ ] Unlock, then sleep the Mac past the end time. It wakes locked.
- [ ] Five wrong codes lock the page for 5 minutes, and a restart doesn't clear that.

## If the filter stops (admin)
- [ ] During an unlock, run `sudo launchctl kill SIGKILL system/com.webfilter.service`. It comes back within about 10 seconds, locked.
- [ ] Run `sudo launchctl bootout system/com.webfilter.service`. As the child, nothing loads. Restart to bring it back.

## Uninstall (admin)
- [ ] After `sudo ./uninstall.sh`, the Proxies settings are as they were and all sites load. Install again if everything passed.
