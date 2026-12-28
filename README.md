# Web filter for a child's Mac

Games, social media and other listed sites are blocked. A 6-digit code from the parent's authenticator app unlocks everything for a chosen time. Everything runs on the laptop. Only an admin can change it.

| | Locked (default) | Unlocked |
|---|---|---|
| Sites on the blocklist | Blocked | Load |
| Other websites | Load, on ports 80 and 443 | Load |
| Apps that don't use the web proxy, such as most games and some video calls | Blocked for the child's account | Work |

There is also a stricter mode where only allowlisted sites load. See [Strict mode](#strict-mode).

The unlock ends at the chosen time, or when the Mac restarts.

## Before installing

- The child's account must be **standard**, not admin. Only the parent should know the admin password.
- Turn off the Guest account, and turn on FileVault.
- Install Python 3 from [python.org](https://www.python.org/downloads/macos/). Homebrew's Python isn't used.
- If a VPN or iCloud Private Relay is set up, turn it off.
- Have the parent's phone ready, with an authenticator app.

## Install

Log in as the admin, copy this folder to that account, and open Terminal in it. Use the child's account name as shown by `ls /Users`:

    ./install.sh --user CHILD --dry-run    # optional: only prints the steps
    sudo ./install.sh --user CHILD

It shows the QR code and recovery code **once**. The parent should do this part with nobody watching. Then restart and work through [CHECKLIST.md](CHECKLIST.md).

Running the installer again updates the code and keeps the site lists, settings and secret. To replace the site lists with this folder's newer ones, losing any edits made on the laptop:

    sudo install -m 644 blocklist.txt allowlist.txt /Library/WebFilter/etc/

## Unlocking

Open <http://127.0.0.1:8081>, type the code, and choose **for** (minutes or hours) or **until** (a time).

- Whoever types the code picks the length, up to the limit below. A code read out over the phone does not fix the length, or which sites are unlocked.
- A new code during an unlock replaces the end time, so it can lengthen or shorten it.
- Each code works once. After 5 wrong tries, no code works for 5 minutes.
- The recovery code works in the same box, once. Afterwards, make new codes:

      sudo /Library/WebFilter/bin/webfilter setup --reset

### Only some sites

Click **Advanced** on the unlock page, or open <http://127.0.0.1:8081/advanced>. With a code, you can **unblock** or **block** up to 10 sites for a while and leave everything else as it is.

- Unblocking works for websites. Game apps, such as Roblox and Minecraft, need the full unlock.
- Unblocks end at a restart. Blocks don't, so restarting isn't a way out of one.
- A later full unlock also lifts these blocks.
- A block made during a full unlock covers browsers, but an app that ignores the proxy could still reach the site.
- To block a site for good, add it to `blocklist.txt` instead.

### Locking early

**Lock everything now**, on both pages, ends every unlock at once. It needs no code. Sites on the blocklist are blocked again, and temporary blocks stay.

## Changing the unlock limit

    sudo nano /Library/WebFilter/etc/config.json

`max_unlock_minutes` is the longest unlock (240 = 4 hours, at most 1440). `default_unlock_minutes` is what the page suggests. Then restart the Mac.

## Adding sites

To block a site, add it to the blocklist. To keep a site open even if the blocklist covers it, add it to the allowlist.

    sudo cat /Library/WebFilter/logs/refused.log
    sudo nano /Library/WebFilter/etc/blocklist.txt
    sudo nano /Library/WebFilter/etc/allowlist.txt
    /Library/WebFilter/bin/webfilter check

The first command shows what was refused. Changes apply within seconds. In both files:

- `.site.org` means `site.org` and everything under it.
- `site.org` means only that exact name.
- `*.site.org` means everything under it, but not `site.org` itself.

All of YouTube is blocked. Shorts can't be blocked alone, because the filter sees only the site name and not the page. This also stops YouTube videos inside Classroom, and may stop video previews in Google Drive.

WhatsApp is in the blocklist but switched off with a `#`. Remove the `#` to block it. Spotify is on the allowlist, so it always loads. Addresses typed as bare IP numbers are refused unless they are on the allowlist.

A blocklist can't cover every game or non-educational site. For adult sites, also set the Mac's DNS servers to a family filter such as Cloudflare's `1.1.1.3` and `1.0.0.3`, in System Settings > Network > Wi-Fi > Details > DNS. That filter stays on during an unlock.

## Strict mode

To allow **only** the sites in `allowlist.txt`, run `sudo nano /Library/WebFilter/etc/config.json`, change `"mode": "blocklist"` to `"mode": "allowlist"`, and restart the Mac.

In this mode, Classroom attachments usually need more Google sites. The likely ones are in the allowlist with a `#` in front, and so are Apple's update servers.

The filter's proxy applies to **every account** on the Mac, including the parent's. The firewall rule applies only to the child's account.

## Uninstall

    sudo ./uninstall.sh

This removes the filter, its account, secret, site lists and logs, and restores the original proxy settings. If an original proxy needed a password, enter that again by hand.

## Known ways around it

- **Sites that aren't on the blocklist.** New games, copies of games on other addresses, and less common VPN or proxy sites will load until someone adds them. Check browser history now and then; strict mode closes this gap.
- **Another device, or a phone hotspot with another device.** The filter covers only this Mac. A hotspot used *by* this Mac is still filtered.
- **Starting from a USB drive, Recovery or Safe Mode.** Safe Mode doesn't start the filter: normal browsers fail because the proxy is missing, but an app that ignores the proxy would work. Apple silicon Macs with FileVault ask for a password for most of this. On an Intel Mac, set a firmware password.
- **The admin password.** Anyone who has it can remove everything.
- **Another account.** The firewall rule covers one account. Don't create other accounts for the child.
- **Allowed sites.** Anything on an allowed site gets through, such as videos or games shared in Google Drive or Google Sites.
- **Disguised connections.** The filter trusts the site name an app asks for and doesn't decrypt. Special software could ask for an allowed Google name and then reach another Google service on the same servers.
- **DNS and ping.** Name lookups go through macOS itself, and ping isn't blocked. Special tunnelling software could carry slow traffic through them.
- **Downloads made while unlocked** stay on the Mac.
- **Guessing codes.** Each try has about a 3 in a million chance. A script guessing nonstop for months would have a real chance. Lockouts are listed in `/var/log/webfilter-service.log`, so many of them is a warning sign.
- **The first seconds after startup**, before the firewall helper has started.
- **A photo of the QR code**, or access to the parent's phone.

## Troubleshooting

- Nothing loads and the unlock page is down: `sudo tail /var/log/webfilter-service.log`. This is deliberate; if the filter stops, browsing stops.
- Games or calls stay blocked while unlocked: `sudo tail /var/log/webfilter-helper.log`.
- Correct codes are refused: check that the clocks on the phone and Mac are set automatically.

## For developers

    python3 -m unittest

The tests change no system settings. `main.py` is the entry point. `webfilter/firewall.py` is the only part that keeps running as root.
