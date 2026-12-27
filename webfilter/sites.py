"""Sites offered on the advanced page, with the extra domains each one needs."""
import re

from .allowlist import SiteList, normalize_host

MAX_SITES = 10

# The first domain is the site itself; the rest carry its images, video or logins.
BUNDLES = {
    "YouTube": ("youtube.com", "youtu.be", "youtube-nocookie.com", "youtubekids.com",
                "googlevideo.com", "ytimg.com", "youtube.googleapis.com", "youtubei.googleapis.com"),
    "Chess.com": ("chess.com", "chesscomfiles.com"),
    "Roblox": ("roblox.com", "rbxcdn.com", "rbx.com"),
    "Minecraft": ("minecraft.net", "mojang.com", "minecraftservices.com", "minecraft-services.net"),
    "Instagram": ("instagram.com", "cdninstagram.com", "fbcdn.net"),
    "TikTok": ("tiktok.com", "tiktokv.com", "tiktokv.us", "tiktokcdn.com", "tiktokcdn-us.com",
               "tiktokw.us", "ttwstatic.com", "byteoversea.com", "ibytedtos.com"),
    "Reddit": ("reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"),
    "Discord": ("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"),
}
_LABEL = {domains[0]: label for label, domains in BUNDLES.items()}
_EXTRA = {domain for domains in BUNDLES.values() for domain in domains[1:]}


def label(domain):
    """Name to show for a domain, or None for one that only supports another site."""
    return None if domain in _EXTRA else _LABEL.get(domain, domain)


def covers(domain, host):
    return host == domain or host.endswith("." + domain)


def expand(entries):
    """Turn typed sites into domains. Raises ValueError with a message to show."""
    if not isinstance(entries, list) or not all(isinstance(e, str) for e in entries):
        raise ValueError("Choose at least one site.")
    entries = [e.strip() for e in entries if e.strip()]
    if not entries:
        raise ValueError("Choose at least one site.")
    if len(entries) > MAX_SITES:
        raise ValueError("Choose up to %d sites at a time." % MAX_SITES)
    domains = []
    for entry in entries:
        if entry in BUNDLES:
            domains.extend(BUNDLES[entry])
            continue
        # Accept a pasted address: drop the scheme, path and leading www.
        name = re.sub(r"^https?://", "", entry, flags=re.I)
        host = normalize_host(re.split(r"[/?#]", name, maxsplit=1)[0])
        if host and host.startswith("www."):
            host = host[4:]
        if host is None or "." not in host and ":" not in host or SiteList.parse(host).errors:
            raise ValueError("Not a site name: %s" % entry[:60])
        domains.extend(BUNDLES[_LABEL[host]] if host in _LABEL else (host,))
    return list(dict.fromkeys(domains))
