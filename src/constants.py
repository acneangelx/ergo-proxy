"""Application constants, paths, and domain lists for ErgoProxy."""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "ErgoProxy"
APP_VERSION = "2.1.5"
BUNDLE_VERSION = "1.2.0-z2.0.0-x26.10.31-w0.14.1"
MUTEX_NAME = "Local\\ErgoProxy_SingleInstance_Mutex"
AUTOSTART_TASK_NAME = "ErgoProxy Autostart"
GITHUB_REPO = "acneangelx/ergo-proxy"
GITHUB_RELEASES_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"

SOCKS_PORT = 17808
HTTP_PORT = 17809
PAC_PORT = 17810

WATCHDOG_INTERVAL_SEC = 6.0
WATCHDOG_MAX_RESTARTS = 3
WATCHDOG_WINDOW_SEC = 120.0
ANTIGRAVITY_POLL_INTERVAL_SEC = 2.0
ANTIGRAVITY_RESCAN_INTERVAL_SEC = 10.0
ANTIGRAVITY_STABILIZE_SEC = 1.5
SUB_AUTO_REFRESH_SEC = 6 * 3600
SUB_INITIAL_SYNC_DELAY_SEC = 20.0
SUB_IDLE_BPS_THRESHOLD = 16 * 1024
LOG_MAX_BYTES = 2 * 1024 * 1024
LOG_BACKUP_COUNT = 2

APPDATA_DIR = Path(os.environ.get("APPDATA", Path.home())) / APP_NAME
LOCALAPPDATA_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / APP_NAME

CONFIG_PATH = APPDATA_DIR / "config.json"
XRAY_CONFIG_PATH = APPDATA_DIR / "xray_config.json"
LOG_PATH = APPDATA_DIR / "ergoproxy.log"
RUNTIME_DIR = LOCALAPPDATA_DIR / "runtime"
UPDATES_DIR = LOCALAPPDATA_DIR / "updates"
WEBVIEW_DATA_DIR = LOCALAPPDATA_DIR / "webview2"
ANTIGRAVITY_BACKUP_DIR = LOCALAPPDATA_DIR / "antigravity_backups"

PRIVATE_CIDRS = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "26.0.0.0/8",
)

# Gate/auth/support hosts that must always traverse Xray -> user's VPS for Antigravity.
ANTIGRAVITY_PROXY_HOSTS = (
    "antigravity.google",
    "antigravity.google.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "generativelanguage.googleapis.com",
    "accounts.google.com",
    "oauth2.googleapis.com",
    "www.googleapis.com",
    "apis.google.com",
    "clients6.google.com",
    "consent.google.com",
    "www.gstatic.com",
    "play.google.com",
    "play.googleapis.com",
    "storage.googleapis.com",
    "lh3.googleusercontent.com",
    "myaccount.google.com",
    "ogs.google.com",
    "withgoogle.com",
    "pki.goog",
)

# Geo-restricted services and their CDN/API domains routed through Xray proxy.
DEFAULT_PROXY_DOMAINS = (
    # AI platforms & IDEs
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "clau.de",
    "claude.app",
    "claude.dev",
    "claudemcpcontent.com",
    "anthropic.com",
    "gemini.google.com",
    "aistudio.google.com",
    "ai.google.dev",
    "deepmind.google",
    "jules.google.com",
    "googleapis.com",
    "antigravity.google",
    "openai.com",
    "openai.org",
    "chatgpt.com",
    "chat.com",
    "sora.com",
    "oaistatic.com",
    "oaistatsig.com",
    "oaiusercontent.com",
    "chatgpt.livekit.cloud",
    "host.livekit.cloud",
    "turn.livekit.cloud",
    "openaiapi-site.azureedge.net",
    "openaiassets.blob.core.windows.net",
    "cursor.sh",
    "cursor.com",
    "perplexity.ai",
    "perplexity.com",
    "pplx.ai",
    "pplx-res.cloudinary.com",
    "grok.com",
    "x.ai",
    "githubcopilot.com",
    "copilot.microsoft.com",
    "notebooklm.google.com",
    "labs.google",
    # Instagram / Meta
    "instagram.com",
    "cdninstagram.com",
    "igcdn.com",
    "ig.me",
    "fbcdn.net",
    "fbsbx.com",
    "facebook.com",
    "threads.net",
    "threads.com",
    "meta.com",
    # Spotify
    "spotify.com",
    "scdn.co",
    "pscdn.co",
    "spoti.fi",
    "spotify.link",
    "spotifycdn.com",
    "spotifycdn.net",
    "audio-ak-spotify-com.akamaized.net",
    "audio4-ak-spotify-com.akamaized.net",
    "heads-ak-spotify-com.akamaized.net",
    "heads4-ak-spotify-com.akamaized.net",
    "spotify.map.fastly.net",
    "spotify.map.fastlylb.net",
    "spotify.com.edgesuite.net",
    # SoundCloud & DataDome anti-bot CDN
    "soundcloud.com",
    "soundcloud.cloud",
    "sndcdn.com",
    "datadome.co",
    "captcha-delivery.com",
    # TikTok
    "tiktok.com",
    "tiktokcdn.com",
    "tiktokcdn-eu.com",
    "tiktokcdn-us.com",
    "tiktokeu-cdn.com",
    "tiktokrow-cdn.com",
    "ttwstatic.com",
    "muscdn.com",
    "tiktokv.com",
    "tiktokv.eu",
    "tiktokv.us",
    "tiktokw.eu",
    "tiktokw.us",
    "ttlivecdn.com",
    "musical.ly",
    "byteoversea.com",
    "ibyteimg.com",
    "ibytedtos.com",
    # X (Twitter)
    "x.com",
    "twitter.com",
    "twimg.com",
    "twttr.com",
    "twttr.net",
    "pscp.tv",
    "periscope.tv",
    "cms-twdigitalassets.com",
    "t.co",
    # Telegram Web
    "telegram.org",
    "t.me",
    "telegra.ph",
    "tdesktop.com",
    # Google OAuth & Antigravity web sign-in assets
    *ANTIGRAVITY_PROXY_HOSTS,
    "ggpht.com",
    "gstatic.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
    "meet.google.com",
    # Patreon
    "patreon.com",
    "patreonusercontent.com",
    "patreoncommunity.com",
)

# Russian/CIS domains and TLDs routed directly by Xray even if an app sends them to HTTP/SOCKS proxy.
XRAY_DIRECT_DOMAINS = (
    "ru",
    "su",
    "by",
    "xn--p1ai",
    "vk.com",
    "vk.me",
    "yandex.com",
    "ucoz.com",
    "ucoz.net",
    "ucoz.org",
    "uid.me",
    "unet.com",
    "faceit.com",
    "faceit-cdn.net",
    "hiperz.com",
)

# Local and private bypass entries for Antigravity HTTP_PROXY / HTTPS_PROXY.
AG_NO_PROXY_ENTRIES = (
    "localhost",
    "127.0.0.1",
    "::1",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "26.0.0.0/8",
    ".local",
    ".ru",
    ".su",
    ".by",
    "vk.com",
    ".vk.com",
    "vk.me",
    ".vk.me",
    "yandex.com",
    ".yandex.com",
    "ucoz.com",
    ".ucoz.com",
    "ucoz.net",
    ".ucoz.net",
    "ucoz.org",
    ".ucoz.org",
    "uid.me",
    ".uid.me",
    "unet.com",
    ".unet.com",
    "faceit.com",
    ".faceit.com",
    "faceit-cdn.net",
    ".faceit-cdn.net",
    "hiperz.com",
    ".hiperz.com",
)

# Services handled directly via Zapret or Russian/local networks (never proxied in PAC).
ALWAYS_DIRECT_DOMAINS = (
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "youtu.be",
    "yt3.ggpht.com",
    "youtubei.googleapis.com",
    "youtube.googleapis.com",
    "youtubeembeddedplayer.googleapis.com",
    "yt3.googleusercontent.com",
    "yt-video-upload.l.google.com",
    "wide-youtube.l.google.com",
    "youtube-nocookie.com",
    "youtube-ui.l.google.com",
    "youtubekids.com",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
    "discord.co",
    "vk.com",
    "vk.me",
    "vkvideo.ru",
    "ya.ru",
    "yandex.ru",
    "yandex.net",
    "faceit.com",
    "faceit-cdn.net",
    "hiperz.com",
)

RU_DIRECT_TLDS = (".ru", ".su", ".рф", ".xn--p1ai", ".by")

# Optional native Xray Wintun TUN mode for CS2 / FACEIT game servers.
TUN_NAME = "ErgoTUN"
TUN_GATEWAY = "172.19.0.1/30"
TUN_MTU = 1500
TUN_DNS = ("1.1.1.1", "8.8.8.8")
WINTUN_DOWNLOAD_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
WINTUN_ZIP_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
GAME_TUN_DIRECT_DOMAINS = (*ALWAYS_DIRECT_DOMAINS, "ac-client-ws.faceit.com")
GAME_TUN_DIRECT_TLDS = ("ru", "su", "by", "xn--p1ai")
