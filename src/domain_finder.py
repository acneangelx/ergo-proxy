"""Online service domain discovery via v2fly community lists and live HTML/CSP probing."""

from __future__ import annotations

import ipaddress
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse

from .config import normalize_domain, normalize_domain_list
from .constants import ALWAYS_DIRECT_DOMAINS, DEFAULT_PROXY_DOMAINS, HTTP_PORT, RU_DIRECT_TLDS

V2FLY_RAW_BASE = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data"

_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALPHA_TLD_RE = re.compile(r"^(?:[a-z]{2,24}|xn--[a-z0-9-]{2,})$")

# Reject asset filenames in CSP/HTML (e.g. "adora-start.js") that superficially look like hostnames.
_IGNORED_FILE_EXTS = frozenset(
    {
        "js",
        "mjs",
        "cjs",
        "css",
        "scss",
        "less",
        "png",
        "jpg",
        "jpeg",
        "svg",
        "ico",
        "gif",
        "webp",
        "avif",
        "json",
        "xml",
        "html",
        "htm",
        "txt",
        "map",
        "wasm",
        "woff",
        "woff2",
        "ttf",
        "otf",
        "eot",
        "mp4",
        "webm",
        "mp3",
        "wav",
        "ogg",
        "pdf",
        "php",
        "asp",
        "aspx",
        "jsp",
        "jsx",
        "ts",
        "tsx",
    }
)

_TWO_LABEL_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "com.br",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.tr",
        "co.kr",
        "com.ua",
        "org.ua",
        "com.cn",
        "net.cn",
        "org.cn",
        "com.tw",
        "com.sg",
        "com.hk",
        "co.nz",
        "com.mx",
        "co.in",
        "co.id",
        "com.pl",
        "co.il",
        "com.ar",
    }
)

# Multi-tenant hosting/CDN suffixes: preserve tenant subdomain instead of collapsing to the whole provider.
_SHARED_CLOUD_SUFFIXES = (
    "blob.core.windows.net",
    "storage.googleapis.com",
    "s3.amazonaws.com",
    "cloudfront.net",
    "akamaized.net",
    "fastly.net",
    "fastlylb.net",
    "azureedge.net",
    "vercel.app",
    "netlify.app",
    "amazonaws.com",
    "github.io",
    "workers.dev",
    "pages.dev",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "fly.dev",
    "onrender.com",
)

# Analytics, ads, crash reporting, social widgets, and common generic embed domains to filter out.
_NOISE_DOMAINS = frozenset(
    {
        "w3.org",
        "schema.org",
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "google-analytics.com",
        "googletagmanager.com",
        "googletagservices.com",
        "sentry.io",
        "segment.io",
        "segment.com",
        "amplitude.com",
        "mixpanel.com",
        "hotjar.com",
        "fullstory.com",
        "intercom.io",
        "intercomcdn.com",
        "zendesk.com",
        "zdassets.com",
        "hubspot.com",
        "hs-scripts.com",
        "hsforms.net",
        "clarity.ms",
        "bing.com",
        "facebook.com",
        "facebook.net",
        "fbcdn.net",
        "instagram.com",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "licdn.com",
        "tiktok.com",
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "vimeo.com",
        "vimeocdn.com",
        "statsig.com",
        "statsigapi.net",
        "datadoghq.com",
        "newrelic.com",
        "nr-data.net",
        "onetrust.com",
        "cookielaw.org",
        "cookiebot.com",
        "typeform.com",
        "giphy.com",
        "unsplash.com",
        "wp.com",
        "wordpress.com",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "cloudflare.com",
        "cloudflareinsights.com",
        "hcaptcha.com",
        "recaptcha.net",
        "stripe.com",
        "paypal.com",
        "greenhouse.io",
        "algolia.net",
        "algolianet.com",
        "sprig.com",
        "chilipiper.com",
        "cal.com",
        "box.com",
        "embed.ly",
        "cr-relay.com",
        "metadata.io",
        "usbrowserspeed.com",
        "apple.com",
        "microsoft.com",
        "gravatar.com",
        "launchdarkly.com",
        "optimizely.com",
        "braze.com",
        "onesignal.com",
        "branch.io",
        "adjust.com",
        "appsflyer.com",
        "bugsnag.com",
        "rollbar.com",
        "heap.io",
        "heapanalytics.com",
        "pendo.io",
        "mouseflow.com",
        "criteo.com",
        "taboola.com",
        "outbrain.com",
        "adroll.com",
        "linkedin.or.at",
    }
)

_CSP_DIRECTIVES = frozenset(
    {
        "default-src",
        "script-src",
        "script-src-elem",
        "style-src",
        "style-src-elem",
        "img-src",
        "media-src",
        "connect-src",
        "font-src",
        "frame-src",
        "worker-src",
        "child-src",
        "manifest-src",
    }
)

_HTML_ASSET_RE = re.compile(
    r"""<(?:script|link|img|iframe|source|video|audio)\b[^>]*?\b(?:src|href|data-src)\s*=\s*["'](?:https?:)?//([^/"'\s?:>#]+)""",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DomainSuggestion:
    """One candidate domain returned by online or live discovery."""

    domain: str
    recommended: bool
    source: str  # "v2fly" | "redirect" | "html" | "csp" | "input"


@dataclass(frozen=True)
class DomainSearchResult:
    """Aggregated result of searching domains for a service name or URL."""

    query: str
    suggestions: list[DomainSuggestion]
    already_present: list[str]
    sources_used: list[str]
    warning: str = ""


def _build_opener(proxy_port: int = HTTP_PORT, use_proxy: bool = True) -> urllib.request.OpenerDirector:
    if use_proxy and proxy_port > 0:
        handler = urllib.request.ProxyHandler(
            {
                "http": f"http://127.0.0.1:{proxy_port}",
                "https": f"http://127.0.0.1:{proxy_port}",
            }
        )
    else:
        handler = urllib.request.ProxyHandler({})
    opener = urllib.request.build_opener(handler)
    opener.addheaders = [
        ("User-Agent", _USER_AGENT),
        ("Accept", "text/html,application/xhtml+xml,text/plain,*/*"),
        ("Accept-Language", "en-US,en;q=0.9"),
    ]
    return opener


def _is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253 or "." not in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass

    labels = host.split(".")
    if any(not _LABEL_RE.fullmatch(lbl) for lbl in labels):
        return False
    tld = labels[-1]
    if tld in _IGNORED_FILE_EXTS:
        return False
    return bool(_ALPHA_TLD_RE.fullmatch(tld))


def _to_root_domain(raw_host: str) -> str:
    """Collapse a hostname to its registrable root domain while keeping shared-cloud tenant prefixes."""
    host = normalize_domain(raw_host)
    if host.startswith("www."):
        host = host[4:]
    if not _is_valid_hostname(host):
        return ""

    labels = host.split(".")
    for suffix in _SHARED_CLOUD_SUFFIXES:
        suf_labels = suffix.split(".")
        if len(labels) > len(suf_labels) and labels[-len(suf_labels) :] == suf_labels:
            keep = min(len(labels), len(suf_labels) + 1)
            return ".".join(labels[-keep:])
        if host == suffix:
            return ""

    if len(labels) >= 3 and ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _matches_domain_or_parent(domain: str, pool: Iterable[str]) -> bool:
    d = domain.lower().strip(".")
    for item in pool:
        p = item.lower().strip(".")
        if not p:
            continue
        if d == p or d.endswith(f".{p}"):
            return True
    return False


_UMBRELLA_DOMAINS = frozenset(
    {
        "google.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "yahoo.com",
        "live.com",
        "github.com",
        "cloudflare.com",
        "amazonaws.com",
        "live.net",
        "office.com",
        "googleapis.com",
    }
)

_MAIN_TLDS = frozenset(
    {
        "com",
        "org",
        "net",
        "io",
        "ai",
        "app",
        "dev",
        "me",
        "so",
        "co",
        "tv",
        "gg",
        "cloud",
        "site",
        "new",
        "chat",
        "pro",
        "xyz",
        "tech",
        "edu",
        "gov",
        "info",
        "biz",
        "fm",
        "sh",
        "to",
        "cc",
        "ly",
        "link",
        "page",
        "design",
        "tools",
        "work",
        "space",
        "world",
    }
)

_JUNK_SUBSTRINGS = (
    "followers",
    "hile",
    "takipci",
    "hack",
    "adder",
    "gainer",
    "checker",
    "sepeti",
    "achat-",
    "acheter",
    "ggoogle",
    "adgoogle",
    "imstagram",
    "imtagram",
    "instagran",
    "instagrem",
    "instagrm",
    "instagtram",
    "instagrampartners",
    "bookstagram",
    "carstagram",
    "chickstagram",
    "wwwinstagram",
)


def _is_v2fly_junk_domain(host: str, service_slug: str) -> bool:
    labels = host.split(".")
    if len(labels) < 2:
        return True
    first, tld = labels[0], labels[-1]
    # Bare ccTLD fragments like "com.af", "com.ag"
    if len(labels) == 2 and first in ("com", "co", "org", "net"):
        return True
    # Spam / typosquatting clones in community lists
    if not (len(labels) == 2 and first == service_slug):
        if any(bad in host for bad in _JUNK_SUBSTRINGS):
            return True
    # Regional ccTLD mirror floods (e.g. google.ad .. google.zw, google.com.af, google.co.za, google.berlin)
    if len(service_slug) >= 3 and first == service_slug:
        if len(labels) == 2 and tld not in _MAIN_TLDS:
            return True
        if len(labels) == 3 and labels[1] in ("com", "co") and tld not in _MAIN_TLDS:
            return True
    return False


def _is_direct_or_ru(domain: str) -> bool:
    d = domain.lower()
    if any(d.endswith(tld) for tld in RU_DIRECT_TLDS):
        return True
    return _matches_domain_or_parent(d, ALWAYS_DIRECT_DOMAINS)


def _collapse_redundant_subdomains(domains: Iterable[str]) -> list[str]:
    ordered = normalize_domain_list(list(domains))
    domain_set = set(ordered)
    kept: list[str] = []
    for d in ordered:
        parts = d.split(".")
        covered_by_parent = False
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in domain_set:
                covered_by_parent = True
                break
        if not covered_by_parent:
            kept.append(d)
    return kept


def _parse_query(raw: str) -> tuple[str, str, str]:
    """Parse raw query into (service_slug, exact_host, probe_url)."""
    text = str(raw or "").strip()
    if not text:
        return ("", "", "")

    if "://" in text or "." in text:
        host = normalize_domain(text)
        if not _is_valid_hostname(host):
            slug = re.sub(r"[^a-z0-9-]", "", text.lower())
            return (slug, "", f"https://{slug}.com" if slug else "")
        clean_host = host[4:] if host.startswith("www.") else host
        root = _to_root_domain(clean_host)
        slug = re.sub(r"[^a-z0-9-]", "", (root.split(".", 1)[0] if root else clean_host.split(".", 1)[0]))
        return (slug, clean_host, f"https://{clean_host}")

    slug = re.sub(r"[^a-z0-9-]", "", text.lower())
    if not slug:
        return ("", "", "")
    return (slug, "", f"https://{slug}.com")


def fetch_v2fly_domains(
    service_slug: str,
    opener: urllib.request.OpenerDirector,
    *,
    base_url: str = V2FLY_RAW_BASE,
    timeout: float = 6.0,
    max_depth: int = 2,
    max_files: int = 8,
) -> tuple[list[str], bool]:
    """Fetch curated service domains from v2fly/domain-list-community raw files."""
    if not service_slug:
        return ([], False)

    base = base_url.rstrip("/")
    visited: set[str] = set()
    collected: list[str] = []
    root_found = False

    def _fetch_file(slug: str, depth: int) -> None:
        nonlocal root_found
        clean_slug = re.sub(r"[^a-z0-9._-]", "", slug.strip().lower())
        if not clean_slug or clean_slug in visited or len(visited) >= max_files:
            return
        visited.add(clean_slug)

        url = f"{base}/{clean_slug}"
        req = urllib.request.Request(url)
        try:
            with opener.open(req, timeout=timeout) as resp:
                text = resp.read(512_000).decode("utf-8", errors="replace")
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError):
            return

        if depth == 0:
            root_found = True

        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            token = parts[0].strip()
            attrs = {a.lower() for a in parts[1:]}
            if "@ads" in attrs or "@cn" in attrs:
                continue

            low_tok = token.lower()
            if low_tok.startswith("include:"):
                if depth < max_depth:
                    inc_name = token.split(":", 1)[1].strip()
                    _fetch_file(inc_name, depth + 1)
                continue
            if low_tok.startswith(("regexp:", "keyword:")):
                continue
            if low_tok.startswith(("full:", "domain:")):
                token = token.split(":", 1)[1].strip()

            host = normalize_domain(token)
            if host.startswith("www.") and host.count(".") >= 2:
                host = host[4:]
            if not _is_valid_hostname(host) or _is_direct_or_ru(host):
                continue
            if _is_v2fly_junk_domain(host, service_slug):
                continue
            collected.append(host)

    _fetch_file(service_slug, 0)
    if not collected:
        return ([], root_found)

    collapsed = _collapse_redundant_subdomains(collected)
    collapsed.sort(
        key=lambda d: (
            0 if d.rsplit(".", 1)[-1] in _MAIN_TLDS else 1,
            0 if (len(service_slug) >= 3 and service_slug in d) else 1,
            len(d),
            d,
        )
    )
    return (collapsed[:15], root_found)


def _extract_csp_hosts(csp_header: str) -> list[str]:
    """Extract clean root domains from Content-Security-Policy directive values."""
    if not csp_header:
        return []
    found: list[str] = []
    for directive in csp_header.split(";"):
        tokens = directive.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        values = tokens[1:] if name in _CSP_DIRECTIVES else tokens
        for raw_tok in values:
            tok = raw_tok.strip().strip("'\"")
            if not tok or tok in ("*", "self", "none", "unsafe-inline", "unsafe-eval", "strict-dynamic"):
                continue
            low = tok.lower()
            if low.endswith(":") or low.startswith(("data:", "blob:", "mediastream:", "filesystem:", "nonce-", "sha")):
                continue
            if "://" in tok:
                parsed = urlparse(tok)
                tok = parsed.netloc or parsed.path
            else:
                tok = tok.split("/", 1)[0]
            tok = tok.split(":", 1)[0]
            root = _to_root_domain(tok)
            if root:
                found.append(root)
    return found


def probe_live_site_domains(
    url: str,
    brand: str,
    opener: urllib.request.OpenerDirector,
    *,
    timeout: float = 5.0,
    max_bytes: int = 250_000,
) -> tuple[list[DomainSuggestion], str]:
    """Fetch landing HTML and CSP headers to discover domains actually used by a site."""
    if not url:
        return ([], "")

    req = urllib.request.Request(url)
    try:
        with opener.open(req, timeout=timeout) as resp:
            final_url = resp.geturl() or url
            csp = " ; ".join(
                filter(
                    None,
                    [
                        resp.headers.get("Content-Security-Policy", ""),
                        resp.headers.get("Content-Security-Policy-Report-Only", ""),
                    ],
                )
            )
            body = resp.read(max_bytes).decode("utf-8", errors="ignore")
    except Exception as exc:
        return ([], str(exc))

    candidates: dict[str, DomainSuggestion] = {}

    def _register(raw_domain: str, source: str, force_rec: bool = False) -> None:
        root = _to_root_domain(raw_domain)
        if not root or _is_direct_or_ru(root) or _matches_domain_or_parent(root, _NOISE_DOMAINS):
            return
        brand_match = len(brand) >= 3 and brand in root
        rec = force_rec or brand_match
        prev = candidates.get(root)
        priority = {"redirect": 0, "html": 1, "csp": 2}
        if prev is None:
            candidates[root] = DomainSuggestion(domain=root, recommended=rec, source=source)
        else:
            better_src = prev.source if priority.get(prev.source, 9) <= priority.get(source, 9) else source
            candidates[root] = DomainSuggestion(
                domain=root,
                recommended=(prev.recommended or rec),
                source=better_src,
            )

    init_host = _to_root_domain(url)
    final_host = _to_root_domain(final_url)
    if init_host:
        _register(init_host, "redirect", force_rec=True)
    if final_host:
        _register(final_host, "redirect", force_rec=True)

    for match in _HTML_ASSET_RE.findall(body):
        _register(match, "html")

    for csp_host in _extract_csp_hosts(csp):
        _register(csp_host, "csp")

    all_values = list(candidates.values())
    rec_items = [s for s in all_values if s.recommended]
    opt_html = [s for s in all_values if not s.recommended and s.source == "html"]
    opt_csp = [s for s in all_values if not s.recommended and s.source != "html"]
    opt_items = (opt_html + opt_csp)[:8]

    collapsed_domains = set(_collapse_redundant_subdomains([s.domain for s in (rec_items + opt_items)]))
    final_list = [s for s in (rec_items + opt_items) if s.domain in collapsed_domains]
    final_list.sort(key=lambda s: (0 if s.recommended else 1, s.domain))
    return (final_list, "")


def search_service_domains(
    query: str,
    *,
    existing_domains: Iterable[str] = (),
    proxy_port: int = HTTP_PORT,
    use_proxy: bool = True,
    force_live: bool = False,
    v2fly_base_url: str = V2FLY_RAW_BASE,
    opener: urllib.request.OpenerDirector | None = None,
) -> DomainSearchResult:
    """Search service domains using online v2fly lists plus live HTML/CSP analysis."""
    raw = str(query or "").strip()
    slug, exact_host, probe_url = _parse_query(raw)
    if not slug and not exact_host:
        return DomainSearchResult(
            query=raw,
            suggestions=[],
            already_present=[],
            sources_used=[],
            warning="Введите название сервиса (например, figma) или адрес сайта (miro.com).",
        )

    eff_opener = opener if opener is not None else _build_opener(proxy_port=proxy_port, use_proxy=use_proxy)
    sources_used: list[str] = []
    warnings: list[str] = []
    merged: dict[str, DomainSuggestion] = {}

    exact_root = _to_root_domain(exact_host) if exact_host else ""
    is_umbrella_subdomain = bool(
        exact_host
        and exact_root
        and exact_root in _UMBRELLA_DOMAINS
        and exact_host != exact_root
        and _is_valid_hostname(exact_host)
    )

    v2_domains: list[str] = []
    v2_found = False
    if is_umbrella_subdomain:
        if not _is_direct_or_ru(exact_host):
            merged[exact_host] = DomainSuggestion(domain=exact_host, recommended=True, source="input")
            sources_used.append("input")
    else:
        v2_domains, v2_found = fetch_v2fly_domains(
            slug,
            eff_opener,
            base_url=v2fly_base_url,
        )
        if v2_domains:
            sources_used.append("v2fly")
            for dom in v2_domains:
                merged[dom] = DomainSuggestion(domain=dom, recommended=True, source="v2fly")

    live_err = ""
    if force_live or (not is_umbrella_subdomain and len(v2_domains) <= 1):
        live_list, live_err = probe_live_site_domains(probe_url, slug, eff_opener)
        if live_list:
            sources_used.append("live")
            for item in live_list:
                if is_umbrella_subdomain and (item.domain == exact_root or item.domain in _UMBRELLA_DOMAINS):
                    continue
                prev = merged.get(item.domain)
                if prev is None:
                    merged[item.domain] = item
                else:
                    merged[item.domain] = DomainSuggestion(
                        domain=item.domain,
                        recommended=(prev.recommended or item.recommended),
                        source=prev.source,
                    )
        elif live_err and not v2_domains and not is_umbrella_subdomain:
            warnings.append(f"Не удалось загрузить страницу сайта: {live_err}")

    if not merged and exact_host and _is_valid_hostname(exact_host) and not _is_direct_or_ru(exact_host):
        root = _to_root_domain(exact_host) or exact_host
        merged[root] = DomainSuggestion(domain=root, recommended=True, source="input")
        sources_used.append("input")
    elif not merged and not v2_found and not warnings:
        warnings.append(
            "В базе v2fly сервис не найден, а сайт не ответил. Попробуйте ввести точный домен (например, app.example.com)."
        )

    if live_err and not use_proxy and not merged:
        warnings.append("Совет: включите ErgoProxy перед поиском, чтобы проверять заблокированные сайты.")

    existing_pool = set(DEFAULT_PROXY_DOMAINS) | set(normalize_domain_list(list(existing_domains)))
    already_present: list[str] = []
    suggestions: list[DomainSuggestion] = []

    ordered_keys = _collapse_redundant_subdomains(merged.keys())
    for dom in ordered_keys:
        item = merged[dom]
        if _matches_domain_or_parent(item.domain, existing_pool):
            already_present.append(item.domain)
        else:
            suggestions.append(item)

    suggestions.sort(key=lambda s: (0 if s.recommended else 1, s.domain))
    already_present.sort()

    return DomainSearchResult(
        query=raw,
        suggestions=suggestions,
        already_present=already_present,
        sources_used=sources_used,
        warning=" ".join(warnings).strip(),
    )
