"""Native direct HTTPS probe and Zapret strategy benchmarking for ErgoProxy."""

from __future__ import annotations

import os
import re
import socket
import ssl
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse


@dataclass(frozen=True)
class TestTarget:
    """Single endpoint tested directly through Zapret (bypassing system proxy/PAC)."""

    name: str
    url: str
    category: str  # "youtube" | "discord" | "other"
    weight: int


@dataclass(frozen=True)
class TargetProbeResult:
    """Outcome of probing a single TestTarget."""

    target: TestTarget
    ok: bool
    status: str  # "ok" | "ssl_error" | "timeout" | "reset" | "error" | "cancelled"
    latency_ms: float
    detail: str = ""


@dataclass(frozen=True)
class StrategyResult:
    """Aggregated benchmark score for one Zapret strategy."""

    strategy: str
    results: list[TargetProbeResult]
    passed: int
    total: int
    yt_passed: int
    yt_total: int
    dc_passed: int
    dc_total: int
    other_passed: int
    other_total: int
    weighted_score: int
    max_score: int
    avg_latency_ms: float
    start_error: str = ""


DEFAULT_TARGETS: tuple[TestTarget, ...] = (
    TestTarget("YouTubeWeb", "https://www.youtube.com", "youtube", 3),
    TestTarget("YouTubeShort", "https://youtu.be", "youtube", 3),
    TestTarget("YouTubeImage", "https://i.ytimg.com", "youtube", 3),
    TestTarget("YouTubeVideoRedirect", "https://redirector.googlevideo.com", "youtube", 3),
    TestTarget("DiscordMain", "https://discord.com", "discord", 3),
    TestTarget("DiscordGateway", "https://gateway.discord.gg", "discord", 3),
    TestTarget("DiscordCDN", "https://cdn.discordapp.com", "discord", 3),
    TestTarget("DiscordUpdates", "https://updates.discord.com", "discord", 3),
    TestTarget("GoogleMain", "https://www.google.com", "other", 1),
    TestTarget("GoogleGstatic", "https://www.gstatic.com", "other", 1),
    TestTarget("CloudflareWeb", "https://www.cloudflare.com", "other", 1),
    TestTarget("CloudflareCDN", "https://cdnjs.cloudflare.com", "other", 1),
)

SUSTAINED_READ_BYTES = 32 * 1024  # Exceeds the 16-20 KB TSPU DPI cutoff threshold.

DISCORD_VOICE_STUN_TARGET = TestTarget(
    "DiscordVoiceUDP",
    "stun://stun.l.google.com:19302",
    "discord",
    3,
)

QUICK_HEALTH_TARGETS: tuple[TestTarget, ...] = (
    TestTarget("YouTubeWeb", "https://www.youtube.com", "youtube", 3),
    TestTarget("YouTubeVideoRedirect", "https://redirector.googlevideo.com", "youtube", 3),
    TestTarget("DiscordMain", "https://discord.com", "discord", 3),
    TestTarget("DiscordGateway", "https://gateway.discord.gg", "discord", 3),
    DISCORD_VOICE_STUN_TARGET,
)

INTERNET_SANITY_URL = "https://ya.ru"
INTERNET_SANITY_URLS: tuple[str, ...] = (INTERNET_SANITY_URL, "https://vk.com")

FAST_STRATEGY_PRIORITY: tuple[str, ...] = (
    "general (ALT11)",
    "general (ALT10)",
    "general (ALT6)",
    "general (ALT4)",
    "general (FAKE TLS AUTO)",
    "general (FAKE TLS AUTO ALT)",
    "general (SIMPLE FAKE)",
    "general",
)

ProbeFn = Callable[[str, float], tuple[bool, str, float, str]]

_SSL_CTX_LOCK = threading.Lock()
_SSL_CTX: ssl.SSLContext | None = None


def _get_ssl_context() -> ssl.SSLContext:
    """Return a lazily initialized shared default SSLContext (avoids repeated CryptoAPI loads)."""
    global _SSL_CTX
    if _SSL_CTX is None:
        with _SSL_CTX_LOCK:
            if _SSL_CTX is None:
                _SSL_CTX = ssl.create_default_context()
    return _SSL_CTX


def categorize_target(name: str, url: str) -> tuple[str, int]:
    """Classify a target into youtube/discord/other with corresponding ranking weight."""
    hay = f"{name} {url}".lower()
    if any(k in hay for k in ("youtube", "youtu.be", "ytimg", "googlevideo")):
        return ("youtube", 3)
    if "discord" in hay:
        return ("discord", 3)
    return ("other", 1)


def load_test_targets(zapret_dir: Path) -> list[TestTarget]:
    """Parse HTTP/HTTPS endpoints from zapret/utils/targets.txt, skipping PING-only lines."""
    targets_file = zapret_dir / "utils" / "targets.txt"
    if not targets_file.is_file():
        return list(DEFAULT_TARGETS)

    parsed: list[TestTarget] = []
    seen_urls: set[str] = set()
    try:
        lines = targets_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return list(DEFAULT_TARGETS)

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r'^(\w+)\s*=\s*"([^"]+)"\s*$', line)
        if not m:
            continue
        name, value = m.group(1), m.group(2).strip()
        if not value.lower().startswith(("https://", "http://")):
            continue
        if value in seen_urls:
            continue
        seen_urls.add(value)
        category, weight = categorize_target(name, value)
        parsed.append(TestTarget(name=name, url=value, category=category, weight=weight))

    return parsed if parsed else list(DEFAULT_TARGETS)


def select_fast_strategies(all_strategies: list[str], limit: int = 8) -> list[str]:
    """Return top candidate strategies for fast testing, filling up to limit."""
    by_low = {s.lower(): s for s in all_strategies}
    chosen: list[str] = []
    seen: set[str] = set()

    for pref in FAST_STRATEGY_PRIORITY:
        match = by_low.get(pref.lower())
        if match and match not in seen:
            seen.add(match)
            chosen.append(match)
            if len(chosen) >= limit:
                return chosen

    for s in all_strategies:
        if s not in seen:
            seen.add(s)
            chosen.append(s)
            if len(chosen) >= limit:
                break

    return chosen


def probe_stun_target(
    host: str,
    port: int = 19302,
    timeout: float = 2.0,
) -> tuple[bool, str, float, str]:
    """Perform an RFC 5389 UDP STUN Binding probe (tests Discord/WebRTC voice UDP bypass)."""
    if not host:
        return (False, "error", 0.0, "empty STUN host")

    start = time.monotonic()
    sock: socket.socket | None = None
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
        if not infos:
            return (False, "error", 0.0, "no IPv4 STUN address")
        target_addr = infos[0][4]

        tid = os.urandom(12)
        packet = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + tid
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        deadline = start + max(0.2, timeout)
        for attempt in range(2):
            rem = deadline - time.monotonic()
            if rem <= 0.02:
                break
            step_timeout = min(rem, max(0.2, timeout * 0.55)) if attempt == 0 else rem
            sock.settimeout(step_timeout)
            sock.sendto(packet, target_addr)
            try:
                while True:
                    rem_read = deadline - time.monotonic()
                    if rem_read <= 0.01:
                        raise TimeoutError("STUN timeout")
                    sock.settimeout(rem_read)
                    data, _ = sock.recvfrom(512)
                    if len(data) >= 20 and data[:2] == b"\x01\x01" and data[8:20] == tid:
                        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
                        return (True, "ok", elapsed_ms, "STUN Binding OK")
            except (TimeoutError, socket.timeout):
                if attempt == 0 and (deadline - time.monotonic()) > 0.1:
                    continue
                elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
                return (False, "timeout", elapsed_ms, "STUN UDP timeout")
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        return (False, "timeout", elapsed_ms, "STUN UDP timeout")
    except OSError as exc:
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        return (False, "error", elapsed_ms, str(exc))
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _parse_http_head(head_bytes: bytes) -> tuple[str, int | None, bool, str]:
    lines = head_bytes.decode("ascii", errors="replace").split("\r\n")
    status_line = lines[0].strip() if lines else ""
    parts = status_line.split()
    status_code = parts[1] if len(parts) >= 2 else ""
    content_length: int | None = None
    is_chunked = False
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        vl = v.strip()
        if kl == "content-length":
            try:
                content_length = max(0, int(vl))
            except ValueError:
                pass
        elif kl == "transfer-encoding" and "chunked" in vl.lower():
            is_chunked = True
    return (status_line, content_length, is_chunked, status_code)


def _probe_http_once(
    scheme: str,
    host: str,
    port: int,
    path: str,
    timeout: float,
    target_bytes: int = SUSTAINED_READ_BYTES,
) -> tuple[bool, str, float, str]:
    start = time.monotonic()
    deadline = start + max(0.2, timeout)
    raw_sock: socket.socket | None = None
    conn: socket.socket | None = None
    status_line = ""
    total_bytes = 0
    try:
        raw_sock = socket.create_connection((host, port), timeout=max(0.2, deadline - time.monotonic()))
        raw_sock.settimeout(max(0.1, deadline - time.monotonic()))
        if scheme == "https":
            ctx = _get_ssl_context()
            conn = ctx.wrap_socket(raw_sock, server_hostname=host)
            conn.settimeout(max(0.1, deadline - time.monotonic()))
        else:
            conn = raw_sock

        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: Mozilla/5.0\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        conn.sendall(req)

        header_buf = bytearray()
        headers_parsed = False
        content_length: int | None = None
        is_chunked = False
        body_bytes = 0
        tail_buf = b""

        while total_bytes < target_bytes:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                raise TimeoutError("HTTP read deadline exceeded")
            conn.settimeout(rem)
            chunk = conn.recv(8192)
            if not chunk:
                break
            total_bytes += len(chunk)

            if not headers_parsed:
                header_buf.extend(chunk)
                sep = header_buf.find(b"\r\n\r\n")
                if sep != -1:
                    headers_parsed = True
                    status_line, content_length, is_chunked, status_code = _parse_http_head(
                        bytes(header_buf[:sep])
                    )
                    body_start = bytes(header_buf[sep + 4 :])
                    body_bytes = len(body_start)
                    if status_code in ("204", "304"):
                        break
                    if content_length is not None and body_bytes >= content_length:
                        break
                    if is_chunked:
                        tail_buf = body_start[-16:]
                        if body_start.startswith(b"0\r\n\r\n") or tail_buf.endswith(b"\r\n0\r\n\r\n"):
                            break
                elif len(header_buf) > 32768:
                    break
            else:
                body_bytes += len(chunk)
                if content_length is not None and body_bytes >= content_length:
                    break
                if is_chunked:
                    tail_buf = (tail_buf + chunk)[-16:]
                    if tail_buf.endswith(b"\r\n0\r\n\r\n"):
                        break

        if not headers_parsed and header_buf.startswith(b"HTTP/"):
            status_line = bytes(header_buf).split(b"\r\n", 1)[0].decode("ascii", errors="replace").strip()

        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        if status_line.startswith("HTTP/"):
            return (True, "ok", elapsed_ms, status_line)
        return (False, "reset", elapsed_ms, "empty or non-HTTP response")
    except ssl.SSLError as exc:
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        return (False, "ssl_error", elapsed_ms, str(exc))
    except (TimeoutError, socket.timeout) as exc:
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        if status_line.startswith("HTTP/"):
            return (False, "dpi_stall", elapsed_ms, f"stalled after {total_bytes}B: {exc}")
        return (False, "timeout", elapsed_ms, str(exc))
    except ConnectionResetError as exc:
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        tag = "dpi_stall" if status_line.startswith("HTTP/") else "reset"
        return (False, tag, elapsed_ms, str(exc))
    except OSError as exc:
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        return (False, "error", elapsed_ms, str(exc))
    finally:
        for s in (conn, raw_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def probe_https_target(url: str, timeout: float = 3.2) -> tuple[bool, str, float, str]:
    """Perform a sustained 32KB direct GET or UDP STUN probe bypassing Windows PAC/proxy."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if not host:
        return (False, "error", 0.0, "empty host")

    if scheme == "stun":
        return probe_stun_target(host, parsed.port or 19302, timeout=min(timeout, 2.0))

    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    res = _probe_http_once(scheme, host, port, path, timeout)
    # Mirror browser behavior after Zapret's wssize-retry.lua intentionally drops the 1st packet on googlevideo.
    if (
        (host == "googlevideo.com" or host.endswith(".googlevideo.com"))
        and not res[0]
        and res[1] in ("reset", "dpi_stall")
    ):
        time.sleep(0.05)
        return _probe_http_once(scheme, host, port, path, timeout)
    return res


def check_internet_alive(
    timeout: float = 2.0,
    probe_fn: ProbeFn = probe_https_target,
) -> bool:
    """Return True if a direct domestic endpoint responds (basic connectivity check)."""
    ok, _, _, _ = probe_fn(INTERNET_SANITY_URL, timeout)
    return ok


def evaluate_targets(
    targets: list[TestTarget] | tuple[TestTarget, ...],
    timeout: float = 3.2,
    max_workers: int = 8,
    cancel_event: threading.Event | None = None,
    probe_fn: ProbeFn = probe_https_target,
) -> list[TargetProbeResult]:
    """Probe all targets concurrently and return results in original target order."""
    if not targets:
        return []

    def _run_one(t: TestTarget) -> TargetProbeResult:
        if cancel_event is not None and cancel_event.is_set():
            return TargetProbeResult(target=t, ok=False, status="cancelled", latency_ms=0.0)
        ok, status, latency_ms, detail = probe_fn(t.url, timeout)
        return TargetProbeResult(
            target=t,
            ok=ok,
            status=status,
            latency_ms=latency_ms,
            detail=detail,
        )

    workers = max(1, min(max_workers, len(targets)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(_run_one, targets))


def quick_health_check(
    timeout: float = 3.2,
    cancel_event: threading.Event | None = None,
    probe_fn: ProbeFn = probe_https_target,
) -> tuple[bool, bool, list[TargetProbeResult]]:
    """Verify baseline internet connectivity and full YT (32KB) + Discord (32KB + Voice UDP) health."""
    sanity_targets = [
        TestTarget(f"InternetSanity{i + 1}", url, "other", 1)
        for i, url in enumerate(INTERNET_SANITY_URLS)
    ]
    all_targets = [*sanity_targets, *QUICK_HEALTH_TARGETS]
    all_probes = evaluate_targets(
        all_targets,
        timeout=timeout,
        max_workers=len(all_targets),
        cancel_event=cancel_event,
        probe_fn=probe_fn,
    )
    n_sanity = len(sanity_targets)
    internet_ok = any(p.ok for p in all_probes[:n_sanity])
    dpi_results = all_probes[n_sanity:]
    by_name = {r.target.name: r for r in dpi_results}

    yt_passed = sum(1 for r in dpi_results if r.ok and r.target.category == "youtube")
    dc_passed = sum(1 for r in dpi_results if r.ok and r.target.category == "discord")
    dc_total = sum(1 for r in dpi_results if r.target.category == "discord")

    yt_web_ok = by_name["YouTubeWeb"].ok if "YouTubeWeb" in by_name else (yt_passed >= 1)
    dc_main_ok = by_name["DiscordMain"].ok if "DiscordMain" in by_name else (dc_passed >= 1)
    dc_voice_ok = by_name["DiscordVoiceUDP"].ok if "DiscordVoiceUDP" in by_name else True

    zapret_ok = (
        yt_passed >= 1
        and yt_web_ok
        and dc_main_ok
        and dc_voice_ok
        and dc_passed >= (2 if dc_total >= 2 else 1)
    )
    return (internet_ok, zapret_ok, dpi_results)


def summarize_strategy_result(
    strategy: str,
    results: list[TargetProbeResult],
    start_error: str = "",
) -> StrategyResult:
    """Compute weighted scores and category counts for a strategy run."""
    yt_total = sum(1 for r in results if r.target.category == "youtube")
    yt_passed = sum(1 for r in results if r.ok and r.target.category == "youtube")
    dc_total = sum(1 for r in results if r.target.category == "discord")
    dc_passed = sum(1 for r in results if r.ok and r.target.category == "discord")
    other_total = sum(1 for r in results if r.target.category == "other")
    other_passed = sum(1 for r in results if r.ok and r.target.category == "other")

    passed = sum(1 for r in results if r.ok)
    total = len(results)
    max_score = sum(r.target.weight for r in results)
    weighted_score = sum(r.target.weight for r in results if r.ok)

    ok_latencies = [r.latency_ms for r in results if r.ok and r.latency_ms > 0]
    avg_latency_ms = round(sum(ok_latencies) / len(ok_latencies), 1) if ok_latencies else 9999.0

    return StrategyResult(
        strategy=strategy,
        results=results,
        passed=passed,
        total=total,
        yt_passed=yt_passed,
        yt_total=yt_total,
        dc_passed=dc_passed,
        dc_total=dc_total,
        other_passed=other_passed,
        other_total=other_total,
        weighted_score=weighted_score,
        max_score=max_score,
        avg_latency_ms=avg_latency_ms,
        start_error=start_error,
    )


def rank_strategy_results(results: list[StrategyResult]) -> list[StrategyResult]:
    """Sort strategy results from best to worst."""
    return sorted(
        results,
        key=lambda r: (
            not bool(r.start_error),
            r.weighted_score,
            r.passed,
            -r.avg_latency_ms,
        ),
        reverse=True,
    )


def benchmark_strategies(
    strategies: list[str],
    start_strategy_fn: Callable[[str], None],
    stop_strategy_fn: Callable[[], None],
    targets: list[TestTarget] | tuple[TestTarget, ...],
    *,
    stop_on_perfect: bool = False,
    settle_seconds: float = 0.6,
    probe_timeout: float = 3.2,
    cancel_event: threading.Event | None = None,
    on_progress: Callable[[int, int, str, StrategyResult | None], None] | None = None,
    probe_fn: ProbeFn = probe_https_target,
) -> list[StrategyResult]:
    """Benchmark multiple Zapret strategies sequentially and return ranked results."""
    collected: list[StrategyResult] = []
    total = len(strategies)

    for idx, strategy in enumerate(strategies, start=1):
        if cancel_event is not None and cancel_event.is_set():
            break

        if on_progress is not None:
            on_progress(idx, total, strategy, None)

        res: StrategyResult
        try:
            start_strategy_fn(strategy)
            if settle_seconds > 0:
                if cancel_event is not None:
                    if cancel_event.wait(settle_seconds):
                        break
                else:
                    time.sleep(settle_seconds)

            if cancel_event is not None and cancel_event.is_set():
                break

            probe_results = evaluate_targets(
                targets,
                timeout=probe_timeout,
                cancel_event=cancel_event,
                probe_fn=probe_fn,
            )
            if cancel_event is not None and cancel_event.is_set():
                break
            res = summarize_strategy_result(strategy, probe_results)
        except Exception as exc:
            placeholder = [
                TargetProbeResult(target=t, ok=False, status="error", latency_ms=0.0)
                for t in targets
            ]
            res = summarize_strategy_result(strategy, placeholder, start_error=str(exc))
        finally:
            try:
                stop_strategy_fn()
            except Exception:
                pass

        collected.append(res)
        if on_progress is not None:
            on_progress(idx, total, strategy, res)

        if (
            stop_on_perfect
            and res.yt_total > 0
            and res.dc_total > 0
            and res.yt_passed == res.yt_total
            and res.dc_passed == res.dc_total
        ):
            break

    return rank_strategy_results(collected)
