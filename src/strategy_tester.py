"""Native direct HTTPS probe and Zapret strategy benchmarking for ErgoProxy."""

from __future__ import annotations

import re
import socket
import ssl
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

QUICK_HEALTH_TARGETS: tuple[TestTarget, ...] = (
    TestTarget("YouTubeWeb", "https://www.youtube.com", "youtube", 3),
    TestTarget("YouTubeVideoRedirect", "https://redirector.googlevideo.com", "youtube", 3),
    TestTarget("DiscordMain", "https://discord.com", "discord", 3),
)

INTERNET_SANITY_URL = "https://ya.ru"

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


def probe_https_target(url: str, timeout: float = 2.5) -> tuple[bool, str, float, str]:
    """Perform a direct TCP+TLS+HEAD probe bypassing Windows PAC and proxy env vars."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if not host:
        return (False, "error", 0.0, "empty host")

    start = time.monotonic()
    raw_sock: socket.socket | None = None
    conn: socket.socket | None = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        raw_sock.settimeout(timeout)
        if parsed.scheme.lower() == "https":
            ctx = ssl.create_default_context()
            conn = ctx.wrap_socket(raw_sock, server_hostname=host)
            conn.settimeout(timeout)
        else:
            conn = raw_sock

        req = (
            f"HEAD {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: ErgoProxy-Probe/1.0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        conn.sendall(req)
        resp = conn.recv(512)
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        if resp.startswith(b"HTTP/"):
            status_line = resp.split(b"\r\n", 1)[0].decode("ascii", errors="replace").strip()
            return (True, "ok", elapsed_ms, status_line)
        return (False, "reset", elapsed_ms, "empty or non-HTTP response")
    except ssl.SSLError as exc:
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        return (False, "ssl_error", elapsed_ms, str(exc))
    except (TimeoutError, socket.timeout) as exc:
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        return (False, "timeout", elapsed_ms, str(exc))
    except ConnectionResetError as exc:
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 1)
        return (False, "reset", elapsed_ms, str(exc))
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


def check_internet_alive(
    timeout: float = 2.0,
    probe_fn: ProbeFn = probe_https_target,
) -> bool:
    """Return True if a direct domestic endpoint responds (basic connectivity check)."""
    ok, _, _, _ = probe_fn(INTERNET_SANITY_URL, timeout)
    return ok


def evaluate_targets(
    targets: list[TestTarget] | tuple[TestTarget, ...],
    timeout: float = 2.5,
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
    timeout: float = 2.5,
    cancel_event: threading.Event | None = None,
    probe_fn: ProbeFn = probe_https_target,
) -> tuple[bool, bool, list[TargetProbeResult]]:
    """Verify baseline internet connectivity and whether current Zapret unlocks YT + Discord."""
    sanity_target = TestTarget("InternetSanity", INTERNET_SANITY_URL, "other", 1)
    all_probes = evaluate_targets(
        [sanity_target, *QUICK_HEALTH_TARGETS],
        timeout=timeout,
        max_workers=4,
        cancel_event=cancel_event,
        probe_fn=probe_fn,
    )
    internet_ok = all_probes[0].ok if all_probes else False
    dpi_results = all_probes[1:]
    yt_passed = sum(1 for r in dpi_results if r.ok and r.target.category == "youtube")
    dc_passed = sum(1 for r in dpi_results if r.ok and r.target.category == "discord")
    zapret_ok = yt_passed >= 1 and dc_passed >= 1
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
    probe_timeout: float = 2.5,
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
