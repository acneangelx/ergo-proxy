"""Local PAC generator and HTTP server for split-routing browser traffic without TUN."""

from __future__ import annotations

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from typing import Callable

from .constants import (
    ALWAYS_DIRECT_DOMAINS,
    DEFAULT_PROXY_DOMAINS,
    HTTP_PORT,
    PAC_PORT,
    RU_DIRECT_TLDS,
    SOCKS_PORT,
)

logger = logging.getLogger("ErgoProxy")


def _domain_table_js(domains: list[str] | tuple[str, ...]) -> str:
    table = {d.strip().lower(): 1 for d in domains if d and d.strip()}
    return json.dumps(table, ensure_ascii=False, separators=(",", ":"))


def generate_pac_script(
    custom_domains: list[str] | tuple[str, ...] = (),
    server_ips: list[str] | tuple[str, ...] = (),
    http_port: int = HTTP_PORT,
    socks_port: int = SOCKS_PORT,
    proxy_enabled: bool = True,
) -> str:
    """Build a fast FindProxyForURL script for geo-blocked domains -> Xray, all else -> DIRECT."""
    if not proxy_enabled:
        return "function FindProxyForURL(url, host) {\n  return \"DIRECT\";\n}\n"

    proxy_ret = f"PROXY 127.0.0.1:{http_port}; SOCKS5 127.0.0.1:{socks_port}; DIRECT"
    direct_js = _domain_table_js(ALWAYS_DIRECT_DOMAINS)
    custom_js = _domain_table_js(list(custom_domains))
    default_js = _domain_table_js(DEFAULT_PROXY_DOMAINS)
    server_ips_js = _domain_table_js(list(server_ips))
    tlds_set_js = json.dumps(
        {tld.lstrip(".").lower(): 1 for tld in RU_DIRECT_TLDS if tld},
        ensure_ascii=False,
        separators=(",", ":"),
    )

    return f"""var ALWAYS_DIRECT = {direct_js};
var CUSTOM_PROXY = {custom_js};
var DEFAULT_PROXY = {default_js};
var SERVER_IPS = {server_ips_js};
var DIRECT_TLDS_SET = {tlds_set_js};
var PROXY_STR = {json.dumps(proxy_ret)};

function matchesSet(host, table) {{
  if (table[host]) return true;
  var idx = host.indexOf(".");
  while (idx !== -1) {{
    host = host.substring(idx + 1);
    if (table[host]) return true;
    idx = host.indexOf(".");
  }}
  return false;
}}

function isLocalOrInfraIp(h) {{
  if (SERVER_IPS[h]) return true;
  if (h.indexOf(":") !== -1) {{
    return h === "::1" || h.indexOf("fe80:") === 0 || h.indexOf("fc") === 0 || h.indexOf("fd") === 0;
  }}
  var c = h.charCodeAt(0);
  if (c < 48 || c > 57) return false;
  return /^(127\\.|10\\.|192\\.168\\.|169\\.254\\.|26\\.|172\\.(1[6-9]|2\\d|3[01])\\.)/.test(h);
}}

function FindProxyForURL(url, host) {{
  if (!host) return "DIRECT";
  var h = host.toLowerCase();
  var colon = h.indexOf(":");
  if (colon !== -1 && h.charAt(0) !== "[") h = h.substring(0, colon);

  if (isPlainHostName(h) || h === "localhost" || isLocalOrInfraIp(h)) {{
    return "DIRECT";
  }}
  if (matchesSet(h, ALWAYS_DIRECT)) {{
    return "DIRECT";
  }}
  if (matchesSet(h, CUSTOM_PROXY)) {{
    return PROXY_STR;
  }}
  var dot = h.lastIndexOf(".");
  if (dot !== -1 && DIRECT_TLDS_SET[h.substring(dot + 1)]) {{
    return "DIRECT";
  }}
  if (matchesSet(h, DEFAULT_PROXY)) {{
    return PROXY_STR;
  }}
  return "DIRECT";
}}
"""


class _ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False


class PacServer:
    """Embedded HTTP server serving /proxy.pac and /__show restore trigger."""

    def __init__(
        self,
        port: int = PAC_PORT,
        on_show: Callable[[], None] | None = None,
    ) -> None:
        self.port = port
        self._on_show = on_show
        self._lock = Lock()
        self._version: int = 0
        self._pac_body: bytes = generate_pac_script(proxy_enabled=False).encode("utf-8")
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: Thread | None = None

    @property
    def pac_url(self) -> str:
        with self._lock:
            ver = self._version
        return f"http://127.0.0.1:{self.port}/proxy.pac?v={ver}"

    def set_script(self, script: str) -> None:
        with self._lock:
            self._pac_body = script.encode("utf-8")
            self._version += 1

    def get_script_bytes(self) -> bytes:
        with self._lock:
            return self._pac_body

    def is_running(self) -> bool:
        return self._httpd is not None

    def start(self) -> None:
        if self._httpd is not None:
            return
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/__show":
                    if parent._on_show is not None:
                        try:
                            parent._on_show()
                        except Exception:
                            pass
                    body = b"OK"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if path in ("/proxy.pac", "/"):
                    body = parent.get_script_bytes()
                    self.send_response(200)
                    self.send_header(
                        "Content-Type",
                        "application/x-ns-proxy-autoconfig; charset=utf-8",
                    )
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
                    self.send_header("Pragma", "no-cache")
                    self.send_header("Expires", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        self._httpd = _ExclusiveThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self._thread = Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        httpd = self._httpd
        self._httpd = None
        if httpd is not None:
            try:
                httpd.shutdown()
                httpd.server_close()
            except Exception:
                pass
        self._thread = None
