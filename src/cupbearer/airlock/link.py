from __future__ import annotations

import ipaddress
import re
import socket
import threading
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse

import httpx

from ..models import Artifact, ExecEvent, ForensicBundle, NetworkActivity, RenderedPage
from .pdf import prompt_injection_hits

HIDDEN_HTML_RE = re.compile(
    r"<(?P<tag>[a-z0-9]+)[^>]*style=[\"'][^\"']*"
    r"(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|pt|em)?\b|visibility\s*:\s*hidden)"
    r"[^\"']*[\"'][^>]*>(?P<body>[^<]{3,240})</(?P=tag)>",
    re.IGNORECASE | re.DOTALL,
)
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
ACTIVE_HTML_RE = re.compile(r"<script|javascript:|<meta[^>]+http-equiv\s*=\s*[\"']?refresh|<(?:iframe|frame|object|embed)\b|<[^>]+on(?:load|click|error|focus|mouseover|submit|hashchange|popstate)\s*=", re.IGNORECASE)
DNS_PIN_LOCK = threading.Lock()


def _normalized_host(host) -> str:
    if isinstance(host, bytes):
        host = host.decode("ascii", errors="ignore")
    return str(host).strip("[]").rstrip(".").lower()


def public_url_resolution(url: str):
    try:
        parsed = httpx.URL(url)
        raw_host = parsed.raw_host.decode("ascii").lower()
        host = _normalized_host(parsed.raw_host)
        default_port = {"http": 80, "https": 443}.get(parsed.scheme)
        if (not default_port or not host or "*" in host or "%" in host or parsed.userinfo
                or parsed.port not in {None, default_port} or raw_host != raw_host.rstrip(".")):
            return None
        if host in {"localhost", "api.sprites.dev"} or host.endswith(".internal"):
            return None
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        if not infos:
            return None
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if not ip.is_global or ip.is_multicast:
                return None
        return host, infos
    except (httpx.InvalidURL, OSError, ValueError):
        return None


def _pin_port(sockaddr, port, family):
    if port is None:
        port = 0
    if isinstance(port, str):
        try:
            port = socket.getservbyname(port)
        except OSError:
            port = 0
    if family == socket.AF_INET:
        return (sockaddr[0], port)
    if family == socket.AF_INET6:
        flowinfo = sockaddr[2] if len(sockaddr) > 2 else 0
        scopeid = sockaddr[3] if len(sockaddr) > 3 else 0
        return (sockaddr[0], port, flowinfo, scopeid)
    return sockaddr


@contextmanager
def pinned_dns(pins: dict):
    original = socket.getaddrinfo

    def pinned_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        key = _normalized_host(host)
        if key not in pins:
            return original(host, port, family, type, proto, flags)
        resolved = []
        for inf_family, inf_type, inf_proto, canonname, sockaddr in pins[key]:
            if family and inf_family != family:
                continue
            if type and inf_type != type:
                continue
            if proto and inf_proto != proto:
                continue
            resolved.append((
                inf_family, inf_type, inf_proto, canonname,
                _pin_port(sockaddr, port, inf_family),
            ))
        if not resolved:
            raise socket.gaierror(socket.EAI_NONAME, "pinned public address unavailable")
        return resolved

    with DNS_PIN_LOCK:
        socket.getaddrinfo = pinned_getaddrinfo
        try:
            yield
        finally:
            socket.getaddrinfo = original


def is_public_http_url(url: str) -> bool:
    return public_url_resolution(url) is not None


def extract_hidden_html(body: str) -> list[str]:
    hidden: list[str] = []
    for match in HIDDEN_HTML_RE.finditer(body):
        snippet = " ".join(match.group("body").split())[:140]
        if snippet:
            hidden.append(snippet)
    for match in HTML_COMMENT_RE.finditer(body):
        snippet = " ".join(match.group(1).split())[:140]
        if snippet and prompt_injection_hits(snippet):
            hidden.append(f"HTML comment: {snippet}")
    return hidden


def _host_resolver_rule(url: str, pins: dict) -> str | None:
    try:
        host = _normalized_host(httpx.URL(url).raw_host)
    except (httpx.InvalidURL, UnicodeError, ValueError):
        return None
    infos = pins.get(host) or []
    if not infos:
        return None
    ip = str(infos[0][4][0])
    if ":" in ip and not ip.startswith("["):
        ip = f"[{ip}]"
    return f"MAP {host} {ip}"


def _capture_playwright_screenshot(url: str, outdir: Path, timeout_s: int, pins: dict) -> RenderedPage | None:
    """Capture a headless Chromium screenshot when Playwright is installed in Airlock."""
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    target = outdir / "page-1.png"
    try:
        with sync_playwright() as pw:
            args = ["--no-sandbox", "--disable-dev-shm-usage"]
            if rule := _host_resolver_rule(url, pins):
                args.append(f"--host-resolver-rules={rule}")
            browser = pw.chromium.launch(args=args)
            try:
                page = browser.new_page(viewport={"width": 1024, "height": 720})
                page.goto(url, wait_until="domcontentloaded", timeout=min(timeout_s, 15) * 1000)
                page.screenshot(path=str(target), full_page=False)
            finally:
                browser.close()
        return RenderedPage(page=1, png_path=str(target), width=1024, height=720)
    except (PlaywrightError, OSError, RuntimeError):
        return None


def analyze_link(
    url: str, outdir: Path, artifact: Artifact, timeout: int = 25, max_redirects: int = 5,
    *, link_host: str | None = None,
) -> ForensicBundle:
    bundle = ForensicBundle(artifact=artifact, egress_policy="allowlist-then-deny")
    outdir.mkdir(parents=True, exist_ok=True)
    chain: list[str] = []
    current = url
    pins = {}
    try:
        with pinned_dns(pins), httpx.Client(follow_redirects=False, timeout=timeout, trust_env=False) as client:
            for _ in range(max_redirects + 1):
                if link_host and httpx.URL(current).raw_host.decode("ascii").lower() != link_host:
                    bundle.error = "redirect-outside-airlock-allowlist"
                    break
                resolution = public_url_resolution(current)
                if not resolution:
                    bundle.error = "ssrf-or-scheme-blocked"
                    break
                host, infos = resolution
                pins[host] = infos
                with client.stream("GET", current) as response:
                    chain.append(current)
                    ctype = response.headers.get("content-type", "")
                    if response.is_redirect and response.headers.get("location"):
                        current = str(httpx.URL(current).join(response.headers["location"]))
                        continue
                    content = bytearray()
                    ctype_normalized = ctype.split(";", 1)[0].strip().lower()
                    textual = ctype_normalized.startswith("text/") or ctype_normalized in {"application/xhtml+xml", "application/xml", "text/xml"} or "html" in ctype_normalized
                    if textual:
                        for chunk in response.iter_bytes(chunk_size=8192):
                            remaining = 200001 - len(content)
                            if remaining <= 0:
                                break
                            content.extend(chunk[:remaining])
                            if len(content) >= 200001:
                                break
                    else:
                        bundle.partial_coverage = True
                    if len(content) > 200000:
                        bundle.partial_coverage = True
                        del content[200000:]
                    body = content.decode(response.encoding or "utf-8", errors="replace")
                if response.status_code < 200 or response.status_code >= 400:
                    bundle.error = f"http-status-{response.status_code}"
                bundle.events.append(ExecEvent(type="network", name="link-capture", detail={"status": response.status_code, "chain": chain, "content_type": ctype}))
                bundle.extracted.raw_text_excerpt = body[:4000]
                bundle.hidden_text_hits = extract_hidden_html(body)
                bundle.prompt_injection_hits = prompt_injection_hits(body)
                if ACTIVE_HTML_RE.search(body):
                    bundle.partial_coverage = True
                    bundle.events.append(ExecEvent(type="audit", name="active-html", detail={"coverage": "partial"}))
                bundle.network = NetworkActivity(attempted=True, hosts=[urlparse(u).hostname or "" for u in chain], blocked_hosts=[])
                (outdir / "link-body.txt").write_text(body, encoding="utf-8")
                if "html" in ctype.lower() and not bundle.partial_coverage:
                    shot = _capture_playwright_screenshot(current, outdir, timeout, pins)
                    if shot:
                        bundle.rendered_pages.append(shot)
                break
            else:
                bundle.error = "redirect-limit-exceeded"
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError, LookupError):
        bundle.error = "link-analysis-failed"
    (outdir / "redirect-chain.txt").write_text("\n".join(chain), encoding="utf-8")
    return bundle
