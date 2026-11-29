from __future__ import annotations

import ipaddress
import re
import socket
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


def is_public_http_url(url: str) -> bool:
    try:
        parsed = httpx.URL(url)
        host = parsed.raw_host.decode("ascii").lower()
        default_port = {"http": 80, "https": 443}.get(parsed.scheme)
        if (not default_port or not host or "*" in host or "%" in host or parsed.userinfo
                or parsed.port not in {None, default_port} or host != host.rstrip(".")):
            return False
        if host in {"localhost", "api.sprites.dev"} or host.endswith(".internal"):
            return False
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if not ip.is_global or ip.is_multicast:
                return False
        return bool(infos)
    except (httpx.InvalidURL, OSError, ValueError):
        return False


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


def _capture_playwright_screenshot(url: str, outdir: Path, timeout_s: int) -> RenderedPage | None:
    """Capture a headless Chromium screenshot when Playwright is installed in Airlock."""
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    target = outdir / "page-1.png"
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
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
    """Capture link metadata, hidden DOM text, and an optional Playwright screenshot."""
    bundle = ForensicBundle(artifact=artifact, egress_policy="allowlist-then-deny")
    outdir.mkdir(parents=True, exist_ok=True)
    chain: list[str] = []
    current = url
    try:
        with httpx.Client(follow_redirects=False, timeout=timeout, trust_env=False) as client:
            for _ in range(max_redirects + 1):
                if link_host and httpx.URL(current).raw_host.decode("ascii").lower() != link_host:
                    bundle.error = "redirect-outside-airlock-allowlist"
                    break
                if not is_public_http_url(current):
                    bundle.error = "ssrf-or-scheme-blocked"
                    break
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
                bundle.network = NetworkActivity(attempted=True, hosts=[urlparse(u).hostname or "" for u in chain], blocked_hosts=[])
                (outdir / "link-body.txt").write_text(body, encoding="utf-8")
                if "html" in ctype.lower():
                    shot = _capture_playwright_screenshot(current, outdir, timeout)
                    if shot:
                        bundle.rendered_pages.append(shot)
                break
            else:
                bundle.error = "redirect-limit-exceeded"
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError, LookupError):
        bundle.error = "link-analysis-failed"
    (outdir / "redirect-chain.txt").write_text("\n".join(chain), encoding="utf-8")
    return bundle
