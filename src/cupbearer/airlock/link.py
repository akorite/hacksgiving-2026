from __future__ import annotations

import html
import ipaddress
import re
import socket
import threading
from contextlib import contextmanager
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

import httpx

from ..models import Artifact, ExecEvent, ForensicBundle, NetworkActivity
from .pdf import prompt_injection_hits

HIDDEN_HTML_RE = re.compile(
    r"<(?P<tag>[a-z0-9]+)[^>]*style=[\"'][^\"']*"
    r"(?:display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|pt|em)?\b|visibility\s*:\s*hidden)"
    r"[^\"']*[\"'][^>]*>(?P<body>[^<]{3,240})</(?P=tag)>",
    re.IGNORECASE | re.DOTALL,
)
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
UNANALYZED_HTML_RE = re.compile(
    r"<(?:script|[^\s/>]+:[^\s/>]+|iframe|frame|object|embed|applet|style|link|img|picture|source|video|audio|track|input|svg|canvas|math|template|details|dialog|noscript)\b"
    r"|[\/\s\"']hidden(?=[\s/>=])|[\/\s\"']on[a-z0-9_-]+\s*=|[\/\s\"']style\s*=|[\/\s\"'](?:src|background|poster)\s*=",
    re.IGNORECASE,
)
META_REFRESH_RE = re.compile(r"<meta[^>]+http-equiv\s*=\s*[\"']?refresh", re.IGNORECASE)
JAVASCRIPT_URL_RE = re.compile(
    r"(?:href|src|action|formaction)\s*=\s*[\"']?\s*j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:",
    re.IGNORECASE,
)


class StaticHTMLEvidenceParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.partial = False

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        local = tag.rsplit(":", 1)[-1]
        if ":" in tag or local in {
            "script", "iframe", "frame", "object", "embed", "applet", "style", "link",
            "img", "picture", "source", "video", "audio", "track", "input", "svg",
            "canvas", "math", "template", "details", "dialog", "noscript",
        }:
            self.partial = True
        for raw_name, raw_value in attrs:
            name = raw_name.lower()
            value = raw_value or ""
            if name.startswith("on") or name in {"style", "src", "background", "poster", "hidden"}:
                self.partial = True
            if local == "meta" and name == "http-equiv" and value.strip().lower() == "refresh":
                self.partial = True
            if name in {"href", "src", "action", "formaction"}:
                compact = "".join(ch for ch in value.lower() if ord(ch) > 32)
                if compact.startswith("javascript:"):
                    self.partial = True

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_data(self, data):
        self.parts.append(data)


def parse_static_html(body: str) -> tuple[str, bool]:
    parser = StaticHTMLEvidenceParser()
    try:
        parser.feed(body)
        parser.close()
    except (ValueError, AssertionError):
        return "", True
    return "".join(parser.parts), parser.partial


def needs_partial_html_coverage(body: str) -> bool:
    decoded = html.unescape(body)
    return bool(
        UNANALYZED_HTML_RE.search(decoded)
        or META_REFRESH_RE.search(decoded)
        or JAVASCRIPT_URL_RE.search(decoded)
    )


DNS_PIN_LOCK = threading.Lock()
PROHIBITED_IPV6_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2001::/32",
        "2002::/16",
        "fec0::/10",
    )
)


def _publicly_routable_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        return False
    return not (ip.version == 6 and any(ip in network for network in PROHIBITED_IPV6_NETWORKS))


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
            if not _publicly_routable_ip(ip):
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


def analyze_link(
    url: str, outdir: Path, artifact: Artifact, timeout: int = 25, max_redirects: int = 5,
    *, link_host: str | None = None,
) -> ForensicBundle:
    bundle = ForensicBundle(artifact=artifact, egress_policy="allowlist-then-deny")
    outdir.mkdir(parents=True, exist_ok=True)
    chain: list[str] = []
    current = url
    pins = {}
    allowed_host = _normalized_host(link_host) if link_host else None
    try:
        with pinned_dns(pins), httpx.Client(follow_redirects=False, timeout=timeout, trust_env=False) as client:
            for _ in range(max_redirects + 1):
                resolution = public_url_resolution(current)
                if not resolution:
                    bundle.error = "ssrf-or-scheme-blocked"
                    break
                host, infos = resolution
                if allowed_host is None:
                    allowed_host = host
                elif host != allowed_host:
                    bundle.error = "redirect-outside-airlock-allowlist"
                    break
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
                    encoding = "utf-16" if content.startswith((bytes([255, 254]), bytes([254, 255]))) else (response.encoding or "utf-8")
                    body = content.decode(encoding, errors="replace")
                if response.status_code < 200 or response.status_code >= 400:
                    bundle.error = f"http-status-{response.status_code}"
                bundle.events.append(ExecEvent(type="network", name="link-capture", detail={"status": response.status_code, "chain": chain, "content_type": ctype}))
                analysis_body = html.unescape(body)
                bundle.extracted.raw_text_excerpt = analysis_body[:4000]
                bundle.hidden_text_hits = extract_hidden_html(analysis_body)
                visible_text, html_partial = parse_static_html(analysis_body)
                bundle.prompt_injection_hits = prompt_injection_hits(visible_text)
                if html_partial or needs_partial_html_coverage(analysis_body) or response.headers.get("refresh"):
                    bundle.partial_coverage = True
                    bundle.events.append(ExecEvent(type="audit", name="active-html", detail={"coverage": "partial"}))
                bundle.network = NetworkActivity(attempted=True, hosts=[urlparse(u).hostname or "" for u in chain], blocked_hosts=[])
                (outdir / "link-body.txt").write_text(body, encoding="utf-8")
                break
            else:
                bundle.error = "redirect-limit-exceeded"
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError, LookupError):
        bundle.error = "link-analysis-failed"
    (outdir / "redirect-chain.txt").write_text("\n".join(chain), encoding="utf-8")
    return bundle
