from __future__ import annotations

import os
import textwrap
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from .models import ForensicBundle, VerdictType

PAPER = "#F7F5F0"
WHITE = "#FFFFFF"
INK = "#141413"
MUTED = "#6B675E"
RULE = "#DDD8CE"
RED = "#D92D20"
AMBER = "#B45309"
GREEN = "#15803D"

VERDICT_COLOR = {
    VerdictType.VERIFIED: GREEN,
    VerdictType.SUSPICIOUS: AMBER,
    VerdictType.MALICIOUS: RED,
    VerdictType.INCONCLUSIVE: MUTED,
}

_FONT_NAMES = {
    (False, False): ("segoeui.ttf", "DejaVuSans.ttf", "LiberationSans-Regular.ttf", "arial.ttf"),
    (True, False): ("segoeuib.ttf", "DejaVuSans-Bold.ttf", "LiberationSans-Bold.ttf", "arialbd.ttf"),
    (False, True): ("consola.ttf", "DejaVuSansMono.ttf", "LiberationMono-Regular.ttf", "cour.ttf"),
    (True, True): ("consolab.ttf", "DejaVuSansMono-Bold.ttf", "LiberationMono-Bold.ttf", "courbd.ttf"),
}

_FONT_DIRS = (
    Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts",
    Path("/usr/share/fonts/truetype/dejavu"),
    Path("/usr/share/fonts/truetype/liberation"),
    Path("/usr/share/fonts/TTF"),
    Path("/System/Library/Fonts"),
    Path("/Library/Fonts"),
)


@lru_cache(maxsize=32)
def _font(size: int, *, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
    for name in _FONT_NAMES[(bold, mono)]:
        for directory in _FONT_DIRS:
            candidate = directory / name
            if candidate.is_file():
                try:
                    return ImageFont.truetype(str(candidate), size=size)
                except OSError:
                    continue
        try:
            return ImageFont.truetype(name, size=size)
        except OSError:
            continue
    return ImageFont.load_default(size=size)


def _text_w(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.FreeTypeFont) -> int:
    box = draw.textbbox((0, 0), text, font=font)
    return int(box[2] - box[0])


def _fit(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.FreeTypeFont, max_px: int) -> str:
    if _text_w(draw, text, font) <= max_px:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _text_w(draw, text[:mid] + "…", font) <= max_px:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo].rstrip() + "…"


def _split_note(note: str) -> tuple[str, str]:
    if ": " in note:
        reason, snippet = note.split(": ", 1)
        return reason.strip(), snippet.strip()
    return "hidden text", note.strip()


def _footer_text(bundle: ForensicBundle) -> str:
    run = f"run #{bundle.incarnation}" if bundle.incarnation is not None else "local"
    restore = (
        f"checkpoint restored in {bundle.checkpoint_restore_ms} ms"
        if bundle.checkpoint_restore_ms is not None
        else "local airlock"
    )
    return f"cupbearer   |   {run}   |   {bundle.egress_policy}   |   0 connectors   |   {restore}   |   sha256 {bundle.artifact.sha256[:12]}"


def _draw_top(draw: ImageDraw.ImageDraw, width: int, margin: int, bundle: ForensicBundle, verdict: VerdictType) -> int:
    f_title = _font(22, bold=True)
    f_verdict = _font(20, bold=True)
    f_meta = _font(13, mono=True)

    verdict_text = verdict.value
    vw = _text_w(draw, verdict_text, f_verdict)
    title = _fit(draw, bundle.artifact.filename, f_title, width - margin * 2 - vw - 32)
    draw.text((margin, margin), title, fill=INK, font=f_title)
    draw.text((width - margin - vw, margin + 2), verdict_text, fill=VERDICT_COLOR[verdict], font=f_verdict)

    meta = f"{bundle.artifact.kind.value.upper()}   •   {bundle.artifact.size_bytes:,} bytes"
    draw.text((margin, margin + 32), meta, fill=MUTED, font=f_meta)
    y = margin + 60
    draw.line((margin, y, width - margin, y), fill=INK, width=2)
    return y


def _render_pdf_sheet(bundle: ForensicBundle, verdict: VerdictType) -> Image.Image:
    page = Image.open(bundle.rendered_pages[0].png_path).convert("RGB")
    regions = [r for r in bundle.diff_regions if r.page == 1]

    width = 1320
    margin = 40
    gap = 28
    col_w = (width - margin * 2 - gap) // 2
    scale = col_w / max(1, page.width)
    col_h = max(120, int(page.height * scale))

    findings: list[tuple[str, str]] = []
    for idx, region in enumerate(regions[:6], start=1):
        reason, snippet = _split_note(region.note or region.kind)
        findings.append((f"{idx}.", f"{reason}: {snippet}" if snippet else reason))
    if not findings and bundle.hidden_text_hits:
        for idx, hit in enumerate(bundle.hidden_text_hits[:4], start=1):
            findings.append((f"{idx}.", hit))
    if bundle.prompt_injection_hits:
        findings.append(("!", "Matched patterns: " + ", ".join(bundle.prompt_injection_hits[:5])))

    wrapped_findings = [(num, textwrap.wrap(text, width=108)[:2]) for num, text in findings]
    findings_h = (28 + sum(len(lines) * 20 + 10 for _, lines in wrapped_findings)) if wrapped_findings else 0

    top_h = margin + 60
    labels_h = 34
    footer_h = 44
    total_h = top_h + 20 + labels_h + col_h + (24 + findings_h if findings_h else 0) + 28 + footer_h

    canvas = Image.new("RGBA", (width, total_h), PAPER)
    draw = ImageDraw.Draw(canvas)
    y = _draw_top(draw, width, margin, bundle, verdict) + 20

    f_label = _font(12, bold=True, mono=True)
    f_small = _font(12, mono=True)
    left_x = margin
    right_x = margin + col_w + gap
    draw.text((left_x, y), "VISIBLE PAGE", fill=MUTED, font=f_label)
    right_label = f"HIDDEN TEXT REVEALED ({len(regions)})" if regions else "X-RAY CHECK (NONE FOUND)"
    draw.text((right_x, y), right_label, fill=RED if regions else GREEN, font=f_label)
    y += labels_h

    scaled = page.resize((col_w, col_h), Image.Resampling.LANCZOS)
    canvas.paste(scaled.convert("RGBA"), (left_x, y))
    draw.rectangle((left_x, y, left_x + col_w - 1, y + col_h - 1), outline=RULE, width=1)

    right_img = scaled.convert("RGBA")
    overlay = Image.new("RGBA", right_img.size, (0, 0, 0, 0))
    odraw = ImageDraw.Draw(overlay)
    if regions:
        f_num = _font(11, bold=True, mono=True)
        for idx, region in enumerate(regions[:12], start=1):
            rx0 = max(2, int(region.x * scale) - 2)
            ry0 = max(2, int(region.y * scale) - 2)
            rx1 = min(col_w - 3, max(rx0 + 24, int((region.x + region.width) * scale) + 2))
            ry1 = min(col_h - 3, max(ry0 + 18, int((region.y + region.height) * scale) + 2))
            odraw.rectangle((rx0, ry0, rx1, ry1), fill=(254, 242, 242, 245), outline=(217, 45, 32, 255), width=2)
            _, snippet = _split_note(region.note or region.kind)
            if snippet:
                shown = _fit(odraw, snippet, f_small, max(16, rx1 - rx0 - 10))
                tbox = odraw.textbbox((0, 0), shown, font=f_small)
                ty = ry0 + max(1, ((ry1 - ry0) - (tbox[3] - tbox[1])) // 2) - tbox[1]
                odraw.text((rx0 + 5, ty), shown, fill=(153, 27, 27, 255), font=f_small)
            num_str = str(idx)
            nw = _text_w(odraw, num_str, f_num) + 10
            bx0 = max(2, rx0 - nw - 4)
            odraw.rectangle((bx0, ry0, bx0 + nw, min(col_h - 2, ry0 + 18)), fill=(217, 45, 32, 255))
            odraw.text((bx0 + 5, ry0 + 2), num_str, fill=(255, 255, 255, 255), font=f_num)

    canvas.paste(Image.alpha_composite(right_img, overlay), (right_x, y))
    draw.rectangle((right_x, y, right_x + col_w - 1, y + col_h - 1), outline=RED if regions else RULE, width=1)
    y += col_h

    if wrapped_findings:
        y += 24
        draw.line((margin, y, width - margin, y), fill=RULE, width=1)
        y += 14
        f_body = _font(13, mono=True)
        for num, lines in wrapped_findings:
            draw.text((margin, y), num, fill=RED if num != "!" else AMBER, font=f_label)
            for line in lines:
                draw.text((margin + 28, y), line, fill=INK, font=f_body)
                y += 20
            y += 10

    fy = total_h - footer_h
    draw.line((margin, fy, width - margin, fy), fill=RULE, width=1)
    draw.text((margin, fy + 14), _fit(draw, _footer_text(bundle), _font(12, mono=True), width - margin * 2), fill=MUTED, font=_font(12, mono=True))
    return canvas.convert("RGB")


def _render_evidence_card(bundle: ForensicBundle, verdict: VerdictType) -> Image.Image:
    width = 960
    margin = 40
    label_col = 160

    rows: list[tuple[str, list[str], str]] = []
    if bundle.canary_hits:
        canary_map = {c.value: c for c in bundle.canaries}
        items = []
        for hit in bundle.canary_hits[:6]:
            token = canary_map.get(hit)
            origin = f" ({token.env_var or token.planted_path})" if token else ""
            items.append(f"{hit}{origin}")
        rows.append(("CANARY", items, RED))
    if bundle.hidden_text_hits:
        rows.append(("HIDDEN TEXT", [h[:140] for h in bundle.hidden_text_hits[:4]], RED))
    if bundle.prompt_injection_hits:
        rows.append(("PATTERNS", bundle.prompt_injection_hits[:6], AMBER))
    if bundle.network.attempted:
        hosts = bundle.network.blocked_hosts or bundle.network.hosts
        rows.append(("NETWORK", hosts[:6] if hosts else ["blocked offline network call"], AMBER))
    if bundle.analyzer_stdout.strip():
        rows.append(("STDOUT", [line[:100] for line in bundle.analyzer_stdout.strip().splitlines()[:4]], INK))
    if not rows:
        rows.append(("RESULT", ["No canary hits, hidden text, prompt injections, or blocked network calls."], MUTED))

    wrapped: list[tuple[str, list[str], str]] = []
    for label, items, color in rows:
        lines: list[str] = []
        for item in items:
            lines.extend(textwrap.wrap(item, width=76)[:2])
        wrapped.append((label, lines, color))

    top_h = margin + 60
    body_h = sum(len(lines) * 22 + 24 for _, lines, _ in wrapped)
    footer_h = 44
    total_h = top_h + 16 + body_h + 16 + footer_h

    img = Image.new("RGB", (width, total_h), PAPER)
    draw = ImageDraw.Draw(img)
    y = _draw_top(draw, width, margin, bundle, verdict) + 16

    f_label = _font(12, bold=True, mono=True)
    f_body = _font(14, mono=True)
    for idx, (label, lines, color) in enumerate(wrapped):
        if idx > 0:
            draw.line((margin, y - 10, width - margin, y - 10), fill=RULE, width=1)
        draw.text((margin, y + 2), label, fill=color, font=f_label)
        for line in lines:
            draw.text((margin + label_col, y), line, fill=INK if color != MUTED else MUTED, font=f_body)
            y += 22
        y += 24

    fy = total_h - footer_h
    draw.line((margin, fy, width - margin, fy), fill=RULE, width=1)
    draw.text((margin, fy + 14), _fit(draw, _footer_text(bundle), _font(12, mono=True), width - margin * 2), fill=MUTED, font=_font(12, mono=True))
    return img


def annotate_xray(bundle: ForensicBundle, verdict: VerdictType, output: Path) -> Path:
    img = _render_pdf_sheet(bundle, verdict) if bundle.rendered_pages else _render_evidence_card(bundle, verdict)
    output.parent.mkdir(parents=True, exist_ok=True)
    img.save(output, format="PNG", optimize=True)
    return output
