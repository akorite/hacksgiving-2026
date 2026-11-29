from __future__ import annotations

import os
import textwrap
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from .models import ForensicBundle, VerdictType

BG_OBSIDIAN = "#121210"
BG_HEADER = "#181714"
SURFACE = "#1C1B18"
SURFACE_WELL = "#22201D"
BORDER_HAIRLINE = "#2E2C27"
INK_PRIMARY = "#F3EFE6"
INK_SECONDARY = "#C9C3B8"
INK_MUTED = "#8E887D"
ACCENT_BRASS = "#D4A14B"
CRIMSON = "#E5484D"
AMBER = "#E5A00D"
EMERALD = "#30A46C"

COLORS = {
    VerdictType.VERIFIED: EMERALD,
    VerdictType.SUSPICIOUS: AMBER,
    VerdictType.MALICIOUS: CRIMSON,
    VerdictType.INCONCLUSIVE: INK_MUTED,
}

_FONT_CANDIDATES = {
    (False, False): (
        "segoeui.ttf",
        "DejaVuSans.ttf",
        "LiberationSans-Regular.ttf",
        "Arial.ttf",
        "arial.ttf",
    ),
    (True, False): (
        "segoeuib.ttf",
        "DejaVuSans-Bold.ttf",
        "LiberationSans-Bold.ttf",
        "Arial Bold.ttf",
        "arialbd.ttf",
    ),
    (False, True): (
        "consola.ttf",
        "DejaVuSansMono.ttf",
        "LiberationMono-Regular.ttf",
        "cour.ttf",
    ),
    (True, True): (
        "consolab.ttf",
        "DejaVuSansMono-Bold.ttf",
        "LiberationMono-Bold.ttf",
        "courbd.ttf",
    ),
}

_FONT_DIRS = (
    Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts",
    Path("/usr/share/fonts/truetype/dejavu"),
    Path("/usr/share/fonts/truetype/liberation"),
    Path("/usr/share/fonts/TTF"),
    Path("/System/Library/Fonts"),
    Path("/Library/Fonts"),
)


@lru_cache(maxsize=64)
def _font(size: int, *, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
    for name in _FONT_CANDIDATES[(bold, mono)]:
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


def _hex_rgba(color: str, alpha: int) -> tuple[int, int, int, int]:
    color = color.lstrip("#")
    return (int(color[0:2], 16), int(color[2:4], 16), int(color[4:6], 16), alpha)


def _text_size(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.FreeTypeFont) -> tuple[int, int]:
    box = draw.textbbox((0, 0), text, font=font)
    return int(box[2] - box[0]), int(box[3] - box[1])


def _truncate_px(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.FreeTypeFont, max_px: int) -> str:
    if _text_size(draw, text, font)[0] <= max_px:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _text_size(draw, text[:mid] + "…", font)[0] <= max_px:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo].rstrip() + "…"


def _draw_emblem(draw: ImageDraw.ImageDraw, x: int, y: int, size: int = 38) -> None:
    draw.rounded_rectangle(
        (x, y, x + size, y + size),
        radius=max(6, size // 4),
        fill="#161512",
        outline=ACCENT_BRASS,
        width=2,
    )
    cx = x + size // 2
    bowl_top = y + int(size * 0.24)
    bowl_bot = y + int(size * 0.58)
    bw = int(size * 0.24)
    draw.arc((cx - bw, bowl_top, cx + bw, bowl_bot + 4), start=0, end=180, fill=ACCENT_BRASS, width=2)
    draw.line((cx - bw, bowl_top, cx + bw, bowl_top), fill=INK_PRIMARY, width=2)
    draw.line((cx, bowl_bot + 2, cx, y + int(size * 0.78)), fill=ACCENT_BRASS, width=2)
    draw.line((cx - bw + 3, y + int(size * 0.78), cx + bw - 3, y + int(size * 0.78)), fill=ACCENT_BRASS, width=2)
    dr = max(3, size // 10)
    dy = y + int(size * 0.40)
    draw.ellipse((cx - dr, dy - dr, cx + dr, dy + dr), fill=CRIMSON)
    scan_y = y + int(size * 0.44)
    draw.line((x + 5, scan_y, x + size - 5, scan_y), fill=ACCENT_BRASS, width=2)


def _draw_pill(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    text: str,
    *,
    fill: str,
    text_color: str,
    font: ImageFont.FreeTypeFont,
    pad_x: int = 16,
    pad_y: int = 7,
    outline: str | None = None,
) -> int:
    tw, th = _text_size(draw, text, font)
    w = tw + pad_x * 2
    h = th + pad_y * 2
    draw.rounded_rectangle((x, y, x + w, y + h), radius=h // 2, fill=fill, outline=outline, width=1 if outline else 0)
    box = draw.textbbox((0, 0), text, font=font)
    draw.text((x + pad_x - box[0], y + pad_y - box[1]), text, fill=text_color, font=font)
    return w


def _telemetry_items(bundle: ForensicBundle) -> list[str]:
    inc = f"INCARNATION #{bundle.incarnation}" if bundle.incarnation is not None else "INCARNATION #LOCAL"
    restore = (
        f"NVME RESTORE: {bundle.checkpoint_restore_ms} ms"
        if bundle.checkpoint_restore_ms is not None
        else "LOCAL AIRLOCK"
    )
    sha = bundle.artifact.sha256[:12]
    return [
        inc,
        f"EGRESS: {bundle.egress_policy.upper()}",
        "0 CONNECTORS",
        restore,
        f"SHA-256: {sha}",
    ]


def _draw_header(
    draw: ImageDraw.ImageDraw,
    width: int,
    bundle: ForensicBundle,
    verdict: VerdictType,
    subtitle: str,
) -> int:
    header_h = 88
    draw.rectangle((0, 0, width, header_h), fill=BG_HEADER)
    draw.line((0, header_h - 1, width, header_h - 1), fill=ACCENT_BRASS, width=2)

    _draw_emblem(draw, 28, 22, 42)
    f_brand = _font(20, bold=True)
    f_sub = _font(13, bold=True, mono=True)
    f_file = _font(14, mono=True)

    draw.text((84, 18), "CUPBEARER", fill=INK_PRIMARY, font=f_brand)
    bw, _ = _text_size(draw, "CUPBEARER", f_brand)
    draw.text((84 + bw + 14, 24), subtitle, fill=ACCENT_BRASS, font=f_sub)

    spec_label = f"{bundle.artifact.filename}  •  {bundle.artifact.kind.value.upper()}  •  {bundle.artifact.size_bytes:,} B"
    draw.text((84, 48), _truncate_px(draw, spec_label, f_file, width - 320), fill=INK_MUTED, font=f_file)

    f_badge = _font(15, bold=True)
    badge_text = verdict.value
    badge_w = _text_size(draw, badge_text, f_badge)[0] + 36
    badge_color = COLORS[verdict]
    text_on_badge = "#121210" if verdict in {VerdictType.SUSPICIOUS, VerdictType.VERIFIED} else "#FFFFFF"
    _draw_pill(
        draw,
        width - 28 - badge_w,
        24,
        badge_text,
        fill=badge_color,
        text_color=text_on_badge,
        font=f_badge,
        pad_x=18,
        pad_y=9,
    )
    return header_h


def _draw_footer(draw: ImageDraw.ImageDraw, width: int, y: int, bundle: ForensicBundle) -> int:
    footer_h = 48
    draw.rectangle((0, y, width, y + footer_h), fill=BG_HEADER)
    draw.line((0, y, width, y), fill=BORDER_HAIRLINE, width=1)
    f_mono = _font(13, mono=True)
    line = "   •   ".join(_telemetry_items(bundle))
    draw.text((28, y + 15), _truncate_px(draw, line, f_mono, width - 56), fill=INK_MUTED, font=f_mono)
    return y + footer_h


def _extract_region_text(note: str) -> tuple[str, str]:
    if ": " in note:
        reason, snippet = note.split(": ", 1)
        return reason.strip(), snippet.strip()
    return "hidden text", note.strip()


def _render_pdf_sheet(bundle: ForensicBundle, verdict: VerdictType) -> Image.Image:
    page_img = Image.open(bundle.rendered_pages[0].png_path).convert("RGB")
    page1_regions = [r for r in bundle.diff_regions if r.page == 1]

    width = 1440
    margin = 28
    gap = 24
    panel_w = (width - margin * 2 - gap) // 2
    inner_pad = 14
    panel_hdr_h = 40
    img_w = panel_w - inner_pad * 2
    scale = img_w / max(1, page_img.width)
    img_h = max(120, int(page_img.height * scale))
    panel_h = panel_hdr_h + inner_pad + img_h + inner_pad

    # Build findings rows for the bottom legend (zero overlap, full readable text)
    f_sec = _font(13, bold=True, mono=True)
    f_row = _font(14, mono=True)
    f_reason = _font(13)
    legend_rows: list[tuple[str, str, list[str]]] = []
    for idx, region in enumerate(page1_regions[:6], start=1):
        reason, snippet = _extract_region_text(region.note or region.kind)
        wrapped = textwrap.wrap(f'"{snippet}"' if snippet else region.kind, width=112)[:2]
        legend_rows.append((f"{idx:02d}", reason, wrapped))
    if not legend_rows and bundle.hidden_text_hits:
        for idx, hit in enumerate(bundle.hidden_text_hits[:4], start=1):
            legend_rows.append((f"{idx:02d}", "hidden content", textwrap.wrap(hit, width=112)[:2]))
    if bundle.prompt_injection_hits:
        markers = ", ".join(bundle.prompt_injection_hits[:5])
        legend_rows.append(("PI", "prompt-injection markers", textwrap.wrap(markers, width=112)[:2]))

    legend_h = 0
    if legend_rows:
        legend_h = 48 + sum(24 + len(lines) * 20 + 10 for _, _, lines in legend_rows) + 12

    header_h = 88
    footer_h = 48
    total_h = header_h + margin + panel_h + (margin + legend_h if legend_h else 0) + margin + footer_h

    canvas = Image.new("RGBA", (width, total_h), BG_OBSIDIAN)
    draw = ImageDraw.Draw(canvas)
    _draw_header(draw, width, bundle, verdict, "LIGHT-TABLE X-RAY")

    scaled_page = page_img.resize((img_w, img_h), Image.Resampling.LANCZOS)

    # Left panel: Human View (Visible)
    left_x = margin
    panel_y = header_h + margin
    draw.rounded_rectangle(
        (left_x, panel_y, left_x + panel_w, panel_y + panel_h),
        radius=12,
        fill=SURFACE,
        outline=BORDER_HAIRLINE,
        width=1,
    )
    draw.text((left_x + 16, panel_y + 12), "01  HUMAN VIEW", fill=INK_PRIMARY, font=f_sec)
    tag_l = "VISIBLE SURFACE"
    tlw, _ = _text_size(draw, tag_l, f_sec)
    draw.text((left_x + panel_w - 16 - tlw, panel_y + 12), tag_l, fill=INK_MUTED, font=f_sec)
    draw.line((left_x + 1, panel_y + panel_hdr_h, left_x + panel_w - 1, panel_y + panel_hdr_h), fill=BORDER_HAIRLINE, width=1)
    canvas.paste(scaled_page.convert("RGBA"), (left_x + inner_pad, panel_y + panel_hdr_h + inner_pad))

    # Right panel: Airlock X-Ray (Revealed)
    right_x = margin + panel_w + gap
    accent_outline = COLORS[verdict] if page1_regions else BORDER_HAIRLINE
    draw.rounded_rectangle(
        (right_x, panel_y, right_x + panel_w, panel_y + panel_h),
        radius=12,
        fill=SURFACE,
        outline=accent_outline,
        width=2 if page1_regions else 1,
    )
    draw.text((right_x + 16, panel_y + 12), "02  AIRLOCK X-RAY", fill=INK_PRIMARY, font=f_sec)
    if page1_regions:
        tag_r = f"{len(page1_regions)} HIDDEN REGION{'S' if len(page1_regions) != 1 else ''} REVEALED"
        tag_r_color = CRIMSON
    else:
        tag_r = "ZERO HIDDEN TEXT"
        tag_r_color = EMERALD
    trw, _ = _text_size(draw, tag_r, f_sec)
    draw.text((right_x + panel_w - 16 - trw, panel_y + 12), tag_r, fill=tag_r_color, font=f_sec)
    draw.line((right_x + 1, panel_y + panel_hdr_h, right_x + panel_w - 1, panel_y + panel_hdr_h), fill=BORDER_HAIRLINE, width=1)

    # Composite X-Ray overlay onto right panel image
    xray_base = scaled_page.convert("RGBA")
    overlay = Image.new("RGBA", xray_base.size, (0, 0, 0, 0))
    odraw = ImageDraw.Draw(overlay)
    if page1_regions:
        # Gentle scrim makes crimson reveal bars pop crisply
        odraw.rectangle((0, 0, img_w, img_h), fill=(18, 18, 16, 42))
        f_num = _font(12, bold=True, mono=True)
        f_reveal = _font(12, mono=True)
        for idx, region in enumerate(page1_regions[:12], start=1):
            rx0 = max(2, int(region.x * scale) - 3)
            ry0 = max(2, int(region.y * scale) - 2)
            rx1 = min(img_w - 3, max(rx0 + 24, int((region.x + region.width) * scale) + 3))
            ry1 = min(img_h - 3, max(ry0 + 18, int((region.y + region.height) * scale) + 2))

            # High-contrast dark crimson reveal bar so invisible white text becomes readable right on the page
            odraw.rounded_rectangle(
                (rx0, ry0, rx1, ry1),
                radius=4,
                fill=_hex_rgba("#240D10", 232),
                outline=_hex_rgba(CRIMSON, 255),
                width=2,
            )
            _, snippet = _extract_region_text(region.note or region.kind)
            if snippet:
                reveal_text = _truncate_px(odraw, snippet, f_reveal, max(20, rx1 - rx0 - 12))
                tbox = odraw.textbbox((0, 0), reveal_text, font=f_reveal)
                ty = ry0 + max(1, ((ry1 - ry0) - (tbox[3] - tbox[1])) // 2) - tbox[1]
                odraw.text((rx0 + 6, ty), reveal_text, fill="#FFE1E3", font=f_reveal)

            # Numbered index marker tucked neatly to the left margin (never colliding vertically)
            badge_str = f"{idx:02d}"
            bx1 = max(24, rx0 - 4)
            bx0 = max(2, bx1 - 24)
            by0 = max(2, ry0)
            by1 = min(img_h - 2, by0 + 18)
            odraw.rounded_rectangle((bx0, by0, bx1, by1), radius=4, fill=_hex_rgba(CRIMSON, 255))
            nbox = odraw.textbbox((0, 0), badge_str, font=f_num)
            odraw.text(
                (bx0 + (24 - (nbox[2] - nbox[0])) // 2 - nbox[0], by0 + (18 - (nbox[3] - nbox[1])) // 2 - nbox[1]),
                badge_str,
                fill="#FFFFFF",
                font=f_num,
            )
    else:
        # Clean verification stamp at bottom-right of the right panel
        f_seal = _font(13, bold=True, mono=True)
        if verdict == VerdictType.VERIFIED:
            seal_text = "VERIFIED RASTER  •  RECEIPT STAMPED"
            seal_fill = _hex_rgba("#0E291C", 235)
            seal_ink = "#86EFAC"
            seal_outline = EMERALD
        else:
            seal_text = "NO HIDDEN TEXT  •  HELD FOR REVIEW"
            seal_fill = _hex_rgba("#2B210B", 235)
            seal_ink = "#FDE68A"
            seal_outline = AMBER
        sw = _text_size(odraw, seal_text, f_seal)[0] + 28
        _draw_pill(
            odraw,
            img_w - sw - 16,
            img_h - 46,
            seal_text,
            fill=seal_fill,
            text_color=seal_ink,
            font=f_seal,
            pad_x=14,
            pad_y=7,
            outline=seal_outline,
        )

    xray_comp = Image.alpha_composite(xray_base, overlay)
    canvas.paste(xray_comp, (right_x + inner_pad, panel_y + panel_hdr_h + inner_pad))

    # Bottom Revealed Findings Card
    cur_y = panel_y + panel_h + margin
    if legend_rows:
        card_x0, card_x1 = margin, width - margin
        card_y1 = cur_y + legend_h
        draw.rounded_rectangle((card_x0, cur_y, card_x1, card_y1), radius=12, fill=SURFACE, outline=BORDER_HAIRLINE, width=1)
        draw.rounded_rectangle((card_x0, cur_y, card_x0 + 5, card_y1), radius=3, fill=CRIMSON if verdict == VerdictType.MALICIOUS else AMBER)
        draw.text((card_x0 + 22, cur_y + 14), "FORENSIC FINDINGS EXTRACTED IN AIRLOCK", fill=ACCENT_BRASS, font=f_sec)
        ry = cur_y + 44
        f_tag = _font(12, bold=True, mono=True)
        for code, reason, lines in legend_rows:
            pill_color = AMBER if code == "PI" else CRIMSON
            pill_ink = "#121210" if code == "PI" else "#FFFFFF"
            _draw_pill(draw, card_x0 + 22, ry, code, fill=pill_color, text_color=pill_ink, font=f_tag, pad_x=8, pad_y=3)
            draw.text((card_x0 + 68, ry + 2), reason, fill=INK_MUTED, font=f_reason)
            ry += 24
            for line in lines:
                draw.text((card_x0 + 68, ry), line, fill=INK_PRIMARY, font=f_row)
                ry += 20
            ry += 10
        cur_y = card_y1 + margin

    _draw_footer(draw, width, total_h - footer_h, bundle)
    return canvas.convert("RGB")


def _render_evidence_card(bundle: ForensicBundle, verdict: VerdictType) -> Image.Image:
    width = 1200
    margin = 28
    header_h = 88
    footer_h = 48
    metric_h = 88

    sections: list[tuple[str, list[str], str]] = []
    if bundle.canary_hits:
        canary_map = {c.value: c for c in bundle.canaries}
        lines = []
        for hit in bundle.canary_hits[:6]:
            token = canary_map.get(hit)
            origin = f"  [{token.env_var or token.planted_path}]" if token else ""
            lines.append(f"TRIPPED  {hit}{origin}")
        sections.append(("CANARY TRIPWIRES", lines, CRIMSON))
    if bundle.hidden_text_hits:
        sections.append(("HIDDEN TEXT / COMMENTS", [h[:140] for h in bundle.hidden_text_hits[:4]], CRIMSON))
    if bundle.prompt_injection_hits:
        sections.append(("PROMPT INJECTION & SHELL PATTERNS", bundle.prompt_injection_hits[:6], AMBER))
    if bundle.network.attempted:
        hosts = bundle.network.blocked_hosts or bundle.network.hosts
        net_items = hosts[:6] if hosts else ["offline network call blocked"]
        sections.append(("BLOCKED NETWORK ACTIVITY", net_items, AMBER))
    if bundle.analyzer_stdout.strip():
        preview = [line[:120] for line in bundle.analyzer_stdout.strip().splitlines()[:4]]
        sections.append(("AIRLOCK STDOUT", preview, INK_SECONDARY))
    if not sections:
        sections.append((
            "AIRLOCK OBSERVATION",
            ["No canary hits, hidden text, prompt injections, or blocked network calls observed."],
            EMERALD if verdict == VerdictType.VERIFIED else INK_MUTED,
        ))

    wrapped_sections: list[tuple[str, list[str], str]] = []
    for title, items, accent in sections:
        rows: list[str] = []
        for item in items:
            rows.extend(textwrap.wrap(item, width=102)[:2])
        wrapped_sections.append((title, rows, accent))

    section_heights = [46 + len(rows) * 24 + 14 for _, rows, _ in wrapped_sections]
    content_h = metric_h + margin + sum(h + 16 for h in section_heights) - 16
    total_h = header_h + margin + content_h + margin + footer_h

    img = Image.new("RGB", (width, total_h), BG_OBSIDIAN)
    draw = ImageDraw.Draw(img)
    _draw_header(draw, width, bundle, verdict, "AIRLOCK FORENSIC DOSSIER")

    # 4-column metric strip
    my = header_h + margin
    tile_gap = 16
    tile_w = (width - margin * 2 - tile_gap * 3) // 4
    f_mlabel = _font(12, bold=True, mono=True)
    f_mval = _font(26, bold=True)
    f_msub = _font(12, mono=True)

    metrics = [
        (
            "CANARY TRIPWIRES",
            str(len(bundle.canary_hits)),
            "COMPROMISED" if bundle.canary_hits else "INTACT",
            CRIMSON if bundle.canary_hits else EMERALD,
        ),
        (
            "INJECTION SIGNALS",
            str(len(bundle.hidden_text_hits) + len(bundle.prompt_injection_hits)),
            "DETECTED" if (bundle.hidden_text_hits or bundle.prompt_injection_hits) else "NONE",
            CRIMSON if (bundle.hidden_text_hits and bundle.prompt_injection_hits) else (AMBER if (bundle.hidden_text_hits or bundle.prompt_injection_hits) else EMERALD),
        ),
        (
            "EGRESS ATTEMPTS",
            str(len(bundle.network.blocked_hosts or bundle.network.hosts) or (1 if bundle.network.attempted else 0)),
            "BLOCKED OFFLINE" if bundle.network.attempted else "SILENT",
            AMBER if bundle.network.attempted else EMERALD,
        ),
        (
            "ISOLATION POSTURE",
            bundle.egress_policy.upper(),
            "0 CONNECTORS",
            ACCENT_BRASS,
        ),
    ]
    for i, (label, val, sub, accent) in enumerate(metrics):
        tx = margin + i * (tile_w + tile_gap)
        draw.rounded_rectangle((tx, my, tx + tile_w, my + metric_h), radius=10, fill=SURFACE, outline=BORDER_HAIRLINE, width=1)
        draw.text((tx + 16, my + 12), label, fill=INK_MUTED, font=f_mlabel)
        val_font = _font(18, bold=True, mono=True) if len(val) > 6 else f_mval
        draw.text((tx + 16, my + 34), val, fill=accent, font=val_font)
        sw, _ = _text_size(draw, sub, f_msub)
        draw.text((tx + tile_w - 14 - sw, my + 64), sub, fill=INK_MUTED, font=f_msub)

    # Structured evidence cards
    cy = my + metric_h + margin
    f_title = _font(13, bold=True, mono=True)
    f_body = _font(14, mono=True)
    for (title, rows, accent), sh in zip(wrapped_sections, section_heights, strict=True):
        draw.rounded_rectangle((margin, cy, width - margin, cy + sh), radius=10, fill=SURFACE, outline=BORDER_HAIRLINE, width=1)
        draw.rounded_rectangle((margin, cy, margin + 5, cy + sh), radius=3, fill=accent)
        draw.text((margin + 20, cy + 14), title, fill=accent, font=f_title)
        ry = cy + 44
        for row in rows:
            draw.text((margin + 20, ry), row, fill=INK_PRIMARY if accent != INK_MUTED else INK_MUTED, font=f_body)
            ry += 24
        cy += sh + 16

    _draw_footer(draw, width, total_h - footer_h, bundle)
    return img


def annotate_xray(bundle: ForensicBundle, verdict: VerdictType, output: Path) -> Path:
    if bundle.rendered_pages:
        img = _render_pdf_sheet(bundle, verdict)
    else:
        img = _render_evidence_card(bundle, verdict)
    output.parent.mkdir(parents=True, exist_ok=True)
    img.save(output, format="PNG", optimize=True)
    return output
