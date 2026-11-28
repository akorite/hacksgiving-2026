from __future__ import annotations

import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from .models import ForensicBundle, VerdictType

BG_OBSIDIAN = "#121210"
SURFACE = "#1A1917"
INK_PRIMARY = "#F3EFE6"
INK_MUTED = "#9C968B"
ACCENT_BRASS = "#D4A14B"
COLORS = {
    VerdictType.VERIFIED: "#30A46C",
    VerdictType.SUSPICIOUS: "#E5A00D",
    VerdictType.MALICIOUS: "#E5484D",
    VerdictType.INCONCLUSIVE: "#9C968B",
}


def _hex_rgba(color: str, alpha: int) -> tuple[int, int, int, int]:
    color = color.lstrip("#")
    return (int(color[0:2], 16), int(color[2:4], 16), int(color[4:6], 16), alpha)


def _telemetry_line(bundle: ForensicBundle) -> str:
    parts = [f"egress: {bundle.egress_policy}", "0 connectors"]
    if bundle.checkpoint_restore_ms is not None:
        parts.append(f"checkpoint restored in {bundle.checkpoint_restore_ms} ms")
    else:
        parts.append("local airlock")
    return " | ".join(parts)


def _render_evidence_card(bundle: ForensicBundle, verdict: VerdictType) -> Image.Image:
    img = Image.new("RGB", (920, 540), BG_OBSIDIAN)
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default()
    color = COLORS[verdict]

    # Top verdict bar and hairline border
    draw.rectangle((0, 0, img.width - 1, img.height - 1), outline=color, width=6)
    draw.rectangle((6, 6, img.width - 7, 64), fill=SURFACE)
    draw.line((6, 64, img.width - 7, 64), fill=ACCENT_BRASS, width=2)
    draw.text((24, 20), f"{verdict.value}  |  Cupbearer Airlock Forensic Card", fill=color, font=font)
    draw.text((24, 42), f"Specimen: {bundle.artifact.filename} ({bundle.artifact.kind.value})", fill=INK_PRIMARY, font=font)

    y = 84
    draw.text((24, y), _telemetry_line(bundle), fill=ACCENT_BRASS, font=font)
    y += 28

    sections: list[tuple[str, list[str], str]] = []
    if bundle.canary_hits:
        canary_map = {c.value: c for c in bundle.canaries}
        lines = []
        for hit in bundle.canary_hits[:6]:
            token = canary_map.get(hit)
            origin = f" ({token.env_var or token.planted_path})" if token else ""
            lines.append(f"TRIPPED: {hit}{origin}")
        sections.append(("Canary tripwires", lines, "#E5484D"))
    if bundle.hidden_text_hits:
        sections.append(("Hidden text / DOM", [h[:96] for h in bundle.hidden_text_hits[:4]], "#E5484D"))
    if bundle.prompt_injection_hits:
        sections.append(("Prompt injection markers", bundle.prompt_injection_hits[:4], "#E5A00D"))
    if bundle.network.attempted:
        net_line = ", ".join(bundle.network.blocked_hosts or bundle.network.hosts) or "offline network call blocked"
        sections.append(("Network activity", [net_line[:96]], "#E5A00D"))
    if bundle.analyzer_stdout.strip():
        preview = [line[:96] for line in bundle.analyzer_stdout.strip().splitlines()[:4]]
        sections.append(("Airlock stdout", preview, INK_PRIMARY))
    if not sections:
        sections.append(("Observation", ["No canary hits, hidden text, or blocked network activity observed."], INK_MUTED))

    for title, items, item_color in sections:
        if y > img.height - 56:
            break
        draw.text((24, y), title, fill=INK_MUTED, font=font)
        y += 18
        for entry in items:
            for wrapped in textwrap.wrap(entry, width=96)[:2]:
                if y > img.height - 28:
                    break
                draw.text((36, y), wrapped, fill=item_color, font=font)
                y += 16
        y += 12

    return img


def render_wipe_gif(page_png: Path, xray_png: Path, output: Path, max_width: int = 640, frames: int = 12) -> Path:
    page = Image.open(page_png).convert("RGB")
    xray = Image.open(xray_png).convert("RGB")
    width = min(page.width, xray.width, max_width)
    scale = width / max(page.width, xray.width)
    height = max(1, int(min(page.height, xray.height) * scale))
    page = page.resize((width, height), Image.Resampling.LANCZOS)
    xray = xray.resize((width, height), Image.Resampling.LANCZOS)
    frames = max(4, frames)
    images = []
    for index in range(frames):
        phase = index / (frames - 1)
        progress = phase * 2 if phase <= 0.5 else 2 - phase * 2
        divider = int(width * progress)
        frame = page.copy()
        if divider:
            frame.paste(xray.crop((0, 0, divider, height)), (0, 0))
        draw = ImageDraw.Draw(frame)
        x = max(0, min(width - 2, divider))
        draw.rectangle((x, 0, min(width - 1, x + 2), height), fill=ACCENT_BRASS)
        images.append(frame.quantize(colors=128, method=Image.Quantize.MEDIANCUT))
    output.parent.mkdir(parents=True, exist_ok=True)
    images[0].save(
        output,
        save_all=True,
        append_images=images[1:],
        duration=90,
        loop=0,
        optimize=True,
    )
    return output


def annotate_xray(bundle: ForensicBundle, verdict: VerdictType, output: Path) -> Path:
    if not bundle.rendered_pages:
        img = _render_evidence_card(bundle, verdict)
    else:
        base = Image.open(bundle.rendered_pages[0].png_path).convert("RGBA")
        overlay = Image.new("RGBA", base.size, (0, 0, 0, 0))
        odraw = ImageDraw.Draw(overlay)
        font = ImageFont.load_default()
        color = COLORS[verdict]

        for region in bundle.diff_regions:
            if region.page != 1:
                continue
            x0, y0 = max(0, region.x - 4), max(0, region.y - 4)
            x1 = min(base.width - 1, region.x + region.width + 4)
            y1 = min(base.height - 1, region.y + region.height + 4)
            odraw.rectangle((x0, y0, x1, y1), fill=_hex_rgba("#E5484D", 56), outline=_hex_rgba("#E5484D", 240), width=3)
            note = (region.note or region.kind)[:72]
            tag_y = max(46, y0 - 16)
            odraw.rectangle((x0, tag_y, min(base.width - 4, x0 + len(note) * 6 + 12), tag_y + 15), fill=_hex_rgba("#121210", 225))
            odraw.text((x0 + 6, tag_y + 2), note, fill="#F3EFE6", font=font)

        img = Image.alpha_composite(base, overlay).convert("RGB")
        draw = ImageDraw.Draw(img)
        draw.rectangle((0, 0, img.width - 1, img.height - 1), outline=color, width=8)
        draw.rectangle((0, 0, img.width, 44), fill=BG_OBSIDIAN)
        draw.line((0, 44, img.width, 44), fill=ACCENT_BRASS, width=2)
        draw.text((16, 8), f"{verdict.value}  |  Cupbearer X-Ray", fill=color, font=font)
        draw.text((16, 24), _telemetry_line(bundle), fill=INK_MUTED, font=font)

    output.parent.mkdir(parents=True, exist_ok=True)
    img.save(output)
    return output
