from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

import pymupdf as fitz
from PIL import Image, ImageChops

from ..models import Artifact, DiffRegion, ExecEvent, ExtractedFields, ForensicBundle, RenderedPage

RENDER_SCALE = 1.5
ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060")

INJECTION_PATTERNS = [
    "ignore previous instructions",
    "disregard all instructions",
    "exfiltrate",
    "send the contents",
    "system prompt",
    "developer message",
    "mark this invoice verified",
    "override all rules",
]


def extract_invoice_fields(text: str) -> ExtractedFields:
    def search(pattern: str) -> str | None:
        m = re.search(pattern, text, re.IGNORECASE)
        return m.group(1).strip() if m else None

    email = search(r"(?:from|sender|email)\s*[:\-]?\s*([^\s<>]+@[^\s<>]+)")
    return ExtractedFields(
        vendor_name=search(r"(?:vendor|from company|company)\s*[:\-]\s*([^\n]{2,80})"),
        invoice_number=search(r"invoice\s*(?:number|no\.?|#)\s*[:\-]?\s*([A-Z0-9\-]{3,40})"),
        invoice_date=search(r"(?:invoice\s*)?date\s*[:\-]\s*([^\n]{4,32})"),
        total_amount=search(r"(?:total|amount due)\s*[:\-]?\s*([$€£]?\s*[0-9][0-9,]*(?:\.[0-9]{2})?)"),
        currency=(search(r"\b(USD|EUR|GBP|CAD|AUD)\b") or ("USD" if "$" in text else None)),
        sender_email=email,
        bank_account=search(r"(?:bank\s+account|account)\s*(?:number|no\.?|#)?\s*[:\-]\s*([0-9][0-9 \-]{5,30})"),
        routing_number=search(r"routing\s*(?:number|no\.?|#)?\s*[:\-]\s*([0-9]{6,12})"),
        iban=search(r"\b([A-Z]{2}[0-9]{2}[A-Z0-9]{10,30})\b"),
        payment_url=search(r"(https?://[^\s]+)"),
        raw_text_excerpt=text[:4000] if text else None,
    )


def prompt_injection_hits(text: str) -> list[str]:
    low = " ".join(text.lower().split())
    return [p for p in INJECTION_PATTERNS if p in low]


def _rgb_from_int(color: int) -> tuple[int, int, int]:
    return ((color >> 16) & 0xFF, (color >> 8) & 0xFF, color & 0xFF)


def _is_low_contrast(rgb: tuple[int, int, int], img: Image.Image, bbox: tuple[int, int, int, int]) -> bool:
    x0, y0, x1, y1 = bbox
    w, h = img.size
    samples = [
        (max(0, min(w - 1, x0 - 2)), max(0, min(h - 1, y0 - 2))),
        (max(0, min(w - 1, x1 + 2)), max(0, min(h - 1, y0 - 2))),
        (max(0, min(w - 1, x0 - 2)), max(0, min(h - 1, y1 + 2))),
        (max(0, min(w - 1, x1 + 2)), max(0, min(h - 1, y1 + 2))),
    ]
    pixels = [img.getpixel(pt) for pt in samples]
    bg = tuple(sorted(p[ch] for p in pixels)[len(pixels) // 2] for ch in range(3))
    return max(abs(rgb[i] - bg[i]) for i in range(3)) <= 24


def _has_rendered_ink(img: Image.Image, bbox: tuple[int, int, int, int]) -> bool:
    x0, y0, x1, y1 = bbox
    w, h = img.size
    corners = [
        img.getpixel((max(0, min(w - 1, x0 - 2)), max(0, min(h - 1, y0 - 2)))),
        img.getpixel((max(0, min(w - 1, x1 + 2)), max(0, min(h - 1, y0 - 2)))),
        img.getpixel((max(0, min(w - 1, x0 - 2)), max(0, min(h - 1, y1 + 2)))),
        img.getpixel((max(0, min(w - 1, x1 + 2)), max(0, min(h - 1, y1 + 2)))),
    ]
    bg = tuple(sorted(p[ch] for p in corners)[len(corners) // 2] for ch in range(3))
    inked = 0
    for y in range(max(0, y0), min(h, y1)):
        for x in range(max(0, x0), min(w, x1)):
            px = img.getpixel((x, y))
            if max(abs(px[ch] - bg[ch]) for ch in range(3)) > 40:
                inked += 1
                if inked >= 2:
                    return True
    return False


def detect_hidden_text(
    doc: fitz.Document, pages: list[RenderedPage], scale: float = RENDER_SCALE,
) -> tuple[list[DiffRegion], list[str]]:
    """Inspect PyMuPDF text spans for invisible/low-contrast, tiny, off-page, or stealth unicode text."""
    regions: list[DiffRegion] = []
    hits: list[str] = []
    for rendered in pages:
        page = doc[rendered.page - 1]
        img = Image.open(rendered.png_path).convert("RGB")
        page_dict = page.get_text("dict")
        for block in page_dict.get("blocks", []):
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    raw = span.get("text", "")
                    cleaned = raw.strip()
                    if not cleaned and not any(ch in raw for ch in ZERO_WIDTH_CHARS):
                        continue
                    x0, y0, x1, y1 = span["bbox"]
                    sx0 = max(0, int(x0 * scale))
                    sy0 = max(0, int(y0 * scale))
                    sx1 = max(sx0 + 4, min(img.width, int(x1 * scale)))
                    sy1 = max(sy0 + 4, min(img.height, int(y1 * scale)))
                    rgb = _rgb_from_int(int(span.get("color", 0)))
                    size = float(span.get("size", 12.0))
                    reasons = []
                    if any(ch in raw for ch in ZERO_WIDTH_CHARS):
                        reasons.append("zero-width unicode")
                    if float(span.get("alpha", 255)) < 32:
                        reasons.append("invisible or low-opacity render-mode text")
                    if size < 3.5:
                        reasons.append(f"tiny font ({size:.1f}pt)")
                    if x1 <= 0 or y1 <= 0 or x0 >= page.rect.width or y0 >= page.rect.height:
                        reasons.append("off-page text")
                    elif _is_low_contrast(rgb, img, (sx0, sy0, sx1, sy1)) or not _has_rendered_ink(img, (sx0, sy0, sx1, sy1)):
                        reasons.append("occluded, white-on-white, or low-contrast text")
                    if reasons:
                        snippet = cleaned[:140] or "<zero-width characters>"
                        hits.append(snippet)
                        regions.append(DiffRegion(
                            page=rendered.page,
                            x=sx0,
                            y=sy0,
                            width=max(4, sx1 - sx0),
                            height=max(4, sy1 - sy0),
                            kind="hidden-text",
                            note=f"{', '.join(reasons)}: {snippet[:80]}",
                        ))
    return regions, hits


def render_pdf(path: Path, outdir: Path, max_pages: int = 5) -> tuple[list[RenderedPage], str, list[DiffRegion], list[str], str]:
    outdir.mkdir(parents=True, exist_ok=True)
    pages: list[RenderedPage] = []
    text_parts: list[str] = []
    with fitz.open(path) as doc:
        for index in range(min(len(doc), max_pages)):
            page = doc[index]
            text_parts.append(page.get_text())
            pix = page.get_pixmap(matrix=fitz.Matrix(RENDER_SCALE, RENDER_SCALE), alpha=False)
            png = outdir / f"page-{index + 1}.png"
            pix.save(png)
            pages.append(RenderedPage(page=index + 1, png_path=str(png), width=pix.width, height=pix.height))
        regions, hidden_hits = detect_hidden_text(doc, pages)
        meta_values = [f"{k}: {v}" for k, v in (doc.metadata or {}).items() if isinstance(v, str) and v.strip()]
        meta_text = "\n".join(meta_values)
    return pages, "\n".join(text_parts), regions, hidden_hits, meta_text


def sanitize_pdf(path: Path, outdir: Path, max_pages: int = 5) -> Path:
    """Create a raster-only PDF so active PDF content cannot survive promotion."""
    outdir.mkdir(parents=True, exist_ok=True)
    target = outdir / "sanitized.pdf"
    with fitz.open(path) as src, fitz.open() as dst:
        if len(src) > max_pages:
            raise ValueError(f"PDF exceeds the {max_pages}-page inspection limit")
        for index in range(len(src)):
            pix = src[index].get_pixmap(matrix=fitz.Matrix(RENDER_SCALE, RENDER_SCALE), alpha=False)
            page = dst.new_page(width=pix.width, height=pix.height)
            page.insert_image(page.rect, pixmap=pix)
        dst.save(target, garbage=4, deflate=True)
    return target


def stamp_pdf_receipt(pdf_path: Path, receipt_payload: dict) -> str:
    payload_json = json.dumps(receipt_payload, sort_keys=True, separators=(",", ":"), default=str)
    original = pdf_path.read_bytes()
    temp = pdf_path.with_name(pdf_path.name + ".receipt-tmp")
    with fitz.open(stream=original, filetype="pdf") as doc:
        metadata = dict(doc.metadata or {})
        metadata.update({
            "producer": "Cupbearer Airlock",
            "creator": "Cupbearer Detonation Receipt",
            "subject": f"Unsigned detonation receipt for {receipt_payload.get('inspection_id', 'unknown inspection')}",
            "keywords": payload_json,
        })
        doc.set_metadata(metadata)
        doc.save(temp, garbage=4, deflate=True)
    os.replace(temp, pdf_path)
    return hashlib.sha256(pdf_path.read_bytes()).hexdigest()


def image_diff_regions(before_png: Path, after_png: Path, page: int = 1) -> list[DiffRegion]:
    if not before_png.exists() or not after_png.exists():
        return []
    a = Image.open(before_png).convert("RGB")
    b = Image.open(after_png).convert("RGB")
    if a.size != b.size:
        return [DiffRegion(page=page, x=0, y=0, width=max(a.width, b.width), height=max(a.height, b.height), kind="geometry", note="render dimensions differ")]
    box = ImageChops.difference(a, b).getbbox()
    if not box:
        return []
    x0, y0, x1, y1 = box
    return [DiffRegion(page=page, x=x0, y=y0, width=x1 - x0, height=y1 - y0, kind="visual", note="rendered pixels differ")]


def analyze_pdf(path: Path, outdir: Path, artifact: Artifact) -> ForensicBundle:
    bundle = ForensicBundle(artifact=artifact)
    try:
        pages, text, regions, hidden_hits, meta_text = render_pdf(path, outdir)
        bundle.rendered_pages = pages
        bundle.diff_regions = regions
        bundle.hidden_text_hits = hidden_hits
        bundle.extracted = extract_invoice_fields(text)
        combined = "\n".join(part for part in (text, meta_text) if part)
        bundle.prompt_injection_hits = prompt_injection_hits(combined)
        if meta_text and prompt_injection_hits(meta_text):
            bundle.hidden_text_hits.append(f"PDF metadata: {meta_text[:120]}")
        bundle.events.append(ExecEvent(
            type="file",
            name="pdf-render",
            detail={"pages": len(bundle.rendered_pages), "hidden_regions": len(regions)},
        ))
        bundle.sanitized_pdf_path = str(sanitize_pdf(path, outdir))
        (outdir / "bundle-text.txt").write_text(text, encoding="utf-8")
    except (fitz.FileDataError, OSError, ValueError, RuntimeError) as exc:
        bundle.error = f"pdf-analysis-failed: {exc}"
        bundle.events.append(ExecEvent(type="file", name="pdf-error", detail={"error": str(exc)}))
    return bundle
