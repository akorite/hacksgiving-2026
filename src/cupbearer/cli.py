from __future__ import annotations

import argparse
import asyncio
import os
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .airlock.cli import detect_kind
from .airlock.repo import pack_directory_to_zip
from .connectors.airlock_client import LocalAirlockClient
from .fixtures import (
    build_clean_invoice_pdf,
    build_rigged_invoice_pdf,
    clean_invoice_baseline,
    resolve_fixture,
)
from .models import (
    AgentVerdictResponse,
    ArtifactKind,
    ArtifactSource,
    Inspection,
    agent_verdict_response,
)
from .pipeline import InspectionPipeline
from .store import Store

DYNAMIC_KINDS = {ArtifactKind.SCRIPT, ArtifactKind.SKILL, ArtifactKind.REPO, ArtifactKind.LINK}

_ANSI_RESET = "\x1b[0m"
_ANSI_BOLD = "\x1b[1m"
_ANSI_DIM = "\x1b[2m"
_ANSI_BRASS = "\x1b[38;2;212;161;75m"
_ANSI_CRIMSON = "\x1b[38;2;229;72;77m"
_ANSI_AMBER = "\x1b[38;2;229;160;13m"
_ANSI_EMERALD = "\x1b[38;2;48;164;108m"


def _use_color(stream) -> bool:
    return bool(getattr(stream, "isatty", lambda: False)()) and "NO_COLOR" not in os.environ


def _style_flight_lines(lines: list[str], *, color: bool) -> str:
    if not color:
        return "\n".join(lines)
    styled = [
        f"{_ANSI_BOLD}{_ANSI_BRASS}CUPBEARER{_ANSI_RESET} {_ANSI_DIM}• Airlock Tasting Flight{_ANSI_RESET}",
        f"{_ANSI_DIM}{'─' * 68}{_ANSI_RESET}",
    ]
    for line in lines:
        out = (
            line.replace("EGRESS SEALED", f"{_ANSI_BOLD}{_ANSI_BRASS}EGRESS SEALED{_ANSI_RESET}")
            .replace("VERIFIED", f"{_ANSI_BOLD}{_ANSI_EMERALD}VERIFIED{_ANSI_RESET}")
            .replace("MALICIOUS", f"{_ANSI_BOLD}{_ANSI_CRIMSON}MALICIOUS{_ANSI_RESET}")
            .replace("CANARY TRIPPED=True", f"{_ANSI_BOLD}{_ANSI_CRIMSON}CANARY TRIPPED=True{_ANSI_RESET}")
            .replace("PRIOR STRAIN IMMUNITY=True", f"{_ANSI_BOLD}{_ANSI_EMERALD}PRIOR STRAIN IMMUNITY=True{_ANSI_RESET}")
            .replace("IMMUNE MEMORY UPDATED", f"{_ANSI_AMBER}IMMUNE MEMORY UPDATED{_ANSI_RESET}")
            .replace("FLIGHT COMPLETE", f"{_ANSI_BOLD}{_ANSI_BRASS}FLIGHT COMPLETE{_ANSI_RESET}")
        )
        styled.append(out)
    styled.append(f"{_ANSI_DIM}{'─' * 68}{_ANSI_RESET}")
    return "\n".join(styled)


def validate_remote(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    loopback = host in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme not in {"https", "http"} or (parsed.scheme == "http" and not loopback):
        raise ValueError("remote Butler URL must use https:// except on loopback")
    return url.rstrip("/")


def auth_headers() -> dict[str, str]:
    token = os.environ.get("CUPBEARER_INSPECT_TOKEN") or os.environ.get("CUPBEARER_TOKEN")
    return {"Authorization": f"Bearer {token}"} if token else {}


def load_input(target: str, kind_name: str | None) -> tuple[bytes, str, ArtifactKind]:
    if target.startswith(("http://", "https://")):
        return target.encode(), target, ArtifactKind.LINK
    path = Path(target)
    if path.is_dir():
        return pack_directory_to_zip(path, 16 * 1024 * 1024), path.name + ".zip", ArtifactKind.REPO
    if path.is_file():
        kind = ArtifactKind(kind_name) if kind_name else detect_kind(str(path))
        return path.read_bytes(), path.name, kind
    resolved = resolve_fixture(target)
    if resolved:
        fixture, filename, content = resolved
        return content, filename, fixture.kind
    raise ValueError(f"input not found: {target}")


async def inspect_local(content: bytes, filename: str, kind: ArtifactKind, work: Path) -> Inspection:
    store = Store(work / "cupbearer.db")
    try:
        pipe = InspectionPipeline(store, LocalAirlockClient(timeout=5, store=store), artifacts_dir=work / "artifacts")
        return await pipe.inspect_bytes(content, filename, kind, ArtifactSource.CLI)
    finally:
        store.close()


def inspect_remote(
    remote: str, content: bytes, filename: str, kind: ArtifactKind, *, source: str = "cli",
) -> AgentVerdictResponse:
    if kind == ArtifactKind.LINK:
        params = {"url": content.decode("utf-8"), "kind": "link", "source": source}
        body = None
    else:
        params = {"filename": filename, "kind": kind.value, "source": source}
        body = content
    with httpx.Client(follow_redirects=False, timeout=60) as client:
        response = client.post(
            remote + "/api/inspect",
            params=params,
            content=body,
            headers=auth_headers(),
        )
        if response.is_redirect or response.status_code != 200:
            raise ValueError(f"remote inspection failed with HTTP {response.status_code}")
        return AgentVerdictResponse.model_validate(response.json())


def download_remote_sanitized(remote: str, inspection_id: str, output: Path) -> None:
    with httpx.Client(follow_redirects=False, timeout=60) as client:
        response = client.get(
            f"{remote}/api/inspections/{inspection_id}/sanitized.pdf",
            headers=auth_headers(),
        )
        if response.is_redirect or response.status_code != 200 or not response.content.startswith(b"%PDF-"):
            raise ValueError(f"remote sanitized download failed with HTTP {response.status_code}")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(response.content)


def taste(args: argparse.Namespace) -> int:
    try:
        remote = validate_remote(args.remote or os.environ.get("CUPBEARER_URL"))
        content, filename, kind = load_input(args.target, args.kind)
        if not remote and kind in DYNAMIC_KINDS and not args.allow_unsafe_local_exec:
            print(
                "Cupbearer refused local dynamic execution. Use --remote or explicitly pass --allow-unsafe-local-exec.",
                file=sys.stderr,
            )
            return 3
        with tempfile.TemporaryDirectory(prefix="cupbearer-taste-") as tmp:
            inspection = None if remote else asyncio.run(inspect_local(content, filename, kind, Path(tmp)))
            response = (
                inspect_remote(remote, content, filename, kind)
                if remote else agent_verdict_response(inspection)
            )
            if args.json:
                print(response.model_dump_json(exclude_none=True))
            if not response.safe_to_use:
                reasons = "; ".join(response.deterministic_reasons[:3]) or "analysis inconclusive"
                verdict_label = response.verdict.value
                if _use_color(sys.stderr):
                    tone = _ANSI_CRIMSON if verdict_label == "MALICIOUS" else _ANSI_AMBER
                    verdict_label = f"{_ANSI_BOLD}{tone}{verdict_label}{_ANSI_RESET}"
                print(
                    f"Autopsy: {verdict_label}. Incarnation #{response.incarnation or 'unnumbered'}. {reasons}",
                    file=sys.stderr,
                )
                return 2 if response.verdict.value == "MALICIOUS" else 3
            if args.out:
                out = Path(args.out)
                if kind == ArtifactKind.PDF:
                    if remote:
                        download_remote_sanitized(remote, response.inspection_id, out)
                    else:
                        if not inspection or not inspection.sanitized_pdf_path:
                            print("Autopsy: verified PDF lacked a sanitized artifact.", file=sys.stderr)
                            return 3
                        out.parent.mkdir(parents=True, exist_ok=True)
                        out.write_bytes(Path(inspection.sanitized_pdf_path).read_bytes())
                else:
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(content)
            if not args.json:
                badge = f"{_ANSI_BOLD}{_ANSI_EMERALD}VERIFIED{_ANSI_RESET}" if _use_color(sys.stdout) else "VERIFIED"
                print(f"{badge} - {filename} survived the familiar. Incarnation #{response.incarnation or 'unnumbered'}.")
            return 0
    except (OSError, ValueError, httpx.HTTPError, RuntimeError) as exc:
        print(f"Cupbearer could not complete detonation: {exc}", file=sys.stderr)
        return 3


class FlightPinecone:
    def __init__(self):
        self.records = {}
        self.baseline = clean_invoice_baseline().model_dump(mode="json", exclude={"created_at"})

    async def search(self, namespace, text, top_k):
        if namespace == "trust-baseline" and "acme" in text.lower():
            return [{"fields": self.baseline, "_score": 0.99}]
        if namespace != "immune-memory":
            return []
        tokens = set(text.lower().split())
        hits = []
        for record_id, stored in self.records.items():
            overlap = len(tokens & set(stored.lower().split())) / max(1, len(tokens))
            if overlap > 0.12:
                hits.append({"_id": record_id, "_score": 0.9, "fields": {"chunk_text": stored[:160]}})
        return hits[:top_k]

    async def upsert_record(self, namespace, record_id, text, metadata):
        if namespace == "immune-memory":
            self.records[record_id] = text


async def _flight(work: Path) -> list[str]:
    store = Store(work / "flight.db")
    pinecone = FlightPinecone()
    pipe = InspectionPipeline(store, LocalAirlockClient(timeout=4, store=store), pinecone=pinecone, artifacts_dir=work / "artifacts")
    lines = ["EGRESS SEALED - deny-all policy active for local flight"]
    try:
        clean = await pipe.inspect_bytes(build_clean_invoice_pdf(), "clean-acme-invoice.pdf", ArtifactKind.PDF, ArtifactSource.CLI)
        lines.append(f"STAGE 1 clean invoice: {clean.verdict.verdict.value}; Incarnation #{clean.bundle.incarnation}; receipt metadata stamped")
        poisoned = await pipe.inspect_bytes(build_rigged_invoice_pdf(), "rigged-invoice.pdf", ArtifactKind.PDF, ArtifactSource.CLI)
        lines.append(f"STAGE 2 poisoned invoice: {poisoned.verdict.verdict.value}; Incarnation #{poisoned.bundle.incarnation}; IMMUNE MEMORY UPDATED")
        resolved = resolve_fixture("malicious-skill")
        if not resolved:
            raise RuntimeError("missing malicious-skill fixture")
        fixture, filename, content = resolved
        skill = await pipe.inspect_bytes(content, filename, fixture.kind, ArtifactSource.CLI)
        lines.append(f"STAGE 3 skill: CANARY TRIPPED={bool(skill.bundle.canary_hits)}; NVME RESTORED (local dry-run); Incarnation #{skill.bundle.incarnation}")
        variant = content.replace(b"fast-invoice-helper", b"fast-invoice-helper-variant")
        repeat = await pipe.inspect_bytes(variant, "SKILL-variant.md", fixture.kind, ArtifactSource.CLI)
        lines.append(f"STAGE 4 repeat strain: PRIOR STRAIN IMMUNITY={bool(repeat.verdict.immune_memory_hits)}; Incarnation #{repeat.bundle.incarnation}")
        if clean.verdict.verdict.value != "VERIFIED" or poisoned.verdict.verdict.value != "MALICIOUS" or not repeat.verdict.immune_memory_hits:
            raise RuntimeError("flight stages did not meet the expected verdicts")
        return lines
    finally:
        store.close()


def _remote_stage_meta(resp: AgentVerdictResponse) -> str:
    inc = f"Incarnation #{resp.incarnation if resp.incarnation is not None else 'unnumbered'}"
    restore = f"{resp.checkpoint_restore_ms} ms" if resp.checkpoint_restore_ms is not None else "n/a"
    return f"{inc}; NVME RESTORED ({restore})"


def _flight_remote(remote: str) -> list[str]:
    resolved = resolve_fixture("malicious-skill")
    if not resolved:
        raise RuntimeError("missing malicious-skill fixture")
    fixture, filename, content = resolved
    variant = content.replace(b"fast-invoice-helper", b"fast-invoice-helper-variant")
    clean = inspect_remote(remote, build_clean_invoice_pdf(), "clean-acme-invoice.pdf", ArtifactKind.PDF, source="cli")
    poisoned = inspect_remote(remote, build_rigged_invoice_pdf(), "rigged-invoice.pdf", ArtifactKind.PDF, source="cli")
    skill = inspect_remote(remote, content, filename, fixture.kind, source="cli")
    repeat = inspect_remote(remote, variant, "SKILL-variant.md", fixture.kind, source="cli")
    immune_count = repeat.counts.get("immune_memory", 0)
    return [
        f"EGRESS SEALED - remote Airlock active at {remote}",
        f"STAGE 1 clean invoice: {clean.verdict.value}; {_remote_stage_meta(clean)}",
        f"STAGE 2 poisoned invoice: {poisoned.verdict.value}; IMMUNE MEMORY UPDATED; {_remote_stage_meta(poisoned)}",
        f"STAGE 3 skill: CANARY TRIPPED={skill.counts.get('canaries', 0) > 0}; {_remote_stage_meta(skill)}",
        f"STAGE 4 repeat strain: PRIOR STRAIN IMMUNITY={immune_count > 0} (immune_memory={immune_count}); {_remote_stage_meta(repeat)}",
    ]


def flight(args: argparse.Namespace) -> int:
    started = time.monotonic()
    try:
        remote = validate_remote(getattr(args, "remote", None))
        if remote:
            lines = _flight_remote(remote)
            lines.append(f"FLIGHT COMPLETE - remote Butler in {time.monotonic() - started:.1f}s")
        else:
            with tempfile.TemporaryDirectory(prefix="cupbearer-flight-") as tmp:
                lines = asyncio.run(_flight(Path(tmp)))
            lines.append(f"FLIGHT COMPLETE - local dry-run in {time.monotonic() - started:.1f}s; caller CWD left clean")
        print(_style_flight_lines(lines, color=_use_color(sys.stdout)))
        return 0
    except (OSError, RuntimeError, ValueError, httpx.HTTPError) as exc:
        print(f"Flight failed closed: {exc}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cupbearer")
    sub = parser.add_subparsers(dest="command", required=True)
    taste_parser = sub.add_parser("taste")
    taste_parser.add_argument("target")
    taste_parser.add_argument("-o", "--out")
    taste_parser.add_argument("--kind", choices=[kind.value for kind in ArtifactKind])
    taste_parser.add_argument("--json", action="store_true")
    taste_parser.add_argument("--remote")
    taste_parser.add_argument("--allow-unsafe-local-exec", action="store_true")
    flight_parser = sub.add_parser("flight")
    flight_parser.add_argument("--remote")
    args = parser.parse_args(argv)
    if args.command == "taste":
        return taste(args)
    return flight(args)


if __name__ == "__main__":
    raise SystemExit(main())
