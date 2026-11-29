from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from datetime import UTC, datetime
from pathlib import Path

import httpx

from .airlock.pdf import stamp_pdf_receipt
from .annotator import annotate_xray, render_wipe_gif
from .canaries import strip_canary_nonces
from .connectors.llm_client import LLMError
from .models import (
    Artifact,
    ArtifactKind,
    ArtifactSource,
    ChatEntry,
    DetonationReceipt,
    Inspection,
    InspectionStatus,
    TrustBaseline,
    VerdictType,
)
from .store import Store
from .verdict import deterministic_verdict, normalize_vendor, payment_domain

logger = logging.getLogger(__name__)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class InspectionPipeline:
    def __init__(
        self, store: Store, airlock, box=None, pinecone=None, llm=None,
        artifacts_dir: Path = Path("data/artifacts"), *,
        hold_folder_id: str | None = None, verified_folder_id: str | None = None,
        max_artifact_bytes: int = 16 * 1024 * 1024,
    ):
        self.store = store
        self.airlock = airlock
        self.box = box
        self.pinecone = pinecone
        self.llm = llm
        self.artifacts_dir = artifacts_dir
        self.hold_folder_id = hold_folder_id
        self.verified_folder_id = verified_folder_id
        self.max_artifact_bytes = max_artifact_bytes
        self._actions = asyncio.Lock()

    async def inspect_bytes(self, content: bytes, filename: str, kind: ArtifactKind, source: ArtifactSource, source_id: str | None = None) -> Inspection:
        if len(content) > self.max_artifact_bytes:
            raise ValueError("file exceeds the artifact size limit")
        artifact = Artifact(
            kind=kind, source=source, filename=filename, sha256=sha256_bytes(content),
            size_bytes=len(content), source_id=source_id,
            source_url=content.decode() if kind == ArtifactKind.LINK else None,
        )
        inspection = Inspection(artifact=artifact)
        if source == ArtifactSource.BOX:
            inspection.box_file_id = source_id
            inspection.box_source_sha1 = hashlib.sha1(content, usedforsecurity=False).hexdigest()
        self.store.save(inspection)
        outdir = self.artifacts_dir / inspection.id
        try:
            bundle = await self.airlock.detonate(content, kind, filename, output_dir=outdir)
            bundle.artifact = artifact
            inspection.bundle = bundle
            baseline = await self.trust_baseline_for(bundle.extracted.vendor_name)
            immune_hits = await self.immune_memory_for(bundle)
            verdict = deterministic_verdict(bundle, baseline, immune_hits=immune_hits)
            if (
                self.pinecone and source != ArtifactSource.REPLAY
                and verdict.verdict == VerdictType.MALICIOUS
            ):
                immune_text = strip_canary_nonces(
                    " ".join([*verdict.evidence, *verdict.reasons, (bundle.extracted.raw_text_excerpt or "")[:600]])
                )[:2000]
                try:
                    await self.pinecone.upsert_record(
                        "immune-memory", inspection.id, immune_text, {"auto_immunized": True},
                    )
                except (httpx.HTTPError, RuntimeError, ValueError, KeyError, TypeError):
                    logger.warning("Could not auto-immunize inspection %s", inspection.id)
            if self.llm:
                try:
                    if (
                        kind in {ArtifactKind.SKILL, ArtifactKind.REPO}
                        and verdict.verdict != VerdictType.MALICIOUS
                        and hasattr(self.llm, "skill_intent")
                    ):
                        intent = await self.llm.skill_intent(
                            bundle.extracted.raw_text_excerpt or "", artifact.filename,
                        )
                        if intent.get("suspicious"):
                            verdict.llm_intent_reason = str(intent.get("reason") or "semantic intent review flagged the artifact")
                            if verdict.verdict in {VerdictType.VERIFIED, VerdictType.INCONCLUSIVE}:
                                verdict.verdict = VerdictType.SUSPICIOUS
                                verdict.confidence = 0.72
                            verdict.reasons.append("LLM intent review: " + verdict.llm_intent_reason)
                    brief = await self.llm.verdict_brief({
                        "extracted": bundle.extracted.model_dump(exclude={"raw_text_excerpt"}),
                        "hidden_text_hit_count": len(bundle.hidden_text_hits),
                        "checkpoint_restore_ms": bundle.checkpoint_restore_ms,
                        "signals": verdict.model_dump(exclude={"immune_memory_hits", "evidence"}),
                    })
                    if isinstance(brief.get("summary"), str):
                        verdict.llm_summary = brief["summary"]
                        verdict.reasons.append(brief["summary"])
                except LLMError:
                    verdict.llm_degraded = True
                    if verdict.verdict != VerdictType.MALICIOUS:
                        verdict.verdict = VerdictType.SUSPICIOUS
                        verdict.confidence = 0.72
                        verdict.reasons.append("LLM review was unavailable")
            inspection.verdict = verdict
            inspection.status = (
                InspectionStatus.QUARANTINED
                if verdict.verdict in {VerdictType.MALICIOUS, VerdictType.INCONCLUSIVE}
                else InspectionStatus.AWAITING_OWNER
            )
            inspection.annotated_png_path = str(annotate_xray(bundle, verdict.verdict, outdir / "xray.png"))
            if bundle.rendered_pages:
                try:
                    inspection.annotated_gif_path = str(await asyncio.to_thread(
                        render_wipe_gif,
                        Path(bundle.rendered_pages[0].png_path),
                        Path(inspection.annotated_png_path),
                        outdir / "xray.gif",
                    ))
                except OSError:
                    inspection.annotated_gif_path = None
            inspection.sanitized_pdf_path = bundle.sanitized_pdf_path
            receipt_payload = {
                "inspection_id": inspection.id,
                "filename": artifact.filename[:160],
                "verdict": verdict.verdict.value,
                "input_sha256": artifact.sha256,
                "raster_sha256": None,
                "sanitized_sha256": None,
                "egress_policy": bundle.egress_policy,
                "checkpoint_id": bundle.checkpoint_id,
                "checkpoint_restore_ms": bundle.checkpoint_restore_ms,
                "incarnation": bundle.incarnation,
                "canary_hit_count": len(bundle.canary_hits),
                "audit_event_count": sum(1 for event in bundle.events if event.type == "audit"),
                "hidden_text_hit_count": len(bundle.hidden_text_hits),
            }
            if inspection.sanitized_pdf_path and Path(inspection.sanitized_pdf_path).is_file():
                sanitized_path = Path(inspection.sanitized_pdf_path)
                receipt_payload["raster_sha256"] = sha256_bytes(sanitized_path.read_bytes())
                receipt_payload["sanitized_sha256"] = await asyncio.to_thread(
                    stamp_pdf_receipt, sanitized_path, receipt_payload,
                )
            inspection.receipt = DetonationReceipt(**receipt_payload)
            outdir.mkdir(parents=True, exist_ok=True)
            (outdir / "receipt.json").write_text(
                inspection.receipt.model_dump_json(indent=2), encoding="utf-8",
            )
        except (Exception, asyncio.CancelledError):
            inspection.status = InspectionStatus.FAILED
            self._save(inspection)
            raise
        self._save(inspection)
        if inspection.box_file_id and self.box:
            return await self.file_box_result(inspection.id)
        return inspection

    async def trust_baseline_for(self, vendor_name: str | None, *, strict: bool = False) -> TrustBaseline | None:
        if not vendor_name or not self.pinecone:
            return None
        try:
            hits = await self.pinecone.search("trust-baseline", vendor_name, top_k=5)
        except (httpx.HTTPError, RuntimeError, ValueError, KeyError, TypeError):
            if strict:
                raise
            return None
        for hit in hits:
            fields = hit.get("fields", hit)
            try:
                baseline = TrustBaseline.model_validate(fields)
            except ValueError:
                continue
            if normalize_vendor(baseline.vendor_name) == normalize_vendor(vendor_name):
                return baseline
        return None

    async def immune_memory_for(self, bundle) -> list[str]:
        if not self.pinecone:
            return []
        parts = [
            *bundle.hidden_text_hits[:3],
            *bundle.prompt_injection_hits[:3],
            (bundle.extracted.raw_text_excerpt or "")[:600],
            bundle.analyzer_stdout[:400],
        ]
        query = strip_canary_nonces(" ".join(p.strip() for p in parts if p and p.strip()))[:1000]
        if not query:
            return []
        try:
            hits = await self.pinecone.search("immune-memory", query, top_k=3)
        except (httpx.HTTPError, RuntimeError, ValueError, KeyError, TypeError):
            return []
        matches: list[str] = []
        for hit in hits:
            fields = hit.get("fields", hit)
            if not isinstance(fields, dict) or "vendor_name" in fields:
                continue
            score = hit.get("_score")
            if isinstance(score, (int, float)) and score < 0.75:
                continue
            text = fields.get("chunk_text") or fields.get("pattern") or hit.get("_id")
            if isinstance(text, str) and text.strip():
                suffix = f" ({score:.2f})" if isinstance(score, (int, float)) else ""
                matches.append(f"{text.strip()[:120]}{suffix}")
        return matches

    async def answer(self, inspection_id: str, question: str) -> str:
        async with self._actions:
            inspection = self.require(inspection_id)
            inspection.chat.append(ChatEntry(role="owner", text=question))
            answer = "The deterministic forensic evidence is shown in the X-Ray and verdict reasons."
            if self.llm and inspection.bundle:
                try:
                    answer = await self.llm.answer_question(question, {
                        "extracted": inspection.bundle.extracted.model_dump(exclude={"raw_text_excerpt"}),
                        "hidden_text_hit_count": len(inspection.bundle.hidden_text_hits),
                        "checkpoint_restore_ms": inspection.bundle.checkpoint_restore_ms,
                        "verdict": inspection.verdict.model_dump(exclude={"immune_memory_hits", "evidence"}) if inspection.verdict else {},
                    })
                except LLMError:
                    answer = "LLM synthesis is degraded. Use the deterministic evidence shown in the X-Ray."
            inspection.chat.append(ChatEntry(role="assistant", text=answer))
            self._save(inspection)
            return answer

    async def approve(self, inspection_id: str) -> Inspection:
        async with self._actions:
            inspection = self.require(inspection_id)
            if inspection.status == InspectionStatus.VERIFIED:
                return inspection
            if not inspection.verdict or inspection.status in {InspectionStatus.FAILED, InspectionStatus.DISCARDED}:
                raise ValueError("inspection is unavailable for approval")
            if inspection.verdict.verdict == VerdictType.MALICIOUS:
                raise ValueError("malicious artifacts cannot be promoted")
            if self.box and inspection.artifact.source != ArtifactSource.REPLAY:
                await self._file_copy(inspection, manual=True)
                await self._record_baseline(inspection)
            inspection.status = InspectionStatus.VERIFIED
            return self._save(inspection)

    async def discard(self, inspection_id: str) -> Inspection:
        async with self._actions:
            inspection = self.require(inspection_id)
            if inspection.status == InspectionStatus.DISCARDED:
                return inspection
            if inspection.filed_box_id or inspection.receipt_box_id:
                raise ValueError("inspection already has a copy in the Verified Vault")
            if inspection.box_file_id and self.box and not inspection.box_quarantined:
                raise ValueError("only quarantined Box files can be discarded")
            if (
                self.pinecone and inspection.verdict and inspection.artifact.source != ArtifactSource.REPLAY
                and inspection.verdict.verdict == VerdictType.SUSPICIOUS
            ):
                text = strip_canary_nonces(" ".join(inspection.verdict.evidence or inspection.verdict.reasons))
                await self.pinecone.upsert_record("immune-memory", inspection.id, text[:2000], {})
            if inspection.box_file_id and self.box:
                await self.box.trash_file(
                    inspection.box_file_id, expected_sha1=inspection.box_source_sha1,
                    parent_id=self.hold_folder_id,
                )
            inspection.status = InspectionStatus.DISCARDED
            return self._save(inspection)

    async def file_box_result(self, inspection_id: str) -> Inspection:
        async with self._actions:
            inspection = self.require(inspection_id)
            if not self.box or not inspection.box_file_id or not inspection.verdict:
                return inspection
            if inspection.status in {InspectionStatus.VERIFIED, InspectionStatus.DISCARDED}:
                return inspection
            if not self.hold_folder_id:
                raise RuntimeError("Box hold folder is required")
            is_verified = inspection.verdict.verdict == VerdictType.VERIFIED
            if is_verified:
                await self._file_copy(inspection, manual=False)
            if not inspection.box_quarantined:
                await self.box.update_file(
                    inspection.box_file_id, parent_id=self.hold_folder_id,
                    tags=["cupbearer:original", f"cupbearer:{inspection.verdict.verdict.value.lower()}"],
                    description=f"Cupbearer inspection {inspection.id}. Original retained in quarantine.",
                )
                inspection.box_quarantined = True
            inspection.status = InspectionStatus.VERIFIED if is_verified else InspectionStatus.HELD
            self._save(inspection)
            return inspection

    async def _file_copy(self, inspection: Inspection, *, manual: bool) -> None:
        if not self.verified_folder_id:
            raise RuntimeError("Box verified folder is required")
        tags = ["cupbearer:verified", "cupbearer:manual" if manual else "cupbearer:safe"]
        description = f"Cupbearer inspection {inspection.id}. SHA-256 of original: {inspection.artifact.sha256}"
        if inspection.artifact.kind == ArtifactKind.PDF and not inspection.filed_box_id:
            expected = self.artifacts_dir / inspection.id / "sanitized.pdf"
            if not inspection.sanitized_pdf_path or Path(inspection.sanitized_pdf_path) != expected or not expected.is_file():
                raise ValueError("sanitized PDF is unavailable. Inspect the original again")
            result = await self.box.upload_file(
                self.verified_folder_id,
                f"cupbearer-{inspection.id}-sanitized.pdf",
                expected.read_bytes(),
            )
            inspection.filed_box_id = result["entries"][0]["id"]
            self._save(inspection)
        receipt_path = self.artifacts_dir / inspection.id / "receipt.json"
        if not receipt_path.is_file() and inspection.receipt:
            receipt_path.parent.mkdir(parents=True, exist_ok=True)
            receipt_path.write_text(inspection.receipt.model_dump_json(indent=2), encoding="utf-8")
        if not inspection.receipt_box_id:
            if not receipt_path.is_file():
                raise ValueError("detonation receipt is unavailable. Inspect the original again")
            result = await self.box.upload_file(
                self.verified_folder_id,
                f"cupbearer-{inspection.id}-receipt.json",
                receipt_path.read_bytes(),
            )
            inspection.receipt_box_id = result["entries"][0]["id"]
            self._save(inspection)
        for file_id in {inspection.filed_box_id, inspection.receipt_box_id} - {None}:
            await self.box.update_file(file_id, tags=tags, description=description)

    async def _record_baseline(self, inspection: Inspection) -> None:
        if not self.pinecone or not inspection.bundle or not inspection.verdict:
            return
        if inspection.verdict.verdict != VerdictType.INCONCLUSIVE:
            return
        if inspection.artifact.kind != ArtifactKind.PDF or inspection.bundle.partial_coverage:
            return
        fields = inspection.bundle.extracted
        domain = payment_domain(fields.payment_url)
        has_verifiable_fingerprint = bool((fields.bank_account and fields.routing_number) or fields.iban)
        if not fields.vendor_name or not has_verifiable_fingerprint:
            return
        key = sha256_bytes(normalize_vendor(fields.vendor_name).encode())
        trust_payload = json.dumps({
            "vendor_name": fields.vendor_name,
            "sender_email": fields.sender_email,
            "bank_account": fields.bank_account,
            "routing_number": fields.routing_number,
            "iban": fields.iban,
            "payment_domain": domain,
        }, sort_keys=True, separators=(",", ":"))
        claim = self.store.trust_baseline_claim(key)
        if claim is not None:
            claimed_payload, committed = claim
            if claimed_payload != trust_payload or committed:
                return
        if inspection.bundle.error or inspection.bundle.timed_out or inspection.verdict.llm_degraded:
            return
        if claim is None:
            try:
                if await self.trust_baseline_for(fields.vendor_name, strict=True):
                    return
            except (httpx.HTTPError, RuntimeError, ValueError, KeyError, TypeError):
                logger.warning("Could not check existing trust baseline for inspection %s", inspection.id)
                return
            self.store.mark_trust_baseline_claim(key, inspection.id, trust_payload)
        baseline = TrustBaseline(
            vendor_name=fields.vendor_name, sender_email=fields.sender_email,
            bank_account=fields.bank_account, routing_number=fields.routing_number,
            iban=fields.iban, payment_domain=domain, source_file_id=inspection.filed_box_id,
        )
        try:
            await self.pinecone.upsert_record(
                "trust-baseline", key, fields.vendor_name,
                baseline.model_dump(mode="json", exclude_none=True, exclude={"created_at"}),
            )
            self.store.mark_trust_baseline_committed(key)
        except httpx.HTTPError:
            logger.warning("Could not record trust baseline for inspection %s", inspection.id)

    def _save(self, inspection: Inspection) -> Inspection:
        inspection.updated_at = datetime.now(UTC)
        return self.store.save(inspection)

    async def record_telegram_message(self, inspection_id: str, chat_id: int, message_id: int) -> None:
        async with self._actions:
            inspection = self.require(inspection_id)
            inspection.telegram_chat_id = chat_id
            inspection.telegram_message_id = message_id
            self.store.save(inspection)

    def require(self, inspection_id: str) -> Inspection:
        inspection = self.store.get(inspection_id)
        if not inspection:
            raise KeyError(inspection_id)
        return inspection
