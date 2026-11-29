from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(UTC)


class ArtifactKind(StrEnum):
    PDF = "pdf"
    LINK = "link"
    SCRIPT = "script"
    SKILL = "skill"
    REPO = "repo"


class ArtifactSource(StrEnum):
    BOX = "box"
    TELEGRAM = "telegram"
    WEB = "web"
    REPLAY = "replay"
    API = "api"
    CLI = "cli"
    MCP = "mcp"


class VerdictType(StrEnum):
    VERIFIED = "VERIFIED"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    INCONCLUSIVE = "INCONCLUSIVE"


class InspectionStatus(StrEnum):
    QUARANTINED = "quarantined"
    AWAITING_OWNER = "awaiting_owner"
    VERIFIED = "verified"
    HELD = "held"
    DISCARDED = "discarded"
    FAILED = "failed"


class Artifact(BaseModel):
    kind: ArtifactKind
    source: ArtifactSource
    filename: str
    sha256: str
    size_bytes: int = Field(ge=0)
    content_type: str | None = None
    source_id: str | None = None
    source_url: str | None = None
    received_at: datetime = Field(default_factory=utcnow)

    @field_validator("sha256")
    @classmethod
    def valid_sha256(cls, value: str) -> str:
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value.lower()):
            raise ValueError("sha256 must be a 64-character hex digest")
        return value.lower()


class CanaryToken(BaseModel):
    value: str
    kind: Literal["credential", "api_key", "beacon_url", "dns_host"]
    label: str
    planted_path: str | None = None
    env_var: str | None = None


class ExtractedFields(BaseModel):
    vendor_name: str | None = None
    invoice_number: str | None = None
    invoice_date: str | None = None
    total_amount: str | None = None
    currency: str | None = None
    sender_email: str | None = None
    reply_to: str | None = None
    bank_account: str | None = None
    routing_number: str | None = None
    iban: str | None = None
    payment_url: str | None = None
    raw_text_excerpt: str | None = Field(default=None, max_length=4000)


class ExecEvent(BaseModel):
    type: Literal["process", "file", "network", "signal", "audit"]
    name: str
    detail: dict[str, Any] = Field(default_factory=dict)
    at: datetime = Field(default_factory=utcnow)


class NetworkActivity(BaseModel):
    attempted: bool = False
    hosts: list[str] = Field(default_factory=list)
    blocked_hosts: list[str] = Field(default_factory=list)


class RenderedPage(BaseModel):
    page: int = Field(ge=1)
    png_path: str
    width: int = Field(gt=0)
    height: int = Field(gt=0)


class DiffRegion(BaseModel):
    page: int = Field(ge=1)
    x: int = Field(ge=0)
    y: int = Field(ge=0)
    width: int = Field(gt=0)
    height: int = Field(gt=0)
    kind: str = "visual"
    note: str = ""


class ForensicBundle(BaseModel):
    artifact: Artifact
    extracted: ExtractedFields = Field(default_factory=ExtractedFields)
    rendered_pages: list[RenderedPage] = Field(default_factory=list)
    diff_regions: list[DiffRegion] = Field(default_factory=list)
    events: list[ExecEvent] = Field(default_factory=list)
    network: NetworkActivity = Field(default_factory=NetworkActivity)
    canaries: list[CanaryToken] = Field(default_factory=list)
    canary_hits: list[str] = Field(default_factory=list)
    hidden_text_hits: list[str] = Field(default_factory=list)
    prompt_injection_hits: list[str] = Field(default_factory=list)
    analyzer_stdout: str = ""
    analyzer_stderr: str = ""
    sanitized_pdf_path: str | None = None
    checkpoint_restore_ms: int | None = None
    checkpoint_id: str | None = None
    incarnation: int | None = None
    partial_coverage: bool = False
    egress_policy: str = "deny-all"
    timed_out: bool = False
    error: str | None = None


class TrustBaseline(BaseModel):
    vendor_name: str
    sender_email: str | None = None
    bank_account: str | None = None
    routing_number: str | None = None
    iban: str | None = None
    payment_domain: str | None = None
    invoice_prefix: str | None = None
    source_file_id: str | None = None
    created_at: datetime = Field(default_factory=utcnow)


class Verdict(BaseModel):
    verdict: VerdictType
    confidence: float = Field(ge=0, le=1)
    reasons: list[str] = Field(default_factory=list)
    deterministic_reasons: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    immune_memory_hits: list[str] = Field(default_factory=list)
    llm_summary: str | None = None
    llm_intent_reason: str | None = None
    llm_degraded: bool = False


class ChatEntry(BaseModel):
    role: Literal["owner", "assistant", "system"]
    text: str
    at: datetime = Field(default_factory=utcnow)


class DetonationReceipt(BaseModel):
    inspection_id: str
    filename: str
    verdict: VerdictType
    input_sha256: str
    raster_sha256: str | None = None
    sanitized_sha256: str | None = None
    egress_policy: str
    checkpoint_id: str | None = None
    checkpoint_restore_ms: int | None = None
    incarnation: int | None = None
    canary_hit_count: int = Field(ge=0)
    audit_event_count: int = Field(ge=0)
    hidden_text_hit_count: int = Field(ge=0)


class AgentVerdictResponse(BaseModel):
    inspection_id: str
    artifact_kind: ArtifactKind
    verdict: VerdictType
    safe_to_use: bool
    incarnation: int | None = None
    egress_policy: str | None = None
    checkpoint_restore_ms: int | None = None
    deterministic_reasons: list[str] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    sanitized_pdf_path: str | None = None


class Inspection(BaseModel):
    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    artifact: Artifact
    bundle: ForensicBundle | None = None
    verdict: Verdict | None = None
    status: InspectionStatus = InspectionStatus.QUARANTINED
    box_file_id: str | None = None
    box_source_sha1: str | None = None
    filed_box_id: str | None = None
    receipt_box_id: str | None = None
    receipt: DetonationReceipt | None = None
    box_quarantined: bool = False
    telegram_chat_id: int | None = None
    telegram_message_id: int | None = None
    annotated_png_path: str | None = None
    annotated_gif_path: str | None = None
    sanitized_pdf_path: str | None = None
    chat: list[ChatEntry] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


def agent_verdict_response(inspection: Inspection, sanitized_pdf_path: str | None = None) -> AgentVerdictResponse:
    verdict = inspection.verdict
    bundle = inspection.bundle
    if not verdict:
        raise ValueError("inspection verdict is unavailable")
    safe = verdict.verdict == VerdictType.VERIFIED
    return AgentVerdictResponse(
        inspection_id=inspection.id,
        artifact_kind=inspection.artifact.kind,
        verdict=verdict.verdict,
        safe_to_use=safe,
        incarnation=bundle.incarnation if bundle else None,
        egress_policy=bundle.egress_policy if bundle else None,
        checkpoint_restore_ms=bundle.checkpoint_restore_ms if bundle else None,
        deterministic_reasons=list(verdict.deterministic_reasons),
        counts={
            "canaries": len(bundle.canary_hits) if bundle else 0,
            "audit_events": sum(1 for event in bundle.events if event.type == "audit") if bundle else 0,
            "hidden_text": len(bundle.hidden_text_hits) if bundle else 0,
            "immune_memory": len(verdict.immune_memory_hits),
        },
        sanitized_pdf_path=(sanitized_pdf_path or inspection.sanitized_pdf_path) if safe else None,
    )


class ActivityEntry(BaseModel):
    inspection_id: str | None = None
    action: str
    detail: dict[str, Any] = Field(default_factory=dict)
    at: datetime = Field(default_factory=utcnow)


class ReplayFixture(BaseModel):
    id: str
    title: str
    kind: ArtifactKind
    path: str
    expected_verdict: VerdictType
    must_hit_canaries: list[str] = Field(default_factory=list)
    notes: str = ""
