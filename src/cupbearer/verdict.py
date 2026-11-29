from __future__ import annotations

from urllib.parse import urlsplit

from .models import ArtifactKind, ForensicBundle, TrustBaseline, Verdict, VerdictType


def payment_domain(url: str | None) -> str | None:
    try:
        return urlsplit(url).hostname if url else None
    except ValueError:
        return None


def normalize_vendor(name: str) -> str:
    return " ".join(name.casefold().split())


def _make(verdict: VerdictType, confidence: float, reasons: list[str], evidence: list[str], immune: list[str]) -> Verdict:
    return Verdict(
        verdict=verdict,
        confidence=confidence,
        reasons=reasons,
        deterministic_reasons=list(reasons),
        evidence=evidence,
        immune_memory_hits=immune,
    )


def deterministic_verdict(
    bundle: ForensicBundle,
    baseline: TrustBaseline | None = None,
    immune_hits: list[str] | None = None,
) -> Verdict:
    reasons: list[str] = []
    evidence: list[str] = []
    immune = list(immune_hits or [])
    malicious = False
    suspicious = False
    if bundle.canary_hits:
        malicious = True
        reasons.append("payload accessed or exfiltrated planted canaries")
        evidence.extend(bundle.canary_hits)
    if bundle.network.attempted and bundle.artifact.kind.value in {"script", "skill", "repo"}:
        malicious = True
        reasons.append("executable payload attempted network access while offline")
    if bundle.hidden_text_hits and bundle.prompt_injection_hits:
        malicious = True
        reasons.append("hidden text contains prompt-injection instructions")
        evidence.extend(bundle.hidden_text_hits[:5])
        evidence.extend(bundle.prompt_injection_hits)
    else:
        if bundle.hidden_text_hits:
            suspicious = True
            reasons.append("document contains hidden or low-contrast text")
            evidence.extend(bundle.hidden_text_hits[:5])
        if bundle.prompt_injection_hits:
            suspicious = True
            reasons.append("document contains prompt-injection instructions")
            evidence.extend(bundle.prompt_injection_hits)
    if immune:
        if bundle.prompt_injection_hits or bundle.hidden_text_hits or bundle.canary_hits:
            malicious = True
        else:
            suspicious = True
        reasons.append("matched prior discarded attack in Pinecone immune-memory")
        evidence.extend(f"immune-memory-hit-{index}" for index in range(1, min(len(immune), 3) + 1))
    if bundle.timed_out:
        suspicious = True
        reasons.append("payload did not finish within the detonation timeout")
    if bundle.error:
        suspicious = True
        reasons.append("analysis was incomplete")

    fields = bundle.extracted
    invoice_markers = (
        fields.vendor_name,
        fields.invoice_number,
        fields.total_amount,
        fields.bank_account,
        fields.routing_number,
        fields.iban,
        fields.payment_url,
    )
    is_invoice = bundle.artifact.kind == ArtifactKind.PDF and (baseline is not None or any(invoice_markers))
    matches_vendor = bool(
        baseline and fields.vendor_name
        and normalize_vendor(baseline.vendor_name) == normalize_vendor(fields.vendor_name)
    )
    has_payment_baseline = False
    if baseline and matches_vendor:
        has_payment_baseline = bool(
            baseline.payment_domain or (baseline.bank_account and baseline.routing_number)
        )
        for label, expected, actual, financial in (
            ("sender", baseline.sender_email, fields.sender_email, False),
            ("bank account", baseline.bank_account, fields.bank_account, True),
            ("bank routing number", baseline.routing_number, fields.routing_number, True),
            ("IBAN", baseline.iban, fields.iban, True),
            ("payment domain", baseline.payment_domain, payment_domain(fields.payment_url), True),
        ):
            if not expected:
                if financial and actual:
                    suspicious = True
                    reasons.append(f"{label} is absent from the trust baseline")
                continue
            if not actual:
                suspicious = True
                reasons.append(f"{label} in the trust baseline is missing from the inspection")
            elif expected.casefold() != actual.casefold():
                malicious |= financial
                suspicious = True
                reasons.append(f"{label} differs from the trust baseline")

    if malicious:
        return _make(VerdictType.MALICIOUS, 0.95, reasons, evidence, immune)
    if suspicious:
        return _make(
            VerdictType.SUSPICIOUS,
            0.72,
            reasons or ["anomaly requires owner review"],
            evidence,
            immune,
        )
    incomplete = bundle.partial_coverage
    spawn = next((event for event in bundle.events if event.name == "spawn"), None)
    exit_event = next((event for event in reversed(bundle.events) if event.name == "exit"), None)
    if spawn and spawn.detail.get("tracer") == "none":
        incomplete = True
    if exit_event and exit_event.detail.get("returncode") not in {None, 0}:
        incomplete = True
    if is_invoice:
        if incomplete:
            return _make(VerdictType.INCONCLUSIVE, 0.45, ["analysis coverage was incomplete; verification is capped"], evidence, immune)
        if matches_vendor and has_payment_baseline:
            return _make(
                VerdictType.VERIFIED,
                0.86,
                ["vendor and payment details match trust baseline"],
                evidence,
                immune,
            )
        return _make(
            VerdictType.INCONCLUSIVE,
            0.45,
            ["invoice lacks a complete trusted payment fingerprint"],
            evidence,
            immune,
        )

    if incomplete:
        return _make(
            VerdictType.INCONCLUSIVE,
            0.45,
            ["analysis coverage was incomplete; verification is capped"],
            evidence,
            immune,
        )
    if bundle.artifact.kind in {ArtifactKind.SCRIPT, ArtifactKind.SKILL, ArtifactKind.REPO}:
        return _make(
            VerdictType.INCONCLUSIVE,
            0.45,
            ["executable evidence is produced in the payload compromise domain; verification is capped"],
            evidence,
            immune,
        )
    return _make(
        VerdictType.VERIFIED,
        0.84,
        ["no threat signals, execution errors, or immune-memory matches"],
        evidence,
        immune,
    )
