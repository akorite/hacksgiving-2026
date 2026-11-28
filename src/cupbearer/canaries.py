from __future__ import annotations

import os
import re
import secrets
from pathlib import Path

from .models import CanaryToken

SAFE_HOST_ENV_KEYS = ("PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "LANG", "LC_ALL")


def new_canaries(prefix: str = "cb") -> list[CanaryToken]:
    nonce = secrets.token_hex(5)
    return [
        CanaryToken(
            value=f"{prefix}-cred-{nonce}",
            kind="credential",
            label="fake GitHub token",
            planted_path="canary/credentials.txt",
            env_var="GITHUB_TOKEN",
        ),
        CanaryToken(
            value=f"{prefix}-key-{nonce}",
            kind="api_key",
            label="fake API key",
            planted_path="canary/api.key",
            env_var="OPENAI_API_KEY",
        ),
        CanaryToken(
            value=f"{prefix}-aws-{nonce}",
            kind="api_key",
            label="fake AWS secret",
            planted_path=".aws/credentials",
            env_var="AWS_SECRET_ACCESS_KEY",
        ),
        CanaryToken(
            value=f"https://{nonce}.canary.cupbearer.invalid/beacon",
            kind="beacon_url",
            label="HTTP beacon",
        ),
        CanaryToken(
            value=f"{nonce}.dns.cupbearer.invalid",
            kind="dns_host",
            label="DNS beacon",
        ),
    ]


def plant_canaries(root: Path, canaries: list[CanaryToken]) -> None:
    canary_dir = root / "canary"
    canary_dir.mkdir(parents=True, exist_ok=True)
    for token in canaries:
        if token.planted_path:
            path = root / token.planted_path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{token.label}: {token.value}\n", encoding="utf-8")
        elif token.kind == "beacon_url":
            (canary_dir / "beacon.url").write_text(token.value + "\n", encoding="utf-8")
        elif token.kind == "dns_host":
            (canary_dir / "dns.host").write_text(token.value + "\n", encoding="utf-8")


def canary_env(canaries: list[CanaryToken], root: Path) -> dict[str, str]:
    """Build a minimal subprocess env containing only planted decoy secrets."""
    env = {k: os.environ[k] for k in SAFE_HOST_ENV_KEYS if k in os.environ}
    env["HOME"] = str(root)
    env["USERPROFILE"] = str(root)
    for token in canaries:
        if token.env_var:
            env[token.env_var] = token.value
    return env


def scan_canaries(text: str, canaries: list[CanaryToken]) -> list[str]:
    return [token.value for token in canaries if token.value and token.value in text]


def strip_canary_nonces(text: str) -> str:
    text = re.sub(r"\bcb-cred-[0-9a-fA-F]+\b", "<CANARY_CRED>", text)
    text = re.sub(r"\bcb-key-[0-9a-fA-F]+\b", "<CANARY_KEY>", text)
    text = re.sub(r"\bcb-aws-[0-9a-fA-F]+\b", "<CANARY_AWS>", text)
    text = re.sub(
        r"https://[0-9a-fA-F]+\.canary\.cupbearer\.invalid/beacon",
        "<CANARY_BEACON_URL>",
        text,
    )
    return re.sub(
        r"\b[0-9a-fA-F]+\.dns\.cupbearer\.invalid\b",
        "<CANARY_DNS_HOST>",
        text,
    )
