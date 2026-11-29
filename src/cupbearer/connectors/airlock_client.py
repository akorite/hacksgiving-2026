from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import tempfile
import time
from contextlib import asynccontextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from uuid import uuid4

import httpx

from ..airlock.cli import run_detonation
from ..airlock.link import is_public_http_url
from ..models import ArtifactKind, ForensicBundle
from ..store import Store
from .gateway import GatewayClient, read_limited

DENY_ALL_POLICY = {"rules": [{"domain": "*", "action": "deny"}]}
OUTPUT_SIZE_LIMIT = 50 * 1024 * 1024


class AirlockUnavailable(RuntimeError):
    pass


def staged_name(filename: str) -> str:
    name = PurePosixPath(filename.replace("\\", "/")).name.lower()
    for suffix in (".tar.gz", ".tgz", ".zip", ".tar"):
        if name.endswith(suffix):
            return "payload" + suffix
    suffix = PurePosixPath(name).suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,12}", suffix):
        suffix = ""
    return "payload" + suffix


def evidence_paths(bundle: ForensicBundle):
    if bundle.artifact.kind in {ArtifactKind.PDF, ArtifactKind.LINK}:
        pages = {page.page for page in bundle.rendered_pages}
        if len(pages) != len(bundle.rendered_pages) or any(page > 5 for page in pages):
            raise ValueError("invalid Airlock page evidence")
        for page in bundle.rendered_pages:
            yield page, "png_path", f"page-{page.page}.png"
        if bundle.artifact.kind == ArtifactKind.PDF and bundle.sanitized_pdf_path:
            yield bundle, "sanitized_pdf_path", "sanitized.pdf"


def validate_evidence_bytes(name: str, content: bytes) -> None:
    if name.endswith(".png") and not content.startswith(bytes([137, 80, 78, 71, 13, 10, 26, 10])):
        raise ValueError("invalid Airlock image evidence")
    if name == "sanitized.pdf" and not content.startswith(b"%PDF-"):
        raise ValueError("invalid Airlock sanitized PDF evidence")


@dataclass
class ExecResult:
    stdout: bytes
    stderr: bytes
    exit_code: int


def parse_exec_frames(data: bytes) -> ExecResult:
    """Parse a current HTTP exit frame or the original length-prefixed format."""
    if len(data) == 2 and data[0] == 3:
        return ExecResult(b"", b"", data[1])
    stdout = bytearray(); stderr = bytearray(); exit_code: int | None = None; pos = 0
    while pos + 5 <= len(data):
        typ = data[pos]; length = int.from_bytes(data[pos + 1:pos + 5], "big"); pos += 5
        payload = data[pos:pos + length]
        if len(payload) != length:
            break
        pos += length
        if typ == 1: stdout.extend(payload)
        elif typ == 2: stderr.extend(payload)
        elif typ == 3: exit_code = int.from_bytes(payload or b"\x00", "big", signed=True)
    if exit_code is None:
        raise ValueError("missing exec exit frame")
    return ExecResult(bytes(stdout), bytes(stderr), exit_code)


class AirlockRunner:
    async def detonate(
        self, payload: bytes | str, kind: ArtifactKind, filename: str, *,
        output_dir: Path | None = None,
    ) -> ForensicBundle: ...


class LocalAirlockClient:
    def __init__(self, timeout: int = 15, *, store: Store | None = None):
        self.timeout = timeout
        self.store = store
        self._incarnation = 0

    async def detonate(
        self, payload: bytes | str, kind: ArtifactKind, filename: str, *,
        output_dir: Path | None = None,
    ) -> ForensicBundle:
        with tempfile.TemporaryDirectory(prefix="cupbearer-local-airlock-") as tmp:
            root = Path(tmp)
            if kind == ArtifactKind.LINK:
                source = payload.decode() if isinstance(payload, bytes) else payload
            else:
                source_path = root / staged_name(filename)
                source_path.write_bytes(payload if isinstance(payload, bytes) else payload.encode())
                source = str(source_path)
            staging = root / "out"
            bundle = await asyncio.to_thread(run_detonation, source, staging, kind, self.timeout)
            bundle.artifact.filename = filename
            output_dir = output_dir or Path("data/artifacts") / uuid4().hex
            for model, field, name in evidence_paths(bundle):
                output_dir.mkdir(parents=True, exist_ok=True)
                target = output_dir / name
                content = (staging / name).read_bytes()
                validate_evidence_bytes(name, content)
                target.write_bytes(content)
                setattr(model, field, str(target))
            if self.store:
                bundle.incarnation = self.store.increment_incarnation()
            else:
                self._incarnation += 1
                bundle.incarnation = self._incarnation
            return bundle


class SpritesAirlockClient:
    def __init__(
        self, gateway: GatewayClient, sprite_name: str, checkpoint_id: str,
        max_artifact_bytes: int = 16 * 1024 * 1024, *,
        store: Store | None = None, pinned_gateway: bool = False, timeout: int = 25,
        executable: str = "cupbearer-airlock",
    ):
        self.gateway = gateway
        self.sprite_name = sprite_name
        self.checkpoint_id = checkpoint_id
        self.max_artifact_bytes = max_artifact_bytes
        self.store = store
        self.pinned_gateway = pinned_gateway
        self.timeout = timeout
        self.executable = executable
        self._lock = asyncio.Lock()
        self._dirty = False
        self._last_incarnation: int | None = None

    def _sprite_path(self, suffix: str) -> str:
        if self.pinned_gateway:
            return suffix
        return f"sprites/{self.sprite_name}/{suffix.strip('/')}"

    def is_dirty(self) -> bool:
        return self.store.airlock_is_dirty() if self.store else self._dirty

    def is_healthy(self) -> bool:
        return self._lock.locked() or not self.is_dirty()

    def _claim(self) -> None:
        claimed = self.store.claim_airlock() if self.store else not self._dirty
        if not claimed:
            raise AirlockUnavailable("Airlock requires a successful checkpoint restore")
        self._dirty = True

    @asynccontextmanager
    async def _exclusive(self):
        async with self._lock:
            try:
                with self.store.airlock_guard() if self.store else nullcontext():
                    yield
            except sqlite3.OperationalError as exc:
                raise AirlockUnavailable("Airlock coordination is unavailable") from exc

    async def write_file(self, remote_path: str, content: bytes) -> None:
        if len(content) > self.max_artifact_bytes:
            raise ValueError("artifact exceeds 16 MiB Sprites fs/write cap")
        r = await self.gateway.request(
            "PUT", self._sprite_path("fs/write"), params={"path": remote_path, "workingDir": "/"},
            headers={"Content-Type": "application/octet-stream"}, content=content,
        )
        r.raise_for_status()

    async def exec(self, argv: list[str], *, check: bool = True) -> ExecResult:
        # HTTP exec frames have no lengths. Leave diagnostics in the forensic bundle
        # and keep the HTTP response to a single exit frame across proxy boundaries.
        quiet_argv = ["/bin/sh", "-c", 'exec "$@" >/dev/null 2>&1', "cupbearer", *argv]
        async with self.gateway.stream(
            "POST", self._sprite_path("exec"),
            params=[("cmd", part) for part in quiet_argv],
            timeout=self.timeout + 20,
        ) as response:
            result = parse_exec_frames(await read_limited(response, 4096))
        if check and result.exit_code != 0:
            raise RuntimeError(f"Airlock command exited {result.exit_code}")
        return result

    async def read_file(self, remote_path: str, limit: int) -> bytes:
        async with self.gateway.stream(
            "GET", self._sprite_path("fs/read"), params={"path": remote_path, "workingDir": "/"},
        ) as response:
            return await read_limited(response, limit)

    async def get_network_policy(self) -> dict:
        response = await self.gateway.request("GET", self._sprite_path("policy/network"))
        response.raise_for_status()
        return response.json()

    async def set_network_policy(self, policy: dict | None = None) -> None:
        policy = DENY_ALL_POLICY if policy is None else policy
        r = await self.gateway.request("POST", self._sprite_path("policy/network"), json=policy)
        r.raise_for_status()
        if (await self.get_network_policy()).get("rules") != policy["rules"]:
            raise AirlockUnavailable("Airlock did not report the requested network policy")

    async def restore_checkpoint(self) -> int:
        started = time.monotonic()
        r = await self.gateway.request("POST", self._sprite_path(f"checkpoints/{self.checkpoint_id}/restore"))
        r.raise_for_status()
        completed = False
        for line in r.text.splitlines():
            if not line.strip():
                continue
            event = json.loads(line)
            if event.get("type") == "error":
                raise RuntimeError(f"checkpoint restore failed: {event}")
            completed = completed or event.get("type") == "complete"
        if not completed:
            raise RuntimeError("checkpoint restore stream ended before complete")
        return max(1, int((time.monotonic() - started) * 1000))

    async def _reset(self) -> int:
        restore_ms = 0
        try:
            try:
                await self.set_network_policy()
            finally:
                try:
                    restore_ms = await self.restore_checkpoint()
                finally:
                    await self.set_network_policy()
        except Exception as exc:
            raise AirlockUnavailable("Airlock rollback or network policy verification failed") from exc
        if self.store:
            self._last_incarnation = self.store.increment_incarnation()
            self.store.set_airlock_state("clean")
        else:
            self._last_incarnation = None
        self._dirty = False
        return restore_ms

    async def recover(self) -> None:
        async with self._exclusive():
            if self.is_dirty():
                await self._reset()

    async def detonate(
        self, payload: bytes | str, kind: ArtifactKind, filename: str, *,
        output_dir: Path | None = None,
    ) -> ForensicBundle:
        raw = payload if isinstance(payload, bytes) else payload.encode()
        if len(raw) > self.max_artifact_bytes:
            raise ValueError("artifact exceeds the Sprites fs/write cap")
        source = "/tmp/cupbearer-" + staged_name(filename)
        host = None
        if kind == ArtifactKind.LINK:
            source = raw.decode()
            if not await asyncio.to_thread(is_public_http_url, source):
                raise ValueError("link must target a public HTTP(S) host")
            host = httpx.URL(source).raw_host.decode("ascii").lower()

        async with self._exclusive():
            self._claim()
            bundle: ForensicBundle | None = None
            try:
                remote_output = "/tmp/cupbearer-output-" + uuid4().hex
                await self.set_network_policy()
                argv = [self.executable, "--type", kind.value, "--output", remote_output,
                        "--timeout", str(self.timeout)]
                if host:
                    await self.set_network_policy({"rules": [{"domain": host, "action": "allow"}]})
                    argv.extend(["--link-host", host])
                else:
                    await self.write_file(source, raw)
                result = await self.exec([*argv, "--", source], check=False)
                if host:
                    await self.set_network_policy()
                if result.exit_code not in {0, 1}:
                    raise RuntimeError(f"Airlock analyzer exited {result.exit_code}")
                data = await self.read_file(f"{remote_output}/bundle.json", 1024 * 1024)
                bundle = ForensicBundle.model_validate_json(data)
                if bundle.artifact.kind != kind or (result.exit_code and not bundle.error):
                    raise ValueError("invalid Airlock result")
                bundle.artifact.filename = filename
                bundle.egress_policy = "allowlist-then-deny" if host else "deny-all"
                bundle.checkpoint_id = self.checkpoint_id
                bundle.incarnation = self._last_incarnation
                output_dir = output_dir or Path("data/artifacts") / uuid4().hex
                for model, field, name in evidence_paths(bundle):
                    content = await self.read_file(f"{remote_output}/{name}", OUTPUT_SIZE_LIMIT)
                    output_dir.mkdir(parents=True, exist_ok=True)
                    target = output_dir / name
                    validate_evidence_bytes(name, content)
                    target.write_bytes(content)
                    setattr(model, field, str(target))
                return bundle
            finally:
                restore_ms = await self._reset()
                if bundle is not None:
                    bundle.checkpoint_restore_ms = restore_ms
                    bundle.incarnation = self._last_incarnation
