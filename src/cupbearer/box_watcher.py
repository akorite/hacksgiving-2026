from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Awaitable, Callable

import httpx

from .models import ArtifactKind, ArtifactSource, Inspection
from .pipeline import InspectionPipeline

logger = logging.getLogger(__name__)


def kind_for_name(name: str) -> ArtifactKind:
    lower = name.lower()
    if lower.endswith((".zip", ".tar", ".tar.gz", ".tgz")): return ArtifactKind.REPO
    if lower.endswith(".pdf"): return ArtifactKind.PDF
    if lower.endswith((".py", ".sh", ".ps1", ".js")): return ArtifactKind.SCRIPT
    return ArtifactKind.SKILL


class BoxWatcher:
    def __init__(
        self, box, pipeline: InspectionPipeline, inbox_folder_id: str, interval: int = 300, *,
        notify: Callable[[Inspection], Awaitable[None]] | None = None,
    ):
        self.box = box
        self.pipeline = pipeline
        self.inbox_folder_id = inbox_folder_id
        self.interval = interval
        self.notify = notify
        self._sync = asyncio.Lock()
        self._stopped = asyncio.Event()

    async def sync_now(self) -> list[str]:
        async with self._sync:
            return await self._sync_inbox()

    async def _sync_inbox(self) -> list[str]:
        made = []
        store = self.pipeline.store
        for item in await self.box.list_folder(self.inbox_folder_id):
            if item.get("type") != "file":
                continue
            file_id = item["id"]
            version = item.get("sha1")
            if store.processed_box(file_id, version):
                continue
            try:
                if (item.get("size") or 0) > self.pipeline.max_artifact_bytes:
                    raise ValueError("file exceeds the artifact size limit")
                content = await self.box.download_file(file_id)
            except ValueError as exc:
                store.mark_box(file_id, version or "unknown", "skipped:" + str(exc)[:120])
                continue
            except httpx.HTTPError:
                logger.warning("Could not download Box item %s", file_id)
                continue
            if version and version != hashlib.sha1(content, usedforsecurity=False).hexdigest():
                logger.info("Box item %s changed during download", file_id)
                continue
            sha = hashlib.sha256(content).hexdigest()
            try:
                inspection = store.find_source(ArtifactSource.BOX, file_id, sha)
                if not inspection or not inspection.verdict or not inspection.annotated_png_path:
                    filename = item.get("name") or "artifact"
                    inspection = await self.pipeline.inspect_bytes(
                        content, filename, kind_for_name(filename), ArtifactSource.BOX, file_id,
                    )
                else:
                    inspection = await self.pipeline.file_box_result(inspection.id)
            except (httpx.HTTPError, OSError, RuntimeError, ValueError, KeyError, TypeError):
                logger.warning("Could not inspect or file Box item %s", file_id)
                continue
            store.mark_box(file_id, version or sha, inspection.status.value)
            made.append(inspection.id)

        if self.notify:
            for inspection in store.pending_box_notifications():
                try:
                    await self.notify(inspection)
                except (httpx.HTTPError, OSError, RuntimeError, TypeError):
                    logger.warning("Could not send Box verdict for inspection %s", inspection.id)
        return made

    async def run(self) -> None:
        while not self._stopped.is_set():
            try:
                await self.sync_now()
            except (httpx.HTTPError, OSError, RuntimeError, ValueError, KeyError, TypeError):
                logger.warning("Box inbox sync failed")
            try:
                await asyncio.wait_for(self._stopped.wait(), timeout=self.interval)
            except TimeoutError:
                pass

    async def stop(self) -> None:
        self._stopped.set()
