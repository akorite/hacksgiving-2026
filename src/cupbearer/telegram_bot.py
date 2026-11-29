from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from pathlib import Path

import httpx

from .box_watcher import kind_for_name
from .config import Settings
from .connectors.telegram_client import TelegramClient
from .fixtures import load_fixtures, resolve_fixture
from .models import ArtifactKind, ArtifactSource, Inspection, InspectionStatus, VerdictType
from .pipeline import InspectionPipeline

_URL_RE = re.compile(r"https?://\S+")


def _extract_url(text: str) -> str | None:
    match = _URL_RE.search(text)
    if not match:
        return None
    url = match.group(0).rstrip(".,);]>\"'")
    return url if url not in {"http://", "https://"} else None


class TelegramBot:
    def __init__(
        self, client: TelegramClient, pipeline: InspectionPipeline, settings: Settings, *,
        sync_fn: Callable[[], Awaitable[list[str]]] | None = None,
    ):
        self.client = client
        self.pipeline = pipeline
        self.settings = settings
        self.sync_fn = sync_fn
        self._updates = asyncio.Lock()
        self._notifications = asyncio.Lock()

    def _is_owner(self, sender: dict, chat: dict) -> bool:
        owner = self.settings.telegram_owner_chat_id
        return bool(owner and sender.get("id") == owner and chat.get("id") == owner)

    async def handle(self, update: dict) -> None:
        message = update.get("message") or {}
        callback = update.get("callback_query") or {}
        sender = (callback or message).get("from") or {}
        chat = ((callback.get("message") or message).get("chat") or {})
        if not self._is_owner(sender, chat):
            return
        update_id = update.get("update_id")
        if not isinstance(update_id, int):
            return
        async with self._updates:
            store = self.pipeline.store
            if store.telegram_processed(update_id):
                return
            if callback:
                await self._callback(callback)
            elif message:
                await self._message(message, update_id)
            store.mark_telegram_processed(update_id)

    async def _message(self, message: dict, update_id: int) -> None:
        chat_id = self.settings.telegram_owner_chat_id
        doc = message.get("document")
        text = (message.get("text") or "").strip()
        reply = message.get("reply_to_message") or {}
        if text and reply.get("message_id"):
            inspection = self.pipeline.store.find_telegram_reply(chat_id, reply["message_id"])
            if inspection:
                answer = await self.pipeline.answer(inspection.id, text)
                await self.client.send_message(chat_id, answer[:3900])
                return
        if text == "/start":
            await self.client.send_message(
                chat_id,
                "Forward a PDF, script, SKILL.md, or public URL to inspect it in the Airlock.\n"
                "Commands: /replay invoice, /replay clean, /replay skill, /replay script, /sync",
            )
            return
        if text == "/sync":
            if not self.sync_fn:
                await self.client.send_message(chat_id, "Box inbox watcher is not active in this mode.")
                return
            made = await self.sync_fn()
            summary = f"Synced Box inbox: {len(made)} new inspection(s)." if made else "Box inbox is clear."
            await self.client.send_message(chat_id, summary)
            return
        if text == "/replay" or text.startswith("/replay "):
            arg = text.partition(" ")[2].strip()
            if not arg:
                names = ", ".join(f"/replay {f.id}" for f in load_fixtures())
                await self.client.send_message(chat_id, f"Built-in Attack Replays: {names}")
                return
            resolved = resolve_fixture(arg)
            if not resolved:
                await self.client.send_message(chat_id, f"Unknown replay fixture '{arg}'. Try /replay invoice or /replay skill.")
                return
            fixture, filename, content = resolved
            inspection = await self.pipeline.inspect_bytes(
                content, filename, fixture.kind, ArtifactSource.REPLAY, fixture.id,
            )
            await self.notify(inspection)
            return
        url = None if doc else _extract_url(text)
        if not doc and not url:
            if text:
                await self.client.send_message(
                    chat_id,
                    "Send a file, SKILL.md, or http(s) URL to inspect, or reply to a verdict message to ask questions. Try /start for commands.",
                )
            return
        source_id = str(message.get("message_id", update_id))
        inspection = self.pipeline.store.find_source(ArtifactSource.TELEGRAM, source_id)
        if not inspection or not inspection.annotated_png_path:
            try:
                if doc:
                    if (doc.get("file_size") or 0) > self.settings.max_artifact_bytes:
                        raise ValueError("the file exceeds the artifact size limit")
                    filename = doc.get("file_name") or "artifact"
                    kind = kind_for_name(filename)
                    content = await self.client.download_file(doc["file_id"])
                elif url:
                    filename, kind, content = url, ArtifactKind.LINK, url.encode()
                inspection = await self.pipeline.inspect_bytes(
                    content, filename, kind, ArtifactSource.TELEGRAM, source_id,
                )
            except ValueError:
                await self.client.send_message(chat_id, "Cupbearer could not accept this file or URL.")
                return
        await self.notify(inspection)

    async def _callback(self, callback: dict) -> None:
        action, _, inspection_id = (callback.get("data") or "").partition(":")
        if action not in {"approve", "discard"} or not callback.get("id"):
            return
        chat_id = self.settings.telegram_owner_chat_id
        message = callback.get("message") or {}
        message_id = message.get("message_id")
        clear_markup = False
        try:
            if action == "approve":
                approved = await self.pipeline.approve(inspection_id)
                await self._send_sanitized(approved, chat_id, message_id)
                text = "Approved"
            else:
                await self.pipeline.discard(inspection_id)
                text = "Discarded"
            clear_markup = True
        except KeyError:
            text = "Inspection not found"
        except ValueError as exc:
            text = str(exc)
        if clear_markup and isinstance(message_id, int) and hasattr(self.client, "edit_message_reply_markup"):
            try:
                await self.client.edit_message_reply_markup(chat_id, message_id, {"inline_keyboard": []})
            except httpx.HTTPError:
                pass
        await self.client.answer_callback_query(callback["id"], text)

    def _caption(self, inspection: Inspection) -> str:
        verdict = inspection.verdict
        bundle = inspection.bundle
        incarnation = bundle.incarnation if bundle and bundle.incarnation is not None else "unnumbered"
        lines = [
            f"Incarnation #{incarnation}. The familiar reports {verdict.verdict.value} for {inspection.artifact.filename}.",
        ]
        trigger = verdict.llm_intent_reason or (verdict.deterministic_reasons[0] if verdict.deterministic_reasons else (verdict.reasons[0] if verdict.reasons else "no decisive trigger"))
        lines.append("Key trigger: " + trigger[:220])
        if bundle and bundle.checkpoint_restore_ms is not None:
            lines.append(f"NVMe respawn in {bundle.checkpoint_restore_ms} ms.")
        else:
            lines.append("NVMe respawn telemetry unavailable in the local airlock.")
        return "\n".join(lines)

    def _sanitized_document(self, inspection: Inspection) -> tuple[bytes, str] | None:
        if inspection.artifact.kind != ArtifactKind.PDF or not inspection.sanitized_pdf_path:
            return None
        expected = self.pipeline.artifacts_dir / inspection.id / "sanitized.pdf"
        if Path(inspection.sanitized_pdf_path) != expected or not expected.is_file():
            return None
        return expected.read_bytes(), f"cupbearer-{inspection.id}-sanitized.pdf"

    async def _send_sanitized(self, inspection: Inspection, chat_id: int, reply_to: int | None = None) -> None:
        document = self._sanitized_document(inspection)
        if document:
            content, filename = document
            await self.client.send_document(
                chat_id, content, filename,
                caption="Raster-only specimen. The original remains in quarantine.",
                reply_to_message_id=reply_to,
            )

    async def notify(self, inspection: Inspection) -> None:
        async with self._notifications:
            inspection = self.pipeline.require(inspection.id)
            if inspection.telegram_message_id:
                return
            chat_id = self.settings.telegram_owner_chat_id
            verdict = inspection.verdict
            caption = self._caption(inspection)
            buttons = []
            if inspection.status not in {InspectionStatus.VERIFIED, InspectionStatus.DISCARDED} and verdict.verdict != VerdictType.VERIFIED:
                if verdict.verdict != VerdictType.MALICIOUS:
                    buttons.append({"text": "Approve and file to Box", "callback_data": f"approve:{inspection.id}"})
                buttons.append({"text": "Discard", "callback_data": f"discard:{inspection.id}"})
            markup = {"inline_keyboard": [buttons]} if buttons else None
            sent = None
            try:
                if inspection.annotated_gif_path:
                    sent = await self.client.send_animation(
                        chat_id, Path(inspection.annotated_gif_path).read_bytes(), caption[:1000], markup,
                    )
                elif inspection.annotated_png_path:
                    sent = await self.client.send_photo(
                        chat_id, Path(inspection.annotated_png_path).read_bytes(), caption[:1000], markup,
                    )
            except (OSError, httpx.HTTPError):
                sent = None
            if sent is None:
                sent = await self.client.send_message(chat_id, caption[:3900], markup)
            if not isinstance(sent.get("message_id"), int):
                raise TypeError("Telegram did not return a message ID")
            await self.pipeline.record_telegram_message(inspection.id, chat_id, sent["message_id"])
            if verdict.verdict == VerdictType.VERIFIED:
                await self._send_sanitized(inspection, chat_id, sent["message_id"])
