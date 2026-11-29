from __future__ import annotations

import json

from .gateway import GatewayClient, read_limited


class TelegramClient:
    def __init__(
        self, gateway: GatewayClient, max_download: int = 16 * 1024 * 1024, *,
        file_gateway: GatewayClient | None = None,
    ):
        self.gateway = gateway
        self.file_gateway = file_gateway
        self.max_download = max_download

    async def send_message(self, chat_id: int, text: str, reply_markup: dict | None = None) -> dict:
        payload = {"chat_id": chat_id, "text": text, "disable_web_page_preview": True}
        if reply_markup: payload["reply_markup"] = reply_markup
        r = await self.gateway.request("POST", "sendMessage", json=payload); r.raise_for_status(); return r.json()["result"]

    async def send_photo(self, chat_id: int, png: bytes, caption: str, reply_markup: dict | None = None) -> dict:
        data = {"chat_id": str(chat_id), "caption": caption}
        if reply_markup: data["reply_markup"] = json.dumps(reply_markup)
        r = await self.gateway.request("POST", "sendPhoto", data=data, files={"photo": ("xray.png", png, "image/png")})
        r.raise_for_status(); return r.json()["result"]

    async def send_animation(self, chat_id: int, gif: bytes, caption: str, reply_markup: dict | None = None) -> dict:
        data = {"chat_id": str(chat_id), "caption": caption}
        if reply_markup: data["reply_markup"] = json.dumps(reply_markup)
        r = await self.gateway.request("POST", "sendAnimation", data=data, files={"animation": ("xray.gif", gif, "image/gif")})
        r.raise_for_status(); return r.json()["result"]

    async def send_document(self, chat_id: int, content: bytes, filename: str, caption: str = "", reply_to_message_id: int | None = None) -> dict:
        data = {"chat_id": str(chat_id), "caption": caption}
        if reply_to_message_id is not None: data["reply_to_message_id"] = str(reply_to_message_id)
        r = await self.gateway.request("POST", "sendDocument", data=data, files={"document": (filename, content, "application/pdf")})
        r.raise_for_status(); return r.json()["result"]

    async def answer_callback_query(self, callback_id: str, text: str = "") -> None:
        r = await self.gateway.request("POST", "answerCallbackQuery", json={"callback_query_id": callback_id, "text": text}); r.raise_for_status()

    async def edit_message_reply_markup(self, chat_id: int, message_id: int, reply_markup: dict | None = None) -> None:
        r = await self.gateway.request("POST", "editMessageReplyMarkup", json={"chat_id": chat_id, "message_id": message_id, "reply_markup": reply_markup or {}}); r.raise_for_status()

    async def download_file(self, file_id: str) -> bytes:
        r = await self.gateway.request("POST", "getFile", json={"file_id": file_id}); r.raise_for_status()
        result = r.json()["result"]
        if result.get("file_size", 0) > self.max_download:
            raise ValueError("file exceeds the artifact size limit")
        path = result["file_path"]
        gateway = self.file_gateway or self.gateway
        async with gateway.stream("GET", path if self.file_gateway else "file/" + path) as response:
            return await read_limited(response, self.max_download)

    async def webhook_info(self) -> dict:
        r = await self.gateway.request("GET", "getWebhookInfo")
        r.raise_for_status()
        return r.json()["result"]
