import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .config import Settings
from .connectors import (
    BoxClient,
    GatewayClient,
    LLMClient,
    PineconeClient,
    SpritesAirlockClient,
    TelegramClient,
)
from .pipeline import InspectionPipeline
from .store import Store


def unsafe_deployment_settings(settings: Settings) -> list[str]:
    bad = []
    if len(settings.desk_access_token.strip()) < 16 or settings.desk_access_token == "dev-desk-token":
        bad.append("DESK_ACCESS_TOKEN")
    if (
        not re.fullmatch(r"[A-Za-z0-9_-]{16,256}", settings.telegram_webhook_secret)
        or settings.telegram_webhook_secret == "dev-secret"
    ):
        bad.append("TELEGRAM_WEBHOOK_SECRET")
    if not settings.telegram_owner_chat_id or settings.telegram_owner_chat_id < 1:
        bad.append("TELEGRAM_OWNER_CHAT_ID")
    if (
        not settings.inspect_access_token
        or len(settings.inspect_access_token.strip()) < 16
        or settings.inspect_access_token == settings.desk_access_token
    ):
        bad.append("CUPBEARER_INSPECT_TOKEN")
    try:
        public_url = urlsplit(settings.public_base_url)
        if (public_url.scheme != "https" or not public_url.hostname or public_url.username
                or public_url.path not in {"", "/"} or public_url.query or public_url.fragment):
            bad.append("PUBLIC_BASE_URL")
    except ValueError:
        bad.append("PUBLIC_BASE_URL")
    try:
        gateway_url = urlsplit(settings.sprites_gateway_base)
        if gateway_url.scheme != "https" or not gateway_url.hostname or gateway_url.username or gateway_url.password:
            bad.append("SPRITES_GATEWAY_BASE")
    except ValueError:
        bad.append("SPRITES_GATEWAY_BASE")
    return bad


def deployment_errors(settings: Settings) -> list[str]:
    bad = unsafe_deployment_settings(settings)
    for name in (
        "airlock_sprite_name", "airlock_connection_id", "airlock_baseline_checkpoint_id", "airlock_executable",
        "telegram_connection_id", "telegram_file_connection_id", "box_connection_id",
        "pinecone_connection_id", "pinecone_index_host",
    ):
        if not getattr(settings, name):
            bad.append(name.upper())
    if settings.llm_provider != "off" and not settings.llm_connection_id:
        bad.append("LLM_CONNECTION_ID")
    if settings.box_gateway_provider == "custom_api" and not settings.box_upload_connection_id:
        bad.append("BOX_UPLOAD_CONNECTION_ID")
    folders = (settings.box_inbox_folder_id, settings.box_hold_folder_id, settings.box_verified_folder_id)
    if len(set(folders)) != 3 or any(folder == "0" or not folder.isdecimal() for folder in folders):
        bad.append("BOX_INBOX_FOLDER_ID, BOX_HOLD_FOLDER_ID, BOX_VERIFIED_FOLDER_ID")
    return bad


@dataclass
class ButlerRuntime:
    pipeline: InspectionPipeline
    airlock: SpritesAirlockClient
    telegram: TelegramClient
    box: BoxClient
    pinecone: PineconeClient
    llm: LLMClient | None
    gateways: list[GatewayClient]

    async def close(self) -> None:
        try:
            for gateway in self.gateways:
                await gateway.aclose()
        finally:
            self.pipeline.store.close()


def build_runtime(settings: Settings) -> ButlerRuntime:
    bad = deployment_errors(settings)
    if bad:
        raise ValueError("missing or invalid deployment settings: " + ", ".join(bad))
    gateways = []

    def gateway(provider: str, connection_id: str) -> GatewayClient:
        client = GatewayClient(settings.sprites_gateway_base, provider, connection_id)
        gateways.append(client)
        return client

    store = Store(settings.sqlite_path)
    store.bind_airlock(json.dumps([
        settings.sprites_gateway_base, settings.airlock_connection_id,
        settings.airlock_sprite_name, settings.airlock_baseline_checkpoint_id,
    ]))
    airlock = SpritesAirlockClient(
        gateway("custom_api", settings.airlock_connection_id), settings.airlock_sprite_name,
        settings.airlock_baseline_checkpoint_id, settings.max_artifact_bytes,
        store=store, pinned_gateway=True, timeout=settings.airlock_timeout_seconds,
        executable=settings.airlock_executable,
    )
    telegram = TelegramClient(
        gateway("custom_api", settings.telegram_connection_id), settings.max_artifact_bytes,
        file_gateway=gateway("custom_api", settings.telegram_file_connection_id),
    )
    upload = (
        gateway("custom_api", settings.box_upload_connection_id)
        if settings.box_upload_connection_id else None
    )
    box = BoxClient(
        gateway(settings.box_gateway_provider, settings.box_connection_id), settings.max_artifact_bytes,
        upload_gateway=upload,
    )
    pinecone = PineconeClient(
        gateway(settings.pinecone_gateway_provider, settings.pinecone_connection_id),
        settings.pinecone_index_host, settings.pinecone_index_name,
    )
    llm = None
    if settings.llm_provider != "off":
        llm = LLMClient(
            gateway(settings.llm_gateway_provider, settings.llm_connection_id),
            settings.llm_provider, settings.llm_model,
        )
    pipeline = InspectionPipeline(
        store, airlock, box, pinecone, llm, settings.artifacts_dir,
        hold_folder_id=settings.box_hold_folder_id, verified_folder_id=settings.box_verified_folder_id,
        max_artifact_bytes=settings.max_artifact_bytes,
    )
    return ButlerRuntime(pipeline, airlock, telegram, box, pinecone, llm, gateways)
