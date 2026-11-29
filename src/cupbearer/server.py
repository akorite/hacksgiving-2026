from __future__ import annotations

import asyncio
import hmac
import logging
from contextlib import asynccontextmanager, suppress
from pathlib import Path

import httpx
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from .box_watcher import BoxWatcher, kind_for_name
from .config import Settings, get_settings
from .connectors.airlock_client import AirlockUnavailable, LocalAirlockClient, SpritesAirlockClient
from .connectors.telegram_client import TelegramClient
from .fixtures import load_fixtures, resolve_fixture
from .models import ArtifactKind, ArtifactSource, Inspection, agent_verdict_response
from .pipeline import InspectionPipeline
from .runtime import build_runtime, unsafe_deployment_settings
from .store import Store
from .telegram_bot import TelegramBot

logger = logging.getLogger(__name__)


class ChatIn(BaseModel):
    question: str = Field(min_length=1, max_length=4000)


class ReplayIn(BaseModel):
    fixture_id: str


def same_secret(value: str | None, expected: str) -> bool:
    return bool(value) and hmac.compare_digest(value.encode(), expected.encode())


def create_production_app() -> FastAPI:
    settings = get_settings().model_copy(update={"environment": "production", "local_airlock": False})
    return create_app(settings=settings)


def create_app(
    pipeline: InspectionPipeline | None = None, watcher: BoxWatcher | None = None,
    settings: Settings | None = None, *, telegram_client: TelegramClient | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    production = not settings.is_local or not settings.local_airlock
    runtime = None
    if production:
        invalid = unsafe_deployment_settings(settings)
        if invalid:
            raise ValueError("missing or invalid deployment settings: " + ", ".join(invalid))
        if isinstance(getattr(pipeline, "airlock", None), LocalAirlockClient):
            raise ValueError("production requires the remote Airlock")
        if pipeline is None:
            runtime = build_runtime(settings)
            pipeline = runtime.pipeline
            telegram_client = runtime.telegram
    owns_local_store = pipeline is None
    if pipeline is None:
        local_store = Store(settings.sqlite_path)
        pipeline = InspectionPipeline(
            local_store, LocalAirlockClient(settings.airlock_timeout_seconds, store=local_store),
            artifacts_dir=settings.artifacts_dir, max_artifact_bytes=settings.max_artifact_bytes,
        )
    telegram_bot = TelegramBot(telegram_client, pipeline, settings) if telegram_client else None
    if runtime and watcher is None:
        watcher = BoxWatcher(
            runtime.box, pipeline, settings.box_inbox_folder_id, settings.poll_interval_seconds,
            notify=telegram_bot.notify,
        )
    if telegram_bot and watcher:
        telegram_bot.sync_fn = watcher.sync_now
    remote = pipeline.airlock if isinstance(pipeline.airlock, SpritesAirlockClient) else None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if remote and remote.is_dirty():
            try:
                await remote.recover()
            except AirlockUnavailable:
                logger.error("Airlock startup recovery failed")
        task = asyncio.create_task(watcher.run()) if watcher else None
        try:
            yield
        finally:
            if task:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
            if runtime:
                await runtime.close()
            elif owns_local_store:
                pipeline.store.close()

    app = FastAPI(title="Cupbearer", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.pipeline = pipeline
    app.state.watcher = watcher
    app.state.telegram_bot = telegram_bot

    def is_owner(request: Request) -> bool:
        if not production:
            return True
        return same_secret(
            request.headers.get("authorization"), f"Bearer {settings.desk_access_token}",
        )

    def is_scoped_inspect_token(request: Request) -> bool:
        if not production or not settings.inspect_access_token:
            return False
        return same_secret(
            request.headers.get("authorization"), f"Bearer {settings.inspect_access_token}",
        )

    def require_owner(request: Request) -> None:
        if is_owner(request):
            return
        raise HTTPException(403 if is_scoped_inspect_token(request) else 401, "owner authentication required")

    def require_machine_reader(request: Request) -> None:
        if is_owner(request) or is_scoped_inspect_token(request):
            return
        raise HTTPException(401, "machine authentication required")

    def require_owner_inspection(request: Request, inspection_id: str) -> Inspection:
        require_owner(request)
        item = pipeline.store.get(inspection_id)
        if not item:
            raise HTTPException(404, "inspection not found")
        return item

    def require_machine_inspection(request: Request, inspection_id: str) -> Inspection:
        require_machine_reader(request)
        item = pipeline.store.get(inspection_id)
        if not item:
            raise HTTPException(404, "inspection not found")
        return item

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["referrer-policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["cache-control"] = "no-store"
        return response

    @app.exception_handler(httpx.HTTPError)
    @app.exception_handler(AirlockUnavailable)
    async def dependency_unavailable(request: Request, exc: Exception):
        logger.warning("A dependency is unavailable for %s", request.url.path)
        return JSONResponse({"detail": "An inspection dependency is unavailable"}, status_code=503)

    @app.get("/health")
    def health():
        if remote and not remote.is_healthy():
            return JSONResponse({"status": "airlock-unavailable"}, status_code=503)
        return {"status": "ok"}

    @app.get("/api/inspections")
    def inspections(request: Request):
        require_owner(request)
        return [i.model_dump(mode="json") for i in pipeline.store.list()]

    @app.get("/api/inspections/{inspection_id}")
    def inspection(inspection_id: str, request: Request):
        return require_owner_inspection(request, inspection_id).model_dump(mode="json")

    @app.get("/api/inspections/{inspection_id}/verdict")
    def inspection_verdict(inspection_id: str, request: Request):
        item = require_machine_inspection(request, inspection_id)
        if not item.verdict:
            raise HTTPException(409, "inspection verdict is unavailable")
        return agent_verdict_response(item).model_dump(mode="json")

    @app.get("/api/inspections/{inspection_id}/xray")
    def xray(inspection_id: str, request: Request):
        item = require_owner_inspection(request, inspection_id)
        if not item.annotated_png_path or not Path(item.annotated_png_path).exists():
            raise HTTPException(404, "xray not found")
        return FileResponse(item.annotated_png_path, media_type="image/png")

    @app.get("/api/inspections/{inspection_id}/page")
    def rendered_page(inspection_id: str, request: Request):
        item = require_owner_inspection(request, inspection_id)
        pages = item.bundle.rendered_pages if item.bundle else []
        if not pages or not Path(pages[0].png_path).exists():
            raise HTTPException(404, "rendered page not found")
        return FileResponse(pages[0].png_path, media_type="image/png")

    @app.get("/api/inspections/{inspection_id}/sanitized.pdf")
    def sanitized_pdf(inspection_id: str, request: Request):
        item = require_machine_inspection(request, inspection_id)
        if (
            is_scoped_inspect_token(request) and not is_owner(request)
            and (not item.verdict or item.verdict.verdict.value != "VERIFIED")
        ):
            raise HTTPException(403, "sanitized pdf is released only for verified inspections")
        expected = pipeline.artifacts_dir / item.id / "sanitized.pdf"
        if not item.sanitized_pdf_path or Path(item.sanitized_pdf_path) != expected or not expected.is_file():
            raise HTTPException(404, "sanitized pdf not found")
        return FileResponse(
            expected,
            media_type="application/pdf",
            filename=f"cupbearer-{item.id}-sanitized.pdf",
        )

    @app.post("/api/inspect")
    async def inspect_upload(
        request: Request,
        filename: str = "upload.bin",
        kind: str | None = None,
        source: str = "api",
        url: str | None = None,
    ):
        require_machine_reader(request)
        clean_name = Path(filename.replace("\\", "/")).name or "upload.bin"
        try:
            artifact_kind = ArtifactKind(kind.lower()) if kind else (ArtifactKind.LINK if url else kind_for_name(clean_name))
        except ValueError:
            raise HTTPException(400, "unsupported artifact kind") from None
        try:
            artifact_source = ArtifactSource(source.lower())
        except ValueError:
            raise HTTPException(400, "unsupported artifact source") from None
        if artifact_source not in {ArtifactSource.API, ArtifactSource.CLI, ArtifactSource.MCP}:
            raise HTTPException(400, "inspection source must be api, cli, or mcp")
        if url:
            if artifact_kind != ArtifactKind.LINK:
                raise HTTPException(400, "url inspections must use kind=link")
            content = url.encode()
            clean_name = url
        else:
            chunks = bytearray()
            async for chunk in request.stream():
                if len(chunks) + len(chunk) > settings.max_artifact_bytes:
                    raise HTTPException(413, "file exceeds the 16 MiB artifact limit")
                chunks.extend(chunk)
            if not chunks:
                raise HTTPException(400, "empty payload")
            content = bytes(chunks)
        item = await pipeline.inspect_bytes(content, clean_name, artifact_kind, artifact_source)
        return agent_verdict_response(item).model_dump(mode="json")

    @app.post("/api/inspections/{inspection_id}/chat")
    async def chat(inspection_id: str, body: ChatIn, request: Request):
        require_owner_inspection(request, inspection_id)
        try:
            return {"answer": await pipeline.answer(inspection_id, body.question)}
        except KeyError:
            raise HTTPException(404, "inspection not found")

    @app.post("/api/inspections/{inspection_id}/approve")
    async def approve(inspection_id: str, request: Request):
        require_owner(request)
        try:
            return (await pipeline.approve(inspection_id)).model_dump(mode="json")
        except KeyError:
            raise HTTPException(404, "inspection not found")
        except ValueError as exc:
            raise HTTPException(409, str(exc))

    @app.post("/api/inspections/{inspection_id}/discard")
    async def discard(inspection_id: str, request: Request):
        require_owner(request)
        try:
            return (await pipeline.discard(inspection_id)).model_dump(mode="json")
        except KeyError:
            raise HTTPException(404, "inspection not found")
        except ValueError as exc:
            raise HTTPException(409, str(exc))

    @app.get("/api/replay")
    def replay_list(request: Request) -> list[dict]:
        require_owner(request)
        return [f.model_dump(mode="json") for f in load_fixtures()]

    @app.post("/api/replay")
    async def replay(body: ReplayIn, request: Request):
        require_owner(request)
        resolved = resolve_fixture(body.fixture_id)
        if not resolved:
            raise HTTPException(404, "fixture not found")
        fixture, filename, content = resolved
        item = await pipeline.inspect_bytes(content, filename, fixture.kind, ArtifactSource.REPLAY, fixture.id)
        return item.model_dump(mode="json")

    @app.post("/api/sync")
    async def sync(request: Request):
        require_owner(request)
        if not app.state.watcher:
            return {"inspections": [], "mode": "local-no-box"}
        return {"inspections": await app.state.watcher.sync_now()}

    @app.post("/api/airlock/recover")
    async def recover(request: Request):
        require_owner(request)
        if not remote:
            raise HTTPException(409, "remote Airlock is unavailable")
        await remote.recover()
        return {"status": "clean"}

    async def run_telegram_update(update: dict) -> None:
        if not telegram_bot:
            return
        try:
            await telegram_bot.handle(update)
        except (AirlockUnavailable, httpx.HTTPError, OSError, RuntimeError, ValueError, TypeError):
            logger.exception("Telegram webhook processing failed for update %s", update.get("update_id"))

    @app.post("/api/webhooks/telegram")
    async def telegram(
        request: Request,
        background_tasks: BackgroundTasks,
        x_telegram_bot_api_secret_token: str | None = Header(default=None),
    ):
        if not same_secret(x_telegram_bot_api_secret_token, settings.telegram_webhook_secret):
            raise HTTPException(401, "bad webhook secret")
        if not telegram_bot:
            raise HTTPException(503, "Telegram intake is unavailable")
        try:
            update = await request.json()
        except ValueError:
            raise HTTPException(400, "invalid Telegram update") from None
        if not isinstance(update, dict):
            raise HTTPException(400, "invalid Telegram update")
        background_tasks.add_task(run_telegram_update, update)
        return {"ok": True}

    return app
