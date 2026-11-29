from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import pymupdf
from pydantic import ValidationError

from cupbearer.config import Settings
from cupbearer.connectors.airlock_client import DENY_ALL_POLICY
from cupbearer.models import ArtifactKind
from cupbearer.runtime import build_runtime, deployment_errors


def deny_all_policy() -> dict:
    return DENY_ALL_POLICY


def webhook_payload(public_base_url: str, secret: str) -> dict:
    return {
        "url": public_base_url.rstrip("/") + "/api/webhooks/telegram",
        "secret_token": secret,
        "allowed_updates": ["message", "callback_query"],
    }


def configuration() -> tuple[Settings | None, list[str]]:
    try:
        settings = Settings()
    except ValidationError as exc:
        return None, sorted({str(error["loc"][0]).upper() for error in exc.errors()})
    return settings, deployment_errors(settings)


def has_file_header(path: str, header: bytes) -> bool:
    with Path(path).open("rb") as file:
        return file.read(len(header)) == header


def probe(dry_run: bool = True) -> dict:
    if not dry_run:
        return asyncio.run(check_deployment(detonate=False))
    _, missing = configuration()
    return {
        "ok": not missing,
        "mode": "configuration-only",
        "config": {"ok": not missing, "missing": missing},
        "airlock_self_proxy": {"paths": ["policy/network", "exec", "fs/write", "fs/read"]},
        "telegram": {"paths": ["getWebhookInfo", "sendMessage", "getFile"]},
        "box": {"paths": ["2.0/folders/{id}", "2.0/files/{id}/content", "2.0/files/content"]},
        "pinecone": {"requires_precreated_index": True},
    }


async def check_deployment(*, detonate: bool) -> dict:
    settings, missing = configuration()
    if missing:
        return {"ok": False, "config": {"ok": False, "missing": missing}}
    runtime = build_runtime(settings)
    checks = {}

    async def check(name, request):
        try:
            checks[name] = {"ok": bool(await request())}
        except (httpx.HTTPError, OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
            checks[name] = {"ok": False, "error": type(exc).__name__}

    async def service_health():
        async with httpx.AsyncClient(timeout=15, trust_env=False) as client:
            url = settings.public_base_url.rstrip("/")
            response = await client.get(url + "/health")
            response.raise_for_status()
            async with client.stream("GET", url + "/api/inspections") as private:
                return response.json().get("status") == "ok" and private.status_code == 401

    async def airlock_policy():
        return (await runtime.airlock.get_network_policy()).get("rules") == DENY_ALL_POLICY["rules"]

    async def telegram_webhook():
        info = await runtime.telegram.webhook_info()
        return info.get("url") == webhook_payload(settings.public_base_url, settings.telegram_webhook_secret)["url"]

    async def benign_pdf():
        with pymupdf.open() as document:
            document.new_page().insert_text((72, 72), "Cupbearer deployment check")
            payload = document.tobytes()
        with TemporaryDirectory(prefix="cupbearer-smoke-") as directory:
            bundle = await runtime.airlock.detonate(
                payload, ArtifactKind.PDF, "health.pdf", output_dir=Path(directory),
            )
            if bundle.error or not bundle.rendered_pages or not bundle.sanitized_pdf_path:
                return False
            png_ok, pdf_ok = await asyncio.gather(
                asyncio.to_thread(has_file_header, bundle.rendered_pages[0].png_path, b"\x89PNG\r\n\x1a\n"),
                asyncio.to_thread(has_file_header, bundle.sanitized_pdf_path, b"%PDF-"),
            )
            return png_ok and pdf_ok and not runtime.airlock.is_dirty()

    async def llm_brief():
        brief = await runtime.llm.verdict_brief({"check": "Cupbearer deployment", "expected_field": "summary"})
        return isinstance(brief.get("summary"), str)

    try:
        await check("service", service_health)
        await check("airlock_policy", airlock_policy)
        await check("telegram_webhook", telegram_webhook)
        await check("box_inbox", lambda: runtime.box.verify_folder(settings.box_inbox_folder_id))
        await check("box_hold", lambda: runtime.box.verify_folder(settings.box_hold_folder_id))
        await check("box_vault", lambda: runtime.box.verify_folder(settings.box_verified_folder_id))
        await check("pinecone_index", runtime.pinecone.verify_index)
        if detonate:
            await check("airlock_pdf_and_rollback", benign_pdf)
            if runtime.llm:
                await check("llm_brief", llm_brief)
    finally:
        await runtime.close()
    return {"ok": all(item["ok"] for item in checks.values()), "checks": checks}


def smoke() -> dict:
    return asyncio.run(check_deployment(detonate=True))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a provisioned Cupbearer Sprites deployment")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--probe", action="store_true")
    mode.add_argument("--smoke", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.smoke and args.dry_run:
        parser.error("--smoke requires a live deployment")
    result = smoke() if args.smoke else probe(dry_run=args.dry_run or not args.probe)
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
