import json

import httpx
import pytest

from cupbearer.connectors.airlock_client import (
    DENY_ALL_POLICY,
    AirlockUnavailable,
    SpritesAirlockClient,
    parse_exec_frames,
)
from cupbearer.connectors.box_client import BoxClient
from cupbearer.connectors.gateway import GatewayClient, validate_gateway_path
from cupbearer.connectors.llm_client import LLMClient, LLMError, extract_json
from cupbearer.connectors.telegram_client import TelegramClient
from cupbearer.models import Artifact, ArtifactKind, ArtifactSource, Inspection
from cupbearer.store import Store


def frame(t, payload):
    return bytes([t]) + len(payload).to_bytes(4, "big") + payload


def gateway(transport, provider="custom"):
    return GatewayClient("https://api.sprites.dev/v1/gateway", provider, "conn", api_token="fly-token", transport=transport)


def test_gateway_url_validation():
    assert validate_gateway_path("sprites/x/fs/write") == "sprites/x/fs/write"
    for bad in ["../x", "/x", "x/../y", "https://evil", "x%2e%2e", "x\\y"]:
        with pytest.raises(ValueError):
            validate_gateway_path(bad)


def test_exec_frame_parser_stdout_stderr_exit():
    raw = frame(1, b"out") + frame(2, b"err") + frame(3, (0).to_bytes(4, "big"))
    result = parse_exec_frames(raw)
    assert (result.stdout, result.stderr, result.exit_code) == (b"out", b"err", 0)
    assert parse_exec_frames(b"\x03\x01").exit_code == 1
    with pytest.raises(ValueError):
        parse_exec_frames(frame(1, b"out"))


@pytest.mark.asyncio
async def test_sprites_airlock_detonate_restores_in_finally_and_sends_no_provider_secrets():
    calls = []
    policy = {}
    artifact = {"kind":"script","source":"replay","filename":"x.py","sha256":"a"*64,"size_bytes":1,"content_type":None,"source_id":None,"source_url":None,"received_at":"2026-01-01T00:00:00Z"}
    bundle = {"artifact":artifact,"extracted":{},"rendered_pages":[],"diff_regions":[],"events":[],"network":{"attempted":False,"hosts":[],"blocked_hosts":[]},"canaries":[],"canary_hits":[],"prompt_injection_hits":[],"analyzer_stdout":"","analyzer_stderr":"","sanitized_pdf_path":None,"timed_out":False,"error":None}
    def handler(request):
        calls.append((request.method, request.url.path, request.headers.get("authorization")))
        if request.url.path.endswith("/fs/write"): return httpx.Response(200, json={"ok": True})
        if request.url.path.endswith("/policy/network"):
            if request.method == "POST":
                policy.update(json.loads(request.content))
                assert policy == DENY_ALL_POLICY
            return httpx.Response(200, json=policy)
        if request.url.path.endswith("/exec"):
            assert request.url.params.get_list("cmd")[-1].endswith(".py")
            assert policy == DENY_ALL_POLICY
            return httpx.Response(200, content=b"\x03\x00")
        if request.url.path.endswith("/fs/read"): return httpx.Response(200, content=json.dumps(bundle).encode())
        if request.url.path.endswith("/restore"): return httpx.Response(200, text='{"type":"complete"}\n')
        return httpx.Response(404)
    client = SpritesAirlockClient(gateway(httpx.MockTransport(handler)), "cupbearer-airlock", "base")
    got = await client.detonate(b"print(1)", ArtifactKind.SCRIPT, "x.py")
    assert got.artifact.filename == "x.py"
    assert got.checkpoint_restore_ms is not None and got.checkpoint_restore_ms >= 1
    assert got.egress_policy == "deny-all"
    assert any(c[1].endswith("/restore") for c in calls)
    assert all("telegram" not in (c[2] or "").lower() and "box" not in (c[2] or "").lower() for c in calls)
    assert DENY_ALL_POLICY["rules"][0]["action"] == "deny"


@pytest.mark.asyncio
async def test_sprites_airlock_persists_rollback_failure_and_copies_pdf_evidence(tmp_path):
    db = tmp_path / "butler.db"
    policy = {}
    calls = []
    checkpoint_ok = False

    def handler(request):
        path = request.url.path.rsplit("/custom/conn/", 1)[1]
        calls.append(path)
        if path == "policy/network":
            if request.method == "POST":
                policy.update(json.loads(request.content))
            return httpx.Response(200, json=policy)
        if path == "fs/write":
            return httpx.Response(200)
        if path == "exec":
            assert policy == DENY_ALL_POLICY
            return httpx.Response(200, content=b"\x03\x00")
        if path == "checkpoints/base/restore":
            event = "complete" if checkpoint_ok else "info"
            return httpx.Response(200, text=json.dumps({"type": event}) + "\n")
        if path == "fs/read":
            name = request.url.params["path"].rsplit("/", 1)[1]
            if name == "bundle.json":
                return httpx.Response(200, json={
                    "artifact": {
                        "kind": "pdf", "source": "replay", "filename": "payload.pdf",
                        "sha256": "a" * 64, "size_bytes": 9,
                    },
                    "rendered_pages": [{"page": 1, "png_path": "/tmp/out/page-1.png", "width": 1, "height": 1}],
                    "sanitized_pdf_path": "/tmp/out/sanitized.pdf",
                })
            if name.endswith(".png"):
                return httpx.Response(200, content=bytes([137, 80, 78, 71, 13, 10, 26, 10]) + b"fake")
            if name == "sanitized.pdf":
                return httpx.Response(200, content=b"%PDF-fake")
            return httpx.Response(200, content=name.encode())
        return httpx.Response(404)

    connector = gateway(httpx.MockTransport(handler))
    store = Store(db)
    client = SpritesAirlockClient(connector, "airlock", "base", store=store, pinned_gateway=True)
    with pytest.raises(AirlockUnavailable):
        await client.detonate(b"test", ArtifactKind.PDF, "invoice.pdf", output_dir=tmp_path / "failed")
    assert store.airlock_is_dirty()
    store.close()

    store = Store(db)
    client = SpritesAirlockClient(connector, "airlock", "base", store=store, pinned_gateway=True)
    call_count = len(calls)
    with pytest.raises(AirlockUnavailable):
        await client.detonate(b"test", ArtifactKind.PDF, "invoice.pdf")
    with store.airlock_guard(), pytest.raises(AirlockUnavailable, match="coordination"):
        await client.recover()
    assert len(calls) == call_count
    checkpoint_ok = True
    await client.recover()
    assert not store.airlock_is_dirty()

    output = tmp_path / "success"
    bundle = await client.detonate(b"test", ArtifactKind.PDF, "invoice.pdf", output_dir=output)
    assert bundle.rendered_pages[0].png_path == str(output / "page-1.png")
    assert bundle.sanitized_pdf_path == str(output / "sanitized.pdf")
    assert (output / "page-1.png").read_bytes().startswith(bytes([137, 80, 78, 71]))
    assert (output / "sanitized.pdf").read_bytes().startswith(b"%PDF-")
    assert not store.airlock_is_dirty()
    await connector.aclose()
    store.close()


@pytest.mark.asyncio
async def test_box_rejects_unsafe_redirect_and_multipart_orders_attributes_first():
    requests = []
    def handler(request):
        requests.append(request)
        if request.url.path.endswith("/content") and request.method == "GET":
            return httpx.Response(302, headers={"location": "https://evil.example/file"})
        return httpx.Response(200, json={"entries": []})
    client = BoxClient(gateway(httpx.MockTransport(handler), "box"))
    with pytest.raises(ValueError):
        await client.download_file("123")
    def upload_handler(request):
        requests.append(request); return httpx.Response(200, json={"entries":[{"id":"1"}]})
    client = BoxClient(gateway(httpx.MockTransport(upload_handler), "box"))
    await client.upload_file("folder", "a.pdf", b"pdf")
    body = requests[-1].content
    assert body.index(b'name="attributes"') < body.index(b'name="file"')


def test_llm_extracts_json_and_rejects_non_json():
    assert extract_json('prefix {"answer":"yes"} suffix') == {"answer": "yes"}
    with pytest.raises(LLMError):
        extract_json("no json")


@pytest.mark.asyncio
async def test_llm_verdict_brief_and_answer_question_include_schema_instructions():
    prompts = []

    def handler(request):
        body = json.loads(request.content)
        prompt = body["contents"][0]["parts"][0]["text"]
        prompts.append(prompt)
        reply = {"summary": "Clean invoice."} if "task=verdict-brief" in prompt else {"answer": "Acme Parts."}
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": json.dumps(reply)}]}}]})

    client = LLMClient(gateway(httpx.MockTransport(handler), "gemini"))
    brief = await client.verdict_brief({"signals": {"verdict": "VERIFIED"}, "hidden_text_hit_count": 0})
    answer = await client.answer_question("Who is the vendor?", {"extracted": {"vendor_name": "Acme Parts"}})

    assert brief == {"summary": "Clean invoice."}
    assert answer == "Acme Parts."
    brief_data = json.loads(prompts[0].split("\ndata=", 1)[1])
    qa_data = json.loads(prompts[1].split("\ndata=", 1)[1])
    assert '"summary"' in brief_data["instructions"]
    assert brief_data["signals"] == {"verdict": "VERIFIED"}
    assert brief_data["hidden_text_hit_count"] == 0
    assert '"answer"' in qa_data["instructions"]
    assert qa_data["question"] == "Who is the vendor?"
    assert qa_data["evidence"] == {"extracted": {"vendor_name": "Acme Parts"}}


@pytest.mark.asyncio
async def test_telegram_gateway_calls_carry_no_bot_token():
    seen = []
    def handler(request):
        seen.append((request.url.path, request.headers.get("authorization","")))
        if request.url.path.endswith(("/sendMessage", "/sendAnimation", "/sendDocument")):
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 7}})
        return httpx.Response(200, json={"ok": True, "result": {}})
    client = TelegramClient(gateway(httpx.MockTransport(handler), "telegram"))
    result = await client.send_message(1, "hello")
    assert result["message_id"] == 7
    await client.send_animation(1, b"GIF89a", "caption")
    await client.send_document(1, b"%PDF-1", "cupbearer-id-sanitized.pdf")
    assert seen[0][0].endswith("/sendMessage")
    assert any(path.endswith("/sendAnimation") for path, _ in seen)
    assert any(path.endswith("/sendDocument") for path, _ in seen)
    assert all("bot" not in auth.lower() for _, auth in seen)


def test_staged_name_preserves_repo_compound_suffixes():
    from cupbearer.connectors.airlock_client import staged_name
    assert staged_name("evil.tar.gz") == "payload.tar.gz"
    assert staged_name("evil.tgz") == "payload.tgz"
    assert staged_name("evil.zip") == "payload.zip"


def test_airlock_guard_does_not_block_inspection_writes(tmp_path):
    store = Store(tmp_path / "butler.db")
    inspection = Inspection(
        artifact=Artifact(
            kind=ArtifactKind.PDF,
            source=ArtifactSource.REPLAY,
            filename="x.pdf",
            sha256="a" * 64,
            size_bytes=1,
        )
    )
    with store.airlock_guard():
        store.save(inspection)
        assert store.get(inspection.id) is not None
    store.close()
