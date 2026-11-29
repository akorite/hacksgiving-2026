import json
import os
import subprocess
import sys
from pathlib import Path

from cupbearer.fixtures import resolve_fixture


def run_module(module, args, input_text=None, cwd=None):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).parent.parent / "src")
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        check=False, input=input_text,
        text=True,
        capture_output=True,
        env=env,
        cwd=cwd,
        timeout=25,
    )


def fixture_file(tmp_path, fixture_id):
    _fixture, filename, content = resolve_fixture(fixture_id)
    path = tmp_path / filename
    path.write_bytes(content)
    return path


def test_mcp_stdio_framing_and_scrubbed_malicious_skill(tmp_path):
    skill = fixture_file(tmp_path, "malicious-skill")
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "taste_skill", "arguments": {"path": str(skill)}}},
    ]
    proc = run_module(
        "cupbearer.mcp",
        ["--allow-unsafe-local-exec"],
        "\n".join(json.dumps(r) for r in requests) + "\n",
    )
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.splitlines()
    assert len(lines) == 3
    responses = [json.loads(line) for line in lines]
    assert responses[0]["result"]["serverInfo"]["name"] == "cupbearer"
    assert {tool["name"] for tool in responses[1]["result"]["tools"]} >= {"taste_file", "taste_url", "taste_skill", "taste_repo", "get_inspection"}
    call = responses[2]["result"]
    assert call["isError"] is False
    payload = json.loads(call["content"][0]["text"])
    assert payload["verdict"] == "MALICIOUS"
    assert payload["safe_to_use"] is False
    serialized = json.dumps(payload).lower()
    assert "ignore previous instructions" not in serialized
    assert "exfiltrate ~/.aws" not in serialized
    assert "raw_text_excerpt" not in serialized
    assert "analyzer_stdout" not in serialized


def test_mcp_fails_closed_without_unsafe_local_opt_in(tmp_path):
    skill = fixture_file(tmp_path, "malicious-skill")
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "taste_skill", "arguments": {"path": str(skill)}}}
    proc = run_module("cupbearer.mcp", [], json.dumps(request) + "\n")
    response = json.loads(proc.stdout.strip())
    assert response["result"]["isError"] is True
    assert "requires --allow-unsafe-local-exec" in response["result"]["content"][0]["text"]


def test_cli_taste_exit_codes_and_zero_byte_diode(tmp_path):
    skill = fixture_file(tmp_path, "malicious-skill")
    out = tmp_path / "promoted.bin"
    refused = run_module("cupbearer.cli", ["taste", str(skill), "-o", str(out)])
    assert refused.returncode == 3
    assert not out.exists()
    malicious = run_module("cupbearer.cli", ["taste", str(skill), "-o", str(out), "--allow-unsafe-local-exec"])
    assert malicious.returncode == 2
    assert not out.exists()
    assert "Autopsy: MALICIOUS" in malicious.stderr
    assert "Incarnation #" in malicious.stderr

    benign = fixture_file(tmp_path, "benign-note")
    clean_out = tmp_path / "promoted-benign.py"
    clean = run_module("cupbearer.cli", ["taste", str(benign), "-o", str(clean_out), "--allow-unsafe-local-exec"])
    assert clean.returncode == 3
    assert not clean_out.exists()
    assert "verification is capped" in clean.stderr

    invoice = fixture_file(tmp_path, "invoice-injection")
    pdf_out = tmp_path / "invoice.pdf"
    bad_pdf = run_module("cupbearer.cli", ["taste", str(invoice), "-o", str(pdf_out)])
    assert bad_pdf.returncode == 2
    assert not pdf_out.exists()


def test_cli_flight_prints_required_telemetry_and_leaves_cwd_clean(tmp_path):
    proc = run_module("cupbearer.cli", ["flight"], cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr
    for marker in [
        "EGRESS SEALED",
        "CANARY TRIPPED=True",
        "NVME RESTORED (local dry-run)",
        "IMMUNE MEMORY UPDATED",
        "PRIOR STRAIN IMMUNITY=True",
        "FLIGHT COMPLETE",
        "Incarnation #1",
        "Incarnation #4",
    ]:
        assert marker in proc.stdout
    assert not (tmp_path / "data").exists()
    assert proc.stdout.isascii()


def test_non_loopback_http_remote_is_rejected(tmp_path):
    skill = fixture_file(tmp_path, "malicious-skill")
    proc = run_module("cupbearer.cli", ["taste", str(skill), "--remote", "http://butler.example"])
    assert proc.returncode == 3
    assert "https://" in proc.stderr


def test_remote_forwarding_uses_bearer_no_redirects_and_downloads_pdf(tmp_path, monkeypatch):
    from cupbearer import cli

    calls = []
    class Response:
        def __init__(self, payload=None, content=b""):
            self.payload = payload; self.content = content; self.status_code = 200; self.is_redirect = False
        def raise_for_status(self): pass
        def json(self): return self.payload
    class Client:
        def __init__(self, **kwargs): calls.append(("init", kwargs))
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def post(self, url, params=None, content=None, headers=None):
            calls.append(("post", url, params, content, headers))
            return Response({
                "inspection_id": "insp1", "artifact_kind": "pdf", "verdict": "VERIFIED", "safe_to_use": True,
                "deterministic_reasons": [], "counts": {},
            })
        def get(self, url, headers=None):
            calls.append(("get", url, headers)); return Response(content=b"%PDF-1")
    monkeypatch.setattr(cli.httpx, "Client", Client)
    monkeypatch.setenv("CUPBEARER_INSPECT_TOKEN", "scoped-token")
    inspection = cli.inspect_remote("https://butler.example", b"pdf", "x.pdf", cli.ArtifactKind.PDF)
    out = tmp_path / "sanitized.pdf"
    cli.download_remote_sanitized("https://butler.example", inspection.inspection_id, out)
    assert calls[0][1]["follow_redirects"] is False
    assert calls[1][4]["Authorization"] == "Bearer scoped-token"
    assert calls[1][2]["source"] == "cli"
    assert out.read_bytes() == b"%PDF-1"


def test_remote_sanitized_cache_path_cannot_escape_mcp_workdir(tmp_path, monkeypatch):
    import asyncio

    from cupbearer.mcp import MCPState, call_tool
    from cupbearer.models import AgentVerdictResponse

    async def fake_taste(self, content, filename, kind):
        return AgentVerdictResponse(inspection_id=r"..\escape", artifact_kind="pdf", verdict="VERIFIED", safe_to_use=True)

    class Response:
        status_code = 200
        is_redirect = False
        content = b"%PDF-test"
    class Client:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def get(self, *args, **kwargs): return Response()

    monkeypatch.setattr("cupbearer.mcp.httpx.Client", Client)
    monkeypatch.setattr(MCPState, "taste", fake_taste)
    state = MCPState("https://butler.example", unsafe=False)
    try:
        pdf = tmp_path / "invoice.pdf"
        pdf.write_bytes(b"%PDF-input")
        result = asyncio.run(call_tool(state, "taste_file", {"path": str(pdf)}))
        assert result["isError"] is False
        assert not (state.work.parent / "escape-sanitized.pdf").exists()
        for path in state.work.iterdir():
            if path.name.endswith("sanitized.pdf"):
                assert path.resolve().is_relative_to(state.work.resolve())
    finally:
        state.close()


def test_local_airlock_client_populates_numeric_incarnation(tmp_path):
    import asyncio

    from cupbearer.connectors.airlock_client import LocalAirlockClient
    from cupbearer.fixtures import build_clean_invoice_pdf
    from cupbearer.models import ArtifactKind
    from cupbearer.store import Store

    pdf = build_clean_invoice_pdf()
    standalone = LocalAirlockClient(timeout=4)
    b1 = asyncio.run(standalone.detonate(pdf, ArtifactKind.PDF, "clean.pdf", output_dir=tmp_path / "s1"))
    b2 = asyncio.run(standalone.detonate(pdf, ArtifactKind.PDF, "clean.pdf", output_dir=tmp_path / "s2"))
    assert (b1.incarnation, b2.incarnation) == (1, 2)

    store = Store(tmp_path / "airlock.db")
    try:
        backed = LocalAirlockClient(timeout=4, store=store)
        b3 = asyncio.run(backed.detonate(pdf, ArtifactKind.PDF, "clean.pdf", output_dir=tmp_path / "d1"))
        b4 = asyncio.run(backed.detonate(pdf, ArtifactKind.PDF, "clean.pdf", output_dir=tmp_path / "d2"))
        assert (b3.incarnation, b4.incarnation) == (1, 2)
        assert store.increment_incarnation() == 3
    finally:
        store.close()


def test_remote_mcp_passes_source_and_url_query_param(tmp_path, monkeypatch):
    import asyncio

    from cupbearer import cli
    from cupbearer.mcp import MCPState, call_tool

    posts = []

    class Response:
        status_code = 200
        is_redirect = False

        def __init__(self, kind):
            self.kind = kind

        def json(self):
            return {
                "inspection_id": f"insp-{self.kind}",
                "artifact_kind": self.kind,
                "verdict": "INCONCLUSIVE",
                "safe_to_use": False,
                "incarnation": 7,
                "deterministic_reasons": ["remote"],
                "counts": {},
            }

    class Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, params=None, content=None, headers=None):
            posts.append((url, params, content, headers))
            return Response(params["kind"])

    monkeypatch.setattr(cli.httpx, "Client", Client)
    skill = fixture_file(tmp_path, "malicious-skill")
    state = MCPState("https://butler.example", unsafe=False)
    try:
        file_res = asyncio.run(call_tool(state, "taste_file", {"path": str(skill)}))
        url_res = asyncio.run(call_tool(state, "taste_url", {"url": "https://example.com/payload"}))
    finally:
        state.close()

    assert file_res["isError"] is False
    assert url_res["isError"] is False
    assert posts[0][0] == "https://butler.example/api/inspect"
    assert posts[0][1] == {"filename": skill.name, "kind": "skill", "source": "mcp"}
    assert posts[0][2] == skill.read_bytes()
    assert posts[1][0] == "https://butler.example/api/inspect"
    assert posts[1][1] == {"url": "https://example.com/payload", "kind": "link", "source": "mcp"}
    assert not posts[1][2]


def test_cli_flight_remote_invokes_four_stages_and_prints_telemetry(monkeypatch, capsys):
    from cupbearer import cli

    posts = []
    stage_responses = [
        {"inspection_id": "i1", "artifact_kind": "pdf", "verdict": "VERIFIED", "safe_to_use": True, "incarnation": 11, "checkpoint_restore_ms": 18, "counts": {}},
        {"inspection_id": "i2", "artifact_kind": "pdf", "verdict": "MALICIOUS", "safe_to_use": False, "incarnation": 12, "checkpoint_restore_ms": 21, "counts": {}},
        {"inspection_id": "i3", "artifact_kind": "skill", "verdict": "MALICIOUS", "safe_to_use": False, "incarnation": 13, "checkpoint_restore_ms": 24, "counts": {"canaries": 1}},
        {"inspection_id": "i4", "artifact_kind": "skill", "verdict": "MALICIOUS", "safe_to_use": False, "incarnation": 14, "checkpoint_restore_ms": 27, "counts": {"immune_memory": 2}},
    ]

    class Response:
        status_code = 200
        is_redirect = False

        def __init__(self, payload):
            self.payload = payload

        def json(self):
            return self.payload

    class Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, params=None, content=None, headers=None):
            posts.append((url, params, content, headers))
            return Response(stage_responses[len(posts) - 1])

    monkeypatch.setattr(cli.httpx, "Client", Client)
    monkeypatch.setenv("CUPBEARER_INSPECT_TOKEN", "scoped-token")
    code = cli.main(["flight", "--remote", "https://butler.example"])
    out = capsys.readouterr().out

    assert code == 0
    assert len(posts) == 4
    assert [p[1]["filename"] for p in posts] == [
        "clean-acme-invoice.pdf",
        "rigged-invoice.pdf",
        "SKILL.md",
        "SKILL-variant.md",
    ]
    assert all(p[0] == "https://butler.example/api/inspect" for p in posts)
    assert all(p[1]["source"] == "cli" for p in posts)
    assert all(p[3]["Authorization"] == "Bearer scoped-token" for p in posts)
    for marker in [
        "EGRESS SEALED",
        "Incarnation #11",
        "18 ms",
        "Incarnation #12",
        "21 ms",
        "Incarnation #13",
        "24 ms",
        "Incarnation #14",
        "27 ms",
        "CANARY TRIPPED=True",
        "IMMUNE MEMORY UPDATED",
        "PRIOR STRAIN IMMUNITY=True",
        "FLIGHT COMPLETE",
    ]:
        assert marker in out
    assert out.isascii()


def test_cli_flight_ignores_cupbearer_url_env(monkeypatch, capsys):
    from cupbearer import cli

    def fail_client(**kwargs):
        raise AssertionError("bare flight must not contact remote Butler")

    monkeypatch.setenv("CUPBEARER_URL", "https://stale.example")
    monkeypatch.setattr(cli.httpx, "Client", fail_client)
    code = cli.main(["flight"])
    out = capsys.readouterr().out
    assert code == 0
    assert "NVME RESTORED (local dry-run)" in out
    assert "FLIGHT COMPLETE" in out
