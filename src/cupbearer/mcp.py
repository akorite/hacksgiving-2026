from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from .models import ArtifactKind


TOOLS = [
    {"name": "taste_file", "description": "Detonate a local file and return a scrubbed verdict", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "kind": {"type": "string"}}, "required": ["path"]}},
    {"name": "taste_url", "description": "Detonate a public URL and return a scrubbed verdict", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
    {"name": "taste_skill", "description": "Detonate a SKILL.md artifact", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "taste_repo", "description": "Detonate a repo archive or directory", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "get_inspection", "description": "Read a scrubbed prior inspection verdict", "inputSchema": {"type": "object", "properties": {"inspection_id": {"type": "string"}}, "required": ["inspection_id"]}},
]


class MCPState:
    def __init__(self, remote: str | None, unsafe: bool):
        from .connectors.airlock_client import LocalAirlockClient
        from .pipeline import InspectionPipeline
        from .store import Store

        self.remote = remote
        self.unsafe = unsafe
        self.temp = tempfile.TemporaryDirectory(prefix="cupbearer-mcp-")
        self.work = Path(self.temp.name)
        self.store = Store(self.work / "cupbearer.db")
        self.pipeline = InspectionPipeline(self.store, LocalAirlockClient(timeout=5, store=self.store), artifacts_dir=self.work / "artifacts")

    def close(self):
        self.store.close()
        self.temp.cleanup()

    async def taste(self, content: bytes, filename: str, kind: ArtifactKind):
        from .cli import inspect_remote
        from .models import ArtifactSource, agent_verdict_response

        if self.remote:
            return await asyncio.to_thread(inspect_remote, self.remote, content, filename, kind, source="mcp")
        inspection = await self.pipeline.inspect_bytes(content, filename, kind, ArtifactSource.MCP)
        return agent_verdict_response(inspection)


def result_payload(payload: dict, is_error: bool = False) -> dict:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"))}],
        "isError": is_error,
    }


async def call_tool(state: MCPState, name: str, arguments: dict) -> dict:
    from .airlock.repo import pack_directory_to_zip
    from .cli import auth_headers, load_input
    from .models import ArtifactKind, agent_verdict_response

    try:
        if name == "get_inspection":
            inspection_id = str(arguments.get("inspection_id") or "")
            if state.remote:
                def fetch():
                    with httpx.Client(follow_redirects=False, timeout=30) as client:
                        r = client.get(f"{state.remote}/api/inspections/{inspection_id}/verdict", headers=auth_headers())
                        if r.is_redirect or r.status_code != 200:
                            raise ValueError(f"remote verdict lookup failed with HTTP {r.status_code}")
                        from .models import AgentVerdictResponse
                        return AgentVerdictResponse.model_validate(r.json()).model_dump(mode="json", exclude_none=True)
                return result_payload(await asyncio.to_thread(fetch))
            inspection = state.store.get(inspection_id)
            if not inspection:
                raise ValueError("inspection not found")
            return result_payload(agent_verdict_response(inspection).model_dump(mode="json", exclude_none=True))

        if name == "taste_url":
            target = str(arguments.get("url") or "")
        else:
            target = str(arguments.get("path") or "")
        if not target:
            raise ValueError("target path or URL is required")
        if name == "taste_repo" and Path(target).is_dir():
            content = pack_directory_to_zip(Path(target), 16 * 1024 * 1024)
            filename = Path(target).name + ".zip"
            kind = ArtifactKind.REPO
        else:
            forced = "skill" if name == "taste_skill" else ("repo" if name == "taste_repo" else arguments.get("kind"))
            content, filename, kind = load_input(target, forced)
        if kind in {ArtifactKind.SCRIPT, ArtifactKind.SKILL, ArtifactKind.REPO, ArtifactKind.LINK} and not state.remote and not state.unsafe:
            raise PermissionError("local dynamic detonation requires --allow-unsafe-local-exec or --remote")
        response = await state.taste(content, filename, kind)
        sanitized_path = None
        if state.remote and response.verdict.value == "VERIFIED" and kind == ArtifactKind.PDF:
            cache = state.work / f"{hashlib.sha256(response.inspection_id.encode()).hexdigest()}-sanitized.pdf"
            def download():
                with httpx.Client(follow_redirects=False, timeout=30) as client:
                    r = client.get(f"{state.remote}/api/inspections/{response.inspection_id}/sanitized.pdf", headers=auth_headers())
                    if r.is_redirect or r.status_code != 200 or not r.content.startswith(b"%PDF-"):
                        raise ValueError(f"remote sanitized download failed with HTTP {r.status_code}")
                    cache.write_bytes(r.content)
            await asyncio.to_thread(download)
            sanitized_path = str(cache)
        if sanitized_path:
            response = response.model_copy(update={"sanitized_pdf_path": sanitized_path})
        return result_payload(response.model_dump(mode="json", exclude_none=True))
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, httpx.HTTPError) as exc:
        if isinstance(exc, PermissionError):
            error = "local dynamic detonation requires --allow-unsafe-local-exec or --remote"
        elif isinstance(exc, httpx.HTTPError):
            error = "remote Butler transport failed"
        elif isinstance(exc, ValueError):
            error = "invalid or unsupported input"
        else:
            error = "detonation failed closed"
        return result_payload({"error": error, "safe_to_use": False}, is_error=True)


def handle_request(state: MCPState, request: dict) -> dict | None:
    method = request.get("method")
    request_id = request.get("id")
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "serverInfo": {"name": "cupbearer", "version": "0.1.0"},
            "capabilities": {"tools": {}},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = request.get("params") or {}
        result = asyncio.run(call_tool(state, params.get("name"), params.get("arguments") or {}))
    else:
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cupbearer-mcp")
    parser.add_argument("--remote", default=os.environ.get("CUPBEARER_URL"))
    parser.add_argument("--allow-unsafe-local-exec", action="store_true")
    args = parser.parse_args(argv)
    protocol_fd = os.dup(1)
    os.dup2(2, 1)
    try:
        from .cli import validate_remote

        remote = validate_remote(args.remote)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        os.close(protocol_fd)
        return 2
    state = MCPState(remote, args.allow_unsafe_local_exec)
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
                response = handle_request(state, request)
            except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
                response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            if response is not None:
                os.write(protocol_fd, json.dumps(response, separators=(",", ":")).encode() + b"\n")
        return 0
    finally:
        state.close()
        os.close(protocol_fd)


if __name__ == "__main__":
    raise SystemExit(main())
