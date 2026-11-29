from __future__ import annotations

import json
from hashlib import sha1
from urllib.parse import urlparse

import httpx

from .gateway import GatewayClient, read_limited


class BoxClient:
    def __init__(
        self, gateway: GatewayClient, max_bytes: int = 16 * 1024 * 1024, *,
        upload_gateway: GatewayClient | None = None,
    ):
        self.gateway = gateway
        self.upload_gateway = upload_gateway or gateway
        self.max_bytes = max_bytes

    async def list_folder(self, folder_id: str) -> list[dict]:
        entries = []
        params = {"usemarker": "true", "fields": "id,type,name,size,sha1"}
        while True:
            r = await self.gateway.request("GET", f"2.0/folders/{folder_id}/items", params=params)
            r.raise_for_status()
            data = r.json()
            entries.extend(data.get("entries", []))
            marker = data.get("next_marker")
            if not marker:
                return entries
            if marker == params.get("marker"):
                raise RuntimeError("Box returned the same page marker twice")
            params["marker"] = marker

    async def download_file(self, file_id: str) -> bytes:
        async with self.gateway.stream("GET", f"2.0/files/{file_id}/content") as response:
            if not response.is_redirect:
                return await read_limited(response, self.max_bytes)
            target = response.headers.get("location")
            if not target:
                raise httpx.RemoteProtocolError("Box redirect is missing its location")
        parsed = urlparse(target)
        host = parsed.hostname or ""
        if (parsed.scheme != "https" or parsed.username is not None or parsed.port not in {None, 443}
                or not (host == "boxcloud.com" or host.endswith(".boxcloud.com"))):
            raise ValueError("unsafe Box download redirect")
        async with (
            httpx.AsyncClient(timeout=30, trust_env=False) as plain,
            plain.stream("GET", target) as response,
        ):
            return await read_limited(response, self.max_bytes)

    async def verify_folder(self, folder_id: str) -> bool:
        response = await self.gateway.request("GET", f"2.0/folders/{folder_id}", params={"fields": "id"})
        response.raise_for_status()
        return response.json().get("id") == folder_id

    async def update_file(self, file_id: str, *, tags: list[str] | None = None, description: str | None = None, parent_id: str | None = None) -> dict:
        payload = {}
        if tags is not None: payload["tags"] = tags
        if description is not None: payload["description"] = description
        if parent_id is not None: payload["parent"] = {"id": parent_id}
        r = await self.gateway.request("PUT", f"2.0/files/{file_id}", json=payload)
        r.raise_for_status(); return r.json()

    async def upload_file(self, folder_id: str, filename: str, content: bytes) -> dict:
        if len(content) > 50 * 1024 * 1024:
            raise ValueError("Box direct upload limit is 50 MiB")
        attrs = json.dumps({"name": filename, "parent": {"id": folder_id}})
        files = [("attributes", (None, attrs, "application/json")), ("file", (filename, content, "application/octet-stream"))]
        r = await self.upload_gateway.request("POST", "2.0/files/content", files=files)
        if r.status_code == 409:
            error = r.json()
            conflicts = error.get("context_info", {}).get("conflicts", [])
            if isinstance(conflicts, dict):
                conflicts = [conflicts]
            expected_sha = sha1(content, usedforsecurity=False).hexdigest()
            for conflict in conflicts:
                if conflict.get("type") != "file" or conflict.get("name") != filename:
                    continue
                item = await self.gateway.request(
                    "GET", f"2.0/files/{conflict['id']}", params={"fields": "name,parent,sha1"},
                )
                item.raise_for_status()
                data = item.json()
                if data.get("sha1") == expected_sha and data.get("parent", {}).get("id") == folder_id:
                    return {"entries": [{"id": conflict["id"]}]}
        r.raise_for_status(); return r.json()

    async def trash_file(self, file_id: str, *, expected_sha1: str | None, parent_id: str | None) -> None:
        path = f"2.0/files/{file_id}"
        current = await self.gateway.request("GET", path, params={"fields": "sha1,parent,etag"})
        if current.status_code == 404:
            return
        current.raise_for_status()
        data = current.json()
        if (not expected_sha1 or data.get("sha1") != expected_sha1
                or data.get("parent", {}).get("id") != parent_id or not data.get("etag")):
            raise ValueError("Box file changed after inspection")
        response = await self.gateway.request("DELETE", path, headers={"If-Match": data["etag"]})
        if response.status_code == 412:
            raise ValueError("Box file changed after inspection")
        if response.status_code != 404:
            response.raise_for_status()
