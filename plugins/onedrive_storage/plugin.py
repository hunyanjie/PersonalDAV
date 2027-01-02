"""OneDrive 云存储 VFS Provider 插件（只读浏览与下载，Microsoft Graph API）。"""

from __future__ import annotations

import hashlib
import json
import os
import time
from urllib.parse import quote

from services.vfs.base import VFSNotFound, VFSProvider, VFSStat, normalize_vfs_path

PREFIX = "/@onedrive"
_unregister = None
GRAPH = "https://graph.microsoft.com/v1.0"


class OneDriveClient:
    """Microsoft Graph 客户端：使用 refresh_token 换取 access_token，自动续期。"""

    def __init__(self, config: dict, http=None, now=None):
        self.config = config
        if http is None:
            import requests
            http = requests
        self.http = http
        self._now = now or time.time
        self._token = ""
        self._expires_at = 0.0

    def _access_token(self) -> str:
        if self._token and self._now() < self._expires_at - 60:
            return self._token
        tenant = (self.config.get("tenant_id") or "common").strip()
        url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
        data = {
            "client_id": self.config.get("client_id", ""),
            "refresh_token": self.config.get("refresh_token", ""),
            "grant_type": "refresh_token",
            "scope": "https://graph.microsoft.com/.default offline_access",
        }
        if self.config.get("client_secret"):
            data["client_secret"] = self.config["client_secret"]
        response = self.http.post(url, data=data, timeout=30)
        response.raise_for_status()
        payload = response.json()
        self._token = payload.get("access_token", "")
        self._expires_at = self._now() + int(payload.get("expires_in", 3600) or 3600)
        if not self._token:
            raise RuntimeError("OneDrive 获取访问令牌失败")
        return self._token

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._access_token()}"}

    @staticmethod
    def _quoted(rel: str) -> str:
        return "/".join(quote(part, safe="") for part in rel.strip("/").split("/"))

    @staticmethod
    def _node(item: dict) -> dict:
        return {
            "name": item.get("name", ""),
            "is_dir": "folder" in item and item.get("folder") is not None,
            "size": int(item.get("size", 0) or 0),
            "modified_at": str(item.get("lastModifiedDateTime") or ""),
        }

    def list_children(self, rel: str) -> list[dict]:
        rel = rel.strip("/")
        if rel:
            url = f"{GRAPH}/me/drive/root:/{self._quoted(rel)}:/children"
        else:
            url = f"{GRAPH}/me/drive/root/children"
        items: list[dict] = []
        while url:
            response = self.http.get(
                url, headers=self._headers(),
                params={"$select": "id,name,folder,file,size,lastModifiedDateTime", "$top": "200"},
                timeout=30,
            )
            response.raise_for_status()
            payload = response.json()
            items.extend(self._node(item) for item in payload.get("value", []) or [])
            url = payload.get("@odata.nextLink") or ""
        return items

    def stat(self, rel: str) -> dict:
        rel = rel.strip("/")
        if not rel:
            return {"name": "OneDrive", "is_dir": True, "size": 0, "modified_at": ""}
        url = f"{GRAPH}/me/drive/root:/{self._quoted(rel)}"
        response = self.http.get(
            url, headers=self._headers(),
            params={"$select": "id,name,folder,file,size,lastModifiedDateTime"}, timeout=30,
        )
        if response.status_code == 404:
            raise KeyError(rel)
        response.raise_for_status()
        return self._node(response.json())

    def read_bytes(self, rel: str, max_bytes: int | None = None) -> bytes:
        url = f"{GRAPH}/me/drive/root:/{self._quoted(rel.strip('/'))}:/content"
        response = self.http.get(url, headers=self._headers(), timeout=60)
        response.raise_for_status()
        content = response.content
        return content[:max_bytes] if max_bytes is not None else content

    def download(self, rel: str, dest: str) -> None:
        url = f"{GRAPH}/me/drive/root:/{self._quoted(rel.strip('/'))}:/content"
        response = self.http.get(url, headers=self._headers(), stream=True, timeout=120)
        response.raise_for_status()
        tmp = dest + ".part"
        with open(tmp, "wb") as handle:
            for chunk in response.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    handle.write(chunk)
        os.replace(tmp, dest)


class OneDriveProvider(VFSProvider):
    name = "onedrive"
    read_only = True
    display_name = "OneDrive"

    def __init__(self, client):
        self.client = client

    def _rel(self, path: str) -> str:
        normalized = normalize_vfs_path(path)
        if normalized != PREFIX and not normalized.startswith(PREFIX + "/"):
            raise VFSNotFound(f"不是 OneDrive 路径: {path}")
        return normalized[len(PREFIX):].strip("/")

    @staticmethod
    def _stat(rel: str, info: dict) -> VFSStat:
        return VFSStat(
            name=info.get("name") or (rel.rsplit("/", 1)[-1] if rel else "OneDrive"),
            path=f"{PREFIX}/{rel}" if rel else PREFIX,
            is_dir=bool(info.get("is_dir")),
            size=int(info.get("size", 0) or 0),
            modified_at=str(info.get("modified_at") or ""),
            provider="onedrive",
            read_only=True,
            remote=True,
            protocol="OneDrive",
        )

    def list(self, path: str) -> list[VFSStat]:
        rel = self._rel(path)
        prefix = f"{PREFIX}/{rel}" if rel else PREFIX
        result = []
        for info in self.client.list_children(rel):
            child_rel = f"{rel}/{info.get('name', '')}" if rel else info.get("name", "")
            stat = self._stat(child_rel, info)
            stat.path = f"{PREFIX}/{child_rel}" if child_rel else PREFIX
            result.append(stat)
        return result

    def stat(self, path: str) -> VFSStat:
        rel = self._rel(path)
        try:
            info = self.client.stat(rel)
        except KeyError as exc:
            raise VFSNotFound(f"路径不存在: {path}") from exc
        return self._stat(rel, info)

    def materialize(self, path: str) -> str:
        rel = self._rel(path)
        if not rel:
            raise VFSNotFound("目录不能直接下载")
        from utils.path_helper import resolve_data_path
        cache_dir = resolve_data_path("cache/onedrive")
        os.makedirs(cache_dir, exist_ok=True)
        name = os.path.basename(rel) or "file"
        digest = hashlib.sha256(rel.encode("utf-8")).hexdigest()[:24]
        target = os.path.join(cache_dir, f"{digest}-{name}")
        if not os.path.isfile(target):
            self.client.download(rel, target)
        return target

    def read_bytes(self, path: str, max_bytes: int | None = None) -> bytes:
        return self.client.read_bytes(self._rel(path), max_bytes)


def on_load(ctx):
    global _unregister
    client_id = str(ctx.get_setting("onedrive_client_id", "") or "").strip()
    refresh_token = str(ctx.get_setting("onedrive_refresh_token", "") or "").strip()
    if not client_id or not refresh_token:
        ctx.log("OneDrive 未配置 onedrive_client_id / onedrive_refresh_token，插件暂不挂载", "warning")
        return
    try:
        client = OneDriveClient({
            "client_id": client_id,
            "client_secret": str(ctx.get_setting("onedrive_client_secret", "") or "").strip(),
            "refresh_token": refresh_token,
            "tenant_id": str(ctx.get_setting("onedrive_tenant_id", "") or "common").strip(),
        })
        manager = ctx.vfs
        manager.register_provider(PREFIX, OneDriveProvider(client))
        _unregister = lambda: manager.unregister_provider(PREFIX)
        ctx.log("OneDrive 云存储已挂载: /@onedrive")
    except Exception as exc:
        ctx.log(f"OneDrive 初始化失败: {exc}", "error")


def on_unload():
    global _unregister
    if _unregister is not None:
        try:
            _unregister()
        except Exception:
            pass
        _unregister = None
