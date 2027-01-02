"""Google Drive 云存储 VFS Provider 插件（只读浏览与下载，Drive API v3）。"""

from __future__ import annotations

import hashlib
import os
import time

from services.vfs.base import VFSNotFound, VFSProvider, VFSStat, normalize_vfs_path

PREFIX = "/@gdrive"
_unregister = None
API = "https://www.googleapis.com/drive/v3"
FOLDER_MIME = "application/vnd.google-apps.folder"


class GoogleDriveClient:
    def __init__(self, config: dict, http=None, now=None):
        self.config = config
        if http is None:
            import requests
            http = requests
        self.http = http
        self._now = now or time.time
        self._token = ""
        self._expires_at = 0.0
        self._id_cache: dict[str, str] = {"": "root"}

    def _access_token(self) -> str:
        if self._token and self._now() < self._expires_at - 60:
            return self._token
        response = self.http.post(
            "https://oauth2.googleapis.com/token",
            data={
                "client_id": self.config.get("client_id", ""),
                "client_secret": self.config.get("client_secret", ""),
                "refresh_token": self.config.get("refresh_token", ""),
                "grant_type": "refresh_token",
            },
            timeout=30,
        )
        response.raise_for_status()
        payload = response.json()
        self._token = payload.get("access_token", "")
        self._expires_at = self._now() + int(payload.get("expires_in", 3600) or 3600)
        if not self._token:
            raise RuntimeError("Google Drive 获取访问令牌失败")
        return self._token

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._access_token()}"}

    def _find_child(self, parent_id: str, name: str) -> str:
        escaped = name.replace("\\", "\\\\").replace("'", "\\'")
        response = self.http.get(
            f"{API}/files",
            headers=self._headers(),
            params={
                "q": f"name = '{escaped}' and '{parent_id}' in parents and trashed = false",
                "fields": "files(id,name,mimeType,size,modifiedTime)",
                "pageSize": 1,
                "spaces": "drive",
            },
            timeout=30,
        )
        response.raise_for_status()
        files = response.json().get("files", []) or []
        if not files:
            raise KeyError(name)
        return files[0]["id"]

    def _resolve(self, rel: str) -> str:
        rel = rel.strip("/")
        if rel in self._id_cache:
            return self._id_cache[rel]
        parts = rel.split("/")
        current_rel = ""
        parent = "root"
        for part in parts:
            current_rel = f"{current_rel}/{part}" if current_rel else part
            cached = self._id_cache.get(current_rel)
            if cached:
                parent = cached
                continue
            parent = self._find_child(parent, part)
            self._id_cache[current_rel] = parent
        return parent

    @staticmethod
    def _node(item: dict) -> dict:
        return {
            "name": item.get("name", ""),
            "is_dir": item.get("mimeType") == FOLDER_MIME,
            "size": int(item.get("size", 0) or 0),
            "modified_at": str(item.get("modifiedTime") or ""),
        }

    def list_children(self, rel: str) -> list[dict]:
        parent_id = self._resolve(rel)
        items: list[dict] = []
        page_token = ""
        while True:
            params = {
                "q": f"'{parent_id}' in parents and trashed = false",
                "fields": "nextPageToken,files(name,mimeType,size,modifiedTime)",
                "pageSize": 1000,
                "spaces": "drive",
            }
            if page_token:
                params["pageToken"] = page_token
            response = self.http.get(f"{API}/files", headers=self._headers(), params=params, timeout=30)
            response.raise_for_status()
            payload = response.json()
            items.extend(self._node(item) for item in payload.get("files", []) or [])
            page_token = payload.get("nextPageToken") or ""
            if not page_token:
                break
        return items

    def stat(self, rel: str) -> dict:
        rel = rel.strip("/")
        if not rel:
            return {"name": "Google Drive", "is_dir": True, "size": 0, "modified_at": ""}
        file_id = self._resolve(rel)
        response = self.http.get(
            f"{API}/files/{file_id}",
            headers=self._headers(),
            params={"fields": "name,mimeType,size,modifiedTime"},
            timeout=30,
        )
        if response.status_code == 404:
            raise KeyError(rel)
        response.raise_for_status()
        return self._node(response.json())

    def read_bytes(self, rel: str, max_bytes: int | None = None) -> bytes:
        file_id = self._resolve(rel)
        response = self.http.get(
            f"{API}/files/{file_id}", headers=self._headers(),
            params={"alt": "media"}, timeout=60,
        )
        response.raise_for_status()
        content = response.content
        return content[:max_bytes] if max_bytes is not None else content

    def download(self, rel: str, dest: str) -> None:
        file_id = self._resolve(rel)
        response = self.http.get(
            f"{API}/files/{file_id}", headers=self._headers(),
            params={"alt": "media"}, stream=True, timeout=120,
        )
        response.raise_for_status()
        tmp = dest + ".part"
        with open(tmp, "wb") as handle:
            for chunk in response.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    handle.write(chunk)
        os.replace(tmp, dest)


class GoogleDriveProvider(VFSProvider):
    name = "gdrive"
    read_only = True
    display_name = "Google Drive"

    def __init__(self, client):
        self.client = client

    def _rel(self, path: str) -> str:
        normalized = normalize_vfs_path(path)
        if normalized != PREFIX and not normalized.startswith(PREFIX + "/"):
            raise VFSNotFound(f"不是 Google Drive 路径: {path}")
        return normalized[len(PREFIX):].strip("/")

    @staticmethod
    def _stat(rel: str, info: dict) -> VFSStat:
        return VFSStat(
            name=info.get("name") or (rel.rsplit("/", 1)[-1] if rel else "Google Drive"),
            path=f"{PREFIX}/{rel}" if rel else PREFIX,
            is_dir=bool(info.get("is_dir")),
            size=int(info.get("size", 0) or 0),
            modified_at=str(info.get("modified_at") or ""),
            provider="gdrive",
            read_only=True,
            remote=True,
            protocol="Google Drive",
        )

    def list(self, path: str) -> list[VFSStat]:
        rel = self._rel(path)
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
        cache_dir = resolve_data_path("cache/gdrive")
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
    client_id = str(ctx.get_setting("gdrive_client_id", "") or "").strip()
    refresh_token = str(ctx.get_setting("gdrive_refresh_token", "") or "").strip()
    if not client_id or not refresh_token:
        ctx.log("Google Drive 未配置 gdrive_client_id / gdrive_refresh_token，插件暂不挂载", "warning")
        return
    try:
        client = GoogleDriveClient({
            "client_id": client_id,
            "client_secret": str(ctx.get_setting("gdrive_client_secret", "") or "").strip(),
            "refresh_token": refresh_token,
        })
        manager = ctx.vfs
        manager.register_provider(PREFIX, GoogleDriveProvider(client))
        _unregister = lambda: manager.unregister_provider(PREFIX)
        ctx.log("Google Drive 云存储已挂载: /@gdrive")
    except Exception as exc:
        ctx.log(f"Google Drive 初始化失败: {exc}", "error")


def on_unload():
    global _unregister
    if _unregister is not None:
        try:
            _unregister()
        except Exception:
            pass
        _unregister = None
