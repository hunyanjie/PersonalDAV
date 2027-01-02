"""远程连接（SMB/FTP/FTPS/SFTP/WebDAV）的只读 VFS Provider。"""

from __future__ import annotations

import os
from typing import Any

from .base import (
    VFSAccessDenied,
    VFSNotFound,
    VFSProvider,
    VFSProviderError,
    VFSStat,
    normalize_vfs_path,
)


class RemoteVFSProvider(VFSProvider):
    name = "remote"
    read_only = True
    prefix = "/@remote"

    def __init__(self, remote_service: Any = None) -> None:
        self._remote_service = remote_service

    def _service(self):
        if self._remote_service is not None:
            return self._remote_service
        from services.remote_browse_service import RemoteBrowseService
        return RemoteBrowseService()

    @staticmethod
    def _from_item(item: dict[str, Any], path: str, provider: "RemoteVFSProvider") -> VFSStat:
        is_dir = bool(item.get("is_dir"))
        return VFSStat(
            name=str(item.get("name", "")),
            path=path,
            is_dir=is_dir,
            size=int(item.get("size") or 0) if not is_dir else 0,
            modified_at=str(item.get("modified_at") or ""),
            provider="remote",
            read_only=True,
            remote=True,
            protocol=str(item.get("protocol") or ""),
        )

    def list(self, path: str) -> list[VFSStat]:
        path = normalize_vfs_path(path)
        if path == self.prefix:
            try:
                rows = self._service().root_entries()
            except Exception as exc:
                raise self._map_error(exc, path) from exc
            return [self._from_item(item, str(item.get("path") or ""), self) for item in rows]
        if not path.startswith(self.prefix + "/"):
            raise VFSNotFound(f"不是远程路径: {path}")
        from services.remote_browse_service import split_remote_path
        key, sub = split_remote_path(path)
        try:
            rows = self._service().list(key, sub)
        except Exception as exc:
            raise self._map_error(exc, path) from exc
        result: list[VFSStat] = []
        for item in rows:
            child_path = normalize_vfs_path(str(item.get("path") or f"{path}/{item.get('name', '')}"))
            result.append(self._from_item(item, child_path, self))
        return result

    def stat(self, path: str) -> VFSStat:
        path = normalize_vfs_path(path)
        if path == self.prefix:
            return VFSStat(
                name=self.prefix,
                path=self.prefix,
                is_dir=True,
                provider="remote",
                read_only=True,
                remote=True,
            )
        if not path.startswith(self.prefix + "/"):
            raise VFSNotFound(f"不是远程路径: {path}")
        from services.remote_browse_service import split_remote_path
        key, sub = split_remote_path(path)
        if sub == "/":
            try:
                conn = self._service().get(key)
            except Exception as exc:
                raise self._map_error(exc, path) from exc
            if not conn:
                raise VFSNotFound(f"远程连接不存在: {key}")
            return VFSStat(
                name=conn.get("name", key),
                path=path,
                is_dir=True,
                provider="remote",
                read_only=True,
                remote=True,
                protocol=str(conn.get("protocol") or ""),
            )
        parent = path.rsplit("/", 1)[0] or "/"
        name = path.rsplit("/", 1)[-1]
        for child in self.list(parent):
            if child.name == name:
                return child
        raise VFSNotFound(f"远程文件不存在: {path}")

    def materialize(self, path: str) -> str:
        path = normalize_vfs_path(path)
        if not path.startswith(self.prefix + "/"):
            raise VFSNotFound(f"不是远程文件: {path}")
        from services.remote_browse_service import split_remote_path
        key, sub = split_remote_path(path)
        try:
            target = self._service().fetch(key, sub)
        except Exception as exc:
            raise self._map_error(exc, path) from exc
        if not os.path.isfile(target):
            raise VFSNotFound(f"远程文件不存在: {path}")
        return target

    def read_bytes(self, path: str, max_bytes: int | None = None) -> bytes:
        return super().read_bytes(path, max_bytes=max_bytes)

    @staticmethod
    def _map_error(exc: Exception, path: str):
        if isinstance(exc, (VFSNotFound, VFSAccessDenied, VFSProviderError)):
            return exc
        if isinstance(exc, FileNotFoundError):
            return VFSNotFound(str(exc) or f"路径不存在: {path}")
        if isinstance(exc, PermissionError):
            return VFSAccessDenied(str(exc) or f"无权访问: {path}")
        return VFSProviderError(str(exc))
