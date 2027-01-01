"""本地挂载点 VFS Provider，复用 FileMountService 的挂载规则。"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

from .base import VFSNotFound, VFSProvider, VFSStat, normalize_vfs_path


class LocalVFSProvider(VFSProvider):
    name = "local"
    read_only = False

    def __init__(self, mount_service: Any = None) -> None:
        self._mount_service = mount_service

    def _mounts(self):
        if self._mount_service is not None:
            return self._mount_service
        from services.file_mount_service import FileMountService
        return FileMountService()

    def _resolve_abs(self, path: str) -> tuple[str, str]:
        try:
            return self._mounts().resolve(path)
        except ValueError as exc:
            message = str(exc)
            lowered = message.lower()
            if "traversal" in lowered:
                from .base import VFSAccessDenied
                raise VFSAccessDenied(message) from exc
            if "not found" in lowered or "no mounts" in lowered or "root path" in lowered:
                raise VFSNotFound(message) from exc
            raise VFSProviderError(message) from exc

    @staticmethod
    def _from_item(item: dict[str, Any]) -> VFSStat:
        return VFSStat(
            name=str(item.get("name", "")),
            path=str(item.get("path", "/")),
            is_dir=bool(item.get("is_dir")),
            size=int(item.get("size") or 0),
            modified_at=str(item.get("modified_at") or ""),
            provider="local",
            read_only=False,
            is_mount=bool(item.get("is_mount")),
        )

    def list(self, path: str) -> list[VFSStat]:
        path = normalize_vfs_path(path)
        if path == "/":
            return [self._from_item(item) for item in self._mounts().get_root_entries()]
        _mount, abs_path = self._resolve_abs(path)
        if not os.path.exists(abs_path):
            raise VFSNotFound(f"路径不存在: {path}")
        if not os.path.isdir(abs_path):
            raise VFSNotFound(f"不是目录: {path}")
        items: list[VFSStat] = []
        try:
            names = sorted(os.listdir(abs_path))
        except OSError as exc:
            raise from_os_error(exc, path) from exc
        for name in names:
            full = os.path.join(abs_path, name)
            try:
                stat = os.stat(full)
            except OSError:
                continue
            items.append(VFSStat(
                name=name,
                path=normalize_vfs_path(f"{path}/{name}"),
                is_dir=os.path.isdir(full),
                size=stat.st_size if os.path.isfile(full) else 0,
                modified_at=datetime.fromtimestamp(stat.st_mtime).isoformat(),
                provider="local",
                read_only=False,
            ))
        return items

    def stat(self, path: str) -> VFSStat:
        path = normalize_vfs_path(path)
        if path == "/":
            return VFSStat(name="/", path="/", is_dir=True, provider="local", read_only=False)
        _mount, abs_path = self._resolve_abs(path)
        try:
            stat = os.stat(abs_path)
        except OSError as exc:
            raise from_os_error(exc, path) from exc
        name = os.path.basename(abs_path.rstrip(os.sep)) or "/"
        return VFSStat(
            name=name,
            path=path,
            is_dir=os.path.isdir(abs_path),
            size=stat.st_size if os.path.isfile(abs_path) else 0,
            modified_at=datetime.fromtimestamp(stat.st_mtime).isoformat(),
            provider="local",
            read_only=False,
        )

    def materialize(self, path: str) -> str:
        path = normalize_vfs_path(path)
        _mount, abs_path = self._resolve_abs(path)
        if not os.path.exists(abs_path):
            raise VFSNotFound(f"路径不存在: {path}")
        return abs_path

    def write_bytes(self, path: str, data: bytes) -> None:
        path = normalize_vfs_path(path)
        _mount, abs_path = self._resolve_abs(path)
        parent = os.path.dirname(abs_path)
        if not os.path.isdir(parent):
            raise VFSNotFound(f"父目录不存在: {path}")
        try:
            if os.path.isfile(abs_path):
                from services.file_version_service import FileVersionService
                FileVersionService().snapshot(abs_path, path, note="VFS 写入前自动备份")
            from services.user_context import effective_owner_id
            user_id = effective_owner_id()
            if user_id:
                from services.user_service import UserService
                try:
                    UserService().check_quota(user_id, len(data), replacing=abs_path)
                except ValueError as exc:
                    from .base import VFSQuotaExceeded
                    raise VFSQuotaExceeded(str(exc)) from exc
            with open(abs_path, "wb") as handle:
                handle.write(data)
        except OSError as exc:
            raise from_os_error(exc, path) from exc

    def mkdir(self, path: str) -> None:
        path = normalize_vfs_path(path)
        _mount, abs_path = self._resolve_abs(path)
        try:
            os.makedirs(abs_path, exist_ok=True)
        except OSError as exc:
            raise from_os_error(exc, path) from exc

    def delete(self, path: str) -> None:
        import shutil
        path = normalize_vfs_path(path)
        _mount, abs_path = self._resolve_abs(path)
        if not os.path.exists(abs_path):
            raise VFSNotFound(f"路径不存在: {path}")
        try:
            if os.path.isdir(abs_path) and not os.path.islink(abs_path):
                shutil.rmtree(abs_path)
            else:
                os.remove(abs_path)
        except OSError as exc:
            raise from_os_error(exc, path) from exc

    def rename(self, old_path: str, new_path: str) -> None:
        old_path = normalize_vfs_path(old_path)
        new_path = normalize_vfs_path(new_path)
        _mount, old_abs = self._resolve_abs(old_path)
        _mount2, new_abs = self._resolve_abs(new_path)
        if not os.path.exists(old_abs):
            raise VFSNotFound(f"路径不存在: {old_path}")
        if os.path.exists(new_abs):
            from .base import VFSProviderError
            raise VFSProviderError("目标名称已存在")
        try:
            os.rename(old_abs, new_abs)
        except OSError as exc:
            raise from_os_error(exc, old_path) from exc


def from_os_error(exc: OSError, path: str):
    if isinstance(exc, FileNotFoundError):
        return VFSNotFound(f"路径不存在: {path}")
    if isinstance(exc, PermissionError):
        from .base import VFSAccessDenied
        return VFSAccessDenied(f"无权访问: {path}")
    from .base import VFSProviderError
    return VFSProviderError(str(exc))
