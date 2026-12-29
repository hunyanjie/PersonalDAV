"""VFS 注册表与门面：把本地挂载和远程连接屏蔽为统一接口。"""

from __future__ import annotations

import threading
from typing import Any

from .base import (
    VFSProvider,
    VFSStat,
    normalize_vfs_path,
)


class VFSManager:
    def __init__(self, local_provider: VFSProvider | None = None, remote_provider: VFSProvider | None = None):
        self._lock = threading.RLock()
        self._providers: list[tuple[str, VFSProvider]] = []
        if local_provider is None:
            from .local import LocalVFSProvider
            local_provider = LocalVFSProvider()
        if remote_provider is None:
            from .remote import RemoteVFSProvider
            remote_provider = RemoteVFSProvider()
        self.register_provider("", local_provider)
        self.register_provider("/@remote", remote_provider)

    def register_provider(self, prefix: str, provider: VFSProvider) -> None:
        """注册一个前缀对应的 Provider；长前缀优先匹配。"""
        normalized = normalize_vfs_path(prefix) if prefix else ""
        if normalized == "/":
            normalized = ""
        if normalized and not normalized.endswith("/"):
            normalized = normalized
        with self._lock:
            self._providers = [(p, prov) for p, prov in self._providers if prov is not provider and p != normalized]
            self._providers.append((normalized, provider))
            self._providers.sort(key=lambda item: len(item[0]), reverse=True)

    def unregister_provider(self, prefix: str) -> None:
        normalized = normalize_vfs_path(prefix) if prefix else ""
        if normalized == "/":
            normalized = ""
        with self._lock:
            self._providers = [(p, prov) for p, prov in self._providers if p != normalized]

    def providers(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "prefix": prefix or "/",
                    "name": provider.name,
                    "read_only": bool(provider.read_only),
                }
                for prefix, provider in self._providers
            ]

    def resolve(self, path: str) -> tuple[VFSProvider, str]:
        normalized = normalize_vfs_path(path)
        with self._lock:
            for prefix, provider in self._providers:
                if not prefix:
                    continue
                if normalized == prefix or normalized.startswith(prefix + "/"):
                    return provider, normalized
            for prefix, provider in self._providers:
                if not prefix:
                    return provider, normalized
        raise LookupError("没有可用的 VFS Provider")

    def list(self, path: str = "/") -> list[dict[str, Any]]:
        normalized = normalize_vfs_path(path)
        if normalized == "/":
            # 根目录同时展示本地挂载点和已配置的远程连接。
            result: list[dict[str, Any]] = []
            seen: set[str] = set()
            with self._lock:
                providers = list(self._providers)
            for prefix, provider in providers:
                if prefix:
                    continue
                for item in provider.list("/"):
                    item_path = item.path
                    if item_path not in seen:
                        result.append(item.to_dict())
                        seen.add(item_path)
            for prefix, provider in providers:
                if prefix == "/@remote":
                    try:
                        remote_items = provider.list(prefix)
                    except Exception:
                        # 远程连接读取失败不应影响本地根目录展示。
                        continue
                    for item in remote_items:
                        if item.path not in seen:
                            result.append(item.to_dict())
                            seen.add(item.path)
                elif prefix:
                    # 插件注册的云存储 Provider 在根目录显示一个入口。
                    if prefix not in seen:
                        result.append({
                            "name": getattr(provider, "display_name", "") or provider.name,
                            "path": prefix,
                            "is_dir": True,
                            "size": 0,
                            "modified_at": "",
                            "provider": provider.name,
                            "read_only": bool(provider.read_only),
                            "remote": True,
                        })
                        seen.add(prefix)
            return result
        provider, normalized = self.resolve(normalized)
        return [item.to_dict() for item in provider.list(normalized)]

    def stat(self, path: str = "/") -> dict[str, Any]:
        provider, normalized = self.resolve(path)
        return provider.stat(normalized).to_dict()

    def materialize(self, path: str) -> str:
        provider, normalized = self.resolve(path)
        return provider.materialize(normalized)

    def read_bytes(self, path: str, max_bytes: int | None = None) -> bytes:
        provider, normalized = self.resolve(path)
        return provider.read_bytes(normalized, max_bytes=max_bytes)

    def write_bytes(self, path: str, data: bytes) -> None:
        provider, normalized = self.resolve(path)
        provider.write_bytes(normalized, data)

    def mkdir(self, path: str) -> None:
        provider, normalized = self.resolve(path)
        provider.mkdir(normalized)

    def delete(self, path: str) -> None:
        provider, normalized = self.resolve(path)
        provider.delete(normalized)

    def rename(self, old_path: str, new_path: str) -> None:
        provider, normalized = self.resolve(old_path)
        target_provider, target_path = self.resolve(new_path)
        if provider is not target_provider:
            from .base import VFSProviderError
            raise VFSProviderError("不支持跨 Provider 重命名")
        provider.rename(normalized, target_path)


_manager: VFSManager | None = None
_manager_lock = threading.Lock()


def get_vfs_manager() -> VFSManager:
    global _manager
    with _manager_lock:
        if _manager is None:
            _manager = VFSManager()
        return _manager


def reset_vfs_manager() -> None:
    global _manager
    with _manager_lock:
        _manager = None
