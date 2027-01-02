"""VFS 的基础接口、状态对象和错误类型。"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any


class VFSError(OSError):
    """VFS 统一异常基类。"""


class VFSNotFound(VFSError):
    """路径或远端连接不存在。"""


class VFSAccessDenied(VFSError):
    """越界路径或没有访问权限。"""


class VFSReadOnly(VFSError):
    """Provider 为只读（例如远程连接）。"""


class VFSProviderError(VFSError):
    """底层存储/远端服务调用失败。"""


class VFSQuotaExceeded(VFSError):
    """写入会超过用户文件配额。"""


def normalize_vfs_path(path: str | None) -> str:
    """标准化虚拟路径，拒绝 ``..`` 等越过根目录的片段。"""
    raw = str(path or "/").replace("\\", "/").strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    parts: list[str] = []
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise VFSAccessDenied("Path traversal is not allowed")
        parts.append(part)
    return "/" + "/".join(parts)


@dataclass
class VFSStat:
    name: str
    path: str
    is_dir: bool
    size: int = 0
    modified_at: str = ""
    provider: str = "local"
    read_only: bool = False
    is_mount: bool = False
    remote: bool = False
    protocol: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "name": self.name,
            "path": self.path,
            "is_dir": self.is_dir,
            "size": self.size,
            "modified_at": self.modified_at,
            "provider": self.provider,
            "read_only": self.read_only,
        }
        if self.is_mount:
            result["is_mount"] = True
        if self.remote:
            result["remote"] = True
        if self.protocol:
            result["protocol"] = self.protocol
        if self.extra:
            result.update(self.extra)
        return result


class VFSProvider(ABC):
    """每种存储后端实现的统一接口。

    路径始终使用 POSIX 风格的虚拟路径（以 ``/`` 开头）。
    """

    name: str = "base"
    read_only: bool = False

    @abstractmethod
    def list(self, path: str) -> list[VFSStat]:
        ...

    @abstractmethod
    def stat(self, path: str) -> VFSStat:
        ...

    @abstractmethod
    def materialize(self, path: str) -> str:
        """返回可供现有文件处理代码使用的本地绝对路径。"""

    def read_bytes(self, path: str, max_bytes: int | None = None) -> bytes:
        target = self.materialize(path)
        try:
            with open(target, "rb") as handle:
                return handle.read(max_bytes + 1) if max_bytes is not None else handle.read()
        except OSError as exc:
            raise VFSProviderError(str(exc)) from exc

    def write_bytes(self, path: str, data: bytes) -> None:
        if self.read_only:
            raise VFSReadOnly(f"{self.name} provider is read-only")
        raise NotImplementedError(f"{self.name} provider does not support writes")

    def mkdir(self, path: str) -> None:
        if self.read_only:
            raise VFSReadOnly(f"{self.name} provider is read-only")
        raise NotImplementedError(f"{self.name} provider does not support mkdir")

    def delete(self, path: str) -> None:
        if self.read_only:
            raise VFSReadOnly(f"{self.name} provider is read-only")
        raise NotImplementedError(f"{self.name} provider does not support delete")

    def rename(self, old_path: str, new_path: str) -> None:
        if self.read_only:
            raise VFSReadOnly(f"{self.name} provider is read-only")
        raise NotImplementedError(f"{self.name} provider does not support rename")


def join_virtual(base: str, name: str) -> str:
    """安全拼接虚拟路径，保留根目录为 ``/``。"""
    base_path = PurePosixPath(base or "/")
    return str(base_path / name) if str(base_path) != "/" else "/" + name
