"""PersonalDAV 统一虚拟文件系统（VFS）抽象层（v4.0）。"""

from .base import (
    VFSAccessDenied,
    VFSError,
    VFSNotFound,
    VFSProvider,
    VFSProviderError,
    VFSQuotaExceeded,
    VFSReadOnly,
    VFSStat,
    normalize_vfs_path,
)
from .local import LocalVFSProvider
from .manager import VFSManager, get_vfs_manager, reset_vfs_manager
from .remote import RemoteVFSProvider

__all__ = [
    "VFSError",
    "VFSNotFound",
    "VFSAccessDenied",
    "VFSReadOnly",
    "VFSProviderError",
    "VFSQuotaExceeded",
    "VFSStat",
    "VFSProvider",
    "LocalVFSProvider",
    "RemoteVFSProvider",
    "VFSManager",
    "get_vfs_manager",
    "reset_vfs_manager",
    "normalize_vfs_path",
]
