"""把已保存的远程连接/SMB 共享映射成文件浏览里的虚拟挂载点。"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import Any

from database.db_manager import Database
from utils.crypto import decrypt
from utils.logger import logger

_CACHE_TTL = 300
_PREFIX = "/@remote/"


def is_remote_path(path: str) -> bool:
    return path == "/@remote" or path.startswith(_PREFIX)


def _safe_relative(path: str) -> str:
    value = "/" + path.strip("/")
    return value if value != "/" else "/"


def _owner_visible(owner: str | None, entry_owner: str) -> bool:
    if owner is None:
        return True
    if entry_owner == owner:
        return True
    if not entry_owner:
        try:
            from services.user_service import UserService
            admin = UserService().get_admin()
            return bool(admin and admin["id"] == owner)
        except Exception:
            return False
    return False


class RemoteBrowseService:
    _instance: "RemoteBrowseService | None" = None

    def __new__(cls) -> "RemoteBrowseService":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._cache = {}
        return cls._instance

    def connections(self) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        try:
            from services.user_context import (
                current_user_id, current_view_user, is_admin_user, effective_owner_id,
            )
            uid = current_user_id()
            if not uid:
                owner_id = None
            elif current_view_user():
                owner_id = effective_owner_id()
            elif is_admin_user(uid):
                owner_id = None  # 管理员默认查看所有用户连接
            else:
                owner_id = uid
        except Exception:
            owner_id = None
        try:
            rows = Database().query(
                "SELECT id, protocol, server, port, username, password, encoding, label, owner_id "
                "FROM remote_connections ORDER BY id DESC"
            )
        except Exception:
            rows = []
        for row in rows:
            conn_id, protocol, server, port, username, password, encoding, label = row[:8]
            row_owner = row[8] if len(row) > 8 else ""
            if not _owner_visible(owner_id, row_owner or ""):
                continue
            protocol = (protocol or "FTP").upper()
            name = label or f"{protocol}://{server}"
            try:
                plain_password = decrypt(password or "")
            except Exception:
                plain_password = ""
            result.append({
                "key": f"conn-{conn_id}",
                "name": name,
                "protocol": protocol,
                "id": conn_id,
                "server": server,
                "port": port,
                "username": username,
                "password": plain_password,
                "encoding": encoding or "utf-8",
            })
        try:
            from services.smb_service import SMBService
            mounted = SMBService().get_mounted_shares()
            for idx, item in enumerate(mounted.get("data", [])):
                if not _owner_visible(owner_id, item.get("owner_id", "") or ""):
                    continue
                point = item.get("mount_point") or f"/mnt/smb/{idx}"
                result.append({
                    "key": f"smb-{hashlib.sha1(point.encode('utf-8')).hexdigest()[:10]}",
                    "name": f"SMB · {item.get('share') or point}",
                    "protocol": "SMB",
                    "mount_point": point,
                    "server": item.get("server", ""),
                    "share": item.get("share", ""),
                    "username": item.get("username", "guest"),
                    "password": item.get("password", ""),
                    "encoding": "utf-8",
                })
        except Exception as exc:
            logger.debug(f"读取 SMB 共享失败: {exc}")
        return result

    def get(self, key: str) -> dict[str, Any] | None:
        for conn in self.connections():
            if conn["key"] == key:
                return conn
        return None

    def root_entries(self) -> list[dict[str, Any]]:
        entries = []
        for conn in self.connections():
            entries.append({
                "name": conn["name"],
                "path": f"{_PREFIX}{conn['key']}",
                "is_dir": True,
                "size": 0,
                "modified_at": "",
                "remote": True,
                "protocol": conn["protocol"],
            })
        return entries

    def list(self, key: str, subpath: str = "/") -> list[dict[str, Any]]:
        conn = self.get(key)
        if not conn:
            raise FileNotFoundError("远程连接不存在")
        path = _safe_relative(subpath)
        proto = conn["protocol"]
        if proto == "SMB":
            from services.smb_service import SMBService
            result = SMBService().list_files(
                conn["server"], conn["share"], path,
                conn.get("username", "guest"), conn.get("password", ""),
            )
            data = result.get("data", [])
            rows = [
                {
                    "name": item.get("name", ""),
                    "is_directory": bool(item.get("is_directory")),
                    "size": int(item.get("size") or 0),
                    "modified": item.get("last_modified") or "",
                }
                for item in data
            ]
        elif proto in ("FTP", "FTPS", "SFTP"):
            from services.ftp_client_service import FTPClientService
            result = FTPClientService().list_dir(
                proto.lower(), conn["server"], int(conn["port"] or 21),
                conn.get("username", "anonymous"), conn.get("password", ""),
                path, conn.get("encoding", "utf-8"),
            )
            rows = result.get("data", [])
        elif proto == "WEBDAV":
            from services.dav_client_service import DAVClientService
            result = DAVClientService().list_dir(
                proto, conn["server"], int(conn["port"] or 80),
                conn.get("username", ""), conn.get("password", ""),
                path, conn.get("encoding", "utf-8"),
            )
            rows = result.get("data", [])
        else:
            raise ValueError(f"不支持的远程协议: {proto}")
        if not result.get("success", True):
            raise OSError(result.get("error", "读取远程目录失败"))
        items = []
        for row in rows:
            name = row.get("name", "")
            if not name or name in (".", ".."):
                continue
            is_dir = bool(row.get("is_directory"))
            child = (path.rstrip("/") + "/" + name).replace("//", "/")
            items.append({
                "name": name,
                "path": f"{_PREFIX}{key}{child}",
                "is_dir": is_dir,
                "size": int(row.get("size") or 0) if not is_dir else 0,
                "modified_at": str(row.get("modified") or ""),
                "remote": True,
            })
        return items

    def fetch(self, key: str, subpath: str) -> str:
        """把远程文件缓存到本地，供预览/下载/媒体播放读取。"""
        conn = self.get(key)
        if not conn:
            raise FileNotFoundError("远程连接不存在")
        remote = _safe_relative(subpath)
        cache_key = hashlib.sha256(f"{key}|{remote}".encode("utf-8")).hexdigest()[:24]
        root = self._cache_root()
        ext = Path(remote).suffix
        target = os.path.join(root, f"{cache_key}{ext}")
        if os.path.isfile(target) and time.time() - os.path.getmtime(target) < _CACHE_TTL:
            return target

        proto = conn["protocol"]
        if proto == "SMB":
            from services.smb_service import SMBService
            result = SMBService().download_file(
                conn["server"], conn["share"], remote, target,
                conn.get("username", "guest"), conn.get("password", ""),
            )
        elif proto in ("FTP", "FTPS", "SFTP"):
            from services.ftp_client_service import FTPClientService
            result = FTPClientService().download(
                proto.lower(), conn["server"], int(conn["port"] or 21),
                conn.get("username", "anonymous"), conn.get("password", ""),
                remote, target, conn.get("encoding", "utf-8"),
            )
        elif proto == "WEBDAV":
            from services.dav_client_service import DAVClientService
            result = DAVClientService().download(
                proto, conn["server"], int(conn["port"] or 80),
                conn.get("username", ""), conn.get("password", ""),
                remote, target, conn.get("encoding", "utf-8"),
            )
        else:
            raise ValueError(f"不支持的远程协议: {proto}")
        if not result.get("success"):
            raise OSError(result.get("error", "下载远程文件失败"))
        return target

    @staticmethod
    def _cache_root() -> str:
        from utils.path_helper import resolve_data_path
        root = resolve_data_path("remote_cache")
        os.makedirs(root, exist_ok=True)
        return root


def split_remote_path(path: str) -> tuple[str, str]:
    """把 /@remote/<key>/<subpath> 拆成 (key, subpath)。"""
    rest = path[len(_PREFIX):] if path.startswith(_PREFIX) else path.lstrip("/@remote/")
    key, _, sub = rest.partition("/")
    return key, "/" + sub if sub else "/"
