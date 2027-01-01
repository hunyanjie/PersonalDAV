"""文件历史版本（v4.0）：写入前保留旧内容，支持按用户查看、下载、还原和清理。"""

from __future__ import annotations

import hashlib
import os
import shutil
import uuid
from datetime import datetime
from typing import Any

from database.db_manager import Database
from services.user_context import current_user_id
from utils.logger import logger


class FileVersionService:
    _instance: "FileVersionService | None" = None

    def __new__(cls) -> "FileVersionService":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    @staticmethod
    def _owner(owner_id: str | None = None) -> str:
        if owner_id is not None:
            return owner_id
        from services.user_context import effective_owner_id
        return effective_owner_id() or ""

    @staticmethod
    def _root() -> str:
        from utils.path_helper import resolve_data_path
        root = resolve_data_path("file_versions")
        os.makedirs(root, exist_ok=True)
        return root

    @staticmethod
    def _limit() -> int:
        try:
            from services.settings_service import SettingsService
            return max(1, int(SettingsService().get_setting("file_version_limit", "20")))
        except Exception:
            return 20

    @staticmethod
    def _total_limit_bytes() -> int:
        try:
            from services.settings_service import SettingsService
            mb = max(1, int(SettingsService().get_setting("file_version_total_mb", "1024")))
            return mb * 1024 * 1024
        except Exception:
            return 1024 * 1024 * 1024

    @classmethod
    def _normalize_path(cls, api_path: str) -> str:
        value = "/" + str(api_path or "").replace("\\", "/").strip("/")
        return value if value != "/" else "/"

    @classmethod
    def snapshot(cls, abs_path: str, api_path: str, note: str = "", owner_id: str | None = None) -> dict[str, Any] | None:
        """在文件被覆盖前保存当前内容。文件不存在时跳过。"""
        if not abs_path or not os.path.isfile(abs_path):
            return None
        owner = cls._owner(owner_id)
        path = cls._normalize_path(api_path)
        key = hashlib.sha256(f"{owner}\0{path}".encode("utf-8")).hexdigest()[:32]
        directory = os.path.join(cls._root(), owner or "_shared", key)
        os.makedirs(directory, exist_ok=True)
        version_id = str(uuid.uuid4())
        ext = os.path.splitext(abs_path)[1][:16]
        dest = os.path.join(directory, version_id + ext)
        try:
            shutil.copy2(abs_path, dest)
            size = os.path.getsize(dest)
            now = datetime.now().isoformat()
            Database().execute(
                "INSERT INTO file_versions (id, owner_id, path, size, created_at, storage_path, note) VALUES (?,?,?,?,?,?,?)",
                (version_id, owner, path, size, now, dest, note),
            )
            cls._prune(owner, path)
            cls._prune_total(owner)
            return cls._to_dict((version_id, owner, path, size, now, dest, note))
        except Exception as exc:
            logger.warning(f"保存文件历史版本失败: {path}: {exc}")
            try:
                if os.path.exists(dest):
                    os.remove(dest)
            except OSError:
                pass
            return None

    @classmethod
    def _prune(cls, owner: str, path: str) -> None:
        rows = Database().query(
            "SELECT id, storage_path FROM file_versions WHERE owner_id=? AND path=? ORDER BY created_at DESC",
            (owner, path),
        )
        for version_id, storage_path in rows[cls._limit():]:
            try:
                if storage_path and os.path.exists(storage_path):
                    os.remove(storage_path)
            except OSError:
                pass
            Database().execute("DELETE FROM file_versions WHERE id=?", (version_id,))

    @classmethod
    def _prune_total(cls, owner: str) -> None:
        """限制每个用户的文件历史版本总占用，超出时从最旧版本开始清理。"""
        limit = cls._total_limit_bytes()
        rows = Database().query(
            "SELECT id, size, storage_path FROM file_versions WHERE owner_id=? ORDER BY created_at ASC",
            (owner,),
        )
        total = sum(int(row[1] or 0) for row in rows)
        if total <= limit:
            return
        # 至少保留最新版本，避免单个超大文件的版本被立即清空。
        for version_id, size, storage_path in rows[:-1]:
            if total <= limit:
                break
            try:
                if storage_path and os.path.exists(storage_path):
                    os.remove(storage_path)
            except OSError:
                pass
            Database().execute("DELETE FROM file_versions WHERE id=?", (version_id,))
            total -= int(size or 0)

    @staticmethod
    def _to_dict(row: tuple) -> dict[str, Any]:
        version_id, owner, path, size, created_at, storage_path, note = row
        return {
            "id": version_id,
            "path": path,
            "size": int(size or 0),
            "created_at": created_at or "",
            "note": note or "",
        }

    @classmethod
    def list_versions(cls, api_path: str, owner_id: str | None = None) -> list[dict[str, Any]]:
        owner = cls._owner(owner_id)
        path = cls._normalize_path(api_path)
        rows = Database().query(
            "SELECT id, owner_id, path, size, created_at, storage_path, note "
            "FROM file_versions WHERE owner_id=? AND path=? ORDER BY created_at DESC",
            (owner, path),
        )
        return [cls._to_dict(row) for row in rows]

    @classmethod
    def get_version(cls, version_id: str, owner_id: str | None = None) -> dict[str, Any] | None:
        owner = cls._owner(owner_id)
        row = Database().query_one(
            "SELECT id, owner_id, path, size, created_at, storage_path, note FROM file_versions WHERE id=?",
            (version_id,),
        )
        if not row or row[1] != owner:
            return None
        result = cls._to_dict(row)
        result["storage_path"] = row[5]
        return result

    @classmethod
    def read_bytes(cls, version_id: str, owner_id: str | None = None) -> bytes | None:
        version = cls.get_version(version_id, owner_id)
        if not version:
            return None
        try:
            with open(version["storage_path"], "rb") as handle:
                return handle.read()
        except OSError:
            return None

    @classmethod
    def restore(cls, version_id: str, abs_path: str, api_path: str, owner_id: str | None = None) -> bool:
        version = cls.get_version(version_id, owner_id)
        if not version or not os.path.isfile(version["storage_path"]):
            return False
        with open(version["storage_path"], "rb") as handle:
            data = handle.read()
        cls.snapshot(abs_path, api_path, note="还原前自动备份", owner_id=owner_id)
        parent = os.path.dirname(abs_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(abs_path, "wb") as handle:
            handle.write(data)
        return True

    @classmethod
    def delete(cls, version_id: str, owner_id: str | None = None) -> bool:
        version = cls.get_version(version_id, owner_id)
        if not version:
            return False
        try:
            if version["storage_path"] and os.path.exists(version["storage_path"]):
                os.remove(version["storage_path"])
        except OSError:
            pass
        Database().execute("DELETE FROM file_versions WHERE id=?", (version_id,))
        return True
