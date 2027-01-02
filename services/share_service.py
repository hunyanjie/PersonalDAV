"""公开分享链接与上传请求（v4.0）。"""

from __future__ import annotations

import hashlib
import os
import secrets
import uuid
from datetime import datetime, timedelta
from typing import Any

from database.db_manager import Database
from services.user_context import current_user_id
from services.user_service import hash_password, verify_password


class ShareError(ValueError):
    pass


class ShareService:
    _instance: "ShareService | None" = None

    def __new__(cls) -> "ShareService":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    @staticmethod
    def _hash_token(raw: str) -> str:
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def _owner() -> str:
        from services.user_context import effective_owner_id
        return effective_owner_id() or ""

    @staticmethod
    def _normalize_path(path: str) -> str:
        value = "/" + str(path or "").replace("\\", "/").strip("/")
        return value if value != "/" else "/"

    def create(self, kind: str, target_path: str, *, expires_days: int | None = None,
               max_uses: int | None = None, note: str = "", password: str = "") -> dict[str, Any]:
        kind = str(kind or "").strip().lower()
        if kind not in ("download", "upload"):
            raise ShareError("分享类型只能是 download 或 upload")
        path = self._normalize_path(target_path)
        try:
            from services.vfs import get_vfs_manager
            stat = get_vfs_manager().stat(path)
        except Exception as exc:
            raise ShareError(f"目标路径不可用: {exc}") from exc
        if kind == "download" and not stat:
            raise ShareError("目标文件不存在")
        if kind == "upload" and not stat.get("is_dir"):
            raise ShareError("上传请求的目标必须是目录")
        raw = secrets.token_urlsafe(24)
        try:
            from utils.crypto import encrypt
            stored_token = encrypt(raw)
        except Exception:
            stored_token = raw
        link_id = str(uuid.uuid4())
        now = datetime.now()
        expires_at = (now + timedelta(days=int(expires_days))).isoformat() if expires_days else ""
        self._db_execute(
            "INSERT INTO share_links (id, token_hash, token, owner_id, kind, target_path, password_hash, expires_at, "
            "max_uses, use_count, note, created_at, active) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (link_id, self._hash_token(raw), stored_token, self._owner(), kind, path,
             hash_password(password) if password else "", expires_at, int(max_uses or 0), 0, note,
             now.isoformat(), 1),
        )
        return {
            "id": link_id,
            "token": raw,
            "kind": kind,
            "path": path,
            "expires_at": expires_at,
            "max_uses": int(max_uses or 0),
            "note": note,
            "url": f"/api/public/{'upload' if kind == 'upload' else 'share'}/{raw}",
        }

    def _db_execute(self, sql: str, params: tuple = ()):
        return Database().execute(sql, params)

    @staticmethod
    def _to_dict(row: tuple) -> dict[str, Any]:
        (link_id, owner, kind, path, expires_at, max_uses, use_count,
         note, created_at, active, token) = row
        # 数据库只保存加密后的令牌；旧版明文令牌 decrypt 失败时原样返回，保持兼容。
        if token:
            try:
                from utils.crypto import decrypt
                token = decrypt(token)
            except Exception:
                pass
        return {
            "id": link_id, "owner_id": owner, "kind": kind, "path": path,
            "expires_at": expires_at or "", "max_uses": int(max_uses or 0),
            "use_count": int(use_count or 0), "note": note or "",
            "created_at": created_at or "", "active": bool(active),
            "token": token or "",
            "url": f"/api/public/{'upload' if kind == 'upload' else 'share'}/{token}" if token else "",
        }

    def list_links(self) -> list[dict[str, Any]]:
        rows = Database().query(
            "SELECT id, owner_id, kind, target_path, expires_at, max_uses, use_count, note, created_at, active, token "
            "FROM share_links WHERE owner_id=? ORDER BY created_at DESC",
            (self._owner(),),
        )
        return [self._to_dict(row) for row in rows]

    def revoke(self, link_id: str) -> bool:
        Database().execute("UPDATE share_links SET active=0 WHERE id=? AND owner_id=?", (link_id, self._owner()))
        return True

    def resolve(self, raw_token: str, password: str = "") -> dict[str, Any] | None:
        if not raw_token:
            return None
        row = Database().query_one(
            "SELECT id, owner_id, kind, target_path, password_hash, expires_at, max_uses, use_count, active "
            "FROM share_links WHERE token_hash=?",
            (self._hash_token(raw_token),),
        )
        if not row or not row[8]:
            return None
        link_id, owner, kind, path, pw_hash, expires_at, max_uses, use_count, active = row
        if expires_at:
            try:
                if datetime.fromisoformat(expires_at) < datetime.now():
                    return None
            except ValueError:
                pass
        if max_uses and int(use_count or 0) >= int(max_uses):
            return None
        if pw_hash and not verify_password(password, pw_hash):
            return {
                "id": link_id, "owner_id": owner or "", "kind": kind, "path": path,
                "expires_at": expires_at or "", "max_uses": int(max_uses or 0),
                "use_count": int(use_count or 0), "password_required": True,
            }
        return {
            "id": link_id, "owner_id": owner or "", "kind": kind, "path": path,
            "expires_at": expires_at or "", "max_uses": int(max_uses or 0),
            "use_count": int(use_count or 0), "password_required": False,
        }

    @staticmethod
    def record_use(link_id: str) -> None:
        Database().execute("UPDATE share_links SET use_count=use_count+1 WHERE id=?", (link_id,))
