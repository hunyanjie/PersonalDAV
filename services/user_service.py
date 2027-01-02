"""多用户账户、角色权限与用户文件空间（v4.0）。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import uuid
from datetime import datetime
from typing import Any

from database.db_manager import Database
from services.api_scopes import ALL_SCOPES
from utils.logger import logger

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,31}$")
ROLES = ("admin", "editor", "viewer")

_EDITOR_SCOPES = [
    "contacts:read", "contacts:create", "contacts:update", "contacts:delete",
    "events:read", "events:create", "events:update", "events:delete",
    "files:read", "files:upload", "files:rename", "files:delete",
    "dav:read", "dav:write",
    "trash:read", "trash:write",
    "stats:read", "mfa:manage", "shares:manage",
]
_VIEWER_SCOPES = [
    "contacts:read", "events:read", "files:read", "dav:read",
    "trash:read", "stats:read", "mfa:manage", "shares:manage",
]
ROLE_SCOPES: dict[str, frozenset[str]] = {
    "admin": frozenset(ALL_SCOPES),
    "editor": frozenset(_EDITOR_SCOPES),
    "viewer": frozenset(_VIEWER_SCOPES),
}


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 600000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    if not stored or "$" not in stored:
        return False
    salt, expected = stored.split("$", 1)
    computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 600000).hex()
    return secrets.compare_digest(computed, expected)


class UserService:
    _instance: "UserService | None" = None

    def __new__(cls) -> "UserService":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def _db(self) -> Database:
        return Database()

    @staticmethod
    def role_scopes(role: str) -> frozenset[str]:
        return ROLE_SCOPES.get(role, frozenset())

    def is_multi_user_enabled(self) -> bool:
        try:
            from services.settings_service import SettingsService
            if SettingsService().get_setting("multi_user_enabled", "False") == "True":
                return True
            row = self._db().query_one("SELECT COUNT(*) FROM users")
            return bool(row and int(row[0] or 0) > 0)
        except Exception:
            return False

    @staticmethod
    def _to_dict(row: tuple) -> dict[str, Any]:
        user_id, username, display_name, pw_hash, role, active, quota, created, updated = row
        return {
            "id": user_id,
            "username": username,
            "display_name": display_name or username,
            "role": role,
            "is_active": bool(active),
            "quota_mb": float(quota) if quota is not None else None,
            "created_at": created or "",
            "updated_at": updated or "",
            "_password_hash": pw_hash,
        }

    @staticmethod
    def public(user: dict[str, Any] | None) -> dict[str, Any] | None:
        if not user:
            return None
        return {k: v for k, v in user.items() if not k.startswith("_")}

    def list_users(self) -> list[dict[str, Any]]:
        rows = self._db().query(
            "SELECT id, username, display_name, password_hash, role, is_active, quota_mb, created_at, updated_at "
            "FROM users ORDER BY created_at ASC, username ASC"
        )
        return [self.public(self._to_dict(row)) for row in rows]

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        if not user_id:
            return None
        row = self._db().query_one(
            "SELECT id, username, display_name, password_hash, role, is_active, quota_mb, created_at, updated_at "
            "FROM users WHERE id=?",
            (user_id,),
        )
        return self._to_dict(row) if row else None

    def get_by_username(self, username: str) -> dict[str, Any] | None:
        username = str(username or "").strip().lower()
        if not username:
            return None
        row = self._db().query_one(
            "SELECT id, username, display_name, password_hash, role, is_active, quota_mb, created_at, updated_at "
            "FROM users WHERE lower(username)=?",
            (username,),
        )
        return self._to_dict(row) if row else None

    def get_admin(self) -> dict[str, Any] | None:
        row = self._db().query_one(
            "SELECT id, username, display_name, password_hash, role, is_active, quota_mb, created_at, updated_at "
            "FROM users WHERE role='admin' AND is_active=1 ORDER BY created_at ASC LIMIT 1"
        )
        return self._to_dict(row) if row else None

    def _validate_username(self, username: str) -> str:
        username = str(username or "").strip().lower()
        if not _USERNAME_RE.match(username):
            raise ValueError("用户名需为 3-32 位小写字母、数字、下划线、点或短横线")
        if self.get_by_username(username):
            raise ValueError("用户名已存在")
        return username

    @staticmethod
    def _validate_role(role: str) -> str:
        role = str(role or "viewer").strip().lower()
        if role not in ROLE_SCOPES:
            raise ValueError(f"无效角色: {role}")
        return role

    @staticmethod
    def _validate_password(password: str) -> str:
        password = str(password or "")
        if len(password) < 6:
            raise ValueError("密码至少需要 6 位")
        return password

    def create_user(
        self,
        username: str,
        password: str,
        role: str = "viewer",
        display_name: str = "",
        quota_mb: Any = None,
    ) -> dict[str, Any]:
        username = self._validate_username(username)
        password = self._validate_password(password)
        role = self._validate_role(role)
        quota = self._clean_quota(quota_mb)
        count = self._db().query_one("SELECT COUNT(*) FROM users")
        is_first = not count or int(count[0] or 0) == 0
        if is_first and role != "admin":
            raise ValueError("第一个用户必须是管理员")
        now = datetime.now().isoformat()
        user_id = str(uuid.uuid4())
        self._db().execute(
            "INSERT INTO users (id, username, display_name, password_hash, role, is_active, quota_mb, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (user_id, username, display_name or username, hash_password(password), role, 1, quota, now, now),
        )
        if is_first:
            # 单用户时代的数据归入首位管理员，保证升级后数据不丢失。
            self._db().execute("UPDATE contacts SET owner_id=? WHERE owner_id IS NULL OR owner_id=''", (user_id,))
            self._db().execute("UPDATE events SET owner_id=? WHERE owner_id IS NULL OR owner_id=''", (user_id,))
            self._db().execute("UPDATE api_tokens SET user_id=? WHERE user_id IS NULL OR user_id=''", (user_id,))
            self._db().execute("UPDATE remote_connections SET owner_id=? WHERE owner_id IS NULL OR owner_id=''", (user_id,))
            try:
                from services.settings_service import SettingsService
                SettingsService().set_setting("multi_user_enabled", "True")
            except Exception:
                pass
        logger.info(f"已创建用户: {username} role={role}")
        return self.public(self.get_user(user_id))

    @staticmethod
    def _clean_quota(value: Any) -> float | None:
        if value is None or value == "":
            return None
        try:
            quota = float(value)
        except (TypeError, ValueError):
            raise ValueError("quota_mb 必须是数字")
        if quota <= 0:
            return None
        return quota

    def update_user(self, user_id: str, **fields: Any) -> dict[str, Any]:
        user = self.get_user(user_id)
        if not user:
            raise ValueError("用户不存在")
        username = user["username"]
        display_name = fields.get("display_name", user["display_name"])
        role = self._validate_role(fields.get("role", user["role"]))
        is_active = 1 if fields.get("is_active", user["is_active"]) else 0
        quota = user["quota_mb"] if "quota_mb" not in fields else self._clean_quota(fields["quota_mb"])
        password_hash = user["_password_hash"]
        if fields.get("password"):
            password_hash = hash_password(self._validate_password(fields["password"]))
        if user["role"] == "admin" and (role != "admin" or not is_active):
            admins = self._db().query_one("SELECT COUNT(*) FROM users WHERE role='admin' AND is_active=1")
            if int(admins[0] or 0) <= 1:
                raise ValueError("不能停用或降级最后一个管理员")
        now = datetime.now().isoformat()
        self._db().execute(
            "UPDATE users SET display_name=?, password_hash=?, role=?, is_active=?, quota_mb=?, updated_at=? WHERE id=?",
            (display_name, password_hash, role, is_active, quota, now, user_id),
        )
        if role != "admin" or not is_active:
            self._refresh_default_user_if(user_id)
        return self.public(self.get_user(user_id))

    def _refresh_default_user_if(self, user_id: str) -> None:
        try:
            from services import user_context
            if user_context.get_default_user_id() != user_id:
                return
            admin = self.get_admin()
            user_context.set_default_user_id(admin["id"] if admin else None)
        except Exception:
            pass

    def delete_user(self, user_id: str) -> bool:
        user = self.get_user(user_id)
        if not user:
            return False
        if user["role"] == "admin":
            admins = self._db().query_one("SELECT COUNT(*) FROM users WHERE role='admin' AND is_active=1")
            if int(admins[0] or 0) <= 1:
                raise ValueError("不能删除最后一个管理员")
        self._db().execute("DELETE FROM api_tokens WHERE user_id=?", (user_id,))
        # 删除账户时同步清理该用户的数据，避免留下不可见的孤儿数据
        for table in ("contacts", "events", "remote_connections", "file_versions", "share_links"):
            try:
                self._db().execute(f"DELETE FROM {table} WHERE owner_id=?", (user_id,))
            except Exception:
                pass
        try:
            key = f"file_mounts:{user_id}"
            self._db().execute("DELETE FROM settings WHERE key=?", (key,))
            from services.settings_service import SettingsService
            with SettingsService._cache_lock:
                SettingsService._cache.pop(key, None)
        except Exception:
            pass
        self._db().execute("DELETE FROM users WHERE id=?", (user_id,))
        self._refresh_default_user_if(user_id)
        return True

    def verify_credentials(self, username: str, password: str) -> dict[str, Any] | None:
        user = self.get_by_username(username)
        if not user or not user.get("is_active"):
            return None
        if not verify_password(password, user.get("_password_hash", "")):
            return None
        return user

    def has_users(self) -> bool:
        row = self._db().query_one("SELECT COUNT(*) FROM users")
        return bool(row and int(row[0] or 0) > 0)

    _first_admin_lock = threading.Lock()

    def create_first_admin(self, username: str, password: str, display_name: str = "") -> dict[str, Any]:
        """仅在没有任何用户时创建首位管理员，避免并发重复创建。"""
        with self._first_admin_lock:
            if self.has_users():
                raise ValueError("管理员账户已创建，请直接登录")
            return self.create_user(username, password, role="admin", display_name=display_name)

    def adopt_orphan_data(self) -> int:
        """把没有归属用户（已删除/空 owner）的数据归还给首位管理员。

        升级或重建账户后，旧数据如果还挂在已经不存在或为空的 owner_id 上，
        桌面端和管理员账户会看不到任何联系人/日程，这里统一兜底恢复。
        """
        admin = self.get_admin()
        if not admin:
            return 0
        admin_id = admin["id"]
        try:
            ids = [r[0] for r in self._db().query("SELECT id FROM users")]
        except Exception:
            return 0
        placeholders = ",".join("?" for _ in ids) or "''"
        total = 0
        for table in ("contacts", "events", "remote_connections", "file_versions", "share_links"):
            try:
                cur = self._db().execute(
                    f"UPDATE {table} SET owner_id=? "
                    f"WHERE owner_id IS NULL OR owner_id='' OR owner_id NOT IN ({placeholders})",
                    (admin_id, *ids),
                )
                total += int(getattr(cur, "rowcount", 0) or 0)
            except Exception as exc:
                logger.warning("adopt orphan data failed for %s: %s", table, exc)
        # 已删除用户残留的独立挂载设置：仅在管理员尚未有独立挂载时继承
        try:
            admin_key = f"file_mounts:{admin_id}"
            has_admin = self._db().query_one("SELECT 1 FROM settings WHERE key=?", (admin_key,))
            rows = self._db().query("SELECT key, value FROM settings WHERE key LIKE 'file_mounts:%'")
            from services.settings_service import SettingsService
            for key, value in rows:
                uid = str(key).split(":", 1)[1]
                if uid in ids:
                    continue
                if not has_admin:
                    self._db().execute(
                        "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (admin_key, value))
                    with SettingsService._cache_lock:
                        SettingsService._cache.pop(admin_key, None)
                    has_admin = True
                self._db().execute("DELETE FROM settings WHERE key=?", (key,))
                with SettingsService._cache_lock:
                    SettingsService._cache.pop(key, None)
                total += 1
        except Exception as exc:
            logger.warning("adopt orphan mount settings failed: %s", exc)
        if total:
            logger.info(f"已接管无归属用户数据 {total} 项 -> {admin_id}")
        return total

    # ── TOTP 双重验证 ──
    @staticmethod
    def _encrypt_totp(secret: str) -> str:
        try:
            from utils.crypto import encrypt
            return encrypt(secret)
        except Exception:
            return secret

    @staticmethod
    def _decrypt_totp(secret: str) -> str:
        if not secret:
            return ""
        try:
            from utils.crypto import decrypt
            return decrypt(secret)
        except Exception:
            return secret

    def _mfa_row(self, user_id: str) -> tuple[str, int, str] | None:
        row = self._db().query_one(
            "SELECT totp_secret, totp_enabled, recovery_codes FROM users WHERE id=?",
            (user_id,),
        )
        if not row:
            return None
        return (self._decrypt_totp(row[0] or ""), int(row[1] or 0), row[2] or "[]")

    def mfa_status(self, user_id: str) -> dict[str, Any]:
        row = self._mfa_row(user_id)
        if not row:
            return {"enabled": False, "configured": False}
        secret, enabled, _codes = row
        return {"enabled": bool(enabled), "configured": bool(secret)}

    def setup_totp(self, user_id: str) -> dict[str, str]:
        from services.totp import generate_secret, provisioning_uri
        user = self.get_user(user_id)
        if not user:
            raise ValueError("用户不存在")
        row = self._mfa_row(user_id)
        if row and row[1]:
            raise ValueError("双重验证已开启，请先关闭后再重新设置")
        secret = generate_secret()
        self._db().execute(
            "UPDATE users SET totp_secret=?, totp_enabled=0, recovery_codes='[]' WHERE id=?",
            (self._encrypt_totp(secret), user_id),
        )
        return {
            "secret": secret,
            "uri": provisioning_uri(secret, user["username"]),
            "issuer": "PersonalDAV",
            "account": user["username"],
        }

    def enable_totp(self, user_id: str, code: str) -> list[str]:
        from services.totp import generate_recovery_codes, hash_recovery_code, verify_totp
        row = self._mfa_row(user_id)
        if not row or not row[0]:
            raise ValueError("请先生成双重验证密钥")
        secret = row[0]
        if not verify_totp(secret, code):
            raise ValueError("验证码错误")
        codes = generate_recovery_codes()
        hashes = [hash_recovery_code(c) for c in codes]
        self._db().execute(
            "UPDATE users SET totp_enabled=1, recovery_codes=? WHERE id=?",
            (json.dumps(hashes), user_id),
        )
        return codes

    def get_totp_uri(self, user_id: str) -> str:
        from services.totp import provisioning_uri
        user = self.get_user(user_id)
        row = self._mfa_row(user_id)
        if not user or not row or not row[0]:
            return ""
        return provisioning_uri(row[0], user["username"])

    def disable_totp(self, user_id: str, password: str) -> None:
        user = self.get_user(user_id)
        if not user or not verify_password(password, user.get("_password_hash", "")):
            raise ValueError("密码错误")
        self._db().execute(
            "UPDATE users SET totp_secret='', totp_enabled=0, recovery_codes='[]' WHERE id=?",
            (user_id,),
        )

    def reset_mfa(self, user_id: str) -> dict[str, Any]:
        """管理员重置用户的双重验证与所有通行密钥。"""
        user = self.get_user(user_id)
        if not user:
            raise ValueError("用户不存在")
        row = self._db().query_one(
            "SELECT COUNT(*) FROM webauthn_credentials WHERE user_id=?", (user_id,)
        )
        passkeys = int(row[0] or 0) if row else 0
        self._db().execute(
            "UPDATE users SET totp_secret='', totp_enabled=0, recovery_codes='[]' WHERE id=?",
            (user_id,),
        )
        self._db().execute("DELETE FROM webauthn_credentials WHERE user_id=?", (user_id,))
        return {"mfa_reset": True, "passkeys_deleted": passkeys}

    def change_password(self, user_id: str, old_password: str, new_password: str) -> None:
        user = self.get_user(user_id)
        if not user:
            raise ValueError("用户不存在")
        if not verify_password(old_password, user.get("_password_hash", "")):
            raise ValueError("当前密码错误")
        new_hash = hash_password(self._validate_password(new_password))
        self._db().execute(
            "UPDATE users SET password_hash=?, updated_at=? WHERE id=?",
            (new_hash, datetime.now().isoformat(), user_id),
        )

    def verify_mfa_code(self, user_id: str, code: str) -> bool:
        from services.totp import hash_recovery_code, verify_totp
        row = self._mfa_row(user_id)
        if not row or not row[1]:
            return True
        secret, _enabled, codes_json = row
        if verify_totp(secret, code):
            return True
        # 允许使用一次性恢复码，使用后立即失效。
        normalized = str(code or "").strip().upper()
        if not normalized:
            return False
        target = hash_recovery_code(normalized)
        try:
            hashes = json.loads(codes_json)
        except Exception:
            hashes = []
        if target in hashes:
            hashes.remove(target)
            self._db().execute("UPDATE users SET recovery_codes=? WHERE id=?", (json.dumps(hashes), user_id))
            return True
        return False

    # ── WebAuthn 通行密钥 ──
    @staticmethod
    def _webauthn_public(row: tuple) -> dict[str, Any]:
        cred_id, name, transports, created_at, last_used_at = row
        return {
            "id": cred_id, "name": name or "通行密钥",
            "transports": transports or "", "created_at": created_at or "",
            "last_used_at": last_used_at or "",
            "credential_id": cred_id,
        }

    def list_webauthn(self, user_id: str) -> list[dict[str, Any]]:
        rows = self._db().query(
            "SELECT credential_id, name, transports, created_at, last_used_at "
            "FROM webauthn_credentials WHERE user_id=? ORDER BY created_at DESC",
            (user_id,),
        )
        return [self._webauthn_public(row) for row in rows]

    def webauthn_credential_ids(self, user_id: str) -> list[str]:
        rows = self._db().query(
            "SELECT credential_id FROM webauthn_credentials WHERE user_id=?", (user_id,)
        )
        return [row[0] for row in rows]

    def get_webauthn(self, credential_id: str) -> dict[str, Any] | None:
        row = self._db().query_one(
            "SELECT id, user_id, credential_id, public_key, sign_count, name "
            "FROM webauthn_credentials WHERE credential_id=?",
            (credential_id,),
        )
        if not row:
            return None
        return {
            "id": row[0], "user_id": row[1], "credential_id": row[2],
            "public_key": row[3], "sign_count": int(row[4] or 0), "name": row[5] or "",
        }

    def get_webauthn_for_user(self, credential_id: str, user_id: str) -> dict[str, Any] | None:
        cred = self.get_webauthn(credential_id)
        if not cred or cred["user_id"] != user_id:
            return None
        return cred

    def add_webauthn(self, user_id: str, name: str, credential_id: str,
                     public_key: str, sign_count: int = 0, transports: str = "") -> dict[str, Any]:
        record_id = str(uuid.uuid4())
        now = datetime.now().isoformat()
        self._db().execute(
            "INSERT INTO webauthn_credentials (id, user_id, name, credential_id, public_key, "
            "sign_count, transports, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (record_id, user_id, name or "通行密钥", credential_id, public_key,
             int(sign_count or 0), transports or "", now),
        )
        return {
            "id": credential_id, "name": name or "通行密钥",
            "transports": transports or "", "created_at": now,
            "last_used_at": "", "credential_id": credential_id,
        }

    def delete_webauthn(self, user_id: str, credential_id: str) -> bool:
        existing = self.get_webauthn_for_user(credential_id, user_id)
        if not existing:
            return False
        self._db().execute(
            "DELETE FROM webauthn_credentials WHERE credential_id=? AND user_id=?",
            (credential_id, user_id),
        )
        return True

    def update_webauthn_sign_count(self, credential_id: str, sign_count: int) -> None:
        self._db().execute(
            "UPDATE webauthn_credentials SET sign_count=?, last_used_at=? WHERE credential_id=?",
            (int(sign_count), datetime.now().isoformat(), credential_id),
        )

    def files_root(self, user_id: str) -> str:
        from utils.path_helper import resolve_data_path
        custom = ""
        try:
            row = self._db().query_one("SELECT files_root FROM users WHERE id=?", (user_id,))
            if row and row[0]:
                custom = str(row[0])
        except Exception:
            custom = ""
        root = custom or os.path.join(resolve_data_path("users"), user_id, "files")
        root = os.path.abspath(root)
        os.makedirs(root, exist_ok=True)
        return root

    def uses_legacy_file_mounts(self, user_id: str) -> bool:
        """首位管理员沿用升级前的多挂载文件目录，避免升级后旧文件消失。"""
        if not user_id:
            return False
        try:
            admin = self.get_admin()
            if not admin or admin["id"] != user_id:
                return False
            from services.settings_service import SettingsService
            raw = SettingsService().get_setting("file_mounts", "")
            if not raw:
                return False
            import json as _json
            mounts = _json.loads(raw) if isinstance(raw, str) else raw
            return isinstance(mounts, list) and len(mounts) > 0
        except Exception:
            return False

    def usage_bytes(self, user_id: str) -> int:
        try:
            root = self.files_root(user_id)
        except Exception:
            return 0
        total = 0
        roots = [root]
        try:
            from utils.path_helper import resolve_data_path
            roots.append(resolve_data_path(os.path.join("calendar_attachments", "users", user_id)))
            roots.append(resolve_data_path(os.path.join("file_versions", user_id or "_shared")))
        except Exception:
            pass
        for base in roots:
            if not os.path.isdir(base):
                continue
            for dirpath, _dirs, files in os.walk(base):
                for name in files:
                    try:
                        total += os.path.getsize(os.path.join(dirpath, name))
                    except OSError:
                        pass
        return total

    def quota_bytes(self, user_id: str) -> int | None:
        user = self.get_user(user_id)
        if not user or user.get("quota_mb") is None:
            return None
        return int(float(user["quota_mb"]) * 1024 * 1024)

    def check_quota(self, user_id: str, additional_bytes: int, replacing: str | None = None) -> None:
        """写入前检查配额；覆盖已有文件时扣除其原大小。"""
        limit = self.quota_bytes(user_id)
        if limit is None:
            return
        usage = self.usage_bytes(user_id)
        if replacing and os.path.isfile(replacing):
            try:
                root = os.path.normpath(self.files_root(user_id))
                target = os.path.normpath(replacing)
                if target == root or target.startswith(root + os.sep):
                    usage -= os.path.getsize(target)
            except OSError:
                pass
        if max(0, usage) + max(0, int(additional_bytes)) > limit:
            raise ValueError("用户文件空间配额已用尽")


def reset_user_service() -> None:
    UserService._instance = None
