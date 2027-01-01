"""Multi-mount file service — manages virtual mount points above dav_root.

v4.0 multi-user: mounts are stored per owner (``file_mounts:<user_id>`` in
settings).  Single-user mode (no current user) keeps the legacy global
``file_mounts`` behaviour.  Each multi-user account gets an auto-provisioned
private home mount backed by ``data/users/<id>/files``.

权限：
- 管理员默认查看所有用户的挂载与文件（其他用户挂载以 ``username@mount`` 命名）；
- 通过视角过滤到某个用户时只看到该用户的挂载；
- 普通用户只能看到自己的挂载。
"""

import json
import os
import threading
from datetime import datetime
from typing import Any
from utils.logger import logger


_QUOTA_UNSET = object()


def _clean_quota(value: Any) -> float | None:
    """把用户输入的空间上限转成正数 MB；空值/非法值表示不限制。"""
    if value is None or value == "":
        return None
    try:
        quota = float(value)
    except (TypeError, ValueError):
        return None
    return quota if quota > 0 else None


class FileMountService:
    _instance: "FileMountService | None" = None
    _lock = threading.RLock()
    _mounts: list[dict[str, Any]]
    _migrated: bool

    def __new__(cls) -> "FileMountService":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._mounts = []
                    cls._instance._migrated = False
                    # Per-user mount lists (owner_id -> mounts)
                    cls._instance._user_mounts = {}
                    cls._instance._user_migrated = set()
                    # RLock: get_root_entries()/resolve() 在持锁时会调用
                    # is_single_mount（再次取同一把锁），普通 Lock 会自锁死。
                    cls._instance._instance_lock = threading.RLock()
        return cls._instance

    # ── owner helpers ──

    @staticmethod
    def _context() -> tuple[str | None, bool]:
        """Return (data_owner, admin_merge_all)."""
        try:
            from services.user_context import current_user_id, current_view_user, is_admin_user
            uid = current_user_id()
            if not uid:
                return None, False
            view = current_view_user()
            if view:
                return view, False
            if is_admin_user(uid):
                return uid, True
            return uid, False
        except Exception:
            return None, False

    @staticmethod
    def _setting_key(owner: str | None) -> str:
        return f"file_mounts:{owner}" if owner else "file_mounts"

    # ── persistence (legacy single-user) ──

    def _load(self) -> list[dict[str, Any]]:
        from services.settings_service import SettingsService
        s = SettingsService()
        raw = s.get_setting("file_mounts", "[]")
        try:
            return json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return []

    def _save(self) -> None:
        from services.settings_service import SettingsService
        SettingsService().set_setting("file_mounts", json.dumps(self._mounts, ensure_ascii=False))

    def _save_for_owner(self, owner: str | None, mounts: list[dict[str, Any]]) -> None:
        if owner is None:
            self._save()
            return
        from services.settings_service import SettingsService
        SettingsService().set_setting(
            self._setting_key(owner), json.dumps(mounts, ensure_ascii=False))

    def _ensure_migrated(self) -> None:
        if self._migrated:
            return
        with self._instance_lock:
            if self._migrated:
                return
            if self._mounts:
                self._migrated = True
                return
            loaded = self._load()
            if loaded:
                self._mounts = loaded
                self._migrated = True
                return
            # Don't do file I/O inside the lock — it might hang on slow drives
            self._migrated = True
        from services.settings_service import SettingsService
        dav_root = SettingsService().get_setting("dav_root", "")
        if not dav_root:
            return
        root = os.path.abspath(dav_root)
        if not os.path.isdir(root):
            try:
                os.makedirs(root, exist_ok=True)
            except OSError:
                return
        name = os.path.basename(root) or "DAVStorage"
        with self._instance_lock:
            if not self._mounts:
                self._mounts.append({"name": name, "path": root})
                self._save()
                logger.info(f"Migrated dav_root -> mount '{name}' ({root})")

    def _ensure_owner(self, owner: str | None) -> list[dict[str, Any]]:
        """Return the mount list for the given owner, provisioning it if needed."""
        if owner is None:
            self._ensure_migrated()
            return self._mounts
        if owner in self._user_migrated:
            return self._user_mounts.setdefault(owner, [])
        with self._instance_lock:
            if owner in self._user_migrated:
                return self._user_mounts.setdefault(owner, [])
            from services.settings_service import SettingsService
            s = SettingsService()
            key = self._setting_key(owner)
            raw = s.get_setting(key, "")
            mounts: list[dict[str, Any]] = []
            explicit = False
            if raw not in ("", None):
                explicit = True
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, list):
                        mounts = parsed
                except (json.JSONDecodeError, TypeError):
                    mounts = []
            if not explicit:
                # First admin inherits legacy global mounts (upgrade path).
                inherited = False
                try:
                    from services.user_service import UserService
                    admin = UserService().get_admin()
                    if admin and admin["id"] == owner:
                        legacy_raw = s.get_setting("file_mounts", "")
                        if legacy_raw:
                            parsed = json.loads(legacy_raw)
                            if isinstance(parsed, list) and parsed:
                                mounts = parsed
                                inherited = True
                except Exception:
                    inherited = False
                if not inherited:
                    # New user: private home mount under data/users/<id>/files
                    try:
                        from services.user_service import UserService
                        home = UserService().files_root(owner)
                        mounts = [{"name": "files", "path": home}]
                    except Exception:
                        mounts = []
                try:
                    s.set_setting(key, json.dumps(mounts, ensure_ascii=False))
                except Exception:
                    pass
            self._user_mounts[owner] = mounts
            self._user_migrated.add(owner)
            return mounts

    def _merged_admin_mounts(self, admin_id: str, own: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Admin view: own mounts plus other users' mounts namespaced by username."""
        result = [dict(m) for m in own]
        names = {m["name"] for m in result}
        try:
            from services.user_service import UserService
            users = UserService().list_users()
        except Exception:
            users = []
        for user in users:
            uid = user.get("id")
            if not uid or uid == admin_id:
                continue
            username = user.get("username") or str(uid)[:8]
            with self._instance_lock:
                other = self._ensure_owner(uid)
                for m in other:
                    base = f"{username}@{m['name']}"
                    name = base
                    n = 2
                    while name in names:
                        name = f"{base}#{n}"
                        n += 1
                    names.add(name)
                    entry = dict(m)
                    entry["name"] = name
                    entry["owner_id"] = uid
                    result.append(entry)
        return result

    def _read_mounts(self) -> list[dict[str, Any]]:
        owner, merge_all = self._context()
        if owner is None:
            self._ensure_migrated()
            return self._mounts
        with self._instance_lock:
            own = self._ensure_owner(owner)
            if not merge_all:
                return own
            return self._merged_admin_mounts(owner, own)

    def _write_target(self, owner: str | None, merge_all: bool, name: str) -> tuple[str | None, str]:
        """Resolve namespaced ``username@mount`` names for admin-all edits."""
        if merge_all and isinstance(name, str) and "@" in name:
            prefix, local = name.split("@", 1)
            try:
                from services.user_service import UserService
                for user in UserService().list_users():
                    if str(user.get("username", "")).lower() == prefix.lower():
                        return user["id"], local
            except Exception:
                pass
        return owner, name

    # ── public API ──

    def get_mounts(self) -> list[dict[str, Any]]:
        with self._instance_lock:
            return [dict(m) for m in self._read_mounts()]

    def get_mount(self, name: str) -> dict[str, Any] | None:
        with self._instance_lock:
            for m in self._read_mounts():
                if m["name"] == name:
                    return dict(m)
            return None

    def add_mount(self, name: str, path: str, quota_mb: Any = None) -> dict[str, Any]:
        owner, merge_all = self._context()
        target_owner, local_name = self._write_target(owner, merge_all, name)
        abspath = os.path.abspath(path)
        if not os.path.isdir(abspath):
            os.makedirs(abspath, exist_ok=True)
        quota = _clean_quota(quota_mb)
        with self._instance_lock:
            mounts = self._ensure_owner(target_owner)
            for m in mounts:
                if m["name"] == local_name:
                    raise ValueError(f"Mount name '{local_name}' already exists")
            entry: dict[str, Any] = {"name": local_name, "path": abspath}
            if quota is not None:
                entry["quota_mb"] = quota
            mounts.append(entry)
            self._save_for_owner(target_owner, mounts)
        logger.info(f"Mount added: {name} -> {abspath}" + (f" (quota {quota} MB)" if quota else ""))
        result = dict(entry)
        if merge_all and name != local_name:
            result["name"] = name
        return result

    def remove_mount(self, name: str) -> bool:
        owner, merge_all = self._context()
        target_owner, local_name = self._write_target(owner, merge_all, name)
        with self._instance_lock:
            mounts = self._ensure_owner(target_owner)
            for i, m in enumerate(mounts):
                if m["name"] == local_name:
                    mounts.pop(i)
                    self._save_for_owner(target_owner, mounts)
                    logger.info(f"Mount removed: {name}")
                    return True
        return False

    def update_mount(
        self,
        old_name: str,
        new_name: str,
        new_path: str,
        quota_mb: Any = _QUOTA_UNSET,
    ) -> dict[str, Any]:
        owner, merge_all = self._context()
        target_owner, local_old = self._write_target(owner, merge_all, old_name)
        local_new = new_name.split("@", 1)[1] if (merge_all and "@" in new_name) else new_name
        abspath = os.path.abspath(new_path)
        if not os.path.isdir(abspath):
            os.makedirs(abspath, exist_ok=True)
        with self._instance_lock:
            mounts = self._ensure_owner(target_owner)
            idx = -1
            for i, m in enumerate(mounts):
                if m["name"] == local_old:
                    idx = i
                elif m["name"] == local_new and local_new != local_old:
                    raise ValueError(f"Mount name '{local_new}' already exists")
            if idx < 0:
                raise ValueError(f"Mount '{old_name}' not found")
            old = mounts[idx]
            entry: dict[str, Any] = {"name": local_new, "path": abspath}
            if quota_mb is _QUOTA_UNSET:
                if old.get("quota_mb") is not None:
                    entry["quota_mb"] = old["quota_mb"]
            else:
                quota = _clean_quota(quota_mb)
                if quota is not None:
                    entry["quota_mb"] = quota
            mounts[idx] = entry
            self._save_for_owner(target_owner, mounts)
            result = dict(mounts[idx])
        if merge_all and new_name != local_new:
            result["name"] = new_name
        logger.info(f"Mount updated: {old_name} -> {new_name} ({abspath})")
        return result

    # ── properties ──

    @property
    def is_single_mount(self) -> bool:
        with self._instance_lock:
            return len(self._read_mounts()) == 1

    # ── path resolution ──

    def resolve(self, api_path: str) -> tuple[str, str]:
        """Resolve an API path to (mount_name, absolute_filesystem_path)."""
        with self._instance_lock:
            mounts = self._read_mounts()
            if not mounts:
                raise ValueError("No mounts configured")

            if len(mounts) == 1:
                m = mounts[0]
                rel = str(api_path or "").lstrip("/")
                if rel.startswith(m["name"] + "/"):
                    rel = rel[len(m["name"]) + 1:]
                elif rel == m["name"]:
                    rel = ""
                abs_path = os.path.normpath(os.path.join(m["path"], rel))
                root = os.path.normpath(m["path"])
                if abs_path != root and not abs_path.startswith(root + os.sep):
                    raise ValueError("Path traversal")
                return (m["name"], abs_path)
            else:
                parts = str(api_path or "").strip("/").split("/", 1)
                if not parts or not parts[0]:
                    raise ValueError("Root path")
                mount_name = parts[0]
                m = self._get_mount_entry(mounts, mount_name)
                if not m:
                    raise ValueError(f"Mount '{mount_name}' not found")
                rel = parts[1] if len(parts) > 1 else ""
                abs_path = os.path.normpath(os.path.join(m["path"], rel))
                root = os.path.normpath(m["path"])
                if abs_path != root and not abs_path.startswith(root + os.sep):
                    raise ValueError("Path traversal")
                return (m["name"], abs_path)

    def get_root_entries(self) -> list[dict[str, Any]]:
        """Return appropriate entries for the root path '/'.

        Single mount  → list actual files from mount root
        Multiple mounts → list mount point entries
        """
        with self._instance_lock:
            mounts = self._read_mounts()
            if not mounts:
                return []
            if len(mounts) == 1:
                m = dict(mounts[0])
                virtual_base = "/" + m["name"]
                mount_path = m["path"]
            else:
                return self._list_mounts(mounts)
        return self._list_fs(mount_path, virtual_base)

    def list_directory(self, mount_name: str, rel_path: str) -> list[dict[str, Any]]:
        """List files in a specific mount's subdirectory."""
        with self._instance_lock:
            mounts = self._read_mounts()
            m = self._get_mount_entry(mounts, mount_name)
            if not m:
                raise ValueError(f"Mount '{mount_name}' not found")
            dir_path = os.path.normpath(os.path.join(m["path"], rel_path))
            if not dir_path.startswith(os.path.normpath(m["path"])):
                raise ValueError("Path traversal")
            virtual_base = "/" + mount_name + "/" + rel_path.strip("/")
        return self._list_fs(dir_path, virtual_base.rstrip("/"))

    # ── helpers ──

    @staticmethod
    def _get_mount_entry(mounts: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
        for m in mounts:
            if m["name"] == name:
                return m
        return None

    def _list_mounts(self, mounts: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        if mounts is None:
            mounts = self._mounts
        return [{
            "name": m["name"],
            "path": "/" + m["name"],
            "is_dir": True,
            "is_mount": True,
            "size": 0,
            "modified_at": "",
        } for m in mounts]

    def _list_fs(self, dir_path: str, virtual_base: str) -> list[dict[str, Any]]:
        items = []
        try:
            for name in sorted(os.listdir(dir_path)):
                full = os.path.join(dir_path, name)
                try:
                    st = os.stat(full)
                    item_path = (virtual_base.rstrip("/") + "/" + name).replace("//", "/")
                    items.append({
                        "name": name,
                        "path": item_path,
                        "is_dir": os.path.isdir(full),
                        "is_mount": False,
                        "size": st.st_size if os.path.isfile(full) else 0,
                        "modified_at": datetime.fromtimestamp(st.st_mtime).isoformat(),
                    })
                except OSError:
                    item_path = (virtual_base.rstrip("/") + "/" + name).replace("//", "/")
                    items.append({
                        "name": name,
                        "path": item_path,
                        "is_dir": False,
                        "is_mount": False,
                        "size": 0,
                        "modified_at": "",
                    })
        except OSError:
            pass
        return items
