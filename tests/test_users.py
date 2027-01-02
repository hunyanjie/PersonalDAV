"""多用户 RBAC 与数据隔离（v4.0）。"""

import os
import shutil
import tempfile
import unittest

from database.db_manager import Database
from fastapi import HTTPException
from services.contact_service import ContactService
from services.event_service import EventService
from services.file_mount_service import FileMountService
from services.settings_service import SettingsService
from services.user_context import user_context, view_context
from services.user_service import UserService
from tests._test_db import init_temp_db


def _vcard(uid: str, name: str) -> str:
    return (
        "BEGIN:VCARD\r\nVERSION:3.0\r\n"
        f"UID:{uid}\r\nFN:{name}\r\nEND:VCARD\r\n"
    )


def _ical(uid: str, summary: str) -> str:
    return (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\nSUMMARY:{summary}\r\n"
        "DTSTART:20260101T090000\r\nDTEND:20260101T100000\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )


class TestUsers(unittest.TestCase):
    def setUp(self):
        init_temp_db("pdav-users-")
        UserService._instance = None
        SettingsService._instance = None
        SettingsService._cache.clear()
        ContactService._instance = None
        EventService._instance = None
        FileMountService._instance = None
        self.tmp = tempfile.mkdtemp(prefix="pdav-users-")
        SettingsService().set_setting("data_dir", self.tmp)

    def tearDown(self):
        from services.user_context import clear_default_user
        clear_default_user()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_role_scopes(self):
        admin = UserService.role_scopes("admin")
        editor = UserService.role_scopes("editor")
        viewer = UserService.role_scopes("viewer")
        self.assertIn("users:manage", admin)
        self.assertNotIn("users:manage", editor)
        self.assertIn("contacts:create", editor)
        self.assertNotIn("contacts:update", viewer)
        self.assertIn("contacts:read", viewer)

    def test_first_admin_adopts_legacy_data(self):
        ContactService().add_contact(_vcard("legacy-1", "Legacy"))
        user = UserService().create_user("admin", "secret123", "admin")
        row = Database().query_one("SELECT owner_id FROM contacts WHERE uid=?", ("legacy-1",))
        self.assertEqual(row[0], user["id"])
        with user_context(user["id"]):
            self.assertEqual(len(ContactService().get_all_raw()), 1)

    def test_first_user_must_be_admin(self):
        with self.assertRaises(ValueError):
            UserService().create_user("viewer", "secret123", "viewer")

    def test_same_uid_is_isolated_per_user(self):
        us = UserService()
        admin = us.create_user("admin", "secret123", "admin")
        editor = us.create_user("editor", "secret123", "editor")
        with user_context(admin["id"]):
            ContactService().add_contact(_vcard("shared-uid", "Admin Contact"))
            EventService().add_event(_ical("shared-event", "Admin Event"))
        with user_context(editor["id"]):
            ContactService().add_contact(_vcard("shared-uid", "Editor Contact"))
            EventService().add_event(_ical("shared-event", "Editor Event"))

        # 管理员默认可以看到所有用户的数据
        with user_context(admin["id"]):
            all_contacts = ContactService().get_all_raw()
            all_events = EventService().get_all_raw()
            self.assertEqual(len(all_contacts), 2)
            self.assertTrue(any("Admin Contact" in c for c in all_contacts))
            self.assertTrue(any("Editor Contact" in c for c in all_contacts))
            self.assertEqual(len(all_events), 2)
        # 管理员切换到指定用户视角时只看该用户的数据
        with user_context(admin["id"]), view_context(admin["id"]):
            self.assertEqual(len(ContactService().get_all_raw()), 1)
            self.assertIn("Admin Contact", ContactService().get_all_raw()[0])
            self.assertIn("Admin Event", EventService().get_all_raw()[0])
        with user_context(admin["id"]), view_context(editor["id"]):
            self.assertEqual(len(ContactService().get_all_raw()), 1)
            self.assertIn("Editor Contact", ContactService().get_all_raw()[0])
        # 普通用户只能看到自己的数据
        with user_context(editor["id"]):
            self.assertEqual(len(ContactService().get_all_raw()), 1)
            self.assertIn("Editor Contact", ContactService().get_all_raw()[0])
            self.assertIn("Editor Event", EventService().get_all_raw()[0])

    def test_credentials_and_last_admin_protection(self):
        us = UserService()
        admin = us.create_user("admin", "secret123", "admin")
        self.assertIsNone(us.verify_credentials("admin", "wrong"))
        self.assertEqual(us.verify_credentials("admin", "secret123")["id"], admin["id"])
        with self.assertRaises(ValueError):
            us.delete_user(admin["id"])
        with self.assertRaises(ValueError):
            us.update_user(admin["id"], role="viewer")
        updated = us.update_user(admin["id"], display_name="Root", quota_mb=512)
        self.assertEqual(updated["display_name"], "Root")
        self.assertEqual(updated["quota_mb"], 512.0)

    def test_user_file_root_isolated_and_quota_enforced(self):
        from personaldavd.files import _write_text_file
        us = UserService()
        admin = us.create_user("admin", "secret123", "admin")
        editor = us.create_user("editor", "secret123", "editor", quota_mb=0.001)
        FileMountService._instance = None
        with user_context(editor["id"]):
            _, target = FileMountService().resolve("/note.txt")
            with self.assertRaises(HTTPException) as ctx:
                _write_text_file(target, "x" * 2000)
            self.assertEqual(ctx.exception.status_code, 413)
            _write_text_file(target, "small")
            names = [item["name"] for item in FileMountService().get_root_entries()]
            self.assertEqual(names, ["note.txt"])
        # 管理员默认能看到所有用户文件（其他用户挂载以 username@mount 暴露）
        with user_context(admin["id"]):
            entries = FileMountService().get_mounts()
            self.assertIn("editor@files", [m["name"] for m in entries])
            _, shared_target = FileMountService().resolve("/editor@files/note.txt")
            self.assertTrue(os.path.isfile(shared_target))
        # 管理员切换到自己的视角时只看自己的目录（为空）
        with user_context(admin["id"]), view_context(admin["id"]):
            self.assertEqual(FileMountService().get_root_entries(), [])

    def test_first_admin_only_once_and_password_mfa_reset(self):
        import time as _time
        from services import totp as _totp
        us = UserService()
        admin = us.create_first_admin("admin", "secret123", "管理员")
        self.assertEqual(admin["role"], "admin")
        with self.assertRaises(ValueError):
            us.create_first_admin("other", "secret123")
        setup = us.setup_totp(admin["id"])
        us.enable_totp(admin["id"], _totp.totp(setup["secret"], timestamp=_time.time()))
        us.add_webauthn(admin["id"], "key", "cred-1", "public-key-data")
        self.assertTrue(us.mfa_status(admin["id"])["enabled"])
        result = us.reset_mfa(admin["id"])
        self.assertEqual(result["passkeys_deleted"], 1)
        self.assertFalse(us.mfa_status(admin["id"])["enabled"])
        self.assertEqual(us.list_webauthn(admin["id"]), [])
        with self.assertRaises(ValueError):
            us.change_password(admin["id"], "wrong", "newpass123")
        us.change_password(admin["id"], "secret123", "newpass123")
        self.assertIsNotNone(us.verify_credentials("admin", "newpass123"))
        self.assertIsNone(us.verify_credentials("admin", "secret123"))

    def test_desktop_default_user_scopes_data_and_writes(self):
        from services.user_context import set_default_user_id
        us = UserService()
        admin = us.create_user("admin", "secret123", "admin")
        editor = us.create_user("editor", "secret123", "editor")
        set_default_user_id(admin["id"])
        # 模拟桌面端：没有请求级上下文，使用进程默认管理员
        ContactService().add_contact(_vcard("desktop-1", "Desktop Contact"))
        row = Database().query_one("SELECT owner_id FROM contacts WHERE uid=?", ("desktop-1",))
        self.assertEqual(row[0], admin["id"])
        with user_context(editor["id"]):
            self.assertEqual(ContactService().get_all_raw(), [])
        # 删除当前默认用户后，默认上下文自动切回现存管理员
        from services.user_context import get_default_user_id
        set_default_user_id(editor["id"])
        self.assertTrue(us.delete_user(editor["id"]))
        self.assertEqual(get_default_user_id(), admin["id"])

    def test_first_admin_inherits_legacy_file_mounts(self):
        import json
        from services.settings_service import SettingsService
        from services.user_context import set_default_user_id
        legacy_dir = os.path.join(self.tmp, "legacy_mount")
        os.makedirs(legacy_dir, exist_ok=True)
        with open(os.path.join(legacy_dir, "old.txt"), "w", encoding="utf-8") as f:
            f.write("legacy")
        SettingsService().set_setting("file_mounts", json.dumps([{"name": "legacy", "path": legacy_dir}]))
        us = UserService()
        admin = us.create_user("admin", "secret123", "admin")
        editor = us.create_user("editor", "secret123", "editor")
        FileMountService._instance = None
        set_default_user_id(admin["id"])
        # 管理员默认视角：可以看到旧挂载以及其他用户挂载
        mount_names = [m["name"] for m in FileMountService().get_mounts()]
        self.assertIn("legacy", mount_names)
        _, old_path = FileMountService().resolve("/legacy/old.txt")
        self.assertTrue(os.path.isfile(old_path))
        # 管理员切换到自己的视角：仍沿用旧挂载，直接列出旧文件
        with user_context(admin["id"]), view_context(admin["id"]):
            names = [item["name"] for item in FileMountService().get_root_entries()]
            self.assertIn("old.txt", names)
        with user_context(editor["id"]):
            self.assertEqual(FileMountService().get_root_entries(), [])

    def test_attachments_isolated_and_counted_in_quota(self):
        from utils import attachment_store
        us = UserService()
        admin = us.create_user("admin", "secret123", "admin")
        editor = us.create_user("editor", "secret123", "editor", quota_mb=0.001)
        with user_context(editor["id"]):
            with self.assertRaises(ValueError):
                attachment_store.save(b"x" * 2000, "big.bin")
            rec = attachment_store.save(b"small", "small.bin")
            self.assertIn(os.path.join("users", editor["id"]), rec["filepath"])
            self.assertTrue(os.path.isfile(rec["filepath"]))
            self.assertGreaterEqual(us.usage_bytes(editor["id"]), 5)
        with user_context(admin["id"]):
            self.assertNotIn(os.path.join("users", editor["id"]), attachment_store.get_attachments_dir())
            # 管理员默认可以查看所有用户的数据
            self.assertEqual(attachment_store.read({"filepath": rec["filepath"]}), b"small")
        viewer = us.create_user("viewer", "secret123", "viewer")
        with user_context(viewer["id"]):
            self.assertIsNone(attachment_store.read({"filepath": rec["filepath"]}))

    def test_legacy_schema_migration_supports_same_uid_per_user(self):
        import sqlite3
        path = os.path.join(self.tmp, "legacy.db")
        c = sqlite3.connect(path)
        c.execute("CREATE TABLE contacts (id INTEGER PRIMARY KEY, uid TEXT UNIQUE, full_name TEXT, email TEXT, phone TEXT, vcard TEXT, created_at TEXT, updated_at TEXT)")
        c.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, uid TEXT UNIQUE, summary TEXT, dtstart TEXT, dtend TEXT, ical TEXT, created_at TEXT, updated_at TEXT)")
        c.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)")
        c.execute("INSERT INTO contacts (uid, full_name, vcard) VALUES ('legacy','Old','VC')")
        c.commit()
        c.close()
        Database.reset()
        db = Database(path)
        try:
            rows = db.query("SELECT uid, owner_id FROM contacts")
            self.assertEqual(rows, [("legacy", "")])
            db.execute("INSERT INTO contacts (uid, full_name, vcard, owner_id) VALUES ('legacy','New','VC2','u1')")
            self.assertEqual(len(db.query("SELECT uid FROM contacts WHERE uid='legacy'")), 2)
        finally:
            db.close()
            Database.reset()
            init_temp_db("pdav-users-restore-")

    def test_file_mounts_are_isolated_per_user(self):
        us = UserService()
        admin = us.create_user("admin", "secret123", "admin")
        editor = us.create_user("editor", "secret123", "editor")
        FileMountService._instance = None
        d1 = os.path.join(self.tmp, "admin_mount")
        d2 = os.path.join(self.tmp, "editor_mount")
        os.makedirs(d1, exist_ok=True)
        os.makedirs(d2, exist_ok=True)
        with user_context(admin["id"]):
            FileMountService().add_mount("admin_mnt", d1)
            self.assertIn("admin_mnt", [m["name"] for m in FileMountService().get_mounts()])
        with user_context(editor["id"]):
            self.assertNotIn("admin_mnt", [m["name"] for m in FileMountService().get_mounts()])
            FileMountService().add_mount("editor_mnt", d2)
        with user_context(admin["id"]):
            self.assertNotIn("editor_mnt", [m["name"] for m in FileMountService().get_mounts()])
        with user_context(editor["id"]):
            self.assertIn("editor_mnt", [m["name"] for m in FileMountService().get_mounts()])

    def test_orphan_owned_data_is_adopted_by_first_admin(self):
        us = UserService()
        admin = us.create_user("admin", "secret123", "admin")
        with user_context("ghost-user-id"):
            ContactService().add_contact(_vcard("orphan-c", "Orphan Contact"))
            EventService().add_event(_ical("orphan-e", "Orphan Event"))
        # 管理员自己的视角里还看不到幽灵用户的数据
        with user_context(admin["id"]), view_context(admin["id"]):
            self.assertEqual(ContactService().count(), 0)
            self.assertEqual(EventService().count(), 0)
        adopted = us.adopt_orphan_data()
        self.assertGreaterEqual(adopted, 2)
        with user_context(admin["id"]), view_context(admin["id"]):
            self.assertEqual(ContactService().count(), 1)
            self.assertEqual(EventService().count(), 1)

    def test_remote_connections_are_isolated_by_user(self):
        from services.remote_browse_service import RemoteBrowseService
        us = UserService()
        admin = us.create_user("admin", "secret123", "admin")
        editor = us.create_user("editor", "secret123", "editor")
        db = Database()
        db.execute(
            "INSERT INTO remote_connections (protocol, server, port, username, password, encoding, label, owner_id) "
            "VALUES ('FTP','admin.local',21,'admin','','utf-8','Admin FTP',?)",
            (admin["id"],),
        )
        db.execute(
            "INSERT INTO remote_connections (protocol, server, port, username, password, encoding, label, owner_id) "
            "VALUES ('FTP','editor.local',21,'editor','','utf-8','Editor FTP',?)",
            (editor["id"],),
        )
        RemoteBrowseService._instance = None
        with user_context(admin["id"]):
            names = [c["name"] for c in RemoteBrowseService().connections()]
            self.assertEqual(sorted(names), ["Admin FTP", "Editor FTP"])
        with user_context(admin["id"]), view_context(admin["id"]):
            names = [c["name"] for c in RemoteBrowseService().connections()]
            self.assertEqual(names, ["Admin FTP"])
        with user_context(editor["id"]):
            names = [c["name"] for c in RemoteBrowseService().connections()]
            self.assertEqual(names, ["Editor FTP"])

    def test_deleted_user_tokens_are_removed(self):
        from services.api_token_service import ApiTokenService
        us = UserService()
        admin = us.create_user("admin", "secret123", "admin")
        editor = us.create_user("editor", "secret123", "editor")
        token = ApiTokenService().create_token(["contacts:read"], "editor token", user_id=editor["id"])
        self.assertEqual(ApiTokenService().verify_token(token["token"])["user_id"], editor["id"])
        us.delete_user(editor["id"])
        self.assertIsNone(ApiTokenService().verify_token(token["token"]))
        self.assertEqual(len(us.list_users()), 1)


if __name__ == "__main__":
    unittest.main()
