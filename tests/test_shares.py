import os
import shutil
import tempfile
import unittest

from services.file_mount_service import FileMountService
from services.settings_service import SettingsService
from services.share_service import ShareService
from services.user_context import user_context
from services.user_service import UserService
from tests._test_db import init_temp_db


class TestShares(unittest.TestCase):
    def setUp(self):
        init_temp_db("pdav-shares-")
        ShareService._instance = None
        UserService._instance = None
        FileMountService._instance = None
        SettingsService._instance = None
        SettingsService._cache.clear()
        self.tmp = tempfile.mkdtemp(prefix="pdav-shares-")
        SettingsService().set_setting("data_dir", self.tmp)
        self.user = UserService().create_user("admin", "secret123", "admin")
        self.root = UserService().files_root(self.user["id"])
        with open(os.path.join(self.root, "share.txt"), "w", encoding="utf-8") as handle:
            handle.write("shared content")
        os.makedirs(os.path.join(self.root, "inbox"), exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_download_share_lifecycle(self):
        with user_context(self.user["id"]):
            svc = ShareService()
            link = svc.create("download", "/share.txt", note="test")
            self.assertIn("/api/public/share/", link["url"])
            resolved = svc.resolve(link["token"])
            self.assertEqual(resolved["path"], "/share.txt")
            self.assertEqual(len(svc.list_links()), 1)
            svc.revoke(link["id"])
            self.assertIsNone(svc.resolve(link["token"]))

    def test_upload_request_and_max_uses(self):
        with user_context(self.user["id"]):
            svc = ShareService()
            link = svc.create("upload", "/inbox", max_uses=1)
            resolved = svc.resolve(link["token"])
            self.assertEqual(resolved["kind"], "upload")
            ShareService.record_use(resolved["id"])
            self.assertIsNone(svc.resolve(link["token"]))

    def test_share_token_encrypted_in_database(self):
        from database.db_manager import Database
        with user_context(self.user["id"]):
            link = ShareService().create("download", "/share.txt")
            raw = link["token"]
            row = Database().query_one("SELECT token FROM share_links WHERE id=?", (link["id"],))
            self.assertNotEqual(row[0], raw)
            listed = ShareService().list_links()
            self.assertEqual(listed[0]["token"], raw)
            self.assertEqual(ShareService().resolve(raw)["id"], link["id"])

    def test_share_requires_correct_password_and_isolates_users(self):
        with user_context(self.user["id"]):
            svc = ShareService()
            link = svc.create("download", "/share.txt", password="pass123")
            self.assertTrue(svc.resolve(link["token"], "wrong").get("password_required"))
            self.assertFalse(svc.resolve(link["token"], "pass123").get("password_required"))
        with user_context("other-user"):
            self.assertEqual(ShareService().list_links(), [])


if __name__ == "__main__":
    unittest.main()
