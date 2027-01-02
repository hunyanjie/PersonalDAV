import json
import os
import shutil
import tempfile
import time
import unittest

from mcp_tools import security_tools
from services import totp
from services.file_mount_service import FileMountService
from services.file_version_service import FileVersionService
from services.settings_service import SettingsService
from services.share_service import ShareService
from services.user_context import user_context
from services.user_service import UserService
from tests._test_db import init_temp_db


class FakeMCP:
    def __init__(self):
        self.tools = {}

    def tool(self, description=None):
        def decorate(fn):
            self.tools[fn.__name__] = fn
            return fn
        return decorate


class TestMCPSecurityTools(unittest.TestCase):
    def setUp(self):
        init_temp_db("pdav-mcp-sec-")
        UserService._instance = None
        FileMountService._instance = None
        FileVersionService._instance = None
        ShareService._instance = None
        SettingsService._instance = None
        SettingsService._cache.clear()
        self.tmp = tempfile.mkdtemp(prefix="pdav-mcp-sec-")
        SettingsService().set_setting("data_dir", self.tmp)
        self.user = UserService().create_user("admin", "secret123", "admin")
        self.root = UserService().files_root(self.user["id"])
        with open(os.path.join(self.root, "note.txt"), "w", encoding="utf-8") as handle:
            handle.write("v1")
        self.mcp = FakeMCP()
        security_tools.register(self.mcp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, name, **kwargs):
        return json.loads(self.mcp.tools[name](**kwargs))

    def test_mfa_tools(self):
        status = self.call("mfa_status")
        self.assertFalse(status["enabled"])
        setup = self.call("mfa_setup")
        self.assertIn("secret", setup)
        code = totp.totp(setup["secret"], timestamp=time.time())
        enabled = self.call("mfa_enable", code=code)
        self.assertTrue(enabled["enabled"])
        self.assertEqual(len(enabled["recovery_codes"]), 8)
        self.assertTrue(self.call("mfa_status")["enabled"])
        self.assertIn("error", self.call("mfa_disable", password="wrong"))
        self.assertFalse(self.call("mfa_disable", password="secret123")["enabled"])
        # 重新开启后测试管理员重置
        setup2 = self.call("mfa_setup")
        code2 = totp.totp(setup2["secret"], timestamp=time.time())
        self.call("mfa_enable", code=code2)
        self.assertIn("error", self.call("mfa_reset", user_id=self.user["id"]))
        self.assertTrue(self.call("mfa_reset", user_id=self.user["id"], confirmed=True)["mfa_reset"])
        self.assertFalse(self.call("mfa_status")["enabled"])

    def test_file_version_tools(self):
        with user_context(self.user["id"]):
            FileVersionService().snapshot(os.path.join(self.root, "note.txt"), "/note.txt", note="edit")
        listed = self.call("file_version_list", path="/note.txt")
        self.assertEqual(len(listed["versions"]), 1)
        version_id = listed["versions"][0]["id"]
        # 修改文件后还原
        with open(os.path.join(self.root, "note.txt"), "w", encoding="utf-8") as handle:
            handle.write("v2")
        restored = self.call("file_version_restore", version_id=version_id, confirmed=True)
        self.assertTrue(restored["restored"])
        with open(os.path.join(self.root, "note.txt"), "r", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "v1")
        self.assertEqual(len(self.call("file_version_list", path="/note.txt")["versions"]), 2)
        self.assertTrue(self.call("file_version_delete", version_id=version_id, confirmed=True)["deleted"])

    def test_share_tools(self):
        created = self.call("share_create", path="/note.txt", kind="download", note="mcp")
        share = created["share"]
        self.assertIn("/api/public/share/", share["url"])
        self.assertEqual(len(self.call("share_list")["shares"]), 1)
        self.assertIn("error", self.call("share_revoke", link_id=share["id"]))
        self.assertTrue(self.call("share_revoke", link_id=share["id"], confirmed=True)["revoked"])
        with user_context(self.user["id"]):
            self.assertEqual(ShareService().list_links()[0]["active"], False)


if __name__ == "__main__":
    unittest.main()
