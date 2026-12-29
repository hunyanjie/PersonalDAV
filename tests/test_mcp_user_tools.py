import json
import shutil
import tempfile
import unittest

from mcp_tools import user_tools
from services.settings_service import SettingsService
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


class TestMCPUserTools(unittest.TestCase):
    def setUp(self):
        init_temp_db("pdav-mcp-users-")
        UserService._instance = None
        SettingsService._instance = None
        SettingsService._cache.clear()
        self.tmp = tempfile.mkdtemp(prefix="pdav-mcp-users-")
        SettingsService().set_setting("data_dir", self.tmp)
        self.mcp = FakeMCP()
        user_tools.register(self.mcp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, name, **kwargs):
        return json.loads(self.mcp.tools[name](**kwargs))

    def test_create_list_update_delete_user(self):
        created = self.call("user_create", username="admin", password="secret123", role="admin")
        user = created["user"]
        self.assertEqual(user["username"], "admin")
        editor = self.call("user_create", username="editor", password="secret123", role="editor")["user"]
        self.assertEqual(len(self.call("user_list")["users"]), 2)
        updated = self.call("user_update", user_id=editor["id"], display_name="Root", quota_mb=64)
        self.assertEqual(updated["user"]["display_name"], "Root")
        self.assertEqual(updated["user"]["quota_mb"], 64.0)
        deleted = self.call("user_delete", user_id=editor["id"], confirmed=True)
        self.assertTrue(deleted["deleted"])
        self.assertEqual([u["username"] for u in self.call("user_list")["users"]], ["admin"])

    def test_invalid_user_returns_error(self):
        result = self.call("user_create", username="x", password="1", role="viewer")
        self.assertIn("error", result)
        self.assertIn("error", self.call("user_delete", user_id="missing", confirmed=True))


if __name__ == "__main__":
    unittest.main()
