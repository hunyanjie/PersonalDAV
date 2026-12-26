"""Tests for MCP file/archive/trash/mount/media tools."""

import json
import os
import tempfile
import unittest
import zipfile

from mcp_tools import file_tools
from services.file_mount_service import FileMountService
from services.settings_service import SettingsService
from services.trash_service import TrashService
from tests._test_db import init_temp_db


class FakeMCP:
    def __init__(self):
        self.tools = {}

    def tool(self, description=None):
        def decorate(fn):
            self.tools[fn.__name__] = fn
            return fn
        return decorate


class TestMcpFileTools(unittest.TestCase):
    def setUp(self):
        init_temp_db("pdav-mcp-files-")
        SettingsService._instance = None
        SettingsService._cache.clear()
        self.tmp = tempfile.mkdtemp(prefix="pdav-mcp-files-")
        self.content_dir = os.path.join(self.tmp, "files")
        self.data_dir = os.path.join(self.tmp, "data")
        os.makedirs(self.content_dir, exist_ok=True)
        os.makedirs(self.data_dir, exist_ok=True)
        self.settings = SettingsService()
        self.old_mounts = self.settings.get_setting("file_mounts", "")
        self.old_data_dir = self.settings.get_setting("data_dir", "")
        self.settings.set_setting(
            "file_mounts",
            json.dumps([{"name": "test", "path": self.content_dir}], ensure_ascii=False),
        )
        self.settings.set_setting("data_dir", self.data_dir)
        FileMountService._instance = None
        TrashService._manifest = None
        self.mcp = FakeMCP()
        file_tools.register(self.mcp)
        self.tools = self.mcp.tools

    def tearDown(self):
        self.settings.set_setting("file_mounts", self.old_mounts)
        self.settings.set_setting("data_dir", self.old_data_dir)
        FileMountService._instance = None
        TrashService._manifest = None

    def call(self, tool_name, **kwargs):
        return json.loads(self.tools[tool_name](**kwargs))

    def test_text_read_save(self):
        path = os.path.join(self.content_dir, "hello.txt")
        with open(path, "w", encoding="utf-8", newline="\r\n") as f:
            f.write("hello\nworld\n")
        data = self.call("file_read_text", path="/hello.txt")
        self.assertEqual(data["content"], "hello\r\nworld\r\n")
        self.assertEqual(data["line_ending"], "CRLF")

        saved = self.call("file_save_text", path="/hello.txt", content="new\ncontent\n")
        self.assertTrue(saved["saved"])
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"new\r\ncontent\r\n")

    def test_archive_list_preview_extract(self):
        archive = os.path.join(self.content_dir, "sample.zip")
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("inner.txt", "archive content")
        listed = self.call("file_archive_list", path="/sample.zip")
        self.assertTrue(any(e.get("name") == "inner.txt" for e in listed.get("entries", [])))
        preview = self.call("file_archive_preview", path="/sample.zip", entry="inner.txt")
        self.assertTrue(preview["is_text"])
        self.assertEqual(preview["content"], "archive content")
        extracted = self.call(
            "file_archive_extract",
            path="/sample.zip",
            entry="inner.txt",
            confirmed=True,
        )
        self.assertTrue(extracted["path"].endswith("inner.txt"))
        self.assertTrue(os.path.isfile(extracted["path"]))

    def test_trash_and_delete(self):
        path = os.path.join(self.content_dir, "to-trash.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("trash me")
        deleted = self.call("file_delete", path="/to-trash.txt", confirmed=True)
        self.assertTrue(deleted["deleted"])
        uuid = deleted["trash"]["uuid"]
        listed = self.call("trash_list")
        self.assertTrue(any(i["uuid"] == uuid for i in listed["items"]))
        restored = self.call("trash_restore", uuid=uuid, confirmed=True)
        self.assertTrue(restored["restored"])
        self.assertTrue(os.path.isfile(path))
        self.call("file_delete", path="/to-trash.txt", confirmed=True)
        listed = self.call("trash_list")
        uuid = listed["items"][0]["uuid"]
        self.assertTrue(self.call("trash_delete", uuid=uuid, confirmed=True)["deleted"])
        self.assertFalse(self.call("trash_list")["items"])

    def test_mount_quota_and_media_info(self):
        mounts = self.call("mount_list")
        self.assertEqual(mounts["items"][0]["name"], "test")
        updated = self.call("mount_set_quota", name="test", quota_mb=128, confirmed=True)
        self.assertEqual(updated["mount"]["quota_mb"], 128)
        cleared = self.call("mount_set_quota", name="test", quota_mb=None, confirmed=True)
        self.assertNotIn("quota_mb", cleared["mount"])

        path = os.path.join(self.content_dir, "info.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("hello")
        info = self.call("media_info", path="/info.txt")
        self.assertIn("info", info)


if __name__ == "__main__":
    unittest.main()
