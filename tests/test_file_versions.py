import os
import shutil
import tempfile
import unittest

from services.file_version_service import FileVersionService
from services.settings_service import SettingsService
from services.user_context import user_context
from tests._test_db import init_temp_db


class TestFileVersions(unittest.TestCase):
    def setUp(self):
        init_temp_db("pdav-versions-")
        FileVersionService._instance = None
        SettingsService._instance = None
        SettingsService._cache.clear()
        self.tmp = tempfile.mkdtemp(prefix="pdav-versions-")
        SettingsService().set_setting("data_dir", self.tmp)
        self.target = os.path.join(self.tmp, "note.txt")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, text):
        with open(self.target, "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_snapshot_list_read_restore_delete(self):
        svc = FileVersionService()
        self._write("v1")
        first = svc.snapshot(self.target, "/note.txt", note="first")
        self.assertIsNotNone(first)
        self._write("v2")
        second = svc.snapshot(self.target, "/note.txt")
        versions = svc.list_versions("/note.txt")
        self.assertEqual(len(versions), 2)
        self.assertEqual(svc.read_bytes(second["id"]), b"v2")
        self.assertTrue(svc.restore(first["id"], self.target, "/note.txt"))
        with open(self.target, "r", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "v1")
        self.assertTrue(svc.delete(second["id"]))
        self.assertIsNone(svc.get_version(second["id"]))

    def test_versions_are_isolated_per_user(self):
        svc = FileVersionService()
        self._write("content")
        with user_context("user-a"):
            version = svc.snapshot(self.target, "/note.txt")
            self.assertEqual(len(svc.list_versions("/note.txt")), 1)
        with user_context("user-b"):
            self.assertEqual(svc.list_versions("/note.txt"), [])
            self.assertIsNone(svc.get_version(version["id"]))

    def test_total_size_limit_prunes_oldest_but_keeps_newest(self):
        SettingsService().set_setting("file_version_total_mb", "1")
        svc = FileVersionService()
        other = os.path.join(self.tmp, "big.txt")
        with open(other, "wb") as handle:
            handle.write(b"x" * 700_000)
        first = svc.snapshot(other, "/big1.txt")
        with open(other, "wb") as handle:
            handle.write(b"y" * 700_000)
        second = svc.snapshot(other, "/big2.txt")
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.assertIsNone(svc.get_version(first["id"]))
        self.assertIsNotNone(svc.get_version(second["id"]))

    def test_version_limit_prunes_old(self):
        SettingsService().set_setting("file_version_limit", "2")
        svc = FileVersionService()
        ids = []
        for i in range(3):
            self._write(f"v{i}")
            ids.append(svc.snapshot(self.target, "/note.txt")["id"])
        versions = svc.list_versions("/note.txt")
        self.assertEqual(len(versions), 2)
        self.assertNotIn(ids[0], [v["id"] for v in versions])


if __name__ == "__main__":
    unittest.main()
