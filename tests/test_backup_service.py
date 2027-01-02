import os
import shutil
import tempfile
import unittest
import zipfile

from services.backup_service import BackupService, decrypt_file
from services.settings_service import SettingsService
from tests._test_db import init_temp_db


class TestBackupService(unittest.TestCase):
    def setUp(self):
        init_temp_db("pdav-backup-")
        BackupService._instance = None
        SettingsService._instance = None
        SettingsService._cache.clear()
        self.tmp = tempfile.mkdtemp(prefix="pdav-backup-")
        ss = SettingsService()
        ss.set_setting("data_dir", self.tmp)
        ss.set_setting("backup_dir", os.path.join(self.tmp, "backups"))
        ss.set_setting("backup_interval_hours", "24")
        ss.set_setting("backup_keep_count", "2")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_encrypted_backup_roundtrip_and_skip_unchanged(self):
        ss = SettingsService()
        ss.set_setting("backup_password", "strong-pass")
        res = BackupService().run_backup("manual")
        self.assertTrue(res.get("created"))
        self.assertTrue(res.get("encrypted"))
        self.assertTrue(res["file"].endswith(".zip.enc"))
        out_zip = os.path.join(self.tmp, "restored.zip")
        self.assertFalse(decrypt_file(res["file"], out_zip, "wrong"))
        self.assertTrue(decrypt_file(res["file"], out_zip, "strong-pass"))
        with zipfile.ZipFile(out_zip) as zf:
            names = zf.namelist()
            self.assertIn("dav_data.db", names)
            self.assertIn("settings.json", names)
        skipped = BackupService().run_backup("scheduled")
        self.assertTrue(skipped.get("skipped"))
        status = BackupService.status()
        self.assertTrue(status["enabled"] is False)
        self.assertTrue(status["encrypted"])
        self.assertTrue(status["files"])

    def test_restore_database_settings_and_attachments(self):
        from utils.path_helper import resolve_data_path
        ss = SettingsService()
        ss.set_setting("backup_password", "restore-pass")
        ss.set_setting("restore_marker", "before")
        attach_dir = resolve_data_path("calendar_attachments")
        os.makedirs(attach_dir, exist_ok=True)
        attach_file = os.path.join(attach_dir, "keep.txt")
        with open(attach_file, "w", encoding="utf-8") as handle:
            handle.write("attachment-before")
        backup = BackupService().run_backup("manual")
        ss.set_setting("restore_marker", "after")
        os.remove(attach_file)
        with self.assertRaises(ValueError):
            BackupService.restore(backup["file"], "wrong-pass")
        outside = os.path.join(self.tmp, "outside.bin")
        with open(outside, "wb") as handle:
            handle.write(b"x")
        with self.assertRaises(ValueError):
            BackupService.restore(outside)
        result = BackupService.restore(backup["file"], "restore-pass")
        self.assertTrue(result["restored"])
        self.assertEqual(SettingsService().get_setting("restore_marker"), "before")
        with open(attach_file, "r", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "attachment-before")

    def test_remote_upload_dispatch_and_error_status(self):
        from unittest.mock import patch
        with patch.object(BackupService, "_upload_remote", return_value="sftp://host/backups/a.zip"):
            res = BackupService().run_backup("manual")
            self.assertEqual(res.get("remote_url"), "sftp://host/backups/a.zip")
        with patch.object(BackupService, "_upload_remote", side_effect=RuntimeError("boom")):
            res = BackupService().run_backup("manual")
            self.assertEqual(res.get("remote_error"), "boom")
            status = BackupService.status()
            self.assertIn("上传失败", status["remote_status"])

    def test_remote_type_dispatch_without_config(self):
        ss = SettingsService()
        ss.set_setting("backup_remote_type", "")
        ss.set_setting("backup_webdav_url", "")
        self.assertEqual(BackupService._upload_remote("x.zip"), "")

    def test_unencrypted_backup_and_retention(self):
        ss = SettingsService()
        ss.set_setting("backup_password", "")
        first = BackupService().run_backup("manual")
        self.assertTrue(first["file"].endswith(".zip"))
        second = BackupService().run_backup("manual")
        third = BackupService().run_backup("manual")
        self.assertFalse(os.path.exists(first["file"]))
        self.assertTrue(os.path.exists(second["file"]))
        self.assertTrue(os.path.exists(third["file"]))
        names = [f["name"] for f in BackupService.status()["files"]]
        self.assertEqual(len(names), 2)
        self.assertIn(os.path.basename(third["file"]), names)


if __name__ == "__main__":
    unittest.main()
