import unittest

from main import _migrate_inline_attachments
from services.event_service import EventService
from services.settings_service import SettingsService
from tests._test_db import init_temp_db


class TestStartupHelpers(unittest.TestCase):
    def setUp(self):
        init_temp_db("pdav-startup-")
        SettingsService._instance = None
        SettingsService._cache.clear()
        EventService._instance = None

    def test_inline_attachment_migration_sets_marker(self):
        _migrate_inline_attachments()
        self.assertEqual(SettingsService().get_setting("inline_attachments_migrated"), "True")
        SettingsService._cache.clear()
        # 第二次调用直接跳过（不会因为已迁移而重复扫描）
        _migrate_inline_attachments()

    def test_get_all_raw_items_returns_uid_and_raw(self):
        ical = (
            "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//T//EN\nBEGIN:VEVENT\n"
            "UID:startup-test\nSUMMARY:Test\nDTSTART:20261201T000000\n"
            "DTEND:20261201T010000\nEND:VEVENT\nEND:VCALENDAR"
        )
        EventService().add_event(ical)
        items = EventService().get_all_raw_items()
        self.assertTrue(any(uid == "startup-test" and "SUMMARY:Test" in raw for uid, raw in items))


if __name__ == "__main__":
    unittest.main()
