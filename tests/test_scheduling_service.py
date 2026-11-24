"""日程空闲时段推荐测试。"""

import unittest

from services.event_service import EventService
from services.scheduling_service import SchedulingError, SchedulingService
from tests._test_db import init_temp_db


def _event(uid: str, summary: str, start: str, end: str) -> str:
    return (
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//EN\n"
        f"BEGIN:VEVENT\nUID:{uid}\nSUMMARY:{summary}\n"
        f"DTSTART:{start}\nDTEND:{end}\nEND:VEVENT\nEND:VCALENDAR"
    )


class TestSchedulingService(unittest.TestCase):
    def setUp(self):
        init_temp_db(prefix="pdav-schedule-")
        EventService._instance = None
        self.svc = EventService()
        self.svc.add_event(_event("busy-1", "已有会议", "20261201T100000", "20261201T110000"), publish=False)
        self.svc.add_event(_event("busy-2", "下午会议", "20261201T140000", "20261201T150000"), publish=False)

    def test_suggests_free_slots_around_busy_events(self):
        slots = SchedulingService().suggest("2026-12-01", "2026-12-01", 60, 9, 18)
        labels = [slot["label"] for slot in slots]
        self.assertIn("09:00 - 10:00", labels)
        self.assertIn("11:00 - 12:00", labels)
        self.assertNotIn("10:00 - 11:00", labels)

    def test_all_day_event_blocks_whole_day(self):
        self.svc.add_event(
            _event("all-day", "全天培训", "20261203", "20261204"),
            publish=False,
        )
        slots = SchedulingService().suggest("2026-12-03", "2026-12-03", 60, 9, 18)
        self.assertEqual(slots, [])

    def test_skips_weekends_by_default(self):
        slots = SchedulingService().suggest("2026-12-05", "2026-12-05", 60, 9, 18)
        self.assertEqual(slots, [])

    def test_supports_end_of_day_work_end(self):
        slots = SchedulingService().suggest("2026-12-02", "2026-12-02", 60, 9, 24)
        self.assertTrue(slots)
        self.assertEqual(slots[0]["label"], "09:00 - 10:00")

    def test_rejects_invalid_range(self):
        with self.assertRaises(SchedulingError):
            SchedulingService().suggest("2026-12-05", "2026-12-01", 60)


if __name__ == "__main__":
    unittest.main()
