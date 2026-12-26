"""健康面板运行时指标单元测试。"""

import unittest

from services.system_metrics import RequestMetrics, metrics_snapshot, system_snapshot


class TestRequestMetrics(unittest.TestCase):
    def test_record_counts_and_sessions(self):
        metrics = RequestMetrics()
        metrics.record("10.0.0.1", "/api/stats", 200, 0.05)
        metrics.record("10.0.0.1", "/api/contacts", 500, 0.15)
        metrics.record("10.0.0.2", "/api/events", 200, 0.10)

        data = metrics.snapshot()
        self.assertEqual(data["requests_total"], 3)
        self.assertEqual(data["requests_per_minute"], 3)
        self.assertEqual(data["requests_failed"], 1)
        self.assertEqual(data["active_sessions"], 2)
        self.assertAlmostEqual(data["avg_latency_ms"], 100.0, places=2)

    def test_health_requests_do_not_count_as_sessions(self):
        metrics = RequestMetrics()
        metrics.record("10.0.0.3", "/api/health", 200, 0.01)
        data = metrics.snapshot()
        self.assertEqual(data["requests_total"], 1)
        self.assertEqual(data["active_sessions"], 0)


class TestSystemSnapshot(unittest.TestCase):
    def test_snapshot_has_resource_fields(self):
        data = system_snapshot()
        for key in (
            "cpu_percent", "memory_percent", "memory_used_mb",
            "memory_total_mb", "net_recv_kbps", "net_sent_kbps",
        ):
            self.assertIn(key, data)
        self.assertGreaterEqual(data["cpu_percent"], 0)
        self.assertLessEqual(data["cpu_percent"], 100)
        self.assertGreater(data["memory_total_mb"], 0)
        self.assertGreaterEqual(data["memory_percent"], 0)
        self.assertLessEqual(data["memory_percent"], 100)

    def test_combined_snapshot(self):
        data = metrics_snapshot()
        self.assertIn("requests_total", data)
        self.assertIn("cpu_percent", data)


if __name__ == "__main__":
    unittest.main()
