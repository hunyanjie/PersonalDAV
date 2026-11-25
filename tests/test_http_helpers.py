import unittest

from utils.http_helpers import content_disposition


class TestContentDisposition(unittest.TestCase):
    def test_ascii_name(self):
        value = content_disposition("report.pdf")
        self.assertEqual(value, 'attachment; filename="report.pdf"')
        value.encode("latin-1")

    def test_chinese_name_uses_rfc5987(self):
        value = content_disposition("屏幕录制 2025-11-12 143709.gif", "inline")
        self.assertIn('inline; filename="', value)
        self.assertIn("filename*=UTF-8''", value)
        self.assertNotIn("屏幕", value)
        value.encode("latin-1")

    def test_quotes_and_newlines_are_sanitized(self):
        value = content_disposition('a"b\r\nc.txt')
        self.assertNotIn("\r", value)
        self.assertNotIn("\n", value)
        self.assertIn("filename=\"a'b c.txt\"", value)


if __name__ == "__main__":
    unittest.main()
