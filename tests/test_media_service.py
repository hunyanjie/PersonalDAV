"""媒体在线播放：Range 解析、格式判断与 HLS 缓存。"""

import os
import shutil
import tempfile
import unittest

from services.media_service import MediaService, media_mime, parse_range
from tests._test_db import init_temp_db


class TestRangeParsing(unittest.TestCase):
    def test_full_and_partial_ranges(self):
        self.assertEqual(parse_range("bytes=0-99", 1000), (0, 99))
        self.assertEqual(parse_range("bytes=900-", 1000), (900, 999))
        self.assertEqual(parse_range("bytes=-100", 1000), (900, 999))
        self.assertEqual(parse_range("bytes=0-5000", 1000), (0, 999))

    def test_invalid_ranges(self):
        self.assertIsNone(parse_range("", 1000))
        self.assertIsNone(parse_range("bytes=1000-", 1000))
        self.assertIsNone(parse_range("bytes=abc-def", 1000))
        self.assertIsNone(parse_range("bytes=0-10", 0))


class TestMediaInfo(unittest.TestCase):
    def setUp(self):
        init_temp_db(prefix="pdav-media-")
        self.tmp = tempfile.mkdtemp(prefix="pdav-media-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_common_video_types(self):
        self.assertEqual(media_mime("movie.mp4"), "video/mp4")
        self.assertEqual(media_mime("movie.webm"), "video/webm")
        self.assertEqual(media_mime("movie.mkv"), "video/x-matroska")
        self.assertIsNone(media_mime("notes.txt"))

    def test_native_and_transcode_flags(self):
        mp4 = os.path.join(self.tmp, "a.mp4")
        mkv = os.path.join(self.tmp, "a.mkv")
        for path in (mp4, mkv):
            with open(path, "wb") as f:
                f.write(b"0" * 32)
        svc = MediaService()
        self.assertTrue(svc.info(mp4)["native"])
        self.assertFalse(svc.info(mkv)["native"])
        self.assertEqual(svc.info(mp4)["mime"], "video/mp4")


if __name__ == "__main__":
    unittest.main()
