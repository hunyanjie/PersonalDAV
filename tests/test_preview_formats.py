import os
import tempfile
import unittest

from PIL import Image

from personaldavd.files import _convert_preview_image
from services.media_service import is_media_path, media_mime


class TestPreviewFormats(unittest.TestCase):
    def test_tiff_preview_converts_to_png(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "test.tif")
            Image.new("RGB", (8, 6), (10, 20, 30)).save(path)
            response = _convert_preview_image(path)
            self.assertEqual(response.media_type, "image/png")
            self.assertTrue(response.body.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_tga_preview_converts_to_png(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "test.tga")
            Image.new("RGBA", (8, 6), (10, 20, 30, 128)).save(path)
            response = _convert_preview_image(path)
            self.assertEqual(response.media_type, "image/png")
            self.assertTrue(response.body.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_more_audio_and_video_extensions_are_media(self):
        for ext in (".ac3", ".dts", ".mp2", ".m4r", ".wv", ".swf"):
            self.assertTrue(is_media_path("x" + ext), ext)
        self.assertEqual(media_mime("x.ac3"), "audio/ac3")
        self.assertEqual(media_mime("x.swf"), "application/x-shockwave-flash")


if __name__ == "__main__":
    unittest.main()
