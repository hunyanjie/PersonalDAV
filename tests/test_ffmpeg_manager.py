import functools
import http.server
import io
import os
import tarfile
import tempfile
import threading
import unittest
import zipfile
from unittest.mock import patch

from services import ffmpeg_manager
from services.ffmpeg_manager import FFmpegManager


class TestFFmpegManager(unittest.TestCase):
    def test_custom_path_is_preferred(self):
        with tempfile.NamedTemporaryFile(suffix="ffmpeg.exe", delete=False) as f:
            fake = f.name
        try:
            with patch.object(FFmpegManager, "_configured_path", return_value=fake), \
                 patch.object(FFmpegManager, "_version", return_value="ffmpeg version test"), \
                 patch.object(FFmpegManager, "_system_path", return_value=None), \
                 patch.object(FFmpegManager, "_auto_download_enabled", return_value=False):
                status = FFmpegManager.status()
            self.assertTrue(status["available"])
            self.assertEqual(status["source"], "custom")
            self.assertEqual(status["path"], fake)
            self.assertTrue(status["configured_valid"])
        finally:
            os.unlink(fake)

    def test_system_path_fallback(self):
        with patch.object(FFmpegManager, "_configured_path", return_value=""), \
             patch.object(FFmpegManager, "_system_path", return_value="/usr/bin/ffmpeg"), \
             patch.object(FFmpegManager, "_version", return_value="ffmpeg version test"), \
             patch.object(FFmpegManager, "_auto_download_enabled", return_value=False):
            status = FFmpegManager.status()
        self.assertTrue(status["available"])
        self.assertEqual(status["source"], "system")

    def test_extract_ffmpeg_from_zip(self):
        with tempfile.TemporaryDirectory() as d:
            archive = os.path.join(d, "ffmpeg.zip")
            target = os.path.join(d, "ffmpeg.exe")
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("ffmpeg-1/bin/readme.txt", "readme")
                zf.writestr("ffmpeg-1/bin/ffmpeg.exe", b"fake-binary")
            self.assertTrue(FFmpegManager._extract_binary(archive, target))
            with open(target, "rb") as f:
                self.assertEqual(f.read(), b"fake-binary")

    def test_extract_ffmpeg_from_tar_xz(self):
        with tempfile.TemporaryDirectory() as d:
            archive = os.path.join(d, "ffmpeg.tar.xz")
            target = os.path.join(d, "ffmpeg")
            data = b"fake-linux-binary"
            info = tarfile.TarInfo("ffmpeg/bin/ffmpeg")
            info.size = len(data)
            with tarfile.open(archive, "w:xz") as tf:
                tf.addfile(info, io.BytesIO(data))
            self.assertTrue(FFmpegManager._extract_binary(archive, target))
            with open(target, "rb") as f:
                self.assertEqual(f.read(), data)

    def test_download_url_by_platform(self):
        with patch.object(ffmpeg_manager.platform, "system", return_value="Windows"), \
             patch.object(ffmpeg_manager.platform, "machine", return_value="AMD64"):
            self.assertIn("gyan.dev", ffmpeg_manager._download_url()[0])
        with patch.object(ffmpeg_manager.platform, "system", return_value="Linux"), \
             patch.object(ffmpeg_manager.platform, "machine", return_value="aarch64"):
            self.assertIn("linuxarm64", ffmpeg_manager._download_url()[0])
        with patch.object(ffmpeg_manager.platform, "system", return_value="Darwin"), \
             patch.object(ffmpeg_manager.platform, "machine", return_value="arm64"):
            self.assertIsNone(ffmpeg_manager._download_url()[0])

    def test_download_and_install_from_local_server(self):
        with tempfile.TemporaryDirectory() as d:
            archive = os.path.join(d, "ffmpeg.zip")
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("ffmpeg/bin/ffmpeg.exe", b"downloaded-binary")

            class QuietHandler(http.server.SimpleHTTPRequestHandler):
                def log_message(self, *args):
                    pass

            handler = functools.partial(QuietHandler, directory=d)
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/ffmpeg.zip"
                target_dir = os.path.join(d, "data", "tools", "ffmpeg")
                with patch("utils.path_helper.resolve_data_path", return_value=target_dir):
                    target = FFmpegManager._download_and_install(url)
                with open(target, "rb") as f:
                    self.assertEqual(f.read(), b"downloaded-binary")
            finally:
                server.shutdown()
                server.server_close()

    def test_resolve_does_not_download_when_disabled(self):
        with patch.object(FFmpegManager, "_detect", return_value=(None, "", "")), \
             patch.object(FFmpegManager, "_auto_download_enabled", return_value=False), \
             patch.object(FFmpegManager, "start_install") as start:
            self.assertIsNone(FFmpegManager.resolve(auto=True))
            start.assert_not_called()

    def test_resolve_triggers_download_when_enabled(self):
        with patch.object(FFmpegManager, "_detect", return_value=(None, "", "")), \
             patch.object(FFmpegManager, "_auto_download_enabled", return_value=True), \
             patch.object(FFmpegManager, "start_install") as start:
            self.assertIsNone(FFmpegManager.resolve(auto=True))
            start.assert_called_once()
