"""媒体文件在线播放：浏览器原生 Range 流，以及不兼容格式的 HLS 转码缓存。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
from typing import Any

from utils.logger import logger

VIDEO_MIME: dict[str, str] = {
    ".mp4": "video/mp4",
    ".m4v": "video/mp4",
    ".webm": "video/webm",
    ".ogv": "video/ogg",
    ".ogg": "video/ogg",
    ".mov": "video/quicktime",
    ".mkv": "video/x-matroska",
    ".avi": "video/x-msvideo",
    ".wmv": "video/x-ms-wmv",
    ".flv": "video/x-flv",
    ".mpg": "video/mpeg",
    ".mpeg": "video/mpeg",
    ".m2ts": "video/mp2t",
    ".mts": "video/mp2t",
    ".ts": "video/mp2t",
    ".3gp": "video/3gpp",
    ".3g2": "video/3gpp2",
    ".vob": "video/dvd",
    ".rm": "application/vnd.rn-realmedia",
    ".rmvb": "application/vnd.rn-realmedia-vbr",
    ".swf": "application/x-shockwave-flash",
}

AUDIO_MIME: dict[str, str] = {
    ".mp3": "audio/mpeg",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".wav": "audio/wav",
    ".flac": "audio/flac",
    ".opus": "audio/ogg",
    ".oga": "audio/ogg",
    ".wma": "audio/x-ms-wma",
    ".m4r": "audio/mp4",
    ".ac3": "audio/ac3",
    ".dts": "audio/vnd.dts",
    ".mp2": "audio/mpeg",
    ".mmf": "application/x-smaf",
    ".wv": "audio/x-wavpack",
    ".amr": "audio/amr",
    ".aif": "audio/aiff",
    ".aiff": "audio/aiff",
    ".ape": "audio/x-ape",
}

MEDIA_MIME: dict[str, str] = {**VIDEO_MIME, **AUDIO_MIME}

# 浏览器通常能直接播放的容器；mkv/avi/wmv/flv 等交给 HLS 转码。
NATIVE_EXTS = {
    ".mp4", ".m4v", ".webm", ".ogv", ".ogg", ".mov",
    ".mp3", ".m4a", ".m4r", ".aac", ".wav", ".flac", ".opus", ".oga",
}

_HLS_NAME_RE = re.compile(r"^(index\.m3u8|seg_\d+\.ts)$")
_KEY_RE = re.compile(r"^[0-9a-f]{16}$")
_MAX_JOB_AGE = 7 * 24 * 3600


def media_mime(path: str) -> str | None:
    ext = os.path.splitext(path)[1].lower()
    return MEDIA_MIME.get(ext)


def is_media_path(path: str) -> bool:
    return media_mime(path) is not None


def parse_range(header: str, size: int) -> tuple[int, int] | None:
    """解析单段 bytes Range，返回包含两端的闭区间；非法返回 None。"""
    if not header or not header.startswith("bytes=") or size <= 0:
        return None
    value = header[6:].split(",", 1)[0].strip()
    if "-" not in value:
        return None
    left, right = value.split("-", 1)
    try:
        if left == "":
            length = int(right)
            if length <= 0:
                return None
            start = max(0, size - length)
            end = size - 1
        else:
            start = int(left)
            end = int(right) if right else size - 1
    except ValueError:
        return None
    if start < 0 or start >= size or end < start:
        return None
    return start, min(end, size - 1)


class MediaService:
    _lock = threading.Lock()
    _jobs: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _cache_root() -> str:
        from utils.path_helper import resolve_data_path
        root = resolve_data_path("media_cache")
        os.makedirs(root, exist_ok=True)
        return root

    @staticmethod
    def _key(abs_path: str) -> tuple[str, os.stat_result]:
        stat = os.stat(abs_path)
        raw = f"{os.path.abspath(abs_path)}|{stat.st_size}|{stat.st_mtime_ns}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16], stat

    @staticmethod
    def _ffmpeg() -> str | None:
        from services.ffmpeg_manager import FFmpegManager
        return FFmpegManager.resolve(auto=True)

    def info(self, abs_path: str) -> dict[str, Any]:
        if not os.path.isfile(abs_path):
            raise FileNotFoundError(abs_path)
        key, stat = self._key(abs_path)
        ext = os.path.splitext(abs_path)[1].lower()
        mime = MEDIA_MIME.get(ext) or "application/octet-stream"
        try:
            playlist = os.path.join(self._cache_root(), key, "index.m3u8")
            hls_ready = os.path.isfile(playlist)
        except Exception:
            hls_ready = False
        from services.ffmpeg_manager import FFmpegManager
        ffmpeg_path = FFmpegManager.resolve(auto=True)
        return {
            "key": key,
            "name": os.path.basename(abs_path),
            "size": stat.st_size,
            "mime": mime,
            "ext": ext,
            "native": ext in NATIVE_EXTS,
            "ffmpeg": ffmpeg_path is not None,
            "ffmpeg_status": FFmpegManager.status(),
            "hls_ready": hls_ready,
            "stream_url": "/api/files/media",
            "hls_url": f"/api/files/media/hls/{key}/index.m3u8" if hls_ready else "",
        }

    def start_hls(self, abs_path: str, force: bool = False) -> dict[str, Any]:
        key, _ = self._key(abs_path)
        root = self._cache_root()
        out_dir = os.path.join(root, key)
        playlist = os.path.join(out_dir, "index.m3u8")
        if os.path.isfile(playlist) and not force:
            return {"status": "ready", "key": key, "hls_url": f"/api/files/media/hls/{key}/index.m3u8"}

        ffmpeg = self._ffmpeg()
        if not ffmpeg:
            from services.ffmpeg_manager import FFmpegManager
            status = FFmpegManager.status()
            installing = status.get("install", {}).get("status") == "downloading"
            message = (
                "正在自动下载 ffmpeg，完成后请重新点击“转码播放”。"
                if installing else
                "未检测到 ffmpeg，无法转码该格式。可到 设置 → 媒体工具 中自动下载或指定 ffmpeg 路径。"
            )
            return {
                "status": "unavailable",
                "key": key,
                "code": "ffmpeg_missing",
                "error": message,
                "ffmpeg_status": status,
            }

        with self._lock:
            job = self._jobs.get(key)
            if job and job.get("status") == "processing" and time.time() - job.get("started", 0) < 3600:
                return {"status": "processing", "key": key}
            if sum(1 for j in self._jobs.values() if j.get("status") == "processing") >= 2:
                return {"status": "busy", "key": key, "error": "当前已有两个视频在转码，请稍后重试"}
            self._cleanup(root)
            os.makedirs(out_dir, exist_ok=True)
            meta = {
                "source": os.path.abspath(abs_path),
                "size": os.path.getsize(abs_path),
                "mtime": os.path.getmtime(abs_path),
            }
            with open(os.path.join(out_dir, "meta.json"), "w", encoding="utf-8") as f:
                json.dump(meta, f, ensure_ascii=False)
            self._jobs[key] = {"status": "processing", "started": time.time()}

        thread = threading.Thread(
            target=self._run_ffmpeg,
            args=(ffmpeg, abs_path, out_dir, playlist, key),
            daemon=True,
        )
        thread.start()
        return {"status": "processing", "key": key}

    def _run_ffmpeg(self, ffmpeg: str, abs_path: str, out_dir: str, playlist: str, key: str) -> None:
        cmd = [
            ffmpeg, "-hide_banner", "-loglevel", "error", "-y",
            "-i", abs_path,
            "-map", "0:v:0?", "-map", "0:a:0?",
            "-c:v", "libx264", "-preset", "veryfast", "-crf", "23",
            "-pix_fmt", "yuv420p", "-profile:v", "main", "-level", "4.1",
            "-vf", "scale='min(1280,iw)':-2",
            "-c:a", "aac", "-b:a", "128k", "-ac", "2",
            "-hls_time", "4", "-hls_playlist_type", "event",
            "-hls_flags", "independent_segments",
            "-hls_segment_filename", os.path.join(out_dir, "seg_%05d.ts"),
            playlist,
        ]
        try:
            result = subprocess.run(cmd, capture_output=True, timeout=3600)
            if result.returncode != 0:
                message = result.stderr.decode("utf-8", "ignore").strip()[-800:]
                logger.error(f"媒体转码失败 {abs_path}: {message}")
                shutil.rmtree(out_dir, ignore_errors=True)
                with self._lock:
                    self._jobs[key] = {"status": "error", "error": message or "ffmpeg 转码失败"}
                return
            with self._lock:
                self._jobs[key] = {"status": "ready", "finished": time.time()}
            logger.info(f"媒体转码完成: {abs_path}")
        except Exception as exc:
            logger.exception(f"媒体转码异常 {abs_path}")
            shutil.rmtree(out_dir, ignore_errors=True)
            with self._lock:
                self._jobs[key] = {"status": "error", "error": str(exc)}

    def hls_status(self, abs_path: str) -> dict[str, Any]:
        key, _ = self._key(abs_path)
        playlist = os.path.join(self._cache_root(), key, "index.m3u8")
        if os.path.isfile(playlist):
            return {"status": "ready", "key": key, "hls_url": f"/api/files/media/hls/{key}/index.m3u8"}
        with self._lock:
            job = self._jobs.get(key)
        if job:
            return {"status": job.get("status", "unknown"), "key": key, "error": job.get("error", "")}
        return {"status": "idle", "key": key}

    def hls_file(self, key: str, name: str) -> tuple[str, str] | None:
        if not _KEY_RE.match(key) or not _HLS_NAME_RE.match(name):
            return None
        path = os.path.join(self._cache_root(), key, name)
        if not os.path.isfile(path):
            return None
        ctype = "application/vnd.apple.mpegurl" if name.endswith(".m3u8") else "video/mp2t"
        return path, ctype

    def _cleanup(self, root: str) -> None:
        now = time.time()
        try:
            for name in os.listdir(root):
                path = os.path.join(root, name)
                if not os.path.isdir(path):
                    continue
                try:
                    if now - os.path.getmtime(path) > _MAX_JOB_AGE:
                        shutil.rmtree(path, ignore_errors=True)
                except OSError:
                    pass
        except OSError:
            pass
