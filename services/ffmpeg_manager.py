"""ffmpeg 检测、自定义路径与自动下载。

视频转码只依赖 ffmpeg 可执行文件。本模块负责：
- 优先使用设置里的 ``ffmpeg_path``；
- 其次使用系统 PATH 中的 ffmpeg；
- 用户可手动触发下载，或在设置里开启 ``ffmpeg_auto_download``。
下载的二进制放在数据目录的 ``tools/ffmpeg`` 下，避免污染系统目录。
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import zipfile
from typing import Any
from urllib.parse import urlparse

import httpx

from utils.logger import logger


_WINDOWS_URL = "https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip"
_LINUX_X64_URL = (
    "https://github.com/BtbN/FFmpeg-Builds/releases/latest/download/"
    "ffmpeg-master-latest-linux64-gpl.tar.xz"
)
_LINUX_ARM64_URL = (
    "https://github.com/BtbN/FFmpeg-Builds/releases/latest/download/"
    "ffmpeg-master-latest-linuxarm64-gpl.tar.xz"
)


def _is_true(value: Any) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _download_url() -> tuple[str | None, int]:
    """返回 (下载地址, 预估大小 MB)；不支持的平台返回 (None, 0)。"""
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "windows":
        return _WINDOWS_URL, 114
    if system == "linux":
        if machine in ("aarch64", "arm64"):
            return _LINUX_ARM64_URL, 152
        return _LINUX_X64_URL, 152
    return None, 0


def _guide_lines() -> list[str]:
    system = platform.system().lower()
    if system == "windows":
        return [
            "如果电脑已安装 ffmpeg，可点击“重新检测”，或填写 ffmpeg.exe 的完整路径。",
            "也可以使用 winget 安装：winget install Gyan.FFmpeg",
            "不方便安装时，可直接点击“自动下载”，程序会保存到数据目录。",
        ]
    if system == "linux":
        return [
            "大多数发行版可直接安装：sudo apt install ffmpeg 或 sudo dnf install ffmpeg。",
            "也可以填写系统里 ffmpeg 的完整路径，或点击“自动下载”静态版本。",
        ]
    if system == "darwin":
        return [
            "macOS 推荐使用 Homebrew：brew install ffmpeg。",
            "安装后点击“重新检测”，或填写 ffmpeg 的完整路径。",
        ]
    return ["请先安装 ffmpeg，并在下方填写可执行文件的完整路径。"]


class FFmpegManager:
    """单例式 ffmpeg 环境管理（无实例状态要求，全部使用类属性）。"""

    SETTING_PATH = "ffmpeg_path"
    SETTING_AUTO_DOWNLOAD = "ffmpeg_auto_download"

    _lock = threading.Lock()
    _install_state: dict[str, Any] = {
        "status": "idle",
        "progress": 0,
        "message": "",
        "error": "",
        "path": "",
        "started": 0.0,
        "finished": 0.0,
    }
    _install_thread: threading.Thread | None = None
    _version_cache: dict[str, tuple[str, float]] = {}

    # ── 检测 ────────────────────────────────────────────────

    @classmethod
    def _settings(cls):
        from services.settings_service import SettingsService
        return SettingsService()

    @classmethod
    def _configured_path(cls) -> str:
        try:
            return str(cls._settings().get_setting(cls.SETTING_PATH, "") or "").strip()
        except Exception:
            return ""

    @classmethod
    def _auto_download_enabled(cls) -> bool:
        try:
            return _is_true(cls._settings().get_setting(cls.SETTING_AUTO_DOWNLOAD, "False"))
        except Exception:
            return False

    @staticmethod
    def _candidate(value: str) -> str | None:
        """把用户填写的文件/目录规范化为一个候选文件路径。"""
        if not value:
            return None
        raw = value.strip().strip('"').strip("'")
        try:
            raw = os.path.expandvars(os.path.expanduser(raw))
        except Exception:
            pass
        if os.path.isdir(raw):
            for name in ("ffmpeg.exe", "ffmpeg"):
                p = os.path.join(raw, name)
                if os.path.isfile(p):
                    return p
            return None
        return raw if os.path.isfile(raw) else None

    @classmethod
    def _version(cls, path: str) -> str:
        """执行 ``ffmpeg -version``，返回首行；失败返回空字符串。"""
        try:
            stat = os.stat(path)
            key = f"{os.path.abspath(path)}|{stat.st_size}|{stat.st_mtime_ns}"
            cached = cls._version_cache.get(key)
            if cached and time.time() - cached[1] < 60:
                return cached[0]
            result = subprocess.run(
                [path, "-version"],
                capture_output=True,
                timeout=8,
                text=True,
                errors="ignore",
            )
            first = (result.stdout or result.stderr or "").splitlines()[0].strip()
            version = first if result.returncode == 0 and first.lower().startswith("ffmpeg version") else ""
            if version:
                cls._version_cache[key] = (version, time.time())
            return version
        except Exception:
            return ""

    @classmethod
    def _system_path(cls) -> str | None:
        found = shutil.which("ffmpeg")
        if found and cls._version(found):
            return found
        return None

    @classmethod
    def _detect(cls, override: str | None = None) -> tuple[str | None, str, str]:
        """返回 (可执行文件, 来源, 版本)。override 为用户当前输入、不写入设置。"""
        configured = cls._configured_path()
        for value, source in ((override, "custom"), (configured, "custom")):
            candidate = cls._candidate(value or "")
            if candidate:
                version = cls._version(candidate)
                if version:
                    return candidate, source, version
        system = cls._system_path()
        if system:
            return system, "system", cls._version(system)
        return None, "", ""

    # ── 状态 ────────────────────────────────────────────────

    @classmethod
    def status(cls, path_override: str | None = None) -> dict[str, Any]:
        configured = cls._configured_path()
        configured_candidate = cls._candidate(configured)
        configured_valid = bool(configured_candidate and cls._version(configured_candidate))
        path, source, version = cls._detect(path_override)
        url, size_mb = _download_url()
        with cls._lock:
            install = dict(cls._install_state)
        return {
            "available": bool(path),
            "path": path or "",
            "source": source,
            "version": version,
            "configured_path": configured,
            "configured_valid": configured_valid,
            "auto_download": cls._auto_download_enabled(),
            "download_supported": bool(url),
            "download_url": url or "",
            "download_size_mb": size_mb,
            "platform": platform.system() or "",
            "arch": platform.machine() or "",
            "install": install,
            "guide": _guide_lines(),
        }

    @classmethod
    def resolve(cls, auto: bool = True) -> str | None:
        """给转码调用方使用的解析入口；可选的自动下载只触发一次。"""
        path, _, _ = cls._detect()
        if path:
            return path
        if not auto or not cls._auto_download_enabled():
            return None
        with cls._lock:
            state = dict(cls._install_state)
        if state.get("status") == "error" and time.time() - float(state.get("finished", 0)) < 600:
            return None
        cls.start_install()
        return None

    # ── 自动下载 ────────────────────────────────────────────

    @classmethod
    def start_install(cls, force: bool = False) -> dict[str, Any]:
        path, _, _ = cls._detect()
        if path:
            with cls._lock:
                cls._install_state = {
                    "status": "ready", "progress": 100, "message": "ffmpeg 已就绪",
                    "error": "", "path": path, "started": time.time(), "finished": time.time(),
                }
            return dict(cls._install_state)

        url, _ = _download_url()
        if not url:
            return {
                "status": "unsupported",
                "progress": 0,
                "message": "当前平台不支持自动下载",
                "error": "当前平台不支持自动下载，请手动安装 ffmpeg 并在设置中填写路径。",
                "path": "",
                "started": 0.0,
                "finished": time.time(),
            }

        with cls._lock:
            if cls._install_thread and cls._install_thread.is_alive():
                return dict(cls._install_state)
            if not force and cls._install_state.get("status") == "downloading":
                return dict(cls._install_state)
            cls._install_state = {
                "status": "downloading",
                "progress": 0,
                "message": "正在连接下载服务器…",
                "error": "",
                "path": "",
                "started": time.time(),
                "finished": 0.0,
            }
            cls._install_thread = threading.Thread(
                target=cls._install_worker, args=(url,), daemon=True
            )
            cls._install_thread.start()
            return dict(cls._install_state)

    @classmethod
    def _set_state(cls, **changes: Any) -> None:
        with cls._lock:
            cls._install_state.update(changes)

    @classmethod
    def _install_worker(cls, url: str) -> None:
        try:
            target = cls._download_and_install(url)
            version = cls._version(target)
            if not version:
                raise RuntimeError("下载完成，但无法执行 ffmpeg")
            cls._set_state(
                status="ready", progress=100, message="下载完成，ffmpeg 已就绪",
                error="", path=target, finished=time.time(),
            )
            logger.info(f"ffmpeg 自动下载完成: {target} ({version})")
        except Exception as exc:
            logger.exception("ffmpeg 自动下载失败")
            cls._set_state(
                status="error", message="自动下载失败", error=str(exc),
                finished=time.time(),
            )

    @classmethod
    def _download_and_install(cls, url: str) -> str:
        from utils.path_helper import resolve_data_path

        tmp_dir = tempfile.mkdtemp(prefix="pdav_ffmpeg_")
        parsed = urlparse(url)
        suffix = ".zip" if parsed.path.lower().endswith(".zip") else ".tar.xz"
        archive = os.path.join(tmp_dir, "ffmpeg" + suffix)
        try:
            with httpx.Client(follow_redirects=True, timeout=httpx.Timeout(60.0, read=300.0)) as client:
                with client.stream("GET", url) as response:
                    response.raise_for_status()
                    total = int(response.headers.get("content-length") or 0)
                    done = 0
                    with open(archive, "wb") as fh:
                        for chunk in response.iter_bytes(256 * 1024):
                            if not chunk:
                                continue
                            fh.write(chunk)
                            done += len(chunk)
                            if total:
                                progress = min(95, int(done * 95 / total))
                                cls._set_state(progress=progress, message=f"正在下载 ffmpeg… {progress}%")
            cls._set_state(progress=96, message="正在解压 ffmpeg…")

            target_dir = resolve_data_path("tools/ffmpeg")
            os.makedirs(target_dir, exist_ok=True)
            target = os.path.join(target_dir, "ffmpeg.exe" if os.name == "nt" else "ffmpeg")
            extracted = cls._extract_binary(archive, target)
            if not extracted:
                raise RuntimeError("下载包中未找到 ffmpeg 可执行文件")
            try:
                os.chmod(target, 0o755)
            except OSError:
                pass
            return target
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    @staticmethod
    def _extract_binary(archive: str, target: str) -> bool:
        wanted = {"ffmpeg.exe", "ffmpeg"}
        if zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if os.path.basename(info.filename).lower() not in wanted:
                        continue
                    # 不把压缩包里的任意路径直接写到目标目录之外。
                    with zf.open(info) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    return True
            return False
        if tarfile.is_tarfile(archive):
            with tarfile.open(archive, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    if os.path.basename(member.name).lower() not in wanted:
                        continue
                    src = tf.extractfile(member)
                    if src is None:
                        continue
                    with src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    return True
        return False
