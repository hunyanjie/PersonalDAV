"""加密自动备份（v4.0 增强）：生成数据库与配置备份，可选加密并上传到 WebDAV。"""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import sqlite3
import tempfile
import threading
import zipfile
from datetime import datetime, timedelta
from typing import Any

from config import SOFTWARE_VERSION
from database.db_manager import Database
from services.settings_service import SettingsService
from utils.logger import logger

_ENC_MAGIC = b"PDAVENC1"


def _derive_key(password: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def encrypt_file(src_path: str, dest_path: str, password: str) -> None:
    """使用密码派生密钥加密整个文件（PDAVENC1 + 盐 + Fernet 令牌）。"""
    from cryptography.fernet import Fernet
    salt = os.urandom(16)
    key = _derive_key(password, salt)
    with open(src_path, "rb") as handle:
        plain = handle.read()
    token = Fernet(key).encrypt(plain)
    with open(dest_path, "wb") as handle:
        handle.write(_ENC_MAGIC + salt + token)


def decrypt_file(src_path: str, dest_path: str, password: str) -> bool:
    from cryptography.fernet import Fernet, InvalidToken
    try:
        with open(src_path, "rb") as handle:
            blob = handle.read()
        if not blob.startswith(_ENC_MAGIC):
            return False
        salt = blob[len(_ENC_MAGIC):len(_ENC_MAGIC) + 16]
        token = blob[len(_ENC_MAGIC) + 16:]
        key = _derive_key(password, salt)
        plain = Fernet(key).decrypt(token)
        with open(dest_path, "wb") as handle:
            handle.write(plain)
        return True
    except (InvalidToken, OSError, ValueError):
        return False


class BackupService:
    _instance: "BackupService | None" = None
    _lock = threading.RLock()
    _thread: threading.Thread | None = None
    _stop_event: threading.Event | None = None

    def __new__(cls) -> "BackupService":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    @staticmethod
    def _settings() -> SettingsService:
        return SettingsService()

    @classmethod
    def backup_dir(cls) -> str:
        from utils.path_helper import resolve_data_path
        raw = (cls._settings().get_setting("backup_dir", "") or "").strip()
        path = resolve_data_path(raw) if raw else resolve_data_path("backups")
        os.makedirs(path, exist_ok=True)
        return path

    @classmethod
    def _copy_database(cls, dest_path: str) -> None:
        db_path = Database().db_path
        src = sqlite3.connect(db_path)
        dst = sqlite3.connect(dest_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()

    @classmethod
    def _build_archive(cls, zip_path: str) -> None:
        from utils.path_helper import resolve_data_path
        with tempfile.TemporaryDirectory(prefix="pdav-backup-") as tmp:
            db_copy = os.path.join(tmp, "dav_data.db")
            cls._copy_database(db_copy)
            # 去掉上次备份的元数据，避免元数据变化导致指纹每次都不同。
            conn = sqlite3.connect(db_copy)
            try:
                conn.execute("DELETE FROM settings WHERE key LIKE 'backup_last_%'")
                conn.commit()
            finally:
                conn.close()
            settings = {
                key: value for key, value in cls._settings().get_all_settings().items()
                if not key.startswith("backup_last_")
            }
            with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.write(db_copy, arcname="dav_data.db")
                import json
                zf.writestr(
                    "settings.json",
                    json.dumps(dict(settings), ensure_ascii=False, indent=2),
                )
                info = (
                    f"备份时间: {datetime.now().isoformat()}\n"
                    f"软件版本: {SOFTWARE_VERSION}\n"
                    "包含: 数据库、设置、日历事件附件\n"
                )
                zf.writestr("backup_info.txt", info)
                attachments = resolve_data_path("calendar_attachments")
                if os.path.isdir(attachments):
                    for directory, _dirs, files in os.walk(attachments):
                        for name in files:
                            full = os.path.join(directory, name)
                            rel = os.path.relpath(full, attachments)
                            zf.write(full, arcname=os.path.join("calendar_attachments", rel))

    @classmethod
    def _data_fingerprint(cls) -> str:
        """对业务数据和附件计算指纹（忽略备份自身的元数据设置）。"""
        from utils.path_helper import resolve_data_path
        digest = hashlib.sha256()
        conn = sqlite3.connect(Database().db_path)
        try:
            for line in conn.iterdump():
                if "INSERT INTO \"settings\"" in line and "backup_last_" in line:
                    continue
                digest.update(line.encode("utf-8", errors="ignore"))
                digest.update(b"\n")
        finally:
            conn.close()
        attachments = resolve_data_path("calendar_attachments")
        if os.path.isdir(attachments):
            for directory, _dirs, files in os.walk(attachments):
                for name in sorted(files):
                    full = os.path.join(directory, name)
                    try:
                        stat = os.stat(full)
                    except OSError:
                        continue
                    rel = os.path.relpath(full, attachments)
                    digest.update(f"{rel}:{stat.st_size}".encode("utf-8", errors="ignore"))
        return digest.hexdigest()

    @classmethod
    def restore(cls, file_or_name: str, password: str = "") -> dict[str, Any]:
        """从备份文件恢复数据库、设置和日历附件。仅允许备份目录中的文件。"""
        with cls._lock:
            ss = cls._settings()
            directory = os.path.abspath(cls.backup_dir())
            raw = str(file_or_name or "").strip()
            if not raw:
                raise ValueError("请指定备份文件名")
            candidate = os.path.abspath(raw if os.path.isabs(raw) else os.path.join(directory, raw))
            if candidate != directory and not candidate.startswith(directory + os.sep):
                raise ValueError("只能还原备份目录中的文件")
            if not os.path.isfile(candidate):
                raise FileNotFoundError("备份文件不存在")
            temp_zip = ""
            zip_path = candidate
            try:
                if candidate.endswith(".enc"):
                    pwd = password or (ss.get_setting("backup_password", "") or "")
                    if not pwd:
                        raise ValueError("该备份已加密，请输入备份密码")
                    import tempfile as _tempfile
                    fd, temp_zip = _tempfile.mkstemp(prefix=".pdav-restore-", suffix=".zip", dir=directory)
                    os.close(fd)
                    if not decrypt_file(candidate, temp_zip, pwd):
                        raise ValueError("备份密码错误或文件已损坏")
                    zip_path = temp_zip
                with zipfile.ZipFile(zip_path) as zf:
                    names = zf.namelist()
                    if "dav_data.db" not in names:
                        raise ValueError("备份文件中缺少数据库")
                    for name in names:
                        normalized = name.replace("\\", "/")
                        if normalized.startswith("/") or ".." in normalized.split("/"):
                            raise ValueError("备份文件路径不安全")
                with tempfile.TemporaryDirectory(prefix="pdav-restore-") as tmp:
                    with zipfile.ZipFile(zip_path) as zf:
                        zf.extractall(tmp)
                    src_db = os.path.join(tmp, "dav_data.db")
                    if not os.path.isfile(src_db):
                        raise ValueError("备份数据库为空")
                    from database.db_manager import Database
                    db = Database()
                    db_path = db.db_path
                    db.close()
                    try:
                        shutil.copy2(src_db, db_path)
                    finally:
                        db.reopen()
                    src_attachments = os.path.join(tmp, "calendar_attachments")
                    if os.path.isdir(src_attachments):
                        from utils.path_helper import resolve_data_path
                        dest_root = resolve_data_path("calendar_attachments")
                        os.makedirs(dest_root, exist_ok=True)
                        for dirpath, _dirs, files in os.walk(src_attachments):
                            rel_dir = os.path.relpath(dirpath, src_attachments)
                            for name in files:
                                src_file = os.path.join(dirpath, name)
                                dst_dir = dest_root if rel_dir == "." else os.path.join(dest_root, rel_dir)
                                os.makedirs(dst_dir, exist_ok=True)
                                shutil.copy2(src_file, os.path.join(dst_dir, name))
                    ss._cache.clear()
                    return {
                        "restored": True,
                        "file": os.path.basename(candidate),
                        "db_path": db_path,
                        "restored_at": datetime.now().isoformat(),
                    }
            finally:
                if temp_zip and os.path.exists(temp_zip):
                    try:
                        os.remove(temp_zip)
                    except OSError:
                        pass

    @classmethod
    def _ensure_ftp_dirs(cls, ftp, path: str) -> None:
        parts = [p for p in (path or "").replace("\\", "/").split("/") if p]
        for part in parts:
            try:
                ftp.cwd(part)
            except Exception:
                ftp.mkd(part)
                ftp.cwd(part)

    @classmethod
    def _upload_ftp(cls, file_path: str) -> str:
        import ftplib
        ss = cls._settings()
        host = (ss.get_setting("backup_ftp_host", "") or "").strip()
        if not host:
            raise RuntimeError("未配置 FTP 服务器地址")
        try:
            port = int(ss.get_setting("backup_ftp_port", "21") or "21")
        except ValueError:
            port = 21
        username = ss.get_setting("backup_ftp_username", "") or ""
        password = ss.get_setting("backup_ftp_password", "") or ""
        remote_path = (ss.get_setting("backup_ftp_path", "") or "").strip().strip("/")
        tls = str(ss.get_setting("backup_ftp_tls", "False")).lower() in ("1", "true", "yes", "on")
        ftp = ftplib.FTP_TLS() if tls else ftplib.FTP()
        try:
            ftp.connect(host, port, timeout=30)
            ftp.login(username, password)
            if tls:
                ftp.prot_p()
            if remote_path:
                cls._ensure_ftp_dirs(ftp, remote_path)
            with open(file_path, "rb") as handle:
                ftp.storbinary(f"STOR {os.path.basename(file_path)}", handle)
        finally:
            try:
                ftp.quit()
            except Exception:
                pass
        return f"ftp://{host}/{remote_path + '/' if remote_path else ''}{os.path.basename(file_path)}"

    @classmethod
    def _upload_sftp(cls, file_path: str) -> str:
        import paramiko
        ss = cls._settings()
        host = (ss.get_setting("backup_sftp_host", "") or "").strip()
        if not host:
            raise RuntimeError("未配置 SFTP 服务器地址")
        try:
            port = int(ss.get_setting("backup_sftp_port", "22") or "22")
        except ValueError:
            port = 22
        username = ss.get_setting("backup_sftp_username", "") or ""
        password = ss.get_setting("backup_sftp_password", "") or ""
        remote_path = (ss.get_setting("backup_sftp_path", "") or "").strip().strip("/")
        transport = paramiko.Transport((host, port))
        try:
            transport.connect(username=username, password=password)
            sftp = paramiko.SFTPClient.from_transport(transport)
            try:
                current = ""
                for part in [p for p in remote_path.split("/") if p]:
                    current = f"{current}/{part}" if current else part
                    try:
                        sftp.stat(current)
                    except IOError:
                        sftp.mkdir(current)
                target = f"/{remote_path}/{os.path.basename(file_path)}" if remote_path else f"/{os.path.basename(file_path)}"
                sftp.put(file_path, target)
            finally:
                sftp.close()
        finally:
            transport.close()
        return f"sftp://{host}/{remote_path + '/' if remote_path else ''}{os.path.basename(file_path)}"

    @classmethod
    def _upload_s3(cls, file_path: str) -> str:
        import boto3
        ss = cls._settings()
        bucket = (ss.get_setting("s3_bucket", "") or "").strip()
        if not bucket:
            raise RuntimeError("未配置 S3 存储桶（设置键 s3_bucket）")
        endpoint = (ss.get_setting("s3_endpoint", "") or "").strip() or None
        region = (ss.get_setting("s3_region", "") or "").strip() or None
        access_key = (ss.get_setting("s3_access_key", "") or "").strip() or None
        secret_key = (ss.get_setting("s3_secret_key", "") or "").strip() or None
        prefix = (ss.get_setting("backup_s3_prefix", "") or "").strip().strip("/")
        client = boto3.client(
            "s3", endpoint_url=endpoint, region_name=region,
            aws_access_key_id=access_key, aws_secret_access_key=secret_key,
        )
        key = f"{prefix}/{os.path.basename(file_path)}" if prefix else os.path.basename(file_path)
        client.upload_file(file_path, bucket, key)
        return f"s3://{bucket}/{key}"

    @classmethod
    def _upload_remote(cls, file_path: str) -> str:
        ss = cls._settings()
        remote_type = (ss.get_setting("backup_remote_type", "") or "").strip().lower()
        if not remote_type:
            remote_type = "webdav" if (ss.get_setting("backup_webdav_url", "") or "").strip() else ""
        if not remote_type or remote_type == "none":
            return ""
        if remote_type == "webdav":
            return cls._upload_webdav(file_path)
        if remote_type == "ftp":
            return cls._upload_ftp(file_path)
        if remote_type == "sftp":
            return cls._upload_sftp(file_path)
        if remote_type == "s3":
            return cls._upload_s3(file_path)
        raise RuntimeError(f"不支持的远程备份类型: {remote_type}")

    @classmethod
    def _upload_webdav(cls, file_path: str) -> str:
        import requests
        url = (cls._settings().get_setting("backup_webdav_url", "") or "").strip()
        if not url:
            return ""
        if not url.endswith("/"):
            url += "/"
        target = url + os.path.basename(file_path)
        username = cls._settings().get_setting("backup_webdav_username", "") or ""
        password = cls._settings().get_setting("backup_webdav_password", "") or ""
        auth = (username, password) if username or password else None
        with open(file_path, "rb") as handle:
            response = requests.put(target, data=handle, auth=auth, timeout=120)
        response.raise_for_status()
        return target

    @classmethod
    def _prune_local(cls, directory: str) -> None:
        try:
            keep = max(1, int(cls._settings().get_setting("backup_keep_count", "5") or "5"))
        except ValueError:
            keep = 5
        files = []
        for name in os.listdir(directory):
            if not name.startswith("personaldav_backup_"):
                continue
            full = os.path.join(directory, name)
            if os.path.isfile(full):
                files.append((os.path.getmtime(full), full))
        files.sort(reverse=True)
        for _mtime, full in files[keep:]:
            try:
                os.remove(full)
            except OSError:
                pass

    @classmethod
    def run_backup(cls, reason: str = "manual") -> dict[str, Any]:
        with cls._lock:
            ss = cls._settings()
            directory = cls.backup_dir()
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            password = ss.get_setting("backup_password", "") or ""
            ext = ".zip.enc" if password else ".zip"
            final_path = os.path.join(directory, f"personaldav_backup_{stamp}{ext}")
            fd, tmp_zip = tempfile.mkstemp(prefix=".pdav-backup-", suffix=".zip", dir=directory)
            os.close(fd)
            try:
                fingerprint = cls._data_fingerprint()
                last_fp = ss.get_setting("backup_last_fingerprint", "") or ""
                if reason == "scheduled" and fingerprint == last_fp and os.path.isfile(ss.get_setting("backup_last_file", "") or ""):
                    return {
                        "created": False, "skipped": True, "reason": "数据没有变化，跳过本次定时备份",
                        "last_run": ss.get_setting("backup_last_run", ""),
                    }
                cls._build_archive(tmp_zip)
                if password:
                    encrypt_file(tmp_zip, final_path, password)
                else:
                    shutil.move(tmp_zip, final_path)
                remote_url = ""
                remote_error = ""
                try:
                    remote_url = cls._upload_remote(final_path)
                    if remote_url:
                        ss.set_setting("backup_last_remote_status", "ok")
                    else:
                        ss.set_setting("backup_last_remote_status", "未配置远程目标")
                except Exception as exc:
                    remote_error = str(exc)
                    ss.set_setting("backup_last_remote_status", f"上传失败: {exc}")
                    logger.warning(f"备份远程上传失败: {exc}")
                cls._prune_local(directory)
                now = datetime.now().isoformat()
                ss.set_setting("backup_last_run", now)
                ss.set_setting("backup_last_file", final_path)
                ss.set_setting("backup_last_fingerprint", fingerprint)
                ss.set_setting("backup_last_status", "ok")
                ss.set_setting("backup_last_error", "")
                size = os.path.getsize(final_path) if os.path.isfile(final_path) else 0
                return {
                    "created": True,
                    "file": final_path,
                    "size": size,
                    "encrypted": bool(password),
                    "remote_url": remote_url,
                    "remote_error": remote_error,
                    "last_run": now,
                }
            except Exception as exc:
                logger.exception(f"备份失败: {exc}")
                ss.set_setting("backup_last_status", "error")
                ss.set_setting("backup_last_error", str(exc))
                return {"created": False, "error": str(exc)}
            finally:
                if os.path.exists(tmp_zip):
                    try:
                        os.remove(tmp_zip)
                    except OSError:
                        pass

    @classmethod
    def status(cls) -> dict[str, Any]:
        ss = cls._settings()
        directory = cls.backup_dir()
        files = []
        try:
            for name in os.listdir(directory):
                if name.startswith("personaldav_backup_"):
                    full = os.path.join(directory, name)
                    if os.path.isfile(full):
                        files.append({
                            "name": name,
                            "size": os.path.getsize(full),
                            "mtime": datetime.fromtimestamp(os.path.getmtime(full)).isoformat(),
                        })
        except OSError:
            pass
        files.sort(key=lambda item: item["mtime"], reverse=True)
        return {
            "enabled": str(ss.get_setting("backup_enabled", "False")).lower() in ("1", "true", "yes", "on"),
            "dir": directory,
            "interval_hours": ss.get_setting("backup_interval_hours", "24"),
            "keep_count": ss.get_setting("backup_keep_count", "5"),
            "encrypted": bool(ss.get_setting("backup_password", "")),
            "remote_type": ss.get_setting("backup_remote_type", "") or "",
            "last_run": ss.get_setting("backup_last_run", ""),
            "last_file": ss.get_setting("backup_last_file", ""),
            "last_status": ss.get_setting("backup_last_status", ""),
            "last_error": ss.get_setting("backup_last_error", ""),
            "remote_status": ss.get_setting("backup_last_remote_status", ""),
            "files": files[:20],
        }

    @classmethod
    def _due(cls) -> bool:
        ss = cls._settings()
        if str(ss.get_setting("backup_enabled", "False")).lower() not in ("1", "true", "yes", "on"):
            return False
        try:
            hours = max(1, float(ss.get_setting("backup_interval_hours", "24") or "24"))
        except ValueError:
            hours = 24
        last = ss.get_setting("backup_last_run", "") or ""
        if not last:
            return True
        try:
            last_dt = datetime.fromisoformat(last)
            return datetime.now() - last_dt >= timedelta(hours=hours)
        except ValueError:
            return True

    @classmethod
    def start_scheduler(cls) -> None:
        with cls._lock:
            if cls._thread is not None and cls._thread.is_alive():
                return
            cls._stop_event = threading.Event()
            stop_event = cls._stop_event

            def _loop():
                if stop_event.wait(5):
                    return
                while not stop_event.is_set():
                    try:
                        if cls._due():
                            cls.run_backup(reason="scheduled")
                    except Exception as exc:
                        logger.exception(f"定时备份异常: {exc}")
                    if stop_event.wait(60):
                        return

            cls._thread = threading.Thread(target=_loop, name="pdav-backup", daemon=True)
            cls._thread.start()

    @classmethod
    def stop_scheduler(cls) -> None:
        with cls._lock:
            if cls._stop_event is not None:
                cls._stop_event.set()
            cls._thread = None
            cls._stop_event = None
