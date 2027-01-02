"""REST API — file management (multi-mount aware)."""

import asyncio
import base64
import io
import os
import shutil
import mimetypes
import re
import tarfile
import tempfile
import zipfile
import subprocess
from urllib.parse import quote
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query, Request, UploadFile, File, Form, Body
from fastapi.responses import FileResponse, RedirectResponse, Response, StreamingResponse
from .auth import get_current_token
from .config import DaemonConfig
from utils.http_helpers import content_disposition

_MAX_TEXT_BYTES = 5 * 1024 * 1024
_ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".7z", ".rar"}

_OFFICE_EXTS = {'.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.odt', '.ods', '.odp'}

files_router = APIRouter(tags=["文件管理"])


def _mount_svc():
    from services.file_mount_service import FileMountService
    return FileMountService()


def _vfs_svc():
    from services.vfs import get_vfs_manager
    return get_vfs_manager()


def _raise_vfs_http_error(exc: Exception):
    from services.vfs import VFSAccessDenied, VFSNotFound, VFSProviderError, VFSQuotaExceeded, VFSReadOnly
    if isinstance(exc, VFSNotFound):
        raise HTTPException(404, str(exc)) from exc
    if isinstance(exc, (VFSAccessDenied, VFSReadOnly)):
        raise HTTPException(403, str(exc)) from exc
    if isinstance(exc, VFSQuotaExceeded):
        raise HTTPException(413, str(exc)) from exc
    if isinstance(exc, VFSProviderError):
        raise HTTPException(502, str(exc)) from exc
    if isinstance(exc, ValueError):
        raise HTTPException(403, str(exc)) from exc
    raise HTTPException(500, str(exc)) from exc


def _resolve_read_abs(path: str, want_file: bool = False) -> str:
    """通过 VFS 获取可读本地路径（远程文件按需缓存到本地）。"""
    try:
        abs_path = _vfs_svc().materialize(path)
    except Exception as exc:
        _raise_vfs_http_error(exc)
    if want_file and not os.path.isfile(abs_path):
        raise HTTPException(404, "文件不存在")
    return abs_path


def _check_user_quota(abs_path: str, additional_bytes: int) -> None:
    from services.user_context import effective_owner_id
    user_id = effective_owner_id()
    if not user_id:
        return
    from services.user_service import UserService
    try:
        UserService().check_quota(user_id, additional_bytes, replacing=abs_path)
    except ValueError as exc:
        raise HTTPException(413, str(exc))


def _resolve_abs(path: str, want_file: bool = False) -> str:
    svc = _mount_svc()
    try:
        _, abs_path = svc.resolve(path)
    except ValueError as e:
        raise HTTPException(403, str(e))
    if want_file and not os.path.isfile(abs_path):
        raise HTTPException(404, "文件不存在")
    if not os.path.exists(abs_path):
        raise HTTPException(404, "路径不存在")
    return abs_path


def _decode_text_bytes(raw: bytes) -> tuple[str, str]:
    """尽量用常见编码解码文本，二进制返回 415。"""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16"), "utf-16"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8-sig"
    if b"\x00" in raw[:4096]:
        raise HTTPException(415, "该文件是二进制文件，不支持文本预览")
    for encoding in ("utf-8", "gb18030", "big5", "latin-1"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    raise HTTPException(415, "无法识别文本编码")


def _detect_line_ending(abs_path: str) -> str:
    """读取文件开头判断换行风格，避免保存时把 CRLF 文件改成 LF。"""
    try:
        with open(abs_path, "rb") as f:
            sample = f.read(16384)
    except OSError:
        return "LF"
    if b"\r\n" in sample:
        return "CRLF"
    if b"\r" in sample:
        return "CR"
    return "LF"


def _normalize_line_ending(content: str, line_ending: str) -> str:
    """把编辑器里统一成 \\n 的内容还原成原文件的换行风格。"""
    if line_ending == "CRLF":
        return re.sub(r"\r\n|\r|\n", "\r\n", content)
    if line_ending == "CR":
        return re.sub(r"\r\n|\r|\n", "\r", content)
    return re.sub(r"\r\n|\r", "\n", content)


def _read_text_file(abs_path: str, max_bytes: int = _MAX_TEXT_BYTES) -> dict:
    size = os.path.getsize(abs_path)
    if size > max_bytes:
        raise HTTPException(413, f"文本文件超过 {max_bytes // (1024 * 1024)} MB，暂不支持在线编辑")
    with open(abs_path, "rb") as f:
        raw = f.read(max_bytes + 1)
    content, encoding = _decode_text_bytes(raw)
    stat = os.stat(abs_path)
    return {
        "content": content,
        "encoding": encoding,
        "size": size,
        "mtime": stat.st_mtime,
        "line_ending": _detect_line_ending(abs_path),
    }


def _write_text_file(abs_path: str, content: str, encoding: str = "utf-8", line_ending: str | None = None,
                     api_path: str | None = None) -> None:
    if line_ending is None:
        line_ending = _detect_line_ending(abs_path) if os.path.exists(abs_path) else "LF"
    content = _normalize_line_ending(content, line_ending)
    try:
        data = content.encode(encoding)
    except UnicodeEncodeError:
        raise HTTPException(400, f"内容包含 {encoding} 无法表示的字符，未保存")
    _check_user_quota(abs_path, len(data))
    if api_path and os.path.isfile(abs_path):
        from services.file_version_service import FileVersionService
        FileVersionService().snapshot(abs_path, api_path, note="编辑前自动备份")
    if len(data) > _MAX_TEXT_BYTES:
        raise HTTPException(413, f"文本内容超过 {_MAX_TEXT_BYTES // (1024 * 1024)} MB，未保存")
    fd, tmp_path = tempfile.mkstemp(prefix=".pdav-edit-", dir=os.path.dirname(abs_path))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp_path, abs_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _zip_class():
    """优先使用 pyzipper，兼容 WinRAR/7-Zip 生成的 AES 加密 ZIP。"""
    try:
        import pyzipper
        return pyzipper.AESZipFile
    except ImportError:
        return zipfile.ZipFile


def _archive_format(abs_path: str) -> str:
    ext = os.path.splitext(abs_path)[1].lower()
    if ext == ".zip":
        return "zip"
    if ext in {".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz"}:
        return "tar"
    if ext == ".7z":
        return "7z"
    if ext == ".rar":
        return "rar"
    raise HTTPException(415, "暂不支持该压缩格式")


def _list_archive(abs_path: str, password: str = "") -> dict:
    fmt = _archive_format(abs_path)
    entries = []
    encrypted = False
    names_encrypted = False
    try:
        if fmt == "zip":
            with _zip_class()(abs_path) as zf:
                for info in zf.infolist():
                    is_dir = info.is_dir() or info.filename.endswith("/")
                    item_encrypted = bool(info.flag_bits & 0x1)
                    encrypted = encrypted or item_encrypted
                    entries.append({
                        "name": info.filename.replace("\\", "/"),
                        "size": 0 if is_dir else info.file_size,
                        "is_dir": is_dir,
                        "encrypted": item_encrypted,
                    })
        elif fmt == "tar":
            with tarfile.open(abs_path, "r:*") as tf:
                for info in tf.getmembers():
                    entries.append({
                        "name": info.name.replace("\\", "/"),
                        "size": 0 if info.isdir() else info.size,
                        "is_dir": info.isdir(),
                        "encrypted": False,
                    })
        elif fmt == "7z":
            try:
                import py7zr
            except ImportError:
                raise HTTPException(415, "预览 7z 需要安装 py7zr")
            try:
                with py7zr.SevenZipFile(abs_path, mode="r", password=password or None) as zf:
                    names_encrypted = False
                    infos = zf.list()
                    items = infos.items() if hasattr(infos, "items") else [(i.filename, i) for i in infos]
                    for name, info in items:
                        entries.append({
                            "name": name.replace("\\", "/"),
                            "size": 0 if info.is_directory else (info.uncompressed or 0),
                            "is_dir": bool(info.is_directory),
                            "encrypted": bool(getattr(info, "is_encrypted", False)),
                        })
                    encrypted = any(e["encrypted"] for e in entries)
            except Exception as e:
                message = str(e).lower()
                if "password" in message or "encrypted" in message:
                    if password:
                        raise HTTPException(423, "压缩文件需要密码，或密码错误")
                    return {
                        "entries": [],
                        "encrypted": True,
                        "names_encrypted": True,
                        "password_required": True,
                        "format": fmt,
                    }
                if password and isinstance(e, TypeError):
                    raise HTTPException(423, "压缩文件需要密码，或密码错误")
                raise
        elif fmt == "rar":
            try:
                import rarfile
            except ImportError:
                raise HTTPException(415, "预览 rar 需要安装 rarfile，并配置 unrar")
            try:
                rf = rarfile.RarFile(abs_path)
            except rarfile.PasswordRequired:
                return {
                    "entries": [],
                    "encrypted": True,
                    "names_encrypted": True,
                    "password_required": True,
                    "format": fmt,
                }
            with rf:
                encrypted = bool(rf.needs_password())
                for info in rf.infolist():
                    entries.append({
                        "name": info.filename.replace("\\", "/"),
                        "size": 0 if info.isdir() else info.file_size,
                        "is_dir": info.isdir(),
                        "encrypted": encrypted,
                    })
    except HTTPException:
        raise
    except (zipfile.BadZipFile, tarfile.TarError, NotImplementedError) as e:
        raise HTTPException(415, f"无法读取压缩文件: {e}")
    return {
        "entries": entries,
        "encrypted": encrypted,
        "names_encrypted": names_encrypted,
        "password_required": encrypted,
        "format": fmt,
    }


def _read_archive_entry(abs_path: str, entry: str, password: str = "") -> tuple[bytes, str]:
    fmt = _archive_format(abs_path)
    if fmt == "zip":
        pwd = password.encode() if password else None
        try:
            with _zip_class()(abs_path) as zf:
                info = None
                for candidate in zf.infolist():
                    if candidate.filename == entry or candidate.filename.replace("\\", "/") == entry:
                        info = candidate
                        break
                if info is None:
                    raise HTTPException(404, "压缩包内不存在该文件")
                if info.is_dir():
                    return b"", "inode/directory"
                return zf.read(info, pwd=pwd), mimetypes.guess_type(entry)[0] or "application/octet-stream"
        except HTTPException:
            raise
        except NotImplementedError:
            raise HTTPException(415, "该压缩包使用了暂不支持的压缩或加密方式")
        except RuntimeError:
            raise HTTPException(423, "压缩文件需要密码，或密码错误")
    if fmt == "tar":
        with tarfile.open(abs_path, "r:*") as tf:
            member = tf.getmember(entry)
            if member.isdir():
                return b"", "inode/directory"
            f = tf.extractfile(member)
            return (f.read() if f else b""), mimetypes.guess_type(entry)[0] or "application/octet-stream"
    if fmt in ("7z", "rar"):
        tmp_dir = tempfile.mkdtemp(prefix="pdav-archive-")
        try:
            if fmt == "7z":
                import py7zr
                try:
                    with py7zr.SevenZipFile(abs_path, mode="r", password=password or None) as zf:
                        zf.extract(path=tmp_dir, targets=[entry])
                except Exception as e:
                    message = str(e).lower()
                    if "password" in message or "encrypted" in message:
                        raise HTTPException(423, "压缩文件需要密码，或密码错误")
                    if password and isinstance(e, TypeError):
                        raise HTTPException(423, "压缩文件需要密码，或密码错误")
                    if isinstance(e, NotImplementedError):
                        raise HTTPException(415, "该压缩包使用了暂不支持的压缩方式")
                    raise
            else:
                import rarfile
                with rarfile.RarFile(abs_path) as rf:
                    try:
                        rf.extract(entry, tmp_dir, pwd=password or None)
                    except (RuntimeError, rarfile.PasswordRequired, rarfile.RarWrongPassword):
                        raise HTTPException(423, "压缩文件需要密码，或密码错误")
            target = os.path.join(tmp_dir, entry)
            if not os.path.isfile(target):
                raise HTTPException(404, "压缩包内不存在该文件")
            with open(target, "rb") as f:
                return f.read(), mimetypes.guess_type(entry)[0] or "application/octet-stream"
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
    raise HTTPException(415, "暂不支持该压缩格式")


# ── Mount management API ──

@files_router.get("/files/mounts", summary="列出所有挂载点")
async def list_mounts(token: str = Depends(get_current_token)):
    from services.file_mount_service import FileMountService
    return await asyncio.to_thread(FileMountService().get_mounts)


@files_router.post("/files/mounts", summary="添加挂载点")
async def add_mount(
    body: dict,
    token: str = Depends(get_current_token),
):
    from services.file_mount_service import FileMountService
    svc = FileMountService()
    try:
        entry = await asyncio.to_thread(
            svc.add_mount, body["name"], body["path"], body.get("quota_mb")
        )
        return entry
    except ValueError as e:
        raise HTTPException(400, str(e))


@files_router.put("/files/mounts/{name}", summary="更新挂载点")
async def update_mount(
    name: str,
    body: dict,
    token: str = Depends(get_current_token),
):
    from services.file_mount_service import FileMountService
    svc = FileMountService()
    try:
        if "quota_mb" in body:
            entry = await asyncio.to_thread(
                svc.update_mount,
                name,
                body.get("name", name),
                body.get("path", ""),
                body.get("quota_mb"),
            )
        else:
            entry = await asyncio.to_thread(
                svc.update_mount, name, body.get("name", name), body.get("path", "")
            )
        return entry
    except ValueError as e:
        raise HTTPException(400, str(e))


@files_router.delete("/files/mounts/{name}", summary="删除挂载点")
async def delete_mount(
    name: str,
    token: str = Depends(get_current_token),
):
    from services.file_mount_service import FileMountService
    ok = await asyncio.to_thread(FileMountService().remove_mount, name)
    if ok:
        return {"deleted": True}
    raise HTTPException(404, f"Mount '{name}' not found")


@files_router.get("/files", summary="列出目录内容")
async def list_files(
    path: str = Query("/", description="目录路径"),
    token: str = Depends(get_current_token),
):
    from .daemon import logger
    try:
        items = await asyncio.to_thread(_vfs_svc().list, path or "/")
    except Exception as exc:
        _raise_vfs_http_error(exc)
    if logger:
        logger.debug(f"Root entries: {len(items)} items")
    return items


def _media_service():
    from services.media_service import MediaService
    return MediaService()


def _resolve_media(path: str) -> str:
    from services.media_service import is_media_path
    abs_path = _resolve_read_abs(path, want_file=True)
    if not is_media_path(abs_path):
        raise HTTPException(415, "该文件不是可播放的媒体格式")
    return abs_path


@files_router.get("/files/media/ffmpeg", summary="检测 ffmpeg 环境")
async def ffmpeg_status(
    path: str | None = Query(None, description="临时检测的用户路径，不写入设置"),
    token: str = Depends(get_current_token),
):
    from services.ffmpeg_manager import FFmpegManager
    return await asyncio.to_thread(FFmpegManager.status, path)


@files_router.post("/files/media/ffmpeg/install", summary="自动下载 ffmpeg")
async def ffmpeg_install(
    token: str = Depends(get_current_token),
):
    from services.ffmpeg_manager import FFmpegManager
    return await asyncio.to_thread(FFmpegManager.start_install)


@files_router.get("/files/media/info", summary="媒体播放信息")
async def media_info(
    path: str = Query(..., description="文件路径"),
    token: str = Depends(get_current_token),
):
    abs_path = await asyncio.to_thread(_resolve_media, path)
    return await asyncio.to_thread(_media_service().info, abs_path)


@files_router.post("/files/media/hls", summary="开始 HLS 转码")
async def media_hls_start(
    body: dict,
    token: str = Depends(get_current_token),
):
    path = str(body.get("path") or "")
    if not path:
        raise HTTPException(400, "缺少 path")
    abs_path = await asyncio.to_thread(_resolve_media, path)
    return await asyncio.to_thread(_media_service().start_hls, abs_path, bool(body.get("force")))


@files_router.get("/files/media/hls/status", summary="查询 HLS 转码状态")
async def media_hls_status(
    path: str = Query(..., description="文件路径"),
    token: str = Depends(get_current_token),
):
    abs_path = await asyncio.to_thread(_resolve_media, path)
    return await asyncio.to_thread(_media_service().hls_status, abs_path)


@files_router.get("/files/media/hls/{key}/{name}", summary="HLS 播放列表与分片")
async def media_hls_file(
    key: str,
    name: str,
    token: str = Depends(get_current_token),
):
    item = await asyncio.to_thread(_media_service().hls_file, key, name)
    if item is None:
        raise HTTPException(404, "HLS 文件不存在")
    file_path, ctype = item
    if name.endswith(".m3u8") and token and token != "bypass":
        # Safari 原生 HLS 不会为分片补 Authorization，把短令牌写进分片地址。
        def _rewrite():
            with open(file_path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
            out = []
            for line in lines:
                if line and not line.startswith("#"):
                    line = f"{line}?token={quote(token)}"
                out.append(line)
            return "\n".join(out) + "\n"
        content = await asyncio.to_thread(_rewrite)
        return Response(
            content,
            media_type=ctype,
            headers={"Cache-Control": "private, no-cache"},
        )
    return FileResponse(
        file_path,
        media_type=ctype,
        headers={"Cache-Control": "private, max-age=60"},
    )


@files_router.get("/files/media", summary="媒体文件字节流（支持 Range）")
async def media_stream(
    path: str = Query(..., description="文件路径"),
    request: Request = None,
    token: str = Depends(get_current_token),
):
    from services.media_service import media_mime, parse_range

    abs_path = await asyncio.to_thread(_resolve_media, path)
    size = os.path.getsize(abs_path)
    mime = media_mime(abs_path) or "application/octet-stream"
    range_header = request.headers.get("range", "") if request else ""
    selected = parse_range(range_header, size) if range_header else None
    if range_header and selected is None:
        return Response(
            status_code=416,
            headers={"Content-Range": f"bytes */{size}", "Accept-Ranges": "bytes"},
        )

    start, end = selected if selected else (0, size - 1)
    length = max(0, end - start + 1)
    status = 206 if selected else 200
    headers = {
        "Accept-Ranges": "bytes",
        "Content-Length": str(length),
        "Cache-Control": "private, max-age=0",
        "Content-Disposition": content_disposition(os.path.basename(abs_path), "inline"),
    }
    if selected:
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"

    def _iter():
        with open(abs_path, "rb") as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(64 * 1024, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk

    return StreamingResponse(_iter(), status_code=status, media_type=mime, headers=headers)


@files_router.head("/files/media", summary="媒体文件元信息")
async def media_head(
    path: str = Query(..., description="文件路径"),
    token: str = Depends(get_current_token),
):
    from services.media_service import media_mime

    abs_path = await asyncio.to_thread(_resolve_media, path)
    size = os.path.getsize(abs_path)
    return Response(
        headers={
            "Accept-Ranges": "bytes",
            "Content-Length": str(size),
            "Content-Type": media_mime(abs_path) or "application/octet-stream",
        },
    )


@files_router.get("/files/download", summary="下载文件")
async def download_file(
    path: str = Query(..., description="文件路径"),
    token: str = Depends(get_current_token),
):
    def _resolve():
        return _resolve_read_abs(path, want_file=True)
    abs_path = await asyncio.to_thread(_resolve)
    from fastapi.responses import FileResponse
    filename = os.path.basename(path.rstrip("/")) or os.path.basename(abs_path)
    return FileResponse(abs_path, headers={"Content-Disposition": content_disposition(filename)}, media_type=mimetypes.guess_type(abs_path)[0])


# MIME fallback for extensions mimetypes may miss on Windows
_MIME_OVERRIDES = {
    '.md': 'text/markdown',
    '.yaml': 'text/yaml',
    '.yml': 'text/yaml',
    '.csv': 'text/csv',
    '.log': 'text/plain',
    '.json': 'application/json',
    '.xml': 'application/xml',
    '.svg': 'image/svg+xml',
    '.txt': 'text/plain',
    '.bmp': 'image/bmp',
    '.webp': 'image/webp',
    '.avif': 'image/avif',
    '.mobileconfig': 'text/plain',
    '.plist': 'text/plain',
}


def _convert_preview_image(abs_path: str) -> Response:
    """把浏览器不能直接显示的 TIFF/TGA 预览转成 PNG。"""
    from PIL import Image

    with Image.open(abs_path) as image:
        image.seek(0)
        if image.mode not in ("RGB", "RGBA"):
            image = image.convert("RGBA")
        buffer = io.BytesIO()
        image.save(buffer, format="PNG")
    return Response(
        content=buffer.getvalue(),
        media_type="image/png",
        headers={"Cache-Control": "private, max-age=60"},
    )


@files_router.get("/files/preview", summary="预览文件内容")
async def preview_file(
    path: str = Query(..., description="文件路径"),
    request: Request = None,
):
    def _preview():
        from services.settings_service import SettingsService as _SS
        abs_path = _resolve_read_abs(path, want_file=True)
        return (abs_path, _SS().get_setting("office_preview_mode", "off"))

    abs_path, office_mode = await asyncio.to_thread(_preview)
    ext = os.path.splitext(abs_path)[1].lower()
    if ext in {".tif", ".tiff", ".tga"}:
        return await asyncio.to_thread(_convert_preview_image, abs_path)
    ctype = mimetypes.guess_type(abs_path)[0] or _MIME_OVERRIDES.get(ext)
    if ctype and ctype.startswith(("text/", "image/", "application/pdf")):
        return FileResponse(abs_path, media_type=ctype)

    # Office document preview
    if ext in _OFFICE_EXTS:
        if office_mode == "libreoffice":
            if not shutil.which("soffice"):
                raise HTTPException(415, "需要 LibreOffice: soffice 未安装")
            pdf_path = await asyncio.to_thread(_convert_office_to_pdf, abs_path)
            if not pdf_path:
                raise HTTPException(500, "文档转换失败")
            return FileResponse(pdf_path, media_type="application/pdf",
                                filename=os.path.basename(abs_path).rsplit('.', 1)[0] + '.pdf')

        elif office_mode == "onlyoffice":
            from services.settings_service import SettingsService
            onlyoffice_host = await asyncio.to_thread(SettingsService().get_setting, "onlyoffice_host", "")
            if not onlyoffice_host:
                raise HTTPException(415, "未配置 ONLYOFFICE 服务器地址")
            file_url = _build_public_url(request, path)
            return RedirectResponse(
                f"{onlyoffice_host.rstrip('/')}/documentserver/doceditor?"
                f"filePath={quote(file_url)}&editorType=view"
            )

        elif office_mode == "ms_online":
            file_url = _build_public_url(request, path)
            return RedirectResponse(
                f"https://view.officeapps.live.com/op/view.aspx?src={quote(file_url)}"
            )

    raise HTTPException(415, "不支持预览该文件类型")


@files_router.get("/files/text", summary="读取文本文件")
async def read_text_file(
    path: str = Query(..., description="文件路径"),
    token: str = Depends(get_current_token),
):
    def _read():
        abs_path = _resolve_read_abs(path, want_file=True)
        payload = _read_text_file(abs_path)
        payload["path"] = path
        return payload
    return await asyncio.to_thread(_read)


@files_router.put("/files/text", summary="保存文本文件")
async def save_text_file(
    body: dict,
    token: str = Depends(get_current_token),
):
    path = str(body.get("path") or "")
    content = body.get("content")
    if not path or content is None:
        raise HTTPException(400, "缺少 path 或 content")
    encoding = str(body.get("encoding") or "utf-8")
    expected_mtime = body.get("expected_mtime")

    def _save():
        abs_path = _resolve_abs(path, want_file=True)
        if expected_mtime is not None:
            actual = os.stat(abs_path).st_mtime
            try:
                if abs(float(expected_mtime) - actual) > 0.001:
                    raise HTTPException(409, "文件已被其他程序修改，请重新打开后再保存")
            except (TypeError, ValueError):
                pass
        try:
            "".encode(encoding)
        except LookupError:
            raise HTTPException(400, f"不支持的编码: {encoding}")
        _write_text_file(abs_path, str(content), encoding, api_path=path)
        stat = os.stat(abs_path)
        return {"path": path, "saved": True, "size": stat.st_size, "mtime": stat.st_mtime}
    return await asyncio.to_thread(_save)


@files_router.get("/files/versions", summary="列出文件历史版本")
async def list_file_versions(
    path: str = Query(..., description="文件路径"),
    token: str = Depends(get_current_token),
):
    from services.file_version_service import FileVersionService
    return {"versions": FileVersionService().list_versions(path)}


@files_router.get("/files/versions/{version_id}/download", summary="下载文件历史版本")
async def download_file_version(
    version_id: str,
    token: str = Depends(get_current_token),
):
    from fastapi.responses import Response
    from services.file_version_service import FileVersionService
    from utils.http_helpers import content_disposition
    svc = FileVersionService()
    version = svc.get_version(version_id)
    if not version:
        raise HTTPException(404, "历史版本不存在")
    data = svc.read_bytes(version_id)
    if data is None:
        raise HTTPException(404, "历史版本内容不存在")
    filename = os.path.basename(version["path"].rstrip("/")) or "version"
    return Response(content=data, media_type="application/octet-stream",
                    headers={"Content-Disposition": content_disposition(filename, "attachment")})


@files_router.post("/files/versions/{version_id}/restore", summary="还原文件历史版本")
async def restore_file_version(
    version_id: str,
    body: dict | None = Body(default=None),
    token: str = Depends(get_current_token),
):
    from services.file_version_service import FileVersionService
    svc = FileVersionService()
    version = svc.get_version(version_id)
    if not version:
        raise HTTPException(404, "历史版本不存在")
    target_path = str((body or {}).get("path") or version["path"])
    def _restore():
        try:
            _, abs_path = _mount_svc().resolve(target_path)
        except ValueError as exc:
            raise HTTPException(403, str(exc))
        data = svc.read_bytes(version_id)
        if data is None:
            raise HTTPException(404, "历史版本内容不存在")
        _check_user_quota(abs_path, len(data))
        if not svc.restore(version_id, abs_path, target_path):
            raise HTTPException(404, "还原失败")
        return {"restored": True, "path": target_path, "version": version_id}
    return await asyncio.to_thread(_restore)


@files_router.delete("/files/versions/{version_id}", summary="删除文件历史版本")
async def delete_file_version(
    version_id: str,
    token: str = Depends(get_current_token),
):
    from services.file_version_service import FileVersionService
    if not FileVersionService().delete(version_id):
        raise HTTPException(404, "历史版本不存在")
    return {"deleted": True}


@files_router.post("/files/archive/list", summary="列出压缩包内容")
async def archive_list(
    body: dict,
    token: str = Depends(get_current_token),
):
    path = str(body.get("path") or "")
    password = str(body.get("password") or "")
    if not path:
        raise HTTPException(400, "缺少 path")
    def _list():
        return _list_archive(_resolve_read_abs(path, want_file=True), password)
    return await asyncio.to_thread(_list)


@files_router.post("/files/archive/preview", summary="预览压缩包内文件")
async def archive_preview(
    body: dict,
    token: str = Depends(get_current_token),
):
    path = str(body.get("path") or "")
    entry = str(body.get("entry") or "")
    password = str(body.get("password") or "")
    if not path or not entry:
        raise HTTPException(400, "缺少 path 或 entry")
    def _preview():
        raw, ctype = _read_archive_entry(_resolve_read_abs(path, want_file=True), entry, password)
        if len(raw) > 10 * 1024 * 1024:
            raise HTTPException(413, "压缩包内文件超过 10 MB，请先解压")
        if ctype.startswith("text/") or entry.lower().endswith(
            (".txt", ".md", ".py", ".java", ".js", ".ts", ".json", ".xml", ".csv", ".log", ".yaml", ".yml", ".sql", ".html", ".css", ".ini", ".conf")
        ):
            content, encoding = _decode_text_bytes(raw)
            return {"is_text": True, "content": content, "encoding": encoding, "content_type": ctype, "size": len(raw)}
        # 没有扩展名的 LICENSE / README 等文件，在确认不是二进制后按文本预览。
        if ctype == "application/octet-stream" and "." not in os.path.basename(entry):
            try:
                content, encoding = _decode_text_bytes(raw)
                return {"is_text": True, "content": content, "encoding": encoding, "content_type": ctype, "size": len(raw)}
            except HTTPException:
                pass
        if ctype.startswith("image/"):
            return {
                "is_text": False,
                "content_type": ctype,
                "size": len(raw),
                "data_url": f"data:{ctype};base64," + base64.b64encode(raw).decode("ascii"),
            }
        return {"is_text": False, "content_type": ctype, "size": len(raw)}
    return await asyncio.to_thread(_preview)


@files_router.post("/files/archive/extract", summary="从压缩包提取单个文件")
async def archive_extract(
    body: dict,
    token: str = Depends(get_current_token),
):
    path = str(body.get("path") or "")
    entry = str(body.get("entry") or "")
    password = str(body.get("password") or "")
    target_dir = str(body.get("target_dir") or "")
    overwrite = bool(body.get("overwrite", False))
    if not path or not entry:
        raise HTTPException(400, "缺少 path 或 entry")
    def _extract():
        archive_abs = _resolve_read_abs(path, want_file=True)
        if target_dir:
            target_abs = _resolve_read_abs(target_dir)
        else:
            target_abs = os.path.dirname(archive_abs)
        if not os.path.isdir(target_abs):
            raise HTTPException(400, "目标目录不存在")
        raw, _ = _read_archive_entry(archive_abs, entry, password)
        name = os.path.basename(entry.replace("\\", "/").rstrip("/")) or "file"
        dest = os.path.join(target_abs, name)
        if os.path.exists(dest) and not overwrite:
            base, ext = os.path.splitext(name)
            counter = 1
            while os.path.exists(os.path.join(target_abs, f"{base}({counter}){ext}")):
                counter += 1
            dest = os.path.join(target_abs, f"{base}({counter}){ext}")
        _check_user_quota(dest, len(raw))
        with open(dest, "wb") as f:
            f.write(raw)
        return {"path": dest, "name": os.path.basename(dest), "size": len(raw)}
    return await asyncio.to_thread(_extract)


_CARD_EXTS = {".vcf", ".vcs", ".ics", ".ical"}


@files_router.get("/files/card", summary="把联系人/日历文件解析为卡片")
async def read_card(
    path: str = Query(..., description="文件路径"),
    token: str = Depends(get_current_token),
):
    def _read():
        abs_path = _resolve_read_abs(path, want_file=True)
        ext = os.path.splitext(abs_path)[1].lower()
        if ext not in _CARD_EXTS:
            raise HTTPException(415, "不是联系人/日历文件")
        raw = _read_text_file(abs_path)["content"]
        if ext in {".vcf", ".vcs"}:
            from .api import _vcard_to_contact_out
            item = _vcard_to_contact_out(raw)
            if not item:
                raise HTTPException(422, "无法解析联系人文件，可能缺少 UID")
            return {"kind": "contact", "data": item.model_dump(), "raw": raw}
        from .api import _ical_to_event_out
        item = _ical_to_event_out(raw)
        if not item:
            raise HTTPException(422, "无法解析日历文件，可能缺少 UID")
        return {"kind": "event", "data": item.model_dump(), "raw": raw}
    return await asyncio.to_thread(_read)


@files_router.put("/files/card", summary="保存联系人/日历卡片")
async def save_card(
    body: dict,
    token: str = Depends(get_current_token),
):
    path = str(body.get("path") or "")
    kind = str(body.get("kind") or "")
    data = body.get("data") or {}
    if not path or kind not in {"contact", "event"}:
        raise HTTPException(400, "缺少 path 或 kind")
    def _save():
        abs_path = _resolve_abs(path, want_file=True)
        from .api import _vcard_to_contact_out, _ical_to_event_out, _contact_fields_to_vcard, _event_fields_to_ical
        from .models import ContactCreate, EventCreate
        raw_old = _read_text_file(abs_path)["content"]
        if kind == "contact":
            old = _vcard_to_contact_out(raw_old)
            uid = str(body.get("uid") or (old.uid if old else "") or "")
            fields = ContactCreate(**{k: v for k, v in data.items() if k in ContactCreate.model_fields})
            raw = _contact_fields_to_vcard(fields, uid=uid)
        else:
            old = _ical_to_event_out(raw_old)
            uid = str(body.get("uid") or (old.uid if old else "") or "")
            fields = EventCreate(**{k: v for k, v in data.items() if k in EventCreate.model_fields})
            raw = _event_fields_to_ical(fields, uid=uid)
        _write_text_file(abs_path, raw, "utf-8", api_path=path)
        return {"kind": kind, "raw": raw, "saved": True}
    return await asyncio.to_thread(_save)


def _convert_office_to_pdf(src_path: str) -> str | None:
    """Convert Office document to PDF using LibreOffice headless."""
    out_dir = tempfile.mkdtemp(prefix="personaldav_office_")
    try:
        result = subprocess.run(
            ["soffice", "--headless", "--convert-to", "pdf",
             "--outdir", out_dir, src_path],
            capture_output=True, text=True, timeout=60
        )
        if result.returncode != 0:
            shutil.rmtree(out_dir, ignore_errors=True)
            return None
        # Find generated PDF
        base = os.path.splitext(os.path.basename(src_path))[0]
        pdf_path = os.path.join(out_dir, base + ".pdf")
        if os.path.isfile(pdf_path):
            return pdf_path
        shutil.rmtree(out_dir, ignore_errors=True)
        return None
    except subprocess.TimeoutExpired:
        shutil.rmtree(out_dir, ignore_errors=True)
        return None


def _build_public_url(request: Request, path: str) -> str:
    """Build a public URL for the file, used by Office Online / ONLYOFFICE."""
    scheme = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host", request.headers.get("host", "localhost:8000"))
    return f"{scheme}://{host}/api/files/download?path={quote(path)}"


@files_router.post("/files/upload", summary="上传文件")
async def upload_file(
    file: UploadFile = File(...),
    path: str = Form("/", description="目标目录"),
    overwrite: bool = Form(False, description="存在时是否覆盖"),
    token: str = Depends(get_current_token),
):
    content = await file.read()

    def _upload():
        from services.vfs import VFSNotFound
        from services.vfs.base import join_virtual, normalize_vfs_path
        vfs = _vfs_svc()
        dir_path = normalize_vfs_path(path)
        filename = os.path.basename(file.filename or "upload.bin")
        try:
            dir_stat = vfs.stat(dir_path)
            if not dir_stat.get("is_dir"):
                raise HTTPException(400, "目标不是目录")
            dest_path = join_virtual(dir_path, filename)
            existing = False
            try:
                vfs.stat(dest_path)
                existing = True
            except VFSNotFound:
                existing = False
            if existing and not overwrite:
                base, ext = os.path.splitext(filename)
                counter = 1
                while True:
                    candidate = join_virtual(dir_path, f"{base}({counter}){ext}")
                    try:
                        vfs.stat(candidate)
                        counter += 1
                        continue
                    except VFSNotFound:
                        dest_path = candidate
                        break
            vfs.write_bytes(dest_path, content)
        except HTTPException:
            raise
        except Exception as e:
            _raise_vfs_http_error(e)
        return {"path": dest_path, "size": len(content)}

    return await asyncio.to_thread(_upload)


@files_router.post("/files/mkdir", summary="创建目录")
async def mkdir(
    path: str = Query(..., description="目录路径"),
    token: str = Depends(get_current_token),
):
    def _mkdir():
        from services.vfs import VFSNotFound
        from services.vfs.base import normalize_vfs_path
        vfs = _vfs_svc()
        new_path = normalize_vfs_path(path)
        try:
            try:
                vfs.stat(new_path)
                exists = True
            except VFSNotFound:
                exists = False
            if exists:
                parent, name = new_path.rsplit("/", 1) if "/" in new_path else ("", new_path)
                counter = 1
                while True:
                    candidate = f"{parent}/{name}({counter})" if parent else f"/{name}({counter})"
                    try:
                        vfs.stat(candidate)
                        counter += 1
                        continue
                    except VFSNotFound:
                        new_path = candidate
                        break
            vfs.mkdir(new_path)
        except Exception as e:
            _raise_vfs_http_error(e)
        return {"path": new_path, "created": True}
    return await asyncio.to_thread(_mkdir)


@files_router.put("/files/rename", summary="重命名文件或目录")
async def rename(
    path: str = Query(..., description="原路径"),
    new_name: str = Query(..., description="新名称"),
    token: str = Depends(get_current_token),
):
    def _rename():
        from services.vfs import VFSNotFound
        from services.vfs.base import join_virtual, normalize_vfs_path
        if not new_name or "/" in new_name or "\\" in new_name or new_name in (".", ".."):
            raise HTTPException(400, "名称不合法")
        vfs = _vfs_svc()
        old_path = normalize_vfs_path(path)
        parent = old_path.rsplit("/", 1)[0] if old_path.count("/") > 1 else "/"
        new_path = join_virtual(parent, new_name)
        try:
            try:
                vfs.stat(old_path)
            except VFSNotFound:
                raise HTTPException(404, "路径不存在")
            try:
                vfs.stat(new_path)
                raise HTTPException(400, "目标名称已存在")
            except VFSNotFound:
                pass
            vfs.rename(old_path, new_path)
        except HTTPException:
            raise
        except Exception as e:
            _raise_vfs_http_error(e)
        return {"path": new_path}
    return await asyncio.to_thread(_rename)


@files_router.delete("/files", summary="删除文件或目录")
async def delete(
    path: str = Query(..., description="要删除的路径"),
    token: str = Depends(get_current_token),
):
    def _delete():
        try:
            provider, normalized = _vfs_svc().resolve(path)
            if provider.read_only:
                raise HTTPException(403, "远程连接仅支持只读预览和下载")
            abs_path = provider.materialize(normalized)
        except HTTPException:
            raise
        except Exception as e:
            _raise_vfs_http_error(e)
        if not os.path.exists(abs_path):
            raise HTTPException(404, "路径不存在")
        from services.trash_service import TrashService
        TrashService.delete(abs_path, normalized)
        return {"deleted": True, "trashed": True}
    return await asyncio.to_thread(_delete)
