"""公开分享与上传请求接口（v4.0）。"""

from __future__ import annotations

import asyncio
import io
import os
import tempfile
import zipfile

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

from .auth import get_current_token
from services.file_mount_service import FileMountService
from services.share_service import ShareService
from services.user_context import user_context
from services.vfs import get_vfs_manager
from utils.http_helpers import content_disposition

shares_router = APIRouter(tags=["分享链接"])


@shares_router.get("/shares", summary="列出当前用户的分享链接")
async def list_shares(token: str = Depends(get_current_token)):
    return ShareService().list_links()


@shares_router.post("/shares", summary="创建文件分享或上传请求")
async def create_share(body: dict, token: str = Depends(get_current_token)):
    try:
        return ShareService().create(
            kind=str(body.get("kind") or "download"),
            target_path=str(body.get("path") or "/"),
            expires_days=body.get("expires_days"),
            max_uses=body.get("max_uses"),
            note=str(body.get("note") or ""),
            password=str(body.get("password") or ""),
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@shares_router.delete("/shares/{link_id}", summary="撤销分享链接")
async def revoke_share(link_id: str, token: str = Depends(get_current_token)):
    ShareService().revoke(link_id)
    return {"revoked": True}


def _public_resolve(token: str, password: str):
    link = ShareService().resolve(token, password)
    if not link:
        raise HTTPException(404, "分享链接不存在、已过期或已撤销")
    if link.get("password_required"):
        raise HTTPException(401, "需要访问密码")
    return link


@shares_router.get("/public/share/{token}", summary="公开下载分享")
async def public_download(token: str, password: str = Query("")):
    link = _public_resolve(token, password)
    owner = link.get("owner_id") or None
    with user_context(owner):
        try:
            vfs = get_vfs_manager()
            stat = vfs.stat(link["path"])
            if stat.get("is_dir"):
                def _build_zip():
                    with user_context(owner):
                        base = vfs.materialize(link["path"])
                        tmp = tempfile.TemporaryFile()
                        try:
                            with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as archive:
                                for directory, _dirs, files in os.walk(base):
                                    for name in files:
                                        full = os.path.join(directory, name)
                                        archive.write(full, os.path.relpath(full, base))
                            tmp.seek(0)
                            return tmp
                        except Exception:
                            tmp.close()
                            raise

                fileobj = await asyncio.to_thread(_build_zip)
                ShareService.record_use(link["id"])
                filename = os.path.basename(link["path"].rstrip("/")) or "share"

                def _stream():
                    try:
                        while True:
                            chunk = fileobj.read(64 * 1024)
                            if not chunk:
                                break
                            yield chunk
                    finally:
                        fileobj.close()

                return StreamingResponse(
                    _stream(), media_type="application/zip",
                    headers={"Content-Disposition": content_disposition(filename + ".zip", "attachment")},
                    background=BackgroundTask(fileobj.close),
                )
            abs_path = vfs.materialize(link["path"])
        except Exception as exc:
            raise HTTPException(404, f"文件不可用: {exc}")
    ShareService.record_use(link["id"])
    filename = os.path.basename(link["path"].rstrip("/")) or "download"
    return FileResponse(abs_path, media_type="application/octet-stream",
                        headers={"Content-Disposition": content_disposition(filename, "attachment")})


def _upload_page(token: str, message: str = "", need_password: bool = False) -> str:
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>上传文件 - PersonalDAV</title>
<style>body{{font-family:system-ui,sans-serif;background:#f5f7fb;color:#243247;display:flex;justify-content:center;padding:48px 16px}}
.card{{background:#fff;border-radius:14px;box-shadow:0 8px 30px #24324722;padding:28px;width:min(520px,100%)}}
h1{{font-size:20px;margin:0 0 8px}}p{{color:#637083;font-size:14px}}input[type=file],input[type=password]{{width:100%;margin:10px 0;padding:10px;box-sizing:border-box;border:1px solid #d7deea;border-radius:8px}}
button{{background:#2563eb;color:#fff;border:0;border-radius:8px;padding:10px 16px;cursor:pointer}}.msg{{margin-top:14px;padding:10px;border-radius:8px;background:#e8f5ee;color:#18794e}}</style>
</head><body><div class="card"><h1>上传文件到 PersonalDAV</h1><p>这是由管理员创建的一次性上传请求。</p>
<form method="post" enctype="multipart/form-data" action="/api/public/upload/{token}">
<input type="file" name="file" required>
{('<input type="password" name="password" placeholder="访问密码" required>' if need_password else '')}
<button type="submit">上传</button></form>{f'<div class="msg">{message}</div>' if message else ''}</div></body></html>"""


@shares_router.get("/public/upload/{token}", response_class=HTMLResponse, summary="公开上传页面")
async def public_upload_page(token: str, password: str = Query("")):
    link = ShareService().resolve(token, password)
    if not link:
        raise HTTPException(404, "分享链接不存在、已过期或已撤销")
    if link.get("kind") != "upload":
        raise HTTPException(404, "不是上传请求")
    return HTMLResponse(_upload_page(token, need_password=bool(link.get("password_required"))))


@shares_router.post("/public/upload/{token}", response_class=HTMLResponse, summary="公开上传文件")
async def public_upload(
    token: str,
    file: UploadFile = File(...),
    password: str = Form(""),
):
    link = _public_resolve(token, password)
    if link.get("kind") != "upload":
        raise HTTPException(404, "不是上传请求")
    owner = link.get("owner_id") or None
    data = await file.read()
    filename = os.path.basename(file.filename or "upload.bin")
    if not filename:
        raise HTTPException(400, "文件名无效")
    with user_context(owner):
        try:
            _, target_dir = FileMountService().resolve(link["path"])
        except ValueError as exc:
            raise HTTPException(403, str(exc))
        os.makedirs(target_dir, exist_ok=True)
        dest = os.path.join(target_dir, filename)
        if os.path.exists(dest):
            base, ext = os.path.splitext(filename)
            counter = 1
            while os.path.exists(os.path.join(target_dir, f"{base}({counter}){ext}")):
                counter += 1
            dest = os.path.join(target_dir, f"{base}({counter}){ext}")
        if len(data) > 150 * 1024 * 1024:
            raise HTTPException(413, "上传文件过大")
        if owner:
            from services.user_service import UserService
            try:
                UserService().check_quota(owner, len(data), replacing=dest)
            except ValueError as exc:
                raise HTTPException(413, str(exc))
        with open(dest, "wb") as handle:
            handle.write(data)
    ShareService.record_use(link["id"])
    return HTMLResponse(_upload_page(token, "上传成功", need_password=bool(link.get("password_required"))))
