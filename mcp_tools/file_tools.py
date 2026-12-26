"""MCP tools: local file text/archive/trash, mount quota and media info."""

from __future__ import annotations

import base64
import os
from typing import Any

from mcp_tools.helpers import check_readonly, check_safety, safe_json
from utils.logger import logger


def _error(exc: Exception) -> dict[str, Any]:
    try:
        from fastapi import HTTPException
        if isinstance(exc, HTTPException):
            return {"error": exc.detail}
    except Exception:
        pass
    return {"error": str(exc)}


def _files_module():
    import personaldavd.files as files_api
    return files_api


def _trash_service():
    from services.trash_service import TrashService
    return TrashService


def _mount_service():
    from services.file_mount_service import FileMountService
    return FileMountService()


def register(mcp):
    @mcp.tool(description="读取本地文本文件内容，返回编码、大小和换行格式")
    def file_read_text(path: str) -> str:
        logger.info(f"MCP 调用: file_read_text path={path}")
        try:
            files_api = _files_module()
            abs_path = files_api._resolve_read_abs(path, want_file=True)
            payload = files_api._read_text_file(abs_path)
            payload["path"] = path
            return safe_json(payload)
        except Exception as e:
            logger.exception("MCP 异常: file_read_text")
            return safe_json(_error(e))

    @mcp.tool(description="保存本地文本文件内容；可指定编码，默认保留原文件换行格式")
    def file_save_text(
        path: str,
        content: str,
        encoding: str = "utf-8",
        expected_mtime: float | None = None,
    ) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        logger.info(f"MCP 调用: file_save_text path={path}")
        try:
            files_api = _files_module()
            abs_path = files_api._resolve_abs(path, want_file=True)
            if expected_mtime is not None:
                if abs(float(expected_mtime) - os.stat(abs_path).st_mtime) > 0.001:
                    return safe_json({"error": "文件已被其他程序修改，请重新读取后再保存"})
            try:
                "".encode(encoding)
            except LookupError:
                return safe_json({"error": f"不支持的编码: {encoding}"})
            files_api._write_text_file(abs_path, str(content), encoding)
            stat = os.stat(abs_path)
            return safe_json({
                "path": path,
                "saved": True,
                "size": stat.st_size,
                "mtime": stat.st_mtime,
            })
        except Exception as e:
            logger.exception("MCP 异常: file_save_text")
            return safe_json(_error(e))

    @mcp.tool(description="把文件或目录移到回收站（可恢复）")
    def file_delete(path: str, confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"把 {path} 移到回收站", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        logger.info(f"MCP 调用: file_delete path={path}")
        try:
            files_api = _files_module()
            abs_path = files_api._resolve_abs(path)
            entry = _trash_service().delete(abs_path, path)
            if not entry:
                return safe_json({"error": "文件不存在"})
            return safe_json({"deleted": True, "trash": entry})
        except Exception as e:
            logger.exception("MCP 异常: file_delete")
            return safe_json(_error(e))

    @mcp.tool(description="列出本地压缩包内容")
    def file_archive_list(path: str, password: str = "") -> str:
        logger.info(f"MCP 调用: file_archive_list path={path}")
        try:
            files_api = _files_module()
            abs_path = files_api._resolve_read_abs(path, want_file=True)
            return safe_json(files_api._list_archive(abs_path, password))
        except Exception as e:
            logger.exception("MCP 异常: file_archive_list")
            return safe_json(_error(e))

    @mcp.tool(description="预览压缩包内单个文件（文本或图片）")
    def file_archive_preview(path: str, entry: str, password: str = "") -> str:
        logger.info(f"MCP 调用: file_archive_preview path={path} entry={entry}")
        try:
            files_api = _files_module()
            abs_path = files_api._resolve_read_abs(path, want_file=True)
            raw, ctype = files_api._read_archive_entry(abs_path, entry, password)
            if len(raw) > 10 * 1024 * 1024:
                return safe_json({"error": "压缩包内文件超过 10 MB，请先解压"})
            if ctype.startswith("text/") or entry.lower().endswith(
                (".txt", ".md", ".py", ".java", ".js", ".ts", ".json", ".xml", ".csv",
                 ".log", ".yaml", ".yml", ".sql", ".html", ".css", ".ini", ".conf")
            ):
                content, encoding = files_api._decode_text_bytes(raw)
                return safe_json({
                    "is_text": True,
                    "content": content,
                    "encoding": encoding,
                    "content_type": ctype,
                    "size": len(raw),
                })
            if ctype == "application/octet-stream" and "." not in os.path.basename(entry):
                try:
                    content, encoding = files_api._decode_text_bytes(raw)
                    return safe_json({
                        "is_text": True,
                        "content": content,
                        "encoding": encoding,
                        "content_type": ctype,
                        "size": len(raw),
                    })
                except Exception:
                    pass
            if ctype.startswith("image/"):
                return safe_json({
                    "is_text": False,
                    "content_type": ctype,
                    "size": len(raw),
                    "data_url": f"data:{ctype};base64," + base64.b64encode(raw).decode("ascii"),
                })
            return safe_json({"is_text": False, "content_type": ctype, "size": len(raw)})
        except Exception as e:
            logger.exception("MCP 异常: file_archive_preview")
            return safe_json(_error(e))

    @mcp.tool(description="从压缩包提取单个文件到指定目录")
    def file_archive_extract(
        path: str,
        entry: str,
        password: str = "",
        target_dir: str = "",
        overwrite: bool = False,
        confirmed: bool = False,
    ) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"从 {path} 提取 {entry}", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        logger.info(f"MCP 调用: file_archive_extract path={path} entry={entry}")
        try:
            files_api = _files_module()
            archive_abs = files_api._resolve_read_abs(path, want_file=True)
            target_abs = files_api._resolve_abs(target_dir) if target_dir else os.path.dirname(archive_abs)
            if not os.path.isdir(target_abs):
                return safe_json({"error": "目标目录不存在"})
            raw, _ = files_api._read_archive_entry(archive_abs, entry, password)
            name = os.path.basename(entry.replace("\\", "/").rstrip("/")) or "file"
            dest = os.path.join(target_abs, name)
            if os.path.exists(dest) and not overwrite:
                base, ext = os.path.splitext(name)
                counter = 1
                while os.path.exists(os.path.join(target_abs, f"{base}({counter}){ext}")):
                    counter += 1
                dest = os.path.join(target_abs, f"{base}({counter}){ext}")
            os.makedirs(target_abs, exist_ok=True)
            with open(dest, "wb") as f:
                f.write(raw)
            return safe_json({"path": dest, "name": os.path.basename(dest), "size": len(raw)})
        except Exception as e:
            logger.exception("MCP 异常: file_archive_extract")
            return safe_json(_error(e))

    @mcp.tool(description="列出回收站条目")
    def trash_list() -> str:
        logger.info("MCP 调用: trash_list")
        try:
            return safe_json({"items": _trash_service().list_items()})
        except Exception as e:
            logger.exception("MCP 异常: trash_list")
            return safe_json(_error(e))

    @mcp.tool(description="从回收站还原文件或目录")
    def trash_restore(
        uuid: str,
        target_path: str = "",
        conflict_strategy: str = "error",
        confirmed: bool = False,
    ) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"从回收站还原 {uuid}", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        logger.info(f"MCP 调用: trash_restore uuid={uuid}")
        try:
            ok = _trash_service().restore(
                uuid,
                target_path=target_path or None,
                conflict_strategy=conflict_strategy,
            )
            if not ok:
                return safe_json({"error": "回收站条目不存在"})
            return safe_json({"restored": True})
        except FileExistsError as e:
            return safe_json({"error": str(e)})
        except Exception as e:
            logger.exception("MCP 异常: trash_restore")
            return safe_json(_error(e))

    @mcp.tool(description="永久删除回收站中的单个条目")
    def trash_delete(uuid: str, confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"永久删除回收站条目 {uuid}", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        logger.info(f"MCP 调用: trash_delete uuid={uuid}")
        try:
            ok = _trash_service().permanent_delete(uuid)
            if not ok:
                return safe_json({"error": "回收站条目不存在"})
            return safe_json({"deleted": True})
        except Exception as e:
            logger.exception("MCP 异常: trash_delete")
            return safe_json(_error(e))

    @mcp.tool(description="清空回收站全部条目（不可恢复）")
    def trash_clear(confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety("清空回收站全部条目", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        logger.info("MCP 调用: trash_clear")
        try:
            _trash_service().clear_all()
            return safe_json({"cleared": True})
        except Exception as e:
            logger.exception("MCP 异常: trash_clear")
            return safe_json(_error(e))

    @mcp.tool(description="列出所有文件挂载点及其空间配额")
    def mount_list() -> str:
        logger.info("MCP 调用: mount_list")
        try:
            return safe_json({"items": _mount_service().get_mounts()})
        except Exception as e:
            logger.exception("MCP 异常: mount_list")
            return safe_json(_error(e))

    @mcp.tool(description="设置或清除挂载点的空间上限（MB，传空清除）")
    def mount_set_quota(name: str, quota_mb: float | None = None, confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"修改挂载点 {name} 的空间上限", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        logger.info(f"MCP 调用: mount_set_quota name={name} quota_mb={quota_mb}")
        try:
            svc = _mount_service()
            mount = svc.get_mount(name)
            if not mount:
                return safe_json({"error": f"挂载点不存在: {name}"})
            updated = svc.update_mount(name, name, mount["path"], quota_mb=quota_mb)
            return safe_json({"mount": updated})
        except Exception as e:
            logger.exception("MCP 异常: mount_set_quota")
            return safe_json(_error(e))

    @mcp.tool(description="读取本地媒体文件信息（时长、编码、是否可原生播放/需要转码）")
    def media_info(path: str) -> str:
        logger.info(f"MCP 调用: media_info path={path}")
        try:
            files_api = _files_module()
            abs_path = files_api._resolve_read_abs(path, want_file=True)
            from services.media_service import MediaService
            info = MediaService().info(abs_path)
            return safe_json({"path": path, "info": info})
        except Exception as e:
            logger.exception("MCP 异常: media_info")
            return safe_json(_error(e))
