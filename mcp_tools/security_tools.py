"""MCP tools: MFA (TOTP), file history versions and public share links (v4.0)."""

from __future__ import annotations

import os
from typing import Any

from mcp_tools.helpers import check_readonly, check_safety, safe_json
from utils.logger import logger


def _error(exc: Exception) -> dict[str, Any]:
    return {"error": str(exc)}


def _actor_id() -> str:
    """当前请求的用户；MCP 场景下回退到首位管理员。"""
    try:
        from services.user_context import current_user_id
        uid = current_user_id()
        if uid:
            return uid
    except Exception:
        pass
    try:
        from services.user_service import UserService
        admin = UserService().get_admin()
        return admin["id"] if admin else ""
    except Exception:
        return ""


def _user_context_guard():
    from services.user_context import user_context
    return user_context(_actor_id() or None)


def register(mcp):
    @mcp.tool(description="查看当前用户的双重验证（TOTP）状态")
    def mfa_status(user_id: str = "") -> str:
        try:
            from services.user_service import UserService
            target = user_id or _actor_id()
            if not target:
                return safe_json({"error": "多用户模式未启用"})
            return safe_json(UserService().mfa_status(target))
        except Exception as exc:
            logger.exception("MCP 异常: mfa_status")
            return safe_json(_error(exc))

    @mcp.tool(description="为当前用户生成 TOTP 双重验证密钥和 otpauth 地址")
    def mfa_setup(user_id: str = "") -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        try:
            from services.user_service import UserService
            target = user_id or _actor_id()
            if not target:
                return safe_json({"error": "多用户模式未启用"})
            return safe_json(UserService().setup_totp(target))
        except Exception as exc:
            logger.exception("MCP 异常: mfa_setup")
            return safe_json(_error(exc))

    @mcp.tool(description="输入 6 位验证码开启双重验证并返回一次性恢复码")
    def mfa_enable(code: str, user_id: str = "") -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        try:
            from services.user_service import UserService
            target = user_id or _actor_id()
            if not target:
                return safe_json({"error": "多用户模式未启用"})
            codes = UserService().enable_totp(target, code)
            return safe_json({"enabled": True, "recovery_codes": codes})
        except Exception as exc:
            logger.exception("MCP 异常: mfa_enable")
            return safe_json(_error(exc))

    @mcp.tool(description="关闭双重验证（需要当前密码）")
    def mfa_disable(password: str, user_id: str = "") -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        try:
            from services.user_service import UserService
            target = user_id or _actor_id()
            if not target:
                return safe_json({"error": "多用户模式未启用"})
            UserService().disable_totp(target, password)
            return safe_json({"enabled": False})
        except Exception as exc:
            logger.exception("MCP 异常: mfa_disable")
            return safe_json(_error(exc))

    @mcp.tool(description="管理员重置指定用户的双重验证与所有通行密钥")
    def mfa_reset(user_id: str, confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"重置用户 {user_id} 的双重验证", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        try:
            from services.user_service import UserService
            return safe_json(UserService().reset_mfa(user_id))
        except Exception as exc:
            logger.exception("MCP 异常: mfa_reset")
            return safe_json(_error(exc))

    @mcp.tool(description="列出指定文件的历史版本")
    def file_version_list(path: str) -> str:
        try:
            from services.file_version_service import FileVersionService
            with _user_context_guard():
                versions = FileVersionService().list_versions(path)
            return safe_json({"path": path, "versions": versions})
        except Exception as exc:
            logger.exception("MCP 异常: file_version_list")
            return safe_json(_error(exc))

    @mcp.tool(description="把文件还原到指定历史版本（还原前自动备份当前内容）")
    def file_version_restore(version_id: str, path: str = "", confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"还原文件历史版本 {version_id}", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        try:
            from services.file_version_service import FileVersionService
            from services.file_mount_service import FileMountService
            with _user_context_guard():
                svc = FileVersionService()
                version = svc.get_version(version_id)
                if not version:
                    return safe_json({"error": "历史版本不存在"})
                target = path or version["path"]
                _, abs_path = FileMountService().resolve(target)
                if not svc.restore(version_id, abs_path, target):
                    return safe_json({"error": "还原失败"})
            return safe_json({"restored": True, "path": target, "version": version_id})
        except Exception as exc:
            logger.exception("MCP 异常: file_version_restore")
            return safe_json(_error(exc))

    @mcp.tool(description="删除文件的一个历史版本")
    def file_version_delete(version_id: str, confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"删除文件历史版本 {version_id}", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        try:
            from services.file_version_service import FileVersionService
            with _user_context_guard():
                ok = FileVersionService().delete(version_id)
            if not ok:
                return safe_json({"error": "历史版本不存在"})
            return safe_json({"deleted": True})
        except Exception as exc:
            logger.exception("MCP 异常: file_version_delete")
            return safe_json(_error(exc))

    @mcp.tool(description="列出当前用户创建的公开分享链接")
    def share_list() -> str:
        try:
            from services.share_service import ShareService
            with _user_context_guard():
                return safe_json({"shares": ShareService().list_links()})
        except Exception as exc:
            logger.exception("MCP 异常: share_list")
            return safe_json(_error(exc))

    @mcp.tool(description="创建公开分享链接（download 下载或 upload 上传请求）")
    def share_create(
        path: str,
        kind: str = "download",
        expires_days: int | None = None,
        max_uses: int | None = None,
        password: str = "",
        note: str = "",
    ) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        try:
            from services.share_service import ShareService
            with _user_context_guard():
                link = ShareService().create(
                    kind=kind, target_path=path, expires_days=expires_days,
                    max_uses=max_uses, note=note, password=password,
                )
            return safe_json({"share": link})
        except Exception as exc:
            logger.exception("MCP 异常: share_create")
            return safe_json(_error(exc))

    @mcp.tool(description="撤销一个公开分享链接")
    def share_revoke(link_id: str, confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"撤销分享链接 {link_id}", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        try:
            from services.share_service import ShareService
            with _user_context_guard():
                ShareService().revoke(link_id)
            return safe_json({"revoked": True})
        except Exception as exc:
            logger.exception("MCP 异常: share_revoke")
            return safe_json(_error(exc))
