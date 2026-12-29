"""MCP tools: 多用户账户与角色管理（v4.0）。"""

from __future__ import annotations

from typing import Any

from mcp_tools.helpers import check_readonly, check_safety, safe_json
from services.user_service import UserService
from utils.logger import logger


def _error(exc: Exception) -> dict[str, Any]:
    return {"error": str(exc)}


def register(mcp):
    @mcp.tool(description="列出所有用户（不返回密码哈希）")
    def user_list() -> str:
        try:
            return safe_json({"users": UserService().list_users()})
        except Exception as exc:
            logger.exception("MCP 异常: user_list")
            return safe_json(_error(exc))

    @mcp.tool(description="创建用户；第一个用户必须是 admin")
    def user_create(
        username: str,
        password: str,
        role: str = "viewer",
        display_name: str = "",
        quota_mb: float | None = None,
    ) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        try:
            user = UserService().create_user(
                username=username,
                password=password,
                role=role,
                display_name=display_name,
                quota_mb=quota_mb,
            )
            return safe_json({"user": user})
        except Exception as exc:
            logger.exception("MCP 异常: user_create")
            return safe_json(_error(exc))

    @mcp.tool(description="更新用户的显示名、角色、密码、启用状态或文件配额")
    def user_update(
        user_id: str,
        display_name: str | None = None,
        role: str | None = None,
        password: str | None = None,
        is_active: bool | None = None,
        quota_mb: float | None = None,
    ) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        try:
            fields: dict[str, Any] = {}
            if display_name is not None:
                fields["display_name"] = display_name
            if role is not None:
                fields["role"] = role
            if password is not None:
                fields["password"] = password
            if is_active is not None:
                fields["is_active"] = is_active
            if quota_mb is not None:
                fields["quota_mb"] = quota_mb
            return safe_json({"user": UserService().update_user(user_id, **fields)})
        except Exception as exc:
            logger.exception("MCP 异常: user_update")
            return safe_json(_error(exc))

    @mcp.tool(description="删除用户；删除后该用户的 API 令牌会一并失效")
    def user_delete(user_id: str, confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"删除用户 {user_id}", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        try:
            ok = UserService().delete_user(user_id)
            if not ok:
                return safe_json({"error": "用户不存在"})
            return safe_json({"deleted": True})
        except Exception as exc:
            logger.exception("MCP 异常: user_delete")
            return safe_json(_error(exc))
