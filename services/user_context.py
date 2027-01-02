"""请求级用户上下文（v4.0 多用户数据隔离）。

单用户模式不设置上下文，``current_user_id()`` 返回 ``None``，原有查询行为
保持不变；启用多用户并由认证中间件绑定用户后，仓储层会自动追加 owner_id
过滤条件。

权限规则：
- 管理员（admin）：默认可以查看所有用户的数据；可通过 ``view_user`` 过滤到
  某一个指定用户（桌面端的“查看用户”选择器以及后续 API 扩展使用）。
- 普通用户（editor / viewer）：只能查看和写入自己的数据。
- 桌面端定位为“服务端 + 管理员控制台”：启动时把当前上下文绑定到首位管理员，
  使桌面端所有线程（包括后台任务）读写管理员视角的数据。
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

_current_user: ContextVar[str | None] = ContextVar("personaldav_user_id", default=None)
_default_user_id: str | None = None
_current_view: ContextVar[str | None] = ContextVar("personaldav_view_user_id", default=None)
_default_view_id: str | None = None


def current_user_id() -> str | None:
    value = _current_user.get()
    if value is not None:
        return value
    return _default_user_id


def set_default_user_id(user_id: str | None) -> None:
    """设置桌面端默认用户（仅在当前进程内生效）。"""
    global _default_user_id
    _default_user_id = user_id or None


def get_default_user_id() -> str | None:
    return _default_user_id


def clear_default_user(user_id: str | None = None) -> None:
    """清除默认用户；传入 user_id 时只在匹配时清除。"""
    global _default_user_id
    if user_id is None or _default_user_id == user_id:
        _default_user_id = None


def current_view_user() -> str | None:
    """管理员视角过滤到单个用户时返回该用户 id；None 表示不额外过滤。"""
    value = _current_view.get()
    if value is not None:
        return value
    return _default_view_id


def set_view_user(user_id: str | None):
    return _current_view.set(user_id or None)


def reset_view_user(token) -> None:
    _current_view.reset(token)


def set_default_view_user(user_id: str | None) -> None:
    """设置桌面端默认视角用户（仅在当前进程内生效）。None = 管理员看全部。"""
    global _default_view_id
    _default_view_id = user_id or None


def get_default_view_user() -> str | None:
    return _default_view_id


def clear_default_view(user_id: str | None = None) -> None:
    global _default_view_id
    if user_id is None or _default_view_id == user_id:
        _default_view_id = None


@contextmanager
def user_context(user_id: str | None) -> Iterator[None]:
    token = set_current_user(user_id)
    try:
        yield
    finally:
        reset_current_user(token)


def set_current_user(user_id: str | None):
    """设置当前用户并返回 contextvars.Token，用于 reset。"""
    return _current_user.set(user_id or None)


def reset_current_user(token) -> None:
    _current_user.reset(token)


@contextmanager
def view_context(user_id: str | None) -> Iterator[None]:
    token = set_view_user(user_id)
    try:
        yield
    finally:
        reset_view_user(token)


def is_admin_user(user_id: str | None) -> bool:
    """判断用户是否为启用状态的管理员；不存在/异常时按普通用户处理。"""
    if not user_id:
        return False
    try:
        from services.user_service import UserService
        user = UserService().get_user(user_id)
        return bool(user and user.get("role") == "admin" and user.get("is_active", 1))
    except Exception:
        return False


def effective_owner_id() -> str | None:
    """当前操作对应的数据归属用户（写入 owner_id 用）。

    管理员视角过滤到某个用户时，写入归属该用户；否则归属当前登录用户。
    """
    uid = current_user_id()
    if not uid:
        return None
    view = current_view_user()
    if view and is_admin_user(uid):
        return view
    return uid
