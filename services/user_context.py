"""请求级用户上下文（v4.0 多用户数据隔离）。

单用户模式不设置上下文，``current_user_id()`` 返回 ``None``，原有查询行为
保持不变；启用多用户并由认证中间件绑定用户后，仓储层会自动追加 owner_id
过滤条件。

桌面端定位为“服务端 + 管理员控制台”：启动时把当前上下文绑定到首位管理员，
使桌面端所有线程（包括后台任务）都读写该管理员自己的数据，不会看到或写入
其他用户的数据，也不会产生 owner_id 为空的数据。
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

_current_user: ContextVar[str | None] = ContextVar("personaldav_user_id", default=None)
_default_user_id: str | None = None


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


def set_current_user(user_id: str | None):
    """设置当前用户并返回 contextvars.Token，用于 reset。"""
    return _current_user.set(user_id or None)


def reset_current_user(token) -> None:
    _current_user.reset(token)


@contextmanager
def user_context(user_id: str | None) -> Iterator[None]:
    token = set_current_user(user_id)
    try:
        yield
    finally:
        reset_current_user(token)
