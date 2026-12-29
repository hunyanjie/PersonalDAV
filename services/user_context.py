"""请求级用户上下文（v4.0 多用户数据隔离）。

单用户模式不设置上下文，``current_user_id()`` 返回 ``None``，原有查询行为
保持不变；启用多用户并由认证中间件绑定用户后，仓储层会自动追加 owner_id
过滤条件。
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

_current_user: ContextVar[str | None] = ContextVar("personaldav_user_id", default=None)


def current_user_id() -> str | None:
    return _current_user.get()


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
