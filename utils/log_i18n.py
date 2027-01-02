"""Translate Chinese log / plugin messages to English for the English UI.

The application logs are written in Chinese across services.  When the desktop
UI runs in English, the runtime log panel (and plugin detail issue list) pass
messages through :func:`translate_log_message` so no Chinese text leaks into
the English interface.  The Chinese language keeps the original messages.
"""

from __future__ import annotations

import re

from utils.log_translations import LOG_TRANSLATIONS

_CJK = re.compile("[\u4e00-\u9fff]")


def _build_patterns():
    entries = []
    for zh, en in LOG_TRANSLATIONS.items():
        parts = zh.split("{}")
        regex = "^" + "(.*?)".join(re.escape(part) for part in parts) + "$"
        try:
            compiled = re.compile(regex, re.S)
        except re.error:
            continue
        literal_len = sum(len(part) for part in parts)
        entries.append((0 if "{}" not in zh else 1, -literal_len, compiled, en))
    entries.sort(key=lambda item: (item[0], item[1]))
    return [(compiled, template) for _kind, _length, compiled, template in entries]


_PATTERNS = _build_patterns()

# Dynamic auth log lines: ``[IP] 登录成功/失败 [method] extra`` and common extras.
_AUTH_LINE = re.compile(r"^\[(.*?)\] 登录(成功|失败)(.*)$", re.S)
_PHRASES = [
    ("远程鉴权通过", "remote auth passed"),
    ("凭证格式错误", "invalid credentials format"),
    ("IP被拒绝", "IP rejected"),
    ("令牌无效", "invalid token"),
    ("密码错误", "wrong password"),
    ("参数缺失", "missing parameters"),
    ("远程拒绝", "remote auth rejected"),
    ("远程鉴权", "remote auth"),
    ("无 Referer", "missing Referer"),
    ("拒绝 referer=", "rejected referer="),
    ("免密 IP", "passwordless IP"),
    ("无令牌", "no token"),
    ("无凭证", "no credentials"),
    ("匿名", "anonymous"),
    ("用户=", "user="),
    ("允许 IP", "allowed IP"),
]


def _apply_phrases(text: str) -> str:
    for zh, en in _PHRASES:
        if zh in text:
            text = text.replace(zh, en)
    return text


def translate_log_message(message):
    """Return the English translation of a known Chinese log template.

    Unknown messages (or messages not containing Chinese) are returned as-is.
    """
    if message is None:
        return message
    text = str(message)
    if not text or not _CJK.search(text):
        return text
    for pattern, template in _PATTERNS:
        match = pattern.match(text)
        if not match:
            continue
        groups = match.groups()
        parts = template.split("{}")
        out = [parts[0]]
        for index, group in enumerate(groups):
            out.append(group)
            if index + 1 < len(parts):
                out.append(parts[index + 1])
        return "".join(out)
    match = _AUTH_LINE.match(text)
    if match:
        status = "Login succeeded" if match.group(2) == "成功" else "Login failed"
        return _apply_phrases(f"[{match.group(1)}] {status}{match.group(3)}")
    if _CJK.search(text):
        return _apply_phrases(text)
    return text
