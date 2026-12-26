"""HTTP 响应头工具。"""

from __future__ import annotations

import re
from urllib.parse import quote


def content_disposition(filename: str, disposition: str = "attachment") -> str:
    """生成只含 ASCII 的 Content-Disposition，中文文件名使用 RFC 5987 编码。

    Starlette/uvicorn 会用 latin-1 编码响应头，直接把中文写进
    ``Content-Disposition`` 会抛 UnicodeEncodeError 并导致浏览器 Failed to fetch。
    """
    name = (filename or "download").replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"\s+", " ", name.replace("\r", " ").replace("\n", " ").replace('"', "'"))
    fallback = "".join(
        ch if 32 <= ord(ch) < 127 and ch not in '"\\' else "_"
        for ch in name
    ) or "download"
    encoded = quote(name, safe="")
    if fallback == name:
        return f'{disposition}; filename="{fallback}"'
    return f'{disposition}; filename="{fallback}"; filename*=UTF-8\'\'{encoded}'
