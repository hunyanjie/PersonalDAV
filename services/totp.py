"""轻量 TOTP（RFC 6238）实现，不引入额外依赖。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import time
from urllib.parse import quote


def generate_secret(size: int = 20) -> str:
    return base64.b32encode(os.urandom(size)).decode("ascii").rstrip("=")


def _decode_secret(secret: str) -> bytes:
    value = str(secret or "").strip().replace(" ", "").upper()
    padding = "=" * ((8 - len(value) % 8) % 8)
    return base64.b32decode(value + padding, casefold=True)


def hotp(secret: str, counter: int, digits: int = 6) -> str:
    key = _decode_secret(secret)
    digest = hmac.new(key, struct.pack(">Q", int(counter)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret: str, timestamp: float | None = None, step: int = 30, digits: int = 6) -> str:
    now = time.time() if timestamp is None else float(timestamp)
    return hotp(secret, int(now // step), digits=digits)


def verify_totp(secret: str, code: str, *, window: int = 1, timestamp: float | None = None,
                step: int = 30, digits: int = 6) -> bool:
    code = str(code or "").strip().replace(" ", "")
    if len(code) != digits or not code.isdigit():
        return False
    now = time.time() if timestamp is None else float(timestamp)
    counter = int(now // step)
    for offset in range(-window, window + 1):
        if hmac.compare_digest(hotp(secret, counter + offset, digits=digits), code):
            return True
    return False


def provisioning_uri(secret: str, username: str, issuer: str = "PersonalDAV") -> str:
    label = quote(f"{issuer}:{username}")
    return (
        f"otpauth://totp/{label}?secret={quote(secret)}"
        f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    )


def generate_recovery_codes(count: int = 8) -> list[str]:
    codes = []
    for _ in range(count):
        raw = os.urandom(5).hex().upper()
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(str(code or "").strip().upper().encode("utf-8")).hexdigest()


def qr_svg(uri: str) -> str:
    """生成 otpauth URI 的 SVG 二维码文本。"""
    import io

    import qrcode
    import qrcode.image.svg

    qr = qrcode.QRCode(box_size=10, border=2)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


def qr_data_url(uri: str) -> str:
    """返回可直接放进 <img src> 的 data URL。"""
    import base64

    encoded = base64.b64encode(qr_svg(uri).encode("utf-8")).decode("ascii")
    return "data:image/svg+xml;base64," + encoded
