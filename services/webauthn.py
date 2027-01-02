"""WebAuthn / 通行密钥支持（v4.0）。

精简实现：只验证 ES256 (P-256) 的 attestation=none 注册和登录断言，
依赖 cryptography，不引入额外 WebAuthn 库。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CHALLENGE_TTL = 300
_EC_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200"
)

_challenges: dict[str, dict[str, Any]] = {}


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    text = str(value or "").strip()
    padding = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + padding)


# ── 精简 CBOR 解码（attestationObject / COSE key） ──

def _cbor_read(data: bytes, offset: int) -> tuple[Any, int]:
    if offset >= len(data):
        raise ValueError("CBOR 数据不完整")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    addl = initial & 0x1F
    if addl < 24:
        value = addl
    elif addl == 24:
        value = data[offset]; offset += 1
    elif addl == 25:
        value = struct.unpack(">H", data[offset:offset + 2])[0]; offset += 2
    elif addl == 26:
        value = struct.unpack(">I", data[offset:offset + 4])[0]; offset += 4
    elif addl == 27:
        value = struct.unpack(">Q", data[offset:offset + 8])[0]; offset += 8
    else:
        raise ValueError("不支持的 CBOR 长度")
    if major == 0:
        return value, offset
    if major == 1:
        return -1 - value, offset
    if major == 2:
        return data[offset:offset + value], offset + value
    if major == 3:
        return data[offset:offset + value].decode("utf-8"), offset + value
    if major == 4:
        items = []
        for _ in range(value):
            item, offset = _cbor_read(data, offset)
            items.append(item)
        return items, offset
    if major == 5:
        result = {}
        for _ in range(value):
            key, offset = _cbor_read(data, offset)
            item, offset = _cbor_read(data, offset)
            result[key] = item
        return result, offset
    if major == 6:
        return _cbor_read(data, offset)
    if major == 7:
        if addl == 20:
            return False, offset
        if addl == 21:
            return True, offset
        if addl == 22:
            return None, offset
        if addl == 23:
            return None, offset
        return value, offset
    raise ValueError("无法解析 CBOR")


def cbor_decode(data: bytes) -> Any:
    value, _ = _cbor_read(data, 0)
    return value


def cbor_encode(value: Any) -> bytes:
    if value is None:
        return b"\xf6"
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_uint(0, value)
        return _cbor_uint(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_uint(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _cbor_uint(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _cbor_uint(4, len(value)) + b"".join(cbor_encode(v) for v in value)
    if isinstance(value, dict):
        parts = [_cbor_uint(5, len(value))]
        for key, item in value.items():
            parts.append(cbor_encode(key))
            parts.append(cbor_encode(item))
        return b"".join(parts)
    raise TypeError(f"无法编码 CBOR 类型: {type(value)!r}")


def _cbor_uint(major: int, value: int) -> bytes:
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value < 0x100:
        return bytes([prefix | 24, value])
    if value < 0x10000:
        return bytes([prefix | 25]) + struct.pack(">H", value)
    if value < 0x100000000:
        return bytes([prefix | 26]) + struct.pack(">I", value)
    return bytes([prefix | 27]) + struct.pack(">Q", value)


# ── 密钥转换与验证 ──

def cose_to_spki(cose: dict) -> bytes:
    """把 COSE EC2 P-256 公钥转换为 SubjectPublicKeyInfo DER。"""
    if not isinstance(cose, dict):
        raise ValueError("COSE 公钥格式无效")
    if cose.get(1) != 2 or cose.get(3) != -7:
        raise ValueError("仅支持 ES256 (P-256) 通行密钥")
    x = cose.get(-2)
    y = cose.get(-3)
    if not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
        raise ValueError("COSE 公钥坐标无效")
    return _EC_SPKI_PREFIX + b"\x04" + x + y


def _parse_auth_data(auth_data: bytes) -> dict[str, Any]:
    if len(auth_data) < 37:
        raise ValueError("authenticatorData 太短")
    rp_id_hash = auth_data[:32]
    flags = auth_data[32]
    sign_count = struct.unpack(">I", auth_data[33:37])[0]
    result: dict[str, Any] = {
        "rp_id_hash": rp_id_hash,
        "flags": flags,
        "up": bool(flags & 0x01),
        "uv": bool(flags & 0x04),
        "at": bool(flags & 0x40),
        "sign_count": sign_count,
    }
    if flags & 0x40:
        if len(auth_data) < 55:
            raise ValueError("缺少 attestedCredentialData")
        offset = 37 + 16
        cred_len = struct.unpack(">H", auth_data[offset:offset + 2])[0]
        offset += 2
        result["credential_id"] = auth_data[offset:offset + cred_len]
        offset += cred_len
        result["cose_key"] = cbor_decode(auth_data[offset:])
    return result


def _expected_origin(origin: str) -> str:
    return (origin or "").rstrip("/")


def _rp_id_for(host: str) -> str:
    value = (host or "").split(",")[0].strip()
    if value.startswith("["):
        return value.split("]")[0].strip("[]")
    return value.split(":")[0]


def _purge_challenges(now: float | None = None) -> None:
    now = time.time() if now is None else now
    for key in [k for k, v in _challenges.items() if now - v["created"] > CHALLENGE_TTL]:
        _challenges.pop(key, None)


def create_challenge(kind: str, user_id: str, rp_id: str, origin: str) -> str:
    _purge_challenges()
    challenge = b64url_encode(os.urandom(32))
    _challenges[challenge] = {
        "kind": kind, "user_id": user_id, "rp_id": rp_id,
        "origin": _expected_origin(origin), "created": time.time(),
    }
    return challenge


def registration_options(user: dict, rp_id: str, origin: str, existing_ids: list[str]) -> dict[str, Any]:
    challenge = create_challenge("register", user["id"], rp_id, origin)
    return {
        "challenge": challenge,
        "rp": {"name": "PersonalDAV", "id": rp_id},
        "user": {
            "id": b64url_encode(user["id"].encode("utf-8")),
            "name": user["username"],
            "displayName": user.get("display_name") or user["username"],
        },
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "timeout": 60000,
        "attestation": "none",
        "excludeCredentials": [
            {"type": "public-key", "id": cid} for cid in existing_ids
        ],
        "authenticatorSelection": {"residentKey": "preferred", "userVerification": "preferred"},
    }


def login_options(user: dict, rp_id: str, origin: str, credential_ids: list[str]) -> dict[str, Any]:
    challenge = create_challenge("login", user["id"], rp_id, origin)
    return {
        "challenge": challenge,
        "rpId": rp_id,
        "timeout": 60000,
        "userVerification": "preferred",
        "allowCredentials": [
            {"type": "public-key", "id": cid} for cid in credential_ids
        ],
    }


def _consume_challenge(challenge: str, kind: str) -> dict[str, Any]:
    _purge_challenges()
    info = _challenges.pop(challenge or "", None)
    if not info or info["kind"] != kind:
        raise ValueError("挑战已失效，请重试")
    if time.time() - info["created"] > CHALLENGE_TTL:
        raise ValueError("挑战已过期，请重试")
    info["challenge"] = challenge
    return info


def _check_client_data(client_data_b64: str, expected_type: str, info: dict[str, Any]) -> dict[str, Any]:
    try:
        client_data = json.loads(b64url_decode(client_data_b64).decode("utf-8"))
    except Exception as exc:
        raise ValueError("clientDataJSON 格式无效") from exc
    if client_data.get("type") != expected_type:
        raise ValueError("clientData 类型不匹配")
    if client_data.get("challenge") != info["challenge"]:
        raise ValueError("挑战不匹配")
    if _expected_origin(client_data.get("origin", "")) != info["origin"]:
        raise ValueError("来源不匹配")
    return client_data


def verify_registration(credential: dict[str, Any], user_id: str) -> dict[str, Any]:
    """验证注册响应，返回 {credential_id, public_key, sign_count, transports}。"""
    response = credential.get("response") or {}
    client_data_b64 = response.get("clientDataJSON")
    attestation_b64 = response.get("attestationObject")
    if not client_data_b64 or not attestation_b64:
        raise ValueError("注册响应缺少必要字段")
    client_data = json.loads(b64url_decode(client_data_b64).decode("utf-8"))
    info = _consume_challenge(client_data.get("challenge", ""), "register")
    if info["user_id"] != user_id:
        raise ValueError("挑战不属于当前用户")
    _check_client_data(client_data_b64, "webauthn.create", info)
    attestation = cbor_decode(b64url_decode(attestation_b64))
    if not isinstance(attestation, dict) or "authData" not in attestation:
        raise ValueError("attestationObject 无效")
    parsed = _parse_auth_data(attestation["authData"])
    if not parsed["up"]:
        raise ValueError("用户未完成验证")
    if parsed["rp_id_hash"] != hashlib.sha256(info["rp_id"].encode("utf-8")).digest():
        raise ValueError("RP ID 不匹配")
    if not parsed.get("credential_id") or not parsed.get("cose_key"):
        raise ValueError("缺少凭据公钥")
    spki = cose_to_spki(parsed["cose_key"])
    serialization.load_der_public_key(spki)
    transports = credential.get("transports") or response.get("transports") or []
    if isinstance(transports, str):
        transports = [t for t in transports.split(",") if t]
    return {
        "credential_id": b64url_encode(parsed["credential_id"]),
        "public_key": base64.b64encode(spki).decode("ascii"),
        "sign_count": int(parsed["sign_count"]),
        "transports": ",".join(str(t) for t in transports),
    }


def verify_assertion(credential: dict[str, Any], stored_public_key: str, stored_sign_count: int,
                     user_id: str, expected_sign_count_update: bool = True) -> dict[str, Any]:
    """验证登录断言，返回新的 sign_count。"""
    response = credential.get("response") or {}
    client_data_b64 = response.get("clientDataJSON")
    auth_data_b64 = response.get("authenticatorData")
    signature_b64 = response.get("signature")
    if not client_data_b64 or not auth_data_b64 or not signature_b64:
        raise ValueError("登录响应缺少必要字段")
    client_data_raw = b64url_decode(client_data_b64)
    client_data = json.loads(client_data_raw.decode("utf-8"))
    info = _consume_challenge(client_data.get("challenge", ""), "login")
    if info["user_id"] != user_id:
        raise ValueError("挑战不属于当前用户")
    _check_client_data(client_data_b64, "webauthn.get", info)
    auth_data = b64url_decode(auth_data_b64)
    parsed = _parse_auth_data(auth_data)
    if not parsed["up"]:
        raise ValueError("用户未完成验证")
    if parsed["rp_id_hash"] != hashlib.sha256(info["rp_id"].encode("utf-8")).digest():
        raise ValueError("RP ID 不匹配")
    spki = base64.b64decode(stored_public_key)
    public_key = serialization.load_der_public_key(spki)
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise ValueError("已保存的公钥类型无效")
    signed = auth_data + hashlib.sha256(client_data_raw).digest()
    try:
        public_key.verify(
            b64url_decode(signature_b64), signed, ec.ECDSA(hashes.SHA256())
        )
    except Exception as exc:
        raise ValueError("通行密钥签名验证失败") from exc
    new_count = int(parsed["sign_count"])
    if expected_sign_count_update and new_count and stored_sign_count and new_count < stored_sign_count:
        raise ValueError("签名计数器异常，可能被克隆")
    return {"sign_count": new_count}


def rp_and_origin(headers: dict[str, str], default_port: int = 8000) -> tuple[str, str]:
    """从请求头推断 RP ID 和 Origin。"""
    host = headers.get("x-forwarded-host") or headers.get("host") or f"127.0.0.1:{default_port}"
    rp_id = _rp_id_for(host)
    origin = headers.get("origin") or ""
    if not origin:
        scheme = headers.get("x-forwarded-proto") or "http"
        origin = f"{scheme}://{host}"
    return rp_id, origin
