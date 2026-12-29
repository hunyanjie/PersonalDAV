"""REST API router — CRUD for contacts, events, system."""

import asyncio, time, uuid, logging, re
from urllib.parse import urlencode
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from config import SOFTWARE_VERSION, SOFTWARE_NAME
from services.contact_service import ContactService
from services.event_service import EventService
from services.settings_service import SettingsService
from services.auth_service import AuthService
from services.api_token_service import ApiTokenService
from services.api_scopes import ALL_SCOPES, PROTECTED_SETTING_KEYS, mask_setting
from services.embeddings import EmbeddingService
from .models import (
    ContactOut, ContactCreate, ContactUpdate, ContactOcrOut,
    EventOut, EventCreate, EventUpdate, HealthOut, AuthTokenOut, AuthTokenRequest,
    ServerConfigOut, AuthLogOut, StatsOut, ErrorOut, SystemLogOut,
)
from .auth import get_auth_context, get_current_token
from .logging import LOG_QUEUE
import vobject

api_router = APIRouter(tags=["API 接口"])
_start_time = time.time()
_logger = logging.getLogger("api")


def _vcard_to_contact_out(raw: str) -> ContactOut | None:
    """Convert a vCard string to ContactOut."""
    try:
        uid = full_name = email = phone = groups = address = org = note = photo = ""
        for line in raw.splitlines():
            ul = line.upper()
            if ul.startswith("UID:"):
                uid = line[4:].strip()
            elif ul.startswith("FN:"):
                full_name = line[3:].strip()
            elif ul.startswith("EMAIL"):
                email = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("TEL"):
                phone = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("CATEGORIES"):
                groups = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("ADR"):
                address = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("ORG"):
                org = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("NOTE"):
                note = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("PHOTO"):
                photo = line.split(":", 1)[-1].strip() if ":" in line else ""
        if not uid:
            _logger.error("_vcard_to_contact_out: vCard 缺少 UID 行，无法解析:\n%s", raw[:300])
            return None
        groups = groups.replace("\\;", ";").replace("\\,", ",")
        return ContactOut(uid=uid, full_name=full_name, email=email, phone=phone,
                          groups=groups, address=address, org=org, note=note, photo=photo, vcard=raw)
    except Exception as e:
        _logger.error("_vcard_to_contact_out 异常: %s\n原始数据(前300字符): %s", e, raw[:300])
        return None


def _ical_to_event_out(raw: str) -> EventOut | None:
    """Convert an iCal string to EventOut."""
    try:
        uid = summary = dtstart = dtend = description = location = categories = rrule = ""
        all_day = False
        exdates = []
        reminders = []
        attachments = []
        in_valarm = False
        current_alarm = {}
        for line in raw.splitlines():
            ul = line.strip().upper()
            if ul == "BEGIN:VALARM":
                in_valarm = True
                current_alarm = {}
                continue
            if ul == "END:VALARM":
                if current_alarm:
                    reminders.append(current_alarm)
                in_valarm = False
                continue
            if in_valarm:
                if ":" in line:
                    k, v = line.split(":", 1)
                    k = k.strip().upper()
                    current_alarm[k] = v.strip()
                continue
            if ul.startswith("UID:"):
                uid = line.split(":", 1)[-1].strip()
            elif ul.startswith("SUMMARY"):
                summary = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("DTSTART"):
                dtstart = line.split(":", 1)[-1].strip() if ":" in line else ""
                if len(dtstart) <= 8:
                    all_day = True
            elif ul.startswith("DTEND"):
                dtend = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("DESCRIPTION") and not description:
                description = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("LOCATION"):
                location = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("CATEGORIES"):
                categories = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("RRULE"):
                rrule = line.split(":", 1)[-1].strip() if ":" in line else ""
            elif ul.startswith("EXDATE"):
                rest = line.split(":", 1)[-1].strip() if ":" in line else ""
                for value in rest.split(","):
                    value = value.strip()
                    if len(value) >= 8 and value[:8].isdigit():
                        date = f"{value[:4]}-{value[4:6]}-{value[6:8]}"
                        if date not in exdates:
                            exdates.append(date)
            elif ul.startswith("ATTACH"):
                rest = line.split(":", 1)[-1].strip() if ":" in line else ""
                attachments.append({"raw": rest})
            elif ul.startswith("X-PERSONALDAV-ATTACH"):
                rest = line.split(":", 1)[-1].strip() if ":" in line else ""
                if rest.upper() == "REF":
                    name = "附件"
                    fmttype = "application/octet-stream"
                    filepath = ""
                    for p in line.split(";")[1:]:
                        k, _, v = p.partition("=")
                        if k.upper() == "FILENAME":
                            name = v
                        elif k.upper() == "FMTTYPE":
                            fmttype = v
                        elif k.upper() == "X-FILEPATH":
                            filepath = v.split(":")[0] if ":" in v else v
                    attachments.append({"name": name, "fmttype": fmttype, "filepath": filepath})
        if not uid:
            _logger.error("_ical_to_event_out: iCal 缺少 UID 行:\n%s", raw[:300])
            return None
        return EventOut(uid=uid, summary=summary, dtstart=dtstart, dtend=dtend,
                        all_day=all_day, description=description, location=location,
                        categories=categories, rrule=rrule, exdates=exdates,
                        reminders=reminders, attachments=attachments, ical=raw)
    except Exception as e:
        _logger.error("_ical_to_event_out 异常: %s\n原始数据(前300字符): %s", e, raw[:300])
        return None


def _escape_ical_val(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", "\\n")


def _format_ical_dt(v: str, all_day: bool = False) -> str:
    """Format a datetime string to iCal format (YYYYMMDD or YYYYMMDDTHHMMSS)."""
    if not v:
        return ""
    s = v.replace("-", "").replace(":", "").replace("T", "")
    if all_day:
        return s[:8]
    if "T" in v or len(s) > 8:
        if len(s) == 10:  # YYYYMMDDHH → YYYYMMDDTHHMMSS
            s = s[:8] + "T" + s[8:] + "00"
        elif len(s) == 12:  # YYYYMMDDHHMM → YYYYMMDDTHHMMSS
            s = s[:8] + "T" + s[8:12] + "00"
        elif len(s) == 14 and not s[8:9] == "T":
            s = s[:8] + "T" + s[8:14]
    return s


def _format_exdate(value: str, all_day: bool, dtstart: str) -> str:
    raw = str(value or "").replace("-", "").replace(":", "").replace("T", "")
    date_part = raw[:8] if len(raw) >= 8 else ""
    if not date_part:
        return ""
    if all_day:
        return date_part
    start = _format_ical_dt(dtstart, False)
    time_part = start[9:15] if len(start) >= 15 else "000000"
    return f"{date_part}T{time_part}"


def _event_fields_to_ical(fields: EventCreate | EventUpdate, uid: str = "") -> str:
    """Build iCalendar string from structured event fields."""
    ical = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//PersonalDAV\r\nBEGIN:VEVENT\r\n"
    if uid:
        ical += f"UID:{uid}\r\n"
    else:
        ical += f"UID:{int(__import__('time').time() * 1000)}-{__import__('secrets').token_hex(4)}@personaldav\r\n"
        ical += "STATUS:CONFIRMED\r\n"

    all_day = getattr(fields, 'all_day', False)
    ds = fields.dtstart if fields.dtstart else ""
    de = fields.dtend if fields.dtend else ""
    if all_day and de:
        try:
            import datetime
            d = datetime.date(int(de[:4]), int(de[5:7]), int(de[7:9]))
            d += datetime.timedelta(days=1)
            de = d.strftime("%Y-%m-%d")
        except Exception:
            pass
    ical += f"DTSTART:{_format_ical_dt(ds, all_day)}\r\n"
    ical += f"DTEND:{_format_ical_dt(de, all_day)}\r\n"
    ical += f"SUMMARY:{_escape_ical_val(fields.summary or '')}\r\n"
    if fields.description:
        ical += f"DESCRIPTION:{_escape_ical_val(fields.description)}\r\n"
    if fields.location:
        ical += f"LOCATION:{_escape_ical_val(fields.location)}\r\n"
    if fields.categories:
        ical += f"CATEGORIES:{_escape_ical_val(fields.categories)}\r\n"
    if fields.rrule:
        ical += f"RRULE:{fields.rrule}\r\n"
    for exdate in (fields.exdates or []):
        formatted = _format_exdate(exdate, all_day, ds)
        if formatted:
            ical += f"EXDATE:{formatted}\r\n"
    for r in (fields.reminders or []):
        action = r.get("ACTION") or r.get("action") or "DISPLAY"
        trigger = r.get("TRIGGER") or r.get("trigger") or ""
        if not trigger and "trigger_type" in r:
            tv = int(r.get("trigger_value", 15))
            tt = r.get("trigger_type", "before")
            if tt == "after":
                trigger = f"PT{tv}M"
            else:
                d = tv // 1440
                h = (tv % 1440) // 60
                m = tv % 60
                trigger = "-P" + (f"{d}D" if d else "") + ("T" if (h or m) else "") + (f"{h}H" if h else "") + (f"{m}M" if m else "")
                if not d and not h and not m:
                    trigger = "-PT0M"
        if trigger:
            ical += "BEGIN:VALARM\r\n"
            ical += f"ACTION:{action}\r\n"
            ical += f"TRIGGER:{trigger}\r\n"
            ical += "END:VALARM\r\n"
    for a in (fields.attachments or []):
        url = a.get("url") or a.get("raw") or ""
        filepath = a.get("filepath") or ""
        name = a.get("name", "attachment.bin")
        if filepath:
            fmttype = a.get("fmttype", "application/octet-stream")
            ical += f"X-PERSONALDAV-ATTACH;FMTTYPE={fmttype};FILENAME={_escape_ical_val(name)};X-FILEPATH={filepath}:REF\r\n"
        elif url.startswith("data:"):
            _, b64 = url.split(",", 1)
            mime = "application/octet-stream"
            import re as _re
            m = _re.search(r":(.*?);", url)
            if m:
                mime = m.group(1)
            ical += f"ATTACH;VALUE=BINARY;ENCODING=BASE64;FMTTYPE={mime};FILENAME={_escape_ical_val(name)}:{b64}\r\n"
        elif url:
            ical += f"ATTACH:{url}\r\n"
    ical += "END:VEVENT\r\nEND:VCALENDAR\r\n"
    return ical


# ── Health ──────────────────────────────────────────────────────

@api_router.get("/health", response_model=HealthOut, summary="服务器健康检查")
async def health():
    """返回服务器运行状态、版本号、运行时长、联系人/事件数量。"""
    cs = ContactService()
    es = EventService()
    contacts_count, events_count = await asyncio.gather(
        asyncio.to_thread(cs.count),
        asyncio.to_thread(es.count),
    )
    return HealthOut(
        status="ok", version=SOFTWARE_VERSION,
        uptime=time.time() - _start_time,
        contacts_count=contacts_count,
        events_count=events_count,
    )


# ── Auth / Token ────────────────────────────────────────────────

@api_router.post("/auth/token", response_model=AuthTokenOut, summary="获取访问令牌")
async def get_token(body: AuthTokenRequest, request: Request):
    """用管理员密码换取 Bearer Token，后续请求携带此令牌即可通过鉴权。"""
    svc = AuthService()
    client_ip = request.client.host if request.client else "127.0.0.1"
    ua = request.headers.get("user-agent", "")
    fp = body.fingerprint

    # 浏览器指纹检查
    if fp:
        fp_allowed = await asyncio.to_thread(svc.check_fingerprint, fp)
        if not fp_allowed:
            await asyncio.to_thread(svc.log_auth, False, client_ip, "WebUI", "浏览器指纹被拒绝", user_agent=ua, fingerprint=fp)
            raise HTTPException(403, "浏览器指纹被拒绝")

    from services.user_service import UserService
    user_svc = UserService()
    if user_svc.is_multi_user_enabled():
        user = None
        if body.username.strip():
            user = await asyncio.to_thread(user_svc.verify_credentials, body.username, body.password)
        else:
            # 兼容旧客户端：未填用户名时允许用全局主密码登录首位管理员。
            if await asyncio.to_thread(svc.verify_password, body.password):
                user = user_svc.get_admin()
        if not user:
            await asyncio.to_thread(svc.log_auth, False, client_ip, "WebUI", "用户名或密码错误", user_agent=ua, fingerprint=fp)
            raise HTTPException(401, "用户名或密码错误")
        if user_svc.mfa_status(user["id"]).get("enabled"):
            if not user_svc.verify_mfa_code(user["id"], body.totp_code):
                await asyncio.to_thread(svc.log_auth, False, client_ip, "WebUI", f"双重验证失败: {user['username']}", user_agent=ua, fingerprint=fp)
                raise HTTPException(401, "需要双重验证码或验证码错误")
        scopes = sorted(user_svc.role_scopes(user["role"]))
        from services.api_token_service import ApiTokenService
        token = ApiTokenService().create_token(
            scopes,
            note=f"WebUI session: {user['username']}",
            user_id=user["id"],
        )["token"]
        await asyncio.to_thread(svc.log_auth, True, client_ip, "WebUI", f"用户登录成功: {user['username']}", user_agent=ua, fingerprint=fp)
        return AuthTokenOut(token=token, scopes=scopes, username=user["username"], role=user["role"])

    # 单用户模式：IP 本机免密或未设密码时直接放行
    bypass = await asyncio.to_thread(svc.ip_bypasses_auth, client_ip)
    pw_not_required = await asyncio.to_thread(svc.is_password_required)
    if bypass or not pw_not_required:
        token = svc.get_mcp_token()
        await asyncio.to_thread(svc.log_auth, True, client_ip, "WebUI", "IP 免密放行", user_agent=ua, fingerprint=fp)
        return AuthTokenOut(token=token, scopes=sorted(ALL_SCOPES))

    pw_ok = await asyncio.to_thread(svc.verify_password, body.password)
    if not pw_ok:
        await asyncio.to_thread(svc.log_auth, False, client_ip, "WebUI", "密码错误", user_agent=ua, fingerprint=fp)
        raise HTTPException(401, "密码错误")
    token = svc.get_mcp_token()
    if not token:
        await asyncio.to_thread(svc.log_auth, False, client_ip, "WebUI", "未设置密码无法生成令牌", user_agent=ua, fingerprint=fp)
        raise HTTPException(403, "未设置密码，无法生成令牌")
    await asyncio.to_thread(svc.log_auth, True, client_ip, "WebUI", "密码登录成功", user_agent=ua, fingerprint=fp)
    return AuthTokenOut(token=token, scopes=sorted(ALL_SCOPES))


# ── Contacts ────────────────────────────────────────────────────

def _contact_fields_to_vcard(fields: ContactCreate | ContactUpdate, uid: str = "") -> str:
    """Build vCard string from structured contact fields."""
    vcard = "BEGIN:VCARD\r\nVERSION:3.0\r\n"
    if uid:
        vcard += f"UID:{uid}\r\n"
    vcard += f"FN:{fields.full_name}\r\nN:{fields.full_name};;;\r\n"
    if fields.email:
        vcard += f"EMAIL:{fields.email}\r\n"
    if fields.phone:
        vcard += f"TEL:{fields.phone}\r\n"
    if fields.groups:
        vcard += f"CATEGORIES:{fields.groups}\r\n"
    if fields.address:
        vcard += f"ADR:{fields.address}\r\n"
    if fields.org:
        vcard += f"ORG:{fields.org}\r\n"
    if fields.note:
        vcard += f"NOTE:{fields.note}\r\n"
    if fields.photo:
        vcard += f"PHOTO;ENCODING=BASE64;TYPE=JPEG:{fields.photo}\r\n"
    vcard += "END:VCARD\r\n"
    return vcard


def _is_contact_field_set(v: str | None) -> bool:
    return v is not None and v != ""


def _split_groups(value: str) -> list[str]:
    value = str(value or "").replace("\\;", ";").replace("\\,", ",")
    return [g.strip() for g in re.split(r"[;,；，]", value) if g.strip()]


@api_router.get("/contacts", summary="列出所有联系人")
async def list_contacts(
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    group: str = Query("", description="按分组精确筛选"),
    token: str = Depends(get_current_token),
):
    """返回联系人的摘要列表（姓名、邮箱、电话、分组），支持分页和分组筛选。"""
    svc = ContactService()
    if group:
        raw_list, total = await asyncio.to_thread(
            svc.get_all_raw_paginated_by_group, group, offset, limit
        )
    else:
        raw_list, total = await asyncio.to_thread(svc.get_all_raw_paginated, offset, limit)
    items = [o for r in raw_list if (o := _vcard_to_contact_out(r))]
    return {"items": items, "total": total}


# ── Contacts Search (MUST be before {uid} routes) ───────────

@api_router.get("/contacts/search", summary="搜索联系人")
async def search_contacts(
    q: str = Query("", description="关键词"),
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    group: str = Query("", description="按分组精确筛选"),
    token: str = Depends(get_current_token),
):
    svc = EmbeddingService()
    all_results = await asyncio.to_thread(svc.search_contacts, q, 100000)
    if group:
        all_results = [
            item for item in all_results
            if group in _split_groups(item.get("groups", ""))
        ]
    total = len(all_results)
    items = all_results[offset:offset + limit]
    return {"items": items, "total": total}


@api_router.get("/contacts/groups", summary="列出联系人分组")
async def list_contact_groups(token: str = Depends(get_current_token)):
    svc = ContactService()
    groups = await asyncio.to_thread(svc.get_groups)
    return {"groups": groups}


# ── Events Search (MUST be before {uid} routes) ─────────────

@api_router.get("/events/search", summary="搜索事件")
async def search_events(
    q: str = Query("", description="关键词"),
    date_from: str = Query("", description="起始时间"),
    date_to: str = Query("", description="结束时间"),
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    token: str = Depends(get_current_token),
):
    svc = EmbeddingService()
    all_results = await asyncio.to_thread(svc.search_events, q, date_from=date_from, date_to=date_to, top_k=100000)
    total = len(all_results)
    items = all_results[offset:offset + limit]
    return {"items": items, "total": total}


@api_router.get("/contacts/{uid}", response_model=ContactOut, summary="获取单个联系人")
async def get_contact(uid: str, token: str = Depends(get_current_token)):
    """根据 UID 获取联系人的完整 vCard 数据。"""
    svc = ContactService()
    raw = await asyncio.to_thread(svc.get_by_uid, uid)
    if not raw:
        _logger.warning("get_contact: UID=%s 不存在", uid)
        raise HTTPException(404, "联系人不存在")
    out = _vcard_to_contact_out(raw)
    if not out:
        _logger.error("get_contact: UID=%s 解析失败, raw前300字符:\n%s", uid, raw[:300])
        raise HTTPException(500, f"解析联系人失败 (UID={uid})")
    return out


@api_router.post("/contacts/ocr", response_model=ContactOcrOut, summary="识别名片图片")
async def ocr_contact_card(
    file: UploadFile = File(...),
    token: str = Depends(get_current_token),
):
    """使用可选 OCR 引擎识别名片，返回预填字段，用户确认后再保存。"""
    if SettingsService().get_setting("ocr_enabled", "False") != "True":
        raise HTTPException(403, "名片识别未启用，请先在设置中开启")
    data = await file.read(10 * 1024 * 1024 + 1)
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(413, "名片图片不能超过 10 MB")
    if not data:
        raise HTTPException(400, "图片为空")
    try:
        from services.ocr_service import OcrService, OcrUnavailable
        result = await asyncio.to_thread(OcrService().recognize, data)
    except OcrUnavailable as exc:
        raise HTTPException(503, str(exc))
    except ValueError as exc:
        raise HTTPException(415, str(exc))
    except Exception as exc:
        _logger.exception("名片 OCR 失败")
        raise HTTPException(500, f"名片识别失败: {exc}")
    return ContactOcrOut(**result)


@api_router.post("/contacts", response_model=dict, summary="创建联系人")
async def create_contact(body: ContactCreate, token: str = Depends(get_current_token)):
    """通过结构化字段创建联系人，后端自动构建 vCard。"""
    vcard = _contact_fields_to_vcard(body)
    svc = ContactService()
    uid, op = await asyncio.to_thread(svc.add_contact, vcard)
    if uid is None:
        raise HTTPException(400, f"创建联系人失败: {op}")
    return {"uid": uid, "operation": op}


@api_router.post("/contacts/import", response_model=dict, summary="从 vCard 导入联系人")
async def import_contact(body: dict, token: str = Depends(get_current_token)):
    """传入完整的 vCard 文本创建联系人（用于 .vcf 文件导入）。支持多联系人 VCF。"""
    vcard_data = body.get("vcard_data", "")
    if not vcard_data:
        raise HTTPException(400, "缺少 vcard_data")
    svc = ContactService()
    # 支持多联系人 VCF
    vcards = re.split(r'(?=BEGIN:VCARD)', vcard_data)
    vcards = [v.strip() for v in vcards if v.strip()]
    if len(vcards) > 1:
        results = []
        for v in vcards:
            uid, op = await asyncio.to_thread(svc.add_contact, v)
            if uid:
                results.append({"uid": uid, "operation": op})
        return {"results": results, "count": len(results)}
    uid, op = await asyncio.to_thread(svc.add_contact, vcard_data)
    if uid is None:
        raise HTTPException(400, f"导入联系人失败: {op}")
    return {"uid": uid, "operation": op, "count": 1}


@api_router.put("/contacts/{uid}", response_model=dict, summary="更新联系人")
async def update_contact(uid: str, body: ContactUpdate, token: str = Depends(get_current_token)):
    """通过结构化字段更新联系人，后端自动构建 vCard。"""
    svc = ContactService()
    try:
        existing = await asyncio.to_thread(svc.get_by_uid, uid)
        if not existing:
            raise HTTPException(404, "联系人不存在")
        out = _vcard_to_contact_out(existing)
        merged = ContactCreate(
            full_name=body.full_name if _is_contact_field_set(body.full_name) else (out.full_name if out else ""),
            email=body.email if _is_contact_field_set(body.email) else (out.email if out else ""),
            phone=body.phone if _is_contact_field_set(body.phone) else (out.phone if out else ""),
            groups=body.groups if _is_contact_field_set(body.groups) else (out.groups if out else ""),
            address=body.address if _is_contact_field_set(body.address) else (out.address if out else ""),
            org=body.org if _is_contact_field_set(body.org) else (out.org if out else ""),
            note=body.note if _is_contact_field_set(body.note) else (out.note if out else ""),
            photo=body.photo if _is_contact_field_set(body.photo) else (out.photo if out else ""),
        )
        vcard = _contact_fields_to_vcard(merged, uid=uid)
        new_uid, op = await asyncio.to_thread(svc.add_contact, vcard, True)
        if new_uid is None:
            _logger.error("update_contact uid=%s 失败: %s", uid, op)
            raise HTTPException(400, f"更新联系人失败: {op}")
        return {"uid": new_uid, "operation": op}
    except HTTPException:
        raise
    except Exception as e:
        _logger.error("update_contact uid=%s 异常: %s", uid, e)
        raise HTTPException(500, f"更新联系人异常: {e}")


@api_router.delete("/contacts/{uid}", response_model=dict, summary="删除联系人")
async def delete_contact(uid: str, token: str = Depends(get_current_token)):
    """删除指定 UID 的联系人。"""
    svc = ContactService()
    existing = await asyncio.to_thread(svc.get_by_uid, uid)
    if not existing:
        raise HTTPException(404, "联系人不存在")
    ok = await asyncio.to_thread(svc.delete, uid)
    return {"deleted": ok}


# ── Events ──────────────────────────────────────────────────────

@api_router.get("/events", summary="列出所有事件")
async def list_events(
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=1000),
    date_from: str = Query("", description="起始日期 YYYYMMDD"),
    date_to: str = Query("", description="结束日期 YYYYMMDD（不含）"),
    token: str = Depends(get_current_token),
):
    """返回日历事件的摘要列表（标题、起止时间），支持分页和日期范围筛选。"""
    svc = EventService()
    if date_from and date_to:
        raw_list = await asyncio.to_thread(svc.get_raw_by_dtstart_range, date_from, date_to)
        items = [o for r in raw_list if (o := _ical_to_event_out(r))]
        return {"items": items, "total": len(items)}
    raw_list, total = await asyncio.to_thread(svc.get_all_raw_paginated, offset, limit)
    items = [o for r in raw_list if (o := _ical_to_event_out(r))]
    return {"items": items, "total": total}


@api_router.get("/events/suggest", summary="推荐空闲会议时间")
async def suggest_event_times(
    date_from: str = Query(..., description="起始日期 YYYY-MM-DD"),
    date_to: str = Query(..., description="结束日期 YYYY-MM-DD"),
    duration: int = Query(60, ge=15, le=480, description="会议时长（分钟）"),
    work_start: int = Query(9, ge=0, le=23),
    work_end: int = Query(18, ge=1, le=24),
    include_weekends: bool = Query(False),
    limit: int = Query(5, ge=1, le=20),
    token: str = Depends(get_current_token),
):
    """根据已有日程推荐空闲时段，仅返回建议，不创建事件。"""
    from services.scheduling_service import SchedulingError, SchedulingService
    try:
        slots = await asyncio.to_thread(
            SchedulingService().suggest,
            date_from, date_to, duration, work_start, work_end, include_weekends, limit,
        )
    except SchedulingError as exc:
        raise HTTPException(400, str(exc))
    return {"items": slots}


@api_router.get("/events/{uid}", response_model=EventOut, summary="获取单个事件")
async def get_event(uid: str, token: str = Depends(get_current_token)):
    """根据 UID 获取事件的完整 iCalendar 数据。"""
    svc = EventService()
    raw = await asyncio.to_thread(svc.get_by_uid, uid)
    if not raw:
        _logger.warning("get_event: UID=%s 不存在", uid)
        raise HTTPException(404, "事件不存在")
    out = _ical_to_event_out(raw)
    if not out:
        _logger.error("get_event: UID=%s 解析失败, raw前300字符:\n%s", uid, raw[:300])
        raise HTTPException(500, f"解析事件失败 (UID={uid})")
    return out


def _is_event_field_set(v):
    return v is not None and v != ""


@api_router.post("/events", response_model=dict, summary="创建事件")
async def create_event(body: EventCreate, token: str = Depends(get_current_token)):
    """通过结构化字段创建事件，后端自动构建 iCalendar。"""
    ical = _event_fields_to_ical(body)
    svc = EventService()
    uid, op = await asyncio.to_thread(svc.add_event, ical)
    if uid is None:
        raise HTTPException(400, f"创建事件失败: {op}")
    return {"uid": uid, "operation": op}


@api_router.get("/events/export", summary="导出事件为 .ics 文件")
async def export_events(
    uids: str = Query("", description="UID列表，逗号分隔；为空时使用 date_from/date_to"),
    date_from: str = Query("", description="起始日期 YYYYMMDD"),
    date_to: str = Query("", description="结束日期 YYYYMMDD"),
    token: str = Depends(get_current_token),
):
    """根据 UID 列表或日期范围导出事件，返回 .ics 文件。"""
    svc = EventService()

    def _fetch():
        raw_list = []
        if uids:
            uid_list = [u.strip() for u in uids.split(",") if u.strip()]
            for uid in uid_list:
                r = svc.get_by_uid(uid)
                if r:
                    raw_list.append(r)
        elif date_from and date_to:
            raw_list = svc.get_raw_by_dtstart_range(date_from, date_to)
        else:
            raw_list, _ = svc.get_all_raw_paginated(0, 1000)
        return raw_list

    raw_list = await asyncio.to_thread(_fetch)
    vevents = "\r\n".join(r for r in raw_list if r)
    ics = f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//PersonalDAV//CN\r\n{vevents}\r\nEND:VCALENDAR"
    return Response(
        content=ics,
        media_type="text/calendar;charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="events.ics"'},
    )


@api_router.post("/events/import", response_model=dict, summary="从 iCalendar 导入事件")
async def import_event(body: dict, token: str = Depends(get_current_token)):
    """传入完整的 iCalendar 文本创建事件（用于 .ics 文件导入）。支持多事件 VCALENDAR。"""
    ical_data = body.get("ical_data", "")
    if not ical_data:
        raise HTTPException(400, "缺少 ical_data")
    svc = EventService()
    try:
        comp = vobject.readOne(ical_data)
        if comp.name == 'VCALENDAR':
            vevents = comp.contents.get('vevent', [])
            if len(vevents) > 1:
                results = []
                for ev in vevents:
                    single = vobject.iCalendar()
                    single.add(ev)
                    uid, op = await asyncio.to_thread(svc.add_event, single.serialize())
                    if uid:
                        results.append({"uid": uid, "operation": op})
                return {"results": results, "count": len(results)}
        uid, op = await asyncio.to_thread(svc.add_event, ical_data)
        if uid is None:
            raise HTTPException(400, f"导入事件失败: {op}")
        return {"uid": uid, "operation": op, "count": 1}
    except Exception as e:
        _logger.error("import_event 解析失败: %s", e)
        uid, op = await asyncio.to_thread(svc.add_event, ical_data)
        if uid is None:
            raise HTTPException(400, f"导入事件失败: {op}")
        return {"uid": uid, "operation": op}


@api_router.put("/events/{uid}", response_model=dict, summary="更新事件")
async def update_event(uid: str, body: EventUpdate, token: str = Depends(get_current_token)):
    """通过结构化字段更新事件，后端自动构建 iCalendar。"""
    svc = EventService()
    try:
        existing = await asyncio.to_thread(svc.get_by_uid, uid)
        if not existing:
            raise HTTPException(404, "事件不存在")
        out = _ical_to_event_out(existing)
        merged = EventCreate(
            summary=body.summary if _is_event_field_set(body.summary) else (out.summary if out else ""),
            dtstart=body.dtstart if _is_event_field_set(body.dtstart) else (out.dtstart if out else ""),
            dtend=body.dtend if _is_event_field_set(body.dtend) else (out.dtend if out else ""),
            all_day=body.all_day if body.all_day is not None else (out.all_day if out else False),
            description=body.description if _is_event_field_set(body.description) else (out.description if out else ""),
            location=body.location if _is_event_field_set(body.location) else (out.location if out else ""),
            categories=body.categories if _is_event_field_set(body.categories) else (out.categories if out else ""),
            rrule=body.rrule if _is_event_field_set(body.rrule) else (out.rrule if out else ""),
            exdates=body.exdates if body.exdates is not None else (out.exdates if out else []),
            reminders=body.reminders if body.reminders is not None else (out.reminders if out else []),
            attachments=body.attachments if body.attachments is not None else (out.attachments if out else []),
        )
        ical = _event_fields_to_ical(merged, uid=uid)
        new_uid, op = await asyncio.to_thread(svc.add_event, ical, True)
        if new_uid is None:
            _logger.error("update_event uid=%s 失败: %s", uid, op)
            raise HTTPException(400, f"更新事件失败: {op}")
        return {"uid": new_uid, "operation": op}
    except HTTPException:
        raise
    except Exception as e:
        _logger.error("update_event uid=%s 异常: %s", uid, e)
        raise HTTPException(500, f"更新事件异常: {e}")


@api_router.delete("/events/{uid}", response_model=dict, summary="删除事件")
async def delete_event(uid: str, token: str = Depends(get_current_token)):
    """删除指定 UID 的事件。"""
    svc = EventService()
    existing = await asyncio.to_thread(svc.get_by_uid, uid)
    if not existing:
        raise HTTPException(404, "事件不存在")
    ok = await asyncio.to_thread(svc.delete, uid)
    return {"deleted": ok}


# ── Settings ───────────────────────────────────────────────────

@api_router.get("/settings", summary="获取所有设置")
async def list_settings(token: str = Depends(get_current_token)):
    s = SettingsService()
    settings = s.get_all_settings()
    return {key: mask_setting(key, value) for key, value in settings.items()}


@api_router.get("/settings/{key}", summary="获取单个设置")
async def get_setting(key: str, token: str = Depends(get_current_token)):
    s = SettingsService()
    val = s.get_setting(key, None)
    if val is None:
        raise HTTPException(404, "设置不存在")
    return {"key": key, "value": mask_setting(key, val)}


@api_router.put("/settings/{key}", summary="更新设置")
async def update_setting(key: str, body: dict, token: str = Depends(get_current_token)):
    if key in PROTECTED_SETTING_KEYS:
        raise HTTPException(403, "该设置不支持通过 API 修改")
    s = SettingsService()
    s.set_setting(key, body.get("value", ""))
    return {"key": key, "updated": True}


# ── Server Config ─────────────────────────────────────────────

@api_router.get("/server/config", response_model=ServerConfigOut, summary="服务器配置信息")
async def server_config(token: str = Depends(get_current_token)):
    s = SettingsService()
    return ServerConfigOut(
        host=s.get_setting("default_host", "127.0.0.1"),
        port=int(s.get_setting("default_port", "8000")),
        db_path=s.get_setting("db_path", "data/dav_data.db"),
        dav_root=s.get_setting("dav_root", "./dav_root"),
        log_level=s.get_setting("log_level", "INFO"),
        mcp_enabled=s.get_setting("mcp_enabled", "False") == "True",
        mcp_port=int(s.get_setting("mcp_port", "8100")),
        mcp_safety_mode=s.get_setting("mcp_safety_mode", "confirm"),
        mcp_readonly=s.get_setting("mcp_readonly", "False") == "True",
        server_protocol=s.get_setting("server_protocol", "http_https"),
        ssl_enabled=s.get_setting("ssl_enabled", "False") == "True",
    )


# ── Auth Logs ──────────────────────────────────────────────────

@api_router.get("/auth/logs", response_model=list[AuthLogOut], summary="获取鉴权日志")
async def auth_logs(
    limit: int = Query(100, description="返回条数"),
    protocol: str = Query("", description="协议筛选"),
    token: str = Depends(get_current_token),
):
    svc = AuthService()
    return svc.get_auth_logs_filtered(protocol=protocol, limit=limit)


@api_router.get("/logs", response_model=list[SystemLogOut], summary="获取系统运行日志")
async def system_logs(token: str = Depends(get_current_token)):
    """获取内存中最近的系统日志。"""
    return list(LOG_QUEUE.queue)


# ── Stats ──────────────────────────────────────────────────────

@api_router.get("/stats", response_model=StatsOut, summary="服务器统计信息")
async def stats(token: str = Depends(get_current_token)):
    from services.stats_service import StatsService
    from services.system_metrics import metrics_snapshot
    data = await asyncio.to_thread(StatsService().collect)
    data.update(await asyncio.to_thread(metrics_snapshot))
    return StatsOut(
        **data,
        uptime=time.time() - _start_time,
        version=SOFTWARE_VERSION,
    )


@api_router.get("/trash", summary="回收站列表")
async def trash_list(token: str = Depends(get_current_token)):
    from services.trash_service import TrashService
    return {"items": TrashService.list_items()}


@api_router.post("/trash/restore", summary="从回收站还原")
async def trash_restore(
    uuid: str = Query(...), 
    target_path: str = Query(None), 
    conflict_strategy: str = Query("error"),
    token: str = Depends(get_current_token)
):
    from services.trash_service import TrashService
    try:
        ok = TrashService.restore(uuid, target_path=target_path, conflict_strategy=conflict_strategy)
    except FileExistsError as e:
        raise HTTPException(409, str(e))
    if not ok:
        raise HTTPException(404, "条目不存在")
    return {"restored": True}


@api_router.delete("/trash", summary="永久删除回收站条目")
async def trash_delete(uuid: str = Query(...), token: str = Depends(get_current_token)):
    from services.trash_service import TrashService
    ok = TrashService.permanent_delete(uuid)
    if not ok:
        raise HTTPException(404, "条目不存在")
    return {"deleted": True}


@api_router.post("/trash/purge", summary="清理过期回收站条目")
async def trash_purge(days: int = Query(30), token: str = Depends(get_current_token)):
    from services.trash_service import TrashService
    TrashService.purge(days)
    return {"purged": True}

@api_router.get("/auth/tokens", summary="列出 API 令牌（不含原始令牌）")
async def list_api_tokens(request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    svc = UserService()
    ctx = get_auth_context(request)
    user_id = ctx.user_id if (svc.is_multi_user_enabled() and ctx) else None
    return ApiTokenService().list_tokens(user_id=user_id)

@api_router.post("/auth/tokens", summary="创建 API 令牌")
async def create_api_token(body: dict, request: Request, token: str = Depends(get_current_token)):
    raw_scopes = body.get("scopes", [])
    if not isinstance(raw_scopes, list):
        raise HTTPException(400, "scopes 必须是数组")
    scopes = [s for s in raw_scopes if isinstance(s, str)]
    if not scopes:
        raise HTTPException(400, "至少需要选择一个权限")

    unknown = sorted(set(scopes) - ALL_SCOPES)
    if unknown:
        raise HTTPException(400, f"未知权限: {', '.join(unknown)}")

    ctx = get_auth_context(request)
    if ctx is None:
        raise HTTPException(401, "Authorization required")
    if ctx.scopes is not None:
        forbidden = sorted(set(scopes) - ctx.scopes)
        if forbidden:
            raise HTTPException(403, f"不能授予当前令牌没有的权限: {', '.join(forbidden)}")

    scopes = list(dict.fromkeys(scopes))
    note = body.get("note", "")
    expires_at = body.get("expires_at", "")
    from services.user_service import UserService
    us = UserService()
    user_id = ctx.user_id if us.is_multi_user_enabled() else ""
    if us.is_multi_user_enabled() and not user_id:
        raise HTTPException(401, "当前令牌没有绑定用户")
    result = ApiTokenService().create_token(scopes, note, expires_at, user_id=user_id or "")
    return result

@api_router.delete("/auth/tokens/{token_id}", summary="删除 API 令牌")
async def delete_api_token(token_id: str, request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    us = UserService()
    ctx = get_auth_context(request)
    user_id = ctx.user_id if (us.is_multi_user_enabled() and ctx) else None
    ApiTokenService().delete_token(token_id, user_id=user_id)
    return {"deleted": True}

@api_router.put("/auth/tokens/{token_id}/note", summary="更新 API 令牌备注")
async def update_api_token_note(token_id: str, body: dict, request: Request, token: str = Depends(get_current_token)):
    note = body.get("note", "")
    from services.user_service import UserService
    us = UserService()
    ctx = get_auth_context(request)
    user_id = ctx.user_id if (us.is_multi_user_enabled() and ctx) else None
    ApiTokenService().update_token_note(token_id, note, user_id=user_id)
    return {"updated": True}


@api_router.get("/users", summary="列出用户（多用户模式）")
async def list_users(token: str = Depends(get_current_token)):
    from services.user_service import UserService
    return UserService().list_users()


@api_router.post("/users", summary="创建用户（多用户模式）")
async def create_user(body: dict, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    try:
        user = UserService().create_user(
            username=str(body.get("username", "")),
            password=str(body.get("password", "")),
            role=str(body.get("role", "viewer")),
            display_name=str(body.get("display_name", "")),
            quota_mb=body.get("quota_mb"),
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return user


@api_router.put("/users/{user_id}", summary="更新用户（多角色/密码/空间）")
async def update_user(user_id: str, body: dict, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    fields = {k: body[k] for k in ("display_name", "role", "password", "is_active", "quota_mb") if k in body}
    try:
        return UserService().update_user(user_id, **fields)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@api_router.delete("/users/{user_id}", summary="删除用户")
async def delete_user(user_id: str, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    try:
        ok = UserService().delete_user(user_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if not ok:
        raise HTTPException(404, "用户不存在")
    return {"deleted": True}


@api_router.post("/users/{user_id}/reset-mfa", summary="管理员重置用户的双重验证与通行密钥")
async def reset_user_mfa(user_id: str, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    try:
        return await asyncio.to_thread(UserService().reset_mfa, user_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc))


@api_router.post("/auth/password", summary="当前用户修改自己的密码")
async def change_own_password(body: dict, request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    ctx = get_auth_context(request)
    if not ctx or not ctx.user_id:
        raise HTTPException(400, "单用户模式请在设置中修改访问密码")
    try:
        await asyncio.to_thread(
            UserService().change_password,
            ctx.user_id,
            str(body.get("old_password") or ""),
            str(body.get("new_password") or ""),
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"changed": True}


def _require_mfa_user(request: Request) -> str:
    ctx = get_auth_context(request)
    if not ctx or not ctx.user_id:
        raise HTTPException(400, "仅多用户模式支持双重验证")
    return ctx.user_id


@api_router.get("/backup/status", summary="自动备份状态与历史备份文件")
async def backup_status(token: str = Depends(get_current_token)):
    from services.backup_service import BackupService
    return await asyncio.to_thread(BackupService.status)


@api_router.post("/backup/run", summary="立即执行一次加密备份")
async def backup_run(token: str = Depends(get_current_token)):
    from services.backup_service import BackupService
    return await asyncio.to_thread(BackupService.run_backup, "manual")


@api_router.post("/backup/restore", summary="从备份文件恢复数据库和附件")
async def backup_restore(body: dict, token: str = Depends(get_current_token)):
    from services.backup_service import BackupService
    try:
        return await asyncio.to_thread(
            BackupService.restore,
            str(body.get("file") or ""),
            str(body.get("password") or ""),
        )
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@api_router.get("/plugins", summary="列出插件及加载状态")
async def list_plugins(token: str = Depends(get_current_token)):
    from services.plugin_manager import get_plugin_manager, _enabled_ids_from_settings
    mgr = get_plugin_manager()
    enabled_ids = _enabled_ids_from_settings()
    plugins = []
    for item in await asyncio.to_thread(mgr.list_plugins):
        entry = dict(item)
        entry["enabled"] = bool(entry.get("enabled_by_default") or entry["id"] in enabled_ids)
        plugins.append(entry)
    return {"plugins": plugins}


@api_router.post("/plugins/{plugin_id}/enable", summary="启用插件")
async def enable_plugin(plugin_id: str, token: str = Depends(get_current_token)):
    from services.plugin_manager import get_plugin_manager, PluginError
    try:
        record = await asyncio.to_thread(get_plugin_manager().set_enabled, plugin_id, True)
    except PluginError as exc:
        raise HTTPException(404, str(exc))
    result = record.to_dict()
    result["enabled"] = True
    return {"plugin": result}


@api_router.post("/plugins/{plugin_id}/disable", summary="停用插件")
async def disable_plugin(plugin_id: str, token: str = Depends(get_current_token)):
    from services.plugin_manager import get_plugin_manager, PluginError
    try:
        record = await asyncio.to_thread(get_plugin_manager().set_enabled, plugin_id, False)
    except PluginError as exc:
        raise HTTPException(404, str(exc))
    result = record.to_dict()
    result["enabled"] = False
    return {"plugin": result}


@api_router.post("/plugins/{plugin_id}/reload", summary="重新加载插件")
async def reload_plugin(plugin_id: str, token: str = Depends(get_current_token)):
    from services.plugin_manager import get_plugin_manager, PluginError
    mgr = get_plugin_manager()
    try:
        await asyncio.to_thread(mgr.scan)
        if not any(p.get("id") == plugin_id for p in mgr.list_plugins()):
            raise PluginError(f"插件不存在: {plugin_id}")
        record = await asyncio.to_thread(mgr.reload_plugin, plugin_id)
    except PluginError as exc:
        raise HTTPException(404, str(exc))
    result = record.to_dict()
    result["enabled"] = mgr.is_enabled(plugin_id)
    return {"plugin": result}


@api_router.get("/auth/setup/status", summary="首次启动是否需要创建管理员账户")
async def auth_setup_status():
    from services.user_service import UserService
    from services.settings_service import SettingsService
    has_users = await asyncio.to_thread(UserService().has_users)
    skipped = SettingsService().get_setting("web_admin_setup_skipped", "False") == "True"
    return {"needs_setup": (not has_users) and (not skipped), "has_users": has_users}


@api_router.post("/auth/setup/admin", summary="首次启动创建管理员账户")
async def auth_setup_admin(body: dict):
    from services.user_service import UserService
    try:
        user = await asyncio.to_thread(
            UserService().create_first_admin,
            str(body.get("username") or ""),
            str(body.get("password") or ""),
            str(body.get("display_name") or "管理员"),
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"created": True, "username": user["username"], "role": user["role"]}


@api_router.post("/auth/setup/skip", summary="暂不创建管理员（保持单用户模式）")
async def auth_setup_skip():
    from services.user_service import UserService
    from services.settings_service import SettingsService
    if await asyncio.to_thread(UserService().has_users):
        raise HTTPException(400, "管理员账户已存在")
    SettingsService().set_setting("web_admin_setup_skipped", "True")
    return {"skipped": True}


@api_router.get("/auth/me", summary="当前登录用户信息")
async def auth_me(request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    ctx = get_auth_context(request)
    if not ctx:
        return {"username": "", "role": "", "user_id": "", "single_user": True}
    username = ctx.username or ctx.auth_type
    role = ctx.role or ""
    if not ctx.user_id:
        # 单用户/豁免模式，返回占位身份便于前端显示
        return {
            "username": "管理员" if ctx.auth_type in ("bypass", "mcp", "basic") else "",
            "role": "admin",
            "user_id": "",
            "single_user": True,
        }
    return {
        "username": username,
        "role": role,
        "user_id": ctx.user_id,
        "single_user": not UserService().is_multi_user_enabled(),
    }


@api_router.get("/auth/mfa/status", summary="当前用户双重验证状态")
async def mfa_status(request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    return UserService().mfa_status(_require_mfa_user(request))


@api_router.post("/auth/mfa/setup", summary="生成 TOTP 双重验证密钥")
async def mfa_setup(request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    from services.totp import qr_data_url
    user_id = _require_mfa_user(request)
    try:
        result = UserService().setup_totp(user_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    try:
        result["qr_data_url"] = qr_data_url(result["uri"])
    except Exception:
        result["qr_data_url"] = ""
    return result


@api_router.post("/auth/mfa/enable", summary="验证并开启双重验证，返回一次性恢复码")
async def mfa_enable(body: dict, request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    user_id = _require_mfa_user(request)
    try:
        codes = UserService().enable_totp(user_id, str(body.get("code", "")))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"enabled": True, "recovery_codes": codes}


@api_router.post("/auth/mfa/disable", summary="关闭双重验证（需要当前密码）")
async def mfa_disable(body: dict, request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    user_id = _require_mfa_user(request)
    try:
        UserService().disable_totp(user_id, str(body.get("password", "")))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"enabled": False}


# ── WebAuthn 通行密钥（v4.0） ──

@api_router.get("/auth/webauthn/credentials", summary="列出当前用户的通行密钥")
async def list_webauthn_credentials(request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    return {"credentials": UserService().list_webauthn(_require_mfa_user(request))}


@api_router.post("/auth/webauthn/register/options", summary="获取通行密钥注册选项")
async def webauthn_register_options(request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    from services import webauthn as wa
    user_id = _require_mfa_user(request)
    user = UserService().get_user(user_id)
    if not user:
        raise HTTPException(404, "用户不存在")
    rp_id, origin = wa.rp_and_origin(dict(request.headers))
    return wa.registration_options(user, rp_id, origin, UserService().webauthn_credential_ids(user_id))


@api_router.post("/auth/webauthn/register/verify", summary="验证并保存通行密钥")
async def webauthn_register_verify(body: dict, request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    from services import webauthn as wa
    user_id = _require_mfa_user(request)
    credential = body.get("credential") or {}
    name = str(body.get("name") or "通行密钥")[:60]
    try:
        verified = await asyncio.to_thread(wa.verify_registration, credential, user_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    saved = UserService().add_webauthn(
        user_id, name, verified["credential_id"], verified["public_key"],
        verified["sign_count"], verified["transports"],
    )
    return {"credential": saved}


@api_router.delete("/auth/webauthn/credentials/{credential_id}", summary="删除通行密钥")
async def delete_webauthn_credential(credential_id: str, request: Request, token: str = Depends(get_current_token)):
    from services.user_service import UserService
    if not UserService().delete_webauthn(_require_mfa_user(request), credential_id):
        raise HTTPException(404, "通行密钥不存在")
    return {"deleted": True}


@api_router.post("/auth/webauthn/login/options", summary="获取通行密钥登录选项")
async def webauthn_login_options(body: dict, request: Request):
    from services.user_service import UserService
    from services import webauthn as wa
    username = str(body.get("username") or "").strip()
    user = UserService().get_by_username(username) if username else None
    if not user or not user.get("is_active"):
        raise HTTPException(401, "用户不存在或已停用")
    cred_ids = UserService().webauthn_credential_ids(user["id"])
    if not cred_ids:
        raise HTTPException(400, "该账户尚未添加通行密钥")
    rp_id, origin = wa.rp_and_origin(dict(request.headers))
    return wa.login_options(user, rp_id, origin, cred_ids)


@api_router.post("/auth/webauthn/login/verify", response_model=AuthTokenOut, summary="验证通行密钥并登录")
async def webauthn_login_verify(body: dict, request: Request):
    from services.user_service import UserService
    from services import webauthn as wa
    svc = AuthService()
    client_ip = request.client.host if request.client else "127.0.0.1"
    ua = request.headers.get("user-agent", "")
    username = str(body.get("username") or "").strip()
    credential = body.get("credential") or {}
    user = UserService().get_by_username(username) if username else None
    if not user or not user.get("is_active"):
        raise HTTPException(401, "用户不存在或已停用")
    raw_id = str((credential.get("id") or credential.get("rawId") or ""))
    stored = UserService().get_webauthn_for_user(raw_id, user["id"])
    if not stored:
        await asyncio.to_thread(svc.log_auth, False, client_ip, "WebUI", f"通行密钥不存在: {username}", user_agent=ua)
        raise HTTPException(401, "通行密钥不存在")
    try:
        result = await asyncio.to_thread(
            wa.verify_assertion, credential, stored["public_key"], stored["sign_count"], user["id"]
        )
    except ValueError as exc:
        await asyncio.to_thread(svc.log_auth, False, client_ip, "WebUI", f"通行密钥验证失败: {username}", user_agent=ua)
        raise HTTPException(401, str(exc))
    UserService().update_webauthn_sign_count(raw_id, result["sign_count"])
    scopes = sorted(UserService().role_scopes(user["role"]))
    from services.api_token_service import ApiTokenService
    token = ApiTokenService().create_token(
        scopes, note=f"WebUI session: {user['username']}", user_id=user["id"],
    )["token"]
    await asyncio.to_thread(svc.log_auth, True, client_ip, "WebUI", f"通行密钥登录成功: {username}", user_agent=ua)
    return AuthTokenOut(token=token, scopes=scopes, username=user["username"], role=user["role"])


def _apple_request_origin(request: Request) -> tuple[str, str, int]:
    """返回 (scheme, host, port)，优先使用当前请求的真实协议与端口。"""
    scheme = request.headers.get("x-forwarded-proto", request.url.scheme or "http").split(",")[0].strip()
    host = request.headers.get("x-forwarded-host", request.url.hostname or "localhost").split(",")[0].strip()
    port = request.url.port or (443 if scheme == "https" else 80)
    return scheme, host, port


@api_router.get("/apple/config", summary="生成 Apple 设备配置 (.mobileconfig)")
async def apple_config(
    request: Request,
    request_host: str = Query(None, alias="host"),
):
    scheme, request_hostname, port = _apple_request_origin(request)
    host = (request_host or request_hostname or "localhost").strip()
    if ":" in host and not host.startswith("["):
        host, _, port_text = host.rpartition(":")
        if port_text.isdigit():
            port = int(port_text)
    use_ssl = scheme == "https"
    url_suffix = "" if (use_ssl and port == 443) or (not use_ssl and port == 80) else f":{port}"

    payload_uuid = str(uuid.uuid4())
    carddav_uuid = str(uuid.uuid4())
    caldav_uuid = str(uuid.uuid4())

    ssl_true = 'true' if use_ssl else 'false'

    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>CalendarAccountDescription</key>
            <string>PersonalDAV 日历</string>
            <key>CalendarHostName</key>
            <string>{host}</string>
            <key>CalendarPort</key>
            <integer>{port}</integer>
            <key>CalendarPrincipalURL</key>
            <string>{scheme}://{host}{url_suffix}/events/</string>
            <key>CalendarUseSSL</key>
            <{ssl_true}/>
            <key>PayloadDescription</key>
            <string>配置 CalDAV 日历账户</string>
            <key>PayloadDisplayName</key>
            <string>PersonalDAV 日历</string>
            <key>PayloadIdentifier</key>
            <string>com.personaldav.caldav.{caldav_uuid}</string>
            <key>PayloadType</key>
            <string>com.apple.caldav.account</string>
            <key>PayloadUUID</key>
            <string>{caldav_uuid}</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
        <dict>
            <key>CardDAVAccountDescription</key>
            <string>PersonalDAV 联系人</string>
            <key>CardDAVHostName</key>
            <string>{host}</string>
            <key>CardDAVPort</key>
            <integer>{port}</integer>
            <key>CardDAVPrincipalURL</key>
            <string>{scheme}://{host}{url_suffix}/contacts/</string>
            <key>CardDAVUseSSL</key>
            <{ssl_true}/>
            <key>PayloadDescription</key>
            <string>配置 CardDAV 联系人账户</string>
            <key>PayloadDisplayName</key>
            <string>PersonalDAV 联系人</string>
            <key>PayloadIdentifier</key>
            <string>com.personaldav.carddav.{carddav_uuid}</string>
            <key>PayloadType</key>
            <string>com.apple.carddav.account</string>
            <key>PayloadUUID</key>
            <string>{carddav_uuid}</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
    </array>
    <key>PayloadDescription</key>
    <string>自动配置 PersonalDAV 联系人和日历账户</string>
    <key>PayloadDisplayName</key>
    <string>PersonalDAV 配置</string>
    <key>PayloadIdentifier</key>
    <string>com.personaldav.apple-config.{payload_uuid}</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>{payload_uuid}</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>"""

    return Response(
        content=plist,
        media_type="application/x-apple-aspen-config",
        headers={
            "Content-Disposition": 'attachment; filename="personaldav.mobileconfig"'
        }
    )


@api_router.get("/apple/qr", summary="生成 Apple 配置下载二维码")
async def apple_config_qr(
    request: Request,
    request_host: str = Query(None, alias="host"),
    token: str = Depends(get_current_token),
):
    scheme, request_hostname, port = _apple_request_origin(request)
    host = (request_host or request_hostname or "localhost").strip()
    if ":" in host and not host.startswith("["):
        host, _, port_text = host.rpartition(":")
        if port_text.isdigit():
            port = int(port_text)
    url_suffix = "" if (scheme == "https" and port == 443) or (scheme == "http" and port == 80) else f":{port}"

    path = "/api/apple/config"
    url_token, ts, nonce = AuthService().generate_url_token(path)
    query = urlencode({
        "host": host,
        "token": url_token,
        "ts": ts,
        "nonce": nonce,
    })
    download_url = f"{scheme}://{host}{url_suffix}{path}?{query}"

    import io
    import qrcode
    import qrcode.image.svg
    qr = qrcode.QRCode(box_size=10, border=2)
    qr.add_data(download_url)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return Response(
        content=buf.getvalue(),
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-store"},
    )
