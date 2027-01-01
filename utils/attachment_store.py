import os
import uuid
import base64
from utils.logger import logger


def _legacy_attachments_dir() -> str:
    from utils.path_helper import resolve_data_path
    path = resolve_data_path("calendar_attachments")
    os.makedirs(path, exist_ok=True)
    return path


def get_attachments_dir() -> str:
    """返回当前数据目录下的日历附件目录（随 data_dir 设置变化，按用户隔离）。"""
    base = _legacy_attachments_dir()
    try:
        from services.user_context import effective_owner_id
        owner = effective_owner_id()
        if owner:
            base = os.path.join(base, "users", owner)
            os.makedirs(base, exist_ok=True)
    except Exception:
        pass
    return base


def _allowed_dirs() -> list[str]:
    """返回当前用户允许访问的附件目录，防止通过已知路径跨用户读取。"""
    legacy = _legacy_attachments_dir()
    try:
        from services.user_context import (
            current_user_id, current_view_user, is_admin_user,
        )
        owner = current_user_id()
        view = current_view_user()
        if owner and not view and is_admin_user(owner):
            # 管理员默认可以访问所有用户的附件
            dirs = [legacy]
            users_dir = os.path.join(legacy, "users")
            if os.path.isdir(users_dir):
                for entry in os.listdir(users_dir):
                    path = os.path.join(users_dir, entry)
                    if os.path.isdir(path):
                        dirs.append(path)
            return [os.path.abspath(d) for d in dirs]
        if view and is_admin_user(owner):
            owner = view
    except Exception:
        owner = None
    if not owner:
        return [legacy]
    dirs = [os.path.join(legacy, "users", owner)]
    try:
        from services.user_service import UserService
        if UserService().uses_legacy_file_mounts(owner):
            dirs.append(legacy)
    except Exception:
        pass
    return [os.path.abspath(d) for d in dirs]


def _is_allowed(path: str, dirs: list[str]) -> bool:
    try:
        target = os.path.abspath(path)
    except Exception:
        return False
    for directory in dirs:
        if target == directory or target.startswith(directory + os.sep):
            return True
    return False


def _resolve_path(filepath: str) -> str:
    """兼容旧记录中写死的 data/calendar_attachments/... 路径，并按用户限制访问范围。"""
    if not filepath:
        return ""
    dirs = _allowed_dirs()
    if os.path.isfile(filepath):
        return filepath if _is_allowed(filepath, dirs) else ""
    # 旧记录可能保存的是相对路径；先按原始路径找，再按文件名回落到当前用户的附件目录。
    from utils.path_helper import resolve_data_path
    candidate = resolve_data_path(filepath)
    if os.path.isfile(candidate):
        return candidate if _is_allowed(candidate, dirs) else ""
    name = os.path.basename(filepath)
    for directory in dirs:
        fallback = os.path.join(directory, name)
        if os.path.isfile(fallback):
            return fallback
    return ""


def _ext(ext: str) -> str:
    return ext if ext.startswith(".") else f".{ext}" if ext else ".bin"


def save(data: bytes, filename: str, fmttype: str = "application/octet-stream") -> dict:
    try:
        from services.user_context import effective_owner_id
        owner = effective_owner_id()
    except Exception:
        owner = None
    if owner:
        from services.user_service import UserService
        UserService().check_quota(owner, len(data))
    attachments_dir = get_attachments_dir()
    uid = str(uuid.uuid4())
    _, e = os.path.splitext(filename)
    dest = os.path.join(attachments_dir, f"{uid}{_ext(e)}")
    with open(dest, "wb") as f:
        f.write(data)
    size = len(data)
    logger.debug(f"附件已保存: {dest} ({size} 字节)")
    return {"filepath": dest, "filename": filename, "fmttype": fmttype, "size": size}


def read(record: dict) -> bytes | None:
    fp = _resolve_path(record.get("filepath", ""))
    if not fp or not os.path.isfile(fp):
        return None
    try:
        with open(fp, "rb") as f:
            return f.read()
    except Exception:
        return None


def delete(record: dict):
    fp = _resolve_path(record.get("filepath", ""))
    if fp and os.path.isfile(fp):
        try:
            os.remove(fp)
            logger.debug(f"附件已删除: {fp}")
        except Exception as e:
            logger.warning(f"删除附件失败: {fp} - {e}")


def from_base64(b64_data: str, filename: str, fmttype: str = "application/octet-stream") -> dict:
    try:
        data = base64.b64decode(b64_data)
        return save(data, filename, fmttype)
    except Exception as e:
        logger.error(f"Base64 解码附件失败: {e}")
        size_est = int(len(b64_data) * 3 / 4)
        return {"filepath": "", "filename": filename, "fmttype": fmttype, "size": size_est, "_b64_fallback": b64_data}


def to_base64(record: dict) -> str | None:
    if "_b64_fallback" in record:
        return record["_b64_fallback"]
    data = read(record)
    if data is None:
        return None
    return base64.b64encode(data).decode("ascii")
