import os
import re


def project_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def remap_legacy_project_path(value: str, root: str | None = None) -> str:
    """把项目搬家后残留的旧绝对路径映射到当前项目目录。

    只处理“旧路径中仍包含当前项目文件夹名”的情况；如果新路径不存在，
    原样返回，避免把用户其他目录误改。
    """
    if not value:
        return value
    root = os.path.abspath(root or project_root())
    raw = str(value).strip().strip('"').strip("'")
    expanded = os.path.expandvars(os.path.expanduser(raw))
    if os.path.exists(expanded):
        return value
    parts = [part for part in re.split(r"[\\/]+", raw) if part]
    project_name = os.path.basename(root)
    for index in range(len(parts) - 1, -1, -1):
        if parts[index].lower() != project_name.lower():
            continue
        suffix = parts[index + 1:]
        candidate = os.path.join(root, *suffix)
        if os.path.exists(candidate):
            return candidate
    return value


def migrate_legacy_local_paths() -> list[tuple[str, str, str]]:
    """修复 FTP/SFTP/TFTP 根目录中项目搬家留下的旧路径。"""
    from services.settings_service import SettingsService
    from utils.logger import logger

    svc = SettingsService()
    changed = []
    for key in ("ftp_root", "sftp_root", "tftp_root"):
        old = str(svc.get_setting(key, "") or "")
        new = remap_legacy_project_path(old)
        if new and new != old:
            svc.set_setting(key, new)
            changed.append((key, old, new))
            logger.warning(f"检测到设置 {key} 使用旧项目路径，已更新为: {new}")
    return changed


def resolve_data_path(path: str) -> str:
    from services.settings_service import SettingsService
    data_dir = SettingsService().get_setting("data_dir", "data")
    if data_dir and not os.path.isabs(path):
        normal_data = data_dir.rstrip("/\\")
        if path.replace("\\", "/").startswith(normal_data.replace("\\", "/") + "/"):
            return os.path.normpath(path)
        os.makedirs(data_dir, exist_ok=True)
        return os.path.normpath(os.path.join(data_dir, path))
    return path
