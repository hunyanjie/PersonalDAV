"""Local plugin system: plugins/ directory + EventBus registration.

Each plugin lives in its own folder under ``plugins/`` and contains a
``plugin.json`` manifest.  A plugin is only loaded when its id is listed in
the ``enabled_plugins`` setting (JSON array or comma-separated string), or
when its manifest sets ``enabled_by_default: true``.

Plugin code is trusted local Python; the manager only prevents path escapes
and isolates import/runtime failures so one plugin cannot break startup.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
import re
import shutil
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from utils.event_bus import event_bus
from utils.log_i18n import translate_log_message
from utils.logger import logger

_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_MANIFEST_NAMES = ("plugin.json", "manifest.json")
_ENTRY_NAMES = ("on_load", "register", "setup")


def default_plugins_dir() -> Path:
    override = os.environ.get("PERSONALDAV_PLUGINS_DIR", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "plugins"
    return Path(__file__).resolve().parents[1] / "plugins"


def _enabled_ids_from_settings() -> set[str]:
    try:
        from services.settings_service import SettingsService
        raw = SettingsService().get_setting("enabled_plugins", "")
    except Exception:
        raw = ""
    if not raw:
        return set()
    if isinstance(raw, (list, tuple, set)):
        return {str(item).strip() for item in raw if str(item).strip()}
    text = str(raw).strip()
    if text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return {str(item).strip() for item in parsed if str(item).strip()}
        except (json.JSONDecodeError, TypeError):
            pass
    return {part.strip() for part in text.split(",") if part.strip()}


@dataclass
class PluginRecord:
    plugin_id: str
    name: str
    version: str
    description: str
    directory: Path
    entry: Path
    manifest: dict[str, Any]
    enabled_by_default: bool = False
    loaded: bool = False
    error: str = ""
    warning: str = ""
    module: Any = None
    issues: list[dict[str, Any]] = field(default_factory=list)

    def unread_count(self) -> int:
        return sum(1 for item in self.issues if not item.get("read"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.plugin_id,
            "name": self.name,
            "name_en": str(self.manifest.get("name_en") or ""),
            "version": self.version,
            "description": self.description,
            "description_en": str(self.manifest.get("description_en") or ""),
            "settings": list(self.manifest.get("settings") or []),
            "directory": str(self.directory),
            "enabled_by_default": self.enabled_by_default,
            "loaded": self.loaded,
            "error": self.error,
            "warning": self.warning,
            "warning_en": translate_log_message(self.warning) if self.warning else "",
            "issues": [dict(item) for item in self.issues],
            "unread": self.unread_count(),
        }


class PluginError(RuntimeError):
    """Raised when a plugin manifest or entry is invalid."""


class PluginContext:
    """Small API surface handed to a plugin's on_load/register function."""

    def __init__(self, manager: "PluginManager", record: PluginRecord) -> None:
        self.plugin_id = record.plugin_id
        self.manifest = dict(record.manifest)
        self.plugin_dir = record.directory
        self.data_dir = record.directory / "data"
        self._manager = manager

    @property
    def event_bus(self):
        return event_bus

    @property
    def vfs(self):
        """v4.0 VFS 管理器，云盘插件可在此注册 Provider。"""
        from services.vfs import get_vfs_manager
        return get_vfs_manager()

    def on(self, event_type: str, callback: Callable[..., Any]) -> Callable[[], None]:
        """Subscribe to an EventBus event; returns an unsubscribe function."""
        wrapper = self._manager._subscribe(self.plugin_id, event_type, callback)
        return lambda: self._manager._unsubscribe(self.plugin_id, event_type, wrapper)

    def emit(self, event_type: str, *args: Any, **kwargs: Any) -> None:
        event_bus.publish(event_type, *args, **kwargs)

    def get_setting(self, key: str, default: Any = None) -> Any:
        from services.settings_service import SettingsService
        return SettingsService().get_setting(key, default)

    def log(self, message: str, level: str = "info") -> None:
        log = getattr(logger, level, logger.info)
        log(f"[plugin:{self.plugin_id}] {message}")
        if level in ("warning", "error"):
            try:
                self._manager._record_issue(self.plugin_id, level, str(message))
            except Exception:
                pass


class PluginManager:
    def __init__(self, plugins_dir: str | os.PathLike[str] | None = None) -> None:
        self.plugins_dir = Path(plugins_dir).expanduser().resolve() if plugins_dir else default_plugins_dir()
        self._records: dict[str, PluginRecord] = {}
        self._hooks: dict[str, list[tuple[str, Callable[..., Any]]]] = {}
        self._lock = threading.RLock()
        self._scanned = False

    # ── discovery ──
    def scan(self) -> list[PluginRecord]:
        """Read plugin manifests without importing plugin code."""
        with self._lock:
            if not self.plugins_dir.is_dir():
                self._records = {}
                self._scanned = True
                return []
            records: dict[str, PluginRecord] = {}
            for directory in sorted(self.plugins_dir.iterdir()):
                if not directory.is_dir() or directory.name.startswith("."):
                    continue
                manifest_path = next(
                    (directory / name for name in _MANIFEST_NAMES if (directory / name).is_file()),
                    None,
                )
                if manifest_path is None:
                    continue
                try:
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    if not isinstance(manifest, dict):
                        raise PluginError("plugin.json 必须是对象")
                    plugin_id = str(manifest.get("id") or directory.name)
                    if not _PLUGIN_ID_RE.match(plugin_id):
                        raise PluginError(f"非法插件 ID: {plugin_id}")
                    if plugin_id in records:
                        raise PluginError(f"插件 ID 重复: {plugin_id}")
                    # 默认入口 main.py；entry（兼容别名 main）允许使用 / 指向子目录。
                    entry_name = str(manifest.get("entry") or manifest.get("main") or "main.py").strip()
                    entry_path = (directory / entry_name).resolve()
                    if directory.resolve() not in entry_path.parents or not entry_path.is_file():
                        raise PluginError(f"插件入口不存在或越界: {entry_name}")
                    record = PluginRecord(
                        plugin_id=plugin_id,
                        name=str(manifest.get("name") or plugin_id),
                        version=str(manifest.get("version") or "0.0.0"),
                        description=str(manifest.get("description") or ""),
                        directory=directory.resolve(),
                        entry=entry_path,
                        manifest=manifest,
                        enabled_by_default=bool(manifest.get("enabled_by_default", False)),
                    )
                    # 保留已加载插件的运行状态与未读提示，避免重新扫描后“掉回未加载”
                    previous = self._records.get(plugin_id)
                    if previous is not None:
                        record.loaded = previous.loaded
                        record.module = previous.module
                        record.error = previous.error
                        record.warning = previous.warning
                        record.issues = previous.issues
                    records[plugin_id] = record
                except Exception as exc:
                    logger.warning(f"跳过无效插件 {directory.name}: {exc}")
            self._records = records
            self._scanned = True
            return list(records.values())

    def list_plugins(self) -> list[dict[str, Any]]:
        with self._lock:
            if not self._scanned:
                self.scan()
            return [record.to_dict() for record in self._records.values()]

    # ── loading ──
    def load_enabled(self, enabled_ids: set[str] | list[str] | None = None) -> list[dict[str, Any]]:
        with self._lock:
            records = self.scan()
            if enabled_ids is None:
                enabled = _enabled_ids_from_settings()
            else:
                enabled = {str(item) for item in enabled_ids}
            results = []
            for record in records:
                if not (record.enabled_by_default or record.plugin_id in enabled):
                    continue
                results.append(self.load_plugin(record.plugin_id, scan=False).to_dict())
            return results

    def load_plugin(self, plugin_id: str, scan: bool = True) -> PluginRecord:
        with self._lock:
            if scan or not self._scanned:
                self.scan()
            record = self._records.get(plugin_id)
            if record is None:
                raise PluginError(f"插件不存在: {plugin_id}")
            if record.loaded:
                return record
            record.warning = ""
            record.issues = []
            module_name = f"personaldav_plugin_{plugin_id}"
            module = None
            try:
                # 文件时间戳精度可能只有秒，清掉缓存确保重载读到最新源码。
                importlib.invalidate_caches()
                shutil.rmtree(record.directory / "__pycache__", ignore_errors=True)
                spec = importlib.util.spec_from_file_location(module_name, record.entry)
                if spec is None or spec.loader is None:
                    raise PluginError(f"无法加载插件入口: {record.entry}")
                module = importlib.util.module_from_spec(spec)
                sys.modules[module_name] = module
                spec.loader.exec_module(module)
                context = PluginContext(self, record)
                context.data_dir.mkdir(parents=True, exist_ok=True)
                lifecycle = next(
                    (getattr(module, name) for name in _ENTRY_NAMES if callable(getattr(module, name, None))),
                    None,
                )
                if lifecycle is not None:
                    lifecycle(context)
                record.module = module
                record.loaded = True
                record.error = ""
                logger.info(f"插件已加载: {plugin_id} v{record.version}")
            except Exception as exc:
                self._remove_hooks(plugin_id)
                if module is not None:
                    sys.modules.pop(module_name, None)
                record.loaded = False
                record.module = None
                record.error = str(exc)
                self._append_issue(record, "error", str(exc))
                logger.exception(f"插件加载失败: {plugin_id}: {exc}")
            return record

    @staticmethod
    def _append_issue(record: PluginRecord, level: str, message: str) -> None:
        record.issues.append({
            "level": level,
            "message": message,
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "read": False,
        })
        record.warning = message

    def _record_issue(self, plugin_id: str, level: str, message: str) -> None:
        with self._lock:
            record = self._records.get(plugin_id)
            if record is not None:
                self._append_issue(record, level, message)

    def mark_read(self, plugin_id: str) -> None:
        """把该插件的错误/警告全部标记为已读（打开详情窗口时调用）。"""
        with self._lock:
            record = self._records.get(plugin_id)
            if record is not None:
                for item in record.issues:
                    item["read"] = True

    def unload_plugin(self, plugin_id: str) -> bool:
        with self._lock:
            record = self._records.get(plugin_id)
            if record is None:
                return False
            if record.module is not None:
                unload = getattr(record.module, "on_unload", None)
                if callable(unload):
                    try:
                        unload()
                    except Exception as exc:
                        logger.exception(f"插件卸载回调失败: {plugin_id}: {exc}")
            self._remove_hooks(plugin_id)
            sys.modules.pop(f"personaldav_plugin_{plugin_id}", None)
            record.module = None
            record.loaded = False
            record.warning = ""
            return True

    def reload_plugin(self, plugin_id: str) -> PluginRecord:
        self.unload_plugin(plugin_id)
        return self.load_plugin(plugin_id)

    def is_enabled(self, plugin_id: str) -> bool:
        if not self._scanned:
            self.scan()
        record = self._records.get(plugin_id)
        if record is None:
            return False
        return bool(record.enabled_by_default or plugin_id in _enabled_ids_from_settings())

    def set_enabled(self, plugin_id: str, enabled: bool) -> PluginRecord:
        """启用或停用插件，并持久化到 enabled_plugins 设置。"""
        with self._lock:
            if not self._scanned:
                self.scan()
            record = self._records.get(plugin_id)
            if record is None:
                raise PluginError(f"插件不存在: {plugin_id}")
            from services.settings_service import SettingsService
            ids = _enabled_ids_from_settings()
            if enabled:
                ids.add(plugin_id)
            else:
                ids.discard(plugin_id)
            SettingsService().set_setting(
                "enabled_plugins", json.dumps(sorted(ids), ensure_ascii=False)
            )
            if enabled:
                return self.load_plugin(plugin_id, scan=False)
            self.unload_plugin(plugin_id)
            record.error = ""
            record.warning = ""
            record.issues = []
            return record

    # ── EventBus bridge ──
    def _subscribe(self, plugin_id: str, event_type: str, callback: Callable[..., Any]) -> Callable[..., Any]:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return callback(*args, **kwargs)

        event_bus.subscribe(event_type, wrapper)
        with self._lock:
            self._hooks.setdefault(plugin_id, []).append((event_type, wrapper))
        return wrapper

    def _unsubscribe(self, plugin_id: str, event_type: str, wrapper: Callable[..., Any]) -> None:
        with self._lock:
            hooks = self._hooks.get(plugin_id, [])
            kept = []
            for hook_event, hook_wrapper in hooks:
                if hook_event == event_type and hook_wrapper is wrapper:
                    event_bus.unsubscribe(event_type, hook_wrapper)
                else:
                    kept.append((hook_event, hook_wrapper))
            if kept:
                self._hooks[plugin_id] = kept
            else:
                self._hooks.pop(plugin_id, None)

    def _remove_hooks(self, plugin_id: str) -> None:
        hooks = self._hooks.pop(plugin_id, [])
        for event_type, wrapper in hooks:
            event_bus.unsubscribe(event_type, wrapper)


_manager: PluginManager | None = None
_manager_lock = threading.Lock()


def get_plugin_manager() -> PluginManager:
    global _manager
    with _manager_lock:
        if _manager is None:
            _manager = PluginManager()
        return _manager


def reset_plugin_manager() -> None:
    """For tests and reloads; unloads plugins before dropping the singleton."""
    global _manager
    with _manager_lock:
        if _manager is not None:
            for plugin_id in list(_manager._records):
                _manager.unload_plugin(plugin_id)
        _manager = None


def load_enabled_plugins() -> list[dict[str, Any]]:
    try:
        return get_plugin_manager().load_enabled()
    except Exception as exc:
        logger.exception(f"插件系统初始化失败: {exc}")
        return []
