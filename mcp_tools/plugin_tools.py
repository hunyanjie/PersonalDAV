"""MCP tools: 插件列表、启用、停用和重载（v4.0）。"""

from __future__ import annotations

from typing import Any

from mcp_tools.helpers import check_readonly, check_safety, safe_json
from utils.logger import logger


def _error(exc: Exception) -> dict[str, Any]:
    return {"error": str(exc)}


def _manager():
    from services.plugin_manager import get_plugin_manager
    return get_plugin_manager()


def register(mcp):
    @mcp.tool(description="列出插件包及其启用和加载状态")
    def plugin_list() -> str:
        try:
            from services.plugin_manager import _enabled_ids_from_settings
            mgr = _manager()
            enabled_ids = _enabled_ids_from_settings()
            plugins = []
            for item in mgr.list_plugins():
                entry = dict(item)
                entry["enabled"] = bool(entry.get("enabled_by_default") or entry["id"] in enabled_ids)
                plugins.append(entry)
            return safe_json({"plugins": plugins})
        except Exception as exc:
            logger.exception("MCP 异常: plugin_list")
            return safe_json(_error(exc))

    @mcp.tool(description="启用一个插件并加载它（插件代码会立即执行）")
    def plugin_enable(plugin_id: str, confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"启用插件 {plugin_id}", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        try:
            record = _manager().set_enabled(plugin_id, True)
            result = record.to_dict()
            result["enabled"] = True
            return safe_json({"plugin": result})
        except Exception as exc:
            logger.exception("MCP 异常: plugin_enable")
            return safe_json(_error(exc))

    @mcp.tool(description="停用一个插件并卸载它")
    def plugin_disable(plugin_id: str) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        try:
            record = _manager().set_enabled(plugin_id, False)
            result = record.to_dict()
            result["enabled"] = False
            return safe_json({"plugin": result})
        except Exception as exc:
            logger.exception("MCP 异常: plugin_disable")
            return safe_json(_error(exc))

    @mcp.tool(description="重新加载指定插件（会执行最新代码）")
    def plugin_reload(plugin_id: str, confirmed: bool = False) -> str:
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"重载插件 {plugin_id}", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        try:
            mgr = _manager()
            mgr.scan()
            if not any(p.get("id") == plugin_id for p in mgr.list_plugins()):
                return safe_json({"error": f"插件不存在: {plugin_id}"})
            record = mgr.reload_plugin(plugin_id)
            result = record.to_dict()
            result["enabled"] = mgr.is_enabled(plugin_id)
            return safe_json({"plugin": result})
        except Exception as exc:
            logger.exception("MCP 异常: plugin_reload")
            return safe_json(_error(exc))
