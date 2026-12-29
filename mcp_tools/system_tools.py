"""MCP tools: health/metrics, business-card OCR and free-time suggestions."""

from __future__ import annotations

import base64
import os

from mcp_tools.helpers import check_readonly, check_safety, safe_json
from utils.logger import logger


def register(mcp):
    @mcp.tool(description="获取服务器健康状态与实时资源指标（CPU、内存、网络、请求量）")
    def get_system_health() -> str:
        logger.info("MCP 调用: get_system_health")
        try:
            from services.stats_service import StatsService
            from services.system_metrics import metrics_snapshot
            data = StatsService().collect()
            data.update(metrics_snapshot())
            return safe_json(data)
        except Exception as e:
            logger.exception("MCP 异常: get_system_health")
            return safe_json({"error": str(e)})

    @mcp.tool(description="获取实时系统资源指标（CPU、内存、网络、活跃会话、请求统计）")
    def get_system_metrics() -> str:
        logger.info("MCP 调用: get_system_metrics")
        try:
            from services.system_metrics import metrics_snapshot
            return safe_json(metrics_snapshot())
        except Exception as e:
            logger.exception("MCP 异常: get_system_metrics")
            return safe_json({"error": str(e)})

    @mcp.tool(description="查询自动备份状态和最近的备份文件")
    def backup_status() -> str:
        logger.info("MCP 调用: backup_status")
        try:
            from services.backup_service import BackupService
            return safe_json(BackupService.status())
        except Exception as e:
            logger.exception("MCP 异常: backup_status")
            return safe_json({"error": str(e)})

    @mcp.tool(description="立即执行一次加密备份（可选上传到 WebDAV）")
    def backup_run(confirmed: bool = False) -> str:
        logger.info("MCP 调用: backup_run")
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety("执行一次备份", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        try:
            from services.backup_service import BackupService
            return safe_json(BackupService.run_backup("manual"))
        except Exception as e:
            logger.exception("MCP 异常: backup_run")
            return safe_json({"error": str(e)})

    @mcp.tool(description="从备份文件恢复数据库和日历附件（会覆盖当前数据）")
    def backup_restore(file: str, password: str = "", confirmed: bool = False) -> str:
        logger.info("MCP 调用: backup_restore")
        if check_readonly():
            return safe_json({"error": "只读模式不支持此操作"})
        blocked = check_safety(f"从备份 {file} 恢复数据", confirmed)
        if blocked:
            return safe_json({"error": blocked})
        try:
            from services.backup_service import BackupService
            return safe_json(BackupService.restore(file, password))
        except Exception as e:
            logger.exception("MCP 异常: backup_restore")
            return safe_json({"error": str(e)})

    @mcp.tool(description="在指定日期范围内推荐空闲会议时间，自动避开已有日程与重复日程")
    def suggest_event_times(
        date_from: str,
        date_to: str,
        duration_minutes: int = 60,
        work_start: int = 9,
        work_end: int = 18,
        include_weekends: bool = False,
        limit: int = 5,
    ) -> str:
        logger.info(
            f"MCP 调用: suggest_event_times {date_from}..{date_to} "
            f"{duration_minutes}min"
        )
        try:
            from services.scheduling_service import SchedulingError, SchedulingService
            try:
                items = SchedulingService().suggest(
                    date_from,
                    date_to,
                    duration_minutes,
                    work_start,
                    work_end,
                    include_weekends,
                    limit,
                )
            except SchedulingError as exc:
                return safe_json({"error": str(exc)})
            return safe_json({"items": items, "count": len(items)})
        except Exception as e:
            logger.exception("MCP 异常: suggest_event_times")
            return safe_json({"error": str(e)})

    @mcp.tool(description="识别名片图片，返回姓名、电话、邮箱、公司、地址等预填字段")
    def recognize_business_card(image_path: str = "", image_base64: str = "") -> str:
        logger.info("MCP 调用: recognize_business_card")
        try:
            if image_path:
                if not os.path.isfile(image_path):
                    return safe_json({"error": "图片文件不存在"})
                with open(image_path, "rb") as f:
                    raw = f.read()
            elif image_base64:
                payload = image_base64.split(",", 1)[-1]
                raw = base64.b64decode(payload)
            else:
                return safe_json({"error": "请提供 image_path 或 image_base64"})
            from services.ocr_service import OcrService, OcrUnavailable
            try:
                result = OcrService().recognize(raw)
            except OcrUnavailable as exc:
                return safe_json({"error": str(exc)})
            return safe_json(result)
        except Exception as e:
            logger.exception("MCP 异常: recognize_business_card")
            return safe_json({"error": str(e)})
