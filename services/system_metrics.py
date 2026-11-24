"""运行时系统指标与请求统计（健康面板使用）。"""

from __future__ import annotations

import threading
import time
from collections import deque

import psutil

_MB = 1024 * 1024
_ACTIVE_WINDOW = 300.0
_RATE_WINDOW = 60.0


class RequestMetrics:
    """记录 HTTP 请求量、失败数、延迟和活跃客户端。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._total = 0
        self._failed = 0
        self._total_seconds = 0.0
        self._recent: deque[float] = deque()
        self._clients: dict[str, float] = {}

    def record(self, client_ip: str, path: str, status: int, seconds: float) -> None:
        now = time.time()
        with self._lock:
            self._total += 1
            self._total_seconds += max(0.0, seconds)
            if status >= 400:
                self._failed += 1
            self._recent.append(now)
            self._prune(now)
            if path != "/api/health":
                self._clients[client_ip] = now

    def _prune(self, now: float) -> None:
        while self._recent and self._recent[0] < now - _RATE_WINDOW:
            self._recent.popleft()
        stale = [ip for ip, seen in self._clients.items() if seen < now - _ACTIVE_WINDOW]
        for ip in stale:
            self._clients.pop(ip, None)

    def snapshot(self) -> dict:
        now = time.time()
        with self._lock:
            self._prune(now)
            total = self._total
            return {
                "active_sessions": len(self._clients),
                "requests_total": total,
                "requests_per_minute": len(self._recent),
                "requests_failed": self._failed,
                "avg_latency_ms": round(self._total_seconds / total * 1000, 2) if total else 0.0,
            }

    def reset(self) -> None:
        """测试用：清空计数。"""
        with self._lock:
            self._total = 0
            self._failed = 0
            self._total_seconds = 0.0
            self._recent.clear()
            self._clients.clear()


request_metrics = RequestMetrics()

_system_lock = threading.Lock()
_last_net: tuple[float, int, int] | None = None


def system_snapshot() -> dict:
    """返回 CPU、内存和网络实时数据。"""
    cpu = psutil.cpu_percent(interval=0.1)
    memory = psutil.virtual_memory()
    now = time.time()
    net = psutil.net_io_counters()
    recv_kbps = sent_kbps = 0.0
    if net is not None:
        global _last_net
        with _system_lock:
            if _last_net is not None:
                last_at, last_recv, last_sent = _last_net
                elapsed = max(now - last_at, 0.001)
                recv_kbps = max(0.0, (net.bytes_recv - last_recv) / elapsed / 1024)
                sent_kbps = max(0.0, (net.bytes_sent - last_sent) / elapsed / 1024)
            _last_net = (now, net.bytes_recv, net.bytes_sent)
    return {
        "cpu_percent": round(cpu, 1),
        "memory_percent": round(memory.percent, 1),
        "memory_used_mb": round(memory.used / _MB, 1),
        "memory_total_mb": round(memory.total / _MB, 1),
        "net_recv_kbps": round(recv_kbps, 1),
        "net_sent_kbps": round(sent_kbps, 1),
    }


def metrics_snapshot() -> dict:
    data = request_metrics.snapshot()
    data.update(system_snapshot())
    return data
