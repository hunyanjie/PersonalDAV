from ui.i18n import tr
import time
import os
import threading
from database.db_manager import Database


class StatusBarManager:
    """状态栏管理器 — 从 DAVServerApp 提取"""

    def __init__(self, status_bar, contact_service, event_service, get_mcp_server, server_tab):
        self._bar = status_bar
        self.contact_service = contact_service
        self.event_service = event_service
        self._get_mcp_server = get_mcp_server
        self.server_tab = server_tab
        self._pending_update = None
        self._root = None

    def get_pending_update(self):
        return self._pending_update

    def set_pending_update(self, version):
        self._pending_update = version

    def refresh(self, *args):
        # EventBus 事件可能来自后台线程（服务器/FTP 等），Tk 控件只能在主线程更新。
        if threading.current_thread() is not threading.main_thread():
            root = self._root
            if root is not None:
                try:
                    root.after(0, lambda: self.refresh())
                except Exception:
                    pass
            return
        c_count = self.contact_service.count()
        e_count = self.event_service.count()
        mcp_server = self._get_mcp_server()
        mcp = tr('status.mcpRunning') if mcp_server is not None and mcp_server.is_running else tr('status.mcpStopped')
        server = self.server_tab.server_instance
        srv = tr('status.running', uptime=self._format_uptime(server.start_time)) if server else tr('status.stopped')
        db_size = self._get_db_size()
        update_text = ""
        if self._pending_update:
            update_text = tr('status.update', version=self._pending_update)
        self._bar.config(text=tr('status.line', c=c_count, e=e_count, db=db_size, mcp=mcp, srv=srv, update=update_text))

    def tick(self, root):
        self.refresh()
        root.after(100, lambda: self.tick(root))

    def _get_db_size(self):
        try:
            db = Database()
            size = os.path.getsize(db.db_path)
            if size < 1024:
                return f"{size}B"
            elif size < 1024 * 1024:
                return f"{size / 1024:.0f}KB"
            else:
                return f"{size / 1024 / 1024:.1f}MB"
        except Exception:
            return "?"

    @staticmethod
    def _format_uptime(start):
        elapsed = int(time.time() - start)
        h, m = divmod(elapsed, 3600)
        m, s = divmod(m, 60)
        if h:
            return f"{h}h{m}m"
        elif m:
            return f"{m}m{s}s"
        return f"{s}s"
