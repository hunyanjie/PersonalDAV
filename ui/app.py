import tkinter as tk
from tkinter import ttk, messagebox
import queue
import time
import os
import webbrowser
from typing import TYPE_CHECKING
from ui.tabs.server_tab import ServerTab
from ui.tabs.contacts_tab import ContactsTab
from ui.tabs.calendar_tab import CalendarTab
from ui.tabs.remote_tab import RemoteTab
from ui.tabs.files_tab import FilesTab
from ui.tabs.trash_tab import TrashTab
from utils.logger import logger
from utils.event_bus import event_bus, EVENT_CONTACTS_CHANGED, EVENT_EVENTS_CHANGED, EVENT_SETTINGS_CHANGED, EVENT_SERVER_STATE_CHANGED
from config import SOFTWARE_NAME, SOFTWARE_VERSION
from ui.logging_manager import LoggingManager
from ui.drag_drop_handler import DragDropHandler
from ui.status_bar_manager import StatusBarManager
from ui.i18n import tr, init_desktop_i18n

if TYPE_CHECKING:
    from services.backend import Backend


class DAVServerApp:
    """主应用程序类"""
    def __init__(self, root, backend: "Backend" = None,
                 cli_port=None, cli_log_level=None):
        self.root = root
        self.root.title(f"{SOFTWARE_NAME} v{SOFTWARE_VERSION}")

        if backend is None:
            from services.backend import LocalBackend
            backend = LocalBackend()
        self.backend = backend
        self.settings_service = backend.settings_service
        init_desktop_i18n(self.settings_service)
        self.contact_service = backend.contact_service
        self.event_service = backend.event_service

        if cli_port is not None:
            self.settings_service.set_setting("default_port", str(cli_port))
        if cli_log_level is not None:
            self.settings_service.set_setting("log_level", cli_log_level)

        fmt = self.settings_service.get_setting("timezone_format",
            "{offset} - {city} ({tz_id}) {localized}{local_tag}")
        from utils.timezone_helper import TimezoneHelper
        TimezoneHelper.set_format(fmt)

        self.log_queue = queue.Queue()
        self.logging_manager = LoggingManager(self.settings_service, self.log_queue)
        self.logging_manager.setup()

        self.mcp_server = None
        self.start_time = time.time()

        self.create_widgets()

        self.status_bar_mgr.tick(self.root)

        self.root.after(50, self._deferred_startup)

        self.root.after(100, self.process_log_queue)

        self.root.bind("<Delete>", self.on_global_delete)
        self.root.bind("<Control-a>", self.on_global_select_all)

        self.dnd_handler = DragDropHandler(self.root, self.notebook, self.contacts_tab, self.calendar_tab)
        self.dnd_handler.setup()

        self.notebook.bind("<<NotebookTabChanged>>", self.on_tab_changed)

        event_bus.subscribe(EVENT_SETTINGS_CHANGED, self.on_settings_changed)

        self._tray = None
        self._tray_available = False
        try:
            import pystray
            self._tray_available = True
        except ImportError:
            self._tray_available = False
        if self._tray_available:
            from ui.tray_manager import TrayManager
            self._tray = TrayManager(self.root, on_show=self._tray_show, on_quit=self._tray_quit)
            self._tray.start()

    def on_global_delete(self, event):
        current_tab = self.notebook.nametowidget(self.notebook.select())
        if hasattr(current_tab, 'delete_selected'):
            current_tab.delete_selected()

    def on_global_select_all(self, event):
        current_tab = self.notebook.nametowidget(self.notebook.select())
        if hasattr(current_tab, 'select_all'):
            current_tab.select_all(event)

    def on_tab_changed(self, event):
        # 取消所有标签页的进行中任务
        for tab in (self.contacts_tab, self.calendar_tab):
            if hasattr(tab, 'cancel_pending'):
                tab.cancel_pending()
        current_tab = self.notebook.nametowidget(self.notebook.select())
        if current_tab is self.contacts_tab:
            self.contacts_tab.refresh_contacts()
        elif current_tab is self.calendar_tab:
            self.calendar_tab.refresh_events()
        elif current_tab is self.files_tab:
            self.files_tab.refresh()

    def on_settings_changed(self, *args):
        self.logging_manager.reconfigure()
        self._sync_mcp_server()

    def create_widgets(self):
        self.menu_bar = tk.Menu(self.root)
        self.root.config(menu=self.menu_bar)

        file_menu = tk.Menu(self.menu_bar, tearoff=0)
        self.menu_bar.add_cascade(label=tr("shell.file"), menu=file_menu)
        file_menu.add_command(label=tr("shell.settings"), command=self.show_settings)
        file_menu.add_separator()
        file_menu.add_command(label=tr("shell.exit"), command=self.on_closing)

        user_menu = tk.Menu(self.menu_bar, tearoff=0)
        self.menu_bar.add_cascade(label=tr("shell.user"), menu=user_menu)
        user_menu.add_command(label=tr("shell.userManager"), command=self.show_user_manager)
        user_menu.add_command(label=tr("shell.createAdmin"), command=self.show_admin_setup)

        help_menu = tk.Menu(self.menu_bar, tearoff=0)
        self.menu_bar.add_cascade(label=tr("shell.help"), menu=help_menu)
        help_menu.add_command(label=tr("shell.projectUrl"), command=self.open_project_url)
        help_menu.add_command(label=tr("shell.checkUpdate"), command=self.check_update_now)
        from ui.dialogs.about_dialog import AboutDialog
        help_menu.add_command(label=tr("shell.about"), command=lambda: AboutDialog(self.root))

        self.status_bar = ttk.Label(self.root, text=tr("shell.ready"), relief=tk.SUNKEN, anchor=tk.W)
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)

        self.view_bar = ttk.Frame(self.root)
        ttk.Label(self.view_bar, text=tr('view.userLabel')).pack(side=tk.LEFT, padx=(8, 2))
        self._view_user_var = tk.StringVar()
        self._view_combo = ttk.Combobox(self.view_bar, textvariable=self._view_user_var,
                                        state='readonly', width=32)
        self._view_combo.pack(side=tk.LEFT, padx=2, pady=3)
        self._view_combo.bind('<<ComboboxSelected>>', self._on_view_user_selected)
        self._view_combo.bind('<ButtonPress-1>', lambda e: self._refresh_view_user_combo(), add='+')
        self._view_user_map = {}

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        self.server_tab = ServerTab(self.notebook, self.settings_service)
        self.contacts_tab = ContactsTab(self.notebook, self.contact_service, self.root)
        self.calendar_tab = CalendarTab(self.notebook, self.event_service, self.settings_service, self.root)
        self.smb_tab = RemoteTab(self.notebook, self.settings_service)
        self.files_tab = FilesTab(self.notebook, self.settings_service)

        self.notebook.add(self.server_tab, text=tr("shell.tab.server"))
        self.notebook.add(self.contacts_tab, text=tr("shell.tab.contacts"))
        self.notebook.add(self.calendar_tab, text=tr("shell.tab.calendar"))
        self.notebook.add(self.files_tab, text=tr("shell.tab.files"))
        self.notebook.add(self.smb_tab, text=tr("shell.tab.remote"))

        self.status_bar_mgr = StatusBarManager(
            self.status_bar, self.contact_service, self.event_service,
            lambda: self.mcp_server, self.server_tab)
        self.status_bar_mgr._root = self.root

        self.status_bar_mgr.refresh()

        event_bus.subscribe(EVENT_CONTACTS_CHANGED, self.status_bar_mgr.refresh)
        event_bus.subscribe(EVENT_EVENTS_CHANGED, self.status_bar_mgr.refresh)
        event_bus.subscribe(EVENT_SERVER_STATE_CHANGED, self.status_bar_mgr.refresh)
        event_bus.subscribe(EVENT_SETTINGS_CHANGED, self.status_bar_mgr.refresh)

        self._refresh_view_user_combo()

    def _refresh_view_user_combo(self):
        """刷新管理员“查看用户”选择器；无多用户账户时隐藏。"""
        from services.user_service import UserService
        from services.user_context import get_default_view_user, set_default_view_user, clear_default_view
        try:
            users = UserService().list_users()
        except Exception:
            users = []
        self._view_user_map = {}
        if not users:
            try:
                self.view_bar.pack_forget()
            except Exception:
                pass
            clear_default_view()
            try:
                self._view_combo['values'] = ()
            except Exception:
                pass
            return
        all_label = tr('view.allUsers')
        role_keys = {'admin': 'um.roleAdmin', 'editor': 'um.roleEditor', 'viewer': 'um.roleViewer'}
        self._view_user_map[all_label] = None
        for user in users:
            label = f"{user.get('username', '')} ({tr(role_keys.get(user.get('role', ''), 'um.roleViewer'))})"
            self._view_user_map[label] = user.get('id')
        self._view_combo['values'] = list(self._view_user_map.keys())
        current_view = get_default_view_user()
        if current_view is not None and current_view not in self._view_user_map.values():
            set_default_view_user(None)
            current_view = None
        current_label = next(
            (label for label, uid in self._view_user_map.items() if uid == current_view), all_label)
        self._view_user_var.set(current_label)
        try:
            if not self.view_bar.winfo_manager():
                self.view_bar.pack(fill=tk.X, before=self.notebook)
                self.view_bar.pack_configure(fill=tk.X)
        except Exception:
            pass

    def _on_view_user_selected(self, event=None):
        from services.user_context import set_default_view_user
        label = self._view_user_var.get()
        target = self._view_user_map.get(label)
        set_default_view_user(target)
        self._refresh_data_views()

    def _refresh_data_views(self):
        for fn in (
            getattr(self.contacts_tab, 'refresh_contacts', None),
            getattr(self.calendar_tab, 'refresh_events', None),
            getattr(self.files_tab, 'refresh', None),
            getattr(self.smb_tab, 'refresh', None),
        ):
            if callable(fn):
                try:
                    fn()
                except Exception:
                    logger.exception(tr('app.refreshFailed'))
        try:
            self.status_bar_mgr.refresh()
        except Exception:
            pass

    def _show_setup_wizard(self):
        completed = self.settings_service.get_setting("setup_wizard_completed", "False")
        if completed == "True":
            return
        from ui.dialogs.setup_wizard import SetupWizard
        wiz = SetupWizard(self.root)
        self.root.wait_window(wiz)
        self.settings_service.set_setting("setup_wizard_completed", "True")

    def show_user_manager(self):
        from ui.dialogs.user_manager_dialog import UserManagerDialog
        UserManagerDialog(self.root)
        self._refresh_view_user_combo()

    def show_admin_setup(self):
        from ui.dialogs.admin_setup_dialog import AdminSetupDialog
        AdminSetupDialog(self.root)

    def _ensure_admin_account(self):
        """升级或首次启动时，如果没有用户账户则引导创建首位管理员。"""
        try:
            from services.user_service import UserService
            if UserService().list_users():
                return
            if self.settings_service.get_setting("admin_setup_skipped", "False") == "True":
                return
        except Exception:
            return
        try:
            from ui.dialogs.admin_setup_dialog import AdminSetupDialog
            dlg = AdminSetupDialog(self.root)
            self.root.wait_window(dlg)
        except Exception:
            logger.exception(tr('app.adminGuideFailed'))

    def _deferred_startup(self):
        self._show_setup_wizard()
        self._ensure_admin_account()
        self._refresh_view_user_combo()
        self._sync_mcp_server()
        if self.settings_service.get_setting("auto_start_server", "False") == "True":
            self.server_tab.start_server()
        if self.settings_service.get_setting("auto_start_ftp", "False") == "True":
            self.server_tab._auto_start_ftp()
        from utils.auto_start import set_auto_start, is_auto_start
        auto_start = self.settings_service.get_setting("auto_start_app", "False") == "True"
        if auto_start and not is_auto_start():
            set_auto_start(True)
        elif not auto_start and is_auto_start():
            set_auto_start(False)
        self.status_bar_mgr.refresh()
        self._auto_check_update()
        self._check_cert_renew()
        self._start_periodic_sync()

    def _start_periodic_sync(self):
        if self.settings_service.get_setting("sync_enabled", "False") != "True":
            return
        from services.sync_service import SyncService
        interval = int(self.settings_service.get_setting("sync_interval", "30"))
        svc = SyncService()
        if svc.is_configured():
            svc.start_periodic_sync(interval)
            logger.info(tr('app.syncStarted', n=interval))

    def _check_cert_renew(self):
        # 只有启用 HTTPS 时才需要处理证书；避免 HTTPS 关闭时因历史相对路径报错。
        if self.settings_service.get_setting("ssl_enabled", "False") != "True":
            return
        if self.settings_service.get_setting("ssl_auto_renew", "True") != "True":
            return
        from utils.cert_helper import normalize_cert_path
        cert_path = normalize_cert_path(self.settings_service.get_setting("ssl_certfile", ""))
        key_path = normalize_cert_path(self.settings_service.get_setting("ssl_keyfile", ""))
        if not cert_path or not key_path:
            return
        # 证书检查/生成放到后台线程，避免证书目录在慢速磁盘或网络路径上时卡住界面。
        import threading
        threading.Thread(target=self._renew_cert_worker,
                         args=(cert_path, key_path), daemon=True).start()

    @staticmethod
    def _renew_cert_worker(cert_path, key_path):
        from utils.cert_helper import should_renew, generate_self_signed_cert
        if not should_renew(cert_path):
            return
        try:
            generate_self_signed_cert(cert_path, key_path)
            logger.info(tr('app.certRenewed'))
        except Exception as e:
            logger.error(tr('app.certRenewFailed', error=e))

    def show_settings(self):
        from ui.dialogs.settings_dialog import SettingsDialog
        dialog = SettingsDialog(self.root, self.settings_service, self.on_settings_saved)
        self.root.wait_window(dialog)
        if getattr(dialog, 'restart_requested', False):
            self._after_import_backup()

    def _after_import_backup(self):
        from ui.dialogs.confirm_dialog import ConfirmDialog
        if self.server_tab.server_instance is not None:
            if ConfirmDialog.ask(self.root, tr('app.restartServer'), tr('app.settingsRestored')):
                self.server_tab.stop_server()
                self.server_tab.start_server()
                from ui.widgets.toast import Toast
                Toast.success(self.root, tr('app.serverRestarted'))
            else:
                messagebox.showinfo(tr('common.prompt'), tr('app.partialRestart'))
        from utils.auto_start import set_auto_start
        auto_start = self.settings_service.get_setting("auto_start_app", "False") == "True"
        set_auto_start(auto_start)

    def on_settings_saved(self, ssl_toggled=False):
        if ssl_toggled and self.server_tab.server_instance is not None:
            from ui.dialogs.confirm_dialog import ConfirmDialog
            if ConfirmDialog.ask(self.root, tr('app.restartServer'), tr('app.httpsChanged')):
                self.server_tab.stop_server()
                self.server_tab.start_server()
            else:
                messagebox.showinfo(tr('common.prompt'), tr('app.httpsNext'))
        from utils.auto_start import set_auto_start
        auto_start = self.settings_service.get_setting("auto_start_app", "False") == "True"
        set_auto_start(auto_start)
        from ui.widgets.toast import Toast
        Toast.success(self.root, tr('app.settingsSaved'))

    def _sync_mcp_server(self):
        enabled = self.settings_service.get_setting("mcp_enabled", "False") == "True"
        if enabled:
            if self.mcp_server is None:
                from services.mcp_server import MCPServer
                self.mcp_server = MCPServer()
            if not self.mcp_server.is_running:
                port = int(self.settings_service.get_setting("mcp_port", "8100"))
                self.mcp_server.start(port=port,
                    on_ready=lambda: event_bus.publish(EVENT_SERVER_STATE_CHANGED))
        elif self.mcp_server is not None and self.mcp_server.is_running:
            self.mcp_server.stop()
            event_bus.publish(EVENT_SERVER_STATE_CHANGED)

    def process_log_queue(self):
        self.logging_manager.process_queue(self.server_tab)
        self.root.after(100, self.process_log_queue)

    def on_closing(self):
        if not self._tray_available:
            self._do_quit()
            return
        action = self.settings_service.get_setting("close_action", "ask")
        if action == "exit":
            self._do_quit()
            return
        if action == "tray":
            self._hide_to_tray()
            return
        self._show_close_dialog()

    def _show_close_dialog(self):
        from utils.window_utils import center_window
        dialog = tk.Toplevel(self.root); dialog.title(tr('app.exitConfirm'))
        dialog.transient(self.root); dialog.grab_set(); dialog.resizable(False, False)
        center_window(dialog, self.root)
        ttk.Label(dialog, text=tr('app.closeAction'), font=('', 11)).pack(pady=(15, 5))
        var = tk.StringVar(value="tray")
        ttk.Radiobutton(dialog, text=tr('srv.exit'), variable=var, value="exit").pack(anchor="w", padx=40, pady=2)
        ttk.Radiobutton(dialog, text=tr('srv.tray'), variable=var, value="tray").pack(anchor="w", padx=40, pady=2)
        remember_var = tk.BooleanVar()
        ttk.Checkbutton(dialog, text=tr('app.remember'), variable=remember_var).pack(anchor="w", padx=40, pady=5)
        btn_f = ttk.Frame(dialog); btn_f.pack(pady=10)
        def confirm():
            chosen = var.get()
            if remember_var.get():
                self.settings_service.set_setting("close_action", chosen)
            dialog.destroy()
            if chosen == "exit":
                self._do_quit()
            else:
                self._hide_to_tray()
        ttk.Button(btn_f, text=tr('common.ok'), command=confirm).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_f, text=tr('common.cancel'), command=lambda: dialog.destroy() or None).pack(side=tk.LEFT, padx=5)

    def _hide_to_tray(self):
        self.root.withdraw()
        self._tray_notify(tr('app.trayNotify'))

    def _do_quit(self):
        self.server_tab.stop_server()
        if self.mcp_server is not None:
            self.mcp_server.stop()
        if hasattr(self, '_tray'):
            self._tray.stop()
        self.backend.close()
        self.root.destroy()

    def _tray_notify(self, text):
        try:
            if self._tray and self._tray._icon:
                self._tray._icon.notify(text, SOFTWARE_NAME)
        except Exception:
            pass

    def _tray_show(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def _tray_quit(self):
        self._do_quit()

    def check_update_now(self):
        from utils.update_checker import check_update_async
        self.status_bar.config(text=tr('app.checkingUpdate'))
        def _on_result(r):
            self.root.after(0, lambda: self._show_update_result(r))
        check_update_async(_on_result)

    def _show_update_result(self, r):
        from tkinter import Toplevel, scrolledtext
        self.status_bar_mgr.tick(self.root)
        if not r.get("has_update"):
            messagebox.showinfo(tr('app.checkUpdate'), tr('app.latest', version=r['current']), parent=self.root)
            return

        releases = r["releases"]
        latest = r["latest"]

        dialog = Toplevel(self.root)
        dialog.title(tr('app.newVersion', version=latest))
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.geometry("520x440")
        dialog.minsize(420, 320)
        from utils.window_utils import center_window
        center_window(dialog, self.root)

        ttk.Label(dialog, text=tr('app.versionCompare', current=r['current'], latest=latest),
                  font=('', 11)).pack(anchor="w", padx=12, pady=(10, 5))

        ttk.Label(dialog, text=tr('app.releaseNotes'), foreground="gray").pack(
            anchor="w", padx=12, pady=(0, 5))

        txt = scrolledtext.ScrolledText(dialog, wrap="word", state="normal",
                                         font=('Consolas', 10), height=14)
        txt.pack(fill=tk.BOTH, expand=True, padx=12, pady=5)

        for rel in releases:
            ver = rel["version"]
            body = rel["body"]
            is_latest = (ver == latest)
            tag = tr('app.latestTag', version=ver) if is_latest else f'  v{ver}'
            txt.insert(tk.END, tag + "\n", "header")
            txt.insert(tk.END, body.rstrip() + "\n\n", "body")

        txt.tag_config("header", font=('', 10, 'bold'), foreground="#2563eb")
        txt.tag_config("body", font=('Consolas', 9), foreground="#374151")
        txt.config(state="disabled")

        btn_f = ttk.Frame(dialog)
        btn_f.pack(fill=tk.X, padx=12, pady=(0, 12))
        ttk.Label(btn_f, text=tr('app.downloadHint'),
                  foreground="gray", wraplength=260, justify="left").pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_f, text=tr('app.download'), command=lambda: self._open_download(r['url'])
                   ).pack(side=tk.RIGHT, padx=3)
        ttk.Button(btn_f, text=tr('audit.close'), command=dialog.destroy).pack(side=tk.RIGHT, padx=3)

    @staticmethod
    def _open_download(url):
        webbrowser.open(url)

    def _auto_check_update(self):
        from utils.update_checker import check_update_async
        s = self.settings_service
        if s.get_setting("auto_check_update", "True") != "True":
            return
        def _on_result(r):
            self.root.after(0, lambda: self._on_auto_update_result(r))
        self.status_bar_mgr.set_pending_update(None)
        check_update_async(_on_result)

    def _on_auto_update_result(self, r):
        if r.get("has_update"):
            self.status_bar_mgr.set_pending_update(r["latest"])

    def open_project_url(self):
        webbrowser.open("https://github.com/hunyanjie/PersonalDAV")
