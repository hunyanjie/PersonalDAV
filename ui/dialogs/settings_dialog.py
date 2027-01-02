from ui.i18n import tr, get_language
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import os
from ui.widgets.collapsible_frame import CollapsibleFrame
from ui.widgets.enhanced_tooltip import EnhancedTooltip
from utils.event_bus import event_bus, EVENT_SETTINGS_CHANGED
from ui.dialogs.settings_security import SecuritySettingsSection
from ui.dialogs.settings_reminders import ReminderPresetSection
from utils.timezone_helper import TimezoneHelper
from utils.cert_helper import generate_self_signed_cert, get_cert_info, normalize_cert_path
from models.setting_defs import SettingDef
from models.constants import STATUS_MAPPING, TRANSPARENCY_MAPPING, REPEAT_OPTIONS, END_CONDITIONS
from services.auth_service import AuthService
from datetime import datetime
from utils.validators import validate_port
from ui.dialogs.confirm_dialog import ConfirmDialog


OPTION_KEYS = {
    "允许所有操作": "option.allowAll", "需要确认": "option.confirm", "禁止写操作": "option.safe",
    "不启用": "option.notEnabled", "待定": "option.tentative", "已确认": "option.confirmed",
    "已取消": "option.cancelled", "忙碌": "option.busy", "空闲": "option.free",
    "不重复": "option.neverRepeat", "每天": "option.daily", "每周": "option.weekly",
    "每两周": "option.biweekly", "每月": "option.monthly", "每年": "option.yearly",
    "自定义": "option.custom", "永不结束": "option.neverEnds", "按日期结束": "option.endByDate",
    "按次数结束": "option.endByCount", "内联 Base64": "option.inlineBase64",
    "HTTP 链接": "option.httpLink", "当前时间": "option.currentTime",
    "5整数倍": "option.snap5", "10整数倍": "option.snap10", "15整数倍": "option.snap15",
    "30整数倍": "option.snap30",
    "简体中文": "option.langZh", "English": "option.langEn",
}


def _opt_display(option):
    key = OPTION_KEYS.get(option)
    return tr(key) if key else option


def _opt_raw(display, options):
    for option in options or []:
        if _opt_display(option) == display:
            return option
    return display


SIMPLE_SETTINGS = [
    # 新增设置只需在此列表添加一行 SettingDef。
    # 参数: (key, label, widget_type, section, default, [db_default], [options], [width], [spin_from/to], [columnspan], [display_map])
    # widget_type: "check" 复选框 | "entry" 输入框 | "combo" 下拉框 | "spin" 数字框 | "scale" 滑块 | "sep" 分隔线
    # display_map: {显示值: 数据库值}，用于 combo 中显示中文、存储英文的场景
    # ========== 服务器控制 ==========
    SettingDef("auto_save_port", "自动保存端口号", "check", "服务器控制", default=True, db_default="True"),
    SettingDef("auto_start_server", "启动时自动启动服务器", "check", "服务器控制", default=False, db_default="False"),
    SettingDef("default_port", "默认端口号:", "entry", "服务器控制", default="8000", width=10),

    # ========== MCP 设置 ==========
    SettingDef("mcp_enabled", "启用 MCP 服务", "check", "MCP 服务", default=False, db_default="False"),
    SettingDef("mcp_port", "MCP 服务端口:", "entry", "MCP 服务", default="8100", width=10),
    SettingDef("auto_check_update", "启动时自动检查更新", "check", "通用设置", default=True, db_default="True"),
    SettingDef("ui_language", "界面语言:", "combo", "通用设置",
               default="简体中文", db_default="zh",
               options=["简体中文", "English"],
               display_map={"简体中文": "zh", "English": "en"}, width=12),
    SettingDef("file_version_limit", "文件历史版本保留数量:", "entry", "通用设置", default="20", width=8),
    SettingDef("file_version_total_mb", "文件历史版本总容量上限 (MB):", "entry", "通用设置", default="1024", width=8),
    SettingDef("mcp_readonly", "只读模式（禁止写操作）", "check", "MCP 服务", default=False, db_default="False"),
    SettingDef("mcp_safety_mode", "操作安全模式:", "combo", "MCP 服务",
               default="需要确认", db_default="confirm",
               options=["允许所有操作", "需要确认", "禁止写操作"],
               display_map={"允许所有操作": "allow", "需要确认": "confirm", "禁止写操作": "safe"}, width=14),

    # ========== MQTT / S3 插件 ==========
    SettingDef("mqtt_broker", "MQTT Broker 地址（插件）:", "entry", "云存储与通知", default="", width=28),
    SettingDef("mqtt_port", "MQTT 端口:", "entry", "云存储与通知", default="1883", width=8),
    SettingDef("mqtt_topic", "MQTT 主题:", "entry", "云存储与通知", default="personaldav/events", width=26),
    SettingDef("mqtt_username", "MQTT 用户名:", "entry", "云存储与通知", default="", width=18),
    SettingDef("mqtt_password", "MQTT 密码:", "entry", "云存储与通知", default="", width=18),
    SettingDef("mqtt_tls", "MQTT 使用 TLS", "check", "云存储与通知", default=False, db_default="False"),
    SettingDef("s3_endpoint", "S3 Endpoint（留空为 AWS）:", "entry", "云存储与通知", default="", width=34),
    SettingDef("s3_region", "S3 区域:", "entry", "云存储与通知", default="", width=16),
    SettingDef("s3_access_key", "S3 Access Key:", "entry", "云存储与通知", default="", width=26),
    SettingDef("s3_secret_key", "S3 Secret Key:", "entry", "云存储与通知", default="", width=26),
    SettingDef("s3_bucket", "S3 存储桶:", "entry", "云存储与通知", default="", width=20),
    SettingDef("s3_prefix", "S3 前缀目录:", "entry", "云存储与通知", default="", width=24),
    SettingDef("onedrive_client_id", "OneDrive Client ID:", "entry", "云存储与通知", default="", width=28),
    SettingDef("onedrive_client_secret", "OneDrive Client Secret:", "entry", "云存储与通知", default="", width=28),
    SettingDef("onedrive_refresh_token", "OneDrive Refresh Token:", "entry", "云存储与通知", default="", width=36),
    SettingDef("onedrive_tenant_id", "OneDrive 租户 ID（默认 common）:", "entry", "云存储与通知", default="common", width=20),
    SettingDef("gdrive_client_id", "Google Drive Client ID:", "entry", "云存储与通知", default="", width=28),
    SettingDef("gdrive_client_secret", "Google Drive Client Secret:", "entry", "云存储与通知", default="", width=28),
    SettingDef("gdrive_refresh_token", "Google Drive Refresh Token:", "entry", "云存储与通知", default="", width=36),

    # ========== 自动备份 ==========
    SettingDef("backup_enabled", "启用定时备份", "check", "备份", default=False, db_default="False"),
    SettingDef("backup_interval_hours", "备份间隔（小时）:", "entry", "备份", default="24", width=6),
    SettingDef("backup_keep_count", "保留备份数量:", "entry", "备份", default="5", width=6),
    SettingDef("backup_dir", "备份保存目录（留空为数据目录/backups）:", "entry", "备份", default="", width=36),
    SettingDef("backup_password", "加密密码（留空不加密）:", "entry", "备份", default="", width=24),
    SettingDef("backup_remote_type", "远程备份类型:", "combo", "备份", default="不启用", db_default="",
               options=["不启用", "WebDAV", "FTP/FTPS", "SFTP", "S3"],
               display_map={"不启用": "", "WebDAV": "webdav", "FTP/FTPS": "ftp", "SFTP": "sftp", "S3": "s3"}, width=12),
    SettingDef("backup_webdav_url", "WebDAV 目录地址（可选）:", "entry", "备份", default="", width=44),
    SettingDef("backup_webdav_username", "WebDAV 用户名:", "entry", "备份", default="", width=20),
    SettingDef("backup_webdav_password", "WebDAV 密码:", "entry", "备份", default="", width=20),
    SettingDef("backup_ftp_host", "FTP 服务器:", "entry", "备份", default="", width=24),
    SettingDef("backup_ftp_port", "FTP 端口:", "entry", "备份", default="21", width=8),
    SettingDef("backup_ftp_username", "FTP 用户名:", "entry", "备份", default="", width=20),
    SettingDef("backup_ftp_password", "FTP 密码:", "entry", "备份", default="", width=20),
    SettingDef("backup_ftp_path", "FTP 远程目录:", "entry", "备份", default="backups", width=24),
    SettingDef("backup_ftp_tls", "FTP 使用 TLS/FTPS", "check", "备份", default=False, db_default="False"),
    SettingDef("backup_sftp_host", "SFTP 服务器:", "entry", "备份", default="", width=24),
    SettingDef("backup_sftp_port", "SFTP 端口:", "entry", "备份", default="22", width=8),
    SettingDef("backup_sftp_username", "SFTP 用户名:", "entry", "备份", default="", width=20),
    SettingDef("backup_sftp_password", "SFTP 密码:", "entry", "备份", default="", width=20),
    SettingDef("backup_sftp_path", "SFTP 远程目录:", "entry", "备份", default="backups", width=24),
    SettingDef("backup_s3_prefix", "S3 备份前缀目录:", "entry", "备份", default="backups", width=24),

    # ========== 基本设置 ==========
    SettingDef("default_status", "默认事件状态:", "combo", "日历基本设置",
               default="已确认", db_default="CONFIRMED",
               options=list(STATUS_MAPPING.keys()),
               display_map=STATUS_MAPPING),
    SettingDef("default_version", "默认日历版本:", "combo", "日历基本设置",
                default="2.0", options=["1.0", "2.0", "2.1", "3.0"], width=10),
    SettingDef("default_priority", "默认优先级 (0-9):", "scale", "日历基本设置",
               default=5, db_default="5", spin_from=0, spin_to=9),
    SettingDef("default_transparency", "默认透明度:", "combo", "日历基本设置",
               default="忙碌", db_default="OPAQUE",
               options=list(TRANSPARENCY_MAPPING.keys()),
               display_map=TRANSPARENCY_MAPPING, width=10),
    SettingDef("default_sync_timezone", "结束时间使用相同时区", "check", "日历基本设置",
               default=True, db_default="True", columnspan=2),
    SettingDef("_sep1", "", "sep", "日历基本设置"),
    SettingDef("default_repeat", "默认重复规则:", "combo", "日历基本设置",
               default="不重复", options=REPEAT_OPTIONS, width=12),
    SettingDef("default_end_cond", "默认结束条件:", "combo", "日历基本设置",
               default="永不结束", options=END_CONDITIONS, width=12),
    SettingDef("default_end_count", "默认结束次数:", "spin", "日历基本设置",
               default="5", spin_from=1, spin_to=999, width=5),
    SettingDef("default_allday", "默认创建全天事件", "check", "日历基本设置",
               default=False, db_default="False", columnspan=2),
    SettingDef("default_force_reminder", "默认勾选强制提醒", "check", "日历基本设置",
               default=False, db_default="False", columnspan=2),
    SettingDef("ocr_enabled", "启用名片识别（需安装 OCR 可选依赖）", "check", "通用设置",
               default=False, db_default="False", columnspan=2),
    SettingDef("_sep2", "", "sep", "日历基本设置"),
    SettingDef("auto_start_app", "开机时自动启动程序", "check", "服务器控制",
               default=False, db_default="False"),
    SettingDef("ftp_encoding", "FTP 编码:", "combo", "FTP 设置",
               default="utf-8",
               options=["utf-8", "gbk", "gb2312", "big5", "shift-jis",
                        "euc-kr", "euc-jp", "cp1252", "iso-8859-1",
                        "cp1250", "cp1251", "koi8-r"],
               width=10),
    SettingDef("auto_start_ftp", "启动时自动启动文件服务 (FTP/SFTP/TFTP)", "check",
               "FTP 设置", default=False, db_default="False"),
    SettingDef("attachment_mode", "日历附件模式:", "combo", "服务器控制",
               default="内联 Base64", db_default="inline",
               options=["内联 Base64", "HTTP 链接"],
               display_map={"内联 Base64": "inline", "HTTP 链接": "uri"}, width=12),
    # ========== 安全设置 ==========
    # force_password / rate_limit 手工构建于 create_security_settings
    SettingDef("start_time_snap", "新建日程默认开始时间:", "combo", "日历基本设置",
               default="当前时间", db_default="current",
               options=["当前时间", "5整数倍", "10整数倍", "15整数倍", "30整数倍"],
               display_map={"当前时间": "current", "5整数倍": "5", "10整数倍": "10",
                            "15整数倍": "15", "30整数倍": "30"}, width=12),

    # ========== 回收站 ==========
    SettingDef("trash_retention_days", "回收站保留天数:", "combo", "服务器控制",
               default="30", options=["1", "3", "5", "7", "14", "30", "custom"], width=10,
               display_map={"1": "1", "3": "3", "5": "5", "7": "7", "14": "14", "30": "30", "custom": "自定义"}),
    SettingDef("trash_retention_custom", "自定义保留天数:", "entry", "服务器控制",
               default="30", width=10),
    # ========== 媒体工具 ==========
    SettingDef("ffmpeg_path", "ffmpeg 路径（留空自动检测）:", "entry", "媒体工具",
               default="", width=55),
    SettingDef("ffmpeg_auto_download", "找不到 ffmpeg 时自动下载", "check", "媒体工具",
               default=False, db_default="False"),
]


def _restart_application():
    import subprocess
    import sys
    try:
        if getattr(sys, "frozen", False):
            cmd = [sys.executable] + sys.argv[1:]
        else:
            cmd = [sys.executable] + sys.argv
        subprocess.Popen(cmd, close_fds=True)
    except Exception:
        return False
    return True


def _prompt_language_restart(parent):
    if messagebox.askyesno(tr('shell.languageRestartTitle'),
                           tr('shell.languageRestartMessage'), parent=parent):
        if _restart_application():
            try:
                parent.destroy()
            except Exception:
                pass


class SettingsDialog(tk.Toplevel):
    """系统设置对话框 - 声明式设置管理"""
    def __init__(self, parent, db_service, on_save_callback):
        super().__init__(parent)
        self.title(tr('settings.title'))
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        win_w = min(1020, max(760, sw - 80))
        win_h = min(840, max(560, sh - 120))
        self.geometry(f"{win_w}x{win_h}")
        self.minsize(720, 520)
        # self.geometry("800x750")
        self.transient(parent)
        self.grab_set()
        self.db = db_service
        self.on_save_callback = on_save_callback
        self._port_ck_fns = {}
        self._security_section = SecuritySettingsSection(self)
        self._reminder_section = ReminderPresetSection(self)

        main_frame = ttk.Frame(self); main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        notebook = ttk.Notebook(main_frame); notebook.pack(fill=tk.BOTH, expand=True)

        general_frame = ttk.Frame(notebook); notebook.add(general_frame, text=tr('settings.tab.general'))
        server_frame = self._scroll_tab(notebook, tr('settings.tab.server'))
        calendar_frame = ttk.Frame(notebook); notebook.add(calendar_frame, text=tr('settings.tab.calendar'))
        log_frame = self._scroll_tab(notebook, tr('settings.tab.log'))
        security_frame = self._scroll_tab(notebook, tr('settings.tab.security'))
        sync_frame = self._scroll_tab(notebook, tr('settings.tab.sync'))
        audit_frame = ttk.Frame(notebook); notebook.add(audit_frame, text=tr('settings.tab.audit'))
        mcp_frame = self._scroll_tab(notebook, tr('settings.tab.mcp'))
        search_frame = self._scroll_tab(notebook, tr('settings.tab.search'))
        mount_frame = ttk.Frame(notebook); notebook.add(mount_frame, text=tr('settings.tab.mount'))
        media_frame = self._scroll_tab(notebook, tr('settings.tab.media'))
        plugin_frame = ttk.Frame(notebook); notebook.add(plugin_frame, text=tr('settings.tab.plugins'))

        self.create_general_settings(general_frame)
        self.create_server_settings(server_frame)
        self.create_calendar_settings(calendar_frame)
        self.create_log_settings(log_frame)
        self._security_section.create_ui(security_frame)
        self.create_sync_settings(sync_frame)
        self.create_audit_log_viewer(audit_frame)
        self.create_mcp_settings(mcp_frame)
        self.create_search_settings(search_frame)
        self.create_mount_settings(mount_frame)
        self.create_media_settings(media_frame)
        self.create_plugin_settings(plugin_frame)

        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(fill=tk.X, pady=10)
        ttk.Button(btn_frame, text=tr('settings.reset'), command=self.reset_settings).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text=tr('rm.save'), command=self.save_settings).pack(side=tk.RIGHT, padx=5)
        ttk.Button(btn_frame, text=tr('common.cancel'), command=self.destroy).pack(side=tk.RIGHT, padx=5)

        self.load_settings()
        from utils.window_utils import center_window
        center_window(self, parent)

    def destroy(self):
        try:
            self.unbind_all('<MouseWheel>')
        except Exception:
            pass
        super().destroy()

    # ── 声明式引擎 ──────────────────────────────────────────────

    def _make_scrollable(self, page):
        canvas = tk.Canvas(page, highlightthickness=0, bd=0)
        vbar = ttk.Scrollbar(page, orient='vertical', command=canvas.yview)
        canvas.configure(yscrollcommand=vbar.set)
        vbar.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        inner = ttk.Frame(canvas)
        win = canvas.create_window((0, 0), window=inner, anchor='nw')
        inner.bind('<Configure>', lambda e: canvas.configure(scrollregion=canvas.bbox('all')))
        canvas.bind('<Configure>', lambda e: canvas.itemconfigure(win, width=e.width))

        def _on_wheel(event):
            canvas.yview_scroll(int(-event.delta / 120), 'units')

        def _bind_wheel(_e):
            canvas.bind_all('<MouseWheel>', _on_wheel)

        def _unbind_wheel(_e):
            canvas.unbind_all('<MouseWheel>')

        canvas.bind('<Enter>', _bind_wheel)
        canvas.bind('<Leave>', _unbind_wheel)
        canvas.bind('<Destroy>', _unbind_wheel)
        inner.bind('<Enter>', _bind_wheel)
        inner.bind('<Leave>', _unbind_wheel)
        return inner

    def _scroll_tab(self, notebook, text):
        page = ttk.Frame(notebook)
        notebook.add(page, text=text)
        return self._make_scrollable(page)

    def _build_simple(self, parent, section, start_row=0):
        row = start_row
        for d in SIMPLE_SETTINGS:
            if d.section != section:
                continue
            if d.widget_type == "check":
                var = tk.BooleanVar()
                ttk.Checkbutton(parent, text=tr('setting.' + d.key, default=d.label), variable=var).grid(
                    row=row, column=0, columnspan=max(1, d.columnspan), sticky="w", padx=5, pady=5)
                setattr(self, f"{d.key}_var", var)
            elif d.widget_type == "entry":
                ttk.Label(parent, text=tr('setting.' + d.key, default=d.label)).grid(row=row, column=0, sticky="w", padx=5, pady=5)
                var = tk.StringVar()
                ttk.Entry(parent, textvariable=var, width=d.width or 20).grid(row=row, column=1, sticky="w")
                setattr(self, f"{d.key}_var", var)
            elif d.widget_type == "combo":
                ttk.Label(parent, text=tr('setting.' + d.key, default=d.label)).grid(row=row, column=0, sticky="w", padx=5, pady=5)
                var = tk.StringVar()
                ttk.Combobox(parent, textvariable=var, values=[_opt_display(o) for o in (d.options or [])],
                             state="readonly", width=d.width or 12).grid(row=row, column=1, sticky="w")
                setattr(self, f"{d.key}_var", var)
            elif d.widget_type == "spin":
                ttk.Label(parent, text=tr('setting.' + d.key, default=d.label)).grid(row=row, column=0, sticky="w", padx=5, pady=5)
                var = tk.StringVar()
                ttk.Spinbox(parent, textvariable=var, from_=d.spin_from or 1, to=d.spin_to or 99,
                            width=d.width or 5).grid(row=row, column=1, sticky="w")
                setattr(self, f"{d.key}_var", var)
            elif d.widget_type == "scale":
                ttk.Label(parent, text=tr('setting.' + d.key, default=d.label)).grid(row=row, column=0, sticky="w", padx=5, pady=5)
                var = tk.IntVar()
                frame = ttk.Frame(parent)
                frame.grid(row=row, column=1, sticky="w")
                label = ttk.Label(frame, text=f" {d.default} ", width=3, relief=tk.RIDGE, anchor="center")
                ttk.Scale(frame, from_=d.spin_from or 0, to=d.spin_to or 9, variable=var,
                          orient='horizontal', length=150,
                          command=lambda v, lb=label: lb.config(text=f" {int(float(v))} ")).pack(side=tk.LEFT)
                label.pack(side=tk.LEFT, padx=5)
                setattr(self, f"{d.key}_var", var)
                setattr(self, f"{d.key}_label", label)
            elif d.widget_type == "sep":
                ttk.Separator(parent, orient='horizontal').grid(
                    row=row, column=0, columnspan=2, sticky='ew', pady=5)
            row += 1
        return row

    def _load_simple(self):
        s = self.db
        for d in SIMPLE_SETTINGS:
            if d.widget_type == "sep":
                continue
            var = getattr(self, f"{d.key}_var")
            if d.widget_type == "check":
                var.set(s.get_setting(d.key, d.db_default) == "True")
            elif d.display_map:
                rev = {v: k for k, v in d.display_map.items()}
                var.set(_opt_display(rev.get(s.get_setting(d.key, d.db_default), d.default)))
            elif d.widget_type == "scale":
                val = int(s.get_setting(d.key, d.db_default))
                var.set(val)
                label = getattr(self, f"{d.key}_label", None)
                if label: label.config(text=f" {val} ")
            elif d.widget_type == "combo":
                var.set(_opt_display(s.get_setting(d.key, d.db_default)))
            else:
                var.set(s.get_setting(d.key, d.db_default))

    def _save_simple(self):
        s = self.db
        for d in SIMPLE_SETTINGS:
            if d.widget_type == "sep":
                continue
            var = getattr(self, f"{d.key}_var")
            if d.widget_type == "check":
                s.set_setting(d.key, str(var.get()))
            elif d.display_map:
                raw = _opt_raw(var.get(), list(d.display_map.keys()))
                s.set_setting(d.key, d.display_map.get(raw, d.db_default))
            elif d.widget_type == "combo":
                raw = _opt_raw(var.get(), d.options or [])
                s.set_setting(d.key, str(raw))
            elif d.widget_type == "scale":
                s.set_setting(d.key, str(var.get()))
            else:
                s.set_setting(d.key, str(var.get()))

    def _reset_simple(self):
        for d in SIMPLE_SETTINGS:
            if d.widget_type == "sep":
                continue
            var = getattr(self, f"{d.key}_var")
            if d.widget_type == "scale":
                var.set(d.default)
                label = getattr(self, f"{d.key}_label", None)
                if label: label.config(text=f" {d.default} ")
            else:
                var.set(_opt_display(d.default) if d.widget_type == "combo" else d.default)

    # ── 服务器设置 ──────────────────────────────────────────────

    def _setup_port_validation(self, parent_frame, key):
        if not hasattr(self, f"{key}_var"):
            return
        var = getattr(self, f"{key}_var")
        target = str(var)
        for child in parent_frame.winfo_children():
            if not isinstance(child, ttk.Entry):
                continue
            if str(child.cget("textvariable")) != target:
                continue
            def _ck(*_, entry=child):
                ok, msg = validate_port(entry.get())
                entry.config(foreground="red" if not ok else "orange" if msg else "black")
            var.trace("w", _ck)
            self._port_ck_fns[key] = _ck
            break

    def _refresh_port_validations(self):
        for fn in self._port_ck_fns.values():
            fn()

    def create_server_settings(self, parent):
        f = ttk.LabelFrame(parent, text=tr('srv.control'))
        f.pack(fill=tk.X, padx=5, pady=5)
        self._build_simple(f, "服务器控制")
        self._setup_port_validation(f, "default_port")

        close_f = ttk.LabelFrame(parent, text=tr('srv.closeBehavior'))
        close_f.pack(fill=tk.X, padx=5, pady=5)
        self.close_action_var = tk.StringVar(value="ask")
        ttk.Radiobutton(close_f, text=tr('srv.ask'), variable=self.close_action_var, value="ask").pack(anchor="w", padx=10, pady=2)
        ttk.Radiobutton(close_f, text=tr('srv.exit'), variable=self.close_action_var, value="exit").pack(anchor="w", padx=10, pady=2)
        ttk.Radiobutton(close_f, text=tr('srv.tray'), variable=self.close_action_var, value="tray").pack(anchor="w", padx=10, pady=2)

        ssl_f = CollapsibleFrame(parent, text=tr('srv.sslFrame'), expanded=False)
        ssl_f.pack(fill=tk.X, padx=5, pady=2)
        body = ssl_f.body

        self.ssl_enabled_var = tk.BooleanVar()
        ttk.Checkbutton(body, text=tr('srv.sslEnable'), variable=self.ssl_enabled_var).grid(
            row=0, column=0, columnspan=3, sticky="w", padx=5, pady=5)

        ttk.Label(body, text=tr('srv.connMode')).grid(row=1, column=0, sticky="w", padx=5, pady=2)
        self._protocol_var = tk.StringVar()
        protocol_cb = ttk.Combobox(body, textvariable=self._protocol_var, state="readonly",
                                   values=[tr('srv.httpBoth'), tr('srv.httpsOnly'), tr('srv.httpOnly')], width=22)
        protocol_cb.grid(row=1, column=1, columnspan=2, sticky="w", padx=5, pady=2)

        ttk.Label(body, text=tr('srv.certFile')).grid(row=2, column=0, sticky="w", padx=5, pady=2)
        self.ssl_cert_var = tk.StringVar()
        ttk.Entry(body, textvariable=self.ssl_cert_var).grid(row=2, column=1, sticky="we", padx=2)
        ttk.Button(body, text=tr('mount.browse'), command=lambda: self._browse_ssl("cert")).grid(row=2, column=2, padx=2)

        ttk.Label(body, text=tr('srv.keyFile')).grid(row=3, column=0, sticky="w", padx=5, pady=2)
        self.ssl_key_var = tk.StringVar()
        ttk.Entry(body, textvariable=self.ssl_key_var).grid(row=3, column=1, sticky="we", padx=2)
        ttk.Button(body, text=tr('mount.browse'), command=lambda: self._browse_ssl("key")).grid(row=3, column=2, padx=2)

        btn_f = ttk.Frame(body)
        btn_f.grid(row=4, column=0, columnspan=3, pady=5)
        ttk.Button(btn_f, text=tr('srv.genCert'), command=self._generate_cert).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_f, text=tr('srv.certGuide'), command=self._show_cert_guide).pack(side=tk.LEFT, padx=5)

        self._cert_info_label = ttk.Label(body, text="", foreground="gray")
        self._cert_info_label.grid(row=5, column=0, columnspan=3, sticky="w", padx=5, pady=2)
        self._auto_renew_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(body, text=tr('srv.autoRenew'),
                        variable=self._auto_renew_var).grid(row=6, column=0, columnspan=3, sticky="w", padx=5, pady=2)
        body.grid_columnconfigure(1, weight=1)

        # FTP / WebDAV / TFTP 设置
        extra_f = CollapsibleFrame(parent, text=tr('srv.extraFrame'), expanded=False)
        extra_f.pack(fill=tk.X, padx=5, pady=2)
        body = extra_f.body
        row = 0
        ttk.Label(body, text=tr('srv.webdavRoot'),
                  foreground="gray").grid(row=row, column=0, columnspan=5, sticky="w", padx=5, pady=2)
        row += 1

        # FTP row
        self.ftp_enabled_var = tk.BooleanVar()
        ttk.Checkbutton(body, text="FTP", variable=self.ftp_enabled_var).grid(row=row, column=0, sticky="w", padx=5, pady=2)
        ttk.Label(body, text=tr('rt.port')).grid(row=row, column=1, sticky="w")
        self.ftp_port_var = tk.StringVar(value="21")
        ttk.Entry(body, textvariable=self.ftp_port_var, width=6).grid(row=row, column=2, sticky="w")
        self.ftps_check_var = tk.BooleanVar()
        ttk.Checkbutton(body, text="FTPS(SSL)", variable=self.ftps_check_var).grid(row=row, column=3, padx=5)
        ttk.Label(body, text=tr('srv.rootDir')).grid(row=row, column=4, sticky="w", padx=5)
        self.ftp_root_var = tk.StringVar(value="./ftp_root")
        ttk.Entry(body, textvariable=self.ftp_root_var, width=30).grid(row=row, column=5, sticky="we")
        ttk.Button(body, text=tr('mount.browse'), command=lambda: self._browse_ftp_dir(self.ftp_root_var)).grid(row=row, column=6)
        body.grid_columnconfigure(5, weight=1)
        row += 1

        # SFTP row
        self.sftp_enabled_var = tk.BooleanVar()
        ttk.Checkbutton(body, text="SFTP", variable=self.sftp_enabled_var).grid(row=row, column=0, sticky="w", padx=5, pady=2)
        ttk.Label(body, text=tr('rt.port')).grid(row=row, column=1, sticky="w")
        self.sftp_port_var = tk.StringVar(value="22")
        ttk.Entry(body, textvariable=self.sftp_port_var, width=6).grid(row=row, column=2, sticky="w")
        ttk.Label(body, text=tr('srv.rootDir')).grid(row=row, column=4, sticky="w", padx=5)
        self.sftp_root_var = tk.StringVar(value="./sftp_root")
        ttk.Entry(body, textvariable=self.sftp_root_var, width=30).grid(row=row, column=5, sticky="we")
        ttk.Button(body, text=tr('mount.browse'), command=lambda: self._browse_ftp_dir(self.sftp_root_var)).grid(row=row, column=6)
        row += 1

        # TFTP row
        self.tftp_enabled_var = tk.BooleanVar()
        ttk.Checkbutton(body, text="TFTP", variable=self.tftp_enabled_var).grid(row=row, column=0, sticky="w", padx=5, pady=2)
        ttk.Label(body, text=tr('rt.port')).grid(row=row, column=1, sticky="w")
        self.tftp_port_var = tk.StringVar(value="69")
        ttk.Entry(body, textvariable=self.tftp_port_var, width=6).grid(row=row, column=2, sticky="w")
        ttk.Label(body, text=tr('srv.rootDir')).grid(row=row, column=4, sticky="w", padx=5)
        self.tftp_root_var = tk.StringVar(value="./tftp_root")
        ttk.Entry(body, textvariable=self.tftp_root_var, width=30).grid(row=row, column=5, sticky="we")
        ttk.Button(body, text=tr('mount.browse'), command=lambda: self._browse_ftp_dir(self.tftp_root_var)).grid(row=row, column=6)
        row += 1

        # FTP 独立密码
        ttk.Label(body, text=tr('srv.ftpPassword')).grid(row=row, column=0, sticky="w", padx=5, pady=3)
        self.ftp_password_var = tk.StringVar()
        ttk.Entry(body, textvariable=self.ftp_password_var, show="*", width=16).grid(row=row, column=1, columnspan=2, sticky="w", padx=2)
        ttk.Label(body, text=tr('srv.ftpPasswordHint')).grid(row=row, column=3, sticky="w", padx=2)
        row += 1

        # Simple FTP settings from SettingDef
        row = self._build_simple(body, "FTP 设置", start_row=row)

        # Load port validation for each port entry
        for port_key in ("ftp_port", "sftp_port", "tftp_port"):
            self._setup_port_validation(body, port_key)

        # 备份与恢复
        bk_f = CollapsibleFrame(parent, text=tr('srv.backupFrame'))
        bk_f.pack(fill=tk.X, padx=5, pady=2)
        ttk.Label(bk_f.body, text=tr('srv.backupDesc'),
                  foreground="gray", wraplength=500).pack(anchor="w", padx=10, pady=2)
        btn_f = ttk.Frame(bk_f.body)
        btn_f.pack(pady=5)
        ttk.Button(btn_f, text=tr('srv.exportBackup'), command=self._export_backup).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_f, text=tr('srv.importBackup'), command=self._import_backup).pack(side=tk.LEFT, padx=5)
        ttk.Separator(bk_f.body, orient="horizontal").pack(fill="x", padx=10, pady=5)
        ttk.Label(bk_f.body, text=tr('srv.compactDesc'),
                  foreground="gray", wraplength=500).pack(anchor="w", padx=10, pady=2)
        ttk.Button(bk_f.body, text=tr('srv.compactDb'), command=self._compact_db).pack(anchor="w", padx=10, pady=3)

    # ── 同步设置 ────────────────────────────────────────────────

    def create_sync_settings(self, parent):
        f = ttk.LabelFrame(parent, text=tr('srv.syncFrame'))
        f.pack(fill=tk.X, padx=5, pady=5)

        ttk.Label(f, text=tr('srv.syncUrl')).grid(row=0, column=0, sticky="w", padx=5, pady=3)
        self.sync_url_var = tk.StringVar()
        enf = ttk.Frame(f)
        enf.grid(row=0, column=1, columnspan=2, sticky="we", padx=2)
        ttk.Entry(enf, textvariable=self.sync_url_var).pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Label(enf, text="https://example.com/remote.php/dav/", foreground="gray").pack(side=tk.LEFT, padx=5)

        ttk.Label(f, text=tr('srv.syncUser')).grid(row=1, column=0, sticky="w", padx=5, pady=3)
        self.sync_user_var = tk.StringVar()
        ttk.Entry(f, textvariable=self.sync_user_var).grid(row=1, column=1, columnspan=2, sticky="we", padx=2, pady=3)

        ttk.Label(f, text=tr('srv.syncAppPassword')).grid(row=2, column=0, sticky="w", padx=5, pady=3)
        self.sync_password_var = tk.StringVar()
        ttk.Entry(f, textvariable=self.sync_password_var, show="*").grid(row=2, column=1, columnspan=2, sticky="we", padx=2, pady=3)

        ttk.Label(f, text=tr('srv.syncInterval')).grid(row=3, column=0, sticky="w", padx=5, pady=3)
        sf = ttk.Frame(f)
        sf.grid(row=3, column=1, columnspan=2, sticky="w", padx=2)
        self.sync_interval_var = tk.StringVar(value="30")
        ttk.Spinbox(sf, from_=5, to=1440, textvariable=self.sync_interval_var, width=6).pack(side=tk.LEFT)
        ttk.Label(sf, text=tr('srv.minutes')).pack(side=tk.LEFT, padx=2)

        self.sync_enabled_var = tk.BooleanVar()
        ttk.Checkbutton(f, text=tr('srv.syncEnable'), variable=self.sync_enabled_var).grid(row=4, column=0, columnspan=3, sticky="w", padx=5, pady=5)

        ttk.Label(f, text=tr('srv.syncTip'),
                  foreground="gray", wraplength=500).grid(row=5, column=0, columnspan=3, sticky="w", padx=5, pady=2)
        f.grid_columnconfigure(1, weight=1)


    # ── 安全设置 ────────────────────────────────────────────────
    # 已提取至 SecuritySettingsSection



    # ── MCP 服务设置 ────────────────────────────────────────────

    def create_mcp_settings(self, parent):
        f = ttk.LabelFrame(parent, text=tr('mcp.control'))
        f.pack(fill=tk.X, padx=5, pady=5)
        self._build_simple(f, "MCP 服务")

        info = ttk.LabelFrame(parent, text=tr('mcp.conn'))
        info.pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(info, text=tr('mcp.connHint'),
                  wraplength=500).pack(anchor="w", padx=10, pady=5)
        self._mcp_url_label = ttk.Label(info, text="", foreground="blue", font=('Consolas', 10))
        self._mcp_url_label.pack(anchor="w", padx=10, pady=5)
        ttk.Label(info, text=tr('mcp.connTip'),
                  foreground="gray", wraplength=500).pack(anchor="w", padx=10, pady=5)

        self._setup_port_validation(f, "mcp_port")

        def update_url(*_):
            port = self.mcp_port_var.get() if hasattr(self, 'mcp_port_var') else "8100"
            self._mcp_url_label.config(text=f"URL: http://127.0.0.1:{port}/sse")

        if hasattr(self, 'mcp_port_var'):
            self.mcp_port_var.trace("w", update_url)
        self.after(100, update_url)

        # MCP 令牌
        token_f = ttk.LabelFrame(parent, text=tr('mcp.tokenFrame'))
        token_f.pack(fill=tk.X, padx=5, pady=5)
        self._mcp_token_var = tk.StringVar()
        token_entry = ttk.Entry(token_f, textvariable=self._mcp_token_var, state="readonly", width=70)
        token_entry.pack(fill=tk.X, padx=5, pady=5)
        self._mcp_token_time_var = tk.StringVar()
        ttk.Label(token_f, textvariable=self._mcp_token_time_var, foreground="gray", font=('', 8)).pack(anchor="w", padx=5)
        btn_f = ttk.Frame(token_f)
        btn_f.pack(fill=tk.X, padx=5, pady=5)
        copy_btn = ttk.Button(btn_f, text=tr('mcp.copyToken'), command=self._copy_mcp_token)
        copy_btn.pack(side=tk.LEFT, padx=2)
        self._mcp_tip = EnhancedTooltip(copy_btn, tr('mcp.passwordTip'))
        self._rotate_token_btn = ttk.Button(btn_f, text=tr('mcp.rotate'), command=self._rotate_mcp_token)
        self._rotate_token_btn.pack(side=tk.LEFT, padx=2)
        ttk.Label(btn_f, text=tr('mcp.invalidate'),
                  foreground="gray").pack(side=tk.LEFT)

        # API 令牌 (v3.4)
        tok_f = ttk.LabelFrame(parent, text=tr('mcp.apiTokens'))
        tok_f.pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(tok_f, text=tr('mcp.tokenHashHint'),
                  wraplength=500, foreground="gray").pack(anchor="w", padx=10, pady=2)
        
        # 使用 Frame 包装 Treeview 和 Scrollbar
        tok_tree_frame = ttk.Frame(tok_f)
        tok_tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        self._tok_tree = ttk.Treeview(tok_tree_frame, columns=("note", "scopes", "expires", "used"), show="headings", height=5)
        self._tok_tree.heading('note', text=tr('mcp.colNote'))
        self._tok_tree.heading('scopes', text=tr('mcp.colScopes'))
        self._tok_tree.heading('expires', text=tr('mcp.colExpires'))
        self._tok_tree.heading('used', text=tr('mcp.colUsed'))
        self._tok_tree.column("note", width=100)
        self._tok_tree.column("scopes", width=200)
        self._tok_tree.column("expires", width=100)
        self._tok_tree.column("used", width=120)
        
        # 添加垂直滚动条
        tree_scroll = ttk.Scrollbar(tok_tree_frame, orient=tk.VERTICAL, command=self._tok_tree.yview)
        self._tok_tree.configure(yscrollcommand=tree_scroll.set)
        
        self._tok_tree.pack(side=tk.LEFT, fill=tk.X, expand=True)
        tree_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        tok_btn_frame = ttk.Frame(tok_f)
        tok_btn_frame.pack(fill=tk.X, padx=10, pady=5)
        ttk.Button(tok_btn_frame, text=tr('mcp.newToken'), command=self._show_create_token).pack(side=tk.LEFT, padx=2)
        ttk.Button(tok_btn_frame, text=tr('common.edit'), command=self._edit_selected_api_token).pack(side=tk.LEFT, padx=2)
        ttk.Button(tok_btn_frame, text=tr('common.delete'), command=self._delete_selected_api_token).pack(side=tk.LEFT, padx=2)

        def _copy_token(event=None):
            sel = self._tok_tree.selection()
            if not sel:
                return
            tok_data = getattr(self._tok_tree, "_tok_id_map", {}).get(sel[0])
            if tok_data and tok_data.get("_raw"):
                self.clipboard_clear()
                self.clipboard_append(tok_data["_raw"])

        def _tok_right_click(event):
            item = self._tok_tree.identify_row(event.y)
            if not item:
                return
            self._tok_tree.selection_set(item)
            tok_data = getattr(self._tok_tree, "_tok_id_map", {}).get(item, {})
            menu = tk.Menu(self, tearoff=0)
            if tok_data.get("_raw"):
                menu.add_command(label=tr('mcp.copyToken'), command=_copy_token)
            menu.add_command(label=tr('common.edit'), command=lambda: self._edit_api_token(item))
            menu.add_command(label=tr('mcp.editNote'), command=lambda: self._update_api_token_note(item))
            menu.add_command(label=tr('common.delete'), command=lambda: self._delete_api_token(item))
            menu.post(event.x_root, event.y_root)

        def _tok_double_click(event):
            item = self._tok_tree.identify_row(event.y)
            if item:
                self._edit_api_token(item)

        self._tok_tree.bind("<Button-3>", _tok_right_click)
        self._tok_tree.bind("<Double-1>", _tok_double_click)
        self._tok_tree.bind("<Control-c>", _copy_token)
        self._refresh_api_tokens()

        tools = ttk.LabelFrame(parent, text=tr('mcp.tools'))
        tools.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        cols = (tr('mcp.toolName'), tr('mcp.toolCategory'), tr('mcp.toolDesc'))
        tree = ttk.Treeview(tools, columns=cols, show="headings", height=6)
        for c in cols:
            tree.heading(c, text=c)
            tree.column(c, width=200 if c == tr('mcp.toolDesc') else 100)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll = ttk.Scrollbar(tools, orient=tk.VERTICAL, command=tree.yview)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        tree.configure(yscrollcommand=scroll.set)

        tool_list = [
            ("server_start(port)", tr('mcp.catServer'), tr('mcp.startServer')),
            ("server_stop()", tr('mcp.catServer'), tr('mcp.stopServer')),
            ("server_status()", tr('mcp.catServer'), tr('mcp.serverStatus')),
            ("list_contacts()", tr('mcp.catContacts'), tr('mcp.listContacts')),
            ("get_contact(uid)", tr('mcp.catContacts'), tr('mcp.getContact')),
            ("create_contact(vcard)", tr('mcp.catContacts'), tr('mcp.createContact')),
            ("update_contact(uid, vcard)", tr('mcp.catContacts'), tr('mcp.updateContact')),
            ("delete_contact(uid)", tr('mcp.catContacts'), tr('mcp.deleteContact')),
            ("list_events()", tr('mcp.catCalendar'), tr('mcp.listEvents')),
            ("get_event(uid)", tr('mcp.catCalendar'), tr('mcp.getEvent')),
            ("create_event(ical)", tr('mcp.catCalendar'), tr('mcp.createEvent')),
            ("update_event(uid, ical)", tr('mcp.catCalendar'), tr('mcp.updateEvent')),
            ("delete_event(uid)", tr('mcp.catCalendar'), tr('mcp.deleteEvent')),
            ("get_config()", tr('mcp.catSystem'), tr('mcp.getConfig')),
            ("dav_health_check(url)", tr('mcp.catSystem'), tr('mcp.healthCheck')),
            ("ftp_servers_start()", tr('mcp.catFiles'), tr('mcp.ftpStart')),
            ("ftp_servers_stop()", tr('mcp.catFiles'), tr('mcp.ftpStop')),
            ("ftp_servers_status()", tr('mcp.catFiles'), tr('mcp.ftpStatus')),
            ("ftp_list_dir(...)", tr('mcp.catRemote'), tr('mcp.ftpList')),
            ("ftp_download(...)", tr('mcp.catRemote'), tr('mcp.ftpDownload')),
            ("ftp_upload(...)", tr('mcp.catRemote'), tr('mcp.ftpUpload')),
            ("ftp_delete(...)", tr('mcp.catRemote'), tr('mcp.ftpDelete')),
            ("ftp_rename(...)", tr('mcp.catRemote'), tr('mcp.ftpRename')),
            ("ftp_mkdir(...)", tr('mcp.catRemote'), tr('mcp.ftpMkdir')),
            ("ftp_rmdir(...)", tr('mcp.catRemote'), tr('mcp.ftpRmdir')),
            ("smb_list_shares(...)", tr('mcp.catRemote'), tr('mcp.smbShares')),
            ("smb_list_files(...)", tr('mcp.catRemote'), tr('mcp.smbFiles')),
            ("search_contacts(query, limit)", tr('mcp.catSearch'), tr('mcp.searchContacts')),
            ("search_events(query, date_from, date_to, limit)", tr('mcp.catSearch'), tr('mcp.searchEvents')),
            ("detect_contact_duplicates(threshold)", tr('mcp.catAnalysis'), tr('mcp.detectContactDup')),
            ("detect_event_conflicts(date_from, date_to)", tr('mcp.catAnalysis'), tr('mcp.detectEventConflicts')),
            ("detect_upcoming_conflicts(days)", tr('mcp.catAnalysis'), tr('mcp.detectUpcoming')),
        ]
        for name, cat, desc in tool_list:
            tree.insert("", tk.END, values=(name, cat, desc))

    # ── 审计日志查看器 ──────────────────────────────────────────

    def create_audit_log_viewer(self, parent):
        from services.auth_service import AuthService
        filter_var = tk.StringVar(value=tr('audit.all'))
        filter_frame = ttk.Frame(parent)
        filter_frame.pack(fill=tk.X, padx=5, pady=(5, 0))
        ttk.Label(filter_frame, text=tr('audit.filter')).pack(side=tk.LEFT, padx=2)
        filter_combo = ttk.Combobox(filter_frame, textvariable=filter_var, state="readonly", width=12,
                                    values=[tr('audit.all'), 'WebDAV', 'FTP', 'FTPS', 'SFTP', 'MCP'])
        filter_combo.pack(side=tk.LEFT, padx=2)

        cols = (tr('audit.colTime'), tr('audit.colIp'), tr('audit.colStatus'), tr('audit.colProtocol'), tr('audit.colDetail'))
        tree_frame = ttk.Frame(parent)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        tree = ttk.Treeview(tree_frame, columns=cols, show="headings", height=20)
        for c in cols:
            tree.heading(c, text=c)
            tree.column(c, width=180 if c == tr('audit.colTime') else 140 if c == tr('audit.colIp') else 80)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=tree.yview)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        tree.configure(yscrollcommand=scroll.set)

        def refresh(*_):
            tree.delete(*tree.get_children())
            proto = filter_var.get()
            logs = AuthService().get_auth_logs_filtered(protocol='' if proto == tr('audit.all') else proto, limit=500)
            for log in logs:
                tag = "success" if log["success"] else "failure"
                status = tr('audit.success') if log['success'] else tr('audit.failed')
                tree.insert("", tk.END, iid=str(log.get("id", "")),
                            values=(log["time"], log["ip"], status, log["method"], log["detail"]),
                            tags=(tag,))
            tree.tag_configure("success", foreground="green")
            tree.tag_configure("failure", foreground="red")

        def _show_detail(event):
            from database.db_manager import Database
            sel = tree.selection()
            if not sel:
                return
            log_id = sel[0]
            if not log_id.isdigit():
                return
            rows = Database().query(
                "SELECT id, timestamp, ip, success, method, detail, prev_hash, hash FROM auth_logs WHERE id=?",
                (int(log_id),)
            )
            if not rows:
                return
            r = rows[0]
            detail_win = tk.Toplevel(self)
            detail_win.title(tr('audit.detailTitle'))
            detail_win.transient(self)
            detail_win.grab_set()
            detail_win.geometry("500x350")
            from utils.window_utils import center_window
            center_window(detail_win, self)
            fields = [
                ("ID", str(r[0])),
                (tr('audit.colTime'), str(r[1] or '')),
                ("IP", str(r[2] or "")),
                (tr('audit.colStatus'), tr('audit.success') if r[3] else tr('audit.failed')),
                (tr('audit.colProtocol'), str(r[4] or '')),
                (tr('audit.colDetail'), str(r[5] or '')),
                (tr('audit.prevHash'), str(r[6] or '')),
                (tr('audit.curHash'), str(r[7] or '')),
            ]
            main_f = ttk.Frame(detail_win, padding=10)
            main_f.pack(fill=tk.BOTH, expand=True)
            for i, (label, value) in enumerate(fields):
                ttk.Label(main_f, text=label + ":", font=("", 9, "bold")).grid(
                    row=i, column=0, sticky="ne", padx=(0, 5), pady=2)
                txt = tk.Text(main_f, height=1 if i < 6 else 2, width=50, wrap=tk.WORD,
                              font=("Consolas", 9), relief=tk.FLAT, bg=self.cget("bg"))
                txt.grid(row=i, column=1, sticky="nw", padx=2, pady=2)
                txt.insert("1.0", value)
                txt.config(state=tk.DISABLED)
            btn_f = ttk.Frame(detail_win)
            btn_f.pack(pady=(0, 8))
            ttk.Button(btn_f, text=tr('audit.close'), command=detail_win.destroy).pack()

        tree.bind("<Double-1>", _show_detail)

        filter_combo.bind("<<ComboboxSelected>>", refresh)

        btn_f = ttk.Frame(parent)
        btn_f.pack(fill=tk.X, padx=5, pady=(0, 5))
        ttk.Button(btn_f, text=tr('audit.refresh'), command=refresh).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_f, text=tr('audit.clear'), command=lambda: [
            __import__("database.db_manager", fromlist=["Database"]).Database().execute("DELETE FROM auth_logs"), refresh()
        ]).pack(side=tk.LEFT, padx=2)

        refresh()

    # ── 日历设置 ────────────────────────────────────────────────

    def create_general_settings(self, parent):
        nb = ttk.Notebook(parent); nb.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        g_t = self._scroll_tab(nb, tr('s2.genBasic'))
        cloud_t = self._scroll_tab(nb, tr('s2.calCloud'))
        backup_t = self._scroll_tab(nb, tr('s2.calBackup'))

        row = self._build_simple(g_t, "通用设置")
        self._build_simple(cloud_t, "云存储与通知")
        self._build_simple(backup_t, "备份")

        # 数据存储目录
        ttk.Separator(g_t, orient='horizontal').grid(row=row, column=0, columnspan=2, sticky='ew', pady=(10, 5))
        row += 1
        ttk.Label(g_t, text=tr('s2.dataDir')).grid(row=row, column=0, sticky="w", padx=5, pady=5)
        dir_f = ttk.Frame(g_t)
        dir_f.grid(row=row, column=1, sticky="w", padx=5)
        self.data_dir_var = tk.StringVar()
        ttk.Entry(dir_f, textvariable=self.data_dir_var, width=40).pack(side=tk.LEFT)
        ttk.Button(dir_f, text=tr('mount.browse'), command=self._browse_data_dir).pack(side=tk.LEFT, padx=5)
        row += 1

        self._create_timezone_format_ui(g_t)

    def create_calendar_settings(self, parent):
        nb = ttk.Notebook(parent); nb.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        b_t = self._scroll_tab(nb, tr('s2.calBasic'))
        p_t = self._scroll_tab(nb, tr('s2.calPresets'))

        row = self._build_simple(b_t, "日历基本设置")

        # 手动构建持续时间行（小时+分钟 Spinbox + 常用预设按钮）
        ttk.Separator(b_t, orient='horizontal').grid(row=row, column=0, columnspan=2, sticky='ew', pady=(10, 5))
        row += 1
        ttk.Label(b_t, text=tr('s2.defaultDuration')).grid(row=row, column=0, sticky="w", padx=5, pady=5)
        df = ttk.Frame(b_t); df.grid(row=row, column=1, sticky="w", padx=5)
        self._dur_h_var = tk.StringVar(value="1")
        self._dur_m_var = tk.StringVar(value="0")
        ttk.Spinbox(df, textvariable=self._dur_h_var, from_=0, to=23, width=3).pack(side=tk.LEFT)
        ttk.Label(df, text=tr('s2.hours')).pack(side=tk.LEFT, padx=1)
        ttk.Spinbox(df, textvariable=self._dur_m_var, from_=0, to=59, width=3).pack(side=tk.LEFT)
        ttk.Label(df, text=tr('s2.minutes')).pack(side=tk.LEFT, padx=1)

        ttk.Label(df, text=tr('s2.presets')).pack(side=tk.LEFT)
        for label, h, m in [(tr('s2.preset30'), 0, 30), (tr('s2.preset1h'), 1, 0), ('1h30m', 1, 30), (tr('s2.preset2h'), 2, 0)]:
            ttk.Button(df, text=label, width=6,
                       command=lambda h=h, m=m: (
                           self._dur_h_var.set(str(h)), self._dur_m_var.set(str(m))
                       )).pack(side=tk.LEFT, padx=2)
        row += 1

        self._reminder_section.create_ui(p_t)

    def _create_timezone_format_ui(self, parent):
        sep = ttk.Separator(parent, orient='horizontal')
        sep.grid(row=100, column=0, columnspan=2, sticky='ew', pady=5)

        ttk.Label(parent, text=tr('s2.timeFormat'), font=('', 9, 'bold')).grid(row=101, column=0, sticky="w", padx=5)
        ttk.Label(parent, text=tr('s2.timeFormatHint'),
                  foreground="gray", wraplength=620, justify="left").grid(row=102, column=0, columnspan=2, sticky="w", padx=5)

        self.tz_fmt_var = tk.StringVar()
        entry = ttk.Entry(parent, textvariable=self.tz_fmt_var, width=70)
        entry.grid(row=103, column=0, columnspan=2, sticky="ew", padx=5, pady=(2, 0))

        # 实时预览
        self._tz_preview_label = ttk.Label(parent, text="", foreground="gray", font=('', 8))
        self._tz_preview_label.grid(row=104, column=0, columnspan=2, sticky="w", padx=5, pady=(0, 2))

        def _update_preview(*_):
            fmt = self.tz_fmt_var.get()
            tz_id = TimezoneHelper.get_local_timezone_id()
            try:
                preview = TimezoneHelper._format_one(
                    tz_id, fmt, tz_id, TimezoneHelper._build_sys_locale()
                )
            except Exception:
                preview = tr('s2.formatInvalid')
            self._tz_preview_label.config(text=tr('s2.preview', preview=preview))

        self.tz_fmt_var.trace("w", _update_preview)
        self.after(100, _update_preview)

        pf = ttk.Frame(parent); pf.grid(row=105, column=0, columnspan=2, sticky="w", padx=5, pady=2)
        presets = [
            (tr('s2.fmtFull'), '{offset} - {city} ({tz_id}) {localized}{local_tag}'),
            (tr('s2.fmtCityIdName'), '{city} ({tz_id}) {localized}{local_tag}'),
            (tr('s2.fmtCityNameOffset'), '{city} {localized} ({offset}){local_tag}'),
            (tr('s2.fmtNameCityId'), '{localized} - {city} ({tz_id}){local_tag}'),
            (tr('s2.fmtIdCity'), '{tz_id} ({city})'),
            (tr('s2.fmtCityName'), '{city} {localized}{local_tag}'),
            (tr('s2.fmtIdOnly'), '{tz_id}'),
        ]
        for label, fmt in presets:
            ttk.Button(pf, text=label, width=14,
                       command=lambda v=fmt: self.tz_fmt_var.set(v)).pack(side=tk.LEFT, padx=1)

    def create_preset_settings(self, parent):
        p_m_f = ttk.LabelFrame(parent, text=tr('rem.presetsFrame'))
        p_m_f.pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(p_m_f, text=tr('rem.normalPresets')).grid(row=0, column=0, sticky="w", padx=5)
        p_r_f = ttk.Frame(p_m_f); p_r_f.grid(row=1, column=0, padx=5, sticky="nsew")
        self.preset_reminders_listbox = tk.Listbox(p_r_f, height=4, exportselection=False)
        self.preset_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        p_r_sb = ttk.Scrollbar(p_r_f, orient=tk.VERTICAL, command=self.preset_reminders_listbox.yview)
        p_r_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.preset_reminders_listbox.config(yscrollcommand=p_r_sb.set)
        self.preset_reminders_listbox.bind("<Double-1>", lambda e: self.edit_preset_reminder())

        ttk.Label(p_m_f, text=tr('rem.allDayPresets')).grid(row=0, column=1, sticky="w", padx=5)
        p_a_f = ttk.Frame(p_m_f); p_a_f.grid(row=1, column=1, padx=5, sticky="nsew")
        self.preset_allday_reminders_listbox = tk.Listbox(p_a_f, height=4, exportselection=False)
        self.preset_allday_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        p_a_sb = ttk.Scrollbar(p_a_f, orient=tk.VERTICAL, command=self.preset_allday_reminders_listbox.yview)
        p_a_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.preset_allday_reminders_listbox.config(yscrollcommand=p_a_sb.set)
        self.preset_allday_reminders_listbox.bind("<Double-1>", lambda e: self.edit_preset_reminder())

        p_btn = ttk.Frame(p_m_f); p_btn.grid(row=2, column=0, columnspan=2, sticky="ew", padx=5, pady=5)
        ttk.Button(p_btn, text=tr('rem.addPreset'), command=self.add_preset_reminder).pack(side=tk.LEFT, padx=2)
        ttk.Button(p_btn, text=tr('rem.editPreset'), command=self.edit_preset_reminder).pack(side=tk.LEFT, padx=2)
        ttk.Button(p_btn, text=tr('rem.deletePreset'), command=self.delete_preset_reminder).pack(side=tk.LEFT, padx=2)

        a_c_f = ttk.LabelFrame(parent, text=tr('rem.autoFrame'))
        a_c_f.pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(a_c_f, text=tr('rem.normalAuto')).grid(row=0, column=0, sticky="w", padx=5)
        d_r_f = ttk.Frame(a_c_f); d_r_f.grid(row=1, column=0, padx=5, sticky="nsew")
        self.default_reminders_listbox = tk.Listbox(d_r_f, selectmode='multiple', height=4, exportselection=False)
        self.default_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        d_r_sb = ttk.Scrollbar(d_r_f, orient=tk.VERTICAL, command=self.default_reminders_listbox.yview)
        d_r_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.default_reminders_listbox.config(yscrollcommand=d_r_sb.set)
        for opt in ["日程发生时", "5分钟前", "15分钟前", "30分钟前", "1小时前", "2小时前", "1天前", "2天前", "7天前"]:
            self.default_reminders_listbox.insert(tk.END, opt)

        ttk.Label(a_c_f, text=tr('rem.allDayAuto')).grid(row=0, column=1, sticky="w", padx=5)
        d_a_f = ttk.Frame(a_c_f); d_a_f.grid(row=1, column=1, padx=5, sticky="nsew")
        self.default_allday_reminders_listbox = tk.Listbox(d_a_f, selectmode='multiple', height=4, exportselection=False)
        self.default_allday_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        d_a_sb = ttk.Scrollbar(d_a_f, orient=tk.VERTICAL, command=self.default_allday_reminders_listbox.yview)
        d_a_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.default_allday_reminders_listbox.config(yscrollcommand=d_a_sb.set)
        for opt in ["当天上午9点", "1天前上午9点", "2天前上午9点", "3天前上午9点", "5天前上午9点", "7天前上午9点"]:
            self.default_allday_reminders_listbox.insert(tk.END, opt)

        c_d_f = ttk.LabelFrame(parent, text=tr('rem.customFrame'))
        c_d_f.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        ttk.Label(c_d_f, text=tr('rem.normalCustom')).grid(row=0, column=0, sticky="w", padx=5)
        c_r_f = ttk.Frame(c_d_f); c_r_f.grid(row=1, column=0, padx=5, sticky="nsew")
        self.custom_default_reminders_listbox = tk.Listbox(c_r_f, height=3, exportselection=False)
        self.custom_default_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        c_r_sb = ttk.Scrollbar(c_r_f, orient=tk.VERTICAL, command=self.custom_default_reminders_listbox.yview)
        c_r_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.custom_default_reminders_listbox.config(yscrollcommand=c_r_sb.set)
        self.custom_default_reminders_listbox.bind("<Double-1>", lambda e: self.edit_custom_default_reminder(False))

        ttk.Label(c_d_f, text=tr('rem.allDayCustom')).grid(row=0, column=1, sticky="w", padx=5)
        c_a_f = ttk.Frame(c_d_f); c_a_f.grid(row=1, column=1, padx=5, sticky="nsew")
        self.custom_default_allday_reminders_listbox = tk.Listbox(c_a_f, height=3, exportselection=False)
        self.custom_default_allday_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        c_a_sb = ttk.Scrollbar(c_a_f, orient=tk.VERTICAL, command=self.custom_default_allday_reminders_listbox.yview)
        c_a_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.custom_default_allday_reminders_listbox.config(yscrollcommand=c_a_sb.set)
        self.custom_default_allday_reminders_listbox.bind("<Double-1>", lambda e: self.edit_custom_default_reminder(True))

        c_btn = ttk.Frame(c_d_f); c_btn.grid(row=2, column=0, columnspan=2, sticky="ew", padx=5, pady=5)
        ttk.Button(c_btn, text=tr('rem.addNormal'), command=lambda: self.add_custom_default_reminder(False)).pack(side=tk.LEFT, padx=2)
        ttk.Button(c_btn, text=tr('rem.editNormal'), command=lambda: self.edit_custom_default_reminder(False)).pack(side=tk.LEFT, padx=2)
        ttk.Button(c_btn, text=tr('rem.deleteNormal'), command=lambda: self.delete_custom_default_reminder(False)).pack(side=tk.LEFT, padx=2)
        ttk.Button(c_btn, text=tr('rem.addAllDay'), command=lambda: self.add_custom_default_reminder(True)).pack(side=tk.LEFT, padx=2)
        ttk.Button(c_btn, text=tr('rem.editAllDay'), command=lambda: self.edit_custom_default_reminder(True)).pack(side=tk.LEFT, padx=2)
        ttk.Button(c_btn, text=tr('rem.deleteAllDay'), command=lambda: self.delete_custom_default_reminder(True)).pack(side=tk.LEFT, padx=2)

    # ── 日志设置 ────────────────────────────────────────────────

    def create_log_settings(self, parent):
        f = ttk.LabelFrame(parent, text=tr('s2.logFrame')); f.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.enable_log_file_var = tk.BooleanVar()
        ttk.Checkbutton(f, text=tr('s2.logEnable'), variable=self.enable_log_file_var).grid(
            row=0, column=0, columnspan=3, sticky="w", padx=5, pady=10)
        ttk.Label(f, text=tr('s2.logPath')).grid(row=1, column=0, padx=5)
        self.log_path_var = tk.StringVar()
        self.log_path_entry = ttk.Entry(f, textvariable=self.log_path_var, width=35)
        self.log_path_entry.grid(row=1, column=1)
        self.log_browse_btn = ttk.Button(f, text=tr('mount.browse'), command=self.browse_log_file)
        self.log_browse_btn.grid(row=1, column=2, padx=5)
        ttk.Label(f, text=tr('s2.logLevel')).grid(row=2, column=0, padx=5, pady=10)
        self.log_level_var = tk.StringVar()
        self.log_level_combo = ttk.Combobox(f, textvariable=self.log_level_var,
                                            values=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"], state="readonly")
        self.log_level_combo.grid(row=2, column=1, sticky="w")
        def on_toggle(*args):
            st = tk.NORMAL if self.enable_log_file_var.get() else tk.DISABLED
            self.log_path_entry.config(state=st)
            self.log_browse_btn.config(state=st)
            self.log_level_combo.config(state=st)
        self.enable_log_file_var.trace("w", on_toggle)

    def browse_log_file(self):
        p = filedialog.asksaveasfilename(title=tr('s2.pickLogFile'), filetypes=[(tr('s2.logFiles'), '*.log'), (tr('contacts.allFiles'), '*.*')], defaultextension=".log")
        if p: self.log_path_var.set(p)

    def _browse_ssl(self, target):
        path = filedialog.askopenfilename(title=tr('s2.pickFile'), parent=self)
        if path:
            path = normalize_cert_path(path)
            if target == "cert":
                self.ssl_cert_var.set(path)
            else:
                self.ssl_key_var.set(path)
            self._update_cert_info()

    def _browse_dir(self, var):
        path = filedialog.askdirectory(title=tr('s2.pickDir'), parent=self)
        if path:
            var.set(os.path.normpath(path))

    def _generate_cert(self):
        dir_path = filedialog.askdirectory(title=tr('s2.pickCertDir'), parent=self)
        if not dir_path:
            return
        cert_path = normalize_cert_path(os.path.join(dir_path, "cert.pem"))
        key_path = normalize_cert_path(os.path.join(dir_path, "key.pem"))
        try:
            generate_self_signed_cert(cert_path, key_path)
            self.ssl_cert_var.set(cert_path)
            self.ssl_key_var.set(key_path)
            self.ssl_enabled_var.set(True)
            self._update_cert_info()
            messagebox.showinfo(tr('wd.success'), tr('cert.generated', path=cert_path), parent=self)
        except Exception as e:
            messagebox.showerror(tr('cert.generateFailed'), str(e), parent=self)

    def _show_cert_guide(self):
        win = tk.Toplevel(self); win.title(tr('cert.guideTitle'))
        win.transient(self); win.grab_set()
        from utils.window_utils import center_window
        center_window(win, self)

        text = tk.Text(win, wrap=tk.WORD, padx=10, pady=10)
        scroll = ttk.Scrollbar(win, command=text.yview)
        text.config(yscrollcommand=scroll.set)
        text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        guide = tr('cert.guide')

        text.insert(tk.END, guide)
        text.config(state=tk.DISABLED)

    def _update_cert_info(self):
        cert_path = normalize_cert_path(self.ssl_cert_var.get())
        info = get_cert_info(cert_path) if cert_path else None
        if info:
            color = "red" if info["remaining_days"] <= 30 else ("orange" if info["remaining_days"] <= 90 else "green")
            self._cert_info_label.config(
                text=tr('cert.status', issuer=info['issuer'], valid_to=info['valid_to'], days=info['remaining_days']),
                foreground=color)
        else:
            self._cert_info_label.config(text=tr('cert.statusMissing'), foreground='gray')

    # ── 显示格式 ────────────────────────────────────────────────
    # 已提取至 ReminderPresetSection

    # ── 搜索设置 ────────────────────────────────────────────────

    def _refresh_api_tokens(self) -> None:
        try:
            from services.api_token_service import ApiTokenService, SCOPE_LABELS
            ats = ApiTokenService()
            for i in self._tok_tree.get_children():
                self._tok_tree.delete(i)
            self._tok_tree._tok_id_map = {}
            for t in ats.list_tokens():
                scopes_str = " ".join(SCOPE_LABELS.get(s, s) for s in t.get("scopes", []))
                expires_str = t.get('expires_at', '')[:10] if t.get('expires_at') else tr('tok.never')
                used_str = t.get('last_used_at', '')[:10] if t.get('last_used_at') else tr('tok.neverUsed')
                iid = self._tok_tree.insert("", tk.END, values=(
                    t.get("note", t["id"][:8]+"..."), scopes_str, expires_str, used_str
                ))
                self._tok_tree._tok_id_map[iid] = t
        except Exception as e:
            for i in self._tok_tree.get_children():
                self._tok_tree.delete(i)
            self._tok_tree.insert('', tk.END, values=(tr('tok.loadFailed'), str(e), '', ''))

    def _edit_selected_api_token(self) -> None:
        sel = self._tok_tree.selection()
        if not sel:
            messagebox.showwarning(tr('common.prompt'), tr('tok.selectEdit'), parent=self)
            return
        self._edit_api_token(sel[0])

    def _edit_api_token(self, item_id: str) -> None:
        tok_data = getattr(self._tok_tree, "_tok_id_map", {}).get(item_id, {})
        if tok_data:
            self._show_create_token(tok_data)

    def _delete_selected_api_token(self) -> None:
        sel = self._tok_tree.selection()
        if not sel:
            messagebox.showwarning(tr('common.prompt'), tr('tok.selectDelete'), parent=self)
            return
        self._delete_api_token(sel[0])

    def _show_create_token(self, token_data: dict | None = None) -> None:
        from services.api_token_service import SCOPE_LABELS
        from utils.window_utils import center_window
        import datetime
        is_edit = token_data is not None
        selected_scopes = set(token_data.get("scopes", [])) if is_edit else set()
        existing_expires = (token_data.get("expires_at", "") if is_edit else "")

        win = tk.Toplevel(self)
        win.title(tr('tok.editTitle') if is_edit else tr('tok.createTitle'))
        win.transient(self)
        win.grab_set()
        center_window(win, self)
        scopes = {}
        ttk.Label(win, text=tr('tok.selectScopes'), font=("", 10, "bold")).grid(row=0, column=0, columnspan=2, padx=10, pady=5, sticky="w")
        cb_frame = ttk.Frame(win)
        cb_frame.grid(row=1, column=0, columnspan=2, padx=10, pady=5, sticky="w")
        for i, (scope, label) in enumerate(sorted(SCOPE_LABELS.items())):
            var = tk.BooleanVar(value=scope in selected_scopes)
            scopes[scope] = var
            cb = ttk.Checkbutton(cb_frame, text=label, variable=var)
            cb.grid(row=i // 2, column=i % 2, sticky="w", padx=5, pady=2)
        ttk.Label(win, text=tr('tok.note')).grid(row=2, column=0, padx=10, pady=5, sticky="w")
        note_var = tk.StringVar(value=token_data.get("note", "") if is_edit else "")
        ttk.Entry(win, textvariable=note_var, width=40).grid(row=2, column=1, padx=10, pady=5, sticky="w")
        ttk.Label(win, text=tr('tok.expire')).grid(row=3, column=0, padx=10, pady=5, sticky="w")
        expires_var = tk.StringVar(value=tr('tok.keepSame') if is_edit else tr('tok.never'))
        expire_values = ([tr('tok.keepSame')] if is_edit else []) + [tr('tok.never'), tr('tok.days7'), tr('tok.days30'), tr('tok.days90'), tr('tok.year1'), tr('tok.custom')]
        expire_combo = ttk.Combobox(win, textvariable=expires_var, values=expire_values, state="readonly", width=15)
        expire_combo.grid(row=3, column=1, padx=10, pady=5, sticky="w")

        custom_frame = ttk.Frame(win)
        custom_days_var = tk.StringVar(value="30")
        ttk.Label(custom_frame, text=tr('tok.customDays')).pack(side=tk.LEFT, padx=(10, 5))
        ttk.Entry(custom_frame, textvariable=custom_days_var, width=10).pack(side=tk.LEFT, padx=5)

        def toggle_custom(*_):
            if expires_var.get() == tr('tok.custom'):
                custom_frame.grid(row=4, column=0, columnspan=2, padx=10, pady=5, sticky="w")
            else:
                custom_frame.grid_remove()

        expire_combo.bind("<<ComboboxSelected>>", toggle_custom)

        def do_save():
            selected = [s for s, v in scopes.items() if v.get()]
            if not selected:
                from ui.widgets.toast import Toast
                Toast.show(win, tr('tok.selectAtLeast'), duration=2000)
                return
            expires_at = None
            val = expires_var.get()
            if is_edit and val == tr('tok.keepSame'):
                expires_at = existing_expires or ""
            elif val == tr('tok.never'):
                expires_at = None
            elif val == tr('tok.custom'):
                try:
                    days = int(custom_days_var.get())
                    expires_at = (datetime.datetime.now() + datetime.timedelta(days=days)).isoformat()
                except ValueError:
                    from ui.widgets.toast import Toast
                    Toast.show(win, tr('tok.invalidDays'), duration=2000)
                    return
            else:
                days = {tr('tok.days7'): 7, tr('tok.days30'): 30, tr('tok.days90'): 90, tr('tok.year1'): 365}[val]
                expires_at = (datetime.datetime.now() + datetime.timedelta(days=days)).isoformat()

            from services.api_token_service import ApiTokenService
            if is_edit:
                ApiTokenService().update_token(token_data["id"], selected, note_var.get(), expires_at or "")
                win.destroy()
                self._refresh_api_tokens()
                from ui.widgets.toast import Toast
                Toast.success(self, tr('tok.updated'))
                return

            result = ApiTokenService().create_token(selected, note_var.get(), expires_at)
            for c in win.winfo_children():
                c.destroy()
            ttk.Label(win, text=tr('tok.generated'), font=("", 10, "bold")).pack(padx=10, pady=10)
            entry = ttk.Entry(win, width=60)
            entry.pack(padx=10, pady=5)
            entry.insert(0, result["token"])
            entry.config(state="readonly")

            def copy_raw():
                win.clipboard_clear()
                win.clipboard_append(result["token"])
            ttk.Button(win, text=tr('tok.copy'), command=copy_raw).pack(pady=5)
            ttk.Label(win, text=tr('tok.scopes', scopes=', '.join(selected)), font=("", 9)).pack()
            if result.get("expires_at"):
                ttk.Label(win, text=tr('tok.expiresAt', date=result['expires_at'][:10]), font=("", 9)).pack()
            else:
                ttk.Label(win, text=tr('tok.expiresNever'), font=("", 9)).pack()
            ttk.Button(win, text=tr('tok.close'), command=lambda: (win.destroy(), self._refresh_api_tokens())).pack(pady=10)
            win.update_idletasks()
        ttk.Button(win, text=tr('tok.saveEdit') if is_edit else tr('tok.generate'), command=do_save).grid(row=5, column=0, columnspan=2, pady=10)

    def _delete_api_token(self, item_id: str) -> None:
        tok_data = getattr(self._tok_tree, "_tok_id_map", {}).get(item_id, {})
        if not tok_data:
            return
        from ui.dialogs.confirm_dialog import ConfirmDialog
        if ConfirmDialog.ask(self, tr('rm.confirmDelete'), tr('tok.confirmDelete', name=tok_data.get('note', tok_data['id'][:8]+'...'))):
            from services.api_token_service import ApiTokenService
            ApiTokenService().delete_token(tok_data["id"])
        self._refresh_api_tokens()

    def _update_api_token_note(self, item_id: str) -> None:
        tok_data = getattr(self._tok_tree, "_tok_id_map", {}).get(item_id, {})
        if not tok_data:
            return
        import tkinter.simpledialog
        new_note = tkinter.simpledialog.askstring(tr('mcp.editNote'), tr('tok.editNote'), initialvalue=tok_data.get('note', ''), parent=self)
        if new_note is not None:
            from services.api_token_service import ApiTokenService
            ApiTokenService().update_token_note(tok_data["id"], new_note)
            self._refresh_api_tokens()

    def _refresh_mcp_token(self) -> None:
        from services.auth_service import AuthService
        svc = AuthService()
        enabled = svc.is_enabled()
        token = svc.get_mcp_token() if enabled else tr('mcp.noPassword')
        if hasattr(self, '_mcp_token_var'):
            self._mcp_token_var.set(token)
            rotated = svc.get_mcp_token_rotated_at()
            self._mcp_token_time_var.set(tr('mcp.lastRotated', time=rotated) if rotated else '')
            state = tk.NORMAL if enabled else tk.DISABLED
            self._rotate_token_btn.config(state=state)
            if hasattr(self, '_mcp_tip'):
                self._mcp_tip.text = tr('mcp.copyToken') if enabled else tr('mcp.passwordTip')

    def _copy_mcp_token(self):
        from services.auth_service import AuthService
        token = AuthService().get_mcp_token()
        if not token:
            from tkinter import messagebox
            messagebox.showinfo(tr('common.prompt'), tr('mcp.setPasswordFirst'), parent=self)
            return
        self.clipboard_clear()
        self.clipboard_append(token)
        from ui.widgets.toast import Toast
        Toast.success(self, tr('mcp.copied'))

    def _rotate_mcp_token(self):
        from services.auth_service import AuthService
        AuthService().rotate_mcp_token()
        self._refresh_mcp_token()
        from ui.widgets.toast import Toast
        Toast.success(self, tr('mcp.rotated'))

    def create_search_settings(self, parent):
        f = ttk.LabelFrame(parent, text=tr('se.searchMode'))
        f.pack(fill=tk.X, padx=5, pady=5)
        self.search_provider_var = tk.StringVar(value="keyword")
        providers = [
            ('keyword', tr('se.keyword')),
            ('onnx', tr('se.onnx')),
            ('api', tr('se.api')),
        ]
        for val, label in providers:
            ttk.Radiobutton(f, text=label, variable=self.search_provider_var,
                            value=val, command=self._on_search_provider_change).pack(
                anchor="w", padx=10, pady=2)

        self._onnx_frame = ttk.LabelFrame(parent, text=tr('se.onnxFrame'))
        self._onnx_frame.pack(fill=tk.X, padx=5, pady=5)
        model_f = ttk.Frame(self._onnx_frame)
        model_f.pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(model_f, text=tr('se.availableModels')).pack(side=tk.LEFT)
        self.onnx_model_var = tk.StringVar()
        self.onnx_model_combo = ttk.Combobox(model_f, textvariable=self.onnx_model_var,
                                              state="readonly", width=30)
        self.onnx_model_combo.pack(side=tk.LEFT, padx=5)
        self._refresh_models_btn = ttk.Button(model_f, text=tr('se.refresh'), command=self._refresh_model_list)
        self._refresh_models_btn.pack(side=tk.LEFT, padx=2)

        dl_f = ttk.Frame(self._onnx_frame)
        dl_f.pack(fill=tk.X, padx=5, pady=5)
        self._download_model_btn = ttk.Button(dl_f, text=tr('se.downloadModel'),
                                               command=self._download_default_model)
        self._download_model_btn.pack(side=tk.LEFT, padx=2)
        self._model_status_label = ttk.Label(dl_f, text="", foreground="gray")
        self._model_status_label.pack(side=tk.LEFT, padx=5)

        self._api_frame = ttk.LabelFrame(parent, text=tr('se.apiFrame'))
        self._api_frame.pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(self._api_frame, text="API URL:").grid(row=0, column=0, sticky="w", padx=5, pady=3)
        self.api_url_var = tk.StringVar()
        ttk.Entry(self._api_frame, textvariable=self.api_url_var, width=50).grid(row=0, column=1, sticky="w", padx=2)

        ttk.Label(self._api_frame, text=tr('se.modelName')).grid(row=1, column=0, sticky="w", padx=5, pady=3)
        self.api_model_var = tk.StringVar()
        ttk.Entry(self._api_frame, textvariable=self.api_model_var, width=30).grid(row=1, column=1, sticky="w", padx=2)
        ttk.Label(self._api_frame, text=tr('se.optionalEg'),
                  foreground="gray").grid(row=1, column=2, sticky="w", padx=2)

        ttk.Label(self._api_frame, text="API Key:").grid(row=2, column=0, sticky="w", padx=5, pady=3)
        self.api_key_var = tk.StringVar()
        ttk.Entry(self._api_frame, textvariable=self.api_key_var, width=40, show="*").grid(row=2, column=1, sticky="w", padx=2)
        ttk.Label(self._api_frame, text=tr('se.optional'), foreground="gray").grid(row=2, column=2, sticky="w", padx=2)

        test_btn = ttk.Button(self._api_frame, text=tr('se.test'), command=self._test_api_connection)
        test_btn.grid(row=3, column=1, sticky="w", padx=2, pady=5)

        idx_f = ttk.LabelFrame(parent, text=tr('se.indexMgmt'))
        idx_f.pack(fill=tk.X, padx=5, pady=5)
        self._rebuild_btn = ttk.Button(idx_f, text=tr('se.rebuild'), command=self._rebuild_search_index)
        self._rebuild_btn.pack(side=tk.LEFT, padx=5, pady=5)
        self._index_status_label = ttk.Label(idx_f, text="", foreground="gray")
        self._index_status_label.pack(side=tk.LEFT, padx=5)

        self._on_search_provider_change()

        self._refresh_model_list()

    # ── 媒体工具设置 ──────────────────────────────────────────

    def create_media_settings(self, parent):
        """视频转码工具：路径可留空自动检测，也可开启缺省自动下载。"""
        row = self._build_simple(parent, "媒体工具")
        ttk.Separator(parent, orient="horizontal").grid(
            row=row, column=0, columnspan=2, sticky="ew", pady=(14, 8))
        row += 1
        ttk.Label(
            parent,
            text=tr('media.hint'),
            wraplength=560,
        ).grid(row=row, column=0, columnspan=2, sticky="w", padx=5)
        row += 1
        self._ffmpeg_desc_var = tk.StringVar(value="")
        ttk.Label(parent, textvariable=self._ffmpeg_desc_var, foreground="#666").grid(
            row=row, column=0, columnspan=2, sticky="w", padx=5, pady=(4, 2))
        row += 1
        btns = ttk.Frame(parent)
        btns.grid(row=row, column=0, columnspan=2, sticky="w", padx=5, pady=4)
        ttk.Button(btns, text=tr('media.recheck'), command=self._refresh_ffmpeg_status).pack(side=tk.LEFT)
        ttk.Button(btns, text=tr('media.download'), command=self._download_ffmpeg).pack(side=tk.LEFT, padx=6)
        self._refresh_ffmpeg_status()

    def _refresh_ffmpeg_status(self):
        try:
            from services.ffmpeg_manager import FFmpegManager
            st = FFmpegManager.status()
            if st.get("available"):
                self._ffmpeg_desc_var.set(tr('media.ready', info=st.get('version') or st.get('path')))
            elif st.get("install", {}).get("status") == "downloading":
                self._ffmpeg_desc_var.set(tr('media.downloading'))
            else:
                self._ffmpeg_desc_var.set(tr('media.missing'))
        except Exception as exc:
            self._ffmpeg_desc_var.set(tr('media.detectFailed', error=exc))

    def _download_ffmpeg(self):
        try:
            from services.ffmpeg_manager import FFmpegManager
            state = FFmpegManager.start_install()
            self._ffmpeg_desc_var.set(state.get('message') or tr('media.downloading'))
        except Exception as exc:
            messagebox.showerror(tr('files.downloadFailed'), str(exc), parent=self)

    # ── 文件挂载设置 ──────────────────────────────────────────

    def create_mount_settings(self, parent):
        from services.file_mount_service import FileMountService
        self._mount_svc = FileMountService()

        f = ttk.LabelFrame(parent, text=tr('mounts.frame'))
        f.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        tree_frame = ttk.Frame(f)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        columns = ("name", "path", "quota")
        self.mount_tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=8)
        self.mount_tree.heading('name', text=tr('mounts.colName'))
        self.mount_tree.heading('path', text=tr('mounts.colPath'))
        self.mount_tree.heading('quota', text=tr('mounts.colQuota'))
        self.mount_tree.column("name", width=160)
        self.mount_tree.column("path", width=400)
        self.mount_tree.column("quota", width=120)
        self.mount_tree.bind("<Double-1>", self._mount_double_click)
        self.mount_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        scroll = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.mount_tree.yview)
        self.mount_tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        btn_frame = ttk.Frame(f)
        btn_frame.pack(fill=tk.X, padx=5, pady=5)
        ttk.Button(btn_frame, text=tr('mounts.add'), command=self._mount_add).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text=tr('common.edit'), command=self._mount_edit).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text=tr('common.delete'), command=self._mount_delete).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text=tr('mounts.refreshList'), command=self._mount_refresh).pack(side=tk.LEFT, padx=2)

        h = ttk.Label(parent, text=tr('mounts.tip'),
                      foreground="gray", wraplength=600)
        h.pack(anchor="w", padx=10, pady=5)

        self._mount_refresh()

    def _mount_refresh(self):
        for item in self.mount_tree.get_children():
            self.mount_tree.delete(item)
        for m in self._mount_svc.get_mounts():
            quota = m.get("quota_mb")
            quota_text = f'{float(quota):g} MB' if quota else tr('mounts.deviceCapacity')
            self.mount_tree.insert("", tk.END, values=(m["name"], m["path"], quota_text))

    def _mount_double_click(self, event):
        if self.mount_tree.identify_row(event.y):
            self._mount_edit()

    def _mount_add(self):
        from ui.dialogs.mount_dialog import MountDialog
        dialog = MountDialog(self)
        self.wait_window(dialog)
        if dialog.result:
            try:
                self._mount_svc.add_mount(
                    dialog.result["name"],
                    dialog.result["path"],
                    dialog.result.get("quota_mb"),
                )
                self._mount_refresh()
            except ValueError as e:
                messagebox.showerror(tr('common.error'), str(e), parent=self)

    def _mount_edit(self):
        sel = self.mount_tree.selection()
        if not sel:
            messagebox.showwarning(tr('common.prompt'), tr('mounts.select'), parent=self)
            return
        values = self.mount_tree.item(sel[0], "values")
        old_name, old_path = values[0], values[1]
        old_mount = self._mount_svc.get_mount(old_name) or {}
        old_quota = old_mount.get("quota_mb")

        from ui.dialogs.mount_dialog import MountDialog
        dialog = MountDialog(
            self, initial_name=old_name, initial_path=old_path,
            initial_quota=old_quota,
        )
        self.wait_window(dialog)
        if dialog.result:
            try:
                self._mount_svc.update_mount(
                    old_name,
                    dialog.result["name"],
                    dialog.result["path"],
                    dialog.result.get("quota_mb"),
                )
                self._mount_refresh()
            except ValueError as e:
                messagebox.showerror(tr('common.error'), str(e), parent=self)

    def _mount_delete(self):
        sel = self.mount_tree.selection()
        if not sel:
            messagebox.showwarning(tr('common.prompt'), tr('mounts.select'), parent=self)
            return
        name = self.mount_tree.item(sel[0], "values")[0]
        if not messagebox.askyesno(tr('rm.confirmDelete'), tr('mounts.deleteConfirmMsg', name=name), parent=self):
            return
        self._mount_svc.remove_mount(name)
        self._mount_refresh()

    def _on_search_provider_change(self):
        mode = self.search_provider_var.get()
        self._onnx_frame.pack_forget()
        self._api_frame.pack_forget()
        if mode == "onnx":
            self._onnx_frame.pack(fill=tk.X, padx=5, pady=5, after=self._onnx_frame.master.winfo_children()[0])
        elif mode == "api":
            self._api_frame.pack(fill=tk.X, padx=5, pady=5, after=self._api_frame.master.winfo_children()[0])

    def _refresh_model_list(self):
        from services.embeddings import list_available_models
        models = list_available_models()
        self.onnx_model_combo["values"] = models
        if models:
            current = self.onnx_model_var.get()
            if current not in models:
                self.onnx_model_var.set(models[0])
            self._model_status_label.config(text=tr('se.modelsFound', n=len(models)), foreground='green')
        else:
            self.onnx_model_var.set("")
            self._model_status_label.config(text=tr('se.modelsNone'), foreground='gray')

    def _download_default_model(self):
        import threading
        from services.embeddings import MODELS_DIR
        os.makedirs(MODELS_DIR, exist_ok=True)
        self._download_model_btn.config(state=tk.DISABLED, text=tr('se.downloadingBtn'))
        self._model_status_label.config(text=tr('se.downloadingStatus'), foreground='blue')

        HF_BASE = "https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/main"
        FILES = [
            ("onnx/model_quantized.onnx", "model_quantized.onnx"),
            ("tokenizer.json", "tokenizer.json"),
        ]
        target_dir = os.path.join(MODELS_DIR, "all-MiniLM-L6-v2")

        def _run():
            import urllib.request

            def _reset_btn():
                self._download_model_btn.config(
                    state=tk.NORMAL, text=tr('se.downloadModel'))

            def _set_status(text: str, fg: str = "red"):
                self._model_status_label.config(text=text, foreground=fg)

            try:
                os.makedirs(target_dir, exist_ok=True)
                for idx, (src, dst) in enumerate(FILES):
                    url = f"{HF_BASE}/{src}"
                    dst_path = os.path.join(target_dir, dst)
                    self.after(0, lambda f=dst: _set_status(tr('se.downloadProgress', name=f)))
                    urllib.request.urlretrieve(url, dst_path)
                    self.after(0, lambda f=dst: _set_status(tr('se.downloadDone', name=f), 'green'))
                self.after(0, self._refresh_model_list)
            except Exception as e:
                err = str(e) or tr('rm.unknownError')
                import shutil
                shutil.rmtree(target_dir, ignore_errors=True)
                self.after(0, lambda m=err: _set_status(tr('se.downloadFailed', error=m)))
            finally:
                self.after(0, _reset_btn)

        threading.Thread(target=_run, daemon=True).start()

    def _test_api_connection(self):
        from services.embeddings import EmbeddingService
        url = self.api_url_var.get().strip()
        model = self.api_model_var.get().strip()
        key = self.api_key_var.get().strip()
        if not url:
            messagebox.showwarning(tr('common.prompt'), tr('se.apiUrlRequired'), parent=self)
            return
        ok = EmbeddingService().configure_api(url, model, key)
        if ok:
            messagebox.showinfo(tr('wd.success'), tr('se.apiTestOk'), parent=self)
        else:
            messagebox.showerror(tr('wd.failed'), tr('se.apiTestFail'), parent=self)

    def _rebuild_search_index(self):
        from services.embeddings import EmbeddingService, MODELS_DIR
        import os
        svc = EmbeddingService()
        if not svc.provider.is_semantic:
            provider = self.search_provider_var.get()
            if provider == "onnx":
                model = self.onnx_model_var.get()
                if not model:
                    msg = tr('se.noOnnxModel')
                elif not os.path.isdir(os.path.join(MODELS_DIR, model)):
                    msg = tr('se.noModelDir', model=model)
                else:
                    msg = tr('se.onnxLoadFail')
            elif provider == "api":
                msg = tr('se.apiFail')
            else:
                msg = tr('se.noSemanticMode')
            messagebox.showinfo(tr('common.prompt'), msg, parent=self)
            return
        import threading
        self._rebuild_btn.config(state=tk.DISABLED, text=tr('se.rebuildingBtn'))
        self._index_status_label.config(text=tr('se.rebuilding'), foreground='blue')

        def _run():
            def progress(current, total):
                self.after(0, lambda: self._index_status_label.config(
                    text=tr('se.indexProgress', current=current, total=total), foreground='blue'))
            svc.rebuild_index(progress_callback=progress)
            self.after(0, lambda: self._index_status_label.config(
                text=tr('se.indexDone'), foreground='green'))
            self.after(0, lambda: self._rebuild_btn.config(
                state=tk.NORMAL, text=tr('se.rebuild')))

        threading.Thread(target=_run, daemon=True).start()

    # ── 加载 ────────────────────────────────────────────────────

    def load_settings(self):
        s = self.db
        self._load_simple()
        s.set_setting("totp_secret", "")

        self._reminder_section.load()
        self._security_section.load()
        self._refresh_mcp_token()

        self.enable_log_file_var.set(s.get_setting("enable_log_file", "False") == "True")
        self.log_path_var.set(s.get_setting("log_file_path", "log/dav_server.log"))
        self.log_level_var.set(s.get_setting("log_level", "INFO"))
        self.tz_fmt_var.set(s.get_setting("timezone_format",
            "{offset} - {city} ({tz_id}) {localized}{local_tag}"))
        TimezoneHelper.set_format(self.tz_fmt_var.get())

        total_min = int(s.get_setting("default_duration", "60"))

        self.ssl_enabled_var.set(s.get_setting("ssl_enabled", "False") == "True")
        self.ssl_cert_var.set(normalize_cert_path(s.get_setting("ssl_certfile", "")))
        self.ssl_key_var.set(normalize_cert_path(s.get_setting("ssl_keyfile", "")))
        self._auto_renew_var.set(s.get_setting("ssl_auto_renew", "True") == "True")
        proto_map = {"http_https": tr('srv.httpBoth'), "https_only": tr('srv.httpsOnly'), "http_only": tr('srv.httpOnly')}
        self._protocol_var.set(proto_map.get(s.get_setting("server_protocol", "http_https"), tr('srv.httpBoth')))
        self._update_cert_info()

        self.data_dir_var.set(s.get_setting("data_dir", "data"))

        self.close_action_var.set(s.get_setting("close_action", "ask"))

        self.ftp_password_var.set(s.get_setting("ftp_password", ""))
        self.ftp_enabled_var.set(s.get_setting("ftp_enabled", "True") == "True")
        self.ftp_port_var.set(s.get_setting("ftp_port", "21"))
        self.ftp_root_var.set(s.get_setting("ftp_root", "./ftp_root"))
        self.sftp_enabled_var.set(s.get_setting("sftp_enabled", "False") == "True")
        self.sftp_port_var.set(s.get_setting("sftp_port", "22"))
        self.sftp_root_var.set(s.get_setting("sftp_root", "./sftp_root"))
        self.tftp_enabled_var.set(s.get_setting("tftp_enabled", "False") == "True")
        self.tftp_port_var.set(s.get_setting("tftp_port", "69"))
        self.tftp_root_var.set(s.get_setting("tftp_root", "./tftp_root"))
        self.ftps_check_var.set(s.get_setting("ftps_enabled", "False") == "True")

        self.sync_url_var.set(s.get_setting("sync_url", ""))
        self.sync_user_var.set(s.get_setting("sync_user", ""))
        self.sync_password_var.set(s.get_setting("sync_password", ""))
        self.sync_interval_var.set(s.get_setting("sync_interval", "30"))
        self.sync_enabled_var.set(s.get_setting("sync_enabled", "False") == "True")

        self._refresh_port_validations()

        # 搜索设置
        provider = s.get_setting("search_provider", "keyword")
        self.search_provider_var.set(provider)
        if provider == "onnx":
            model_path = s.get_setting("search_onnx_model", "")
            if model_path:
                self.onnx_model_var.set(model_path)
            self._refresh_model_list()
        elif provider == "api":
            self.api_url_var.set(s.get_setting("search_api_url", ""))
            self.api_model_var.set(s.get_setting("search_api_model", ""))
            self.api_key_var.set(s.get_setting("search_api_key", ""))
        self._on_search_provider_change()
        self._refresh_model_list()
        self._update_embedding_provider_from_settings()

    def _update_embedding_provider_from_settings(self) -> bool:
        """根据当前 UI 配置 EmbeddingService。返回 True 表示语义模式已就绪。"""
        from services.embeddings import EmbeddingService, MODELS_DIR, list_available_models
        import os
        svc = EmbeddingService()
        provider = self.search_provider_var.get()
        if provider == "keyword":
            svc.configure_keyword()
            return False
        elif provider == "onnx":
            model = self.onnx_model_var.get()
            if not model:
                svc.configure_keyword()
                return False
            path = os.path.join(MODELS_DIR, model)
            if not os.path.isdir(path):
                svc.configure_keyword()
                return False
            ok = svc.configure_onnx(path)
            if not ok:
                svc.configure_keyword()
                return False
            return True
        elif provider == "api":
            url = self.api_url_var.get().strip()
            if not url:
                svc.configure_keyword()
                return False
            model = self.api_model_var.get().strip()
            key = self.api_key_var.get().strip()
            ok = svc.configure_api(url, model, key)
            if not ok:
                svc.configure_keyword()
                return False
            return True
        return False

    # ── 重置 ────────────────────────────────────────────────────

    def reset_settings(self):
        if not ConfirmDialog.ask(self, tr('reset.confirmTitle'), tr('reset.confirmMsg')):
            return
        self.db.reset_all()
        self._reset_simple()

        self._reminder_section.reset()
        self._security_section.reset()

        self.enable_log_file_var.set(False)
        self.log_path_var.set("log/dav_server.log")
        self.log_level_var.set("INFO")
        self.tz_fmt_var.set("{offset} - {city} ({tz_id}) {localized}{local_tag}")
        TimezoneHelper.set_format(self.tz_fmt_var.get())

        self._dur_h_var.set("1")
        self._dur_m_var.set("0")

        self.sync_url_var.set("")
        self.sync_user_var.set("")
        self.sync_password_var.set("")
        self.sync_interval_var.set("30")
        self.sync_enabled_var.set(False)

        self.ftp_enabled_var.set(True)
        self.ftp_port_var.set("21")
        self.ftp_root_var.set("./ftp_root")
        self.sftp_enabled_var.set(False)
        self.sftp_port_var.set("22")
        self.sftp_root_var.set("./sftp_root")
        self.tftp_enabled_var.set(False)
        self.tftp_port_var.set("69")
        self.tftp_root_var.set("./tftp_root")
        self.ftps_check_var.set(False)

        self.ssl_enabled_var.set(False)
        self.ssl_cert_var.set("")
        self.ssl_key_var.set("")
        self._auto_renew_var.set(True)
        self._protocol_var.set(tr('srv.httpBoth'))

        self.close_action_var.set("ask")

        messagebox.showinfo(tr('reset.doneTitle'), tr('reset.doneMsg'), parent=self)

    def _browse_ftp_dir(self, var):
        path = filedialog.askdirectory(title=tr('reset.pickRoot'), parent=self)
        if path:
            var.set(path)

    def _browse_data_dir(self):
        dir_path = filedialog.askdirectory(title=tr('reset.pickDataDir'), parent=self)
        if dir_path:
            self.data_dir_var.set(dir_path)

    def create_plugin_settings(self, parent):
        frame = ttk.LabelFrame(parent, text=tr('plugin.frame'))
        frame.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        ttk.Label(
            frame,
            text=tr('plugin.desc'),
            foreground="gray",
        ).pack(anchor="w", padx=8, pady=(6, 4))
        cols = ("id", "name", "version", "status", "unread")
        self._plugin_tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse", height=10)
        for col, text, width in (
            ('id', tr('plugin.colId'), 140), ('name', tr('plugin.colName'), 150), ('version', tr('plugin.colVersion'), 70),
            ('status', tr('plugin.colStatus'), 140), ('unread', tr('plugin.colUnread'), 70),
        ):
            self._plugin_tree.heading(col, text=text)
            self._plugin_tree.column(col, width=width, anchor="w")
        self._plugin_tree.pack(fill=tk.BOTH, expand=True, padx=8, pady=4)
        self._plugin_tree.bind('<<TreeviewSelect>>', self._update_plugin_detail)
        self._plugin_tree.bind('<Double-1>', self._open_plugin_detail)
        self._plugin_detail_var = tk.StringVar(value=tr('plugin.selectHint'))
        ttk.Label(
            frame, textvariable=self._plugin_detail_var, wraplength=760,
            justify=tk.LEFT, foreground="#333",
        ).pack(anchor="w", fill=tk.X, padx=8, pady=(0, 4))
        btn_f = ttk.Frame(frame)
        btn_f.pack(fill=tk.X, padx=8, pady=6)
        ttk.Button(btn_f, text=tr('plugin.enable'), command=lambda: self._plugin_toggle(True)).pack(side=tk.LEFT, padx=3)
        ttk.Button(btn_f, text=tr('plugin.disable'), command=lambda: self._plugin_toggle(False)).pack(side=tk.LEFT, padx=3)
        ttk.Button(btn_f, text=tr('plugin.reload'), command=self._plugin_reload).pack(side=tk.LEFT, padx=3)
        ttk.Button(btn_f, text=tr('plugin.refresh'), command=self._refresh_plugins).pack(side=tk.RIGHT, padx=3)
        self._plugin_records = {}
        self._refresh_plugins()

    def _refresh_plugins(self):
        from services.plugin_manager import get_plugin_manager, _enabled_ids_from_settings
        try:
            mgr = get_plugin_manager()
            mgr.scan()
            enabled = _enabled_ids_from_settings()
            records = mgr.list_plugins()
        except Exception as exc:
            messagebox.showerror(tr('plugin.title'), tr('plugin.loadFailed', error=exc), parent=self)
            return
        previous = self._plugin_tree.selection()
        self._plugin_tree.delete(*self._plugin_tree.get_children())
        self._plugin_records = {}
        for p in records:
            self._plugin_records[p["id"]] = p
            if p.get('loaded') and p.get('warning'):
                status = tr('plugin.loadedWarn')
            elif p.get('loaded'):
                status = tr('plugin.loaded')
            elif p.get('enabled_by_default') or p['id'] in enabled:
                status = tr('plugin.enabled')
            else:
                status = tr('plugin.disabled')
            plugin_name = p.get('name_en') if get_language() == 'en' and p.get('name_en') else p.get('name', '')
            unread = int(p.get('unread') or 0)
            self._plugin_tree.insert('', tk.END, iid=p['id'], values=(
                p['id'], plugin_name, p.get('version', ''), status,
                str(unread) if unread else '',
            ))
        if records:
            target = previous[0] if previous and previous[0] in self._plugin_records else records[0]['id']
            self._plugin_tree.selection_set(target)
            self._plugin_tree.see(target)
        self._update_plugin_detail()

    def _update_plugin_detail(self, event=None):
        sel = self._plugin_tree.selection()
        if not sel:
            self._plugin_detail_var.set(tr('plugin.selectHint'))
            return
        p = self._plugin_records.get(sel[0])
        if not p:
            self._plugin_detail_var.set(tr('plugin.selectHint'))
            return
        en = get_language() == 'en'
        name = p.get('name_en') if en and p.get('name_en') else p.get('name', '')
        desc = p.get('description_en') if en and p.get('description_en') else p.get('description', '')
        lines = [f"{name} v{p.get('version', '')}", desc or tr('plugin.noDesc')]
        self._plugin_detail_var.set("\n".join(lines))

    def _open_plugin_detail(self, event=None):
        """双击插件条目：打开插件详情窗口并列出所有错误/警告，同时标记为已读。"""
        sel = self._plugin_tree.selection()
        if not sel:
            return None
        plugin_id = sel[0]
        from services.plugin_manager import get_plugin_manager
        mgr = get_plugin_manager()
        record = mgr._records.get(plugin_id)
        if record is None:
            return None
        from utils.log_i18n import translate_log_message
        issues = [
            {"level": str(i.get("level", "")), "message": str(i.get("message", "")),
             "time": str(i.get("time", ""))}
            for i in record.issues
        ]
        if record.error and not any(i["message"] == record.error for i in issues):
            issues.append({"level": "error", "message": record.error, "time": ""})
        if get_language() == 'en':
            issues = [{**i, "message": translate_log_message(i["message"])} for i in issues]
        mgr.mark_read(plugin_id)
        if self._plugin_records.get(plugin_id) is not None:
            self._plugin_records[plugin_id]["unread"] = 0
        try:
            self._plugin_tree.set(plugin_id, 'unread', '')
        except Exception:
            pass

        en = get_language() == 'en'
        manifest = record.manifest
        name = str(manifest.get("name_en") or "") if en and manifest.get("name_en") else record.name
        desc = str(manifest.get("description_en") or "") if en and manifest.get("description_en") else record.description
        win = tk.Toplevel(self)
        win.title(tr('plugin.detailTitle'))
        win.geometry("760x620")
        win.transient(self)
        header = f"{name} ({plugin_id}) v{record.version}\n{desc or tr('plugin.noDesc')}"
        ttk.Label(win, text=header, wraplength=700, justify=tk.LEFT).pack(anchor="w", padx=12, pady=(12, 6))

        from services.settings_service import SettingsService
        settings_svc = SettingsService()
        setting_keys = list(manifest.get("settings") or [])
        settings_frame = ttk.LabelFrame(win, text=tr('plugin.settingsTitle'))
        settings_frame.pack(fill=tk.X, padx=12, pady=(0, 6))
        field_rows = []
        if setting_keys:
            defs = {s.key: s for s in SIMPLE_SETTINGS}
            for row_index, key in enumerate(setting_keys):
                defn = defs.get(key)
                label_key = 'setting.' + key
                label_text = tr(label_key)
                if label_text == label_key and defn is not None:
                    label_text = defn.label
                ttk.Label(settings_frame, text=label_text).grid(
                    row=row_index, column=0, sticky="w", padx=(8, 4), pady=2)
                if defn is not None and defn.widget_type == 'check':
                    raw_val = str(settings_svc.get_setting(key, defn.db_default or '') or '')
                    var = tk.BooleanVar(value=raw_val.lower() in ('1', 'true', 'yes', 'on'))
                    ttk.Checkbutton(settings_frame, variable=var).grid(
                        row=row_index, column=1, sticky="w", padx=4, pady=2)
                    field_rows.append((key, var, 'check'))
                else:
                    default_val = defn.default if defn is not None else ''
                    var = tk.StringVar(value=str(settings_svc.get_setting(key, default_val) or ''))
                    ttk.Entry(settings_frame, textvariable=var, width=52).grid(
                        row=row_index, column=1, sticky="ew", padx=4, pady=2)
                    field_rows.append((key, var, 'entry'))
            settings_frame.columnconfigure(1, weight=1)
        else:
            ttk.Label(settings_frame, text=tr('plugin.noSettings'), foreground="gray").pack(
                anchor="w", padx=8, pady=4)

        cols = ("level", "time", "message")
        tree = ttk.Treeview(win, columns=cols, show="headings")
        for col, text, width in (
            ('level', tr('plugin.colLevel'), 80),
            ('time', tr('plugin.colTime'), 150),
            ('message', tr('plugin.colMessage'), 400),
        ):
            tree.heading(col, text=text)
            tree.column(col, width=width, anchor="w")
        scroll = ttk.Scrollbar(win, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 8), pady=6)
        tree.pack(fill=tk.BOTH, expand=True, padx=(12, 0), pady=6)
        for item in issues:
            level = item["level"]
            level_text = tr('plugin.levelError') if level == "error" else (
                tr('plugin.levelWarning') if level == "warning" else level)
            tree.insert('', tk.END, values=(level_text, item["time"], item["message"]))
        if not issues:
            ttk.Label(win, text=tr('plugin.noIssues'), foreground="gray").pack(anchor="w", padx=12)

        def save_plugin_settings():
            for key, var, kind in field_rows:
                value = ("True" if var.get() else "False") if kind == "check" else str(var.get())
                settings_svc.set_setting(key, value)
            try:
                if mgr.is_enabled(plugin_id):
                    mgr.reload_plugin(plugin_id)
            except Exception as exc:
                messagebox.showerror(tr('plugin.title'), tr('plugin.reloadFailed', error=exc), parent=win)
                return
            self._refresh_plugins()
            win.destroy()

        btn_row = ttk.Frame(win)
        btn_row.pack(fill=tk.X, pady=8)
        if field_rows:
            ttk.Button(btn_row, text=tr('plugin.saveSettings'), command=save_plugin_settings).pack(side=tk.LEFT, padx=12)
        ttk.Button(btn_row, text=tr('plugin.close'), command=win.destroy).pack(side=tk.RIGHT, padx=12)
        self._plugin_detail_window = win
        return win

    def _selected_plugin(self):
        sel = self._plugin_tree.selection()
        if not sel:
            messagebox.showinfo(tr('common.prompt'), tr('plugin.select'), parent=self)
            return None
        return sel[0]

    def _plugin_toggle(self, enabled: bool):
        plugin_id = self._selected_plugin()
        if not plugin_id:
            return
        from services.plugin_manager import get_plugin_manager
        try:
            get_plugin_manager().set_enabled(plugin_id, enabled)
        except Exception as exc:
            messagebox.showerror(tr('plugin.title'), tr('plugin.opFailed', error=exc), parent=self)
        self._refresh_plugins()

    def _plugin_reload(self):
        plugin_id = self._selected_plugin()
        if not plugin_id:
            return
        from services.plugin_manager import get_plugin_manager
        try:
            get_plugin_manager().reload_plugin(plugin_id)
        except Exception as exc:
            messagebox.showerror(tr('plugin.title'), tr('plugin.reloadFailed', error=exc), parent=self)
        self._refresh_plugins()

    def _export_backup(self):
        from datetime import datetime
        default_name = f"personaldav_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip"
        path = filedialog.asksaveasfilename(
            title=tr('backup.exportTitle'), defaultextension='.zip',
            initialfile=default_name, filetypes=[(tr('backup.zipFile'), '*.zip')], parent=self)
        if not path:
            return
        from utils.backup import export_backup
        if export_backup(path):
            from ui.widgets.toast import Toast
            Toast.success(self, tr('backup.exported', path=path))
        else:
            messagebox.showerror(tr('backup.failed'), tr('backup.exportFailed'), parent=self)

    def _import_backup(self):
        path = filedialog.askopenfilename(
            title=tr('srv.importBackup'), filetypes=[(tr('backup.zipFile'), '*.zip')], parent=self)
        if not path:
            return
        if not ConfirmDialog.ask(self, tr('backup.confirmRestoreTitle'), tr('backup.confirmRestoreMsg')):
            return
        from utils.backup import import_backup
        if import_backup(path):
            self.restart_requested = True
            self.destroy()
        else:
            messagebox.showerror(tr('backup.restoreFailed'), tr('backup.restoreFailedMsg'), parent=self)

    def _compact_db(self):
        from database.db_manager import Database
        if Database._vacuum_in_progress:
            messagebox.showinfo(tr('common.prompt'), tr('compact.running'), parent=self)
            return
        if not ConfirmDialog.ask(self, tr('compact.confirmTitle'), tr('compact.confirmMsg')):
            return

        progress = tk.Toplevel(self)
        progress.title(tr('compact.confirmTitle'))
        progress.transient(self)
        progress.grab_set()
        progress.resizable(False, False)
        progress.protocol("WM_DELETE_WINDOW", lambda: None)
        w, h = 320, 100
        sw = progress.winfo_screenwidth()
        sh = progress.winfo_screenheight()
        progress.geometry(f"{w}x{h}+{(sw - w) // 2}+{(sh - h) // 2}")

        ttk.Label(progress, text=tr('compact.runningTitle')).pack(pady=(15, 5))
        pb = ttk.Progressbar(progress, mode="indeterminate", length=280)
        pb.pack(pady=5)
        pb.start(10)
        progress.update()

        def _done(saved):
            if not progress.winfo_exists():
                return
            progress.destroy()
            if saved is not None:
                from ui.widgets.toast import Toast
                if saved > 0:
                    Toast.show(self, tr('compact.doneSaved', kb=f'{saved / 1024:.1f}'))
                else:
                    Toast.show(self, tr('compact.best'))
                self.load_settings()
            else:
                messagebox.showerror(tr('compact.failed'), tr('compact.failedMsg'), parent=self)

        def _run():
            saved = Database().vacuum_full()
            try:
                self.after(0, lambda: _done(saved))
            except tk.TclError:
                pass

        import threading
        t = threading.Thread(target=_run, daemon=True)
        t.start()

    def _load_text_widget_lines(self, widget: tk.Text, raw: str):
        widget.delete("1.0", tk.END)
        for line in raw.replace('\r', '').split('\n'):
            widget.insert(tk.END, line + '\n')

    # ── 保存 ────────────────────────────────────────────────────

    def save_settings(self):
        s = self.db
        old_lang = (s.get_setting('ui_language', 'zh') or 'zh').lower()
        self._save_simple()
        new_lang = (s.get_setting('ui_language', 'zh') or 'zh').lower()
        language_changed = old_lang != new_lang
        self._reminder_section.save()
        self._security_section.save()

        s.set_setting("enable_log_file", str(self.enable_log_file_var.get()))
        s.set_setting("log_file_path", self.log_path_var.get())
        s.set_setting("log_level", self.log_level_var.get())
        s.set_setting("timezone_format", self.tz_fmt_var.get())
        TimezoneHelper.set_format(self.tz_fmt_var.get())

        total_min = int(self._dur_h_var.get() or "0") * 60 + int(self._dur_m_var.get() or "0")
        s.set_setting("default_duration", str(total_min))

        prev_ssl = s.get_setting("ssl_enabled", "False") == "True"
        new_ssl = self.ssl_enabled_var.get()
        ssl_toggled = (prev_ssl != new_ssl)

        # 统一转成绝对路径，避免启动目录变化导致相对路径找不到而卡住/报错。
        cert_path = normalize_cert_path(self.ssl_cert_var.get())
        key_path = normalize_cert_path(self.ssl_key_var.get())
        self.ssl_cert_var.set(cert_path)
        self.ssl_key_var.set(key_path)
        if new_ssl:
            if not cert_path or not key_path:
                messagebox.showerror(tr('save.sslCertError'), tr('save.sslNeedFiles'), parent=self)
                return
            if not os.path.isfile(cert_path) or not os.path.isfile(key_path):
                messagebox.showerror(tr('save.sslCertError'), tr('save.sslMissing'), parent=self)
                return
            if get_cert_info(cert_path) is None:
                messagebox.showerror(tr('save.sslCertError'), tr('save.sslInvalid'), parent=self)
                return

        s.set_setting("ssl_enabled", str(new_ssl))
        s.set_setting("ssl_certfile", cert_path)
        s.set_setting("ssl_keyfile", key_path)
        s.set_setting("ssl_auto_renew", str(self._auto_renew_var.get()))
        proto_rev = {tr('srv.httpBoth'): "http_https", tr('srv.httpsOnly'): "https_only", tr('srv.httpOnly'): "http_only"}
        s.set_setting("server_protocol", proto_rev.get(self._protocol_var.get(), "http_https"))

        s.set_setting("data_dir", self.data_dir_var.get())
        s.set_setting("close_action", self.close_action_var.get())

        for name, key in [(tr('save.davPort'), 'default_port'), (tr('save.mcpPort'), 'mcp_port')]:
            if hasattr(self, f"{key}_var"):
                ok, msg = validate_port(getattr(self, f"{key}_var").get())
                if not ok:
                    messagebox.showerror(tr('server.portError'), f'{name}: {msg}', parent=self)
                    return

        s.set_setting("ftp_password", self.ftp_password_var.get())
        s.set_setting("ftp_enabled", str(self.ftp_enabled_var.get()))
        s.set_setting("ftp_port", self.ftp_port_var.get())
        s.set_setting("ftp_root", self.ftp_root_var.get())
        s.set_setting("sftp_enabled", str(self.sftp_enabled_var.get()))
        s.set_setting("sftp_port", self.sftp_port_var.get())
        s.set_setting("sftp_root", self.sftp_root_var.get())
        s.set_setting("tftp_enabled", str(self.tftp_enabled_var.get()))
        s.set_setting("tftp_port", self.tftp_port_var.get())
        s.set_setting("tftp_root", self.tftp_root_var.get())
        s.set_setting("ftps_enabled", str(self.ftps_check_var.get()))

        s.set_setting("sync_url", self.sync_url_var.get())
        s.set_setting("sync_user", self.sync_user_var.get())
        s.set_setting("sync_password", self.sync_password_var.get())
        s.set_setting("sync_interval", self.sync_interval_var.get())
        s.set_setting("sync_enabled", str(self.sync_enabled_var.get()))

        s.set_setting("search_provider", self.search_provider_var.get())
        if self.search_provider_var.get() == "onnx":
            s.set_setting("search_onnx_model", self.onnx_model_var.get())
        elif self.search_provider_var.get() == "api":
            s.set_setting("search_api_url", self.api_url_var.get().strip())
            s.set_setting("search_api_model", self.api_model_var.get().strip())
            s.set_setting("search_api_key", self.api_key_var.get().strip())

        semantic_ok = self._update_embedding_provider_from_settings()
        if self.search_provider_var.get() != "keyword" and not semantic_ok:
            self.search_provider_var.set("keyword")
            self._on_search_provider_change()
            messagebox.showwarning(
                tr('save.methodDegraded'),
                tr('save.methodDegradedMsg'),
                parent=self)

        event_bus.publish(EVENT_SETTINGS_CHANGED)
        # 先关闭设置窗口，再执行保存回调。否则 SSL 切换时弹出的确认框会被
        # 仍然持有 grab 的设置窗口挡在下面，看起来像程序卡死。
        callback = self.on_save_callback
        parent = self.master
        self.destroy()
        if callback:
            parent.after(10, lambda: callback(ssl_toggled))
        if language_changed:
            parent.after(120, lambda: _prompt_language_restart(parent))
