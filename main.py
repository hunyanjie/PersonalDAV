import argparse
import logging
import os
import queue
import shutil
import sqlite3
import sys
import threading
import base64


def _detect_ui_language(args) -> str:
    """在启动画面创建前读取界面语言，确保加载画面本身就是正确语言。"""
    db_path = args.db_path
    if not db_path and args.data_dir:
        db_path = os.path.join(args.data_dir, "dav_data.db")
    if not db_path:
        try:
            from config import DEFAULT_DB_PATH
            db_path = DEFAULT_DB_PATH
        except Exception:
            db_path = ""
    try:
        if not db_path or not os.path.isfile(db_path):
            return "zh"
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            row = con.execute("SELECT value FROM settings WHERE key='ui_language'").fetchone()
        finally:
            con.close()
        return "en" if row and str(row[0]).lower().startswith("en") else "zh"
    except Exception:
        return "zh"

# PyInstaller -w（无控制台）打包后 sys.stdout/stderr 为 None，
# 直接交给 logging/uvicorn 会抛异常并让程序以退出码 1 结束。
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _migrate_old_files(target_dir: str = "data"):
    os.makedirs(os.path.join(target_dir, "log"), exist_ok=True)

    old_files = {
        "dav_data.db": os.path.join(target_dir, "dav_data.db"),
        "dav_data.db.bak": os.path.join(target_dir, "dav_data.db.bak"),
        "remote_connections.key": os.path.join(target_dir, "remote_connections.key"),
    }
    for old, new in old_files.items():
        if os.path.isfile(old) and not os.path.isfile(new):
            try:
                shutil.copy2(old, new)
                logging.getLogger(__name__).info(f"已迁移: {old} -> {new}")
            except Exception as e:
                logging.getLogger(__name__).warning(f"迁移 {old} 失败: {e}")

    old_log = "dav_server.log"
    new_log = os.path.join(target_dir, "log", "dav_server.log")
    if os.path.isfile(old_log) and not os.path.isfile(new_log):
        try:
            shutil.copy2(old_log, new_log)
            logging.getLogger(__name__).info(f"已迁移: {old_log} -> {new_log}")
        except Exception as e:
            logging.getLogger(__name__).warning(f"迁移 {old_log} 失败: {e}")

    from services.settings_service import SettingsService
    try:
        s = SettingsService()
        cur = s.get_setting("data_dir", "")
        if not cur:
            s.set_setting("data_dir", target_dir)
            logging.getLogger(__name__).info(f"已设置 data_dir = {target_dir}")
    except Exception as e:
        logging.getLogger(__name__).warning(f"设置 data_dir 失败: {e}")


def _migrate_attachment_folder(target_dir: str = "data"):
    old_dir = os.path.join("data", "attachments")
    new_dir = os.path.join(target_dir, "calendar_attachments")
    if os.path.isdir(old_dir) and not os.path.isdir(new_dir):
        try:
            os.makedirs(new_dir, exist_ok=True)
            for fname in os.listdir(old_dir):
                src = os.path.join(old_dir, fname)
                dst = os.path.join(new_dir, fname)
                if os.path.isfile(src):
                    shutil.move(src, dst)
            os.rmdir(old_dir)
            logging.getLogger(__name__).info(f"附件目录已迁移: {old_dir} -> {new_dir}")
        except Exception as e:
            logging.getLogger(__name__).warning(f"附件目录迁移失败: {e}")


def _migrate_inline_attachments():
    """把旧版内联附件迁移为独立文件。迁移完成后写入标记，避免每次启动扫描全部事件。"""
    settings = None
    try:
        from services.settings_service import SettingsService
        settings = SettingsService()
        if settings.get_setting("inline_attachments_migrated", "False") == "True":
            return
    except Exception:
        settings = None

    def _mark_done():
        if settings is None:
            return
        try:
            settings.set_setting("inline_attachments_migrated", "True")
        except Exception:
            pass

    try:
        from database.db_manager import Database
        db = Database()
        rows = db.query("SELECT id, uid, ical FROM events WHERE ical LIKE '%ATTACH%'")
        if not rows:
            logging.getLogger(__name__).info("无内联附件需要迁移")
            _mark_done()
            return
        from services.ical_builder import parse_ical_event, build_ical
        from utils import attachment_store
        migrated = 0
        for row_id, uid, ical_text in rows:
            if 'X-PERSONALDAV-ATTACH' in ical_text:
                continue
            parsed = parse_ical_event(ical_text)
            atts = parsed.get('attachments', [])
            if not atts:
                continue
            changed = False
            for a in atts:
                if a.get('inline') and 'data' in a and (not a.get('filepath')):
                    record = attachment_store.from_base64(
                        a['data'], a.get('filename', 'attachment.bin'), a.get('fmttype')
                    )
                    if '_b64_fallback' not in record:
                        a['filepath'] = record['filepath']
                        a['size'] = record['size']
                        changed = True
                    del a['data']
            if not changed:
                continue
            parsed['attachments'] = atts
            new_ical = build_ical(parsed)
            with db.transaction() as cursor:
                cursor.execute("UPDATE events SET ical=? WHERE id=?", (new_ical, row_id))
            migrated += 1
        if migrated:
            logging.getLogger(__name__).info(f"内联附件迁移完成: {migrated} 条事件")
        _mark_done()
    except Exception as e:
        logging.getLogger(__name__).warning(f"内联附件迁移失败: {e}")


def _prepare_gui_backend(args, report):
    """后台线程初始化：数据库、设置、迁移和服务。

    report(value, text) 用于向启动画面汇报进度；不会触碰任何 Tk 对象。
    """
    from ui.i18n import tr
    db_path = args.db_path
    if not db_path and args.data_dir:
        os.makedirs(args.data_dir, exist_ok=True)
        db_path = os.path.join(args.data_dir, "dav_data.db")

    report(0.12, tr('splash.openingDb'))
    from database.db_manager import Database
    if db_path:
        Database(db_path=db_path)
    else:
        Database()

    report(0.42, tr('splash.readingSettings'))
    from services.settings_service import SettingsService
    settings = SettingsService()
    if args.data_dir:
        # 数据库路径已经确定后再写入 data_dir，供附件/回收站/日志使用。
        settings.set_setting("data_dir", args.data_dir)
    target_data_dir = args.data_dir or settings.get_setting("data_dir", "data") or "data"

    report(0.54, tr('splash.checkingDataDir'))
    from utils.path_helper import migrate_legacy_local_paths
    migrate_legacy_local_paths()
    _migrate_old_files(target_data_dir)
    _migrate_attachment_folder(target_data_dir)

    report(0.68, tr('splash.migratingData'))
    _migrate_inline_attachments()

    report(0.78, tr('splash.preparingServices'))
    if args.remote:
        from services.backend import RemoteBackend
        backend = RemoteBackend(base_url=args.remote_url, token=args.remote_token)
    else:
        from services.backend import LocalBackend
        backend = LocalBackend()
        # 桌面端 = 服务端 + 管理员控制台：绑定首位管理员，隔离其他用户数据。
        try:
            from services.user_service import UserService
            from services.user_context import set_default_user_id
            admin = UserService().get_admin()
            if admin:
                UserService().adopt_orphan_data()
            set_default_user_id(admin["id"] if admin else None)
        except Exception:
            pass

    report(0.88, tr('splash.loadingUi'))
    from ui.app import DAVServerApp  # noqa: F401  在后台预加载模块
    return backend


def main():
    parser = argparse.ArgumentParser(description="PersonalDAV - 全能 DAV 服务 (CardDAV + CalDAV + WebDAV)")
    parser.add_argument("--port", "-p", type=int, default=None, help="WebDAV 服务器端口号")
    parser.add_argument("--db-path", type=str, default=None, help="数据库文件路径（优先级最高）")
    parser.add_argument("--data-dir", type=str, default=None, help="数据存储目录（与 --db-path 冲突时 --db-path 优先）")
    parser.add_argument("--log-level", type=str, default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
                        help="日志级别")
    parser.add_argument("--remote", action="store_true",
                        help="远程模式 — 连接 headless daemon 而非本地数据库")
    parser.add_argument("--remote-url", type=str, default="http://127.0.0.1:8000",
                        help="daemon 地址（默认 http://127.0.0.1:8000）")
    parser.add_argument("--remote-token", type=str, default="",
                        help="Bearer token（可选）")
    parser.add_argument("--headless", action="store_true",
                        help="无头模式 — 启动 daemon 服务而不显示 GUI")
    head_group = parser.add_argument_group("headless 专有参数")
    head_group.add_argument("--host", type=str, default=None,
                            help="daemon 监听地址（默认 127.0.0.1）")
    head_group.add_argument("--log-json", action="store_true",
                            help="JSON 格式日志输出")
    head_group.add_argument("--dav-root", type=str, default=None,
                            help="WebDAV 根目录（默认 ./dav_root）")
    args = parser.parse_args()

    log_level = getattr(logging, args.log_level.upper(), logging.INFO)
    logging.basicConfig(level=log_level, format='%(asctime)s - %(levelname)s - %(message)s')

    if args.headless:
        from config import SOFTWARE_NAME
        from personaldavd.config import DaemonConfig
        from personaldavd.daemon import run_daemon
        cfg = DaemonConfig()
        if args.host:
            cfg.host = args.host
        if args.port:
            cfg.port = args.port
        if args.log_level:
            cfg.log_level = args.log_level
        cfg.log_json = args.log_json
        if args.data_dir:
            cfg.data_dir = args.data_dir
            if not args.db_path:
                cfg.db_path = os.path.join(args.data_dir, "dav_data.db")
        if args.db_path:
            cfg.db_path = args.db_path
        if args.dav_root:
            cfg.dav_root = args.dav_root
        logging.getLogger(__name__).info(f"{SOFTWARE_NAME} 以无头模式启动 (port={cfg.port})")
        run_daemon(cfg)
        return

    # GUI 模式：先显示启动画面，再在后台线程完成数据库/迁移/服务初始化，
    # 避免用户长时间盯着空白等待窗口出现。
    from ui.i18n import set_language, tr
    set_language(_detect_ui_language(args))
    from tkinterdnd2 import TkinterDnD
    from ui.splash import SplashScreen
    from config import SOFTWARE_NAME, SOFTWARE_VERSION

    root = TkinterDnD.Tk()
    root.withdraw()
    root.geometry('960x720')
    root.minsize(800, 600)
    splash = SplashScreen(root, SOFTWARE_NAME, SOFTWARE_VERSION, tr('splash.starting'))

    progress_queue: queue.Queue = queue.Queue()

    def _report(value, text):
        progress_queue.put(("progress", value, text))

    def _worker():
        try:
            backend = _prepare_gui_backend(args, _report)
            progress_queue.put(("ready", backend))
        except Exception as exc:  # pragma: no cover - 启动失败路径
            logging.getLogger(__name__).exception("启动初始化失败")
            progress_queue.put(("error", exc))

    threading.Thread(target=_worker, name="pdav-startup", daemon=True).start()

    def _poll_startup():
        try:
            while True:
                item = progress_queue.get_nowait()
                kind = item[0]
                if kind == "progress":
                    splash.set_progress(item[1], item[2])
                elif kind == "ready":
                    splash.set_progress(0.94, tr('splash.buildingUi'))
                    splash.update_now()
                    from ui.app import DAVServerApp
                    app = DAVServerApp(root, backend=item[1], cli_port=args.port,
                                       cli_log_level=args.log_level)
                    root.protocol("WM_DELETE_WINDOW", app.on_closing)
                    from utils.window_utils import center_window
                    # 先完成布局并居中，再显示主窗口、关闭启动画面，避免小窗口闪一下。
                    root.update_idletasks()
                    center_window(root)
                    root.deiconify()
                    root.update_idletasks()
                    splash.close()
                    from services.plugin_manager import load_enabled_plugins
                    load_enabled_plugins()
                    try:
                        from services.backup_service import BackupService
                        BackupService.start_scheduler()
                    except Exception:
                        pass
                    root.lift()
                    root.focus_force()
                    return
                elif kind == "error":
                    splash.close()
                    root.destroy()
                    from tkinter import messagebox
                    messagebox.showerror(tr('splash.startFailedTitle'), tr('splash.startFailedMsg', name=SOFTWARE_NAME, error=item[1]))
                    return
        except queue.Empty:
            pass
        root.after(40, _poll_startup)

    root.after(30, _poll_startup)
    root.mainloop()

if __name__ == "__main__":
    main()
