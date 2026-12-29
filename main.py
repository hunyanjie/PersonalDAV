import argparse
import logging
import os
import shutil
import sys
import base64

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
    try:
        from database.db_manager import Database
        db = Database()
        rows = db.query("SELECT id, uid, ical FROM events WHERE ical LIKE '%ATTACH%'")
        if not rows:
            logging.getLogger(__name__).info("无内联附件需要迁移")
            return
        from services.ical_builder import parse_ical_event, build_ical
        from utils import attachment_store
        import vobject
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
    except Exception as e:
        logging.getLogger(__name__).warning(f"内联附件迁移失败: {e}")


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

    db_path = args.db_path
    if not db_path and args.data_dir:
        os.makedirs(args.data_dir, exist_ok=True)
        db_path = os.path.join(args.data_dir, "dav_data.db")
    if db_path:
        from database.db_manager import Database
        Database(db_path=db_path)

    from services.settings_service import SettingsService
    if args.data_dir:
        # 数据库路径已经确定后再写入 data_dir，供附件/回收站/日志使用。
        SettingsService().set_setting("data_dir", args.data_dir)
    target_data_dir = args.data_dir or SettingsService().get_setting("data_dir", "data") or "data"

    from utils.path_helper import migrate_legacy_local_paths
    migrate_legacy_local_paths()

    _migrate_old_files(target_data_dir)
    _migrate_attachment_folder(target_data_dir)
    _migrate_inline_attachments()

    from tkinterdnd2 import TkinterDnD
    from ui.app import DAVServerApp
    root = TkinterDnD.Tk()
    if args.remote:
        from services.backend import RemoteBackend
        backend = RemoteBackend(base_url=args.remote_url, token=args.remote_token)
    else:
        backend = None
    app = DAVServerApp(root, backend=backend, cli_port=args.port, cli_log_level=args.log_level)
    root.protocol("WM_DELETE_WINDOW", app.on_closing)
    from services.plugin_manager import load_enabled_plugins
    load_enabled_plugins()
    from utils.window_utils import center_window
    center_window(root)
    root.mainloop()

if __name__ == "__main__":
    main()
