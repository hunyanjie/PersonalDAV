import os
import hashlib
import sqlite3
import threading
import json
from contextlib import contextmanager
from utils.logger import logger
from config import DEFAULT_DB_PATH

class Database:
    """数据库管理类 (单例模式)"""
    _instance = None
    _lock = threading.Lock()
    _vacuum_in_progress = False

    def __new__(cls, db_path=DEFAULT_DB_PATH):
        if not cls._instance:
            with cls._lock:
                if not cls._instance:
                    cls._instance = super(Database, cls).__new__(cls)
        return cls._instance

    _checkpoint_interval = 60  # seconds
    _checkpoint_timer: threading.Timer | None = None

    def __init__(self, db_path=DEFAULT_DB_PATH):
        if hasattr(self, '_initialized'):
            return
        self._initialized = True
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        if os.path.isfile(db_path):
            try:
                bak = db_path + ".bak"
                if not os.path.isfile(bak) or os.path.getmtime(db_path) > os.path.getmtime(bak):
                    import shutil
                    shutil.copy2(db_path, bak)
            except Exception as e:
                logger.warning(f"数据库自动备份失败: {e}")
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.execute("PRAGMA busy_timeout = 5000;")
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA synchronous = NORMAL;")
        self.conn.execute("PRAGMA auto_vacuum = INCREMENTAL;")
        self.create_tables()
        self._vacuum_if_needed()
        self._start_wal_checkpoint()

    def _vacuum_if_needed(self):
        try:
            page_count = self.query_one("PRAGMA page_count")[0]
            freelist = self.query_one("PRAGMA freelist_count")[0]
            if freelist > page_count * 0.5 and freelist > 100:
                self.execute("VACUUM")
                new_pages = self.query_one("PRAGMA page_count")[0]
                logger.info(f"数据库自动压缩完成: {page_count} -> {new_pages} 页 (释放 {page_count - new_pages} 页)")
        except Exception:
            pass

    @contextmanager
    def transaction(self):
        """事务上下文管理器"""
        with self._lock:
            try:
                yield self.conn.cursor()
                self.conn.commit()
            except Exception as e:
                self.conn.rollback()
                logger.error(f"数据库事务失败: {str(e)}")
                raise

    def create_tables(self):
        """初始化数据库表"""
        c = self.conn.cursor()
        # 联系人表
        c.execute('''CREATE TABLE IF NOT EXISTS contacts
                     (id INTEGER PRIMARY KEY,
                      uid TEXT,
                      full_name TEXT,
                      email TEXT,
                      phone TEXT,
                      vcard TEXT,
                      created_at TEXT,
                      updated_at TEXT,
                      owner_id TEXT DEFAULT '',
                      UNIQUE(owner_id, uid))''')
        # 事件表
        c.execute('''CREATE TABLE IF NOT EXISTS events
                     (id INTEGER PRIMARY KEY,
                      uid TEXT,
                      summary TEXT,
                      dtstart TEXT,
                      dtend TEXT,
                      ical TEXT,
                      created_at TEXT,
                      updated_at TEXT,
                      owner_id TEXT DEFAULT '',
                      UNIQUE(owner_id, uid))''')
        # 设置表
        c.execute('''CREATE TABLE IF NOT EXISTS settings
                     (key TEXT PRIMARY KEY,
                      value TEXT)''')
        # 鉴权日志表
        c.execute('''CREATE TABLE IF NOT EXISTS auth_logs
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      timestamp TEXT,
                      ip TEXT,
                      success INTEGER,
                      method TEXT,
                      detail TEXT)''')

        # 公开分享链接（v4.0）
        c.execute('''CREATE TABLE IF NOT EXISTS share_links
                     (id TEXT PRIMARY KEY,
                      token_hash TEXT UNIQUE NOT NULL,
                      token TEXT DEFAULT '',
                      owner_id TEXT DEFAULT '',
                      kind TEXT NOT NULL,
                      target_path TEXT NOT NULL,
                      password_hash TEXT DEFAULT '',
                      expires_at TEXT DEFAULT '',
                      max_uses INTEGER DEFAULT 0,
                      use_count INTEGER DEFAULT 0,
                      note TEXT DEFAULT '',
                      created_at TEXT,
                      active INTEGER DEFAULT 1)''')

        # 文件历史版本表（v4.0）
        c.execute('''CREATE TABLE IF NOT EXISTS file_versions
                     (id TEXT PRIMARY KEY,
                      owner_id TEXT DEFAULT '',
                      path TEXT NOT NULL,
                      size INTEGER DEFAULT 0,
                      created_at TEXT,
                      storage_path TEXT NOT NULL,
                      note TEXT DEFAULT '')''')
        try:
            c.execute("CREATE INDEX IF NOT EXISTS idx_file_versions_owner_path ON file_versions(owner_id, path)")
        except Exception:
            pass

        # WebAuthn / 通行密钥（v4.0）
        c.execute('''CREATE TABLE IF NOT EXISTS webauthn_credentials
                     (id TEXT PRIMARY KEY,
                      user_id TEXT NOT NULL,
                      name TEXT DEFAULT '',
                      credential_id TEXT UNIQUE NOT NULL,
                      public_key TEXT NOT NULL,
                      sign_count INTEGER DEFAULT 0,
                      transports TEXT DEFAULT '',
                      created_at TEXT,
                      last_used_at TEXT DEFAULT '')''')

        # 多用户账户表（v4.0）
        c.execute('''CREATE TABLE IF NOT EXISTS users
                     (id TEXT PRIMARY KEY,
                      username TEXT UNIQUE NOT NULL,
                      display_name TEXT DEFAULT '',
                      password_hash TEXT NOT NULL,
                      role TEXT NOT NULL DEFAULT 'viewer',
                      is_active INTEGER NOT NULL DEFAULT 1,
                      quota_mb REAL,
                      created_at TEXT,
                      updated_at TEXT,
                      totp_secret TEXT DEFAULT '',
                      totp_enabled INTEGER NOT NULL DEFAULT 0,
                      recovery_codes TEXT DEFAULT '[]',
                      files_root TEXT DEFAULT '')''')
        
        # 迁移: 为已有数据库添加时间戳列
        for table in ['contacts', 'events']:
            for col in ['created_at', 'updated_at']:
                try: c.execute(f"ALTER TABLE {table} ADD COLUMN {col} TEXT")
                except Exception: pass

        # 迁移: 为 auth_logs 添加哈希链列
        for col in ['prev_hash', 'hash']:
            try: c.execute(f"ALTER TABLE auth_logs ADD COLUMN {col} TEXT DEFAULT ''")
            except Exception: pass
        # 迁移: 为 auth_logs 添加 user_agent / fingerprint
        for col in ['user_agent', 'fingerprint']:
            try: c.execute(f"ALTER TABLE auth_logs ADD COLUMN {col} TEXT DEFAULT ''")
            except Exception: pass
        # 回填现有行的哈希链
        missing = c.execute("SELECT COUNT(*) FROM auth_logs WHERE hash IS NULL OR hash = ''").fetchone()[0]
        if missing:
            existing = c.execute("SELECT id, timestamp, ip, success, method, detail FROM auth_logs ORDER BY id ASC").fetchall()
            prev = "0"
            for row in existing:
                data = f"{prev}|{row[1]}|{row[2]}|{row[3]}|{row[4] or ''}|{row[5] or ''}"
                h = hashlib.sha256(data.encode('utf-8')).hexdigest()
                c.execute("UPDATE auth_logs SET prev_hash=?, hash=? WHERE id=?", (prev, h, row[0]))
                prev = h
            logger.info(f"已回填 {missing} 条审计日志的哈希链")

        # 迁移: 联系人分组（必须在 FTS5 建表之前，FTS 会引用 groups 列）
        try: c.execute("ALTER TABLE contacts ADD COLUMN groups TEXT")
        except Exception: pass

        # v4.0 多用户隔离：补充 user_id / owner_id，并把 uid 唯一约束改为用户内唯一
        for table in ['contacts', 'events']:
            try: c.execute(f"ALTER TABLE {table} ADD COLUMN owner_id TEXT DEFAULT ''")
            except Exception: pass
        try: c.execute("ALTER TABLE remote_connections ADD COLUMN owner_id TEXT DEFAULT ''")
        except Exception: pass
        for col, ddl in (
            ('totp_secret', "TEXT DEFAULT ''"),
            ('totp_enabled', "INTEGER NOT NULL DEFAULT 0"),
            ('recovery_codes', "TEXT DEFAULT '[]'"),
            ('files_root', "TEXT DEFAULT ''"),
        ):
            try: c.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
            except Exception: pass
        try: c.execute("ALTER TABLE api_tokens ADD COLUMN user_id TEXT DEFAULT ''")
        except Exception: pass
        try: c.execute("ALTER TABLE auth_logs ADD COLUMN user_id TEXT DEFAULT ''")
        except Exception: pass
        try: c.execute("ALTER TABLE share_links ADD COLUMN token TEXT DEFAULT ''")
        except Exception: pass

        migrated_owner = False
        owner_schemas = [
            ('contacts', '''CREATE TABLE {table}
                         (id INTEGER PRIMARY KEY,
                          uid TEXT,
                          full_name TEXT,
                          email TEXT,
                          phone TEXT,
                          vcard TEXT,
                          groups TEXT,
                          created_at TEXT,
                          updated_at TEXT,
                          owner_id TEXT DEFAULT '',
                          UNIQUE(owner_id, uid))''',
             'full_name, email, phone, vcard, groups, created_at, updated_at, owner_id'),
            ('events', '''CREATE TABLE {table}
                         (id INTEGER PRIMARY KEY,
                          uid TEXT,
                          summary TEXT,
                          dtstart TEXT,
                          dtend TEXT,
                          ical TEXT,
                          created_at TEXT,
                          updated_at TEXT,
                          owner_id TEXT DEFAULT '',
                          UNIQUE(owner_id, uid))''',
             'summary, dtstart, dtend, ical, created_at, updated_at, owner_id'),
        ]
        for table, create_tpl, copy_cols in owner_schemas:
            row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
            schema = "".join((row[0] or "").lower().split()) if row else ""
            if row and ("owner_id" not in schema or "unique(owner_id,uid)" not in schema):
                legacy = f"{table}_legacy_v4"
                c.execute(f"ALTER TABLE {table} RENAME TO {legacy}")
                c.execute(create_tpl.format(table=table))
                c.execute(
                    f"INSERT INTO {table} (id, uid, {copy_cols}) "
                    f"SELECT id, uid, {copy_cols} FROM {legacy}"
                )
                c.execute(f"DROP TABLE {legacy}")
                migrated_owner = True

        # FTS5 全文索引（v3.4）
        try:
            c.execute('''CREATE VIRTUAL TABLE IF NOT EXISTS contacts_fts USING fts5(
                full_name, email, phone, vcard, groups,
                content='contacts', content_rowid='id',
                tokenize='unicode61'
            )''')
            c.execute('''CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
                summary, ical,
                content='events', content_rowid='id',
                tokenize='unicode61'
            )''')
            # 同步触发器 (content-sync 需要完整列值做 delete)
            contacts_cols = 'full_name, email, phone, vcard, groups'
            events_cols = 'summary, ical'
            for table, fts_table, cols in [
                ('contacts', 'contacts_fts', contacts_cols),
                ('events', 'events_fts', events_cols)
            ]:
                c.execute(f"""
                    CREATE TRIGGER IF NOT EXISTS {table}_fts_ad
                    AFTER DELETE ON {table} BEGIN
                        INSERT INTO {fts_table}({fts_table}, rowid, {cols})
                        VALUES ('delete', old.id, {','.join(f'old.{c.strip()}' for c in cols.split(','))});
                    END
                """)
                c.execute(f"""
                    CREATE TRIGGER IF NOT EXISTS {table}_fts_ai
                    AFTER INSERT ON {table} BEGIN
                        INSERT INTO {fts_table}(rowid, {cols})
                        VALUES (new.id, {','.join(f'new.{c.strip()}' for c in cols.split(','))});
                    END
                """)
                c.execute(f"""
                    CREATE TRIGGER IF NOT EXISTS {table}_fts_au
                    AFTER UPDATE ON {table} BEGIN
                        INSERT INTO {fts_table}({fts_table}, rowid, {cols})
                        VALUES ('delete', old.id, {','.join(f'old.{c.strip()}' for c in cols.split(','))});
                        INSERT INTO {fts_table}(rowid, {cols})
                        VALUES (new.id, {','.join(f'new.{c.strip()}' for c in cols.split(','))});
                    END
                """)
            # 迁移：已有数据入 FTS
            for table, fts_table in [('contacts', 'contacts_fts'), ('events', 'events_fts')]:
                cnt = c.execute(f"SELECT COUNT(*) FROM {fts_table}").fetchone()[0]
                if cnt == 0 or migrated_owner:
                    c.execute(f"INSERT INTO {fts_table}({fts_table}) VALUES('rebuild')")
                    count = c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                    if count > 0:
                        logger.info(f"FTS5 索引已为 {table} 构建 ({count} 条)")
        except Exception as e:
            logger.warning(f"FTS5 初始化失败（降级为 LIKE 搜索）: {e}")

        # 远程连接表（FTP/FTPS/SFTP 保存的连接）
        c.execute('''CREATE TABLE IF NOT EXISTS remote_connections
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      protocol TEXT,
                      server TEXT,
                      port INTEGER,
                      username TEXT,
                      password TEXT,
                      encoding TEXT,
                      label TEXT,
                      created_at TEXT,
                      owner_id TEXT DEFAULT '')''')

        # API 令牌表 (v3.4，v4.0 绑定用户)
        c.execute('''CREATE TABLE IF NOT EXISTS api_tokens
                     (id TEXT PRIMARY KEY,
                      token_hash TEXT UNIQUE NOT NULL,
                      scopes TEXT NOT NULL,
                      note TEXT DEFAULT '',
                      expires_at TEXT,
                      created_at TEXT NOT NULL,
                      last_used_at TEXT DEFAULT '',
                      user_id TEXT DEFAULT '')''')

        # 初始数据填充 (仅在表为空时)
        c.execute("SELECT COUNT(*) FROM settings")
        if c.fetchone()[0] == 0:
            initial_settings = [
                ('preset_reminders', "5分钟前;15分钟前;30分钟前;1小时前;2小时前;1天前"),
                ('preset_allday_reminders', "日程发生时;1天前;2天前;7天前"),
                ('default_reminders', "15分钟前"),
                ('default_allday_reminders', "当天上午9点"),
                ('custom_default_reminders', json.dumps({'action': 'AUDIO', 'trigger': {'type': 'td', 'seconds': -1800}, 'description': '半小时前提示音', 'attach': 'default_alarm.wav'}, ensure_ascii=False)),
                ('auto_save_port', "True"),
                ('default_port', "8000"),
                ('default_status', "CONFIRMED"),
                ('default_version', "2.0"),
                ('default_duration', "60"),
                ('default_priority', "5"),
                ('default_transparency', "OPAQUE"),
                ('default_sync_timezone', "True"),
                ('default_repeat', "不重复"),
                ('default_end_cond', "永不结束"),
                ('default_end_count', "5"),
                ('server_protocol', "http_https"),
                ('ssl_enabled', "False"),
                ('ssl_certfile', ""),
                ('ssl_keyfile', ""),
                ('trash_retention_days', "30"),
                ('office_preview_mode', "off"),
                ('onlyoffice_host', ""),
                ('ocr_enabled', "False"),
                ('ffmpeg_path', ""),
                ('ffmpeg_auto_download', "False"),
            ]

            c.executemany("INSERT INTO settings (key, value) VALUES (?, ?)", initial_settings)
            
        self.conn.commit()
            
        self.conn.commit()

    def execute(self, query, params=None):
        """执行 SQL 查询"""
        with self._lock:
            try:
                c = self.conn.cursor()
                if params:
                    c.execute(query, params)
                else:
                    c.execute(query)
                self.conn.commit()
                return c
            except Exception as e:
                self.conn.rollback()
                logger.error(f"数据库操作失败: {str(e)}")
                raise

    def query(self, query, params=None):
        """查询并返回结果"""
        with self._lock:
            c = self.conn.cursor()
            if params:
                c.execute(query, params)
            else:
                c.execute(query)
            return c.fetchall()

    def query_one(self, query, params=None):
        """查询并返回单条结果"""
        with self._lock:
            c = self.conn.cursor()
            if params:
                c.execute(query, params)
            else:
                c.execute(query)
            return c.fetchone()

    def _start_wal_checkpoint(self):
        self._do_wal_checkpoint()  # immediate first checkpoint
        self._schedule_wal_checkpoint()

    def _schedule_wal_checkpoint(self):
        self._checkpoint_timer = threading.Timer(self._checkpoint_interval, self._do_wal_checkpoint)
        self._checkpoint_timer.daemon = True
        self._checkpoint_timer.start()

    def _do_wal_checkpoint(self):
        try:
            with self._lock:
                self.conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except Exception:
            pass
        finally:
            self._schedule_wal_checkpoint()

    def _stop_wal_checkpoint(self):
        if self._checkpoint_timer:
            self._checkpoint_timer.cancel()
            self._checkpoint_timer = None

    def vacuum_full(self) -> int | None:
        """完整 VACUUM 重写数据库，释放所有空闲空间。返回释放的字节数，失败返回 None。

        安全说明：SQLite VACUUM 创建临时文件 → 复制数据 → 原子替换原文件。
        若中途崩溃或断电，原文件不受影响。
        """
        if self._vacuum_in_progress:
            logger.warning("数据库压缩已在运行中，忽略重复请求")
            return None
        self._vacuum_in_progress = True
        try:
            with self._lock:
                c = self.conn.cursor()
                c.execute("PRAGMA page_count")
                old_pages = c.fetchone()[0]
                c.execute("PRAGMA page_size")
                page_size = c.fetchone()[0]
                c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                c.execute("VACUUM")
                c.execute("PRAGMA page_count")
                new_pages = c.fetchone()[0]
            saved = (old_pages - new_pages) * page_size
            logger.info(f"数据库压缩完成: {old_pages} -> {new_pages} 页, 释放 {saved / 1024:.1f} KB")
            return saved
        except Exception as e:
            logger.error(f"数据库压缩失败: {e}")
            return None
        finally:
            self._vacuum_in_progress = False

    def close(self):
        """关闭数据库连接"""
        self._stop_wal_checkpoint()
        if self.conn:
            self.conn.close()
            self.conn = None

    def reopen(self):
        """关闭旧连接并重新打开（用于恢复备份后）"""
        self._stop_wal_checkpoint()
        if self.conn:
            self.conn.close()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.execute("PRAGMA busy_timeout = 5000;")
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA synchronous = NORMAL;")
        self.create_tables()
        self._start_wal_checkpoint()

    @classmethod
    def reset(cls):
        """重置单例（仅用于测试）"""
        with cls._lock:
            if cls._instance:
                cls._instance._stop_wal_checkpoint()
                if cls._instance.conn:
                    cls._instance.conn.close()
            cls._instance = None
