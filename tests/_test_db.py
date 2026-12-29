"""测试用隔离数据库：绝不触碰用户真实的 data/dav_data.db。"""

import os
import tempfile


def init_temp_db(prefix: str = "pdav-test-"):
    from database.db_manager import Database
    Database.reset()
    db_path = os.path.join(tempfile.mkdtemp(prefix=prefix), "test.db")
    Database(db_path=db_path)
    # 清掉可能缓存了旧 Database 连接的设置单例与缓存。
    try:
        from services.settings_service import SettingsService
        SettingsService._instance = None
        SettingsService._cache.clear()
    except Exception:
        pass
    return db_path
