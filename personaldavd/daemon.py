"""personaldavd daemon — FastAPI app factory."""

import os
import sys
import threading
from contextlib import asynccontextmanager
from logging import getLogger

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.routing import APIRoute

from config import SOFTWARE_NAME, SOFTWARE_VERSION, SOFTWARE_DESCRIPTION
from .config import DaemonConfig
from .dav import dav_router
from .api import api_router
from .files import files_router
from .shares import shares_router
from .auth import AuthMiddleware
from .metrics import RequestMetricsMiddleware
from .logging import StructuredLogger
from .mcp import create_mcp_app
from utils.server_registry import server_instance


def _unique_id(route: APIRoute) -> str:
    path = route.path.replace("{", "").replace("}", "").replace("/", "_")
    methods = "_".join(sorted(route.methods - {"HEAD", "OPTIONS"})) if route.methods else "any"
    return f"{path}_{methods}".lower()

logger: StructuredLogger | None = None

# Custom uvicorn log config: propagate uvicorn.access to root logger
# so HTTP access lines are captured by LogBufferHandler, RotatingFileHandler, and GUIHandler.
UVICORN_LOG_CONFIG = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "default": {
            "()": "uvicorn.logging.DefaultFormatter",
            "fmt": "%(levelprefix)s %(message)s",
            "use_colors": None,
        },
        "access": {
            "()": "uvicorn.logging.AccessFormatter",
            "fmt": '%(levelprefix)s %(client_addr)s - "%(request_line)s" %(status_code)s',
            "use_colors": None,
        },
    },
    "handlers": {
        "default": {
            "formatter": "default",
            "class": "logging.StreamHandler",
            "stream": "ext://sys.stderr",
        },
        "access": {
            "formatter": "access",
            "class": "logging.StreamHandler",
            "stream": "ext://sys.stderr",
        },
    },
    "loggers": {
        "uvicorn": {"handlers": ["default"], "level": "INFO"},
        "uvicorn.error": {"level": "INFO"},
        "uvicorn.access": {"handlers": ["access"], "level": "INFO", "propagate": True},
    },
}


def _resolve_db_path(cfg: "DaemonConfig") -> str:
    """--data-dir 未显式指定 --db-path 时，把数据库放到数据目录下。"""
    from .config import DEFAULT_DAEMON_DB
    if cfg.data_dir and cfg.db_path == DEFAULT_DAEMON_DB:
        return os.path.join(cfg.data_dir, "dav_data.db")
    return cfg.db_path


# Ensure database & WebDAV root exist before first request
def _init_environment(cfg: "DaemonConfig"):
    db_path = _resolve_db_path(cfg)
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)

    # 必须先固定数据库路径，再让任何服务/设置访问数据库。
    from database.db_manager import Database
    existing = Database._instance
    if existing is None:
        Database(db_path=db_path)
    elif os.path.abspath(existing.db_path) != os.path.abspath(db_path):
        getLogger("personaldavd").warning(
            "数据库已初始化于 %s，忽略本次指定的 %s", existing.db_path, db_path
        )

    if cfg.data_dir:
        os.makedirs(cfg.data_dir, exist_ok=True)
        from services.settings_service import SettingsService
        SettingsService().set_setting("data_dir", cfg.data_dir)

    # Docker/自动化部署可通过环境变量完成首次初始化；已有密码不会被覆盖。
    from services.settings_service import SettingsService
    from services.auth_service import AuthService
    admin_password = os.environ.get("PDAV_ADMIN_PASSWORD", "")
    if admin_password and not AuthService().is_enabled():
        AuthService().set_password(admin_password)
    # v4.0 多用户：使用同一个环境变量创建首位管理员账户（已有用户时跳过）。
    if admin_password:
        try:
            from services.user_service import UserService
            if not UserService().has_users():
                admin_username = os.environ.get("PDAV_ADMIN_USERNAME", "").strip().lower() or "admin"
                UserService().create_first_admin(admin_username, admin_password, "管理员")
                getLogger("personaldavd").info(f"已根据环境变量创建管理员账户: {admin_username}")
        except Exception as exc:
            getLogger("personaldavd").warning(f"自动创建管理员账户失败: {exc}")
    # 兜底恢复：旧数据挂在已删除/空的 owner_id 上时归还给首位管理员
    try:
        from services.user_service import UserService
        if UserService().has_users():
            UserService().adopt_orphan_data()
    except Exception as exc:
        getLogger("personaldavd").warning(f"接管无归属用户数据失败: {exc}")
    force_password = os.environ.get("PDAV_FORCE_PASSWORD", "").strip()
    if force_password:
        SettingsService().set_setting(
            "force_password",
            "True" if force_password.lower() in {"1", "true", "yes", "on"} else "False",
        )

    if cfg.dav_root:
        os.makedirs(cfg.dav_root, exist_ok=True)
        from services.file_mount_service import FileMountService
        name = os.path.basename(os.path.abspath(cfg.dav_root)) or "DAVStorage"
        try:
            FileMountService().add_mount(name, cfg.dav_root)
        except ValueError:
            pass  # 同名挂载已存在

    # 修复项目搬家后残留的 FTP/SFTP/TFTP 旧路径。
    from utils.path_helper import migrate_legacy_local_paths
    migrate_legacy_local_paths()

    # 同步回收站索引（此时 data_dir 已确定）
    from services.trash_service import TrashService
    TrashService.startup_init()
    from services.plugin_manager import load_enabled_plugins
    load_enabled_plugins()
    try:
        from services.backup_service import BackupService
        BackupService.start_scheduler()
    except Exception:
        pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    global logger
    cfg: DaemonConfig = app.state.config
    logger = StructuredLogger(cfg.log_json)
    _init_environment(cfg)
    logger.info(f"{SOFTWARE_NAME} daemon starting", extra={"version": SOFTWARE_VERSION, "host": cfg.host, "port": cfg.port})
    yield
    try:
        from services.backup_service import BackupService
        BackupService.stop_scheduler()
    except Exception:
        pass
    logger.info(f"{SOFTWARE_NAME} daemon stopped")


def create_app(config: DaemonConfig | None = None) -> FastAPI:
    cfg = config or DaemonConfig()
    app = FastAPI(
        title=SOFTWARE_NAME,
        description=SOFTWARE_DESCRIPTION,
        version=SOFTWARE_VERSION,
        lifespan=lifespan,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        generate_unique_id_function=_unique_id,
        swagger_ui_parameters={"displayRequestDuration": True, "defaultModelsExpandDepth": -1},
    )
    app.state.config = cfg
    app.add_middleware(AuthMiddleware)
    # 放在鉴权外层，401/403 也会计入请求统计。
    app.add_middleware(RequestMetricsMiddleware)

    from starlette.exceptions import HTTPException as StarletteHTTPException
    from services.api_error_i18n import translate_api_detail

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_i18n_handler(request, exc):
        from fastapi.responses import JSONResponse
        detail = translate_api_detail(exc.detail, request.headers.get("accept-language", ""))
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": detail},
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def global_exception_handler(request, exc):
        import traceback
        tb = traceback.format_exc()
        logger = getLogger("personaldavd")
        logger.error("未捕获异常 [%s %s]: %s\n%s", request.method, request.url.path, exc, tb)
        from fastapi.responses import JSONResponse
        return JSONResponse(
            status_code=500,
            content={"detail": f"{type(exc).__name__}: {exc}", "path": request.url.path}
        )

    # REST API 与 MCP 独立于 Web 面板开关；关闭 WebUI 只影响 SPA 静态页面。
    app.include_router(api_router, prefix="/api")
    app.include_router(files_router, prefix="/api")
    app.include_router(shares_router, prefix="/api")

    # 兼容旧版 WebUI/旧标签页：它们会请求根路径 /health。
    @app.get("/health", include_in_schema=False)
    async def legacy_health():
        from .api import health as api_health
        return await api_health()

    app.mount("/mcp", create_mcp_app(), name="mcp")

    if cfg.webui_enabled:
        webui_dist = os.path.join(os.path.dirname(__file__), "..", "webui", "dist")
        if os.path.isdir(webui_dist):
            from fastapi.responses import FileResponse
            assets_dir = os.path.join(webui_dist, "assets")
            if os.path.isdir(assets_dir):
                app.mount("/assets", StaticFiles(directory=assets_dir), name="spa_assets")
            icons_dir = os.path.join(webui_dist, "icons")
            if os.path.isdir(icons_dir):
                app.mount("/icons", StaticFiles(directory=icons_dir), name="spa_icons")

            @app.get("/", include_in_schema=False)
            async def serve_spa():
                return FileResponse(
                    os.path.join(webui_dist, "index.html"),
                    headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
                )

            @app.get("/manifest.json", include_in_schema=False)
            async def serve_manifest():
                return FileResponse(os.path.join(webui_dist, "manifest.json"))

            @app.get("/sw.js", include_in_schema=False)
            async def serve_sw():
                return FileResponse(
                    os.path.join(webui_dist, "sw.js"),
                    headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
                )

    app.include_router(dav_router)
    return app


class DaemonServer:
    """统一 FastAPI 服务器封装，接口与旧 DAVServer 兼容。

    start() / stop() 生命周期管理，内部使用 uvicorn.Server 程序化启停，
    同时提供 REST API、MCP、Web UI SPA 以及传统 DAV 协议。
    支持双端口：HTTP + HTTPS（若启用 SSL）。
    """

    def __init__(self, config: DaemonConfig):
        self.config = config
        self._servers = []
        self.start_time = 0.0
        self._secondary_threads = []

    def start(self):
        import time as _time
        import uvicorn
        import logging as _logging
        server_instance[0] = self
        self.start_time = _time.time()
        self._servers.clear()
        self._secondary_threads.clear()
        self.ssl_port = None
        self.http_port = None
        protocol = getattr(self.config, 'server_protocol', 'http_https')
        can_https = self.config.ssl_enabled and self.config.ssl_keyfile and self.config.ssl_certfile

        if protocol != 'https_only':
            app_http = create_app(self.config)
            uv_config_http = uvicorn.Config(
                app_http,
                host=self.config.host,
                port=self.config.port,
                log_level=self.config.log_level.lower(),
                log_config=UVICORN_LOG_CONFIG,
            )
            server_http = uvicorn.Server(uv_config_http)
            self._servers.append(server_http)
            self.http_port = self.config.port

        # HTTPS — if SSL enabled (port = config.port + 1)
        if protocol != 'http_only' and can_https:
            import os as _os
            if not _os.path.isfile(self.config.ssl_certfile):
                _logging.warning("HTTPS 服务未启动: 证书文件不存在 (%s)", self.config.ssl_certfile)
            elif not _os.path.isfile(self.config.ssl_keyfile):
                _logging.warning("HTTPS 服务未启动: 密钥文件不存在 (%s)", self.config.ssl_keyfile)
            else:
                ssl_port = self.config.port + 1
                app_https = create_app(self.config)
                uv_config_https = uvicorn.Config(
                    app_https,
                    host=self.config.host,
                    port=ssl_port,
                    log_level=self.config.log_level.lower(),
                    ssl_keyfile=self.config.ssl_keyfile,
                    ssl_certfile=self.config.ssl_certfile,
                    log_config=UVICORN_LOG_CONFIG,
                )
                server_https = uvicorn.Server(uv_config_https)
                self._servers.append(server_https)

                def _run_https(srv):
                    try:
                        srv.run()
                    except Exception as exc:
                        _logging.error("HTTPS 服务启动失败 (端口 %s): %s", ssl_port, exc)

                t = threading.Thread(target=_run_https, args=(server_https,), daemon=True)
                t.start()
                self._secondary_threads.append(t)
                self.ssl_port = ssl_port
                _logging.info("HTTPS 服务已启动 (端口 %s)", ssl_port)

        if protocol == 'https_only':
            if can_https:
                _logging.info("仅 HTTPS 模式，HTTP 服务已跳过。请通过 https://127.0.0.1:%s 访问", self.ssl_port or (self.config.port + 1))
            else:
                _logging.warning("HTTPS 仅模式但 SSL 未正确配置，无法启动任何服务")
            if self._servers:
                self._servers[0].run()
        else:
            server_http.run()

    def stop(self):
        for srv in self._servers:
            srv.should_exit = True
        self._servers.clear()
        self._secondary_threads.clear()
        self.ssl_port = None
        if server_instance[0] is self:
            server_instance[0] = None


def run_daemon(config: DaemonConfig | None = None):
    cfg = config or DaemonConfig()
    server = DaemonServer(cfg)
    server.start()
