# PersonalDAV 技术文档

## 技术栈

| 层面 | 技术 | 用途 |
|------|------|------|
| 语言 | Python 3.12+ | 类型注解、dataclass、match 语句 |
| Web UI | Vue 3 + Vite + vue-router (v3.2) | 浏览器管理界面，hash 路由，SPA |
| GUI | tkinter / ttk / tkinterdnd2 | 桌面界面、原生控件、文件拖放 |
| 日历控件 | tkcalendar (Calendar) | 日历月视图、日期选择 |
| 数据库 | SQLite3（内置） | 本地存储，WAL 模式，单文件 |
| 服务器框架 | FastAPI + Uvicorn (v3.0) | 统一 ASGI 运行时，替代 http.server |
| REST API | FastAPI + Pydantic (v3.0) | 联系人/事件 CRUD，自动 OpenAPI 文档 |
| 鉴权 | Starlette BaseHTTPMiddleware (v3.0) | 统一鉴权中间件（Basic + Bearer + IP + 作用域） |
| DAV 协议 | FastAPI/Starlette ASGI 路由 (v3.0) | CardDAV/CalDAV/WebDAV，替代 http.server |
| MCP 服务 | FastMCP + Starlette (v3.0) | 集成到主服务器，挂载 `/mcp/` 路径 |
| iCalendar | vobject / python-dateutil | iCalendar 解析/生成 |
| vCard | vobject + 自研 RobustVCardParser | vCard 解析/生成（含 QP/Base64 回退） |
| 时区 | pytz / tzlocal / Babel | 时区计算、本地化名称 |
| HTTP 客户端 | httpx (v3.0) | RemoteBackend 底层传输 |
| FTP 服务 | pyftpdlib | FTP/FTPS 服务器 (v2.5) |
| SFTP 服务 | paramiko | SFTP 服务器 (v2.5) |
| TFTP 服务 | tftpy | TFTP 服务器 (v2.5) |
| FTP 客户端 | ftplib + paramiko | 远程 FTP/FTPS/SFTP 文件浏览 (v2.5) |
| SMB 客户端 | pysmb | SMB/CIFS 网络共享浏览 (v2.5) |
| WebDAV 客户端 | webdavclient3 | 远程 WebDAV 导入 (v2.5) |
| HTTP 请求 | requests | URL 导入 |
| 国际化 | locale / Babel | 系统语言检测、时区名称本地化 |

> v2.6 变动：移除 `lxml` 依赖，改用标准库 `xml.etree.ElementTree`。`pyftpdlib`、`paramiko`、`pysmb` 改为惰性导入（首次使用时才加载），未安装时功能不可用但程序不崩溃。

> v3.0 变动：引入 FastAPI + Uvicorn 作为统一 ASGI 运行时，替代 Python 内置 `http.server`。新增 `personaldavd/` 包支持无界面守护进程模式，新增 `services/backend.py` Backend 抽象层支持本地/远程切换。

> v3.1 变动：新增 `services/embeddings.py` Embedding 抽象层 + `mcp_tools/analysis_tools.py` 冲突检测工具。ONNX Runtime 和 tokenizers 作为可选依赖，不安装时自动降级为关键词搜索。设置页新增「搜索」标签页，支持 provider 切换、ONNX 模型下载、API 配置。

> v3.2 变动：新增 `webui/` Vue 3 + Vite SPA 前端项目，FastAPI 挂载 SPA 构建产物。新增 `personaldavd/files.py` 文件管理 REST API。新增 `services/file_mount_service.py` 多挂载点管理（替代单 dav_root）。新增 `ui/tabs/files_tab.py` 桌面文件管理标签页。统一日志系统添加 `LogBufferHandler` 支持 WebUI 实时日志查看。GUI 模式统一使用 FastAPI 替代 `http.server`。

> v3.3 变动：WebUI 全端企业级交互升级（Toast/Modal/骨架屏/FLIP/Skeleton/EmptyState/Micro-interactions/圆环图/右滑操作）。新增 `utils/cert_helper.py`（SSL 一键证书生成）。新增 `webui/src/components/Toast.vue` / `ModalConfirm.vue` / `EmptyState.vue` / `SkeletonCard.vue`。`personaldavd/daemon.py` 支持双端口 HTTPS+HTTP。FTP 配置从服务器页迁移至设置页并使用 SettingDef。asyncio 日志噪音两处抑制。

> v3.5 变动：新增 Dockerfile、docker-compose.yml 与容器入口脚本，支持非 root、数据卷持久化、首次启动密码初始化和健康检查；新增 ASGI 请求指标中间件与系统指标服务，概览页展示 CPU、内存、活跃会话、网络速率和请求统计；新增可选 RapidOCR 名片识别，识别结果仅用于预填联系人表单；新增日程空闲时段推荐接口和新建日程页推荐按钮，并展开 RRULE/EXDATE 与跨天事件。文件管理新增视频在线播放（原生 Range 流 + ffmpeg HLS 转码缓存）、ffmpeg 环境助手（自动检测系统路径、可配置自定义路径、缺失时按需自动下载并给出安装指引）、远程连接统一浏览、文本编辑器多标签/查找替换/行号/编码选择；依赖改为 `uv.lock` + 锁定 requirements，Docker 镜像加入可选 ffmpeg 并在标签发布时构建 GHCR 多架构镜像。v3.5 计划项与后续打磨项均已完成。

> v3.4 变动：新增 `services/api_scopes.py` 统一令牌作用域与路由权限映射，API 令牌不再能越权访问设置/令牌/回收站；设置接口对密码哈希、密钥等敏感项脱敏。新增 `services/stats_service.py`（多挂载 + 回收站统计 + 较昨日趋势）。无头模式 `--db-path` / `--data-dir` / `--dav-root` 真正生效，回收站与日历附件跟随 `data_dir`。MCP `server_start/server_status` 改用统一 `DaemonServer` 并返回真实端口。修复新库 FTS5 建表顺序与事件搜索列不匹配。WebUI 增加联系人分组筛选、日历分类筛选、提醒预设与默认提醒、重复日程例外日期；Apple 配置增加扫码安装与安装引导，并使用真实协议/端口；回收站支持自定义保留天数。WebUI 文件管理增加文本高亮编辑、zip/tar/7z/rar 压缩包浏览（AES zip 使用 pyzipper，密码缓存在 sessionStorage）、联系人/日程卡片编辑；挂载点支持空间上限，概览圆环区分数据/其他/剩余空间，中心显示 PersonalDAV 数据占用率。日历增加回到今天和日期头 NaN 修复，CI 拆分为测试、手动验收包与标签发布三段。

> v4.0 变动：新增 `plugins/` 目录与 `services/plugin_manager.py` 插件管理器，支持清单扫描、按 `enabled_plugins` 按需加载、EventBus 事件订阅/发布、卸载清理和热重载；`utils/event_bus.py` 增加 `unsubscribe`。新增 `services/vfs/` 统一文件抽象层（Local + Remote Provider、前缀注册、路径越界检查），文件列表和读取/下载/媒体路径改走 VFS。新增多用户账户、RBAC 角色、请求级 `owner_id` 数据隔离和每用户文件目录/配额；旧数据库首次升级自动迁移联系人/事件表，旧数据归入首位管理员。新增 WebUI 用户管理页、远程连接按用户隔离、TOTP 双重验证与恢复码、文件历史版本，以及公开下载链接和免登录上传请求。插件默认不启用，单个插件失败不影响启动。正式 EXE 使用可执行文件同目录的 `plugins/`，源码运行使用项目根目录 `plugins/`，也可用 `PERSONALDAV_PLUGINS_DIR` 覆盖。插件管理提供设置页（桌面端与 WebUI）以及 `GET/POST /api/plugins*` 与 MCP 插件工具。桌面端启动时把默认用户上下文绑定到首位管理员（并让首位管理员沿用旧的多挂载文件目录），保证桌面端与网页端数据一致；网页端新增首次创建管理员引导，Docker/无头模式通过 `PDAV_ADMIN_PASSWORD` / `PDAV_ADMIN_USERNAME` 自动创建管理员；管理员可重置用户 MFA 与通行密钥，用户可自行修改密码。附件按用户目录隔离并计入配额，文件历史版本增加 `file_version_total_mb` 总容量上限；TOTP 密钥与分享令牌使用 `utils/crypto.py` 加密存储；目录分享 ZIP 改为临时文件流式响应；文件上传、新建目录、重命名统一走 VFS 写入接口。新增 `services/backup_service.py` 自动加密备份（数据库 + 设置 + 日历附件，可密码加密、保留数量、指纹跳过未变化数据、可选 WebDAV 上传和定时调度）以及 `/api/backup/status|run` 与 MCP 备份工具；内置 `plugins/mqtt_notifier`（可选 paho-mqtt）与 `plugins/s3_storage`（可选 boto3，只读挂载 `/@s3`）示例插件；WebUI 增加 `webui/src/i18n.js` 中英文切换（侧边栏、登录页、设置导航）。

---

## 多用户与 RBAC（v4.0）

- 用户表 `users`：`id / username / display_name / password_hash / role / is_active / quota_mb`；密码使用与主密码相同的 PBKDF2-SHA256（salt$hash）
- 角色：`admin` 拥有全部作用域，`editor` 拥有联系人和日程 CRUD、文件写、DAV 写、回收站和统计，`viewer` 仅只读；新增管理作用域 `users:manage`
- `contacts` / `events` 增加 `owner_id`，唯一约束从 `uid` 改为 `UNIQUE(owner_id, uid)`；升级时自动重建表并重建 FTS 索引
- 请求级隔离使用 `services/user_context.py` 的 ContextVar：认证中间件在请求开始时绑定 `user_id`，仓储层 `BaseRepository` 自动追加 `owner_id=?` 条件；单用户模式不设置上下文，保持原有行为
- 多用户模式启用条件：存在用户或设置 `multi_user_enabled=True`。首次创建管理员时把 `owner_id=''` 的旧联系人/事件和旧 API 令牌归入该管理员，并开启多用户模式
- 登录：`POST /api/auth/token` 支持 `username + password`；`username` 留空时兼容旧客户端（全局主密码映射到首位管理员）。多用户模式下的登录令牌是绑定用户的 API 令牌，后续请求按用户角色作用域校验
- API 令牌新增 `user_id`，列表/创建/删除在用户之间隔离；Basic Auth 从 `用户名:密码` 解析并绑定用户，同时按角色作用域拦截 DAV 写操作
- 用户文件空间：多用户模式下 `FileMountService.resolve()` / `get_root_entries()` 自动映射到 `data/users/<user_id>/files/`，上传/保存/解压前检查 `quota_mb`，超限返回 413；单用户模式仍使用原来的挂载点
- 回收站条目记录 `owner_id`，列表/还原/永久删除/清空只处理当前用户可见条目；概览统计缓存按用户隔离，趋势查询按 `owner_id` 过滤
- 管理接口：`GET/POST /api/users`、`PUT/DELETE /api/users/{user_id}`（需 `users:manage`）；MCP 提供 `user_list / user_create / user_update / user_delete`
- 远程连接（`/@remote`）按 `owner_id` 过滤：`remote_connections` 新增 `owner_id`，`RemoteBrowseService.connections()` 只返回当前用户的连接；SMB 内存挂载也记录 `owner_id`；首位管理员接管旧连接
- WebUI 新增 `/users` 管理员页面，支持创建、编辑、停用、删除用户以及角色/配额设置；导航仅对管理员（或单用户模式）显示；侧边栏通过 `GET /api/auth/me` 同步当前用户名与角色并显示在底部
- 桌面端多用户入口：菜单栏“用户 → 用户管理…”（`ui/dialogs/user_manager_dialog.py`，支持新建/编辑/重置密码/启用停用/删除/配额），设置对话框“安全设置 → 用户账户”页也有“打开用户管理”按钮；首次启动或升级后检测到没有用户时，`DAVServerApp._ensure_admin_account()` 弹出 `ui/dialogs/admin_setup_dialog.py` 引导创建首位管理员（跳过会设置 `admin_setup_skipped=True`，仍可从菜单创建）

## 双重验证、文件历史与分享（v4.0）

- **TOTP 双重验证**：`services/totp.py` 实现 RFC 6238（无额外依赖），`users` 表新增 `totp_secret / totp_enabled / recovery_codes`（其中 `totp_secret` 使用 `utils/crypto.py` 加密存储）；`/api/auth/mfa/status|setup|enable|disable` 需要 `mfa:manage`；`setup` 额外返回 `qr_data_url`（SVG 二维码 data URL，由 `services/totp.py:qr_data_url` 生成），WebUI 直接显示供验证器扫码；登录请求增加 `totp_code`，开启后必须提供验证码或一次性恢复码。WebUI `/security` 页面提供二维码/密钥生成、验证码确认、恢复码一次性展示和密码确认关闭
- **WebAuthn 通行密钥**：`services/webauthn.py` 精简实现 ES256(P-256) attestation=none 注册和登录断言（依赖 cryptography，内置 CBOR 解码），`webauthn_credentials` 表保存 credential_id / 公钥 / 签名计数器 / 传输方式。管理接口 `GET/DELETE /api/auth/webauthn/credentials`、`POST /api/auth/webauthn/register/options|verify` 需要 `mfa:manage`；公开登录接口 `POST /api/auth/webauthn/login/options|verify` 在认证中间件中放行，由随机令牌自行鉴权。WebUI `/security` 页面可添加/删除通行密钥，登录页在填写用户名后可使用通行密钥登录
- **文件历史版本**：`file_versions` 表保存元数据，内容存放在 `resolve_data_path("file_versions")/<owner>/<path-hash>/`；`FileVersionService.snapshot()` 在文本保存、上传覆盖、VFS 写入前备份，按 `file_version_limit`（默认 20）自动清理旧版本，并按 `file_version_total_mb`（默认 1024 MB）限制每个用户的历史版本总占用，超出时从最旧版本开始清理。接口：`GET /api/files/versions?path=`、`GET /api/files/versions/{id}/download`、`POST /api/files/versions/{id}/restore`、`DELETE /api/files/versions/{id}`；版本按 `owner_id` 隔离
- **公开分享/上传**：`share_links` 表保存加密后的 `token / token_hash / owner_id / kind / target_path / password_hash / expires_at / max_uses / use_count`；管理接口 `/api/shares` 需要 `shares:manage`。公开路由 `/api/public/share/{token}` 支持文件下载或目录 ZIP，`/api/public/upload/{token}` 返回 HTML 上传页并接受 multipart 上传；公开路由在认证中间件中按令牌自行鉴权，不要求登录，仍受 IP 和频率限制。上传写入必须在链接所有者的用户目录内并检查配额
- **文件管理页入口**：`webui/src/views/Files.vue` 增加文件右键“历史版本/分享”、工具栏“分享”管理弹窗，以及版本下载/还原/删除和分享链接复制/撤销

## 桌面端启动流程（v4.0）

- GUI 模式先在主线程创建 `TkinterDnD.Tk()` 并立即显示 `ui/splash.py:SplashScreen`（Canvas 绘制，约 0.5 秒内可见，带平滑进度条和流动高光）
- 数据库初始化、设置读取、数据迁移（`main.py:_prepare_gui_backend`）在后台线程 `pdav-startup` 执行，通过 `queue.Queue` 向主线程汇报 `(进度, 状态文字)`
- 初始化完成后在主线程构建 `DAVServerApp`，调用 `center_window`、`deiconify` 后关闭启动画面；`_deferred_startup` 由 `after(50, ...)` 触发，避免在窗口隐藏时弹出首次设置向导
- 性能处理：`_migrate_inline_attachments` 完成后写入 `inline_attachments_migrated=True` 设置，后续启动不再全表 `LIKE '%ATTACH%'` 扫描；`BaseService.get_all_raw_items()` 一次读取 `(uid, raw)`，日历页面不再逐条 `get_by_uid`；`StatusBarManager.refresh` 检测到非主线程调用时通过 `root.after(0, ...)` 回到主线程更新
- `ContactsTab` / `CalendarTab` 的首次刷新延迟到 `after(150, ...)`，主窗口先显示再加载大列表

## VFS 统一文件抽象层（v4.0）

`services/vfs/` 把本地挂载点与远程连接抽象成统一接口：

```text
services/vfs/
├── base.py      # VFSProvider 抽象类、VFSStat、异常类型、路径标准化
├── local.py     # LocalVFSProvider（复用 FileMountService）
├── remote.py    # RemoteVFSProvider（只读，复用 RemoteBrowseService）
├── manager.py   # VFSManager：前缀注册、根目录合并、统一调用
└── __init__.py
```

- 本地路径：`/...`；远程路径：`/@remote/<连接 key>/<路径>`
- `VFSManager.list()` 的根目录同时合并本地挂载项和远程连接项；`/api/files` 的列表、文本/图片/媒体读取，以及上传、新建目录、重命名统一经 VFS，远程 Provider 写入会被拒绝
- `VFSProvider` 需要实现 `list(path)`、`stat(path)`、`materialize(path)`；可选覆盖 `read_bytes`、`write_bytes`、`mkdir`、`delete`、`rename`
- Provider 接收完整虚拟路径（包括注册前缀），路径统一经过 `normalize_vfs_path()`，拒绝 `..` 越界
- `RemoteVFSProvider` 的 `read_only=True`，写入抛出 `VFSReadOnly`；插件可通过 `ctx.vfs.register_provider(prefix, provider)` 注册云盘 Provider
- 资源和错误类型：`VFSNotFound`（404）、`VFSAccessDenied` / `VFSReadOnly`（403）、`VFSProviderError`（502），由 `personaldavd/files.py` 统一映射

## 自动加密备份（v4.0）

（实现见下节，路由与设置项已接入 WebUI/桌面端/MCP）

`services/backup_service.py` 提供定时与手动备份：

- 备份内容：使用 SQLite 在线备份 API 复制数据库（去掉 `backup_last_*` 元数据），附带 `settings.json`、`backup_info.txt` 与 `calendar_attachments/`。
- 加密：设置 `backup_password` 时使用 PBKDF2-SHA256（20 万次）派生密钥并用 Fernet 加密，文件格式为 `PDAVENC1` + 16 字节盐 + 令牌，扩展名 `.zip.enc`；未设置密码时输出 `.zip`。
- 指纹跳过：对数据库业务数据和附件计算 SHA-256 指纹，定时备份发现数据未变化时跳过（手动备份始终生成）。
- 保留策略：`backup_keep_count` 默认 5，保留最新的若干份；`backup_dir` 留空时使用 `data_dir/backups`。
- 远程上传：`backup_remote_type` 选择 `webdav` / `ftp` / `sftp` / `s3`（留空且配置了 `backup_webdav_url` 时兼容旧版 WebDAV）。WebDAV 使用 PUT（`backup_webdav_url` / `backup_webdav_username` / `backup_webdav_password`）；FTP/FTPS 使用 `backup_ftp_host / backup_ftp_port / backup_ftp_username / backup_ftp_password / backup_ftp_path / backup_ftp_tls`；SFTP 使用 `backup_sftp_host / backup_sftp_port / backup_sftp_username / backup_sftp_password / backup_sftp_path`；S3 复用 `s3_endpoint / s3_region / s3_access_key / s3_secret_key / s3_bucket` 并以 `backup_s3_prefix` 作为目录前缀（需要可选依赖 boto3）。
- 调度：`daemon.py` 生命周期和桌面端启动时调用 `BackupService.start_scheduler()`，每 60 秒检查一次是否到期；退出时停止线程。
- 接口：`GET /api/backup/status`（`settings:read`）、`POST /api/backup/run`（`settings:write`）、`POST /api/backup/restore`（`settings:write`，仅允许还原备份目录内文件）；MCP `backup_status` / `backup_run` / `backup_restore`。
- 还原：`BackupService.restore(file, password)` 支持加密备份（未填写密码时使用设置中的 `backup_password`），校验压缩包路径安全后恢复数据库（关闭连接→复制→重新打开，并清理设置缓存）和 `calendar_attachments`，WebUI 备份列表中每个备份提供“还原”按钮并带二次确认。
- 设置页：WebUI「设置 → 备份」支持启用、间隔、保留数量、目录、密码、WebDAV 配置、立即备份和查看最近备份；桌面端设置“基本设置”也包含对应字段。

## 内置插件与界面语言（v4.0）

- `plugins/mqtt_notifier`：可选依赖 `paho-mqtt`（`pip install -e ".[mqtt]"`），监听 `EVENT_CONTACTS_CHANGED / EVENT_EVENTS_CHANGED / EVENT_SETTINGS_CHANGED`，把事件以 JSON 发布到 `mqtt_topic`（默认 `personaldav/events`）；配置键 `mqtt_broker / mqtt_port / mqtt_username / mqtt_password / mqtt_tls`，未配置或缺少依赖时仅记录警告不阻塞启动。
- `plugins/s3_storage`：可选依赖 `boto3`（`pip install -e ".[cloud]"`），实现只读 `S3Provider`（`/@s3` 前缀），支持 `list / stat / materialize / read_bytes`；`VFSManager` 根目录会为插件 Provider 显示入口并支持 `unregister_provider()`。配置键 `s3_endpoint / s3_region / s3_access_key / s3_secret_key / s3_bucket / s3_prefix`。
- `plugins/onedrive_storage`：基于 Microsoft Graph API 的只读 `OneDriveProvider`（`/@onedrive`），使用 `onedrive_client_id / onedrive_client_secret / onedrive_refresh_token / onedrive_tenant_id` 通过 refresh_token 自动获取并续期 access_token；支持 `list / stat / materialize / read_bytes`，缺少配置时只提示不阻塞启动。
- `plugins/gdrive_storage`：基于 Google Drive API v3 的只读 `GoogleDriveProvider`（`/@gdrive`），使用 `gdrive_client_id / gdrive_client_secret / gdrive_refresh_token` 换取 access_token，按名称递归解析路径并缓存文件 ID；支持 `list / stat / materialize / read_bytes`。
- `VFSManager` 根目录会为所有插件注册的前缀显示只读入口；云存储插件写入会自动被 `read_only=True` 拒绝。
- `webui/src/i18n.js`：默认中文，`pdav-locale` 保存在 localStorage；设置 → 视觉主题可切换简体中文 / English，`main.js` 注册 `$t()` 全局方法；已翻译侧边栏、角色、页面标题（路由 `titleKey`）、登录页、首次创建管理员引导、设置导航、概览页、用户管理页、账号安全页、联系人页、日历月视图、日程视图、日程编辑表单主体、日程详情弹窗，以及文件管理页的工具栏、新建目录/重命名/预览方式/历史版本/分享弹窗、列表、预览页脚和回收站，文本编辑器工具栏/查找替换/定位行/菜单标题/菜单项/语言，音频播放器、压缩包预览、Flash 提示和联系人/日程卡片预览（`$tr()` 通过中文→英文映射翻译未抽 key 的菜单项和语言名）；设置页的服务器、Apple 配置（含安装信任步骤）、提醒、挂载、MCP/令牌、插件、备份（含 WebDAV/FTP/SFTP/S3 远程目标字段）、媒体工具、审计/系统日志和主题等主要区块；通用选项的动态配置项名称、下拉选项、API 权限标签、MCP 安全模式和提醒预设选项通过 `$tr()` 翻译；`showToast / showConfirm / showPrompt` 通过 `translateText()` 翻译常见按钮、状态和提示文本。WebUI 请求会带 `Accept-Language`（en / zh-CN），FastAPI 的 `StarletteHTTPException` 处理器调用 `services/api_error_i18n.py:translate_api_detail` 把已知中文 detail 翻成英文；未收录的错误原样返回（前端 `translateText` 兜底）。编辑器菜单、语言列表、通用配置项/下拉选项、API 权限标签和 MCP 安全模式已改为 `ui.*` key（按英文文本生成 slug，重复项追加 `#N`）；`Settings.vue` 的提醒预设显示改用 `reminderOptionKeys` 映射，同时保留原始中文值用于存储。路由 `meta` 只保留 `titleKey`。登录、联系人编辑、账号安全、用户管理、联系人列表、日历/日程提示以及 `api.js` 的错误消息已改为 `msg.*` key；`api.js` 通过 `t()` 带 `{status}` / `{n}` / `{username}` 变量格式化。`Files.vue`、`Settings.vue`、`CalendarEventEdit.vue` 中的静态提示、错误和管理页颜色/分区标签也改为 `msg.*` key（脚本内通过 `import { t as tr }` 调用）；动态提示已迁移为 `tr(key, { ... })` 变量模板（中文语言文件中同步改为 `{name}/{n}/{error}` 等占位符）。组件 props 默认值、浏览器提醒、hash/webauthn 错误、附件默认名和基础确认/取消按钮也统一走 `t()`；剩下的中文仅为重复规则/提醒预设等存储值、农历日期表和注释。语言资源独立存放在 `webui/src/locales/zh.json` 与 `en.json`；`t(key)` 按「目标语言 → 回退语言 → 原始 key」查找，缺省回退语言为 `en`，开发者模式（`Ctrl+Alt+Shift+D`，状态写入 `pdav-dev-mode`）可在设置 → 视觉主题中把缺失 key 的兜底方式切换为英文 / 简体中文 / 原始 key（`pdav-i18n-fallback`）。模板中的静态文字已全部改为 `$t(key)`，剩余中文仅为重复规则等后端存储值和代码注释。

## 插件系统（v4.0）

插件放在项目根目录（打包版为 EXE 同目录）的 `plugins/` 下，每个插件一个子目录：

```text
plugins/my_plugin/
├── plugin.json
└── main.py
```

`plugin.json` 至少包含 `id`、`name`；入口字段 `entry`（兼容别名 `main`）可省略，默认是插件目录下的 `main.py`，也允许用 `/` 指向子目录（如 `src/plugin/main.py`），但不能越出插件目录。清单还可设置 `enabled_by_default`。管理器只加载：

1. `enabled_plugins` 设置中的插件 ID（JSON 数组或逗号分隔字符串）；
2. 清单中 `enabled_by_default: true` 的插件。

入口支持 `on_load(ctx)`、`register(ctx)` 或 `setup(ctx)`，并可导出 `on_unload()`。`ctx` 提供 `on(event_type, callback)`、`emit()`、`get_setting()`、`plugin_dir`、`data_dir` 和 `log()`。`ctx.on()` 返回取消订阅函数；插件卸载时管理器也会自动取消它注册的全部监听，并清理模块缓存以支持热重载。

插件管理器在 GUI 主窗口启动前和 headless daemon 初始化时调用 `load_enabled_plugins()`。插件代码属于本地受信任代码；清单入口路径会被限制在插件目录内，加载失败不会中断主程序启动。

## 启动流程

### GUI 模式（`python main.py`）

程序启动过程（从双击到窗口出现）按顺序执行：

```
main()
  ├── argparse 解析命令行参数（--port / --db-path / --log-level）
  ├── logging.basicConfig 初始化日志系统
  ├── Database(db_path=...)  [仅当 --db-path 或 --data-dir 指定时]
  │     ├── WAL mode + _start_wal_checkpoint() (PASSIVE, 每60s)
  │     └── _vacuum_if_needed() 空闲页 > 50% 自动 VACUUM
  ├── _migrate_old_files() 旧版本文件迁移
  ├── TkinterDnD.Tk() 创建主窗口
  └── DAVServerApp(root)
        ├── SettingsService() 加载设置
        ├── ContactService() 联系人服务单例
        ├── EventService() 事件服务单例
        ├── LoggingManager.setup() 日志文件配置
        ├── create_widgets() 构建 UI（标签页 / 状态栏 / 菜单）
        ├── DragDropHandler.setup() 拖拽绑定
        ├── EventBus 订阅
        ├── TrayManager.start() [pystray 可用时]
        └── root.after_idle(_deferred_startup)
              ├── _show_setup_wizard() [首次启动时弹出]
              ├── _sync_mcp_server() [后台线程，不阻塞]
              ├── 自动启动 DAV 服务器 [按设置]
              ├── 自动检查更新 [后台线程]
              ├── SSL 证书自动续期
              └── _start_periodic_sync() [Nextcloud 同步]

root.mainloop()
```

### 无界面守护进程模式（`main.py --headless` / `python -m personaldavd`）

```main.py --headless``` 和 ```python -m personaldavd``` 路径相同，最终都进入 daemon 生命周期：

```
main.py --headless
  ├── argparse 解析命令行参数（GUI + headless 专有参数）
  ├── DaemonConfig() ← 合并 CLI 参数覆盖默认值
  └── run_daemon(config)  ← 以下与 personaldavd.__main__ 完全一致
        ├── create_app(config)
        │     ├── FastAPI(title=SOFTWARE_NAME, ...)
        │     ├── app.add_middleware(AuthMiddleware)   # 统一鉴权
        │     ├── app.include_router(api_router, prefix="/api")
        │     ├── app.include_router(dav_router)        # DAV + 附件
        │     └── app.mount("/mcp", create_mcp_app())   # MCP SSE
        ├── lifespan → _init_environment()
        │     ├── Database(db_path=...)          # 必须先固定数据库
        │     ├── SettingsService(data_dir=...)  # 附件/回收站/日志跟随
        │     ├── FileMountService.add_mount(dav_root)
        │     └── TrashService.startup_init()
        ├── lifespan 开始
        └── uvicorn.run(app, host, port)
              └── 同步 I/O 循环，阻塞至 Ctrl+C / SIGTERM
```

推荐使用 `main.py --headless` 而非 `python -m personaldavd`，因为前者使用同一个入口文件（打包 exe 后也适用），参数集也更完整。

### 设计要点

- **窗口优先**：`create_widgets()` 在 `__init__` 中尽早调用，确保主窗口在 `_deferred_startup` 执行前已经显示
- **`after_idle` 延迟初始化**：DAV 服务器、MCP 服务、更新检查等耗时操作放在主循环启动后的空闲时刻执行，不阻塞窗口渲染
- **惰性服务（v2.7）**：`MCPServer` 对象在控制面板开启 MCP 功能前不创建；`mcp_tools/_state.py` 中 `ContactService`、`EventService`、`FTPService` 通过惰性 getter 在首次调用时实例化
- **重型导入按需加载**：`Database`、`SettingsDialog`、`TrayManager` 等模块从文件顶部移到使用处导入，减少模块级的传递性导入开销
- **后台线程**：MCP 工具注册 + uvicorn 启动、更新检查、证书续期、定时同步均在后台线程执行，主线程只处理 GUI 事件

---

## v3.4 — 搜索、回收站、应用专用密码、WebUI 功能补齐与无头模式修复

### 功能实现索引

| 功能 | 主要文件 | 说明 |
|------|----------|------|
| 全局搜索 | `database/db_manager.py`、`database/repositories/*` | SQLite FTS5，`contacts_fts` / `events_fts` 由触发器同步；`groups` 列迁移必须早于 FTS 建表 |
| 事件搜索 | `database/repositories/event_repository.py` | `SEARCH_COLUMNS = ['summary', 'ical']`，与 `events_fts` 索引列一致 |
| 文件回收站 | `services/trash_service.py`、`personaldavd/api.py` | manifest 记录原路径/大小/删除时间；`resolve_data_path("trash")` 跟随数据目录 |
| 回收站 UI | `webui/src/views/Files.vue`、`ui/tabs/files_tab.py` | 列表、还原、永久删除、清空、保留天数 |
| 应用专用密码 | `services/api_token_service.py`、`services/api_scopes.py` | 作用域 + 有效期 + 备注；令牌只保存 SHA256 哈希；桌面端支持双击/按钮编辑权限、备注、有效期和删除 |
| SSL 证书路径 | `utils/cert_helper.py`、`ui/dialogs/settings_dialog.py`、`ui/app.py` | `normalize_cert_path()` 转绝对路径；保存时校验证书/密钥；先关设置窗口再执行保存回调，避免确认框被 grab 挡住 |
| Web 高级筛选 | `webui/src/views/ContactsList.vue`、`Calendar.vue`、`personaldavd/api.py` | 联系人按分组精确筛选（分号边界，避免 Work 命中 Workshop）；日程按分类筛选 |
| 提醒预设与默认提醒 | `webui/src/views/Settings.vue`、`CalendarEventEdit.vue` | 维护常规/全天预设与默认勾选；新建日程自动应用默认提醒，编辑页可从预设快速添加 |
| Apple 扫码安装 | `personaldavd/api.py`、`personaldavd/auth.py` | `/api/apple/qr` 生成二维码；短时签名 URL 允许手机直接下载，不暴露 Bearer 令牌；使用请求实际协议/端口 |
| 重复日程例外日期 | `personaldavd/models.py`、`personaldavd/api.py`、`CalendarEventEdit.vue` | `EXDATE` 解析与生成；全天/定时事件分别匹配日期值 |
| 作用域鉴权 | `personaldavd/auth.py` | 中间件写入 `AuthContext`；API 令牌按 `required_scope()` 校验；未分类 API 默认要求 `tokens:manage` |
| MCP 端点隔离 | `services/api_scopes.py`、`personaldavd/auth.py` | `is_mcp_path()` 拦截普通 API 令牌；`/mcp/*` 只接受 MCP 主令牌或密码登录 |
| 敏感设置脱敏 | `personaldavd/api.py`、`services/api_scopes.py` | 密码/密钥/盐等返回 `********`；`PROTECTED_SETTING_KEYS` 禁止通用接口写入 |
| Apple 配置 | `personaldavd/api.py` | 生成 `.mobileconfig`，根据协议与 SSL 设置选择 http/https |
| Office 预览 | `personaldavd/files.py`、`webui/src/views/Files.vue` | 支持 LibreOffice / ONLYOFFICE / Microsoft Office Online |
| 多挂载统计 | `services/stats_service.py` | 遍历所有挂载点 + 回收站；趋势按今天/昨天新增数量计算；磁盘容量按挂载点上限或真实卷容量计算 |
| 健康面板资源 | `services/system_metrics.py`、`personaldavd/metrics.py` | ASGI 中间件统计请求量/失败数/延迟/最近 5 分钟活跃客户端；psutil 采集 CPU、内存和网络速率 |
| 名片 OCR | `services/ocr_service.py`、`personaldavd/api.py`、`ContactsList.vue`、`ui/tabs/contacts_tab.py`、`ui/dialogs/contact_dialog.py` | 源码可选 `.[ocr]` 安装 RapidOCR；正式 EXE 与 GHCR 镜像已内置；网页通过 `POST /api/contacts/ocr`，桌面端直接调用同一个服务；识别结果只预填新建联系人表单，确认后才保存 |
| 姓名拼音转换 | `utils/pinyin_helper.py`、`ui/dialogs/contact_dialog.py` | 使用 `pypinyin` 将中文姓名转换为 `X-PHONETIC-FIRST-NAME` / `X-PHONETIC-LAST-NAME`；支持常见复姓和西文姓名，转换后仍可手动修改 |
| 按钮反馈 | `ui/dialogs/contact_dialog.py`、`ui/dialogs/event_dialog.py`、`ui/tabs/trash_tab.py`、`ui/tabs/files_tab.py`、`ui/dialogs/settings_reminders.py` | “原始数据”在新建联系人时预览当前表单；无选中项/未进入挂载点时统一提示，不再静默无反应 |
| 空闲时间推荐 | `services/scheduling_service.py`、`CalendarEventEdit.vue` | 按工作日 9:00–18:00 扫描窗口内事件，展开 RRULE/RDATE、应用 EXDATE，并处理跨天/全天事件；仅建议，不自动创建 |
| 概览圆环口径 | `webui/src/views/Dashboard.vue` | 圆环中心显示 PersonalDAV 数据 / 总容量；灰色弧表示同卷其他占用，浅色弧表示剩余空间，三者分开显示避免磁盘快满时误判为数据占满 |
| 挂载空间上限 | `services/file_mount_service.py`、`StatsService` | 挂载点可设置 `quota_mb`；概览圆环分主题色（数据）、灰色（卷上其他占用）、浅色（剩余），超过上限时显示提示 |
| 文本预览编辑 | `personaldavd/files.py`、`Files.vue`、`utils/hash.js` | `/api/files/text` 读取/保存；UTF-8/GB18030 等编码识别；前端有编辑/搜索/视图/编码/语言/工具菜单，支持多标签、普通/正则查找替换、大小写/全字、定位行、行操作、注释、语法语言切换、撤销/恢复、代码折叠、Markdown 大纲、函数列表和 MD5/SHA 摘要；保存时自动保留原文件 CRLF/LF/CR 换行格式；无法用目标编码表示的字符会返回 400 而不是破坏文件 |
| 音频播放器 | `Files.vue`、`services/media_service.py` | 自定义深色播放界面，当前目录播放列表、随机/列表循环/单曲循环、进度与音量；原生格式直接播放，AC3/DTS 等走 HLS 转码 |
| 压缩包预览 | `personaldavd/files.py`、`Files.vue` | zip/tar/7z 直接浏览；rar 依赖 rarfile（单文件提取需 unrar）；加密结构/内容分步提示密码，密码缓存在 sessionStorage |
| 联系人/日程文件卡片 | `personaldavd/files.py`、`Files.vue` | `.vcf`/`.ics` 解析为卡片并支持结构化保存，也保留原始文本编辑入口 |
| 视频在线播放 | `services/media_service.py`、`personaldavd/files.py`、`Files.vue` | `/api/files/media` 支持 Range 206；不兼容格式异步生成 HLS 缓存，播放列表按 4 秒切片，hls.js 动态加载 |
| Flash/SWF 互动入口 | `Files.vue`、`services/media_service.py` | SWF 提供 `object` 互动模式和带令牌的原始地址新窗口入口，供 Flash 插件/Ruffle 运行；HLS 仅输出画面，不能保留 Flash 游戏操作 |
| 图片/PDF 流式预览 | `webui/src/views/Files.vue`、`personaldavd/files.py` | 图片和 PDF 使用带令牌的预览地址直接加载，避免大文件 Blob 内存翻倍；ICO/AVIF 原生显示，TIFF/TGA 转 PNG |
| 文件响应头编码 | `utils/http_helpers.py`、`personaldavd/files.py`、`personaldavd/dav.py` | 中文文件名使用 RFC 5987 的 `filename*=UTF-8''...`，避免 latin-1 响应头异常导致 Failed to fetch / 500 |
| ffmpeg 环境助手 | `services/ffmpeg_manager.py`、`Settings.vue`、`settings_dialog.py` | 优先使用 `ffmpeg_path`，其次系统 PATH；支持 Windows/Linux 下载安装到 `data/tools/ffmpeg`，前端显示检测状态、路径、下载进度和平台安装指引；`ffmpeg_auto_download=True` 时缺失才后台下载 |
| 统一远程浏览 | `services/remote_browse_service.py`、`personaldavd/files.py` | 保存的 FTP/FTPS/SFTP/WebDAV 连接与 SMB 共享映射到 `/@remote/*`；远程文件按需缓存后复用文本/卡片/媒体预览，网页端只读 |
| 统计缓存 | `services/stats_service.py` | 概览统计 TTL 10 秒，避免 15 秒轮询反复遍历全部文件；`invalidate()` 可主动失效 |
| 无头数据目录 | `personaldavd/daemon.py`、`main.py`、`personaldavd/__main__.py` | 先初始化 Database，再写 `data_dir`，再注册 dav_root，最后同步回收站 |
| MCP 服务器工具 | `mcp_tools/server_tools.py`、`utils/server_registry.py` | GUI/无头/MCP 共享同一个 `DaemonServer` 实例，状态返回 `http_port` / `ssl_port` |
| 旧路径迁移 | `utils/path_helper.py`、`main.py`、`personaldavd/daemon.py` | 启动时检测 `ftp_root/sftp_root/tftp_root` 是否仍指向搬家前的项目路径，按项目文件夹名映射到当前目录；目标不存在则不改 |
| 旧版健康接口兼容 | `personaldavd/daemon.py`、`personaldavd/auth.py`、`webui/public/sw.js` | 根路径 `/health` 返回与 `/api/health` 相同内容，兼容旧标签页；Service Worker 缓存版本更新，旧页面刷新后加载新资源 |
| 测试隔离 | `tests/_test_db.py`、`tests/conftest.py` | 所有测试使用临时数据库，不再读写用户真实 `data/dav_data.db` |

### 作用域模型

`services/api_scopes.py` 是唯一规则来源，`personaldavd/auth.py` 与 `personaldavd/api.py` 都从这里读取：

| 作用域 | 覆盖范围 |
|--------|----------|
| `contacts:read/create/update/delete` | 联系人 CRUD |
| `events:read/create/update/delete` | 日程 CRUD |
| `files:read/upload/rename/delete` | 文件浏览、上传、重命名、删除 |
| `files:manage` | 挂载点增删改 |
| `dav:read/write` | 原始 DAV 路径 |
| `settings:read/write` | 设置、服务器信息、Apple 配置与二维码 |
| `trash:read/write` | 回收站查看、还原、清空 |
| `logs:read` | 鉴权日志与系统日志 |
| `stats:read` | 概览统计 |
| `tokens:manage` | 应用专用密码管理；未分类 API 的默认门槛；不包含 MCP 访问权 |

创建令牌时，调用者只能授予自己拥有的作用域；MCP 主令牌和密码登录拥有全部作用域。

`/mcp` 与 `/mcp/*` 不参与普通 API 令牌校验：即使令牌拥有全部 API 作用域，也只能使用 MCP 主令牌或密码登录访问，避免应用专用密码绕过 MCP 工具自身的权限边界。

Apple 配置二维码使用与附件 URL 鉴权相同的短时签名：`/api/apple/qr` 需要 `settings:read`，生成的二维码包含有效期默认 300 秒的 `/api/apple/config` 签名 URL。手机扫码时只需签名参数，不需要在 URL 中携带 Bearer 令牌；签名 URL 不受 Referer/UA 白名单限制，但仍受 IP 限制和频率限制。

### 测试

`tests/run_all.py` 现在依次执行：

1. pytest 单元测试（195 项）
2. MCP 内部工具检查（80 个工具）
3. MCP HTTP/SSE 端到端检查
4. MCP 鉴权检查（401/403/200 + 审计日志）
5. DAV 协议检查
6. 无头环境与 FTS5 检查（临时数据库、`--data-dir`、`--dav-root`、搜索）

所有脚本启动前调用 `tests/_test_db.py:init_temp_db()`，避免测试修改真实数据。

### 打包与启动

PyInstaller 打包必须把 WebUI 构建产物一起带上，否则 EXE 只有 API/DAV，没有网页界面：

```powershell
pyinstaller --onefile --clean -w --name PersonalDAV `
  --add-data "webui/dist;webui/dist" `
  --add-data "$tkdnd;tkinterdnd2/tkdnd/win-x64" `
  --hidden-import tkinterdnd2 --hidden-import qrcode.image.svg `
  --hidden-import py7zr --hidden-import rarfile --hidden-import pyzipper main.py
```

运行时 `personaldavd/daemon.py` 通过 `__file__/../webui/dist` 定位静态资源，在 onefile 模式下对应 `_MEIPASS/webui/dist`。

无控制台（`-w`）打包时 `sys.stdout` / `sys.stderr` 为 `None`，`main.py` 启动时会把它们重定向到 `os.devnull`，避免 logging/uvicorn 写入空流导致进程以退出码 1 结束。

关闭 Web 面板（`webui_enabled=False`）只影响 SPA 静态页面，REST API、MCP 与 DAV 仍正常挂载。

压缩包能力依赖 `py7zr`（7z）、`rarfile`（rar 结构与预览）和 `pyzipper`（AES zip）；RAR 解压或提取还需要系统安装 `unrar`，打包 EXE 不内置该外部工具。Office 预览的 LibreOffice / ONLYOFFICE 模式同样依赖外部程序或服务。ffmpeg 可由系统 PATH、设置中的自定义路径或 WebUI「设置 → 媒体工具 → 自动下载」提供；下载失败时会返回平台对应的安装指引，不会影响文件浏览和原生视频播放。

#### CI 与发版流程

`.github/workflows/packaging.yml` 把“测试、构建、发布”分成三个阶段：

1. **测试**：推送 `master`、`3.4`、`3.5`、`release/**` 或提交 PR 时运行 `tests/run_all.py`，不依赖标签。
2. **构建验收包**：手动触发 workflow 并勾选 `package`，或推送 `v*` 标签。构建出的 EXE 上传为 artifact；标签构建还会校验 `config.py` 的 `SOFTWARE_VERSION` 与标签一致，并启动 EXE 做 `/api/health`、WebUI 首页和 JS 资源的冒烟测试。
3. **发布**：只有 `v*` 标签才创建 Draft Release，发布前可下载 artifact 再验收；同一标签还会构建 `linux/amd64` + `linux/arm64` 镜像并推送到 GHCR。发现问题不要移动已发布标签，修复后发布补丁版本。

日常发版顺序：功能完成 → 推送分支跑测试 → 手动构建 EXE 并下载验收 → 打最终标签 → 确认 Draft Release 后发布。`v3.4.1` 这类补丁版本也已支持从 CHANGELOG 提取发布说明。

#### Docker 部署

v3.5 增加 `Dockerfile`、`docker-compose.yml` 和 `docker/entrypoint.sh`：

- 基础镜像 `python:3.12-slim`，安装 `libgomp1`；启用 OCR 构建参数时额外安装 OpenCV 所需的 `libgl1` / `libglib2.0-0`；启用 `INSTALL_FFMPEG=true` 时安装 ffmpeg，GHCR 正式发布镜像固定开启 ffmpeg 与 OCR
- 依赖从提交的 `requirements.lock` / `requirements-ocr.lock` 安装，源码变化不再触发整层依赖重新解析
- 容器内以非 root 用户 `personaldav`（UID 1000）运行
- `/data` 保存数据库、日志、附件和回收站，`/dav` 是默认 WebDAV 文件根
- Compose 使用命名卷 `personaldav-data` 和 `personaldav-files`；可改为宿主机 bind mount
- `PDAV_ADMIN_PASSWORD` 仅用于首次建库时创建管理员密码；已有密码不会被覆盖
- `PDAV_FORCE_PASSWORD` 可显式覆盖 `force_password` 设置
- 健康检查请求容器内 `/api/health`，避免宿主机端口映射导致的本机免密判断差异
- `docker compose down -v` 会删除数据卷；普通 `down` 保留数据

正式 GHCR 镜像默认包含 ffmpeg 和 OCR；本地自行构建时如需名片识别，在 `.env` 设置 `PDAV_INSTALL_OCR=true` 后重新构建镜像。PyInstaller 构建使用 `requirements-ocr.lock` 并收集 RapidOCR/ONNX Runtime，因此正式 EXE 同样内置名片识别。

构建与启动验证命令：

```bash
docker compose config
docker compose build
docker compose up -d
docker compose ps
docker compose logs --tail 50
```

### v3.4 修复清单

| 问题 | 修复 |
|------|------|
| 新克隆缺少 `webui/dist/assets` | 提交构建产物；`daemon.py` 在 assets 目录缺失时跳过挂载而不是崩溃 |
| 新库 FTS5 建表失败 | `groups` 列迁移移到 FTS 建表之前 |
| 事件搜索列不存在 | `SEARCH_COLUMNS` 改为 `['summary', 'ical']` |
| 无头模式路径参数不生效 | `_init_environment` 固定 Database → data_dir → dav_root → 回收站顺序 |
| 回收站/附件写死 `data/` | 统一走 `resolve_data_path()` |
| 普通 API 令牌可访问 MCP | `is_mcp_path()` 在鉴权中间件直接返回 403 |
| API 令牌可越权访问管理接口 | `required_scope()` 覆盖设置/令牌/回收站/日志/统计，未分类 API fail closed |
| 无控制台 EXE 启动即退出 | `main.py` 重定向空 stdout/stderr |
| MCP 启停旧版服务 | 共享 `DaemonServer` + `server_registry.py` |
| 回收站自定义保留天数不生效 | `_retention_days()` 读取 `trash_retention_custom`，非法值回退 30 天 |
| Web 端缺少分组/分类筛选 | 联系人按分号边界精确匹配分组；日程在已加载范围内按分类筛选 |
| 联系人分组显示多余转义符 | 解析 vCard `CATEGORIES` 时还原 `\;` / `\,` |
| Apple 配置端口写死 | 使用当前请求的 scheme/port，CLI 改端口后配置仍正确 |
| 新建日程不应用默认提醒 | 加载 `default_reminders` / `default_allday_reminders` 并在新建表单初始化后应用 |
| 桌面设置列表不能双击编辑 | 挂载点、API 令牌绑定 `<Double-1>`；API 令牌增加编辑/删除按钮 |
| API 令牌不能修改权限和有效期 | `ApiTokenService.update_token()` 更新 scopes/note/expires_at，原始令牌哈希不变 |
| SSL 相对路径启动报错 | `normalize_cert_path()` 统一转绝对路径；仅在 HTTPS 启用时自动续期 |
| SSL 设置保存后像卡死 | 先销毁设置窗口再执行保存回调，避免确认框被 `grab_set` 挡住 |
| 加密压缩包密码窗口反复弹出 | AES zip 改用 pyzipper 读取；错误密码只更新提示，不再自动重新弹窗；密码框按钮改为右对齐 |
| 日程视图标题 NaN/周 undefined | 日期头把 ISO 日期误传给只接受 iCal 紧凑格式的 `icalDateToObj`，改用原生 `new Date(dateStr + 'T00:00:00')` 并校验有效性 |
| 多挂载点打开文件管理卡死 | `FileMountService` 实例锁改为 `RLock`；`get_root_entries()` / `resolve()` 在持锁时调用 `is_single_mount` 不再自锁 |
| 标签切换期间重入事件循环 | `FilesTab.update_ui_state()` 不再调用 `self.update()`，只刷新布局 |
| 概览空间占用显示 100% | `StatsService._disk_total_mb()` 跳过已删除的挂载点；前端移除 `disk_total_mb` 缺失时按 500 MB 计算的兜底，容量未知时显示 `—` |

## v3.3 — Web UI 企业级交互升级 + HTTPS 双端口 + 移动端适配

### WebUI 企业级交互升级（Phase 1~5）

v3.3 对 WebUI 进行了系统性交互升级，覆盖 5 个阶段共计 ~465 行新增代码。

#### Phase 1 — 基础设施（组件化 UI）

| 组件 | 文件 | 说明 |
|------|------|------|
| Toast 通知系统 | `webui/src/components/Toast.vue` | 全局注入 `window.showToast()`，支持 success/error/warning/info，自动消失+堆叠，HSL 主题色 |
| ModalConfirm 对话框 | `webui/src/components/ModalConfirm.vue` | Promise 式 `window.showConfirm({message, title, type})`，替换所有 `confirm()`，style 与 HSL 统一 |
| EmptyState 空状态 | `webui/src/components/EmptyState.vue` | SVG 线条画插画 + CTA 按钮，适配联系人/日程/文件空列表 |
| 全局 `:focus-visible` / `:active` | `theme.css` | 键盘 Tab 焦点指示器 + 按钮点击 `scale(0.97)` 缩小反馈 |

#### Phase 2 — 加载体验

| 组件 | 文件 | 说明 |
|------|------|------|
| Skeleton 骨架屏 | `webui/src/components/SkeletonCard.vue` | 5 变体（card/row/circle/timeline/bar），灰色脉冲动画，Dashboard 和列表页使用 |
| FLIP 列表动画 | `ContactsList.vue` / `Files.vue` / `Calendar.vue` | Vue `<TransitionGroup>` 实现列表增删/过滤/翻页时的位移过渡动画 |
| 搜索防抖 | `ContactsList.vue` / `Calendar.vue` | `300ms debounce`，减少冗余 API 调用 |
| 回到今天 | `Calendar.vue` | 月视图“今天”按钮把 `monthOffset` 归零、清空搜索并选中当天 |

#### Phase 3 — Micro-interactions

- **表单输入追踪**：`focus` 时 label 变品牌色、`invalid` 时变红色、`valid` 时变绿色，实时行内校验
- **关闭按钮 hover 态**：`btn-close-preview` / `btn-close-circle` 悬停时 `scale(1.1)`
- **预设色块过渡**：移除 Settings 预设色块的 `no-transition`，切换主题时平滑过渡
- **Logo 入场动画**：页面加载时 `@keyframes fadeScale`（0.5s ease-out）

#### Phase 4 — Dashboard 数据可视化

- **磁盘占用圆环图**：SVG `<circle>` stroke-dashoffset 动画，CSS `transition: stroke-dashoffset 1s ease`
- **趋势标签**：每张统计卡片下方显示 "较昨日 +2%" 标签（过渡期固定值）
- **API 扩展**：`GET /api/stats` 新增 `disk_total_mb` / `disk_used_mb` / `disk_percent`

#### Phase 5 — 移动端精细化

- **右滑操作**：Contacts/Files 列表行 `< 768px` 时通过 touch 事件水平滑动露出编辑/删除按钮；swipeStart → swipeMove（实时偏移）→ swipeEnd（snap 展开/收回）
- **触摸区域 44px**：分页按钮、路径分隔符等触控元素最小尺寸
- **`window.showToast()` 替换所有 `alert()`**：全局 23 处替换
- **404 路由**：`{path: '/:pathMatch(.*)*', redirect: '/'}`
- **`scroll-behavior: smooth`**：`.content` 平滑滚动

### 双端口 HTTPS + HTTP

`personaldavd/daemon.py` `DaemonServer.start()`：

- **HTTP 始终运行**在 `config.port`（默认 8000）
- **HTTPS 辅助端口**在 `config.port + 1`（默认 8001），SSL 启用时在独立 daemon 线程中启动 `uvicorn.Server`
- 两个实例使用独立的 `create_app()` 返回的 FastAPI 实例，避免 lifespan 冲突
- `stop()` 同时停止 HTTP 和 HTTPS 实例
- WebUI 前端 API 全部使用相对路径（`/api/contacts`），HTTP 和 HTTPS 等效工作
- GUI 服务器面板同时显示两个地址

```python
# daemon.py — 双端口启动
server_http = uvicorn.Server(uv_config_http)
threading.Thread(target=server_http.run, daemon=True, name="http").start()

if ssl_enabled:
    uv_config_https = uvicorn.Config(... ssl_keyfile=, ssl_certfile=)
    server_https = uvicorn.Server(uv_config_https)
    threading.Thread(target=server_https.run, daemon=True, name="https").start()
```

服务器启动时进行证书/密钥文件存在性检查（`os.path.isfile()`），文件缺失时 log warning 不崩溃。

### SSL 一键证书生成

`utils/cert_helper.py` — `generate_self_signed_cert(cert_path, key_path, common_name="localhost")`：

- 使用 `cryptography`（RSA-2048，SHA256，10 年有效期，SubjectAlternativeName DNS:localhost）
- `settings_dialog.py` 增加：
  - HTTPS 开关 + 证书/密钥路径文件选择（浏览按钮）
  - 「一键生成自签名证书」按钮 → 目录选择器 → 生成 `cert.pem` + `key.pem` → 自动填入路径
  - 生成后弹出引导对话框：添加证书信任的步骤（Windows/macOS/iOS/Linux）
  - 「手动创建证书指引」按钮：OpenSSL 命令 + 平台信任步骤 + 验证方法
- 保存设置时检测 SSL 开关是否变化 → 若服务器运行中则弹出「立即重启服务器?」提示

### FTP 设置重构

v3.3 将 FTP 配置从服务器页面完全移到设置页：

- **服务器页面**（`server_tab.py`）：FTP 区域由 ~80 行配置控件简化为 LabelFrame + 启动/停止按钮，配置从 DB 直接读取
- **设置页面**（`settings_dialog.py`）：新增 CollapsibleFrame「FTP / SFTP / TFTP / WebDAV 设置」包含：
  - 三行协议配置（FTP/SFTP/TFTP）：启用复选框 + 端口 + 根目录 + 浏览按钮
  - FTPS 复选框、FTP 独立密码、编码 Combo、自动保存、自动启动等
- `ftp_encoding` / `auto_start_ftp` 改用 `SettingDef` 声明式管理，归入 section `"FTP 设置"`
- 删除废弃的 `ftp_auto_save` 和手动变量管理代码

### asyncio 日志抑制

Windows 上 asyncio proactor 在客户端突然断开时抛出 `ConnectionResetError`，通过 `logging.getLogger("asyncio").setLevel(logging.WARNING)` 抑制，分别在两处设置：

1. `personaldavd/logging.py:56` — 守护进程子进程
2. `utils/logger.py:8` — 主 GUI 进程（新增于 v3.3）

### PWA 离线支持

`webui/public/sw.js` 是 Service Worker，注册于根路径，缓存策略：
- **静态资源**（JS/CSS/字体）：Cache First，请求命中缓存直接返回，网络更新仅用于下次访问
- **API 请求**（`/api/`）：Network First，超时或离线时返回缓存（用于已加载的数据）
- **SPA 导航**：未匹配到缓存的路径直接返回 `caches.match('/')`（SPA 入口），确保刷新任意子路径不白屏

`webui/public/manifest.json` 定义 PWA 清单（名称、图标、display: standalone、theme_color）。

`webui/src/main.js` 在 `onMounted` 中注册 SW（`registerSW()`），skip-waiting 确保新版本立即激活。

### 桌面通知轮询

`webui/src/services/reminder.js`：
- 每 60 秒调用 `api.listEvents(0, 200, today, tomorrow)` 检查未来 15 分钟内开始的日程
- 浏览器通知默认关闭，必须在「设置 → 提醒设置 → 浏览器日程提醒」手动勾选并授权；启动时不再自动请求权限
- 页面处于后台（`document.hidden`）或通知关闭时不创建 `Notification`，避免最小化时把浏览器带回前台
- 已通知的 UID 记录在内存 Set 中，避免同一日程重复提醒

### 拖拽上传

`webui/src/views/Files.vue`：
- 全局 `dragenter` 检测 → 显示 dropzone overlay（模糊背景 + 虚线边框）
- overlay 上监听 `drop.prevent` → 遍历 `e.dataTransfer.files`，逐文件调用 `api.uploadFile()`
- 上传完成后刷新文件列表
- 复用已有 `doUpload` 逻辑，仅入口不同

### 联系人/日历导入

`webui/src/views/ContactsList.vue` & `Calendar.vue`：
- 工具栏新增 `<label class="btn-import">` 包裹 `<input type="file" accept=".vcf" hidden />`
- `doImport` 方法：`file.text()` 读取内容，按 `/(?=BEGIN:VCARD)/` 或 `/(?=BEGIN:VEVENT)/` 分割为独立记录
- 逐条调 `api.createContact(vcardBlock)` / `api.createEvent(icalBlock)`，汇总成功/失败数弹窗提示

### 图片预览缩放

`webui/src/views/Files.vue`：
- `isImage` 检测扩展名 → 使用 `<img>` 替代 `<iframe>`，`max-width/height: 100%` 自适应容器
- 缩放：`_zoom` 状态（0.25~4），步进 ×1.5 / ÷1.5，鼠标滚轮 `deltaY` 正/负控制
- 平移：`_zoom > 1` 时 `mousedown` 启动拖拽，`mousemove` 更新 `_panX/_panY`，`transform: translate(pan) scale(zoom)`
- `overflow: hidden` 容器裁剪溢出部分，半透明悬浮缩放条在底部居中

### 农历日期

`webui/src/views/Schedule.vue`：
- 预编码 `LUNAR_DATA[]` 数组（1900~2100 年，传统 4+12+4 bit 编码：闰月号 + 各月天数 + 闰月天数）
- `getLunar(dateStr)` 计算太阳日偏移 → 逐年减到定位年份 → 逐月减到定位月份 → 查表得农历月日
- 配合现有日期头部渲染，`{{ item.lunar }}` 显示在右侧

### 日程视图滚动修复

`webui/src/views/Schedule.vue`：
- 移除 `scroll-behavior: smooth` CSS，改为 `scrollTop` 直接赋值 + 同步 `this.scrollTop`
- `scrollToToday` 中增加 `await this.$nextTick()` 确保虚拟列表 DOM 已更新
- 有进行中事件 → 居中该事件；无进行中但有今日事件 → 按时段比例定位；无事件 → 居中"今日无日程"

### 文件预览后端修复

`personaldavd/files.py`：
- `_MIME_OVERRIDES` 字典补充 Windows 缺失扩展名（`.md` → `text/markdown`、`.yaml` → `text/yaml` 等）
- `mimetypes.guess_type` 返回 None 时回退到 `_MIME_OVERRIDES.get(ext)`，不再误判 415

`webui/src/views/Files.vue` 预览请求改为 `fetch()` + `Authorization: Bearer` 头获取 blob URL，不再将 token 放在 URL 查询参数中。

---

## v3.2 — Web UI + 多挂载点架构

### Web 管理界面（Vue 3 + Vite SPA）

`webui/` 是全新的 Vue 3 + Vite 前端项目，通过 FastAPI 挂载 SPA 构建产物：

```
webui/
├── index.html               # 开发入口
├── vite.config.js           # Vite 配置（开发代理 /api/ 到后端）
├── package.json
└── src/
    ├── main.js               # Vue 应用入口
    ├── App.vue               # 根组件
    ├── api.js                # REST API 客户端封装（fetch + Bearer token）
    ├── router/index.js       # Hash 路由（登录保护 beforeEach）
    ├── components/
    │   └── AppLayout.vue     # 侧边栏 + 内容区布局
    └── views/
        ├── Login.vue         # 登录页（发送 POST /api/auth/token）
        ├── Dashboard.vue     # 概览面板（联系人/事件/文件统计）
        ├── ContactsList.vue  # 联系人列表 + 搜索 + 删除
        ├── ContactEdit.vue   # 联系人新建/编辑（结构化表单 → vCard）
        ├── Calendar.vue      # 日历月视图（按月加载事件）
        ├── Schedule.vue      # 日程议程视图（虚拟滚动/跨天/now-bar）
        ├── CalendarEventEdit.vue  # 事件新建/编辑（iCal 表单）
        ├── Files.vue         # 文件管理（上传/下载/预览/重命名/删除）
        └── Settings.vue      # 设置面板（核心配置/通用选项/挂载点/媒体工具/MCP/日志）
```

关键集成点：
- 构建产物 `webui/dist/` 纳入版本控制，运行时由 FastAPI 通过 `StaticFiles` 挂载到 `/`
- SPA 使用 hash 路由（`/#/login`、`/#/contacts` 等），避免与后端路由冲突
- 前端通过 `api.js` 封装所有 REST API 调用，`Bearer token` 从 `localStorage` 获取
- `router.beforeEach` 检查 token 是否存在，未登录重定向到 `/login`
- 登录页发送 `POST /api/auth/token` 获取 Bearer token，写入 `localStorage`
- 401/403 响应自动清除 token 并跳转登录页

### 多挂载点文件架构

#### FileMountService（单例）

`services/file_mount_service.py` 替代了原有的单 `dav_root` 配置，支持多个虚拟挂载点：

```
API Path           Resolution
/                  单挂载 → 直接列出文件
                   多挂载 → 列出挂载点入口
/MountName          → mount_entry["path"]
/MountName/sub      → mount_entry["path"]/sub
```

挂载点持久化到 `settings` 表：单用户模式使用 `file_mounts`（JSON 数组）；多用户模式按用户存储为 `file_mounts:<user_id>`，每位用户拥有独立挂载列表，新用户自动获得 `data/users/<id>/files` 私有主挂载，首位管理员继承升级前的旧全局挂载。无归属用户（已删除或空 owner_id）的联系人/日程/远程连接等数据在启动时自动归还首位管理员。

数据可见性（v4.0）：管理员（admin）默认不受 owner_id 过滤，可查看所有用户的联系人、日程、文件挂载（其他用户挂载以 `username@mount` 暴露）、回收站与远程连接；普通用户（editor/viewer）始终只看到并写入自己的数据。桌面端通过顶部「查看用户」选择器在「全部用户」和指定用户视角间切换（`services/user_context.py` 的 `default_view_user`），选定具体用户后读写均归属该用户。

兼容性：旧配置的 `dav_root` 在首次启动时自动迁移为单个挂载点。

#### 新增文件

| 文件 | 说明 |
|------|------|
| `personaldavd/files.py` | 文件管理 REST API（列出/下载/上传/重命名/删除/预览/挂载点 CRUD） |
| `services/file_mount_service.py` | FileMountService 单例：挂载点 CRUD + 路径解析 + 目录遍历 |
| `services/dav_client_service.py` | WebDAV 客户端服务（PROPFIND 目录浏览 + GET/PUT/DELETE/MOVE/MKCOL） |
| `ui/tabs/files_tab.py` | tkinter 本地文件管理标签页（浏览/上传/下载/删除/重命名/新建文件夹/搜索） |

#### 路由对照（v3.2 新增）

| 路径 | 协议 | 实现文件 | 说明 |
|------|------|---------|------|
| `/api/files` | REST | `files.py` | 文件列表（挂载点感知） |
| `/api/files/download` | REST | `files.py` | 文件下载（FileResponse） |
| `/api/files/preview` | REST | `files.py` | 文件预览（text/image/pdf） |
| `/api/files/upload` | REST | `files.py` | 文件上传（multipart/form-data） |
| `/api/files/rename` | REST | `files.py` | 重命名 |
| `/api/files/mkdir` | REST | `files.py` | 创建目录 |
| `/api/files/mounts` | REST | `files.py` | 挂载点 CRUD |
| `/api/settings` | REST | `api.py` | 设置列表/读写 |
| `/api/stats` | REST | `api.py` | 服务器统计（联系人/事件/文件/磁盘 + CPU/内存/网络/请求指标） |
| `/api/events/suggest` | REST | `api.py` | 根据已有日程推荐空闲时段（工作日 9:00–18:00） |
| `/api/auth/logs` | REST | `api.py` | 鉴权日志查询 |
| `/api/logs` | REST | `api.py` | 系统运行日志（实时缓冲区） |
| `/` | SPA | FastAPI StaticFiles | Vue 3 SPA 入口 |

### 日志系统增强

`personaldavd/logging.py` 新增 `LogBufferHandler`：

- 维护一个全局 `queue.Queue(maxsize=1000)` 作为日志缓冲区
- 所有日志记录推送到队列，WebUI 通过 `GET /api/logs` 轮询读取
- `setup_file_logging()` 添加 `RotatingFileHandler`（5MB 轮转，保留 3 份）
- GUI 模式也通过 `LogBufferHandler` 捕获后端日志

### Referer/UA/Fingerprint 鉴权

`services/auth_service.py` 扩展 `AuthMiddleware.check_auth()`：

- **Referer 白名单**：检查请求 `Referer` 头是否匹配白名单前缀
- **User-Agent 白名单**：检查 `User-Agent` 是否匹配白名单模式（通配符 `*`）
- **Fingerprint 白名单**：检查 `X-Client-Fingerprint` 头是否在白名单中
- 三种规则均支持通配符匹配，配置在 `referer_whitelist` / `ua_whitelist` / `fingerprint_whitelist` 设置中

鉴权日志增加 `user_agent` 和 `fingerprint` 字段记录。

### GUI 模式统一 FastAPI

`ui/app.py` 中的 GUI 模式（`python main.py`）现在也使用 FastAPI 作为 DAV 服务器，与 `--headless` 模式共享同一套 ASGI 路由。这移除了对旧 `http.server` (`DAVServer`) 的依赖，使 GUI 模式也支持 Web 面板和 REST API。

---

## 架构总览

```
PersonalDAV/
├── Dockerfile                 # v3.5 无头容器镜像
├── docker-compose.yml         # v3.5 一键部署
├── docker/entrypoint.sh       # 首次启动密码检查
├── requirements.lock          # 锁定的运行依赖
├── requirements-ocr.lock      # 锁定依赖 + OCR 可选依赖
├── uv.lock                    # uv 完整锁文件
├── main.py                    # 入口：TkinterDnD 主窗口 / --headless
├── config.py                  # 软件元信息（名称、版本、作者等）
├── personaldavd/              # v3.0 无界面守护进程
│   ├── __init__.py
│   ├── __main__.py            # CLI 入口
│   ├── config.py              # DaemonConfig 数据类
│   ├── daemon.py              # FastAPI 应用工厂（含 SPA 挂载）
│   ├── dav.py                 # DAV ASGI 路由
│   ├── api.py                 # REST API 路由（含 v3.2 扩展）
│   ├── auth.py                # 统一鉴权中间件
│   ├── mcp.py                 # MCP 子应用工厂
│   ├── models.py              # Pydantic 模型
│   ├── files.py               # 文件管理 REST API（v3.2）
│   ├── metrics.py             # ASGI 请求指标中间件（v3.5）
│   └── logging.py             # 结构化日志 + LogBufferHandler（v3.2）
├── webui/                     # v3.2 Web 管理界面 (Vue 3 + Vite)
│   ├── dist/                  # SPA 构建产物（FastAPI 挂载）
│   ├── index.html
│   ├── package.json
│   ├── vite.config.js
│   └── src/
│       ├── main.js
│       ├── App.vue
│       ├── api.js              # REST API 客户端封装
│       ├── router/index.js     # Hash 路由（登录守卫）
│       ├── components/AppLayout.vue
│       └── views/
│           ├── Login.vue / Dashboard.vue / ContactsList.vue
│           ├── ContactEdit.vue / Calendar.vue / Schedule.vue
│           ├── CalendarEventEdit.vue / Files.vue / Settings.vue
├── data/                      # 运行产物（启动时自动创建，可随 --data-dir 移动）
│   ├── dav_data.db            # SQLite 数据库
│   ├── dav_data.db.bak        # 自动备份
│   ├── remote_connections.key # Fernet 加密密钥
│   ├── calendar_attachments/  # 日历附件独立存储（v3.4 跟随 data_dir）
│   ├── trash/                 # 文件回收站（v3.4）
│   └── log/
│       ├── dav_server.log     # 日志文件（轮转）
│       └── personaldavd.log   # 守护进程日志（v3.2 轮转）
├── mcp_tools/                 # MCP 工具模块（80 个工具）
│   ├── _state.py              # 共享状态（服务实例惰性 getter）
│   ├── helpers.py             # JSON 序列化 / check_safety
│   ├── server_tools.py        # DAV 服务器启停（3 个）
│   ├── contact_tools.py       # 联系人 CRUD（7 个）
│   ├── event_tools.py         # 日历事件 CRUD（6 个）
│   ├── config_tools.py        # 系统配置 / 健康检查（2 个）
│   ├── analysis_tools.py      # 查重 / 冲突检测（3 个，v3.1）
│   ├── system_tools.py        # 健康指标 / OCR / 空闲推荐（4 个，v3.5）
│   ├── file_tools.py          # 文本读写 / 压缩包 / 回收站 / 挂载配额 / 媒体信息（13 个，v3.5）
│   ├── webdav_tools.py        # WebDAV 文件操作（5 个）
│   ├── ftp_tools.py           # FTP/SFTP 服务 + 文件操作（10 个）
│   └── smb_tools.py           # SMB 服务 + 浏览（5 个）
├── models/                    # 数据模型层
│   ├── setting_defs.py        # SettingDef 声明式设置定义
│   ├── constants.py           # 共享映射常量
│   ├── contact.py             # ContactModel dataclass
│   └── event.py               # EventModel dataclass
├── database/                  # 数据访问层
│   ├── db_manager.py          # Database 单例（SQLite + WAL + 事务）
│   └── repositories/
│       ├── base.py            # BaseRepository[T] 泛型 CRUD
│       ├── contact_repository.py
│       ├── event_repository.py
│       └── settings_repository.py
├── services/                  # 业务逻辑层
│   ├── base_service.py        # BaseService 泛型基类
│   ├── backend.py             # Backend 抽象层（LocalBackend / RemoteBackend）
│   ├── contact_service.py     # ContactService 单例
│   ├── event_service.py       # EventService 单例
│   ├── media_service.py       # 媒体 Range / HLS 转码缓存（v3.5）
│   ├── ffmpeg_manager.py      # ffmpeg 检测、路径与自动下载（v3.5）
│   ├── remote_browse_service.py # 远程连接统一浏览（v3.5）
│   ├── settings_service.py    # SettingsService 单例
│   ├── auth_service.py        # AuthService（密码/IP/Referer/UA/Fingerprint）
│   ├── file_mount_service.py  # 多挂载点管理（v3.2）
│   ├── dav_client_service.py  # WebDAV 客户端（远程挂载，v3.2）
│   ├── api_scopes.py          # 令牌作用域 / 路由权限 / 敏感设置（v3.4）
│   ├── api_token_service.py   # 应用专用密码（v3.4）
│   ├── stats_service.py       # 多挂载 + 回收站统计（v3.4）
│   ├── system_metrics.py      # CPU/内存/网络/请求指标（v3.5）
│   ├── ocr_service.py         # 可选名片 OCR（v3.5）
│   ├── scheduling_service.py  # 日程空闲时段推荐（v3.5）
│   ├── trash_service.py       # 文件回收站（v3.4）
│   ├── ftp_service.py         # FTPService（FTP/FTPS/SFTP/TFTP）
│   ├── ftp_client_service.py  # FTP/FTPS/SFTP 客户端
│   ├── smb_service.py         # SMBService（SMB 客户端）
│   └── mcp_server.py          # MCPServer（MCP SSE）
├── network/                   # 网络层
│   ├── dav_server.py          # 旧版 http.server DAVHandler（仅兼容旧测试/工具，不再承载新功能）
│   ├── dav_client.py          # WebDAV 客户端导入
│   └── webdav_helper.py       # WebDAV XML 响应构建
├── utils/                     # 工具层
│   ├── event_bus.py           # EventBus 观察者模式
│   ├── timezone_helper.py     # TimezoneHelper
│   ├── encoding_helper.py     # QP/Base64 编解码
│   ├── vcard_parser.py        # RobustVCardParser
│   ├── window_utils.py        # center_window()
│   ├── validators.py          # 端口/IP/密码强度验证
│   ├── attachment_store.py    # 附件文件存储管理（跟随 data_dir，v3.4）
│   ├── path_helper.py         # 数据目录路径解析（v3.4）
│   ├── server_registry.py     # GUI/无头/MCP 共享服务器实例（v3.4）
│   ├── cert_helper.py         # SSL 自签名证书生成（v3.3）
│   └── logger.py              # 日志系统（RotatingFile + GUI）
├── tests/                     # 单元测试
│   ├── test_config.py         # 配置常量验证
│   ├── test_base_service.py   # BaseService 核心方法测试
│   ├── test_fuzzing.py        # 325 个模糊变异子测试
│   ├── test_memory_leak.py    # 内存泄漏检测
│   ├── test_ui_snapshot.py    # UI 快照截图对比
│   ├── test_mcp_auth_http.py  # MCP 鉴权 HTTP 测试
│   ├── _run_mcp_tools_check.py    # MCP 内部工具端到端测试
│   └── _run_mcp_http_check.py     # MCP HTTP/SSE 端到端测试
└── ui/                        # 视图层
    ├── app.py                 # DAVServerApp 主应用类（v3.2 FastAPI）
    ├── tabs/
    │   ├── base_tab.py        # BaseTreeTab 泛型基类
    │   ├── contacts_tab.py    # ContactsTab
    │   ├── calendar_tab.py    # CalendarTab（月视图 + 日程）
    │   ├── files_tab.py       # FilesTab 本地文件管理（v3.2）
    │   ├── server_tab.py      # ServerTab（FTP/SFTP/TFTP/WebDAV 控制）
    │   └── remote_tab.py      # RemoteTab（多协议远程文件浏览器）
    ├── dialogs/
    │   ├── settings_dialog.py    # 声明式设置对话框（含文件挂载标签页）
    │   ├── event_dialog.py       # 事件编辑对话框
    │   ├── contact_dialog.py     # 联系人编辑对话框
    │   ├── import_preview_dialog.py / text_import_dialog.py
    │   ├── webdav_import_dialog.py
    │   ├── confirm_dialog.py     # 标准化确认对话框
    │   └── setup_wizard.py       # 首次启动向导
    └── widgets/
        ├── enhanced_tooltip.py   # 悬浮提示框
        ├── right_click_menu.py   # 右键菜单
        ├── progress_window.py    # 通用进度窗口
        ├── toast.py              # 非模态 Toast 通知
        └── treeview_scroller.py  # 拖拽自动加速滚动
```

> v2.6 数据目录重组：数据库、密钥、日志统一归入 `data/`，`main.py` 启动时自动从旧路径迁移文件。所有路径通过 `config.py` 的 `DEFAULT_DB_PATH` / `DEFAULT_LOG_FILE` 集中管理。

---

## 声明式设置系统（SettingDef）

### 设计目的

消除传统设置对话框的样板代码。新增一个设置项只需一行定义，UI 构建、加载、保存、重置由 4 个引擎方法自动处理。

### SettingDef 字段说明

```python
@dataclass
class SettingDef:
    key: str            # 数据库键名，同时也是动态属性的后缀（如 "default_port" → self.default_port_var）
    label: str          # UI 显示的标签文字
    widget_type: str    # 控件类型：check | entry | combo | spin | scale | sep
    section: str        # 所属分区（"服务器控制" / "基本设置"），匹配 notebook 标签页
    default: Any = ""           # 重置时的默认值（Python 值）
    db_default: str = ""        # 数据库中存储的默认字符串（__post_init__ 自动转为 str(default)）
    options: Optional[list] = None    # combo 的下拉选项
    width: Optional[int] = None       # entry/spin/combo 的宽度
    spin_from: Optional[int] = None   # spinbox 最小值
    spin_to: Optional[int] = None     # spinbox 最大值
    columnspan: int = 1               # grid 跨列数
    display_map: Optional[Dict[str, str]] = None  # {显示值: 数据库值} 映射
```

### 支持控件类型

| widget_type | 生成的控件 | 存储类型 |
|-------------|-----------|----------|
| `check` | `ttk.Checkbutton` → `tk.BooleanVar` | `"True"` / `"False"` |
| `entry` | `ttk.Entry` → `tk.StringVar` | 原始字符串 |
| `combo` | `ttk.Combobox(state="readonly")` → `tk.StringVar` | 通过 `display_map` 映射 |
| `spin` | `ttk.Spinbox` → `tk.StringVar` | 数字字符串 |
| `scale` | `ttk.Scale` + 数值标签 → `tk.IntVar` | 数字字符串 |
| `sep` | `ttk.Separator` | 无存储，仅分割线 |

### 添加新设置

在 `settings_dialog.py` 的 `SIMPLE_SETTINGS` 列表末尾添加一行即可：

```python
# widget_type 为 "combo"，带 display_map（显示中文、存英文）
SettingDef("start_time_snap", "新建日程默认开始时间:", "combo", "基本设置",
           default="当前时间", db_default="current",
           options=["当前时间", "5整数倍", "10整数倍", "15整数倍", "30整数倍"],
           display_map={"当前时间": "current", "5整数倍": "5", "10整数倍": "10",
                        "15整数倍": "15", "30整数倍": "30"}, width=12),

# widget_type 为 "check"（复选框）
SettingDef("auto_start_server", "启动时自动启动服务器", "check", "服务器控制",
           default=False, db_default="False"),

# widget_type 为 "entry"（文本输入框）
SettingDef("default_port", "默认端口号:", "entry", "服务器控制",
           default="8000", width=10),
```

### 读取设置的值

```python
# 方式一：通过 SettingsService
from services.settings_service import SettingsService
s = SettingsService()
val = s.get_setting("start_time_snap", "current")

# 方式二：直接在对话框中访问动态属性
self.start_time_snap_var.get()  # 显示值
# 如需数据库值：
display_map = {...}  # 从对应的 SettingDef 获取
rev_map = {v: k for k, v in display_map.items()}
db_val = rev_map.get(self.start_time_snap_var.get(), "current")
```

### 引擎方法

```python
_build_simple(parent, section, start_row=0)  # 构建 UI 控件
_load_simple()                                # 从 DB 加载值到控件
_save_simple()                                # 从控件保存值到 DB
_reset_simple()                               # 重置所有控件为默认值
```

---

## 命令行参数

### GUI 模式

```bash
python main.py --port 8080 --db-path my_data.db --log-level DEBUG
```

| 参数 | 简写 | 说明 |
|------|------|------|
| `--port` | `-p` | WebDAV 服务器端口，覆盖设置中的默认端口 (v2.1) |
| `--db-path` | | 数据库文件路径，默认 `data/dav_data.db` (v2.1) |
| `--data-dir` | | 数据存储目录（与 --db-path 冲突时 --db-path 优先）(v3.0) |
| `--log-level` | | 日志级别：DEBUG / INFO / WARNING / ERROR / CRITICAL (v2.1) |
| `--remote` | | 远程模式 — 连接 headless daemon 而非本地数据库 (v3.0) |
| `--remote-url` | | daemon 地址，默认 `http://127.0.0.1:8000` (v3.0) |
| `--remote-token` | | Bearer token（可选）(v3.0) |

`--db-path` 通过提前初始化 `Database(db_path=...)` 单例实现，需在所有服务实例化之前调用。`--data-dir` 会同时写入 `data_dir` 设置，日历附件、回收站、日志都跟随该目录；同时指定 `--db-path` 时仅数据库使用 `--db-path`。

### 无头模式

```bash
python main.py --headless --port 8000 --data-dir D:\PDavData --dav-root D:\Files
python -m personaldavd --port 8000 --data-dir D:\PDavData --dav-root D:\Files
```

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--host` | `127.0.0.1` | 监听地址 |
| `--port` | `8000` | 监听端口 |
| `--db-path` | 由 `--data-dir` 推导，否则 `data/dav_data.db` | 数据库路径（优先级最高） |
| `--data-dir` | 空 | 数据库、日志、附件、回收站的根目录 |
| `--dav-root` | 空 | 注册为 WebDAV 挂载点；不填则不自动挂载 |
| `--log-level` | `INFO` | 日志级别 |
| `--log-json` | 关闭 | JSON 结构化日志 |

无头模式在 `lifespan` 中按「Database → data_dir → dav_root → 回收站」顺序初始化，确保 `--db-path` 不会被任何服务的默认单例抢先占用。

---

## v3.1 — AI 增强架构

### EmbeddingService 架构

```
EmbeddingService (单例)
  ├── KeywordProvider ................. 内置  | 零依赖  | difflib + SQL LIKE
  ├── ONNXProvider ................... 可选  | onnxruntime + tokenizers | 下载模型到 data/models/
  └── APIEmbeddingProvider ........... 可选  | httpx | Ollama / OpenAI 兼容
```

`EmbeddingService` 对外统一接口：

- `search_contacts(query, top_k)` → list[dict]
- `search_events(query, top_k, date_from, date_to)` → list[dict]
- `rebuild_index(progress_callback)` — 全量预计算 embedding 缓存

语义模式：query → provider.embed() → cosine_similarity vs 缓存 → 排序
关键词模式：query → difflib.SequenceMatcher + SQL LIKE → 排序

### 搜索数据流

```
GUI 搜索框 [🔍 AI 切换]
  │
  ├─ AI 开启 → EmbeddingService.search_*(query)
  │              ├─ 语义 (ONNX/API): embed → rank
  │              └─ 关键词 (内置): difflib → rank
  │
  └─ AI 关闭 → apply_filter(query)  (原有本地过滤)

MCP 工具 search_contacts / search_events
  └→ 同样走 EmbeddingService，统一搜索逻辑
```

### MCP 安全机制

三种模式（设置页可配）：

| 模式 | 行为 |
|------|------|
| `allow` | 向后兼容，不检查 |
| `confirm`（默认） | 写操作需要 `confirmed=true` 参数 |
| `safe` | 拒绝所有写操作，返回错误 |

实现位置：`mcp_tools/helpers.py:check_safety(action, confirmed)`

### 冲突检测

`mcp_tools/analysis_tools.py` 三个工具：

| 工具 | 算法 |
|------|------|
| `detect_contact_duplicates(threshold)` | difflib.SequenceMatcher 两两比较名称/邮箱/电话 |
| `detect_event_conflicts(date_from, date_to)` | SQL 时间段重叠 `dtstart < ? AND dtend > ?` |
| `detect_upcoming_conflicts(days)` | 同上，自动计算日期范围 |

### 可选依赖

| 包 | 用途 | 何时安装 |
|------|------|---------|
| `onnxruntime` | ONNX 模型推理 | 用户点击下载 ONNX 模型时 |
| `tokenizers` | 模型 tokenizer | 同左 |
| `httpx` | 外部 API 调用 | 已依赖（v3.0 RemoteBackend） |

不装 `onnxruntime` + `tokenizers` 不影响任何功能，搜索自动使用内置关键词模式。

### 无头（`--headless`）模式

```bash
python main.py --headless --host 0.0.0.0 --port 8000 --log-json --dav-root /mnt/dav
```

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--host` | `127.0.0.1` | 监听地址 (v3.0) |
| `--port` / `-p` | `8000` | 监听端口 (v3.0) |
| `--log-level` | `INFO` | 日志级别 (v3.0) |
| `--log-json` | — | JSON 结构化日志输出 (v3.0) |
| `--db-path` | `data/dav_data.db` | 数据库路径 (v3.0) |
| `--dav-root` | `./dav_root` | WebDAV 根目录 (v3.0) |

### Daemon 直启模式（`python -m personaldavd`）

参数与 `--headless` 完全相同。推荐使用 `main.py --headless`，因为打包成 exe 后 `python -m` 不可用。

---

## 时区格式化系统（TimezoneHelper）

### 设计目的

允许用户自定义时区下拉框的显示格式，通过占位符字符串自由组合。

### 占位符

| 占位符 | 示例输出 | 说明 |
|--------|---------|------|
| `{offset}` | `UTC+08:00` | 当前 UTC 偏移量 |
| `{city}` | `Shanghai` | 时区 ID 的最后一段 |
| `{tz_id}` | `Asia/Shanghai` | 标准 pytz 时区 ID |
| `{localized}` | `中国标准时间` | Babel 本地化名称 |
| `{local_tag}` | ` [本地]` | 本地时区时附加，否则空字符串 |

### 默认格式

```
{offset} - {city} ({tz_id}) {localized}{local_tag}
→ UTC+08:00 - Shanghai (Asia/Shanghai) 中国标准时间 [本地]
```

### 双向缓存映射

`TimezoneHelper` 使用两个类变量缓存实现可靠的 `tz_id ↔ display` 双向查找：

```python
_display_to_tz: dict = {}  # "UTC+08:00 - Shanghai (Asia/Shanghai) ..." → "Asia/Shanghai"
_tz_to_display: dict = {}  # "Asia/Shanghai" → "UTC+08:00 - Shanghai ..."
```

- `get_localized_timezones()` 构建缓存，遍历 `pytz.common_timezones`
- `get_timezone_display_name(tz_id)` 查 `_tz_to_display`，未命中则实时格式化
- `extract_tz_id(display)` 查 `_display_to_tz`，未命中则正则回退
- `set_format(fmt)` 清空缓存，下次访问自动重建

### 全局生命周期

```python
# app.py — 应用启动时从 DB 加载格式
fmt = settings_service.get_setting("timezone_format", "{offset} - {city} ({tz_id}) ...")
TimezoneHelper.set_format(fmt)

# settings_dialog.py — 保存/重置时更新
TimezoneHelper.set_format(self.tz_fmt_var.get())
```

---

## 默认持续时间系统

### 设计目的

用户可配置新建日程的默认结束时间偏移量。通过两个 Spinbox（小时 + 分钟）自由设置，右侧附带常用预设按钮。

### 实现方式

持续时间是唯一手动构建的设置项（不在 `SIMPLE_SETTINGS` 中），因为需要同行排列两个 Spinbox 和多个预设按钮。构建在 `_build_simple` 之后手动插入：

```python
# settings_dialog.py — create_calendar_settings
row = self._build_simple(b_t, "基本设置")

# 手动构建（小时 + 分钟 Spinbox + 预设按钮）
ttk.Label(b_t, text="默认持续时间:").grid(row=row, column=0, ...)
df = ttk.Frame(b_t); df.grid(row=row, column=1, ...)
self._dur_h_var = tk.StringVar(value="1")
self._dur_m_var = tk.StringVar(value="0")
ttk.Spinbox(df, textvariable=self._dur_h_var, from_=0, to=23, width=3).pack(...)
ttk.Label(df, text="小时").pack(...)
ttk.Spinbox(df, textvariable=self._dur_m_var, from_=0, to=59, width=3).pack(...)
ttk.Label(df, text="分钟").pack(...)
for label, h, m in [("30分", 0, 30), ("1小时", 1, 0), ("1h30m", 1, 30), ("2小时", 2, 0)]:
    ttk.Button(df, text=label, width=6,
               command=lambda h=h, m=m: (
                   self._dur_h_var.set(str(h)), self._dur_m_var.set(str(m))
               )).pack(side=tk.LEFT, padx=2)
```

### 存储方式

DB 中存储总分钟数（字符串），如 `"60"`、`"30"`、`"90"`、`"120"`。

```python
# 加载
total_min = int(s.get_setting("default_duration", "60"))
self._dur_h_var.set(str(total_min // 60))
self._dur_m_var.set(str(total_min % 60))

# 保存
total_min = int(self._dur_h_var.get() or "0") * 60 + int(self._dur_m_var.get() or "0")
s.set_setting("default_duration", str(total_min))
```

### 读取逻辑（event_dialog.py）

```python
def _get_default_duration_minutes(self):
    if not self.db:
        return 60
    mode = self.db.get_setting("default_duration", "60")
    if mode == "custom":  # 旧版兼容
        return int(self.db.get_setting("default_duration_custom", "45"))
    try:
        return int(mode)
    except:
        return 60
```

结束时间 = 吸附后的开始时间 + `_get_default_duration_minutes()` 分钟。

### 预设按钮

| 按钮 | 小时 | 分钟 |
|------|------|------|
| 30分 | 0 | 30 |
| 1小时 | 1 | 0 |
| 1h30m | 1 | 30 |
| 2小时 | 2 | 0 |

---

## 泛型仓储模式（BaseRepository[T]）

### 设计目的

消除 ContactRepository 和 EventRepository 中重复的 CRUD 代码。

```python
class BaseRepository(Generic[T]):
    def __init__(self, table, model_cls, columns, insert_columns):
        # 子类只需提供表名、模型类、列列表
        self.db = Database()
        ...

    def add_or_update(self, entity: T) -> bool    # INSERT OR REPLACE
    def get_by_uid(self, uid: str) -> Optional[T]  # 查询单条
    def get_all(self) -> List[T]                   # 查询全部
    def delete(self, uid: str) -> bool             # 删除
    def count(self) -> int                         # 计数
```

### 子类示例

```python
class ContactRepository(BaseRepository[ContactModel]):
    def __init__(self):
        columns = ['selected', 'uid', 'full_name', 'email', 'phone', 'vcard', 'id', 'created_at', 'updated_at']
        insert_columns = [c for c in columns if c != 'selected']
        super().__init__('contacts', ContactModel, columns, insert_columns)
```

---

## 泛型服务基类（BaseService）

### 设计目的

统一 ContactService 和 EventService 的查询/删除/列表获取逻辑。

```python
class BaseService:
    def __init__(self, repo, changed_event, raw_field, list_fields):
        # repo: BaseRepository 实例
        # changed_event: 数据变更时发布的事件名称
        # raw_field: 原始数据字段名（如 "vcard" / "ical"）
        # list_fields: 列表显示的字段名元组
        ...

    def get_by_uid(self, uid: str) -> str | None       # 获取原始数据
    def get_list_data(self) -> list[tuple]              # 获取列表数据
    def get_all_raw(self) -> list[str]                  # 获取全部原始数据
    def get_selected_raw(self, uids: list) -> list[str] # 获取选中项的原始数据
    def delete(self, uid: str) -> bool                  # 删除并发布事件
    def count(self) -> int                              # 计数
```

### 单例模式

```python
class ContactService(BaseService):
    _instance = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        super().__init__(
            repo=ContactRepository(),
            changed_event=EVENT_CONTACTS_CHANGED,
            raw_field='vcard',
            list_fields=('selected', 'uid', 'full_name', 'email', 'phone', 'created_at', 'updated_at')
        )
```

> **注意**：Python 在 `__new__` 返回实例后会自动调用 `__init__`，单例模式会导致 `__init__` 被重复调用。通过在 `BaseService.__init__` 中加入 `_bs_initialized` 守卫解决。

---

## 事件总线（EventBus）

### 设计目的

实现模块间解耦的发布-订阅通信。

```python
# 常量
EVENT_CONTACTS_CHANGED, EVENT_EVENTS_CHANGED,
EVENT_SETTINGS_CHANGED, EVENT_SERVER_STATE_CHANGED

# 订阅
event_bus.subscribe(EVENT_CONTACTS_CHANGED, self.on_contacts_changed)

# 发布
event_bus.publish(EVENT_CONTACTS_CHANGED)
```

使用 `WeakMethod` 避免循环引用导致的内存泄漏。

---

## 三态排序系统

`BaseTreeTab.sort_tree(col)` 实现：

1. **首次点击** → 升序，表头显示 `列名 (↑升序)`
2. **再次点击同列** → 降序，表头显示 `列名 (↓降序)`
3. **第三次点击同列** → 取消排序，恢复默认顺序（自然 DB 顺序或 `DEFAULT_SORT_COL`）

时间列（`start`、`end`、`created_at`、`updated_at`）使用 `datetime.fromisoformat()` 比较，其他列使用字符串比较。

排序状态在数据刷新后通过 `_after_refresh()` 自动恢复。

---

## RobustVCardParser（策略模式）

当 `vobject.readOne()` 因数据损坏（如换行丢失）抛出 `ParseError` 时，回退到手动解析：

```python
class DecodingStrategy(ABC):
    @abstractmethod
    def decode(self, raw: str) -> str

class QuotedPrintableStrategy(DecodingStrategy): ...
class Base64Strategy(DecodingStrategy): ...
class PlainStrategy(DecodingStrategy): ...
```

`edit_contact` 和 `add_contact` 均使用此回退机制。

---

## 数据库层

### 数据库初始化

- WAL 模式（读写不阻塞）
- 线程安全（`threading.Lock`）
- 事务上下文管理器：`with self.db.transaction() as cursor:`
- `query()` / `query_one()` / `execute()` 便捷方法

### 表结构

```sql
settings (key TEXT PRIMARY KEY, value TEXT)          -- v2.0
contacts (selected, uid, full_name, email, phone,    -- v2.0
          vcard, id, created_at, updated_at)
events   (selected, uid, summary, dtstart, dtend,    -- v2.0
          ical, id, created_at, updated_at)
auth_logs (id INTEGER PRIMARY KEY, client_ip,         -- v2.2
           method, ...)
remote_connections (id INTEGER PRIMARY KEY            -- v2.5
                    AUTOINCREMENT, label TEXT, host TEXT,
                    port INTEGER, username TEXT,
                    password TEXT, protocol TEXT,
                    encoding TEXT)
```

- `selected` 是运行时列（UI 复选框），不参与 INSERT
- `created_at` / `updated_at` 由 Service 层在 `add_or_update` 时设置
- 数据库通过 `CREATE TABLE IF NOT EXISTS` + `ALTER TABLE` 迁移兼容旧库

### 自动备份（v2.6）

```python
# database/db_manager.py
class Database:
    def __init__(self, db_path: str):
        db_path_obj = Path(db_path)
        backup_path = db_path_obj.with_suffix(".db.bak")
        if db_path_obj.exists():
            shutil.copy2(db_path_obj, backup_path)
```

每次 `Database.__init__()` 启动时自动复制 `dav_data.db` → `dav_data.db.bak`。

### 数据库压缩（v2.7）

```python
def vacuum_full(self) -> int | None:
    """完整 VACUUM 重写数据库，释放所有空闲空间。
    
    安全说明：SQLite VACUUM 创建临时文件 → 复制数据 → 原子替换原文件。
    若中途崩溃或断电，原文件不受影响。
    """
```

- **自动压缩（启动时）**：`_vacuum_if_needed()` 在空闲页超过总页数 50% 且多于 100 页时自动执行全量 `VACUUM`（v2.7 改用全量 VACUUM 替代原 incremental_vacuum，后者对分散空闲页无效）
- **手动压缩**：在设置 → 备份与恢复中点击「压缩数据库」按钮，后台线程执行，模态进度窗防止重复操作
- **防重入**：`Database._vacuum_in_progress` 类级别标志，`vacuum_full()` 自身不通过 `execute()` 方法（避免 `threading.Lock` 不可重入死锁），直接操作 `self.conn.cursor()`

---

## UI Treeview 基类（BaseTreeTab）

### 功能

- 搜索栏（实时过滤，子类实现 `apply_filter`）(v2.0)
- 全选/反选（单击第一列复选框列头）(v1.2)
- 拖拽多选 + 自动加速滚动（`B1-Motion` → 边缘 10% 区域触发 `after(30ms)` 循环，越靠近边缘越快，1~50 行/tick）(v2.8)
- 增量式复选框同步（`_sync_checkboxes(uids=None)`，传 UIDs 时只更新指定行，不传时全量遍历）(v2.8)
- `_uid_to_item` / `_item_to_uid` 字典映射，避免 `tree.item()` Tcl 往返 (v2.8)
- 三态排序 (v2.0)
- 右键菜单（通过 `RightClickMenu`）(v2.0)
- 全局 `Ctrl+A` / `Delete` 快捷键 (v2.0)

### 大批量数据处理

`BaseTreeTab` 不再使用虚拟滚动（v2.8 之前 `PAGE_SIZE=500` 的窗口方案），而是全量数据一次性插入 Treeview，通过以下手段保证性能：

| 手段 | 说明 |
|------|------|
| `BATCH_SIZE=200` 分批异步插入 | `_batch_insert()` 每批插入 200 行，用 `after(1)` 调度下一批，初始加载不卡 UI |
| `_uid_to_item` / `_item_to_uid` 映射 | 在 `_batch_insert` 时建立，`_rerender` 时清空。UID ↔ item_id O(1) 双向查找，替代 `tree.item()` Tcl 调用 |
| `tree.set(column, value)` 单列写入 | 更新复选框时只写 `'selected'` 列，替代 `tree.item(values)` 读写全部列，Tcl 调用减半 |
| 增量式 `_sync_checkboxes(uids)` | 点击时只更新 `old_sel ^ new_sel` 变化的 UIDs；拖拽时只更新 `union(old_range, new_range)` 范围内的行 |
| `_drag_lo` / `_drag_hi` 范围追踪 | 拖拽期间跟踪已滚过的最大/最小行索引，确保复选框正确勾选/取消 |

### 拖拽自动加速滚动 (v2.8)

`TreeviewScroller.compute_scroll_units()` 根据鼠标在 Treeview 中的相对位置计算滚动速度：

```
深度 = (阈值 - 相对距离) / 阈值      # 0~1，越靠近边缘越大
脉冲数 = max(1, int(深度 * MAX_SCROLL_UNITS=50))
```

`_on_drag` 根据返回值调度 `after(30ms)` 定时循环 `_auto_scroll_tick()`，手离边缘即 `_stop_auto_scroll()` 取消定时器。

### 子类需覆盖

```python
COLUMNS = []          # 列名列表
HEADINGS = {}         # {列名: 显示标题}
DEFAULT_SORT_COL = '' # 默认排序列（空 = 自然顺序）

def apply_filter(self, query): ...   # 搜索过滤
def refresh_*(): ...                 # 数据刷新，末尾调用 self._after_refresh()
def get_column_width(self, col): ... # 自定义列宽
```

---

## 关键设计决策

| 决策 | 理由 |
|------|------|
| SQLite WAL 模式 | 读写不阻塞，适合桌面应用 |
| `INSERT OR REPLACE` 而非 `UPDATE` | 简化 upsert 逻辑，UID 唯一 |
| BaseRepository 泛型 + 列字符串 | 避免 ORM 依赖，保持轻量 |
| BaseService 单例 + `_bs_initialized` 守卫 | 解决 `__new__` + `__init__` 重复调用 |
| DAVHandler 类级属性注入 | `BaseHTTPRequestHandler.__init__` 签名固定，无法构造函数注入 |
| EventBus WeakMethod | 避免观察者-被观察者循环引用 |
| TimezoneHelper 类变量缓存 + `set_format` 清空 | 格式变更后自动重建，无需手动刷新 |
| 结束分钟 Combobox 保留 5 分钟步进 | 保持与开始分钟一致的用户体验 |
| `selected` 列运行时不入库 | 避免数据库冗余字段 |
| 设置使用 `display_map` 分离显示和存储 | UI 显示中文，DB 存英文，国际化友好 |
| 批量导入 `publish=False` + 最后一次性刷新 | 避免 N 次 event_bus 同步回调触发 N 次 `refresh_events` |
| `force=True` 参数覆盖内容相同的条目 | 满足用户 "覆盖已存在条目" 的主动选择 |
| ImportPreviewFrame 继承 BaseTreeTab 覆写 `_on_click` | 复用搜索/排序/复选框框架，只禁数据列勾选 |
| CompareDialog 双栏 + 下拉切换而不是 N 面板并列 | 处理 10+ 个重复时不炸屏 |
| 右键菜单切换 "覆盖" / "重置UID" | 让用户决定冲突条目是覆盖旧数据还是生成新 UID 共存 |
| EnhancedTooltip 无边框 Toplevel + Enter/Leave 事件 | 轻量悬浮提示，不依赖第三方库 |
| 导入方法 `_import_*` / `show_text_import` 抽到 BaseTreeTab | 消除 contacts_tab / calendar_tab 各 200+ 行重复代码 |
| event_dialog 常量全部抽离到 models/constants.py | 消除 settings_dialog 对 EventDialog 的导入依赖，SRP 更清晰 |
| ETag 通过 `hashlib.md5(raw)` 实时计算 | 无状态、零存储开销，内容变更 ETag 自然失效 |
| `Database.reset()` 类方法 | 仅在测试中重置单例，允许测试使用 `:memory:` 数据库 |
| 密码存储 PBKDF2-HMAC-SHA256 + 盐 | 纯 hashlib + secrets，零外部依赖 |
| MCP 令牌 `sha256("mcp:" + stored_hash)` 确定性派生 | 改密码自动刷新令牌，无需手动重置 opencode.json |
| IP 黑白名单白名单优先 + CIDR/通配符 | 非空时严格白名单模式，兼容子网和通配需求 |
| `ip_bypasses_auth()` 本机默认免密 + bypass_localhost 开关 | 开发调试体验友好，生产环境可关闭 |
| `log_auth()` 统一入口 | 集中记录鉴权事件，后续可扩展浏览器指纹等字段 |
| EnhancedTooltip.text 直接赋值可动态切换 | 无需销毁重建，适合状态驱动的提示场景 |
| vcard 序列化前关闭 `wacky_apple_photo_serialize = False` | 恢复 RFC 2426 规范的 75 字符行折叠，默认开启为兼容 Apple Address Book |
| `att.encoded = True` + `encoding_param='BASE64'` | 阻止 TextBehavior 对已 base64 的 ATTACH 值二次编码 |
| `_load_photo_from_vcard` 延迟到 `after_idle` 异步执行 | 避免大图同步处理阻塞主线程界面响应 |
| `show_raw` 优先使用 DB 缓存的 raw 数据而非 `serialize()` | 避免 vCard 带大 PHOTO/iCal 带大 ATTACH 时重序列化卡顿 |
| `_parse_server()` 自动补全协议和剥离 `user@` 前缀 | 用户可输入 `ftp://user@host`、`sftp://host`、`host` 等多种格式 |
| FTO/FTPS 编码选择（combo 列入 32 种编码） | 解决中文服务器文件名乱码问题 |
| `ftp_password` 独立存储且优先于 WebDAV 密码 | 允许 FTP 用户使用不同于 WebDAV 的密码 |
| FTPS 日志通过 `isinstance(handler, TLS_FTPHandler)` 标记 | 实现同端口同时支持 FTP 和 FTPS 的日志区分 |
| `remote_connections` 表持久化 FTP 连接 | 防止程序重启后连接信息丢失 |
| Canvas 滚动画布 + `itemconfig(inner_window, width=e.width)` | 确保滚动容器内框宽度与画布同步，避免水平填充异常 |
| Calendar 月视图通过 monkey-patch `_prev_month` 等 4 个方法同步下拉框 | 无需轮询，Calendar 内置导航点击后立即同步 |
| 多选下载单文件走 save 对话框、多文件走 save 目录 | 单文件给出默认文件名，多文件批量下载到文件夹 |
| WebDAV `/dav/` 使用 `xml.etree.ElementTree` 手动构建 XML | 零外部依赖，避免引入重量级 `wsgidav` |
| `webui/dist/` 纳入版本控制 | 用户免安装构建工具即可运行，`pip install` 后直接可用 |
| SPA 使用 hash 路由 `#/path` | 避免与后端 REST 路由冲突，无需服务端路由配合 |
| FileMountService 单挂载模式自动展平路径 | 兼容旧版单 `dav_root` 用户行为，升级无感 |
| `check_safety` 同时拦截 MCP 和 REST API | 单点防御，确保 AI 和 HTTP 客户端一视同仁 |
| gui 模式改为 FastAPI 统一运行时 | 消除两套服务器的维护成本，GUI 模式也能使用 Web 和 REST API |

---

---

## 导入预览系统

### 设计目的

文件/URL/剪贴板导入统一经过预览对话框，用户确认后再实际写入数据库。

导入流程方法 (`_import_file` / `_import_url` / `_import_clipboard` / `show_text_import` / `show_import_preview` / `_import_selected` / `_open_import_preview`) 均在 `BaseTreeTab` 中一次性实现，子类只需提供三个接口：

| 接口 | 用途 |
|------|------|
| `_import_add_item(raw, force, publish)` | 实际调用 `add_contact` / `add_event` |
| `_import_refresh_list()` | 导入完成后刷新列表 |
| `_parse_data_to_items(data)` | 解析原始数据为 item 字典列表 |

子类通过 `self._import_type = 'contacts' | 'events'` 区分导入类型。

### 流程

```
BaseTreeTab 共享方法:
_import_file / _import_url / _import_clipboard / show_text_import
  │
  ▼
_parse_data_to_items(data)  [子类实现]
  │  解析原始数据、提取 UID/title、查 DB 标记 is_new
  ▼
ImportPreviewDialog(items)
  │  ImportPreviewFrame（BaseTreeTab 子类）
  │  ✓ 复选框选择 | 右键切换覆盖/重置UID | 双击对比
  │  "选择推荐" / "覆盖已存在条目" / "全选" / "全不选"
  ▼
_import_selected(selected_items, source)
  │  ProgressWindow（进度条 + 详细日志）
  │  逐条调用 add_event/add_contact
  ▼
refresh_events() (仅一次)
```

### ImportPreviewFrame

继承 `BaseTreeTab`，覆写 `_on_click` 使数据列不改变复选框状态。提供：

| 方法 | 功能 |
|------|------|
| `_default_checked(it)` | 判断默认是否勾选：新条目 ✓，重复/已存在 ✗ |
| `_status_text(it)` | 显示 "新条目" / "已存在(覆盖)" / "重复(重置)" 等 |
| `selected_items()` | 返回当前勾选的 items |
| `select_recommended()` | 恢复推荐选择 |
| `_on_right_click()` | 弹出 "覆盖更新" / "重置UID" 右键菜单 |
| `_set_default_action(it)` | 根据冲突类型设置默认操作 |

### 重复 UID 冲突处理

两种冲突类型：

| 类型 | 标记 | 默认操作 |
|------|------|----------|
| 导入内同 UID（多个条目 ID 相同） | `has_dup=True`, `_dup_idx` | 第一个 `overwrite`，后续 `new_uid` |
| 与数据库已有条目 UID 相同 | `is_new=False` | `overwrite` |

用户可通过右键切换：
- **覆盖更新 (保留原UID)**: 调用 `add_event(raw, force=True)`, 覆盖数据库对应条目
- **重置UID (作为新条目)**: 生成新 UUID 替换 `UID:xxx`，作为全新条目导入

### CompareDialog

对比两个或更多同 UID 条目的差异：

- 左侧 Listbox：点击切换左侧版本
- 右侧双栏：两个可缩放文本面板 + 下拉选择版本 + ⇄ 交换按钮
- 颜色标记：`common` 灰色、`diff` 黄色背景、`unique` 蓝色背景、`struct` 灰色斜体
- 支持任意数量重复条目（通过双栏 + 下拉切换，而非 N 面板并列）

---

## 增强批量导入（add_event/add_contact 参数）

### `force` 参数

```python
def add_event(self, ical_data: str, force: bool = False, publish: bool = True)
def add_contact(self, vcard_data: str, force: bool = False, publish: bool = True)
```

| 参数 | 默认值 | 效果 |
|------|--------|------|
| `force=False` | 内容相同时返回 `"unchanged"`, 跳过写入 |
| `force=True` | 即使内容完全相同也标记为 `"updated"`, 覆盖写入 DB |
| `publish=True` | 写入后同步发布 `EVENTS_CHANGED` / `CONTACTS_CHANGED` |
| `publish=False` | 不发布事件, 适合批量导入（最后手动刷新一次） |

### 性能优化

批量导入时（`_import_selected`）：
1. `publish=False` 避免每次写入都触发 `refresh_events()`（全表查询 + tkinter 树重建）
2. 日志每 10 条批量 flush 到 tkinter 主线程；进度条逐条更新
3. 最后一次性调用 `self.refresh_events()`

---

## DAV 服务器（dav_server.py）

> v3.2 起生产环境统一走 `personaldavd/dav.py` 的 ASGI 路由。`network/dav_server.py` 仅保留给旧版兼容与 `tests/test_dav_protocol.py` 使用；MCP 的服务器启停已改用 `DaemonServer`，不再启动该旧服务。

### 端点路由 (v2.1)

| 路径前缀 | 服务 | 资源类型 |
|----------|------|----------|
| `/contacts/` | `ContactService` | CardDAV (text/vcard) |
| `/events/` | `EventService` | CalDAV (text/calendar) |
| `/` | 静态 HTML | 信息页 |

### HTTP 方法状态

| 方法 | 功能 | 备注 |
|------|------|------|
| `GET` | 读取单个资源或集合 | 返回 `ETag` 头 |
| `HEAD` | 仅返回元数据 | 返回 `Content-Length` + `ETag` |
| `PUT` | 创建/更新资源 | 返回 `ETag` 头 |
| `POST` | 创建资源 | 返回 `ETag` 头 |
| `DELETE` | 删除资源 | — |
| `PROPFIND` | 属性查询（WebDAV） | 返回资源类型、ETag、子资源列表 |
| `OPTIONS` | 查询服务器能力 | 按路径返回 `addressbook` / `calendar-access` |
| `REPORT` | 批量查询（v2.6） | 处理 `addressbook-multiget` / `calendar-multiget` |
| `COPY` | 复制资源（v2.6） | 支持文件（`/dav/`）和资源（`/contacts/`、`/events/`） |
| `MOVE` | 移动资源（v2.6） | 同上 |

### PROPFIND (v2.1)

返回标准 WebDAV 多状态响应，包含：

- `<D:resourcetype>` — `<C:addressbook/>` 或 `<C:calendar/>`
- `<D:getetag>` — 每个资源的 MD5 ETag
- `<D:getcontenttype>` — MIME 类型
- `<D:getcontentlength>` — 大小
- `<C:getctag>`（v2.6） — 集合 CTag，基于所有子资源 ETag 的哈希值，提升 CalDAV 客户端同步效率

支持 `Depth: 0`（仅自身）和 `Depth: 1`（含子资源）。

### REPORT 请求示例（v2.6）

```xml
<?xml version="1.0" encoding="utf-8" ?>
<C:addressbook-multiget xmlns:C="urn:ietf:params:xml:ns:carddav">
  <A:prop xmlns:A="DAV:">
    <A:getetag/>
    <C:address-data/>
  </A:prop>
  <A:href>/contacts/uid-1.vcf</A:href>
  <A:href>/contacts/uid-2.vcf</A:href>
</C:addressbook-multiget>
```

### 鉴权

`_check_auth()` 在每个 `do_*` 方法开头调用，处理流程（按顺序）：

1. **URL 鉴权（仅 `/attachments/`）** — 若 `url_auth_enabled=True`，要求请求携带 `?token=&ts=&nonce=` 参数。通过 MD5 签名 + 时间窗口校验后直接放行（跳过其余鉴权）
2. **Referer 鉴权** — 若 `referer_enabled=True`，校验 `Referer` 头是否在白名单前缀中，不匹配则 403
3. **远程鉴权** — 若 `remote_auth_enabled=True`，POST JSON 到远程 URL：`{"path","method","headers","client_ip","timestamp"}`。返回 `allow`/`ok`/`true`/`1`/`yes` 表示允许，此时跳过密码校验
4. **IP 访问控制** — 调用 `AuthService().check_ip(client_ip)`，被拒绝时 `log_auth()` 记录并返回 403
5. **密码开关** — 未设密码直接放行
6. **免密码 IP** — 调用 `AuthService().ip_bypasses_auth(client_ip)`，命中则放行 + 记录 `"免密 IP"`
7. **Basic Auth 校验** — 解析 `Authorization` 头，密码错误/格式错误/缺失均返回 401 + `WWW-Authenticate` 头

每次鉴权结果（成功/失败/拒绝/免密）均通过 `log_auth()` 记录，含客户端 IP 和 User-Agent。

### ETag (v2.1)

通过 `BaseService.get_etag(uid)` 计算：

```python
def get_etag(self, uid: str) -> str | None:
    raw = self.get_by_uid(uid)
    if raw is None:
        return None
    return f'"{hashlib.md5(raw.encode("utf-8")).hexdigest()}"'
```

在 `GET` / `HEAD` / `PUT` / `POST` 响应中返回 `ETag` 头，支持客户端条件请求。

---

## 统一鉴权系统（services/auth_service.py）

### 设计目的

统一密码管理，一个密码同时保护 WebDAV、MCP 等所有服务。密码通过 PBKDF2-HMAC-SHA256（600,000 轮）加盐哈希后存储。

### 存储 (v2.2)

| 设置键 | 格式 | 示例 |
|--------|------|------|
| `access_password_hash` | `salt$hash` | `a1b2c3...$e4f5g6...` |

空值 = 未设置密码（鉴权关闭）。

### MCP 令牌 (v2.2)

令牌通过 `sha256("mcp:" + stored_hash)` 派生，确定性生成。更改密码自动刷新令牌。

### IP 访问控制 (v2.2)

| 设置键 | 作用 | 规则 |
|--------|------|------|
| `ip_whitelist` | 白名单 | 非空时仅允许名单内 IP，其余 403 |
| `ip_blacklist` | 黑名单 | 白名单通过后再检查，命中则 403 |
| `bypass_localhost` | 本机免密开关 | `"True"`/`"False"`，默认开启 |
| `ip_bypass_auth` | 自定义免密码 IP | 这些 IP 访问时不需密码验证 |

IP 匹配支持三种格式：
- **精确 IP** — `192.168.1.1`
- **CIDR** — `192.168.1.0/24`
- **通配符** — `192.168.*`

### 鉴权日志 (v2.2)

所有鉴权事件通过 `AuthService.log_auth(success, client_ip, method, extra)` 统一记录：

| 参数 | 示例 | 说明 |
|------|------|------|
| `success` | `True` / `False` | 登录成功或失败 |
| `client_ip` | `192.168.1.100` | 客户端 IP，可溯源 |
| `method` | `"WebDAV"` / `"MCP"` | 协议标识 |
| `extra` | `"UA=Mozilla..."` 或 `"免密 IP"` | 附加信息 |

成功事件写 `logger.info()`，失败事件写 `logger.warning()`。

### 免密码 IP

`ip_bypasses_auth(client_ip)` 检测流程：
1. `bypass_localhost=True` 且为本机（`127.0.0.1` / `::1` / `localhost`）→ 免密
2. `ip_bypass_auth` 列表中有匹配 → 免密
3. 否则需要密码

WebDAV `_check_auth()` 和 MCP 中间件均在密码/令牌校验前调用此方法，命中则直接放行并记录 `"免密 IP"`。

### TOTP 双因素认证（v2.5，已移除）

TOTP 在 v2.5 开发中实现并随后移除。原因：设置对话框保存后重开时 UI 不刷新（`_on_totp_toggle` 在 `_totp_verified=True` 时直接 return，跳过了 `_update_totp_ui_state`/`_update_totp_display`），且保存时 `AuthService().is_enabled()` 条件不满足导致配置无法持久化。

移除范围：
- `auth_service.py`：全部 TOTP 方法 + `hmac`/`struct`/`time`/`base64` 导入
- `settings_dialog.py`：全部 TOTP UI（8 个方法）
- 迁移：`s.set_setting("totp_secret", "")`

### 协议适配表

| 服务 | 认证方式 | 凭证来源 |
|------|---------|----------|
| WebDAV (HTTP) | `Basic Auth` | 任意用户名 + 密码 |
| MCP (SSE) | `Bearer Token` | 从设置页复制 |

### 扩展指南

添加新服务时，调用 `AuthService().verify_password(password)` 或 `verify_mcp_token(token)` 即可。如需 IP 控制，在请求入口处依次调用 `check_ip(client_ip)` → `ip_bypasses_auth(client_ip)` → `verify_*()` → `log_auth()`。

### URL 鉴权（v2.8）

用于保护附件下载链接不被盗用。令牌生成和校验逻辑均在 `AuthService` 中：

```python
def generate_url_token(path: str) -> (token, ts, nonce):
    secret = get_url_auth_secret()          # 首次自动生成，存入 DB
    ts = str(int(time.time()))
    nonce = secrets.token_hex(8)
    raw = f"{secret}|{ts}|{nonce}|{path}"
    token = hashlib.md5(raw).hexdigest()
    return token, ts, nonce

def verify_url_token(path, token, ts, nonce) -> bool:
    expected = md5(secret | ts | nonce | path)
    compare_digest(expected, token)         # 防时序攻击
    now - int(ts) <= expiry(默认300s)       # 时间窗口校验
```

令牌通过 `?token=&ts=&nonce=` 追加到附件 URL 末尾，`ical_builder.py` 的 URI 模式自动生成。`AuthMiddleware.check_auth()` 对 `/attachments/` 路径自动校验，通过后直通（跳过密码）。

### Referer 鉴权（v2.8）

白名单前缀匹配，支持多行配置（每行一个，匹配开头）：

```python
def check_referer(referer: str) -> bool:
    for pattern in referer_whitelist:
        if referer.startswith(pattern.rstrip('/')):
            return True
    return False
```

在 `AuthMiddleware.check_auth()` 中于 URL 鉴权之后、远程鉴权之前执行。

### 远程鉴权（v2.8）

将请求全文转发到外部 HTTP 服务验证，可作为替代密码校验的鉴权方式：

```
POST {remote_auth_url}
Content-Type: application/json

{
  "path": "/contacts/uid.vcf",
  "method": "GET",
  "headers": {"User-Agent": "...", "Referer": "..."},
  "client_ip": "192.168.1.100",
  "timestamp": 1717000000
}
```

响应必须是 HTTP 200，Body 为 `allow` / `ok` / `true` / `1` / `yes`（大小写不敏感）表示放行，其余拒绝。通过后跳过密码校验。

### 远程连接密码加密（v2.6）

`utils/crypto.py` 使用 cryptography 库的 Fernet（AES-128-CBC）加密 `remote_connections` 表中的密码字段：

- 密钥文件 `remote_connections.key` 自动生成于 `data/` 目录
- 加密/解密在 `remote_tab.py` 的 INSERT / UPDATE / SELECT 操作中透明完成
- 数据库存储为 base64 密文，不暴露明文

### FTP/SFTP 密码验证统一（v2.6）

`AuthService.verify_ftp_password()` 同时处理两种协议栈：
- `pyftpdlib` → `AuthServiceAuthorizer`
- `paramiko` → `SFTPAuthInterface.check_auth_password`

消除重复的密码校验逻辑，统一走 PBKDF2 哈希验证。

### 代码安全清理（v2.6）

- **裸 `except:` 全面消除**：20 处替换为 `except Exception:`，避免 `KeyboardInterrupt` / `SystemExit` 被意外吞没
- **`SOFTWARE_NAME` 统一**：所有遗留的 `"PrivateDAV"` 字符串替换为 `config.SOFTWARE_NAME`

---

## MCP 服务器（services/mcp_server.py）

### 设计目的 (v2.2)

MCP（Model Context Protocol）服务器允许 AI 助手（opencode、Claude 等）直接调用 PersonalDAV 的内部服务层，无需模拟 HTTP 请求。集成到 GUI 程序中，以 SSE 协议在后台线程运行。

### 架构

```
AI / opencode
    │  MCP 协议 (SSE, http://127.0.0.1:8100/sse)
    ▼
MCPServer (FastMCP + Uvicorn)
    │  后台线程，非阻塞
    ▼
ContactService / EventService / SettingsService
    │  publish=False（避免从后台线程触发 tkinter 回调）
    ▼
Database 单例（threading.Lock 保护）
```

### 类方法

```python
class MCPServer:
    def start(self, host="127.0.0.1", port=8100) -> bool   # 启动 SSE 服务器
    def stop(self) -> None                                   # 停止服务器
    @property
    def is_running(self) -> bool                             # 查询运行状态
```

`start()` 在 daemon 线程中依次执行：工具注册 → `sse_app()` 构建 → `uvicorn.Server.run()`，调用后立即返回，不阻塞主线程。`stop()` 设置 `should_exit = True`。

### 暴露的工具（共 80 个）

#### DAV 核心工具（16 个）

| 工具 | 类别 | 说明 |
|------|------|------|
| `server_start(port)` | 服务端管理 | 后台启动统一 `DaemonServer`（HTTP/WebUI/REST/MCP）；port=0 时使用设置中的端口 |
| `server_stop()` | 服务端管理 | 停止统一服务器 |
| `server_status()` | 服务端管理 | 查询运行状态，返回真实 `http_port` / `ssl_port` |
| `list_contacts()` | 联系人 | 列出所有联系人摘要 |
| `get_contact(uid)` | 联系人 | 获取联系人完整 vCard |
| `create_contact(vcard_data)` | 联系人 | 从 vCard 创建联系人 |
| `create_contact_v2(name, email, phone)` | 联系人 | 通过结构化参数创建联系人，无需手动拼接 vCard |
| `update_contact(uid, vcard_data)` | 联系人 | 强制覆盖更新联系人 |
| `delete_contact(uid)` | 联系人 | 删除联系人 |
| `list_events()` | 日历 | 列出所有事件摘要 |
| `get_event(uid)` | 日历 | 获取事件完整 iCalendar |
| `create_event(ical_data)` | 日历 | 从 iCal 创建事件 |
| `update_event(uid, ical_data)` | 日历 | 强制覆盖更新事件 |
| `delete_event(uid)` | 日历 | 删除事件 |
| `get_config()` | 系统 | 返回配置（名称/版本/数量等） |
| `dav_health_check(base_url)` | 系统 | OPTIONS + PROPFIND + GET 端点验证（含 `/dav/`） |

#### v3.5 系统与智能工具（4 个）

| 工具 | 说明 |
|------|------|
| `get_system_health()` | 统计 + CPU/内存/网络/请求指标 |
| `get_system_metrics()` | 仅实时资源与请求指标 |
| `suggest_event_times(date_from, date_to, ...)` | 推荐空闲时间，展开重复日程并避开跨天事件 |
| `recognize_business_card(image_path / image_base64)` | 可选 OCR 名片识别，返回预填字段 |

#### v3.5 文件与回收站工具（13 个）

| 工具 | 说明 |
|------|------|
| `file_read_text(path)` | 读取文本文件内容、编码、大小和换行格式 |
| `file_save_text(path, content, encoding, expected_mtime)` | 保存文本文件，保留原换行格式并支持冲突检测 |
| `file_delete(path, confirmed)` | 把文件或目录移到回收站（可恢复） |
| `file_archive_list(path, password)` | 列出 zip/tar/7z/rar 压缩包内容 |
| `file_archive_preview(path, entry, password)` | 预览压缩包内文本或图片 |
| `file_archive_extract(path, entry, password, target_dir, overwrite, confirmed)` | 提取压缩包内单个文件 |
| `trash_list()` | 列出回收站条目 |
| `trash_restore(uuid, target_path, conflict_strategy, confirmed)` | 还原回收站条目 |
| `trash_delete(uuid, confirmed)` | 永久删除单个回收站条目 |
| `trash_clear(confirmed)` | 清空回收站 |
| `mount_list()` | 列出挂载点及空间配额 |
| `mount_set_quota(name, quota_mb, confirmed)` | 设置或清除挂载空间上限 |
| `media_info(path)` | 读取媒体时长、编码、原生播放与转码信息 |

#### v4.0 用户管理工具（4 个）

| 工具 | 说明 |
|------|------|
| `user_list()` | 列出用户（不返回密码哈希） |
| `user_create(username, password, role, display_name, quota_mb)` | 创建用户；第一位用户必须是管理员 |
| `user_update(user_id, display_name, role, password, is_active, quota_mb)` | 修改用户资料、角色、密码、状态和配额 |
| `user_delete(user_id, confirmed)` | 删除用户并清理其 API 令牌（需确认） |

#### FTP/SFTP 服务器管理（3 个）(v2.5)

| 工具 | 说明 |
|------|------|
| `ftp_servers_start()` | 启动 FTP/FTPS/SFTP/TFTP 文件传输服务 |
| `ftp_servers_stop()` | 停止所有文件传输服务 |
| `ftp_servers_status()` | 查询文件服务运行状态 |

#### FTP/SFTP 文件操作（7 个）

| 工具 | 说明 |
|------|------|
| `ftp_list_dir(host, port, username, password, path, protocol, encoding)` | 浏览远程目录 |
| `ftp_download(host, ..., remote_path, local_path)` | 下载远程文件到本地 |
| `ftp_upload(host, ..., local_path, remote_path)` | 上传本地文件到远程 |
| `ftp_delete(host, ..., path)` | 删除远程文件 |
| `ftp_rename(host, ..., old_path, new_path)` | 重命名远程文件或目录 |
| `ftp_mkdir(host, ..., path)` | 创建远程目录 |
| `ftp_rmdir(host, ..., path)` | 删除远程空目录 |

#### SMB 服务管理（3 个）

| 工具 | 说明 |
|------|------|
| `smb_servers_start()` | 启动 SMB/CIFS 文件共享服务 |
| `smb_servers_stop()` | 停止 SMB/CIFS 文件共享服务 |
| `smb_servers_status()` | 查询 SMB/CIFS 服务运行状态 |

#### SMB 浏览（2 个）

| 工具 | 说明 |
|------|------|
| `smb_list_shares(host, username, password)` | 列出 SMB 共享 |
| `smb_list_files(host, share, path, username, password)` | 列出 SMB 目录文件 |

#### WebDAV 文件操作（5 个）

| 工具 | 说明 |
|------|------|
| `dav_list_files(base_url)` | 列出 WebDAV 目录 |
| `dav_upload(base_url, local_path, remote_path)` | 上传文件到 WebDAV |
| `dav_download(base_url, remote_path, local_path)` | 从 WebDAV 下载文件 |
| `dav_delete(base_url, path)` | 删除 WebDAV 文件/目录 |
| `dav_mkdir(base_url, path)` | 创建 WebDAV 目录 |

所有写入操作使用 `publish=False`（不触发 tkinter 事件循环），GUI 通过标签切换自动刷新。

### 工具模块化（v2.6）

v2.6 将工具从 `services/mcp_server.py`（824 行）拆分为 7 个独立模块，入口仅保留注册与启动逻辑（120 行）：

```
mcp_tools/
├── __init__.py       # 导出 all_tools 列表
├── _state.py         # 惰性 getter：get_contact_svc / get_event_svc / get_ftp_svc
├── helpers.py        # serialize_model / make_summary
├── server_tools.py   # 3 个工具
├── contact_tools.py  # 6 个工具（含 create_contact_v2）
├── event_tools.py    # 5 个工具
├── config_tools.py   # 2 个工具
├── webdav_tools.py   # 5 个工具
├── ftp_tools.py      # 10 个工具
└── smb_tools.py      # 5 个工具
```

优势：职责清晰、可单独测试、无需启动完整 GUI。

### 启动优化（v2.7）

v2.7 进一步优化启动速度：

1. **工具注册延迟到 `start()` 时**：`MCPServer.__init__()` 不再调用 `_register_tools()`，仅在 `start()` 方法中注册。创建 MCPServer 对象几乎零成本。
2. **后台线程注册**：`start()` 将工具注册 + `sse_app()` 构建 + `uvicorn.Server.run()` 全部放入后台 `daemon` 线程执行，`start()` 瞬间返回，不阻塞主线程。
3. **惰性服务实例化**：`mcp_tools/_state.py` 的 `CONTACT_SVC` / `EVENT_SVC` / `FTP_SVC` 改为 `get_contact_svc()` / `get_event_svc()` / `get_ftp_svc()` 惰性 getter，首次调用时才创建单例。
4. **防重复注册**：`_tools_registered` 标记确保 `_register_tools()` 只执行一次。

### 鉴权中间件

MCP 服务器通过 `_AuthASGIMiddleware`（原生 ASGI 中间件，兼容 SSE 流式响应）拦截 `/sse` 和 `/messages/` 路径，处理流程：

1. **IP 访问控制** — `check_ip(client_ip)`，拒绝时返回 403 + 记录日志
2. **密码开关** — 未设密码直接放行
3. **免密码 IP** — `ip_bypasses_auth(client_ip)`，命中则放行 + 记录 `"免密 IP"`
4. **Bearer Token 校验** — 解析 `Authorization` 头，缺失返回 401，无效返回 401 + 分别记录失败日志
5. **成功** — 记录 `log_auth(True, ...)`

所有鉴权事件（成功/失败/拒绝/免密）统一通过 `AuthService.log_auth()` 写入日志。

### 集成方式（v2.7 惰性创建）

```python
# app.py — 自动启停（v2.7：MCPServer 惰性创建）
self.mcp_server = None
self._sync_mcp_server()           # 读取 mcp_enabled 设置决定启停
event_bus.subscribe(EVENT_SETTINGS_CHANGED, self._sync_mcp_server)

def _sync_mcp_server(self):
    enabled = ...
    if enabled:
        if self.mcp_server is None:
            from services.mcp_server import MCPServer
            self.mcp_server = MCPServer()  # 轻量：只创建 FastMCP，不注册工具
        if not self.mcp_server.is_running:
            self.mcp_server.start(...)     # 后台线程：注册 + SSE + uvicorn
    elif self.mcp_server is not None and self.mcp_server.is_running:
        self.mcp_server.stop()
```

用户在设置界面勾选「启用 MCP 服务」→ 保存后，`EVENT_SETTINGS_CHANGED` 被发布，`_sync_mcp_server()` 动态启动或停止后台服务器。启用前 MCPServer 对象不存在，零内存开销。

### v3.0 集成模式（personaldavd）

在无界面守护进程模式下，MCP 直接挂载到 FastAPI 应用中：

```python
# daemon.py
from .mcp import create_mcp_app
app.mount("/mcp", create_mcp_app(), name="mcp")
```

`create_mcp_app()` 创建 FastMCP 实例，注册全部 80 个工具，调用 `sse_app()` 返回 Starlette ASGI 子应用。该子应用通过 `app.mount()` 挂载到 `/mcp` 前缀下，与 DAV 路由、REST API 共享同一端口和鉴权中间件。

路径变化：`/sse` → `/mcp/sse`，`/messages/` → `/mcp/messages/`。

### 独立运行

```bash
python -m services.mcp_server        # 默认 8100 端口
python -m services.mcp_server --port 8100
```

### 配置 opencode

```json
{
  "mcp": {
    "personal-dav": {
      "type": "remote",
      "url": "http://127.0.0.1:8100/sse"
    }
  }
}
```

---

## 单元测试

运行方式：

```bash
pytest tests/ -v -q
```

### 测试结构（共 195 项，325 个子测试；不含 MCP/DAV/无头脚本）

| 文件 | 测试内容                                                                       |
|------|----------------------------------------------------------------------------|
| `test_config.py` | 验证配置常量（名称、版本、默认路径等）(v2.1)                                                  |
| `test_base_service.py` | 测试 `BaseService` 全部公有方法（CRUD、ETag、列表查询）(v2.1)                              |
| `test_fuzzing.py` | 模糊测试：65 种变异输入 × 5 解析入口（vobject vCard/iCal、手动解析、service 入口）= 325 子测试 (v2.5) |
| `test_memory_leak.py` | 重复创建/销毁 tkinter widget 验证无内存泄漏（tracemalloc + gc 对象追踪）(v2.5)                |
| `test_ui_english_runtime.py` | 英文模式下实际创建 17 个主要桌面窗口（含回收站）并递归扫描可见静态文本，禁止残留中文；主窗口各标签页与日历月视图（tkcalendar locale 切换）另行巡检通过 (v4.0) |
| `test_ui_snapshot.py` | 像素截图对比 + GUI 控件结构验证；`SNAPSHOT_UPDATE=1` 更新参考图 (v2.5)                       |
| `_run_mcp_tools_check.py` | MCP 全部 80 个工具的内部端到端测试 (v2.1创建16个，v2.2增加到33个，v2.5增加到32个，v3.2增加到41个，v3.5增加到58个，v4.0增加到62个) |
| `test_media_service.py` | Range 206 解析、媒体 MIME、原生播放与转码标记 |
| `test_ffmpeg_manager.py` | 自定义路径优先、系统 PATH 回退、zip/tar.xz 提取、平台下载地址、禁用自动下载时不启动 (v3.5) |
| `test_path_helper.py` | 项目搬家后旧 FTP/SFTP/TFTP 路径按项目名映射到新目录，目标不存在时保持原值 (v3.5) |
| `test_pinyin_helper.py` | 中文姓名单姓/复姓/多音字姓氏/空格分隔/西文姓名转名字与姓氏拼音 (v3.5) |
| `test_contact_dialog_raw.py` | 新建联系人可预览实时生成的 vCard，OCR 字段预填，一键拼音写入两个拼音框 (v3.5) |
| `test_http_helpers.py` | 中文文件名 Content-Disposition 使用 RFC 5987，响应头可 latin-1 编码 (v3.5) |
| `test_plugin_system.py` | 插件清单扫描、按需加载、启用状态持久化、事件订阅/卸载、故障隔离、路径越界拦截、热重载、警告/未读记录与重扫状态保留、插件设置键暴露 (v4.0) |
| `test_log_i18n.py` | 英文界面日志翻译：扫描全部中文日志模板确保都有英文翻译、英文译文不含中文且占位符数量一致、登录日志动态格式翻译 (v4.0 新增) |
| `test_plugin_integrations.py` | MQTT 负载格式、S3 只读 Provider 列表/读取与 VFS 自定义 Provider 根入口/注销 (v4.0) |
| `test_backup_service.py` | 加密备份往返、未加密备份、指纹跳过未变化数据和保留数量清理 (v4.0) |
| `test_vfs.py` | VFS 路径标准化、本地/远程 Provider、只读保护、根目录合并与自定义 Provider 注册 (v4.0) |
| `test_users.py` | 多用户角色作用域、旧数据归属、同 UID 跨用户隔离、管理员全量可见与视角过滤、文件目录/配额、文件挂载按用户隔离、无归属数据归还管理员、旧表结构迁移和末位管理员保护 (v4.0) |
| `test_mcp_user_tools.py` | MCP 用户创建/列表/更新/删除工具 (v4.0) |
| `test_totp.py` | RFC 6238 向量、时间窗口、验证码/恢复码和双重验证开关 (v4.0) |
| `test_file_versions.py` | 文件历史版本快照、读取、还原、删除、用户隔离和数量上限 (v4.0) |
| `test_shares.py` | 下载分享、上传请求、次数限制、密码和用户隔离 (v4.0) |
| `test_webauthn.py` | WebAuthn 注册/断言验证、挑战校验、来源校验、用户隔离和请求头 RP 推断 (v4.0) |
| `test_mcp_security_tools.py` | MCP 双重验证、文件历史版本和公开分享工具 (v4.0) |
| `test_startup_helpers.py` | ???????????????????? `ui_language` ??????????????????????? (v4.0) |
| `test_preview_formats.py` | TIFF/TGA 预览转 PNG，AC3/DTS/MP2/M4R/WV/SWF 识别为媒体 (v3.5) |
| `test_remote_browse_service.py` | `/@remote` 路径拆分与远程连接列表 |
| `test_remote_mount_rows.py` | 远程连接表格补齐用户名列，SMB/连接记录列值顺序正确 (v3.5) |
| `test_webui_i18n.py` | WebUI 中英文语言文件 key 一致性、引用 key 完整性、Vue 模板可见文本/属性无原始中文扫描、使用 `tr()` 的文件必须导入或定义翻译函数，以及 i18n 回退链和开发者模式实现检查 (v4.0) |
| `test_api_error_i18n.py` | API 中文错误 detail 按 Accept-Language: en 翻译为英文，动态模式消息和未知消息原样保留；并扫描 personaldavd/services 中所有中文 HTTPException detail 是否都有英文翻译 (v4.0) |
| `test_desktop_i18n.py` | 桌面端 `ui/i18n.py` 语言切换、设置读取、未知 key 回退、中英文词典 key 一致性、`ui/` 内字面量 `tr()` key 及设置项/下拉选项动态 key 完整性扫描，并禁止字符串中残留字面量 `tr('...')` (v4.0) |
| `desktop i18n` | `ui/i18n.py` 使用 `ui_language` 设置（zh/en）；主窗口菜单/标签/状态栏、`contacts_tab.py`（含列表列标题、分组筛选与按钮/提示）及 `contact_dialog.py`、`event_dialog.py` 静态界面标签、`calendar_tab.py`（含列标题、筛选、议程/月视图切换与月份名）、`files_tab.py`（含列标题、挂载点操作、文件操作提示与右键菜单）、`server_tab.py`（含服务控制、状态与客户端配置信息）、`settings_security.py`（密码/IP/频率/URL/Referer/远程鉴权与用户账户）、回收站/挂载/关于/文本导入/确认对话框、进度窗口、右键菜单、状态栏、启动画面、`base_tab.py`（搜索/排序/导入流程）以及管理员创建和首次启动向导、`settings_reminders.py` 与 `detailed_reminder_editor.py`、`remote_mount_manager.py`、`remote_file_ops.py`、`remote_tab.py`、`webdav_import_dialog.py`、`import_preview_dialog.py`、`user_manager_dialog.py` 界面标签已接入 `tr()`（角色显示名随语言切换，存储值仍为 admin/editor/viewer）；`settings_dialog.py` 已完成标签页/底部按钮、服务器/日历/日志/MCP/搜索/媒体/文件挂载/审计日志/插件页、令牌弹窗、保存/重置/备份/压缩/SSL 提示及全部 `SettingDef` 标签与 MCP 工具列表；证书生成/失败提示、证书状态和 OpenSSL 手动创建指引长文本也已完成；设置项下拉选项通过 `OPTION_KEYS` / `_opt_display()` / `_opt_raw()` 做显示值与存储值映射（显示英文、保存原始中文/数据库值）；WebUI 已移除 `src/locales/legacy-en.json`，`translateText()` 只查 `en.json` 作为兜底，不再维护中文原文到英文的兼容映射；拖拽导入按 Notebook 控件身份判断联系人/日历标签页，不依赖被翻译的标签文字；`detailed_reminder_editor.py` 的提醒类型通过 `_rem_display()` / `_rem_raw()` 映射，保存时仍使用 DISPLAY/AUDIO/EMAIL 动作值；`event_dialog.py` 的状态/重复/结束条件/透明度/自定义频率/快速时长通过 `_opt_display()` / `_opt_raw()` 映射，提醒列表的触发时间与动作摘要、预设提醒列表通过共享 `ui/preset_i18n.py`（`preset_display()` / `preset_raw()`）按当前语言显示，读写保持原始值；`settings_reminders.py` 的预设/默认勾选列表与快捷按钮复用同一映射，自定义默认提醒摘要按当前语言格式化，`_build_simple` 用 `tr('setting.' + key, default=d.label)` 支持逐项迁移，未迁移项仍回退中文（预设提醒时间为存储值，保持原样）（重复规则/状态/持续时间的内部存储值仍保持中文以兼容数据格式），语言菜单切换后重启生效；其余页面逐步迁移 |
| `test_mcp_file_tools.py` | MCP 文本读写、压缩包、回收站、挂载配额和媒体信息工具 (v3.5) |
| `_run_mcp_http_check.py` | MCP 全部工具 HTTP/SSE 端到端测试（无密码 + 有密码两轮，走真实 SSE 协议）(v2.2)                      |
| `test_mcp_auth_http.py` | MCP 鉴权中间件 HTTP 测试：401/403/200 状态码、黑白名单、免密 IP、日志落盘 (v2.3)                   |
| `test_api_scopes.py` | 令牌作用域映射、未分类 API fail-closed、MCP 路径隔离、敏感设置脱敏 (v3.4)                        |
| `test_trash_retention.py` | 回收站固定/自定义保留天数、非法值回退、按自定义天数清理 (v3.4)                                |
| `test_webui_parity.py` | 联系人分组筛选、重复日程 `EXDATE` 往返、Apple 配置实际端口与二维码生成 (v3.4)                        |
| `test_file_content.py` | 文本读写往返、CRLF 换行保留、目标编码无法表示字符时拒绝保存、二进制文件拒绝、zip 内部结构浏览与文本预览 (v3.5) |
| `test_file_mount_service.py` | 多挂载点根目录解析、单挂载点判断、`RLock` 重入回归 (v3.4)                                      |
| `test_stats_service.py` | 多挂载点统计、配额与超限标记、容量/其他/剩余字段 (v3.4)                                        |
| `test_system_metrics.py` | 请求计数/失败数/活跃会话、CPU/内存/网络快照字段 (v3.5)                                          |
| `test_ocr_service.py` | 名片文本字段提取、姓名/公司/职位区分、缺失字段 (v3.5)                                           |
| `test_scheduling_service.py` | 空闲时段围绕已有会议生成、周末跳过、非法范围校验 (v3.5)                                         |
| `_run_headless_check.py` | 无头模式 `--db-path/--data-dir/--dav-root`、回收站/附件目录、FTS5 新建与搜索 (v3.4)                |

### 运行全部测试

```bash
python tests/run_all.py
```

依次执行：pytest 单元测试 → MCP 内部工具检查 → MCP HTTP 工具检查 → MCP 鉴权测试 → DAV 协议检查 → 无头环境与 FTS5 检查。

### 测试隔离

- `tests/conftest.py:pytest_sessionstart` 统一初始化临时数据库
- 独立脚本启动时调用 `tests/_test_db.py:init_temp_db()`，绝不读写用户真实 `data/dav_data.db`
- `test_base_service.py` / `test_fuzzing.py` 仍在 `setUpClass` 使用 `:memory:`，测试之间互不干扰
- 自定义 `_TestRepo` / `_Item` 避免对真实模型的依赖
- HTTP 测试使用独立端口（8101、8102），互不冲突

---

## 内存泄漏检测（memory_leak_detector.py）(v2.5)

`utils/memory_leak_detector.py` 提供两种互补的内存泄漏检测方法：

### tracemalloc 快照对比

```python
from utils.memory_leak_detector import MemoryLeakDetector

d = MemoryLeakDetector()
d.snapshot()                          # 基准快照
obj = create_some_widget()
obj.destroy()
d.snapshot()                          # 操作后快照
diff = d.compare()                    # 操作前后的差异
# diff 包含新增和释放的文件/行号/大小信息
```

### gc 对象追踪

```python
d.track(widget_cls)                   # 追踪特定 class 的存活实例
# 创建销毁后检查存活实例数
count_before = d.count_instances(widget_cls)
# assert_equal(count_after, count_before)
```

### 测试用法

```python
def test_label_no_leak(self):
    d = MemoryLeakDetector()
    d.track(ttk.Label)
    before = d.count_instances(ttk.Label)
    labels = [ttk.Label(self.root, text=f"L{i}") for i in range(10)]
    for lb in labels: lb.destroy()
    after = d.count_instances(ttk.Label)
    assert after == before, f"泄漏 {after - before} 个 Label"
```

---

## 悬浮提示系统（EnhancedTooltip）(v2.1)

### 设计目的

为表单字段提供鼠标悬停提示，说明字段用途、格式要求等。

### 使用方式

```python
from ui.widgets.enhanced_tooltip import EnhancedTooltip

EnhancedTooltip(widget, "提示文字",
    background='#ffffea',   # 可选：背景色
    font=(None, 10))        # 可选：字体
```

### 实现细节

- 绑定 `<Enter>` / `<Leave>` 事件
- `Toplevel(overrideredirect=True)` 无边框窗口
- 相对鼠标指针偏移（10px, 5px）
- 默认淡黄色背景 `#ffffea`

### 已应用位置

| 对话框 | 字段 | 提示内容 |
|--------|------|----------|
| EventDialog | 事件标题* | "必填。事件的简要标题" |
| EventDialog | 地点 | "事件发生的地点或会议室" |
| EventDialog | 描述 | "事件的详细描述或备注" |
| EventDialog | 事件状态 | "事件状态: 已确认/待定/已取消" |
| EventDialog | 日历版本 | "iCalendar 版本号，通常保持 2.0" |
| ContactDialog | 姓名* | "必填。联系人显示名称" |
| ContactDialog | 邮箱 | "多个邮箱请用分号(;)分隔" |
| ContactDialog | 电话 | "多个电话请用分号(;)分隔" |
| SettingsDialog | 复制令牌 | 未设密码: "请先设置密码以生成令牌" / 已设密码: "复制令牌到剪贴板"（动态切换） |

### 动态文本更新

`EnhancedTooltip.text` 属性可直接赋值，无需重建 tooltip 对象。`_refresh_auth_ui()` 中根据密码状态切换提示文本。

---

## 扩展指南

### 添加新设置

1. 在 `SIMPLE_SETTINGS` 列表末尾添加一行 `SettingDef`
2. 若需要在新分区（新的 notebook 标签页），在 `__init__` 中创建新 frame 并调用 `_build_simple(new_frame, "新分区名")`
3. 在读取处通过 `ServicesService().get_setting("键名", "默认值")` 获取

## FTP / FTPS / SFTP 文件服务 (v2.5)

`services/ftp_service.py`

### FTPService（单例）

| 方法 | 说明 |
|------|------|
| `start()` | 读取设置启动 FTP（pyftpdlib）、FTPS（TLS_FTPHandler）和 SFTP（paramiko）后台线程 |
| `stop()` | 关闭所有连接，停止线程（5 秒超时） |
| `is_running` | 是否正在运行 |

### 鉴权

`AuthServiceAuthorizer` 将 FTP 登录验证委托给 `AuthService.verify_password`，所有登录用户获得完全读写权限。

`SFTPAuthInterface` 在 paramiko 传输层实现密码认证，使用相同的 AuthService。

### 路径安全

`StubSFTPServer._resolve()` 验证所有路径在 `root` 之下，防止目录遍历攻击。

### FTPS（FTP+SSL）

使用 `TLS_FTPHandler`（pyftpdlib 内置），复用 DAV 服务器的 SSL 证书和密钥。在服务器标签页通过"启用 FTPS"复选框控制。

### 编码选择

FTP 控制 `ftp_encoding` 设置（默认为 `utf-8`），下拉框含 32 种编码。SFTP 始终使用 UTF-8。

### 独立 FTP 密码

`ftp_password` 设置覆盖 WebDAV 密码用于 FTP/SFTP 登录；为空时回退到直接使用密码哈希比较。

### 匿名登录

未设密码时 FTP 允许匿名登录，`force_password` 设置不影响 FTP 匿名访问。

---

## FTP / SFTP 客户端服务 (v2.5)

`services/ftp_client_service.py` — stateless 工具函数，每次调用创建独立连接。

### 支持的协议

| 协议 | 实现 | 端口默认值 |
|------|------|-----------|
| `FTP` | `ftplib.FTP` | 21 |
| `FTPS` | `ftplib.FTP_TLS` | 21 |
| `SFTP` | `paramiko.SFTPClient` | 22 |

### 所有方法接受 encoding 参数

| 方法 | 说明 |
|------|------|
| `list_dir(host, port, username, password, path, protocol, encoding)` | 列出目录 |
| `download(host, port, ..., remote_path, local_path)` | 下载文件 |
| `upload(host, port, ..., local_path, remote_path)` | 上传文件 |
| `delete(host, port, ..., path)` | 删除文件 |
| `rename(host, port, ..., old_path, new_path)` | 重命名文件或目录 |
| `mkdir(host, port, ..., path)` | 创建目录 |
| `rmdir(host, port, ..., path)` | 删除空目录 |

---

## SMB / CIFS 网络共享 (v2.5)

`services/smb_service.py` — 基于 pysmb 库

### SMBService（单例）

| 方法 | 说明 |
|------|------|
| `list_shares(server, username, password)` | 列出远程服务器上的共享 |
| `list_files(server, share, path, username, password)` | 列出共享目录中的文件 |
| `mount(server, share, mount_point, ...)` | 注册挂载映射（跟踪式，非系统挂载） |
| `unmount(mount_point)` | 取消挂载映射 |
| `get_mounted_shares()` | 返回当前所有挂载的共享 |

### RemoteTab（远程文件浏览器）(v2.5)

`ui/tabs/remote_tab.py` — 由原 `smb_tab.py` 重命名扩展而来，支持多协议（SMB / FTP / FTPS / SFTP）。

#### 连接管理

- 服务器地址格式：`protocol://user@host`（协议可选，默认 SMB）
- 账户格式：`user@host` 自动解析，PS：密码可选
- 连接存储：`remote_connections` 数据库表持久化，启动时自动加载
- 挂载树双击重连

#### 文件操作

- 上传、下载（单文件 save 对话框 / 多选 save 目录）、删除、重命名、新建文件夹
- 所有操作在后台线程执行，界面不卡死
- 操作期间禁用文件操作按钮

#### 右键菜单

- 文件树右键：上传到此目录（空区域）、下载/删除/重命名（选中项）
- 挂载树右键：连接/编辑/删除（多选批量删除）
- 菜单项状态自适应：重命名仅单选可用，下载仅文件可用，删除要求有选中

#### 表头排序

点击列标题切换升降序，默认排序：文件夹优先再按名称。`_parse_size()` 数值化文件大小列用于排序。

---

## WebDAV 辅助模块 (v2.5)

`network/webdav_helper.py` — 手动构建 WebDAV XML 响应，不依赖 `wsgidav`。

### 函数

| 函数 | 说明 |
|------|------|
| `propfind_xml(resource_type, etag, content_type, content_length, href, ...)` | 构建单个 PROPFIND 响应 XML |
| `multistatus_xml(responses)` | 包裹多状态 XML 响应 |
| `error_xml(namespace, message)` | 构建 DAV 错误响应 |

---

## 窗口居中工具 (v2.5)

`utils/window_utils.py`

```python
from utils.window_utils import center_window
center_window(window, width=600, height=400)
```

### 原理

在窗口 IDLE 就绪后（`after_idle`），获取屏幕宽高和窗口宽高，计算偏移量后设置 `geometry("+x+y")`。支持指定宽度/高度，不指定时使用窗口当前尺寸。

### 应用位置

已应用于 10+ 个窗口/对话框：设置、事件编辑、联系人编辑、关于、导入预览、文本导入、WebDAV 导入、证书引导、关闭确认、检查更新。

---

## 审计日志协议筛选 (v2.5)

`services/auth_service.py` — `get_auth_logs_filtered(protocol="")` 使用 SQL `LIKE` 过滤。

| 协议 | SQL 条件 |
|------|----------|
| WebDAV | `method LIKE '%WebDAV%'` |
| FTP | `method LIKE '%FTP%' AND method NOT LIKE '%FTPS%'` |
| FTPS | `method LIKE '%FTPS%'`（通过 `isinstance(handler, TLS_FTPHandler)` 标记） |
| SFTP | `method LIKE '%SFTP%'` |
| MCP | `method LIKE '%MCP%'` |

在设置对话框审计日志查看器中通过下拉框选择。

---

## Calendar 月视图 (v2.4)

`ui/tabs/calendar_tab.py` — CalendarTab 支持"议程"和"月视图"两种模式。

### 月视图组件

- **tkcalendar Calendar** 控件显示月份，带内置翻月/翻年按钮
- **年月下拉框**（`ttk.Combobox`）替代静态标签，支持年份（±50 年）和月份选择
- **选定日事件列表**（`tk.Listbox`）显示选中日期的事件
- **导航同步**：通过 monkey-patch Calendar 的 `_prev_month` / `_next_month` / `_prev_year` / `_next_year` 方法，确保下拉框与 Calendar 显示同步

### 关键方法

| 方法 | 说明 |
|------|------|
| `_refresh_month_view()` | 刷新日历事件圆点和选定日列表 |
| `_sync_month_combos()` | 从 Calendar._date 同步下拉框 |
| `_month_prev()` / `_month_next()` | 上月/下月 |
| `_month_today()` | 跳回今天 |
| `_month_combo_changed()` | 下拉框选择触发跳转 |
| `_month_on_select()` | 点击日期更新事件列表 |

### 搜索过滤

月视图下搜索框输入时，`apply_filter` 末尾自动调用 `_refresh_month_view()`，使日历事件圆点和选定日列表同步过滤。

---

## 多个表头排序 (v2.0)

`BaseTreeTab.sort_tree(col)` **三态排序**：

1. **首次点击** → 升序，表头显示 `列名 (↑升序)`
2. **再次点击同列** → 降序，表头显示 `列名 (↓降序)`
3. **第三次点击同列** → 取消排序，恢复默认顺序

**默认排序**：`DEFAULT_SORT_COL` 和 `DEFAULT_SORT_REV` 指定。远程文件表默认：文件夹优先再按名称。

**文件大小列**：远程文件通过 `_parse_size()` 将 `"1.2 MB"` 解析为字节数用于数值比较。

---

## 多选下载/删除 (v2.5)

### 下载

- **单文件** → `asksaveasfilename` 保存对话框，用户选择路径
- **多文件/目录** → `askdirectory` 选择目标目录，依次下载所有选中文件
- 线程中执行，完成后显示成功数量

### 删除

- 弹出确认对话框列出待删除文件（`"\n".join(paths)`）
- 确认后在后台线程逐条删除
- 完成后刷新文件列表

---

## Canvas 滚动容器 (v2.5)

`ui/tabs/server_tab.py` 使用 `Canvas` + `Scrollbar` 包裹所有服务器设置控件以防止内容溢出：

```python
canvas = tk.Canvas(self)
scrollbar = ttk.Scrollbar(self, orient=tk.VERTICAL, command=canvas.yview)
inner = ttk.Frame(canvas)
canvas.create_window((0, 0), window=inner, anchor="nw")

# 内框宽度随画布同步扩展
inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
canvas.bind("<Configure>", lambda e: canvas.itemconfig(inner_window, width=e.width))
```

- `inner.bind("<Configure>")` 更新 `scrollregion`，确保滚动范围正确
- `canvas.bind("<Configure>")` 同步内框宽度，避免水平填充异常
- 运行中端口和 DAV 根路径控件通过 `state=tk.DISABLED` 防止修改

---

## mypy 类型覆盖 (v2.5)

`mypy.ini` — 分模块管理严格度：

- **新代码**（`services/ftp_service.py`、`services/smb_service.py`、`services/ftp_client_service.py`、`ui/tabs/remote_tab.py`、`network/webdav_helper.py`、`utils/window_utils.py`）强制 `strict = True`
- **旧代码**逐步补齐类型注解
- **第三方库**（pyftpdlib、paramiko、pysmb）跳过未安装的 stub

---

### 添加新模型

1. 在 `models/` 下创建 dataclass
2. 在 `database/repositories/` 下创建继承 `BaseRepository[ModelType]` 的子类
3. 在 `services/` 下创建继承 `BaseService` 的单例子类
4. 在 `ui/tabs/` 或 `ui/dialogs/` 中创建对应的 UI
5. 在 `database/db_manager.py` 中 `create_tables()` 添加建表/迁移代码
6. 在 `personaldavd/dav.py` 或 `personaldavd/api.py` 添加 HTTP 端点；若新增 REST API，必须在 `services/api_scopes.py` 中补充作用域映射（未分类 API 默认要求 `tokens:manage`）

### 添加新 tab

1. 创建 `ui/tabs/xxx_tab.py`，继承 `BaseTreeTab`
2. 实现 `COLUMNS`、`HEADINGS`、`apply_filter`、`refresh_*` 等方法
3. 在 `DAVServerApp.create_widgets()` 中添加到 notebook
4. 在 `on_tab_changed` 中处理刷新逻辑

### 排序系统扩展

如需对自定义时间列排序，在 `_sort_key` 中添加列名：
```python
if col in ('start', 'end', 'created_at', 'updated_at', '新时间列'):
    try: return datetime.fromisoformat(value.replace('Z', '+00:00')).replace(tzinfo=None)
    except Exception: return datetime.min
```
