# PersonalDAV - 全能 DAV 服务 + MCP

PersonalDAV 是一个带图形界面和 Web 管理面板的全能 DAV 服务，集 CardDAV（联系人）、CalDAV（日历事件）和 WebDAV 于一体，支持通过 MCP（模型上下文协议）让 AI 直接操作您的数据。所有数据本地存储，无需订阅任何云服务。

> [!NOTE]
> 由于学习原因, 本项目的开发速度会有所缓慢。

> [!IMPORTANT]
> 使用前请阅读[免责声明](DISCLAIMER.md)。本软件按「原样」提供，作者不对数据丢失或安全问题承担责任。

## 功能特性

- 🌐 **桌面端语言切换** — 桌面程序菜单支持简体中文/English，主窗口菜单/标签页、联系人/日程编辑窗口、联系人列表页、日历列表页、文件管理页、服务器控制页、安全设置页，以及回收站/挂载/关于/文本导入/确认/进度对话框、右键菜单、状态栏、启动画面、列表基类、首次启动向导、提醒设置/提醒编辑窗口以及远程文件页面/操作、WebDAV 导入、导入预览、用户管理窗口和设置窗口、令牌弹窗、保存提示、设置项标签/下拉选项、证书指引，拖拽导入/托盘/退出确认/更新检查窗口，以及日程编辑和详细提醒的下拉选项已支持双语；旧版中文文案直译兼容表已移除
- 🧩 **插件系统** — 支持 `plugins/` 目录式本地插件，通过事件总线监听联系人/日程/设置变化；默认关闭，可在设置 → 插件中启用、停用、重载，也提供 REST API 与 MCP 工具（v4.0 新增）
- 💾 **自动加密备份** — 可定时备份数据库、设置和日历附件，支持密码加密、保留数量限制、数据无变化时跳过，并可上传到 WebDAV / FTP / FTPS / SFTP / S3；设置页可立即备份，也可从备份文件还原数据库和附件（v4.0 新增）
- 🔌 **外部集成** — 内置 MQTT 消息通知插件（联系人和日程变化发布 JSON），以及 S3、OneDrive、Google Drive 三个只读云存储插件（分别挂载到 `/@s3`、`/@onedrive`、`/@gdrive`，OAuth 刷新令牌方式配置）；按需安装 `paho-mqtt` / `boto3`，默认关闭（v4.0 新增）
- 🌐 **多语言界面** — 全部界面文字使用 key，语言文件位于 `webui/src/locales/`，缺少翻译按「目标语言 → 英文 → 原始 key」回退；隐藏开发者模式（`Ctrl+Alt+Shift+D`）可切换兜底语言或直接显示 key；设置 → 视觉主题中可切换简体中文 / English，已覆盖侧边栏、页面标题、登录页、首次创建管理员引导、设置页主要区块、概览页、用户管理页、账号安全页、联系人页、月视图、日程视图、日程编辑表单、日程详情弹窗，以及文件管理主要操作、文本编辑器工具栏/菜单/查找/语言、音频播放器、压缩包预览、联系人/日程卡片预览和设置页远程备份/Apple 配置细节（v4.0 新增，后续细节持续补充）
- 🗂️ **VFS 统一文件抽象层** — 本地挂载和 SMB/FTP/FTPS/SFTP/WebDAV 远程连接统一到同一套文件接口，远程保持只读，后续云盘可作为插件 Provider 接入（v4.0 新增）
- 👥 **多用户隔离与权限** — 支持管理员、编辑者、查看者三种角色；登录可使用用户名和密码，联系人和日程按用户隔离，每个用户有独立文件目录、空间配额和远程连接；WebUI 侧边栏显示当前用户名与角色，提供管理员用户管理页；桌面端顶部“用户”菜单和 设置 → 安全设置 → 用户账户 也提供用户管理；首次启动或升级后无用户时网页端会引导创建管理员，Docker/无头模式可用环境变量自动创建首个管理员；管理员可重置用户的双重验证，用户可自行修改密码（v4.0 新增）
- 🔐 **双重验证与分享** — 支持 TOTP 双重验证、恢复码和 WebAuthn 通行密钥登录；支持文件历史版本（可限制总容量）、公开下载链接和免登录上传请求；TOTP 密钥与分享令牌加密保存，事件附件按用户隔离并计入配额（v4.0 新增）
- ⚡ **启动画面** — 桌面端启动时先显示带进度条动画的启动画面，后台完成数据库与服务初始化后再进入主窗口
- 🐳 **Docker 部署** — 用 Docker Compose 一键启动，数据卷持久化，适合 NAS 或服务器长期运行（v3.5 新增）
- 📈 **健康面板增强** — 概览页显示 CPU、内存、活跃会话、实时网络速率和请求统计（v3.5 新增）
- 📇 **名片识别** — 网页、桌面端、正式 EXE 和正式 Docker 镜像都支持上传或拍摄名片图片，自动提取姓名、电话、公司、邮箱和地址并预填联系人；源码运行可按需安装 OCR 依赖，功能默认关闭（v3.5 新增）
- 💡 **空闲时间推荐** — 新建日程时根据未来一周已有安排推荐可用时段，点击即可填入时间（v3.5 新增）
- 🌐 **Web 管理界面** — 打开浏览器就能管理所有数据！无需安装任何软件。支持离线访问、日程桌面通知、拖拽上传文件、导入 .vcf/.ics 联系人/日程、图片预览放大缩小（支持触摸拖拽和缩放）、农历显示、主题色自定义、侧栏收缩、骨架屏加载动画、列表 FLIP 动画（v3.2 新增，v3.3 大幅增强，v3.4 增加头像、双击编辑、回收站与全局搜索）
- 🗑️ **文件回收站** — 删除的文件先放进回收站，可随时还原；支持设置保留天数，避免误删造成永久损失（v3.4 新增）
- 🔍 **全局搜索** — 联系人和日程支持快速关键词搜索，输入即出结果（v3.4 新增）
- 🔑 **应用专用密码** — 可以为不同程序单独生成访问密码，并限定只能读联系人、只能看日程等权限，还能设置有效期；已生成的密码可以修改权限、备注和有效期，也可以直接删除（v3.4 新增）
- 🍎 **Apple 设备一键配置** — 生成配置文件并显示二维码，手机扫码即可安装；附 iPhone/iPad/Mac 安装与证书信任步骤（v3.4 新增）
- 📄 **Office 文档预览** — 在文件管理中直接预览 Word、Excel、PPT 等文档，无需先下载（v3.4 新增）
- ✍️ **文本预览与编辑** — txt、md、py、java、js 等文本文件可直接打开，带菜单栏、多标签、撤销/恢复、普通/正则查找替换、行操作、注释、定位行、代码折叠、文档大纲、函数列表、语法语言切换、编码转换、MD5/SHA 摘要和换行格式保留（v3.5 增强）
- 🗜️ **压缩包预览** — 打开 zip/tar/7z/rar 等压缩包查看内部结构，直接预览文本和图片；加密压缩包会按需询问密码，密码在当前标签页关闭前有效（v3.4 新增，rar 单文件提取需系统支持 unrar）
- 🖼️ **图片预览** — 支持 jpg、png、gif、bmp、webp、svg、ico、tif、tga 等格式，图片直接流式加载，大 GIF 和中文文件名也能正常打开
- 🕹️ **Flash/SWF 互动** — 已安装 Flash 插件或 Ruffle 时，SWF 可选“Flash 互动模式”运行游戏原操作；没有插件时可以转码查看画面
- 🎵 **音频播放器** — 独立的自定义播放界面，带进度、音量、当前目录播放列表、随机播放和列表/单曲循环，常见格式直接播放，其他格式自动转码
- 🪪 **联系人/日程文件卡片** — 直接打开 .vcf/.ics 文件，用卡片形式显示并编辑联系人、日程信息（v3.4 新增）
- 💽 **多磁盘/多目录管理** — 可以把多个磁盘或文件夹挂载到文件管理里，统一浏览和上传；每个挂载点可设置空间上限，概览页用圆环显示数据、其他占用和剩余空间（v3.4 完善）
- 🧑 **联系人管理** — 创建、编辑、删除联系人，支持vCard格式、头像照片和按分组筛选
- 🔤 **姓名拼音** — 桌面端联系人编辑可一键把中文姓名转换为名字拼音和姓氏拼音，方便通讯录排序与检索
- 📎 **事件附件** — 为日历事件添加文件或链接附件，附件独立存储，移动数据目录后也能正常打开
- 📅 **日历事件管理** — 创建、编辑、删除日历事件，支持iCalendar格式、重复事件、例外日期和按分类筛选；月视图可一键回到今天
- ⏰ **提醒预设** — 网页设置里维护常用提醒和默认提醒，新建日程自动带上，也可以从预设快速添加
- 🔔 **浏览器日程提醒** — 在「设置 → 提醒设置」手动开启并授权；页面最小化或切到后台时不会发送系统通知，不会自动激活浏览器
- 🔁 **重复日程例外** — 重复日程可以跳过指定日期，例如节假日不生成会议
- 🔄 **CardDAV + CalDAV + WebDAV** — 通过HTTP提供标准DAV服务，支持手机/电脑客户端同步
- 📤 **导入/导出** — 支持从vCard(.vcf)/iCalendar(.ics)文件或URL导入，支持导出选中数据
- 🤖 **MCP 服务** — 支持 AI（opencode、Claude 等）直接通过 MCP 协议管理您的联系人和日历
- 🔍 **语义搜索** — 支持关键词搜索和可选的语义搜索（ONNX 本地模型 / Ollama / OpenAI API），在联系人/日历标签页可直接切换 AI 搜索
- 🛡️ **MCP 操作安全** — 危险操作需人工确认，支持三种安全模式（允许/确认/禁止）
- 🖥️ **无界面服务器模式** — 通过 `main.py --headless` 或 `python -m personaldavd` 运行，不打开图形界面也能提供服务
- 🌐 **REST API** — 通过 HTTP 接口管理联系人和日历事件，方便集成到其他程序
- 🔗 **远程连接** — GUI 可通过 `--remote` 参数连接到远程服务器，管理远端数据
- 🔒 **SSL/TLS 支持** — 一键生成自签名证书，HTTP + HTTPS 双端口同时运行，兼容苹果设备同步
- 🔒 **统一密码保护** — 一个密码同时保护 WebDAV 和 MCP 服务，支持 PBKDF2 安全加密
- 🔑 **应用专用密码** — 为不同程序生成独立密码，可限定只读、只写某类数据，并设置有效期；这类密码不能连接 MCP
- 🗜️ **数据库压缩** — 删除数据后空闲空间不浪费，可在设置页手动压缩或启动时自动整理
- 🛡️ **IP 访问控制** — 白名单/黑名单/CIDR/通配符，支持本机免密码
- 🔑 **URL 鉴权** — 附件下载链接带防伪签名，防止盗链和滥用
- 🌐 **Referer 防盗链** — 只允许指定来源的请求访问，防止外部引用
- 📡 **远程鉴权** — 将请求转发到外部服务验证，可对接自定义认证系统
- 📋 **鉴权日志** — 登录成功/失败均有日志记录，可溯源
- 📂 **FTP / FTPS / SFTP 文件服务** — 一键启动文件传输服务器，支持端口和根目录配置
- 🌐 **SMB / CIFS 网络共享** — 连接远程 SMB 服务器，浏览目录、挂载共享
- 🌐 **WebDAV 文件服务 `/dav/`** — 通过 WebDAV 协议远程管理文件，支持 PROPFIND/GET/PUT/DELETE/MKCOL，新增多挂载点支持
- 🗂️ **统一远程文件浏览** — 已保存的 FTP/FTPS/SFTP/WebDAV 连接和 SMB 共享会出现在网页文件管理根目录，可像本地目录一样浏览、预览和下载（v3.5 新增）
- 🎬 **视频在线播放** — 网页直接播放 mp4、webm、ogg 等格式，支持拖动进度条；mkv/avi/wmv 等浏览器不兼容格式可调用 ffmpeg 转为 HLS 播放，首次转码后缓存复用（v3.5 新增）
- 🛠️ **ffmpeg 环境助手** — 自动检测系统已有的 ffmpeg；也可以在设置里填写本机路径，或让程序自动下载到数据目录。未安装时会给出 Windows / Linux / macOS 的安装指引（v3.5 新增）
- 📁 **本地文件管理** — 桌面端新增文件管理标签页，双击打开文件，支持搜索过滤
- 📅 **日历双视图** — 月视图按月份查看 + 日程视图虚拟滚动，多日事件跨天显示，当前时间定位线，打开自动定位到今日，日期显示农历
- 🖥️ **友好的GUI** — 图形界面操作，支持拖拽导入，所有窗口居中显示
- 🎨 **主题自定义** — 浏览器界面支持 HSL 主题色自定义，可自由调色，跨设备同步
- 💾 **本地存储** — 使用SQLite存储数据，无需额外配置
- 🔍 **类型安全** — 新代码强制 mypy --strict，持续提升代码质量
- 🌐 **跨平台** — 支持Windows、macOS和Linux

## 安装与运行

### 前提条件

- Python 3.12+

### 安装步骤

1. 克隆仓库或下载源代码：
   ```bash
   git clone https://github.com/hunyanjie/PersonalDAV.git
   cd PersonalDAV
   ```

2. 安装依赖：
   ```bash
   pip install -e .
   ```

   如需开发（运行测试），额外安装：
   ```bash
   pip install -e ".[dev]"
   ```

   GitHub Release 的 EXE 和正式 Docker 镜像已经内置名片 OCR 依赖，无需额外安装。源码运行时如需名片识别，再安装 OCR 可选依赖（约增加 60 MB）：
   ```bash
   pip install -e ".[ocr]"
   ```

   然后在网页“设置 → 通用选项”或桌面端“设置 → 基本设置”中开启“启用名片识别”。

   视频在线播放对 mp4/webm/ogg 等常见格式无需额外组件；mkv、avi、wmv 等格式需要 `ffmpeg`。程序会自动检测系统里已有的 ffmpeg，也可以到 设置 → 媒体工具 中填写路径，或直接点击“自动下载”。正式 Docker 发布镜像已内置 ffmpeg；本地自行构建 Docker 时需设置 `PDAV_INSTALL_FFMPEG=true`。

3. 运行程序（图形界面）：
   ```bash
   python main.py
   ```

4. 无界面模式（服务器模式）：
   ```bash
   # 通过 GUI 入口（推荐 — 打包成 exe 后也适用）
   python main.py --headless --port 8000

   # 或直接启动 daemon
   python -m personaldavd --port 8000
   ```

   `--headless` 完整的参数列表：

   | 参数 | 默认值 | 说明 |
   |------|--------|------|
   | `--host` | 127.0.0.1 | 监听地址 |
   | `--port`, `-p` | 8000 | 监听端口 |
   | `--log-level` | INFO | 日志级别 (DEBUG/INFO/WARNING/ERROR/CRITICAL) |
   | `--log-json` | — | JSON 结构化日志输出 |
   | `--db-path` | data/dav_data.db | 数据库路径（优先级最高） |
   | `--data-dir` | — | 数据目录（数据库、日志、附件、回收站都放在这里） |
   | `--dav-root` | — | 把这个目录注册为 WebDAV 挂载点（不填则不自动挂载） |

5. Docker 部署（推荐服务器/长期运行）：

   ```bash
   cp .env.example .env
   # 编辑 .env，至少修改 PDAV_ADMIN_PASSWORD
   docker compose up -d --build
   ```

   打开 `http://服务器地址:8000` 即可使用。首次启动必须设置 `PDAV_ADMIN_PASSWORD`，否则容器会拒绝启动；密码只在首次建库时写入，之后请在网页设置中修改。正式 GHCR 发布镜像已内置 ffmpeg 和名片 OCR；本地自行构建时，如需这些能力，在 `.env` 中设置 `PDAV_INSTALL_OCR=true`、`PDAV_INSTALL_FFMPEG=true` 后重新构建。

   常用命令：

   ```bash
   docker compose logs -f          # 查看日志
   docker compose restart          # 重启
   docker compose down             # 停止，保留数据
   docker compose down -v          # 停止并删除数据卷（谨慎）
   ```

   正式发布镜像已内置 `ffmpeg`；本地自行构建时如需播放 mkv、avi 等不兼容格式，请在 `.env` 设置 `PDAV_INSTALL_FFMPEG=true` 后重新构建。默认使用 `personaldav-data` 和 `personaldav-files` 两个数据卷，重建容器不会丢数据。如果希望直接使用宿主机目录，可把 `docker-compose.yml` 中的卷改成：

   ```yaml
   volumes:
     - ./data:/data
     - ./dav_root:/dav
   ```

   Linux 下如果宿主机目录权限不是 UID 1000，需要先执行 `sudo chown -R 1000:1000 data dav_root`。

6. 远程连接（GUI 连到远程服务器）：
   ```bash
   python main.py --remote --remote-url http://你的服务器地址:8000
   ```

### 运行测试

```bash
python tests/run_all.py
```

依次执行：pytest 单元测试（180 项）→ MCP 内部工具测试（80 个工具）→ MCP HTTP 端到端测试（走 SSE 协议）→ MCP 鉴权测试（401/403/200 + 日志落盘）→ DAV 协议测试 → 无头环境与搜索检查。所有测试都使用临时数据库，不会改动您的真实数据。

## 使用指南

### 服务器管理

1. 在"服务器管理"标签页中，设置端口号（默认为8000）
2. 点击"启动服务器"按钮
3. 服务器启动后，您将看到各协议对应的配置地址
4. **Web 管理界面**：打开浏览器访问 `http://localhost:8000`，即可通过网页管理联系人、日历、文件和设置

### 联系人管理

1. 在"联系人"标签页中，您可以：
    - 添加、编辑、删除联系人
    - 导入/导出联系人
    - 在编辑联系人时一键把中文姓名转换为名字/姓氏拼音
    - 查看联系人原始数据；新建联系人尚未保存时也会显示当前表单生成的 vCard 预览

### 日历事件管理

1. 在"日历事件"标签页中，您可以：
    - 添加、编辑、删除日历事件
    - 导入/导出日历事件
    - 查看事件原始数据

### 安全设置

1. 在"设置 → 安全设置"中：
    - 设置统一访问密码（PBKDF2 加密）
    - 复制 MCP 令牌供 AI 连接
    - 生成应用专用密码：可限定权限和有效期，适合手机客户端、脚本或临时使用；这类密码不能连接 MCP
    - 配置 IP 黑白名单
    - 开启/关闭本机免密码
    - 配置指定 IP 免密码访问
    - **URL 鉴权**：开启后附件下载链接自动添加防伪签名，防止链接被盗用。可在设置中调整签名有效期
    - **Referer 防盗链**：设置允许的 Referer 来源（如您的网站地址），不在列表的请求自动拒绝
    - **远程鉴权**：填入外部认证服务的地址，每次请求都会转发到该服务验证，支持自定义认证逻辑

### MCP 服务

1. 在"设置 → MCP 服务"中启用 MCP 服务
2. 在 opencode 或支持 MCP 的 AI 工具中配置：

    ```json
    {
      "mcp": {
        "personal-dav": {
          "type": "remote",
          "url": "http://127.0.0.1:8000/mcp/sse"
        }
      }
    }
    ```

3. 如果设置了密码，还需要添加 `Authorization: Bearer <令牌>`（令牌从安全设置页复制）

> [!IMPORTANT]
> MCP 只接受安全设置页的 **MCP 主令牌**或密码登录。为其他程序生成的应用专用密码不能连接 MCP，避免低权限密码绕过权限限制。

> [!NOTE]
> 如果使用无界面模式（`main.py --headless` / `python -m personaldavd`），MCP 服务随主服务器自动启用，无需额外配置。

### REST API + Web UI

服务器模式下可以直接在浏览器中管理所有数据（访问 `http://localhost:8000`），也可以通过 HTTP 接口调用：

| 接口 | 说明 |
|------|------|
| `GET /api/health` | 服务器健康检查 |
| `POST /api/auth/token` | 获取访问令牌 |
| `GET /api/contacts` / `POST /api/contacts` | 联系人列表 / 创建（列表支持 `group` 分组筛选） |
| `GET /api/contacts/groups` | 联系人分组列表（v3.4） |
| `GET /api/events` / `POST /api/events` | 事件列表 / 创建 |
| `GET /api/files` / `POST /api/files/upload` | 文件浏览 / 上传（v3.2） |
| `GET/PUT /api/files/text` | 读取 / 保存文本文件（v3.4） |
| `POST /api/files/archive/list` / `preview` / `extract` | 压缩包结构、内容预览与单文件提取（v3.4） |
| `GET/PUT /api/files/card` | 联系人 / 日程文件解析与保存（v3.4） |
| `GET /api/files/media` / `info` | 视频/音频 Range 播放与媒体信息（v3.5） |
| `POST /api/files/media/hls` / `GET status` | 不兼容视频格式的 HLS 转码与状态查询（v3.5） |
| `GET /api/files/media/ffmpeg` | 检测 ffmpeg、自定义路径和下载进度（v3.5） |
| `POST /api/files/media/ffmpeg/install` | 后台自动下载 ffmpeg（v3.5） |
| `POST /api/contacts/ocr` | 上传名片图片并返回识别字段（v3.5，需安装 OCR 可选依赖） |
| `GET /api/events/suggest` | 根据已有日程推荐空闲时段（v3.5） |
| `GET /api/settings` / `PUT /api/settings/:key` | 设置读取 / 修改（v3.2，密码等敏感项已脱敏） |
| `GET /api/stats` | 服务器统计数据与较昨日趋势（v3.4） |
| `GET /api/trash` / `POST /api/trash/restore` | 回收站列表 / 还原（v3.4） |
| `GET/POST /api/auth/tokens` | 应用专用密码的查看与创建（v3.4） |
| `GET/POST/PUT/DELETE /api/users` | 多用户账户管理（仅管理员，v4.0） |
| `POST /api/users/{id}/reset-mfa` | 管理员重置用户双重验证并删除其通行密钥（v4.0） |
| `POST /api/auth/password` | 当前用户修改自己的密码（v4.0） |
| `GET/POST /api/auth/setup/*` | 首次启动状态、创建首位管理员或暂不创建（无需登录，v4.0） |
| `GET/POST /api/plugins*` | 查看插件列表、启用、停用、重载（v4.0） |
| `GET /api/backup/status` / `POST /api/backup/run` | 查看自动备份状态与备份文件列表 / 立即执行一次备份（v4.0） |
| `POST /api/backup/restore` | 从备份文件恢复数据库、设置和日历附件（v4.0） |
| `GET/POST/PUT /api/auth/mfa*` | 当前用户双重验证状态、密钥、开启和关闭（v4.0） |
| `GET /api/files/versions` | 查看、下载、还原和删除文件历史版本（v4.0） |
| `GET/POST/DELETE /api/shares` | 创建和管理公开下载/上传链接（v4.0） |
| `GET /api/public/share/{token}` | 公开下载或目录打包下载（v4.0） |
| `GET/POST /api/public/upload/{token}` | 免登录上传页面和上传接口（v4.0） |
| `GET /api/apple/config` | 生成 Apple 设备配置文件（v3.4） |
| `GET /api/apple/qr` | 生成 Apple 配置下载二维码（v3.4） |
| `GET /api/auth/logs` | 鉴权日志查询（v3.2） |

详细文档访问服务器后打开 `http://localhost:8000/api/docs`。

## 客户端配置

> [!IMPORTANT]
> 如果设置了访问密码，客户端需要输入密码（用户名任意）。

### CardDAV 配置

- 服务器地址: `http://localhost:8000/contacts/`
- 用户名: (任意)
- 密码: (访问密码，如已设置)

### CalDAV 配置

- 服务器地址: `http://localhost:8000/events/`
- 用户名: (任意)
- 密码: (访问密码，如已设置)

## 多用户与权限

单用户模式保持原样：不需要用户名，使用管理员密码即可。首次通过 `/api/users` 或 MCP 创建第一位用户时，该用户必须是管理员；原有联系人和日程会自动归入该管理员，程序进入多用户模式。

内置角色：

| 角色 | 权限 |
|------|------|
| `admin` | 全部权限，包括用户、令牌、设置和挂载管理 |
| `editor` | 联系人和日程的读写、文件上传/重命名/删除、回收站、DAV 读写 |
| `viewer` | 联系人和日程只读、文件和回收站只读、DAV 只读 |

多用户模式下，API 令牌和 Basic Auth 都绑定到具体用户；联系人和日程按用户隔离，文件保存在 `data/users/<用户ID>/files/`，可在用户资料中设置 `quota_mb` 空间上限。

## 双重验证、文件历史与分享

- **双重验证**：登录后进入“账号安全”，点击生成密钥，页面会显示二维码，用任意 TOTP 验证器（Google Authenticator、Microsoft Authenticator、1Password 等）扫码即可添加；也可以手动复制密钥。输入 6 位验证码即可开启，开启时会显示 8 个一次性恢复码，请妥善保存；关闭需要输入当前密码。
- **通行密钥**：在“账号安全”页添加 WebAuthn 通行密钥（系统指纹、面容或安全密钥），添加后可在登录页填写用户名后直接使用通行密钥登录，无需输入密码。
- **文件历史**：文本保存、上传覆盖和 VFS 写入前会自动备份旧内容，默认每个文件保留 20 个历史版本，可在设置键 `file_version_limit` 调整。文件管理页右键（或“更多”）选择“历史版本”可以查看、下载、还原或删除；也提供 `/api/files/versions` 接口。
- **公开分享**：在文件管理页右键选择“分享”可以创建 `download`（文件/目录下载）或 `upload`（目录上传请求）链接，支持有效期、次数限制、访问密码和备注；工具栏“分享”按钮可以管理已有链接。下载链接为 `/api/public/share/{token}`；上传请求页面为 `/api/public/upload/{token}`，访客无需登录即可上传。

## 插件

程序启动时会扫描 `plugins/` 目录（打包版为 EXE 同目录）。每个插件一个子目录，默认主文件为 `main.py`；可用 `plugin.json` 的 `entry`（兼容 `main`）指定其他文件或子目录入口（如 `src/plugin/main.py`）。入口支持 `on_load(ctx)` / `register(ctx)` / `setup(ctx)`，通过 `ctx.on(event_type, callback)` 监听事件总线。

插件默认不启用，在设置 `enabled_plugins` 中填写插件 ID（JSON 数组或逗号分隔），或在 `plugin.json` 中设置 `enabled_by_default: true`。示例插件在 `plugins/example_plugin/`，默认不加载。插件可通过 `ctx.vfs.register_provider(prefix, provider)` 注册云盘等自定义存储。详细说明见 `plugins/README.md`。

## VFS 统一文件抽象层

v4.0 新增 `services/vfs/`。本地挂载使用 `/...` 路径，远程连接使用 `/@remote/<连接>/<路径>`；文件管理的列表、预览、下载和媒体读取都通过 VFS 访问。远程 Provider 为只读，写入会返回明确错误。

插件和未来的云盘存储可以通过 `ctx.vfs.register_provider(prefix, provider)` 注册自己的前缀和 Provider；`provider` 实现 `list`、`stat`、`materialize` 等方法即可，所有路径都会经过统一的越界检查。

## MCP 可用工具

MCP 服务提供 80 个工具供 AI 调用：

| 工具 | 说明 |
|------|------|
| `server_start` / `server_stop` / `server_status` | 管理 DAV 服务器启停和状态查询 |
| `list_contacts` / `get_contact` | 查看联系人列表和详情 |
| `create_contact` / `update_contact` / `delete_contact` | 联系人增删改 |
| `create_contact_v2` | 通过结构化参数（姓名、邮箱、电话）创建联系人，无需拼接 vCard |
| `list_events` / `get_event` | 查看事件列表和详情 |
| `create_event` / `update_event` / `delete_event` | 事件增删改 |
| `get_config` | 查询软件配置和统计数据 |
| `dav_health_check` | 验证 DAV 服务器是否正常工作（含 `/dav/` 端点） |
| `ftp_servers_start` / `ftp_servers_stop` / `ftp_servers_status` | 管理 FTP/SFTP/TFTP 文件服务器启停和状态 |
| `ftp_list_dir` / `ftp_download` / `ftp_upload` | 远程 FTP/SFTP 目录浏览、文件下载和上传 |
| `ftp_delete` / `ftp_rename` / `ftp_mkdir` / `ftp_rmdir` | 远程 FTP/SFTP 文件/目录删除、重命名、创建、移除 |
| `smb_servers_start` / `smb_servers_stop` / `smb_servers_status` | 管理 SMB/CIFS 文件共享服务启停和状态 |
| `smb_list_shares` / `smb_list_files` | 查看 SMB 服务器上的共享目录和文件列表 |
| `dav_list_files` / `dav_upload` / `dav_download` | WebDAV 文件浏览、上传、下载 |
| `dav_delete` / `dav_mkdir` | WebDAV 文件删除和目录创建 |
| `search_contacts(query, limit)` / `search_events(query, ...)` | **v3.1** 语义/关键词搜索联系人和事件 |
| `detect_contact_duplicates(threshold)` | **v3.1** 检测可能重复的联系人 |
| `detect_event_conflicts(date_from, date_to)` / `detect_upcoming_conflicts(days)` | **v3.1** 日程时间冲突检测 |
| `get_system_health` / `get_system_metrics` | **v3.5** 查询健康状态和实时资源指标 |
| `suggest_event_times(...)` | **v3.5** 推荐空闲会议时间，支持重复日程 |
| `recognize_business_card(image_path or image_base64)` | **v3.5** 识别名片并返回预填字段 |
| `file_read_text` / `file_save_text` / `file_delete` | **v3.5** 读写文本、检测冲突、移动到回收站 |
| `file_archive_list` / `file_archive_preview` / `file_archive_extract` | **v3.5** 压缩包浏览、预览和单文件提取 |
| `trash_list` / `trash_restore` / `trash_delete` / `trash_clear` | **v3.5** 回收站查看、还原、永久删除和清空 |
| `mount_list` / `mount_set_quota` | **v3.5** 查看挂载点和设置空间上限 |
| `media_info` | **v3.5** 查询媒体时长、编码和转码信息 |
| `plugin_list` / `plugin_enable` / `plugin_disable` / `plugin_reload` | **v4.0** 插件列表、启用、停用与热重载 |
| `backup_status` / `backup_run` / `backup_restore` | **v4.0** 自动备份状态、立即执行一次备份与从备份还原 |
| `mfa_reset` | **v4.0** 管理员重置指定用户的双重验证与所有通行密钥 |
| `user_list` / `user_create` / `user_update` / `user_delete` | **v4.0** 多用户账户、角色和文件配额管理 |
| `mfa_status` / `mfa_setup` / `mfa_enable` / `mfa_disable` | **v4.0** 双重验证状态、密钥、开启和关闭 |
| `file_version_list` / `file_version_restore` / `file_version_delete` | **v4.0** 文件历史版本查看、还原和删除 |
| `share_list` / `share_create` / `share_revoke` | **v4.0** 公开下载/上传分享链接的创建、查看和撤销 |

## 项目架构

```
PersonalDAV/
├── Dockerfile               # 无头容器镜像（v3.5）
├── docker-compose.yml       # Docker 一键部署（v3.5）
├── docker/entrypoint.sh     # 容器首次启动密码检查（v3.5）
├── main.py                  # 入口（TkinterDnD 主窗口 / --headless 服务器）
├── config.py                # 软件元信息
├── personaldavd/            # 无界面服务器模式（v3.0 新增）
│   ├── __main__.py          # 命令行入口：python -m personaldavd
│   ├── daemon.py            # FastAPI 应用工厂
│   ├── dav.py               # CardDAV + CalDAV + WebDAV ASGI 路由
│   ├── api.py               # REST API 路由
│   ├── auth.py              # 统一鉴权中间件
│   ├── files.py             # 文件管理 REST API（v3.2 新增）
│   ├── mcp.py               # MCP 集成模块
│   ├── models.py            # Pydantic 数据模型
│   ├── config.py            # 守护进程配置
│   └── logging.py           # 结构化日志 + 实时日志队列
├── webui/                   # v3.2 Web 管理界面（Vue 3 + Vite）
│   ├── dist/                # SPA 构建产物
│   ├── public/
│   │   ├── manifest.json    # PWA 清单（v3.3）
│   │   └── sw.js            # 离线 Service Worker（v3.3）
│   ├── src/
│   │   ├── api.js           # REST API 客户端封装
│   │   ├── router/          # Hash 路由
│   │   ├── services/
│   │   │   └── reminder.js  # 日程桌面通知轮询（v3.3）
│   │   └── views/           # 登录/概览/联系人/日历/文件/设置
│   └── package.json
├── data/                    # 运行产物（自动创建，可随 --data-dir 移动）
│   ├── dav_data.db          # SQLite 数据库
│   ├── remote_connections.key # Fernet 加密密钥
│   ├── calendar_attachments/# 日历附件独立文件存储
│   ├── trash/               # 文件回收站（v3.4）
│   ├── tools/ffmpeg/        # 自动下载的 ffmpeg（v3.5）
│   └── log/                 # 日志文件
├── mcp_tools/               # MCP 工具模块（80 个工具，分文件管理）
├── models/                  # 数据模型层（dataclass）
├── database/                # 数据访问层（SQLite + Repository）
│   └── repositories/        # 泛型 CRUD 仓储
├── services/                # 业务逻辑层
│   ├── base_service.py      # 泛型 Service 基类
│   ├── auth_service.py      # 统一鉴权（PBKDF2 + IP 访问控制）
│   ├── file_mount_service.py# 多挂载点管理服务（v3.2 新增）
│   ├── dav_client_service.py# WebDAV 客户端（远程挂载，v3.2 新增）
│   ├── api_scopes.py        # 令牌作用域与路由权限映射（v3.4 新增）
│   ├── api_token_service.py # 应用专用密码（v3.4 新增）
│   ├── stats_service.py     # 多挂载统计与趋势（v3.4 新增）
│   ├── trash_service.py     # 文件回收站（v3.4 新增）
│   ├── media_service.py     # 视频 Range 流与 HLS 转码缓存（v3.5）
│   ├── ffmpeg_manager.py    # ffmpeg 检测、路径与自动下载（v3.5）
│   ├── remote_browse_service.py # 远程文件统一浏览（v3.5）
│   ├── mcp_server.py        # MCP SSE 服务器
│   ├── ftp_service.py       # FTP/FTPS/SFTP/TFTP 服务器
│   ├── sync_service.py      # Nextcloud 定时同步
│   └── ...
├── network/                 # 网络层
│   ├── dav_server.py        # 旧版 DAV 服务（仅兼容旧测试/工具）
│   ├── dav_client.py        # WebDAV 客户端（远程导入）
│   └── webdav_helper.py     # XML 响应构建
├── ui/                      # 视图层（Tkinter）
│   ├── app.py               # 主窗口 / 菜单 / 事件总线
│   ├── tabs/                # 标签页（联系人/日历/服务器/远程/文件）
│   ├── dialogs/             # 对话框（设置/事件/联系人/向导/确认）
│   └── widgets/             # 自定义控件（Toast/右键菜单/工具提示）
├── utils/                   # 工具层
│   ├── validators.py        # 端口/IP/密码强度校验
│   ├── attachment_store.py  # 附件文件存储管理
│   ├── path_helper.py       # 数据目录路径解析（v3.4）
│   ├── server_registry.py   # GUI/无头/MCP 共享服务器实例（v3.4）
│   ├── crypto.py            # Fernet 加密
│   └── ...
└── tests/                   # 测试（pytest + MCP + 鉴权 + 无头环境）
```

```mermaid
graph TB
    subgraph WebUI["Web 管理界面 (Vue 3 SPA)"]
        direction LR
        WLogin["登录页"]
        WDash["概览面板"]
        WContacts["联系人管理"]
        WCal["日历管理"]
        WFiles["文件管理"]
        WSettings["设置面板"]
    end

    subgraph GUI["图形界面（Tkinter）"]
        direction LR
        Contacts["联系人标签页"]
        Calendar["日历标签页"]
        Server["服务器标签页"]
        Remote["远程文件标签页"]
        Files["文件管理标签页"]
        Settings["设置对话框"]
    end

    subgraph Daemon["服务器（FastAPI + Uvicorn）"]
        direction LR
        DAV["DAV 协议"]
        REST["REST API"]
        MCP["MCP 协议"]
        AUTH["统一鉴权"]
    end

    subgraph Service["业务逻辑层"]
        direction LR
        ContactSvc["ContactService"]
        EventSvc["EventService"]
        AuthSvc["AuthService"]
        MountSvc["FileMountService"]
        FTPSvc["FTPService"]
    end

    subgraph Data["数据层"]
        DB[("SQLite (WAL)")]
        FS[("文件系统<br/>calendar_attachments/ + trash/")]
    end

    WebUI -->|HTTP| REST
    GUI -->|默认| Service
    GUI -->|--remote| REST
    Daemon --> Service
    Service --> Data
    REST -->|HTTP| AI["AI 工具<br/>opencode / Claude"]
    REST -->|HTTP| Client["DAV 客户端<br/>手机/电脑"]
    DAV -->|HTTP| Client
    MCP -->|HTTP SSE| AI
    FTP -->|TCP| FTPClient["FTP 客户端"]
```

## 技术栈

| 层面 | 技术 |
|------|------|
| GUI 框架 | Tkinter / ttk / tkinterdnd2 |
| 数据库 | SQLite (WAL 模式 + 线程安全) |
| 服务器框架 | FastAPI + Uvicorn（v3.0 统一 ASGI 运行时） |
| DAV 协议 | FastAPI / Starlette ASGI 路由 |
| REST API | FastAPI + Pydantic（自动生成 OpenAPI 文档） |
| MCP 服务 | FastMCP + Starlette（集成到主服务器） |
| 加密 | PBKDF2-HMAC-SHA256（密码）、Fernet/AES-128-CBC（远程连接密码） |
| 数据格式 | vCard 3.0 / iCalendar 2.0 |
| 时区 | pytz / tzlocal / Babel |
| 网络协议 | HTTP/WebDAV、FTP/FTPS、SFTP、TFTP、SMB/CIFS |
| 测试 | pytest + tracemalloc + 像素截图对比 |

## 注意事项

- 该服务仅设计用于本地网络或个人使用
- 开启密码后请妥善保管，密码丢失无法找回
- 请勿在公共网络环境中使用，建议配合 IP 白名单 + 强密码
- RAR 压缩包的结构浏览可用，但解压或提取文件需要系统已安装 `unrar`；打包版 EXE 不内置该工具
- Office 预览的 LibreOffice / ONLYOFFICE 模式需要额外安装对应软件或服务，微软 Office Online 模式需要文件所在地址能被公网访问

## 贡献

欢迎贡献代码、报告问题或提出建议！

### 报告问题

- 搜索 [Issues](https://github.com/hunyanjie/PersonalDAV/issues) 确认是否已有相同报告
- 提供复现步骤、操作系统、Python 版本等信息
- 如有相关日志，一并附上

### 提交 Pull Request

1. Fork 仓库并创建特性分支
2. 确保代码风格一致（参考现有代码）
3. 运行测试确保不破坏现有功能：`python tests/run_all.py`
4. 提交 PR 时说明改动目的和实现方式

### 开发环境

```bash
pip install -e ".[dev]"
python tests/run_all.py   # pytest 180 项 + MCP 测试 + 鉴权测试 + 无头检查
```

### 发布流程

1. 推送开发分支，等待 GitHub Actions 测试通过
2. 在 Actions 页面手动运行 CI，勾选 `package`，下载构建出的 EXE 验收
3. 验收通过后再打 `v*` 标签，由 Actions 生成 Draft Release
4. 确认 Release 内容后手动发布；如果发布后发现问题，用补丁版本（如 `v3.4.1`）修复，不移动旧标签

### 代码规范

- Python 3.12+，使用类型注解
- 新代码须通过 `mypy --strict` 检查
- 导入顺序：标准库 → 第三方 → 本地模块
- 类名 `PascalCase`，函数/变量 `snake_case`
- 提交消息格式：`类型(模块): 描述`（`feat` `fix` `refactor` `perf` `docs` `test` `chore`）

### 想提意见？

支持[提issue](https://github.com/hunyanjie/PersonalDAV/issues)。

## 免责声明

使用前请阅读完整的[免责声明](DISCLAIMER.md)。简言之：

- 本软件按「原样」提供，无任何明示或暗示保证
- 作者不对数据丢失、泄露或任何损害承担责任
- 用户应自行做好数据备份
- 不建议将本软件暴露到公网

## 许可证

本项目采用 **Apache License Version 2.0**。

### 为什么选择 Apache 2.0？

Apache 2.0 是**宽松许可证**，没有 copyleft 约束：

| 维度 | 说明 |
|------|------|
| ✅ **自由使用** | 可自由使用、修改、分发，无论个人还是商业 |
| ✅ **无需开源衍生代码** | 修改后不必公开源代码（与 GPL/MPL 不同） |
| ✅ **专利保护** | 包含明确的专利授权，贡献者自动授予专利许可 |
| ✅ **兼容性好** | 与 GPL v3 兼容，广泛用于开源生态 |
| ❌ **无 copyleft** | 修改者没有义务回馈改进到社区 |

### 对本项目而言

- **如果您在个人/公司项目中使用**：直接引用无需开源
- **如果您分发修改版本**：保留 Apache 2.0 声明即可，修改部分无需公开
- **专有代码可单独存在**：不受影响

完整许可证文本见 [LICENSE](LICENSE) 文件，或访问 [https://apache.org/licenses/LICENSE-2.0](https://apache.org/licenses/LICENSE-2.0)。

---

通过PersonalDAV，您可以完全掌控自己的联系人、日历和文件数据，无需依赖任何第三方服务。
