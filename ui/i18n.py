"""桌面端（Tkinter）多语言支持。

语言设置保存在数据库 setting `ui_language`（zh / en），默认 zh。
目前覆盖主窗口菜单、导航标签和语言切换入口；其余对话框页面按相同方式逐步迁移。
"""

from __future__ import annotations

_state = {"lang": "zh"}

_ZH = {
    "shell.file": "文件",
    "shell.settings": "设置",
    "shell.exit": "退出",
    "shell.user": "用户",
    "shell.userManager": "用户管理...",
    "shell.createAdmin": "创建管理员账户...",
    "shell.help": "帮助",
    "shell.projectUrl": "项目地址",
    "shell.checkUpdate": "检查更新",
    "shell.about": "关于",
    "shell.tab.server": "服务器",
    "shell.tab.contacts": "联系人",
    "shell.tab.calendar": "日历",
    "shell.tab.files": "文件管理",
    "shell.tab.remote": "远程文件",
    "shell.ready": "就绪",
    "shell.language": "语言 / Language",
    "shell.languageRestartTitle": "语言",
    "shell.languageRestartMessage": "语言设置已保存，重启程序后生效。",
}

_EN = {
    "shell.file": "File",
    "shell.settings": "Settings",
    "shell.exit": "Exit",
    "shell.user": "User",
    "shell.userManager": "User Management...",
    "shell.createAdmin": "Create Admin Account...",
    "shell.help": "Help",
    "shell.projectUrl": "Project Homepage",
    "shell.checkUpdate": "Check for Updates",
    "shell.about": "About",
    "shell.tab.server": "Server",
    "shell.tab.contacts": "Contacts",
    "shell.tab.calendar": "Calendar",
    "shell.tab.files": "Files",
    "shell.tab.remote": "Remote Files",
    "shell.ready": "Ready",
    "shell.language": "Language / 语言",
    "shell.languageRestartTitle": "Language",
    "shell.languageRestartMessage": "Language setting saved. Restart the application to apply it.",
}


def get_language() -> str:
    return _state["lang"]


def set_language(lang: str) -> None:
    _state["lang"] = "en" if str(lang).lower().startswith("en") else "zh"


def init_desktop_i18n(settings_service) -> str:
    """从设置中恢复桌面语言，返回当前语言。"""
    try:
        lang = settings_service.get_setting("ui_language", "zh") or "zh"
    except Exception:
        lang = "zh"
    set_language(lang)
    return get_language()


def tr(key: str, **kwargs) -> str:
    table = _EN if _state["lang"] == "en" else _ZH
    text = table.get(key) or _ZH.get(key) or key
    if kwargs:
        try:
            return text.format(**kwargs)
        except Exception:
            return text
    return text
