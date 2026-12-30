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


_ZH.update({
    "contact.title": "添加/编辑联系人",
    "contact.name": "姓名*:",
    "contact.nameTip": "必填。联系人显示名称",
    "contact.givenPinyin": "名字拼音:",
    "contact.familyPinyin": "姓氏拼音:",
    "contact.autoPinyin": "一键转拼音",
    "contact.autoPinyinTip": "根据姓名自动填写名字拼音和姓氏拼音，可再手动修改",
    "contact.email": "邮箱:",
    "contact.phone": "电话:",
    "contact.multiSeparator": "(多个用分号分隔)",
    "contact.emailTip": "多个邮箱请用分号(;)分隔",
    "contact.phoneTip": "多个电话请用分号(;)分隔",
    "contact.org": "组织/公司:",
    "contact.jobTitle": "职位:",
    "contact.url": "网址:",
    "contact.address": "地址:",
    "contact.birthday": "生日:",
    "contact.select": "选择",
    "contact.clear": "清除",
    "contact.groups": "分组:",
    "contact.groupsTip": "多个分组请用分号(;)分隔",
    "contact.notes": "备注:",
    "contact.otherFields": "其他 vCard 字段:",
    "contact.key": "键:",
    "contact.value": "值:",
    "contact.add": "增加",
    "contact.modify": "修改",
    "contact.delete": "删除",
    "contact.photo": "头像",
    "contact.noPhoto": "无头像",
    "contact.choosePhoto": "选择照片",
    "contact.clearPhoto": "清除照片",
    "contact.photoHint": "支持 JPG/PNG，自动缩放",
    "contact.ok": "确定",
    "contact.cancel": "取消",
    "contact.raw": "原始数据",
    "contact.pickDate": "选择日期",
    "contact.pickPhotoTitle": "选择头像图片",
    "contact.imageFiles": "图片文件",
    "contact.prompt": "提示",
    "contact.largeImage": "图片大小为 {size}MB，将自动缩放为缩略图，建议使用更小的图片。\n\n是否继续？",
    "contact.error": "错误",
    "contact.loadImageFailed": "无法加载图片:\n{error}",
    "contact.needName": "请先填写姓名",
    "contact.pinyinComponent": "需要拼音组件",
    "contact.pinyinInstall": "拼音转换需要 pypinyin。请执行：\n\npip install pypinyin",
    "contact.pinyinFailed": "拼音转换失败",
    "contact.pinyinNoContent": "未能从姓名中识别出可转换的内容",
    "contact.pinyinGenerated": "已生成拼音，请核对",
    "contact.vcardSource": "vCard 源码",
    "contact.vcardCurrent": "vCard 源码（当前表单）",
    "contact.rawFailed": "无法生成原始数据",
    "contact.keyEmpty": "键不能为空",
    "contact.selectField": "请选择一个字段",
    "contact.selectDeleteField": "请选择要删除的字段",
    "contact.confirm": "确认",
    "contact.deleteFields": "确定删除选中的 {n} 个字段?",
    "contact.selectCopyField": "请选择要复制的字段",
    "contact.edit": "编辑",
    "contact.duplicate": "重复",
    "contact.nameRequired": "姓名不能为空",
})
_EN.update({
    "contact.title": "Add/Edit Contact",
    "contact.name": "Name*:",
    "contact.nameTip": "Required. Contact display name",
    "contact.givenPinyin": "Given pinyin:",
    "contact.familyPinyin": "Family pinyin:",
    "contact.autoPinyin": "Auto pinyin",
    "contact.autoPinyinTip": "Auto-fill given/family pinyin from the name; editable",
    "contact.email": "Email:",
    "contact.phone": "Phone:",
    "contact.multiSeparator": "(separate multiple with semicolons)",
    "contact.emailTip": "Separate multiple emails with semicolons (;)",
    "contact.phoneTip": "Separate multiple phones with semicolons (;)",
    "contact.org": "Organization/Company:",
    "contact.jobTitle": "Job title:",
    "contact.url": "Website:",
    "contact.address": "Address:",
    "contact.birthday": "Birthday:",
    "contact.select": "Select",
    "contact.clear": "Clear",
    "contact.groups": "Groups:",
    "contact.groupsTip": "Separate multiple groups with semicolons (;)",
    "contact.notes": "Notes:",
    "contact.otherFields": "Other vCard fields:",
    "contact.key": "Key:",
    "contact.value": "Value:",
    "contact.add": "Add",
    "contact.modify": "Update",
    "contact.delete": "Delete",
    "contact.photo": "Photo",
    "contact.noPhoto": "No photo",
    "contact.choosePhoto": "Choose photo",
    "contact.clearPhoto": "Clear photo",
    "contact.photoHint": "Supports JPG/PNG, auto-scaled",
    "contact.ok": "OK",
    "contact.cancel": "Cancel",
    "contact.raw": "Raw data",
    "contact.pickDate": "Pick date",
    "contact.pickPhotoTitle": "Choose profile photo",
    "contact.imageFiles": "Image files",
    "contact.prompt": "Notice",
    "contact.largeImage": "Image is {size} MB and will be scaled to a thumbnail; a smaller image is recommended.\n\nContinue?",
    "contact.error": "Error",
    "contact.loadImageFailed": "Failed to load image:\n{error}",
    "contact.needName": "Enter a name first",
    "contact.pinyinComponent": "Pinyin component required",
    "contact.pinyinInstall": "Pinyin conversion requires pypinyin. Run:\n\npip install pypinyin",
    "contact.pinyinFailed": "Pinyin conversion failed",
    "contact.pinyinNoContent": "Could not detect convertible content in the name",
    "contact.pinyinGenerated": "Pinyin generated; please review",
    "contact.vcardSource": "vCard source",
    "contact.vcardCurrent": "vCard source (current form)",
    "contact.rawFailed": "Unable to generate raw data",
    "contact.keyEmpty": "Key cannot be empty",
    "contact.selectField": "Select a field",
    "contact.selectDeleteField": "Select a field to delete",
    "contact.confirm": "Confirm",
    "contact.deleteFields": "Delete the selected {n} field(s)?",
    "contact.selectCopyField": "Select a field to copy",
    "contact.edit": "Edit",
    "contact.duplicate": "Duplicate",
    "contact.nameRequired": "Name cannot be empty",
})
