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
    default = kwargs.pop('default', None)
    table = _EN if _state["lang"] == "en" else _ZH
    text = table.get(key) or _ZH.get(key) or default or key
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

_ZH.update({
    "contacts.col.name": "姓名",
    "contacts.col.email": "邮箱",
    "contacts.col.phone": "电话",
    "contacts.col.groups": "分组",
    "contacts.col.created": "添加时间",
    "contacts.col.updated": "修改时间",
    "contacts.filter": "分组筛选:",
    "contacts.list": "联系人列表",
    "contacts.all": "全部",
    "contacts.hint": "操作提示: 1) 点击复选框选择/取消 2) 表头复选框全选 3) 鼠标拖拽多选 4) 双击行编辑",
    "contacts.add": "添加联系人",
    "contacts.ocr": "识别名片",
    "contacts.edit": "编辑联系人",
    "contacts.delete": "删除联系人",
    "contacts.raw": "查看原始数据",
    "contacts.import": "导入数据",
    "contacts.importFile": "从文件导入...",
    "contacts.importUrl": "从 URL 导入...",
    "contacts.importClipboard": "从剪切板导入",
    "contacts.importText": "粘贴文本导入...",
    "contacts.importWebdav": "WebDAV 导入...",
    "contacts.importPreview": "预览导入...",
    "contacts.export": "导出选中",
    "contacts.sync": "同步",
    "contacts.refresh": "刷新列表",
    "contacts.prompt": "提示",
    "contacts.syncConfig": "请先在设置中配置 Nextcloud 同步",
    "contacts.syncStart": "联系人同步开始...",
    "contacts.syncDone": "同步完成: 拉取 {pulled}, 推送 {pushed}",
    "contacts.syncFailed": "同步失败",
    "contacts.ocrDisabledTitle": "名片识别未启用",
    "contacts.ocrDisabledMsg": "请先在 设置 → 基本设置 中开启「启用名片识别」。",
    "contacts.ocrDepsTitle": "需要安装 OCR 依赖",
    "contacts.ocrDepsMsg": "名片识别需要可选依赖。请在项目目录执行：\n\npip install -e \".[ocr]\"\n\n安装后重新启动 PersonalDAV。",
    "contacts.ocrPickTitle": "选择名片图片",
    "contacts.imageFiles": "图片文件",
    "contacts.readFailed": "读取失败",
    "contacts.readImageFailed": "无法读取图片：\n{error}",
    "contacts.recognizing": "正在识别名片...",
    "contacts.ocrFailed": "识别失败",
    "contacts.selectEdit": "请先选择要编辑的联系人",
    "contacts.contactDataMissing": "未找到该联系人的数据，请刷新列表后重试",
    "contacts.selectDelete": "请先选择要删除的联系人",
    "contacts.confirm": "确认",
    "contacts.deleteConfirm": "确定删除选中的 {n} 个联系人吗？",
    "contacts.selectRaw": "请先选中要查看原始数据的联系人",
    "contacts.rawMissing": "未找到所选联系人的原始数据",
    "contacts.rawTitle": "原始数据",
    "contacts.webdavTitle": "从 WebDAV 导入联系人",
    "contacts.noName": "(无姓名)",
    "contacts.parseFailed": "(解析失败)",
    "contacts.selectExport": "请先选择要导出的联系人",
    "contacts.allFiles": "所有文件",
    "contacts.exported": "成功导出 {n} 个联系人",
})
_EN.update({
    "contacts.col.name": "Name",
    "contacts.col.email": "Email",
    "contacts.col.phone": "Phone",
    "contacts.col.groups": "Groups",
    "contacts.col.created": "Added",
    "contacts.col.updated": "Modified",
    "contacts.filter": "Group filter:",
    "contacts.list": "Contacts",
    "contacts.all": "All",
    "contacts.hint": "Tips: 1) click checkbox to select/deselect 2) header checkbox selects all 3) drag to multi-select 4) double-click to edit",
    "contacts.add": "Add Contact",
    "contacts.ocr": "Scan Card",
    "contacts.edit": "Edit Contact",
    "contacts.delete": "Delete Contact",
    "contacts.raw": "View Raw Data",
    "contacts.import": "Import Data",
    "contacts.importFile": "Import from File...",
    "contacts.importUrl": "Import from URL...",
    "contacts.importClipboard": "Import from Clipboard",
    "contacts.importText": "Import Pasted Text...",
    "contacts.importWebdav": "WebDAV Import...",
    "contacts.importPreview": "Import Preview...",
    "contacts.export": "Export Selected",
    "contacts.sync": "Sync",
    "contacts.refresh": "Refresh",
    "contacts.prompt": "Notice",
    "contacts.syncConfig": "Configure Nextcloud sync in Settings first",
    "contacts.syncStart": "Contact sync started...",
    "contacts.syncDone": "Sync complete: pulled {pulled}, pushed {pushed}",
    "contacts.syncFailed": "Sync failed",
    "contacts.ocrDisabledTitle": "Business card OCR disabled",
    "contacts.ocrDisabledMsg": "Enable \"Business card OCR\" in Settings → General first.",
    "contacts.ocrDepsTitle": "OCR dependencies required",
    "contacts.ocrDepsMsg": "Business card OCR needs optional dependencies. Run in the project directory:\n\npip install -e \".[ocr]\"\n\nThen restart PersonalDAV.",
    "contacts.ocrPickTitle": "Choose card image",
    "contacts.imageFiles": "Image files",
    "contacts.readFailed": "Read failed",
    "contacts.readImageFailed": "Failed to read image:\n{error}",
    "contacts.recognizing": "Scanning business card...",
    "contacts.ocrFailed": "Recognition failed",
    "contacts.selectEdit": "Select a contact to edit first",
    "contacts.contactDataMissing": "Contact data not found; refresh and try again",
    "contacts.selectDelete": "Select a contact to delete first",
    "contacts.confirm": "Confirm",
    "contacts.deleteConfirm": "Delete the selected {n} contact(s)?",
    "contacts.selectRaw": "Select a contact to view raw data first",
    "contacts.rawMissing": "Raw data not found for the selected contact",
    "contacts.rawTitle": "Raw Data",
    "contacts.webdavTitle": "Import Contacts from WebDAV",
    "contacts.noName": "(No name)",
    "contacts.parseFailed": "(Parse failed)",
    "contacts.selectExport": "Select contacts to export first",
    "contacts.allFiles": "All files",
    "contacts.exported": "Exported {n} contact(s)",
})

_ZH.update({
    "common.ok": "确定", "common.cancel": "取消", "common.edit": "编辑",
    "common.delete": "删除", "common.duplicate": "重复", "common.error": "错误",
    "common.prompt": "提示", "common.confirm": "确认", "common.key": "键",
    "common.value": "值", "common.add": "增加", "common.modify": "修改",
    "event.title": "添加/编辑日历事件",
    "event.tab.basic": "基本信息", "event.tab.time": "时间设置",
    "event.tab.reminder": "提醒设置", "event.tab.attachment": "附件",
    "event.tab.advanced": "高级设置", "event.raw": "查看原始数据",
    "event.basicFrame": "事件基本信息", "event.id": "事件ID:",
    "event.summary": "事件标题*:", "event.summaryTip": "必填。事件的简要标题",
    "event.location": "地点:", "event.locationTip": "事件发生的地点或会议室",
    "event.description": "描述:", "event.descriptionTip": "事件的详细描述或备注",
    "event.status": "事件状态:", "event.statusTip": "事件状态: 已确认/待定/已取消",
    "event.version": "日历版本:", "event.versionTip": "iCalendar 版本号，通常保持 2.0",
    "event.allday": "全天事件", "event.startDate": "开始日期*:",
    "event.endDate": "结束日期*:", "event.now": "当前时间",
    "event.startTz": "开始时区:", "event.endTz": "结束时区:",
    "event.sameTz": "结束时间使用相同时区", "event.quickDuration": "快速调整持续时间:",
    "event.repeat": "重复规则:", "event.endCond": "结束条件:",
    "event.exdates": "例外日期:", "event.addDate": "添加日期",
    "event.edit": "编辑", "event.removeSelected": "移除选中",
    "event.exdateHint": "例外日期在重复事件中跳过",
    "event.pickExdate": "选择例外日期", "event.editExdate": "编辑例外日期",
    "event.selectEditExdate": "请先选择要编辑的例外日期",
    "event.selectRemoveExdate": "请先选择要移除的例外日期",
    "event.reminderList": "提醒列表", "event.addReminder": "添加提醒",
    "event.editReminder": "编辑提醒", "event.deleteReminder": "删除提醒",
    "event.dblEdit": "双击列表项编辑",
    "event.forceReminder": "强制提醒 (让客户端尽可能显示提醒)",
    "event.presets": "预设提醒（双击添加）",
    "event.normalEvents": "常规事件:", "event.allDayEvents": "全天事件:",
    "event.attachments": "事件附件", "event.addFile": "添加文件",
    "event.addLink": "添加链接", "event.editSelected": "编辑选中",
    "event.openSelected": "打开选中", "event.filename": "文件名/链接",
    "event.size": "大小", "event.type": "类型",
    "event.pickAttachment": "选择附件文件",
    "event.readFileFailed": "无法读取文件:\n{error}",
    "event.addLinkPrompt": "请输入附件链接 URL:",
    "event.selectRemoveAttachment": "请先选择要移除的附件",
    "event.selectOpenAttachment": "请先选择要打开的附件",
    "event.attachmentMissing": "附件文件不存在或无法读取",
    "event.openAttachmentFailed": "无法打开附件:\n{error}",
    "event.selectEditAttachment": "请先选择要编辑的附件",
    "event.pickReplaceFile": "选择替换文件",
    "event.replaceFileFailed": "无法替换文件:\n{error}",
    "event.editLinkPrompt": "修改附件链接 URL:",
    "event.link": "链接",
    "event.advancedFrame": "高级设置", "event.category": "分类:",
    "event.priority": "优先级:", "event.transparency": "透明度:",
    "event.organizer": "组织者:", "event.sequence": "序列号:",
    "event.attendees": "参与者:", "event.otherFields": "其他字段:",
    "event.keyEmpty": "键不能为空", "event.selectField": "请选择一个字段",
    "event.selectDeleteField": "请选择要删除的字段",
    "event.deleteFields": "确定删除选中的 {n} 个字段?",
    "event.selectCopyField": "请选择要复制的字段",
    "event.customRepeat": "自定义重复设置", "event.freq": "重复频率:",
    "event.interval": "重复间隔:",
    "event.selectDeleteReminder": "请先选择要删除的提醒",
    "event.selectEditReminder": "请先选择要编辑的提醒",
    "event.selectPreset": "请先选择预设提醒",
    "event.rawData": "原始数据",
    "event.needSummary": "请填写事件标题",
    "event.needTime": "请填写完整的时间",
    "event.defaultReminder": "默认提醒: {text}",
    "event.eventReminder": "事件提醒: {text}",
})
_EN.update({
    "common.ok": "OK", "common.cancel": "Cancel", "common.edit": "Edit",
    "common.delete": "Delete", "common.duplicate": "Duplicate", "common.error": "Error",
    "common.prompt": "Notice", "common.confirm": "Confirm", "common.key": "Key",
    "common.value": "Value", "common.add": "Add", "common.modify": "Update",
    "event.title": "Add/Edit Calendar Event",
    "event.tab.basic": "Basic Info", "event.tab.time": "Time",
    "event.tab.reminder": "Reminders", "event.tab.attachment": "Attachments",
    "event.tab.advanced": "Advanced", "event.raw": "View Raw Data",
    "event.basicFrame": "Event Basic Info", "event.id": "Event ID:",
    "event.summary": "Event Title*:", "event.summaryTip": "Required. Short title of the event",
    "event.location": "Location:", "event.locationTip": "Where the event takes place",
    "event.description": "Description:", "event.descriptionTip": "Detailed description or notes",
    "event.status": "Status:", "event.statusTip": "Event status: Confirmed/Tentative/Cancelled",
    "event.version": "Calendar version:", "event.versionTip": "iCalendar version, usually 2.0",
    "event.allday": "All-day event", "event.startDate": "Start date*:",
    "event.endDate": "End date*:", "event.now": "Now",
    "event.startTz": "Start timezone:", "event.endTz": "End timezone:",
    "event.sameTz": "Use same timezone for end", "event.quickDuration": "Quick duration:",
    "event.repeat": "Repeat:", "event.endCond": "End condition:",
    "event.exdates": "Exception dates:", "event.addDate": "Add date",
    "event.edit": "Edit", "event.removeSelected": "Remove selected",
    "event.exdateHint": "Exception dates are skipped in repeating events",
    "event.pickExdate": "Pick exception date", "event.editExdate": "Edit exception date",
    "event.selectEditExdate": "Select an exception date to edit first",
    "event.selectRemoveExdate": "Select an exception date to remove first",
    "event.reminderList": "Reminder List", "event.addReminder": "Add Reminder",
    "event.editReminder": "Edit Reminder", "event.deleteReminder": "Delete Reminder",
    "event.dblEdit": "Double-click a row to edit",
    "event.forceReminder": "Force reminder (ask clients to show it if possible)",
    "event.presets": "Reminder presets (double-click to add)",
    "event.normalEvents": "Normal events:", "event.allDayEvents": "All-day events:",
    "event.attachments": "Event Attachments", "event.addFile": "Add File",
    "event.addLink": "Add Link", "event.editSelected": "Edit Selected",
    "event.openSelected": "Open Selected", "event.filename": "File/Link",
    "event.size": "Size", "event.type": "Type",
    "event.pickAttachment": "Choose attachment file",
    "event.readFileFailed": "Failed to read file:\n{error}",
    "event.addLinkPrompt": "Enter attachment URL:",
    "event.selectRemoveAttachment": "Select an attachment to remove first",
    "event.selectOpenAttachment": "Select an attachment to open first",
    "event.attachmentMissing": "Attachment file does not exist or cannot be read",
    "event.openAttachmentFailed": "Failed to open attachment:\n{error}",
    "event.selectEditAttachment": "Select an attachment to edit first",
    "event.pickReplaceFile": "Choose replacement file",
    "event.replaceFileFailed": "Failed to replace file:\n{error}",
    "event.editLinkPrompt": "Edit attachment URL:",
    "event.link": "Link",
    "event.advancedFrame": "Advanced", "event.category": "Categories:",
    "event.priority": "Priority:", "event.transparency": "Transparency:",
    "event.organizer": "Organizer:", "event.sequence": "Sequence:",
    "event.attendees": "Attendees:", "event.otherFields": "Other fields:",
    "event.keyEmpty": "Key cannot be empty", "event.selectField": "Select a field",
    "event.selectDeleteField": "Select a field to delete",
    "event.deleteFields": "Delete the selected {n} field(s)?",
    "event.selectCopyField": "Select a field to copy",
    "event.customRepeat": "Custom Repeat", "event.freq": "Frequency:",
    "event.interval": "Interval:",
    "event.selectDeleteReminder": "Select a reminder to delete first",
    "event.selectEditReminder": "Select a reminder to edit first",
    "event.selectPreset": "Select a reminder preset first",
    "event.rawData": "Raw Data",
    "event.needSummary": "Enter an event title",
    "event.needTime": "Enter a complete time",
    "event.defaultReminder": "Default reminder: {text}",
    "event.eventReminder": "Event reminder: {text}",
})


_ZH.update({
    "calendar.col.summary": "事件", "calendar.col.start": "开始时间",
    "calendar.col.end": "结束时间", "calendar.col.categories": "分类",
    "calendar.col.created": "添加时间", "calendar.col.updated": "修改时间",
    "calendar.filter": "分类筛选:", "calendar.all": "全部",
    "calendar.view": "  视图:", "calendar.viewAgenda": "议程", "calendar.viewMonth": "月视图",
    "calendar.list": "日历事件列表", "calendar.monthView": "月视图",
    "calendar.today": "今天", "calendar.selectedDay": "选定日事件",
    "calendar.add": "添加事件", "calendar.edit": "编辑事件", "calendar.delete": "删除事件",
    "calendar.syncStart": "事件同步开始...",
    "calendar.syncDone": "同步完成: 拉取 {pulled}, 推送 {pushed}",
    "calendar.syncFailed": "同步失败", "calendar.noTitle": "(无标题)",
    "calendar.allDay": "全天", "calendar.selectDayEvent": "请先选择当天的事件",
    "calendar.selectEdit": "请先选择要编辑的事件",
    "calendar.dataMissing": "未找到该事件的数据，请刷新列表后重试",
    "calendar.selectDelete": "请先选择要删除的事件",
    "calendar.deleteConfirm": "确定删除选中的 {n} 个事件吗？",
    "calendar.selectRaw": "请先选中要查看原始数据的事件",
    "calendar.rawMissing": "未找到所选事件的原始数据",
    "calendar.webdavTitle": "从 WebDAV 导入日历",
    "calendar.selectExport": "请先选择要导出的事件",
    "calendar.exported": "成功导出 {n} 个事件",
    "calendar.month1": "1月", "calendar.month2": "2月", "calendar.month3": "3月",
    "calendar.month4": "4月", "calendar.month5": "5月", "calendar.month6": "6月",
    "calendar.month7": "7月", "calendar.month8": "8月", "calendar.month9": "9月",
    "calendar.month10": "10月", "calendar.month11": "11月", "calendar.month12": "12月",
})
_EN.update({
    "calendar.col.summary": "Event", "calendar.col.start": "Start",
    "calendar.col.end": "End", "calendar.col.categories": "Categories",
    "calendar.col.created": "Added", "calendar.col.updated": "Modified",
    "calendar.filter": "Category filter:", "calendar.all": "All",
    "calendar.view": "  View:", "calendar.viewAgenda": "Agenda", "calendar.viewMonth": "Month",
    "calendar.list": "Calendar Events", "calendar.monthView": "Month View",
    "calendar.today": "Today", "calendar.selectedDay": "Events on Selected Day",
    "calendar.add": "Add Event", "calendar.edit": "Edit Event", "calendar.delete": "Delete Event",
    "calendar.syncStart": "Event sync started...",
    "calendar.syncDone": "Sync complete: pulled {pulled}, pushed {pushed}",
    "calendar.syncFailed": "Sync failed", "calendar.noTitle": "(Untitled)",
    "calendar.allDay": "All day", "calendar.selectDayEvent": "Select an event for that day first",
    "calendar.selectEdit": "Select an event to edit first",
    "calendar.dataMissing": "Event data not found; refresh and try again",
    "calendar.selectDelete": "Select an event to delete first",
    "calendar.deleteConfirm": "Delete the selected {n} event(s)?",
    "calendar.selectRaw": "Select an event to view raw data first",
    "calendar.rawMissing": "Raw data not found for the selected event",
    "calendar.webdavTitle": "Import Calendar from WebDAV",
    "calendar.selectExport": "Select events to export first",
    "calendar.exported": "Exported {n} event(s)",
    "calendar.month1": "Jan", "calendar.month2": "Feb", "calendar.month3": "Mar",
    "calendar.month4": "Apr", "calendar.month5": "May", "calendar.month6": "Jun",
    "calendar.month7": "Jul", "calendar.month8": "Aug", "calendar.month9": "Sep",
    "calendar.month10": "Oct", "calendar.month11": "Nov", "calendar.month12": "Dec",
})


_ZH.update({
    "files.head.name": "名称", "files.head.type": "类型", "files.head.size": "大小",
    "files.head.modified": "修改时间", "files.frame": "本地 DAV 文件管理",
    "files.root": "根目录:", "files.browse": "文件浏览", "files.up": "返回上级",
    "files.upload": "上传", "files.download": "下载",
    "files.deleteMount": "删除挂载点", "files.renameMount": "重命名挂载点",
    "files.newMount": "新建挂载点", "files.refresh": "刷新",
    "files.search": "搜索:", "files.clear": "清空", "files.trash": "回收站",
    "files.delete": "删除", "files.rename": "重命名", "files.newFolder": "新建文件夹",
    "files.noMounts": "无挂载点", "files.mountMissing": "挂载点 '{name}' 不存在",
    "files.pathForbidden": "路径越权", "files.readDirFailed": "无法读取目录: {error}",
    "files.folder": "文件夹", "files.file": "文件",
    "files.selectDeleteMount": "请选择要删除的挂载点",
    "files.confirmDeleteMount": "确定要删除挂载点 '{name}' 吗？(仅删除挂载配置，不会删除实际磁盘文件)",
    "files.selectSingleMount": "请选择单个挂载点",
    "files.newMountName": "新挂载点名称:",
    "files.copyFailed": "复制文件失败: {error}", "files.openFailed": "打开文件失败: {error}",
    "files.enterMountFirst": "请先进入挂载点",
    "files.pickUploadTitle": "选择要上传的文件",
    "files.conflict": "文件冲突",
    "files.conflictMsg": "文件 '{name}' 已存在。\n点击'是'覆盖，'否'自动重命名，'取消'跳过。",
    "files.uploadFailed": "上传失败", "files.selectFile": "请先选择文件",
    "files.pickDownloadDir": "选择下载目录", "files.downloadFailed": "下载失败",
    "files.done": "完成", "files.downloadDone": "下载完成",
    "files.enterMountDelete": "请先进入挂载点再删除文件",
    "files.selectDeleteFile": "请先选择要删除的文件",
    "files.confirmDeleteTitle": "确认删除",
    "files.confirmDeleteFiles": "确定要删除选中的 {n} 项吗？",
    "files.deleteFailed": "删除失败",
    "files.enterMountRename": "请先进入挂载点再重命名",
    "files.selectSingleItem": "请选择单个文件或文件夹",
    "files.newName": "新名称:", "files.renameFailed": "重命名失败",
    "files.enterMountNewFolder": "请先进入挂载点再新建文件夹",
    "files.folderName": "文件夹名称:", "files.createFailed": "创建失败: {error}",
    "files.uploadHere": "上传到此目录", "files.upDir": "返回上级目录",
    "files.sortAsc": "升序", "files.sortDesc": "降序",
})
_EN.update({
    "files.head.name": "Name", "files.head.type": "Type", "files.head.size": "Size",
    "files.head.modified": "Modified", "files.frame": "Local DAV Files",
    "files.root": "Root:", "files.browse": "Browse", "files.up": "Up",
    "files.upload": "Upload", "files.download": "Download",
    "files.deleteMount": "Delete Mount", "files.renameMount": "Rename Mount",
    "files.newMount": "New Mount", "files.refresh": "Refresh",
    "files.search": "Search:", "files.clear": "Clear", "files.trash": "Trash",
    "files.delete": "Delete", "files.rename": "Rename", "files.newFolder": "New Folder",
    "files.noMounts": "No mounts", "files.mountMissing": "Mount '{name}' does not exist",
    "files.pathForbidden": "Access denied", "files.readDirFailed": "Failed to read directory: {error}",
    "files.folder": "Folder", "files.file": "File",
    "files.selectDeleteMount": "Select a mount to delete first",
    "files.confirmDeleteMount": "Delete mount '{name}'? (Removes the mount config only; files on disk are kept)",
    "files.selectSingleMount": "Select a single mount first",
    "files.newMountName": "New mount name:",
    "files.copyFailed": "Failed to copy file: {error}", "files.openFailed": "Failed to open file: {error}",
    "files.enterMountFirst": "Enter a mount first",
    "files.pickUploadTitle": "Choose files to upload",
    "files.conflict": "File conflict",
    "files.conflictMsg": "File '{name}' already exists.\nYes: overwrite, No: auto-rename, Cancel: skip.",
    "files.uploadFailed": "Upload failed", "files.selectFile": "Select a file first",
    "files.pickDownloadDir": "Choose download directory", "files.downloadFailed": "Download failed",
    "files.done": "Done", "files.downloadDone": "Download complete",
    "files.enterMountDelete": "Enter a mount before deleting files",
    "files.selectDeleteFile": "Select files to delete first",
    "files.confirmDeleteTitle": "Confirm Delete",
    "files.confirmDeleteFiles": "Delete the selected {n} item(s)?",
    "files.deleteFailed": "Delete failed",
    "files.enterMountRename": "Enter a mount before renaming",
    "files.selectSingleItem": "Select a single file or folder first",
    "files.newName": "New name:", "files.renameFailed": "Rename failed",
    "files.enterMountNewFolder": "Enter a mount before creating a folder",
    "files.folderName": "Folder name:", "files.createFailed": "Create failed: {error}",
    "files.uploadHere": "Upload to This Folder", "files.upDir": "Go Up",
    "files.sortAsc": "ascending", "files.sortDesc": "descending",
})


_ZH.update({
    "server.frame": "服务器控制", "server.port": "端口号:",
    "server.start": "启动服务器", "server.stop": "停止服务器",
    "server.webui": "Web面板", "server.ftpFrame": "FTP / SFTP / TFTP 文件服务",
    "server.startSelected": "启动选中服务", "server.stopSelected": "停止选中服务",
    "server.statusStopped": "状态: 已停止", "server.statusRunning": "状态: 运行中",
    "server.log": "运行日志", "server.clientInfo": "客户端配置信息",
    "server.rootEmpty": "{name} 根目录为空",
    "server.rootMissing": "{name} 根目录不存在: {path}",
    "server.ftpStarted": "FTP/SFTP/TFTP 服务已启动",
    "server.ftpStartFailed": "文件服务启动失败（请检查设置与端口占用）",
    "server.startException": "启动异常: {error}",
    "server.ftpStopped": "文件服务已停止",
    "server.autoStartSkipped": "{name} 自动启动跳过: 根目录无效 ({root})",
    "server.autoStarted": "文件服务 (FTP/SFTP/TFTP) 已自动启动",
    "server.autoStartFailed": "文件服务自动启动失败: {error}",
    "server.accountPlaceholder": "[账户@]", "server.encodingNote": " (编码: {encoding})",
    "server.webuiHeader": "Web 管理面板:",
    "server.apiDocsHeader": "REST API 文档:",
    "server.swaggerNote": "Swagger 接口文档",
    "server.browserTest": "在浏览器中测试:",
    "server.adminPanel": "管理面板",
    "server.davService": "DAV 服务:",
    "server.rawData": "原始数据:",
    "server.fileServices": "文件服务:",
    "server.portError": "端口错误",
    "server.startFailed": "服务器启动失败: {error}",
    "server.startedHttpsOnly": "服务器已启动 (仅 HTTPS:{port})",
    "server.startedBoth": "服务器已启动 (HTTP:{http} + HTTPS:{https})",
    "server.startedHttp": "服务器已启动 (HTTP:{port})",
    "server.stopped": "服务器已停止",
})
_EN.update({
    "server.frame": "Server Control", "server.port": "Port:",
    "server.start": "Start Server", "server.stop": "Stop Server",
    "server.webui": "Web Panel", "server.ftpFrame": "FTP / SFTP / TFTP File Services",
    "server.startSelected": "Start Selected", "server.stopSelected": "Stop Selected",
    "server.statusStopped": "Status: Stopped", "server.statusRunning": "Status: Running",
    "server.log": "Runtime Log", "server.clientInfo": "Client Configuration",
    "server.rootEmpty": "{name} root directory is empty",
    "server.rootMissing": "{name} root directory does not exist: {path}",
    "server.ftpStarted": "FTP/SFTP/TFTP services started",
    "server.ftpStartFailed": "File service failed to start (check settings and port usage)",
    "server.startException": "Start error: {error}",
    "server.ftpStopped": "File services stopped",
    "server.autoStartSkipped": "{name} auto-start skipped: invalid root ({root})",
    "server.autoStarted": "File services (FTP/SFTP/TFTP) auto-started",
    "server.autoStartFailed": "File services auto-start failed: {error}",
    "server.accountPlaceholder": "[user@]", "server.encodingNote": " (encoding: {encoding})",
    "server.webuiHeader": "Web Management Panel:",
    "server.apiDocsHeader": "REST API Docs:",
    "server.swaggerNote": "Swagger API documentation",
    "server.browserTest": "Test in browser:",
    "server.adminPanel": "Management Panel",
    "server.davService": "DAV Service:",
    "server.rawData": "Raw data:",
    "server.fileServices": "File services:",
    "server.portError": "Port Error",
    "server.startFailed": "Server start failed: {error}",
    "server.startedHttpsOnly": "Server started (HTTPS only:{port})",
    "server.startedBoth": "Server started (HTTP:{http} + HTTPS:{https})",
    "server.startedHttp": "Server started (HTTP:{port})",
    "server.stopped": "Server stopped",
})


_ZH.update({
    "sec.tab.password": "密码验证", "sec.tab.ip": "IP 控制", "sec.tab.rate": "频率限制",
    "sec.tab.url": "URL/Referer/远程", "sec.tab.users": "用户账户",
    "sec.usersFrame": "多用户账户",
    "sec.usersDesc": "创建管理员、编辑者和查看者账户，设置文件空间配额。\n每个用户的联系人、日程和文件相互独立；首位管理员会接收旧数据。",
    "sec.openUsers": "打开用户管理", "sec.pwFrame": "访问密码",
    "sec.setPw": "设置密码", "sec.changePw": "更改密码", "sec.clearPw": "清除密码",
    "sec.pwDesc": "设置后 WebDAV、MCP 等所有服务均需密码验证。",
    "sec.forcePw": "强制要求密码（未设密码时拒绝访问）",
    "sec.ipFrame": "IP 访问控制（留空 = 不限制）",
    "sec.whitelist": "白名单（每行一个 IP / CIDR / 通配符）:",
    "sec.blacklist": "黑名单（每行一个 IP / CIDR / 通配符）:",
    "sec.ipExample": "示例: 127.0.0.1 | 192.168.1.0/24 | 10.0.* | 白名单非空时只允许白名单 IP 访问",
    "sec.invalidFormat": "{n} 个无效格式",
    "sec.whitelistName": "白名单", "sec.blacklistName": "黑名单",
    "sec.bypassLocalhost": "本机访问免密码",
    "sec.bypassFrame": "免密码 IP（以下 IP 访问时不需密码验证）",
    "sec.bypassHint": "每行一个 IP / CIDR / 通配符:",
    "sec.rateFrame": "访问频率限制", "sec.rateEnable": "启用访问频率限制",
    "sec.rateMax": "每分钟最大请求数:",
    "sec.rateNote": "超过限制的请求将被返回 429 Too Many Requests",
    "sec.urlFrame": "URL 鉴权（附件下载链接 时间戳+随机数+MD5）",
    "sec.urlEnable": "启用 URL 鉴权", "sec.urlExpiry": "令牌有效期（秒）:",
    "sec.urlNote1": "开启后附件下载链接需携带 ?token=&ts=&nonce= 参数，",
    "sec.urlNote2": "令牌由服务端密钥 + 时间戳 + 随机数 + 路径 MD5 生成。",
    "sec.refFrame": "Referer 鉴权（防盗链）", "sec.refEnable": "启用 Referer 鉴权",
    "sec.refPrefix": "允许的 Referer 前缀（每行一个，匹配开头）:",
    "sec.refExample": "示例: http://localhost:8080 | https://example.com",
    "sec.remoteFrame": "远程鉴权（转发请求到外部服务验证）",
    "sec.remoteEnable": "启用远程鉴权（开启后将转发所有请求到远程地址验证，通过后可跳过密码校验）",
    "sec.remoteUrl": "远程鉴权 URL:", "sec.remoteTimeout": "超时（秒）:",
    "sec.remoteNote": "POST JSON 到远程地址，返回 allow/ok/true/1/yes 表示允许，其余拒绝。",
    "sec.remoteBody": "请求体: {\"path\",\"method\",\"headers\",\"client_ip\",\"timestamp\"}",
    "sec.pwStatusSet": "访问密码: 已设置", "sec.pwStatusUnset": "访问密码: 未设置",
    "sec.noPw": "当前未设置密码，请使用「设置密码」",
    "sec.changeTitle": "更改密码", "sec.setTitle": "设置密码",
    "sec.currentPw": "当前密码:", "sec.newPw": "新密码:", "sec.confirmPw": "确认密码:",
    "sec.mismatch": "两次密码不一致", "sec.match": "✓ 密码一致",
    "sec.wrongCurrent": "当前密码不正确", "sec.pwEmpty": "密码不能为空",
    "sec.success": "成功", "sec.pwUpdated": "密码已更新",
    "sec.clearTitle": "清除密码", "sec.clearPrompt": "请输入当前密码以确认清除:",
    "sec.wrongPw": "密码不正确", "sec.pwCleared": "密码已清除",
    "sec.clearBtn": "确定清除", "sec.ipFormatError": "IP 格式错误",
    "sec.invalidEntries": "{name} 中存在无效条目:\n{lines}",
    "sec.bypassName": "免密码 IP",
})
_EN.update({
    "sec.tab.password": "Password", "sec.tab.ip": "IP Control", "sec.tab.rate": "Rate Limit",
    "sec.tab.url": "URL/Referer/Remote", "sec.tab.users": "User Accounts",
    "sec.usersFrame": "Multi-user Accounts",
    "sec.usersDesc": "Create admin, editor, and viewer accounts with file quotas.\nEach user's contacts, events, and files are isolated; the first admin inherits legacy data.",
    "sec.openUsers": "Open User Management", "sec.pwFrame": "Access Password",
    "sec.setPw": "Set Password", "sec.changePw": "Change Password", "sec.clearPw": "Clear Password",
    "sec.pwDesc": "When set, WebDAV, MCP, and all services require password verification.",
    "sec.forcePw": "Require password (deny access when unset)",
    "sec.ipFrame": "IP Access Control (empty = unrestricted)",
    "sec.whitelist": "Whitelist (one IP / CIDR / wildcard per line):",
    "sec.blacklist": "Blacklist (one IP / CIDR / wildcard per line):",
    "sec.ipExample": "Example: 127.0.0.1 | 192.168.1.0/24 | 10.0.* | When whitelist is non-empty only whitelisted IPs are allowed",
    "sec.invalidFormat": "{n} invalid entries",
    "sec.whitelistName": "Whitelist", "sec.blacklistName": "Blacklist",
    "sec.bypassLocalhost": "Skip password for localhost",
    "sec.bypassFrame": "Password-free IPs (no password required from these IPs)",
    "sec.bypassHint": "One IP / CIDR / wildcard per line:",
    "sec.rateFrame": "Rate Limit", "sec.rateEnable": "Enable rate limiting",
    "sec.rateMax": "Max requests per minute:",
    "sec.rateNote": "Requests over the limit return 429 Too Many Requests",
    "sec.urlFrame": "URL Auth (attachment link timestamp + nonce + MD5)",
    "sec.urlEnable": "Enable URL auth", "sec.urlExpiry": "Token lifetime (seconds):",
    "sec.urlNote1": "When enabled, attachment links must include ?token=&ts=&nonce=",
    "sec.urlNote2": "Token is generated from server key + timestamp + nonce + path MD5.",
    "sec.refFrame": "Referer Auth (hotlink protection)", "sec.refEnable": "Enable Referer auth",
    "sec.refPrefix": "Allowed Referer prefixes (one per line, prefix match):",
    "sec.refExample": "Example: http://localhost:8080 | https://example.com",
    "sec.remoteFrame": "Remote Auth (forward requests to external service)",
    "sec.remoteEnable": "Enable remote auth (all requests are forwarded to the remote URL; approval skips password check)",
    "sec.remoteUrl": "Remote auth URL:", "sec.remoteTimeout": "Timeout (seconds):",
    "sec.remoteNote": "POST JSON to the remote URL; allow/ok/true/1/yes grants access, otherwise deny.",
    "sec.remoteBody": "Request body: {\"path\",\"method\",\"headers\",\"client_ip\",\"timestamp\"}",
    "sec.pwStatusSet": "Access password: Set", "sec.pwStatusUnset": "Access password: Not set",
    "sec.noPw": "No password is set; use Set Password",
    "sec.changeTitle": "Change Password", "sec.setTitle": "Set Password",
    "sec.currentPw": "Current password:", "sec.newPw": "New password:", "sec.confirmPw": "Confirm password:",
    "sec.mismatch": "Passwords do not match", "sec.match": "✓ Passwords match",
    "sec.wrongCurrent": "Current password is incorrect", "sec.pwEmpty": "Password cannot be empty",
    "sec.success": "Success", "sec.pwUpdated": "Password updated",
    "sec.clearTitle": "Clear Password", "sec.clearPrompt": "Enter current password to confirm clearing:",
    "sec.wrongPw": "Incorrect password", "sec.pwCleared": "Password cleared",
    "sec.clearBtn": "Confirm Clear", "sec.ipFormatError": "Invalid IP Format",
    "sec.invalidEntries": "Invalid entries in {name}:\n{lines}",
    "sec.bypassName": "Password-free IPs",
})


_ZH.update({'rc.undo': '撤销 (Ctrl+Z)', 'rc.redo': '重做 (Ctrl+Y)', 'rc.cut': '剪切 (Ctrl+X)', 'rc.copy': '复制 (Ctrl+C)', 'rc.paste': '粘贴 (Ctrl+V)', 'rc.delete': '删除 (Del)', 'rc.selectAll': '全选 (Ctrl+A)', 'rc.edit': '编辑选中', 'rc.deleteSel': '删除选中', 'rc.export': '导出选中', 'rc.showRaw': '查看原始数据', 'rc.registerFailed': '右键菜单注册失败: 类型 {type} 暂不支持', 'progress.init': '正在初始化...', 'progress.new': '新增', 'progress.updated': '更新', 'progress.unchanged': '相同', 'progress.failed': '失败', 'progress.detailLog': '详细日志', 'progress.cancel': '取消', 'progress.close': '关闭', 'trash.colName': '文件名', 'trash.colOriginal': '原路径', 'trash.colSize': '大小', 'trash.colDeleted': '删除时间', 'trash.restore': '还原选中', 'trash.deletePermanent': '永久删除', 'trash.purge': '清空回收站', 'trash.refresh': '刷新', 'trash.selectRestore': '请先选择要还原的文件', 'trash.noSelection': '未选中文件', 'trash.confirmDelete': '永久删除？', 'trash.selectPermanent': '请先选择要永久删除的文件', 'trash.confirmPurge': '清空？', 'mount.title': '挂载点设置', 'mount.name': '挂载名称:', 'mount.path': '文件系统路径:', 'mount.browse': '浏览...', 'mount.quota': '空间上限 (MB):', 'mount.quotaHint': '留空表示使用设备真实容量；可设置大于实际容量的上限。', 'mount.fillRequired': '请填写完整信息', 'mount.quotaNumber': '空间上限必须是数字（MB）', 'mount.quotaPositive': '空间上限必须大于 0', 'about.title': '关于 {name}', 'about.author': '作者: {author}', 'about.license': '协议: Apache-2.0', 'about.python': 'Python: 3.10+', 'about.database': '数据库: SQLite (WAL)', 'about.dav': 'DAV 协议: CardDAV + CalDAV + WebDAV', 'about.ai': 'AI 集成: MCP (Model Context Protocol)', 'textImport.label': '请在下方粘贴 vCard (VCF) 或 iCalendar (ICS) 纯文本数据:', 'textImport.preview': '预览导入', 'textImport.cancel': '取消', 'textImport.clear': '清空', 'textImport.rawTitle': '原始数据 - {title}', 'status.mcpRunning': 'MCP 运行中', 'status.mcpStopped': 'MCP 已关闭', 'status.running': '运行中 ({uptime})', 'status.stopped': '已停止', 'status.update': ' | 📥 新版本 v{version} 可用', 'status.line': '联系人: {c} | 事件: {e} | DB: {db} | MCP: {mcp} | 服务器: {srv}{update}', 'splash.starting': '正在启动...', 'splash.subtitle': '个人数据中枢', 'splash.firstRun': '首次启动会检查数据索引，可能需要几秒钟，请稍候。'})
_EN.update({'rc.undo': 'Undo (Ctrl+Z)', 'rc.redo': 'Redo (Ctrl+Y)', 'rc.cut': 'Cut (Ctrl+X)', 'rc.copy': 'Copy (Ctrl+C)', 'rc.paste': 'Paste (Ctrl+V)', 'rc.delete': 'Delete (Del)', 'rc.selectAll': 'Select All (Ctrl+A)', 'rc.edit': 'Edit Selected', 'rc.deleteSel': 'Delete Selected', 'rc.export': 'Export Selected', 'rc.showRaw': 'View Raw Data', 'rc.registerFailed': 'Failed to register context menu: widget type {type} is not supported', 'progress.init': 'Initializing...', 'progress.new': 'New', 'progress.updated': 'Updated', 'progress.unchanged': 'Unchanged', 'progress.failed': 'Failed', 'progress.detailLog': 'Detailed Log', 'progress.cancel': 'Cancel', 'progress.close': 'Close', 'trash.colName': 'File Name', 'trash.colOriginal': 'Original Path', 'trash.colSize': 'Size', 'trash.colDeleted': 'Deleted At', 'trash.restore': 'Restore Selected', 'trash.deletePermanent': 'Delete Permanently', 'trash.purge': 'Empty Trash', 'trash.refresh': 'Refresh', 'trash.selectRestore': 'Select files to restore first', 'trash.noSelection': 'No files selected', 'trash.confirmDelete': 'Delete permanently?', 'trash.selectPermanent': 'Select files to delete permanently first', 'trash.confirmPurge': 'Empty trash?', 'mount.title': 'Mount Settings', 'mount.name': 'Mount name:', 'mount.path': 'Filesystem path:', 'mount.browse': 'Browse...', 'mount.quota': 'Quota (MB):', 'mount.quotaHint': 'Leave empty to use real device capacity; can be larger than actual capacity.', 'mount.fillRequired': 'Fill in all required fields', 'mount.quotaNumber': 'Quota must be a number (MB)', 'mount.quotaPositive': 'Quota must be greater than 0', 'about.title': 'About {name}', 'about.author': 'Author: {author}', 'about.license': 'License: Apache-2.0', 'about.python': 'Python: 3.10+', 'about.database': 'Database: SQLite (WAL)', 'about.dav': 'DAV protocols: CardDAV + CalDAV + WebDAV', 'about.ai': 'AI integration: MCP (Model Context Protocol)', 'textImport.label': 'Paste vCard (VCF) or iCalendar (ICS) plain text below:', 'textImport.preview': 'Preview Import', 'textImport.cancel': 'Cancel', 'textImport.clear': 'Clear', 'textImport.rawTitle': 'Raw Data - {title}', 'status.mcpRunning': 'MCP Running', 'status.mcpStopped': 'MCP Stopped', 'status.running': 'Running ({uptime})', 'status.stopped': 'Stopped', 'status.update': ' | 📥 New version v{version} available', 'status.line': 'Contacts: {c} | Events: {e} | DB: {db} | MCP: {mcp} | Server: {srv}{update}', 'splash.starting': 'Starting...', 'splash.subtitle': 'Personal Data Hub', 'splash.firstRun': 'First launch checks the data index and may take a few seconds. Please wait.'})


_ZH.update({'base.search': '搜索:', 'base.clear': '清空', 'base.sortAsc': '升序', 'base.sortDesc': '降序', 'base.importing': '正在从 {source} 导入...', 'base.addedReset': '新增(重置UID): {title}', 'base.failedReset': '失败(重置UID): {title}', 'base.added': '新增: {title}', 'base.updated': '更新: {title}', 'base.failed': '失败: {title}', 'base.importDone': '导入完成', 'base.contactFiles': '联系人文件', 'base.calendarFiles': '日历文件', 'base.allFiles': '所有文件', 'base.noValidData': '未识别到有效 {label} 数据', 'base.readFileFailed': '读取文件失败: {error}', 'base.urlImport': 'URL 导入', 'base.urlPrompt': '请输入 {label} 文件的 URL:', 'base.downloading': '正在从 URL 下载...', 'base.downloadFailed': '下载失败: {error}', 'base.clipboardEmpty': '剪切板为空', 'base.clipboardReadFailed': '无法读取剪切板内容', 'base.clipboard': '剪切板', 'base.textPaste': '文本粘贴', 'base.pasteTextTitle': '粘贴 {label} 文本导入', 'admin.title': '创建管理员账户', 'admin.welcome': '欢迎使用 PersonalDAV', 'admin.desc': '检测到尚未创建任何用户账户。\n创建管理员账户后，即可使用用户名和密码登录网页端，\n并通过“用户管理”为其他成员创建编辑者或查看者账户。\n\n原有联系人和日程会自动归入该管理员，不会丢失。', 'admin.username': '用户名:', 'admin.usernameHint': '3-32 位小写字母、数字、_ . -', 'admin.displayName': '显示名:', 'admin.admin': '管理员', 'admin.password': '密码:', 'admin.passwordHint': '至少 6 位', 'admin.confirmPassword': '确认密码:', 'admin.create': '创建管理员账户', 'admin.skip': '以后再说', 'admin.mismatch': '两次输入的密码不一致', 'admin.createFailed': '创建失败', 'admin.createAdminFailed': '创建管理员失败：{error}', 'admin.createdTitle': '创建成功', 'admin.createdMsg': '管理员账户「{username}」已创建，\n现在可以使用该用户名和密码登录网页端。', 'wizard.title': '欢迎使用 {name}', 'wizard.prev': '上一步', 'wizard.next': '下一步', 'wizard.finish': '完成', 'wizard.skip': '跳过', 'wizard.welcome': '欢迎使用 {name} v{version}', 'wizard.subtitle': '全能 DAV 服务 (CardDAV + CalDAV + WebDAV)', 'wizard.intro': 'PersonalDAV 让您的设备联系人、日历与文件保持同步。\n\n接下来我们将帮助您完成基础设置：\n  1. 设置访问密码（可选）\n  2. 配置服务端口\n\n您也可以随时在「设置」中修改这些选项。', 'wizard.pwTitle': '设置访问密码', 'wizard.pwDesc': '设置密码可保护您的数据安全。\n如不需要可点击「跳过」留空。', 'wizard.password': '密码:', 'wizard.confirmPassword': '确认密码:', 'wizard.mismatch': '两次密码不一致', 'wizard.match': '✓ 密码一致', 'wizard.portTitle': '配置服务端口', 'wizard.portDesc': '设置 DAV 服务监听的端口号（1024-65535）。\n默认值 8000 通常无需修改。', 'wizard.port': '端口:', 'wizard.portValid': '✓ 端口有效'})
_EN.update({'base.search': 'Search:', 'base.clear': 'Clear', 'base.sortAsc': 'ascending', 'base.sortDesc': 'descending', 'base.importing': 'Importing from {source}...', 'base.addedReset': 'Added (UID reset): {title}', 'base.failedReset': 'Failed (UID reset): {title}', 'base.added': 'Added: {title}', 'base.updated': 'Updated: {title}', 'base.failed': 'Failed: {title}', 'base.importDone': 'Import complete', 'base.contactFiles': 'Contact files', 'base.calendarFiles': 'Calendar files', 'base.allFiles': 'All files', 'base.noValidData': 'No valid {label} data found', 'base.readFileFailed': 'Failed to read file: {error}', 'base.urlImport': 'Import from URL', 'base.urlPrompt': 'Enter URL of {label} file:', 'base.downloading': 'Downloading from URL...', 'base.downloadFailed': 'Download failed: {error}', 'base.clipboardEmpty': 'Clipboard is empty', 'base.clipboardReadFailed': 'Unable to read clipboard', 'base.clipboard': 'Clipboard', 'base.textPaste': 'Pasted Text', 'base.pasteTextTitle': 'Paste {label} Text Import', 'admin.title': 'Create Administrator Account', 'admin.welcome': 'Welcome to PersonalDAV', 'admin.desc': 'No user accounts exist yet.\nAfter creating an administrator account, you can sign in to the web UI with username and password,\nand use User Management to create editor or viewer accounts.\n\nExisting contacts and events will be assigned to this administrator without data loss.', 'admin.username': 'Username:', 'admin.usernameHint': '3-32 lowercase letters, digits, _ . -', 'admin.displayName': 'Display name:', 'admin.admin': 'Administrator', 'admin.password': 'Password:', 'admin.passwordHint': 'At least 6 characters', 'admin.confirmPassword': 'Confirm password:', 'admin.create': 'Create Administrator Account', 'admin.skip': 'Later', 'admin.mismatch': 'Passwords do not match', 'admin.createFailed': 'Create failed', 'admin.createAdminFailed': 'Failed to create administrator: {error}', 'admin.createdTitle': 'Created', 'admin.createdMsg': 'Administrator account "{username}" created.\nYou can now sign in to the web UI with this username and password.', 'wizard.title': 'Welcome to {name}', 'wizard.prev': 'Back', 'wizard.next': 'Next', 'wizard.finish': 'Finish', 'wizard.skip': 'Skip', 'wizard.welcome': 'Welcome to {name} v{version}', 'wizard.subtitle': 'All-in-one DAV service (CardDAV + CalDAV + WebDAV)', 'wizard.intro': 'PersonalDAV keeps contacts, calendars, and files in sync across your devices.\n\nNext we will help you with basic setup:\n  1. Set an access password (optional)\n  2. Configure the server port\n\nYou can change these options anytime in Settings.', 'wizard.pwTitle': 'Set Access Password', 'wizard.pwDesc': 'A password protects your data.\nLeave empty and click Skip if not needed.', 'wizard.password': 'Password:', 'wizard.confirmPassword': 'Confirm password:', 'wizard.mismatch': 'Passwords do not match', 'wizard.match': '✓ Passwords match', 'wizard.portTitle': 'Configure Server Port', 'wizard.portDesc': 'Set the DAV service listening port (1024-65535).\nThe default 8000 usually needs no change.', 'wizard.port': 'Port:', 'wizard.portValid': '✓ Port valid'})


_ZH.update({'rem.presetsFrame': '管理预设项 (右键菜单内容)', 'rem.normalPresets': '常规预设:', 'rem.allDayPresets': '全天预设:', 'rem.addPreset': '添加预设', 'rem.editPreset': '编辑预设', 'rem.deletePreset': '删除预设', 'rem.autoFrame': '新建日程时自动勾选', 'rem.normalAuto': '常规自动勾选:', 'rem.allDayAuto': '全天自动勾选:', 'rem.customFrame': '自定义默认提醒 (新建日程时自动添加详情)', 'rem.normalCustom': '常规自定义:', 'rem.allDayCustom': '全天自定义:', 'rem.addNormal': '添加常规', 'rem.editNormal': '编辑常规', 'rem.deleteNormal': '删除常规', 'rem.addAllDay': '添加全天', 'rem.editAllDay': '编辑全天', 'rem.deleteAllDay': '删除全天', 'rem.commonFrame': '常用预设 (点击快速填入)', 'rem.normal': '常规:', 'rem.allDay': '全天:', 'rem.addTitle': '添加预设提醒', 'rem.addHint': '输入提醒触发时间，新建日程时可双击预设快速添加。', 'rem.presetContent': '预设内容:', 'rem.normalEvent': '常规事件', 'rem.allDayEvent': '全天事件', 'rem.editTitle': '编辑预设提醒', 'rem.editHint': '修改提醒触发时间。', 'rem.selectEditPreset': '请先选中要编辑的预设项', 'rem.selectDeletePreset': '请先选中要删除的预设项', 'rem.selectEditDefault': '请先选中要编辑的默认提醒', 'rem.selectDeleteDefault': '请先选中要删除的默认提醒', 'rem.descSuffix': ' | 描述: {desc}', 'rem.editTitle2': '编辑提醒', 'rem.addTitle2': '添加提醒', 'rem.basicFrame': '提醒基本设置', 'rem.type': '提醒类型:', 'rem.display': '显示', 'rem.sound': '声音', 'rem.email': '邮件', 'rem.trigger': '触发方式:', 'rem.relative': '提前时间', 'rem.absolute': '指定时间', 'rem.days': '天:', 'rem.hours': '时:', 'rem.minutes': '分:', 'rem.repeat': '重复次数:', 'rem.interval': '间隔(分):', 'rem.extFrame': '提醒内容详情', 'rem.description': '描述:', 'rem.audio': '音频:', 'rem.recipient': '收件人:', 'rem.subject': '主题:', 'rem.save': '保存提醒', 'rem.invalidTime': '时间格式非法', 'rem.saveFailed': '保存失败', 'rem.validationFailed': '数据验证未通过: {error}'})
_EN.update({'rem.presetsFrame': 'Manage Presets (context menu items)', 'rem.normalPresets': 'Normal presets:', 'rem.allDayPresets': 'All-day presets:', 'rem.addPreset': 'Add Preset', 'rem.editPreset': 'Edit Preset', 'rem.deletePreset': 'Delete Preset', 'rem.autoFrame': 'Auto-select on new event', 'rem.normalAuto': 'Normal auto-select:', 'rem.allDayAuto': 'All-day auto-select:', 'rem.customFrame': 'Custom Default Reminders (auto-add details on new event)', 'rem.normalCustom': 'Normal custom:', 'rem.allDayCustom': 'All-day custom:', 'rem.addNormal': 'Add Normal', 'rem.editNormal': 'Edit Normal', 'rem.deleteNormal': 'Delete Normal', 'rem.addAllDay': 'Add All-day', 'rem.editAllDay': 'Edit All-day', 'rem.deleteAllDay': 'Delete All-day', 'rem.commonFrame': 'Common Presets (click to fill)', 'rem.normal': 'Normal:', 'rem.allDay': 'All-day:', 'rem.addTitle': 'Add Reminder Preset', 'rem.addHint': 'Enter a reminder trigger time; double-click a preset in the event editor to add it quickly.', 'rem.presetContent': 'Preset content:', 'rem.normalEvent': 'Normal event', 'rem.allDayEvent': 'All-day event', 'rem.editTitle': 'Edit Reminder Preset', 'rem.editHint': 'Modify reminder trigger time.', 'rem.selectEditPreset': 'Select a preset to edit first', 'rem.selectDeletePreset': 'Select a preset to delete first', 'rem.selectEditDefault': 'Select a default reminder to edit first', 'rem.selectDeleteDefault': 'Select a default reminder to delete first', 'rem.descSuffix': ' | Description: {desc}', 'rem.editTitle2': 'Edit Reminder', 'rem.addTitle2': 'Add Reminder', 'rem.basicFrame': 'Reminder Basics', 'rem.type': 'Reminder type:', 'rem.display': 'Display', 'rem.sound': 'Sound', 'rem.email': 'Email', 'rem.trigger': 'Trigger mode:', 'rem.relative': 'Before event', 'rem.absolute': 'Specific time', 'rem.days': 'Days:', 'rem.hours': 'Hours:', 'rem.minutes': 'Minutes:', 'rem.repeat': 'Repeat count:', 'rem.interval': 'Interval (min):', 'rem.extFrame': 'Reminder Content', 'rem.description': 'Description:', 'rem.audio': 'Audio:', 'rem.recipient': 'Recipient:', 'rem.subject': 'Subject:', 'rem.save': 'Save Reminder', 'rem.invalidTime': 'Invalid time format', 'rem.saveFailed': 'Save failed', 'rem.validationFailed': 'Validation failed: {error}'})


_ZH.update({'rm.portInvalid': '请输入有效的端口（1-65535）', 'rm.unknownError': '未知错误', 'rm.saved': '已保存连接', 'rm.connect': '连接', 'rm.edit': '编辑', 'rm.delete': '删除', 'rm.notFound': '未找到连接记录', 'rm.editTitle': '编辑连接 - {protocol}://{server}', 'rm.protocol': '协议:', 'rm.server': '服务器:', 'rm.port': '端口:', 'rm.username': '用户名:', 'rm.password': '密码:', 'rm.encoding': '编码:', 'rm.save': '保存', 'rm.cancel': '取消', 'rm.confirmDelete': '确认删除', 'rm.confirmDeleteMsg': '确定要删除 {n} 条记录吗？', 'ro.download': '下载', 'ro.downloadSelected': '下载所选', 'ro.deleteSelected': '删除所选', 'ro.rename': '重命名', 'ro.copyPath': '复制路径', 'ro.uploadHere': '上传到此目录', 'ro.upload': '上传', 'ro.deleteOp': '删除', 'ro.newFolder': '新建文件夹', 'ro.uploadUnsupported': '仅 FTP/FTPS/SFTP/WebDAV 协议支持上传', 'ro.downloadUnsupported': '仅 FTP/FTPS/SFTP/WebDAV 协议支持下载', 'ro.deleteUnsupported': '仅 FTP/FTPS/SFTP/WebDAV 协议支持删除', 'ro.renameUnsupported': '仅 FTP/FTPS/SFTP/WebDAV 协议支持重命名', 'ro.mkdirUnsupported': '仅 FTP/FTPS/SFTP/WebDAV 协议支持新建文件夹', 'ro.pickUpload': '选择要上传的文件', 'ro.pickDownload': '请先选择要下载的文件', 'ro.noDownloadable': '没有选中可下载的文件', 'ro.saveTo': '保存到', 'ro.pickSaveDir': '选择保存目录', 'ro.pickDelete': '请先选择要删除的文件', 'ro.moreItems': '\n... 等 {n} 项', 'ro.confirmDelete': '确认删除', 'ro.confirmDeleteMsg': '确定要删除以下 {n} 项吗？\n{label}', 'ro.pickRename': '请先选择要重命名的文件或文件夹', 'ro.newName': '新名称:', 'ro.folderName': '文件夹名称:', 'ro.remoteSuccess': '远程文件 {op} 成功', 'ro.opFailed': '{op}失败', 'ro.multiSuccess': '远程文件 {op}: {ok}/{total} 成功', 'ro.itemsSuccess': '{ok}/{total} 项{op}成功', 'wd.basic': '基本设置', 'wd.advanced': '高级设置', 'wd.server': '服务器地址:', 'wd.username': '用户名:', 'wd.password': '密码:', 'wd.path': '路径:', 'wd.import': '导入', 'wd.test': '测试连接', 'wd.cancel': '取消', 'wd.connFrame': '连接与限速', 'wd.timeout': '超时(秒):', 'wd.sslVerify': '验证SSL证书', 'wd.downLimit': '下载限速(KB/s):', 'wd.upLimit': '上传限速(KB/s):', 'wd.chunk': '块大小(KB):', 'wd.verbose': '详细模式', 'wd.disableCheck': '禁用远程资源检查', 'wd.proxyFrame': '代理设置', 'wd.proxy': '代理地址:', 'wd.certFrame': '证书设置', 'wd.certPath': '证书路径:', 'wd.keyPath': '私钥路径:', 'wd.browse': '浏览', 'wd.success': '成功', 'wd.failed': '失败', 'wd.missingServer': '请输入服务器地址', 'wd.progressTitle': 'WebDAV 导入进度', 'wd.fetching': '正在获取文件列表...', 'wd.noFiles': '未找到目标文件', 'wd.processing': '处理 {i}/{total}: {filename}', 'wd.downloading': '  下载 {name}: {pct:.1f}%', 'wd.cleanupFailed': '清理 WebDAV 临时文件失败', 'wd.done': '完成! 成功导入 {ok}/{total} 个文件', 'wd.errorOccurred': '发生错误: {error}'})
_EN.update({'rm.portInvalid': 'Enter a valid port (1-65535)', 'rm.unknownError': 'Unknown error', 'rm.saved': 'Connection saved', 'rm.connect': 'Connect', 'rm.edit': 'Edit', 'rm.delete': 'Delete', 'rm.notFound': 'Connection record not found', 'rm.editTitle': 'Edit Connection - {protocol}://{server}', 'rm.protocol': 'Protocol:', 'rm.server': 'Server:', 'rm.port': 'Port:', 'rm.username': 'Username:', 'rm.password': 'Password:', 'rm.encoding': 'Encoding:', 'rm.save': 'Save', 'rm.cancel': 'Cancel', 'rm.confirmDelete': 'Confirm Delete', 'rm.confirmDeleteMsg': 'Delete {n} record(s)?', 'ro.download': 'Download', 'ro.downloadSelected': 'Download Selected', 'ro.deleteSelected': 'Delete Selected', 'ro.rename': 'Rename', 'ro.copyPath': 'Copy Path', 'ro.uploadHere': 'Upload to This Folder', 'ro.upload': 'Upload', 'ro.deleteOp': 'Delete', 'ro.newFolder': 'New Folder', 'ro.uploadUnsupported': 'Upload is only supported for FTP/FTPS/SFTP/WebDAV', 'ro.downloadUnsupported': 'Download is only supported for FTP/FTPS/SFTP/WebDAV', 'ro.deleteUnsupported': 'Delete is only supported for FTP/FTPS/SFTP/WebDAV', 'ro.renameUnsupported': 'Rename is only supported for FTP/FTPS/SFTP/WebDAV', 'ro.mkdirUnsupported': 'New folder is only supported for FTP/FTPS/SFTP/WebDAV', 'ro.pickUpload': 'Choose files to upload', 'ro.pickDownload': 'Select files to download first', 'ro.noDownloadable': 'No downloadable files selected', 'ro.saveTo': 'Save to', 'ro.pickSaveDir': 'Choose save directory', 'ro.pickDelete': 'Select files to delete first', 'ro.moreItems': '\n... and {n} more', 'ro.confirmDelete': 'Confirm Delete', 'ro.confirmDeleteMsg': 'Delete the following {n} item(s)?\n{label}', 'ro.pickRename': 'Select a file or folder to rename first', 'ro.newName': 'New name:', 'ro.folderName': 'Folder name:', 'ro.remoteSuccess': 'Remote file {op} succeeded', 'ro.opFailed': '{op} failed', 'ro.multiSuccess': 'Remote file {op}: {ok}/{total} succeeded', 'ro.itemsSuccess': '{ok}/{total} item(s) {op} succeeded', 'wd.basic': 'Basic Settings', 'wd.advanced': 'Advanced Settings', 'wd.server': 'Server address:', 'wd.username': 'Username:', 'wd.password': 'Password:', 'wd.path': 'Path:', 'wd.import': 'Import', 'wd.test': 'Test Connection', 'wd.cancel': 'Cancel', 'wd.connFrame': 'Connection & Rate Limits', 'wd.timeout': 'Timeout (s):', 'wd.sslVerify': 'Verify SSL certificate', 'wd.downLimit': 'Download limit (KB/s):', 'wd.upLimit': 'Upload limit (KB/s):', 'wd.chunk': 'Chunk size (KB):', 'wd.verbose': 'Verbose mode', 'wd.disableCheck': 'Disable remote resource check', 'wd.proxyFrame': 'Proxy Settings', 'wd.proxy': 'Proxy address:', 'wd.certFrame': 'Certificate Settings', 'wd.certPath': 'Certificate path:', 'wd.keyPath': 'Private key path:', 'wd.browse': 'Browse', 'wd.success': 'Success', 'wd.failed': 'Failed', 'wd.missingServer': 'Enter server address', 'wd.progressTitle': 'WebDAV Import Progress', 'wd.fetching': 'Fetching file list...', 'wd.noFiles': 'No target files found', 'wd.processing': 'Processing {i}/{total}: {filename}', 'wd.downloading': '  Downloading {name}: {pct:.1f}%', 'wd.cleanupFailed': 'Failed to clean WebDAV temp files', 'wd.done': 'Done! Imported {ok}/{total} file(s)', 'wd.errorOccurred': 'Error: {error}'})


_ZH.update({'rt.connFrame': '连接信息', 'rt.protocol': '协议:', 'rt.server': '服务器:', 'rt.port': '端口:', 'rt.username': '用户名:', 'rt.password': '密码:', 'rt.encoding': '编码:', 'rt.connect': '连接', 'rt.browseFrame': '文件浏览', 'rt.up': '返回上级', 'rt.upload': '上传', 'rt.download': '下载', 'rt.delete': '删除', 'rt.rename': '重命名', 'rt.newFolder': '新建文件夹', 'rt.refresh': '刷新', 'rt.mountsFrame': '已挂载的共享 / 连接记录', 'rt.share': '共享', 'rt.shareAddress': '共享 / 连接地址', 'rt.mountPoint': '挂载点 / 状态', 'rt.mountSave': '挂载 / 保存连接', 'rt.saveConn': '保存连接', 'rt.refreshList': '刷新列表', 'rt.serverRequired': '请输入服务器地址', 'rt.connecting': '连接中...', 'rt.connectFailed': '连接失败', 'rt.loading': '(加载中...)', 'rt.openFailed': '打开失败', 'rt.downloadFailed': '下载失败', 'rt.authLog': '用户={username},端口={port}', 'ip.compareTitle': '对比重复条目', 'ip.dupeWarning': '⚠ 发现 {n} 个条目使用了相同的 UID:', 'ip.compareHint': '左右对比各版本差异，切换下拉菜单或点击左侧列表选择版本。', 'ip.dupList': '重复条目列表 (点击切换左侧)', 'ip.swap': '⇄ 交换', 'ip.left': '左侧 — {title}', 'ip.right': '右侧 — {title}', 'ip.legend': '图例:  ', 'ip.legendOnly': '仅此条目有', 'ip.legendDiff': '内容有差异', 'ip.legendSame': '完全相同', 'ip.legendStruct': '结构行', 'ip.close': '关闭', 'ip.headTitle': '标题/姓名', 'ip.headStatus': '状态', 'ip.tips': '操作提示: 点击✓勾选/取消 | 表头✓全选 | 双击行查看详情 | 右键切换覆盖/重置UID', 'ip.newItem': '新条目', 'ip.duplicate': '重复', 'ip.existing': '已存在', 'ip.overwriteSuffix': '{label}(覆盖)', 'ip.resetSuffix': '{label}(重置)', 'ip.importTag': '{title} (导入)', 'ip.dbTag': '{title} (数据库)', 'ip.menuOverwrite': '覆盖更新 (保留原UID)', 'ip.menuReset': '重置UID (作为新条目)', 'ip.previewTitle': '导入预览 - {type}', 'ip.selectedCount': '共 {total} 条，已选 {selected} 条', 'ip.overwriteExisting': '覆盖已存在条目', 'ip.selectRecommended': '选择推荐', 'ip.selectAll': '全选', 'ip.deselectAll': '全不选', 'ip.importSelected': '导入选中', 'ip.selectItems': '请选择要导入的条目'})
_EN.update({'rt.connFrame': 'Connection Info', 'rt.protocol': 'Protocol:', 'rt.server': 'Server:', 'rt.port': 'Port:', 'rt.username': 'Username:', 'rt.password': 'Password:', 'rt.encoding': 'Encoding:', 'rt.connect': 'Connect', 'rt.browseFrame': 'File Browser', 'rt.up': 'Up', 'rt.upload': 'Upload', 'rt.download': 'Download', 'rt.delete': 'Delete', 'rt.rename': 'Rename', 'rt.newFolder': 'New Folder', 'rt.refresh': 'Refresh', 'rt.mountsFrame': 'Mounted Shares / Connection Records', 'rt.share': 'Share', 'rt.shareAddress': 'Share / Connection Address', 'rt.mountPoint': 'Mount Point / Status', 'rt.mountSave': 'Mount / Save Connection', 'rt.saveConn': 'Save Connection', 'rt.refreshList': 'Refresh List', 'rt.serverRequired': 'Enter server address', 'rt.connecting': 'Connecting...', 'rt.connectFailed': 'Connection failed', 'rt.loading': '(Loading...)', 'rt.openFailed': 'Open failed', 'rt.downloadFailed': 'Download failed', 'rt.authLog': 'user={username},port={port}', 'ip.compareTitle': 'Compare Duplicate Items', 'ip.dupeWarning': '⚠ {n} item(s) share the same UID:', 'ip.compareHint': 'Compare versions side by side; switch the dropdown or click the left list to select.', 'ip.dupList': 'Duplicate Items (click to switch left side)', 'ip.swap': '⇄ Swap', 'ip.left': 'Left — {title}', 'ip.right': 'Right — {title}', 'ip.legend': 'Legend:  ', 'ip.legendOnly': 'Only in this item', 'ip.legendDiff': 'Content differs', 'ip.legendSame': 'Identical', 'ip.legendStruct': 'Structure line', 'ip.close': 'Close', 'ip.headTitle': 'Title/Name', 'ip.headStatus': 'Status', 'ip.tips': 'Tips: click ✓ to select/deselect | header ✓ selects all | double-click to view details | right-click to toggle overwrite/reset UID', 'ip.newItem': 'New item', 'ip.duplicate': 'Duplicate', 'ip.existing': 'Existing', 'ip.overwriteSuffix': '{label} (overwrite)', 'ip.resetSuffix': '{label} (reset)', 'ip.importTag': '{title} (Import)', 'ip.dbTag': '{title} (Database)', 'ip.menuOverwrite': 'Overwrite (keep UID)', 'ip.menuReset': 'Reset UID (as new item)', 'ip.previewTitle': 'Import Preview - {type}', 'ip.selectedCount': '{total} item(s), {selected} selected', 'ip.overwriteExisting': 'Overwrite existing items', 'ip.selectRecommended': 'Select Recommended', 'ip.selectAll': 'Select All', 'ip.deselectAll': 'Deselect All', 'ip.importSelected': 'Import Selected', 'ip.selectItems': 'Select items to import'})


_ZH.update({'um.roleAdmin': '管理员', 'um.roleEditor': '编辑者', 'um.roleViewer': '查看者', 'um.editUser': '编辑用户', 'um.newUser': '新建用户', 'um.username': '用户名:', 'um.usernameHint': '3-32 位小写字母、数字、_ . -', 'um.displayName': '显示名:', 'um.role': '角色:', 'um.quota': '文件配额(MB):', 'um.quotaUnlimited': '留空表示不限', 'um.password': '密码:', 'um.passwordKeepHint': '编辑时留空则不改密码', 'um.passwordMinHint': '至少 6 位', 'um.confirmPassword': '确认密码:', 'um.active': '启用此用户', 'um.mismatch': '两次输入的密码不一致', 'um.quotaInvalid': '文件配额必须是非负数字', 'um.saveFailed': '保存失败', 'um.saveUserFailed': '保存用户失败：{error}', 'um.manageTitle': '用户管理', 'um.manageDesc': '管理管理员、编辑者和查看者账户；用户数据与文件互相隔离。', 'um.newBtn': '新建用户', 'um.resetPw': '重置密码', 'um.toggleActive': '启用 / 停用', 'um.resetMfa': '解除 MFA', 'um.mfaFull': '解除双重验证', 'um.refresh': '刷新', 'um.colUsername': '用户名', 'um.colDisplayName': '显示名', 'um.colRole': '角色', 'um.colActive': '状态', 'um.colQuota': '文件配额', 'um.colCreated': '创建时间', 'um.readFailed': '读取用户列表失败：{error}', 'um.activeYes': '启用', 'um.activeNo': '停用', 'um.unlimited': '不限', 'um.selectUser': '请先选择一个用户', 'um.resetPwTitle': '重置密码', 'um.resetPwPrompt': '为用户「{username}」设置新密码', 'um.newPassword': '新密码:', 'um.pwReset': '密码已重置', 'um.failed': '失败', 'um.mfaConfirmTitle': '解除双重验证', 'um.mfaConfirmMsg': '确定解除用户「{username}」的双重验证并删除其所有通行密钥吗？\n解除后该用户可只用密码登录。', 'um.mfaDoneMsg': '已解除双重验证，并删除 {n} 个通行密钥。', 'um.deleteConfirmTitle': '确认删除', 'um.deleteConfirmMsg': '确定删除用户「{username}」吗？\n该用户的 API 令牌会失效。', 'um.deleteFailed': '删除失败'})
_EN.update({'um.roleAdmin': 'Admin', 'um.roleEditor': 'Editor', 'um.roleViewer': 'Viewer', 'um.editUser': 'Edit User', 'um.newUser': 'New User', 'um.username': 'Username:', 'um.usernameHint': '3-32 lowercase letters, digits, _ . -', 'um.displayName': 'Display name:', 'um.role': 'Role:', 'um.quota': 'File quota (MB):', 'um.quotaUnlimited': 'Leave empty for unlimited', 'um.password': 'Password:', 'um.passwordKeepHint': 'Leave blank to keep current password', 'um.passwordMinHint': 'At least 6 characters', 'um.confirmPassword': 'Confirm password:', 'um.active': 'Enable this user', 'um.mismatch': 'Passwords do not match', 'um.quotaInvalid': 'File quota must be a non-negative number', 'um.saveFailed': 'Save failed', 'um.saveUserFailed': 'Failed to save user: {error}', 'um.manageTitle': 'User Management', 'um.manageDesc': 'Manage admin, editor, and viewer accounts; user data and files are isolated.', 'um.newBtn': 'New User', 'um.resetPw': 'Reset Password', 'um.toggleActive': 'Enable / Disable', 'um.resetMfa': 'Remove MFA', 'um.mfaFull': 'Remove Two-Factor Auth', 'um.refresh': 'Refresh', 'um.colUsername': 'Username', 'um.colDisplayName': 'Display Name', 'um.colRole': 'Role', 'um.colActive': 'Status', 'um.colQuota': 'File Quota', 'um.colCreated': 'Created', 'um.readFailed': 'Failed to load users: {error}', 'um.activeYes': 'Enabled', 'um.activeNo': 'Disabled', 'um.unlimited': 'Unlimited', 'um.selectUser': 'Select a user first', 'um.resetPwTitle': 'Reset Password', 'um.resetPwPrompt': 'Set a new password for "{username}"', 'um.newPassword': 'New password:', 'um.pwReset': 'Password reset', 'um.failed': 'Failed', 'um.mfaConfirmTitle': 'Remove Two-Factor Authentication', 'um.mfaConfirmMsg': 'Remove two-factor authentication and delete all passkeys for "{username}"?\nThe user will be able to sign in with password only.', 'um.mfaDoneMsg': 'Two-factor authentication removed; deleted {n} passkey(s).', 'um.deleteConfirmTitle': 'Confirm Delete', 'um.deleteConfirmMsg': 'Delete user "{username}"?\nThe user\'s API tokens will be invalidated.', 'um.deleteFailed': 'Delete failed'})


_ZH.update({'settings.title': '设置', 'settings.tab.server': '服务器设置', 'settings.tab.calendar': '日历设置', 'settings.tab.log': '日志设置', 'settings.tab.security': '安全设置', 'settings.tab.sync': '同步设置', 'settings.tab.audit': '审计日志', 'settings.tab.mcp': 'MCP 服务', 'settings.tab.search': '搜索', 'settings.tab.mount': '文件挂载', 'settings.tab.media': '媒体工具', 'settings.tab.plugins': '插件', 'settings.reset': '重置设置', 'srv.control': '服务器控制', 'srv.closeBehavior': '关闭行为', 'srv.ask': '每次都询问', 'srv.exit': '退出程序', 'srv.tray': '隐藏到系统托盘', 'srv.sslFrame': 'SSL/TLS 设置', 'srv.sslEnable': '启用 HTTPS (SSL/TLS)', 'srv.connMode': '连接方式:', 'srv.httpBoth': 'HTTP + HTTPS（默认）', 'srv.httpsOnly': '仅 HTTPS', 'srv.httpOnly': '仅 HTTP', 'srv.certFile': '证书文件 (.pem):', 'srv.keyFile': '密钥文件 (.key):', 'srv.genCert': '一键生成自签名证书', 'srv.certGuide': '手动创建证书指引', 'srv.autoRenew': '自动续期（证书到期前自动生成新证书）', 'srv.extraFrame': 'FTP / SFTP / TFTP / WebDAV 设置', 'srv.webdavRoot': 'WebDAV 根目录:（已迁移至「文件挂载」标签页管理）', 'srv.rootDir': '根目录:', 'srv.ftpPassword': 'FTP 独立密码:', 'srv.ftpPasswordHint': '（留空=统一账号）', 'srv.backupFrame': '备份与恢复', 'srv.backupDesc': '备份包含数据库、设置及日志文件。恢复将关闭当前数据库并替换。', 'srv.exportBackup': '导出备份 (.zip)', 'srv.importBackup': '从备份恢复', 'srv.compactDesc': '数据删除后数据库文件不会自动缩小。压缩将重写数据库以释放空闲空间。', 'srv.compactDb': '压缩数据库', 'srv.syncFrame': 'Nextcloud 同步', 'srv.syncUrl': '服务器 URL:', 'srv.syncUser': '用户名:', 'srv.syncAppPassword': '应用密码:', 'srv.syncInterval': '同步间隔:', 'srv.minutes': '分钟', 'srv.syncEnable': '启用定时同步', 'srv.syncTip': '提示：在 Nextcloud 安全设置中生成「应用密码」，建议不要使用主密码。', 'setting.auto_save_port': '自动保存端口号', 'setting.auto_start_server': '启动时自动启动服务器', 'setting.default_port': '默认端口号:', 'setting.auto_start_ftp': '启动时自动启动文件服务 (FTP/SFTP/TFTP)', 'setting.attachment_mode': '日历附件模式:', 'setting.trash_retention_days': '回收站保留天数:', 'setting.trash_retention_custom': '自定义保留天数:', 'setting.ftp_encoding': 'FTP 编码:', 'setting.auto_start_app': '开机时自动启动程序'})
_EN.update({'settings.title': 'Settings', 'settings.tab.server': 'Server', 'settings.tab.calendar': 'Calendar', 'settings.tab.log': 'Logging', 'settings.tab.security': 'Security', 'settings.tab.sync': 'Sync', 'settings.tab.audit': 'Audit Log', 'settings.tab.mcp': 'MCP Service', 'settings.tab.search': 'Search', 'settings.tab.mount': 'File Mounts', 'settings.tab.media': 'Media Tools', 'settings.tab.plugins': 'Plugins', 'settings.reset': 'Reset Settings', 'srv.control': 'Server Control', 'srv.closeBehavior': 'Close Behavior', 'srv.ask': 'Ask Every Time', 'srv.exit': 'Exit Program', 'srv.tray': 'Minimize to Tray', 'srv.sslFrame': 'SSL/TLS Settings', 'srv.sslEnable': 'Enable HTTPS (SSL/TLS)', 'srv.connMode': 'Connection mode:', 'srv.httpBoth': 'HTTP + HTTPS (default)', 'srv.httpsOnly': 'HTTPS only', 'srv.httpOnly': 'HTTP only', 'srv.certFile': 'Certificate file (.pem):', 'srv.keyFile': 'Private key file (.key):', 'srv.genCert': 'Generate Self-signed Certificate', 'srv.certGuide': 'Manual Certificate Guide', 'srv.autoRenew': 'Auto-renew (generate a new certificate before expiry)', 'srv.extraFrame': 'FTP / SFTP / TFTP / WebDAV Settings', 'srv.webdavRoot': 'WebDAV root: (managed in File Mounts tab)', 'srv.rootDir': 'Root directory:', 'srv.ftpPassword': 'FTP password override:', 'srv.ftpPasswordHint': '(empty = shared account)', 'srv.backupFrame': 'Backup & Restore', 'srv.backupDesc': 'Backup includes database, settings, and log files. Restoring closes the current database and replaces it.', 'srv.exportBackup': 'Export Backup (.zip)', 'srv.importBackup': 'Restore from Backup', 'srv.compactDesc': 'Deleted data does not shrink the database file automatically. Compacting rewrites the database to free space.', 'srv.compactDb': 'Compact Database', 'srv.syncFrame': 'Nextcloud Sync', 'srv.syncUrl': 'Server URL:', 'srv.syncUser': 'Username:', 'srv.syncAppPassword': 'App password:', 'srv.syncInterval': 'Sync interval:', 'srv.minutes': 'minutes', 'srv.syncEnable': 'Enable scheduled sync', 'srv.syncTip': 'Tip: create an App Password in Nextcloud security settings; avoid using your main password.', 'setting.auto_save_port': 'Auto-save port', 'setting.auto_start_server': 'Start server automatically at launch', 'setting.default_port': 'Default port:', 'setting.auto_start_ftp': 'Start file services (FTP/SFTP/TFTP) automatically at launch', 'setting.attachment_mode': 'Calendar attachment mode:', 'setting.trash_retention_days': 'Trash retention days:', 'setting.trash_retention_custom': 'Custom retention days:', 'setting.ftp_encoding': 'FTP encoding:', 'setting.auto_start_app': 'Start app on system boot'})


_ZH.update({'setting.auto_save_port': '自动保存端口号', 'setting.auto_start_server': '启动时自动启动服务器', 'setting.default_port': '默认端口号:', 'setting.mcp_enabled': '启用 MCP 服务', 'setting.mcp_port': 'MCP 服务端口:', 'setting.auto_check_update': '启动时自动检查更新', 'setting.file_version_limit': '文件历史版本保留数量:', 'setting.file_version_total_mb': '文件历史版本总容量上限 (MB):', 'setting.mcp_readonly': '只读模式（禁止写操作）', 'setting.mcp_safety_mode': '操作安全模式:', 'setting.mqtt_broker': 'MQTT Broker 地址（插件）:', 'setting.mqtt_port': 'MQTT 端口:', 'setting.mqtt_topic': 'MQTT 主题:', 'setting.mqtt_username': 'MQTT 用户名:', 'setting.mqtt_password': 'MQTT 密码:', 'setting.mqtt_tls': 'MQTT 使用 TLS', 'setting.s3_endpoint': 'S3 Endpoint（留空为 AWS）:', 'setting.s3_region': 'S3 区域:', 'setting.s3_access_key': 'S3 Access Key:', 'setting.s3_secret_key': 'S3 Secret Key:', 'setting.s3_bucket': 'S3 存储桶:', 'setting.s3_prefix': 'S3 前缀目录:', 'setting.onedrive_client_id': 'OneDrive Client ID:', 'setting.onedrive_client_secret': 'OneDrive Client Secret:', 'setting.onedrive_refresh_token': 'OneDrive Refresh Token:', 'setting.onedrive_tenant_id': 'OneDrive 租户 ID（默认 common）:', 'setting.gdrive_client_id': 'Google Drive Client ID:', 'setting.gdrive_client_secret': 'Google Drive Client Secret:', 'setting.gdrive_refresh_token': 'Google Drive Refresh Token:', 'setting.backup_enabled': '启用定时备份', 'setting.backup_interval_hours': '备份间隔（小时）:', 'setting.backup_keep_count': '保留备份数量:', 'setting.backup_dir': '备份保存目录（留空为数据目录/backups）:', 'setting.backup_password': '加密密码（留空不加密）:', 'setting.backup_remote_type': '远程备份类型:', 'setting.backup_webdav_url': 'WebDAV 目录地址（可选）:', 'setting.backup_webdav_username': 'WebDAV 用户名:', 'setting.backup_webdav_password': 'WebDAV 密码:', 'setting.backup_ftp_host': 'FTP 服务器:', 'setting.backup_ftp_port': 'FTP 端口:', 'setting.backup_ftp_username': 'FTP 用户名:', 'setting.backup_ftp_password': 'FTP 密码:', 'setting.backup_ftp_path': 'FTP 远程目录:', 'setting.backup_ftp_tls': 'FTP 使用 TLS/FTPS', 'setting.backup_sftp_host': 'SFTP 服务器:', 'setting.backup_sftp_port': 'SFTP 端口:', 'setting.backup_sftp_username': 'SFTP 用户名:', 'setting.backup_sftp_password': 'SFTP 密码:', 'setting.backup_sftp_path': 'SFTP 远程目录:', 'setting.backup_s3_prefix': 'S3 备份前缀目录:', 'setting.default_status': '默认事件状态:', 'setting.default_version': '默认日历版本:', 'setting.default_priority': '默认优先级 (0-9):', 'setting.default_transparency': '默认透明度:', 'setting.default_sync_timezone': '结束时间使用相同时区', 'setting.default_repeat': '默认重复规则:', 'setting.default_end_cond': '默认结束条件:', 'setting.default_end_count': '默认结束次数:', 'setting.default_allday': '默认创建全天事件', 'setting.default_force_reminder': '默认勾选强制提醒', 'setting.ocr_enabled': '启用名片识别（需安装 OCR 可选依赖）', 'setting.auto_start_app': '开机时自动启动程序', 'setting.ftp_encoding': 'FTP 编码:', 'setting.auto_start_ftp': '启动时自动启动文件服务 (FTP/SFTP/TFTP)', 'setting.attachment_mode': '日历附件模式:', 'setting.start_time_snap': '新建日程默认开始时间:', 'setting.trash_retention_days': '回收站保留天数:', 'setting.trash_retention_custom': '自定义保留天数:', 'setting.ffmpeg_path': 'ffmpeg 路径（留空自动检测）:', 'setting.ffmpeg_auto_download': '找不到 ffmpeg 时自动下载', 's2.calBasic': '基本设置', 's2.calPresets': '预设提醒', 's2.defaultDuration': '默认持续时间:', 's2.hours': '小时', 's2.minutes': '分钟', 's2.presets': '  预设:', 's2.preset30': '30分', 's2.preset1h': '1小时', 's2.preset2h': '2小时', 's2.dataDir': '数据存储目录（留空=程序所在目录）:', 's2.timeFormat': '时区显示格式:', 's2.timeFormatHint': '{offset} {city} {tz_id} {localized} {local_tag} 等占位符可自由组合', 's2.formatInvalid': '(格式无效)', 's2.preview': '预览: {preview}', 's2.fmtFull': '完整', 's2.fmtCityIdName': '城市+ID+名称', 's2.fmtCityNameOffset': '城市+名称+偏移', 's2.fmtNameCityId': '名称+城市+ID', 's2.fmtIdCity': 'ID+城市', 's2.fmtCityName': '仅城市+名称', 's2.fmtIdOnly': '仅ID', 's2.logFrame': '日志记录', 's2.logEnable': '启用日志文件', 's2.logPath': '日志文件路径:', 's2.logLevel': '日志级别:', 's2.pickLogFile': '选择日志文件', 's2.logFiles': '日志文件', 's2.pickFile': '选择文件', 's2.pickDir': '选择目录', 's2.pickCertDir': '选择证书保存目录'})
_EN.update({'setting.auto_save_port': 'Auto-save port', 'setting.auto_start_server': 'Start server automatically at launch', 'setting.default_port': 'Default port:', 'setting.mcp_enabled': 'Enable MCP service', 'setting.mcp_port': 'MCP service port:', 'setting.auto_check_update': 'Check for updates at launch', 'setting.file_version_limit': 'File version history limit:', 'setting.file_version_total_mb': 'Total file version history size limit (MB):', 'setting.mcp_readonly': 'Read-only mode (disable writes)', 'setting.mcp_safety_mode': 'Operation safety mode:', 'setting.mqtt_broker': 'MQTT Broker address (plugin):', 'setting.mqtt_port': 'MQTT port:', 'setting.mqtt_topic': 'MQTT topic:', 'setting.mqtt_username': 'MQTT username:', 'setting.mqtt_password': 'MQTT password:', 'setting.mqtt_tls': 'Use MQTT TLS', 'setting.s3_endpoint': 'S3 Endpoint (empty = AWS):', 'setting.s3_region': 'S3 region:', 'setting.s3_access_key': 'S3 Access Key:', 'setting.s3_secret_key': 'S3 Secret Key:', 'setting.s3_bucket': 'S3 bucket:', 'setting.s3_prefix': 'S3 prefix:', 'setting.onedrive_client_id': 'OneDrive Client ID:', 'setting.onedrive_client_secret': 'OneDrive Client Secret:', 'setting.onedrive_refresh_token': 'OneDrive Refresh Token:', 'setting.onedrive_tenant_id': 'OneDrive tenant ID (default common):', 'setting.gdrive_client_id': 'Google Drive Client ID:', 'setting.gdrive_client_secret': 'Google Drive Client Secret:', 'setting.gdrive_refresh_token': 'Google Drive Refresh Token:', 'setting.backup_enabled': 'Enable scheduled backup', 'setting.backup_interval_hours': 'Backup interval (hours):', 'setting.backup_keep_count': 'Backups to keep:', 'setting.backup_dir': 'Backup directory (empty = data dir/backups):', 'setting.backup_password': 'Encryption password (empty = no encryption):', 'setting.backup_remote_type': 'Remote backup type:', 'setting.backup_webdav_url': 'WebDAV directory URL (optional):', 'setting.backup_webdav_username': 'WebDAV username:', 'setting.backup_webdav_password': 'WebDAV password:', 'setting.backup_ftp_host': 'FTP server:', 'setting.backup_ftp_port': 'FTP port:', 'setting.backup_ftp_username': 'FTP username:', 'setting.backup_ftp_password': 'FTP password:', 'setting.backup_ftp_path': 'FTP remote directory:', 'setting.backup_ftp_tls': 'Use FTP TLS/FTPS', 'setting.backup_sftp_host': 'SFTP server:', 'setting.backup_sftp_port': 'SFTP port:', 'setting.backup_sftp_username': 'SFTP username:', 'setting.backup_sftp_password': 'SFTP password:', 'setting.backup_sftp_path': 'SFTP remote directory:', 'setting.backup_s3_prefix': 'S3 backup prefix:', 'setting.default_status': 'Default event status:', 'setting.default_version': 'Default calendar version:', 'setting.default_priority': 'Default priority (0-9):', 'setting.default_transparency': 'Default transparency:', 'setting.default_sync_timezone': 'Use same timezone for end time', 'setting.default_repeat': 'Default recurrence:', 'setting.default_end_cond': 'Default end condition:', 'setting.default_end_count': 'Default occurrence count:', 'setting.default_allday': 'Create all-day events by default', 'setting.default_force_reminder': 'Force reminder by default', 'setting.ocr_enabled': 'Enable business card OCR (requires optional OCR deps)', 'setting.auto_start_app': 'Start app on system boot', 'setting.ftp_encoding': 'FTP encoding:', 'setting.auto_start_ftp': 'Start file services (FTP/SFTP/TFTP) automatically at launch', 'setting.attachment_mode': 'Calendar attachment mode:', 'setting.start_time_snap': 'Default start time for new events:', 'setting.trash_retention_days': 'Trash retention days:', 'setting.trash_retention_custom': 'Custom retention days:', 'setting.ffmpeg_path': 'ffmpeg path (empty = auto-detect):', 'setting.ffmpeg_auto_download': 'Auto-download when ffmpeg is missing', 's2.calBasic': 'Basic Settings', 's2.calPresets': 'Reminder Presets', 's2.defaultDuration': 'Default duration:', 's2.hours': 'hours', 's2.minutes': 'minutes', 's2.presets': '  Presets:', 's2.preset30': '30m', 's2.preset1h': '1h', 's2.preset2h': '2h', 's2.dataDir': 'Data directory (empty = app folder):', 's2.timeFormat': 'Timezone display format:', 's2.timeFormatHint': 'Placeholders {offset} {city} {tz_id} {localized} {local_tag} can be combined freely', 's2.formatInvalid': '(invalid format)', 's2.preview': 'Preview: {preview}', 's2.fmtFull': 'Full', 's2.fmtCityIdName': 'City+ID+name', 's2.fmtCityNameOffset': 'City+name+offset', 's2.fmtNameCityId': 'Name+city+ID', 's2.fmtIdCity': 'ID+city', 's2.fmtCityName': 'City+name only', 's2.fmtIdOnly': 'ID only', 's2.logFrame': 'Logging', 's2.logEnable': 'Enable log file', 's2.logPath': 'Log file path:', 's2.logLevel': 'Log level:', 's2.pickLogFile': 'Choose log file', 's2.logFiles': 'Log files', 's2.pickFile': 'Choose file', 's2.pickDir': 'Choose directory', 's2.pickCertDir': 'Choose certificate directory'})


_ZH.update({'mcp.control': 'MCP 服务控制', 'mcp.conn': '连接信息', 'mcp.connHint': '启用后在 AI 工具（如 opencode）中配置以下 URL 即可连接：', 'mcp.connTip': '提示：更改端口后需重启程序或重新打开设置以刷新 URL。', 'mcp.tokenFrame': 'MCP 令牌（AI 连接用）', 'mcp.copyToken': '复制令牌', 'mcp.passwordTip': '请先设置密码以生成令牌', 'mcp.rotate': '轮换令牌', 'mcp.invalidate': '  更改密码或轮换后旧令牌立即失效。', 'mcp.apiTokens': 'API 令牌 (可自定义权限和有效期)', 'mcp.tokenHashHint': '令牌通过 SHA256 哈希存储，关闭弹窗后无法再次查看原始令牌。', 'mcp.colNote': '备注', 'mcp.colScopes': '权限', 'mcp.colExpires': '过期', 'mcp.colUsed': '最后使用', 'mcp.newToken': '新建令牌', 'mcp.tools': '可用工具列表', 'mcp.toolName': '工具名', 'mcp.toolCategory': '类别', 'mcp.toolDesc': '说明', 'mcp.catServer': '服务端管理', 'mcp.catContacts': '联系人', 'mcp.catCalendar': '日历', 'mcp.catSystem': '系统', 'mcp.catFiles': '文件服务', 'mcp.catRemote': '远程文件', 'mcp.catSearch': '搜索', 'mcp.catAnalysis': '分析', 'mcp.startServer': '启动 DAV 服务器', 'mcp.stopServer': '停止 DAV 服务器', 'mcp.serverStatus': '查询 DAV 服务器状态', 'mcp.listContacts': '列出所有联系人', 'mcp.getContact': '获取联系人 vCard', 'mcp.createContact': '从 vCard 创建联系人', 'mcp.updateContact': '更新联系人', 'mcp.deleteContact': '删除联系人', 'mcp.listEvents': '列出所有事件', 'mcp.getEvent': '获取事件 iCalendar', 'mcp.createEvent': '从 iCal 创建事件', 'mcp.updateEvent': '更新事件', 'mcp.deleteEvent': '删除事件', 'mcp.getConfig': '返回系统配置', 'mcp.healthCheck': '验证 DAV 端点', 'mcp.ftpStart': '启动 FTP/SFTP/TFTP', 'mcp.ftpStop': '停止文件传输服务', 'mcp.ftpStatus': '查询文件服务状态', 'mcp.ftpList': '浏览 FTP/FTPS 目录', 'mcp.ftpDownload': '从远程下载文件', 'mcp.ftpUpload': '上传文件到远程', 'mcp.ftpDelete': '删除远程文件', 'mcp.ftpRename': '重命名远程文件', 'mcp.ftpMkdir': '远程创建目录', 'mcp.ftpRmdir': '远程删除目录', 'mcp.smbShares': '列出 SMB 共享', 'mcp.smbFiles': '浏览 SMB 共享', 'mcp.searchContacts': '语义/关键词搜索联系人', 'mcp.searchEvents': '搜索事件', 'mcp.detectContactDup': '检测重复联系人', 'mcp.detectEventConflicts': '事件时间冲突检测', 'mcp.detectUpcoming': '未来 N 天日程冲突', 'audit.filter': '协议筛选:', 'audit.all': '全部', 'audit.colTime': '时间', 'audit.colIp': 'IP', 'audit.colStatus': '状态', 'audit.colProtocol': '协议', 'audit.colDetail': '详情', 'audit.success': '成功', 'audit.failed': '失败', 'audit.detailTitle': '审计日志详情', 'audit.prevHash': '前序哈希', 'audit.curHash': '当前哈希', 'audit.close': '关闭', 'audit.refresh': '刷新', 'audit.clear': '清空日志'})
_EN.update({'mcp.control': 'MCP Service Control', 'mcp.conn': 'Connection Info', 'mcp.connHint': 'After enabling, configure the following URL in AI tools (such as opencode) to connect:', 'mcp.connTip': 'Tip: after changing the port, restart the app or reopen Settings to refresh the URL.', 'mcp.tokenFrame': 'MCP Token (for AI connection)', 'mcp.copyToken': 'Copy Token', 'mcp.passwordTip': 'Set a password first to generate a token', 'mcp.rotate': 'Rotate Token', 'mcp.invalidate': '  Changing the password or rotating immediately invalidates old tokens.', 'mcp.apiTokens': 'API Tokens (custom scopes and expiry)', 'mcp.tokenHashHint': 'Tokens are stored as SHA256 hashes; the raw token cannot be viewed again after closing this dialog.', 'mcp.colNote': 'Note', 'mcp.colScopes': 'Scopes', 'mcp.colExpires': 'Expires', 'mcp.colUsed': 'Last Used', 'mcp.newToken': 'New Token', 'mcp.tools': 'Available Tools', 'mcp.toolName': 'Tool', 'mcp.toolCategory': 'Category', 'mcp.toolDesc': 'Description', 'mcp.catServer': 'Server', 'mcp.catContacts': 'Contacts', 'mcp.catCalendar': 'Calendar', 'mcp.catSystem': 'System', 'mcp.catFiles': 'File Service', 'mcp.catRemote': 'Remote Files', 'mcp.catSearch': 'Search', 'mcp.catAnalysis': 'Analysis', 'mcp.startServer': 'Start DAV server', 'mcp.stopServer': 'Stop DAV server', 'mcp.serverStatus': 'Query DAV server status', 'mcp.listContacts': 'List all contacts', 'mcp.getContact': 'Get contact vCard', 'mcp.createContact': 'Create contact from vCard', 'mcp.updateContact': 'Update contact', 'mcp.deleteContact': 'Delete contact', 'mcp.listEvents': 'List all events', 'mcp.getEvent': 'Get event iCalendar', 'mcp.createEvent': 'Create event from iCal', 'mcp.updateEvent': 'Update event', 'mcp.deleteEvent': 'Delete event', 'mcp.getConfig': 'Return system configuration', 'mcp.healthCheck': 'Verify DAV endpoint', 'mcp.ftpStart': 'Start FTP/SFTP/TFTP', 'mcp.ftpStop': 'Stop file transfer services', 'mcp.ftpStatus': 'Query file service status', 'mcp.ftpList': 'Browse FTP/FTPS directory', 'mcp.ftpDownload': 'Download remote file', 'mcp.ftpUpload': 'Upload file to remote', 'mcp.ftpDelete': 'Delete remote file', 'mcp.ftpRename': 'Rename remote file', 'mcp.ftpMkdir': 'Create remote directory', 'mcp.ftpRmdir': 'Delete remote directory', 'mcp.smbShares': 'List SMB shares', 'mcp.smbFiles': 'Browse SMB share', 'mcp.searchContacts': 'Semantic/keyword contact search', 'mcp.searchEvents': 'Search events', 'mcp.detectContactDup': 'Detect duplicate contacts', 'mcp.detectEventConflicts': 'Detect event time conflicts', 'mcp.detectUpcoming': 'Upcoming event conflicts in N days', 'audit.filter': 'Protocol filter:', 'audit.all': 'All', 'audit.colTime': 'Time', 'audit.colIp': 'IP', 'audit.colStatus': 'Status', 'audit.colProtocol': 'Protocol', 'audit.colDetail': 'Details', 'audit.success': 'Success', 'audit.failed': 'Failed', 'audit.detailTitle': 'Audit Log Details', 'audit.prevHash': 'Previous Hash', 'audit.curHash': 'Current Hash', 'audit.close': 'Close', 'audit.refresh': 'Refresh', 'audit.clear': 'Clear Log'})

_ZH.update({'mcp.editNote': '修改备注'})
_EN.update({'mcp.editNote': 'Edit Note'})


_ZH.update({'se.searchMode': '搜索模式', 'se.keyword': '内置关键词（零依赖，默认）', 'se.onnx': '本地 ONNX 模型（需下载模型）', 'se.api': '外部 API（Ollama / OpenAI 兼容）', 'se.onnxFrame': 'ONNX 本地模型', 'se.availableModels': '可用模型:', 'se.downloadModel': '下载推荐模型 (all-MiniLM-L6-v2, ~23MB)', 'se.apiFrame': '外部 API 配置', 'se.apiUrl': 'API URL:', 'se.modelName': '模型名:', 'se.optionalEg': '（可选，如 nomic-embed-text）', 'se.apiKey': 'API Key:', 'se.optional': '（可选）', 'se.test': '测试连接', 'se.indexMgmt': '索引管理', 'se.rebuild': '重建语义搜索索引', 'se.modelsFound': '发现 {n} 个模型', 'se.modelsNone': '未找到模型，请下载', 'se.downloadingBtn': '下载中...', 'se.downloadingStatus': '正在下载模型...', 'se.downloadProgress': '正在下载 {name}...', 'se.downloadDone': '{name} 下载完成', 'se.downloadFailed': '下载失败: {error}', 'se.apiUrlRequired': '请先输入 API URL', 'se.apiTestOk': 'API 连接测试通过', 'se.apiTestFail': 'API 连接测试失败，请检查 URL 和模型名', 'se.noOnnxModel': '未选择 ONNX 模型，请先在「本地 ONNX 模型」下拉列表中选一个模型', 'se.noModelDir': '模型目录不存在 ({model})，请先下载模型', 'se.onnxLoadFail': 'ONNX 模型加载失败，请检查 onnxruntime 和 tokenizers 是否已安装', 'se.apiFail': 'API 连接失败，请点「测试连接」确认 URL 和模型名正确', 'se.noSemanticMode': '请先在搜索模式中切换到 ONNX 或 API', 'se.rebuildingBtn': '重建中...', 'se.rebuilding': '正在重建索引...', 'se.indexProgress': '索引进度: {current}/{total}', 'se.indexDone': '索引重建完成', 'media.hint': '提示：浏览器能直接播放 mp4/webm；mkv/avi/wmv/flv 等格式需要 ffmpeg 转码。', 'media.recheck': '重新检测', 'media.download': '下载 ffmpeg', 'media.ready': '已就绪：{info}', 'media.downloading': '正在下载 ffmpeg…', 'media.missing': '未检测到 ffmpeg。可填写路径或点击下载。', 'media.detectFailed': '检测失败：{error}', 'mounts.frame': '挂载点列表', 'mounts.colName': '挂载名称', 'mounts.colPath': '文件系统路径', 'mounts.colQuota': '空间上限', 'mounts.add': '添加挂载点', 'mounts.refreshList': '刷新列表', 'mounts.tip': '提示: 挂载点变更后，重启 DAV 服务器使 WebDAV/REST API 生效。', 'mounts.deviceCapacity': '设备容量', 'mounts.select': '请先选择挂载点', 'mounts.deleteConfirmMsg': '确定要删除挂载点「{name}」吗？', 'mcp.noPassword': '(未设置密码)', 'mcp.lastRotated': '上次轮换: {time}', 'mcp.setPasswordFirst': '请先设置密码', 'mcp.copied': 'MCP 令牌已复制到剪贴板', 'mcp.rotated': 'MCP 令牌已轮换，旧令牌立即失效'})
_EN.update({'se.searchMode': 'Search Mode', 'se.keyword': 'Built-in keyword (zero dependencies, default)', 'se.onnx': 'Local ONNX model (requires model download)', 'se.api': 'External API (Ollama / OpenAI compatible)', 'se.onnxFrame': 'Local ONNX Model', 'se.availableModels': 'Available models:', 'se.downloadModel': 'Download Recommended Model (all-MiniLM-L6-v2, ~23MB)', 'se.apiFrame': 'External API Configuration', 'se.apiUrl': 'API URL:', 'se.modelName': 'Model name:', 'se.optionalEg': '(optional, e.g. nomic-embed-text)', 'se.apiKey': 'API Key:', 'se.optional': '(optional)', 'se.test': 'Test Connection', 'se.indexMgmt': 'Index Management', 'se.rebuild': 'Rebuild Semantic Search Index', 'se.modelsFound': '{n} model(s) found', 'se.modelsNone': 'No models found; download one', 'se.downloadingBtn': 'Downloading...', 'se.downloadingStatus': 'Downloading model...', 'se.downloadProgress': 'Downloading {name}...', 'se.downloadDone': '{name} downloaded', 'se.downloadFailed': 'Download failed: {error}', 'se.apiUrlRequired': 'Enter API URL first', 'se.apiTestOk': 'API connection test passed', 'se.apiTestFail': 'API connection test failed; check URL and model name', 'se.noOnnxModel': 'No ONNX model selected; choose one from Local ONNX Model first', 'se.noModelDir': 'Model directory does not exist ({model}); download the model first', 'se.onnxLoadFail': 'Failed to load ONNX model; check that onnxruntime and tokenizers are installed', 'se.apiFail': 'API connection failed; click Test Connection to verify URL and model name', 'se.noSemanticMode': 'Switch search mode to ONNX or API first', 'se.rebuildingBtn': 'Rebuilding...', 'se.rebuilding': 'Rebuilding index...', 'se.indexProgress': 'Index progress: {current}/{total}', 'se.indexDone': 'Index rebuild complete', 'media.hint': 'Tip: browsers can play mp4/webm directly; mkv/avi/wmv/flv need ffmpeg transcoding.', 'media.recheck': 'Recheck', 'media.download': 'Download ffmpeg', 'media.ready': 'Ready: {info}', 'media.downloading': 'Downloading ffmpeg…', 'media.missing': 'ffmpeg not detected. Enter a path or click Download.', 'media.detectFailed': 'Detection failed: {error}', 'mounts.frame': 'Mount List', 'mounts.colName': 'Mount Name', 'mounts.colPath': 'Filesystem Path', 'mounts.colQuota': 'Quota', 'mounts.add': 'Add Mount', 'mounts.refreshList': 'Refresh List', 'mounts.tip': 'Tip: after changing mounts, restart the DAV server for WebDAV/REST API changes to take effect.', 'mounts.deviceCapacity': 'Device capacity', 'mounts.select': 'Select a mount first', 'mounts.deleteConfirmMsg': 'Delete mount "{name}"?', 'mcp.noPassword': '(password not set)', 'mcp.lastRotated': 'Last rotated: {time}', 'mcp.setPasswordFirst': 'Set a password first', 'mcp.copied': 'MCP token copied to clipboard', 'mcp.rotated': 'MCP token rotated; old token is now invalid'})


_ZH.update({'tok.editTitle': '编辑 API 令牌', 'tok.createTitle': '创建 API 令牌', 'tok.selectScopes': '选择权限 (支持多选):', 'tok.note': '备注:', 'tok.expire': '过期:', 'tok.keepSame': '保持不变', 'tok.never': '永不过期', 'tok.days7': '7天', 'tok.days30': '30天', 'tok.days90': '90天', 'tok.year1': '1年', 'tok.custom': '自定义', 'tok.customDays': '自定义天数:', 'tok.selectAtLeast': '请至少选择一个权限', 'tok.invalidDays': '请输入有效的天数', 'tok.updated': '令牌已更新', 'tok.generated': '令牌已生成，请立即复制：', 'tok.copy': '复制', 'tok.scopes': '权限: {scopes}', 'tok.expiresAt': '到期: {date}', 'tok.expiresNever': '到期: 永不过期', 'tok.close': '关闭', 'tok.saveEdit': '保存修改', 'tok.generate': '生成令牌', 'tok.confirmDelete': '确定删除令牌 [{name}]?', 'tok.editNote': '请输入新的备注:', 'tok.loadFailed': '加载失败', 'tok.selectEdit': '请先选择要编辑的令牌', 'tok.selectDelete': '请先选择要删除的令牌', 'tok.neverUsed': '从未', 'plugin.frame': '本地插件', 'plugin.desc': '插件放在项目根目录（或 EXE 同目录）的 plugins/ 下，每个插件一个文件夹并包含 plugin.json。', 'plugin.colId': '插件 ID', 'plugin.colName': '名称', 'plugin.colVersion': '版本', 'plugin.colStatus': '状态', 'plugin.colError': '错误', 'plugin.enable': '启用', 'plugin.disable': '停用', 'plugin.reload': '重载', 'plugin.refresh': '刷新', 'plugin.title': '插件', 'plugin.loadFailed': '读取插件列表失败：{error}', 'plugin.loaded': '已加载', 'plugin.enabled': '已启用', 'plugin.disabled': '未启用', 'plugin.select': '请先选择一个插件', 'plugin.opFailed': '操作失败：{error}', 'plugin.reloadFailed': '重载失败：{error}', 'reset.confirmTitle': '确认重置', 'reset.confirmMsg': '确定要重置所有设置吗？\n此操作无法撤销。', 'reset.doneTitle': '重置完成', 'reset.doneMsg': '所有设置已恢复默认值，点击「保存」生效。', 'reset.pickRoot': '选择根目录', 'reset.pickDataDir': '选择数据存储目录', 'backup.exportTitle': '导出备份', 'backup.zipFile': 'ZIP 文件', 'backup.exported': '备份已导出到:\n{path}', 'backup.failed': '备份失败', 'backup.exportFailed': '导出过程中发生错误，请查看日志。', 'backup.confirmRestoreTitle': '确认恢复', 'backup.confirmRestoreMsg': '恢复将替换当前数据库和设置，\n之后可能需要重启服务器才能完全生效。确定继续？', 'backup.restoreFailed': '恢复失败', 'backup.restoreFailedMsg': '恢复过程中发生错误，请查看日志。', 'compact.running': '数据库压缩已在运行中，请等待完成。', 'compact.confirmTitle': '压缩数据库', 'compact.confirmMsg': '压缩将重写整个数据库以释放空闲空间。\n期间程序响应会变慢，确定继续？', 'compact.runningTitle': '正在压缩数据库，请稍候…', 'compact.doneSaved': '数据库压缩完成，释放 {kb} KB 空间', 'compact.best': '数据库已处于最佳状态，无需压缩', 'compact.failed': '压缩失败', 'compact.failedMsg': '数据库压缩过程中发生错误，请查看日志。', 'save.sslCertError': 'SSL 证书错误', 'save.sslNeedFiles': '启用 HTTPS 前请先选择证书文件和密钥文件。', 'save.sslMissing': '证书或密钥文件不存在，请重新选择，或点击「一键生成自签名证书」。', 'save.sslInvalid': '无法读取证书文件，请选择有效的 PEM 证书。', 'save.davPort': 'DAV 端口', 'save.mcpPort': 'MCP 端口', 'save.methodDegraded': '搜索模式降级', 'save.methodDegradedMsg': '语义搜索初始化失败，已自动降级为内置关键词搜索。\n请检查模型文件或 API 配置后重试。'})
_EN.update({'tok.editTitle': 'Edit API Token', 'tok.createTitle': 'Create API Token', 'tok.selectScopes': 'Select scopes (multiple allowed):', 'tok.note': 'Note:', 'tok.expire': 'Expiry:', 'tok.keepSame': 'Keep unchanged', 'tok.never': 'Never expires', 'tok.days7': '7 days', 'tok.days30': '30 days', 'tok.days90': '90 days', 'tok.year1': '1 year', 'tok.custom': 'Custom', 'tok.customDays': 'Custom days:', 'tok.selectAtLeast': 'Select at least one scope', 'tok.invalidDays': 'Enter a valid number of days', 'tok.updated': 'Token updated', 'tok.generated': 'Token generated; copy it now:', 'tok.copy': 'Copy', 'tok.scopes': 'Scopes: {scopes}', 'tok.expiresAt': 'Expires: {date}', 'tok.expiresNever': 'Expires: Never', 'tok.close': 'Close', 'tok.saveEdit': 'Save Changes', 'tok.generate': 'Generate Token', 'tok.confirmDelete': 'Delete token [{name}]?', 'tok.editNote': 'Enter a new note:', 'tok.loadFailed': 'Load failed', 'tok.selectEdit': 'Select a token to edit first', 'tok.selectDelete': 'Select a token to delete first', 'tok.neverUsed': 'Never', 'plugin.frame': 'Local Plugins', 'plugin.desc': 'Place plugins under plugins/ in the project root (or EXE folder); each plugin has its own folder with plugin.json.', 'plugin.colId': 'Plugin ID', 'plugin.colName': 'Name', 'plugin.colVersion': 'Version', 'plugin.colStatus': 'Status', 'plugin.colError': 'Error', 'plugin.enable': 'Enable', 'plugin.disable': 'Disable', 'plugin.reload': 'Reload', 'plugin.refresh': 'Refresh', 'plugin.title': 'Plugins', 'plugin.loadFailed': 'Failed to load plugins: {error}', 'plugin.loaded': 'Loaded', 'plugin.enabled': 'Enabled', 'plugin.disabled': 'Disabled', 'plugin.select': 'Select a plugin first', 'plugin.opFailed': 'Operation failed: {error}', 'plugin.reloadFailed': 'Reload failed: {error}', 'reset.confirmTitle': 'Confirm Reset', 'reset.confirmMsg': 'Reset all settings?\nThis cannot be undone.', 'reset.doneTitle': 'Reset Complete', 'reset.doneMsg': 'All settings restored to defaults. Click Save to apply.', 'reset.pickRoot': 'Choose root directory', 'reset.pickDataDir': 'Choose data directory', 'backup.exportTitle': 'Export Backup', 'backup.zipFile': 'ZIP files', 'backup.exported': 'Backup exported to:\n{path}', 'backup.failed': 'Backup failed', 'backup.exportFailed': 'An error occurred during export; check the log.', 'backup.confirmRestoreTitle': 'Confirm Restore', 'backup.confirmRestoreMsg': 'Restoring will replace the current database and settings.\nYou may need to restart the server for full effect. Continue?', 'backup.restoreFailed': 'Restore failed', 'backup.restoreFailedMsg': 'An error occurred during restore; check the log.', 'compact.running': 'Database compaction is already running; please wait.', 'compact.confirmTitle': 'Compact Database', 'compact.confirmMsg': 'Compacting rewrites the entire database to free space.\nThe app may be slower during this time. Continue?', 'compact.runningTitle': 'Compacting database, please wait…', 'compact.doneSaved': 'Database compacted; freed {kb} KB', 'compact.best': 'Database is already optimal; no compaction needed', 'compact.failed': 'Compaction failed', 'compact.failedMsg': 'An error occurred during database compaction; check the log.', 'save.sslCertError': 'SSL Certificate Error', 'save.sslNeedFiles': 'Select both certificate and private key files before enabling HTTPS.', 'save.sslMissing': 'Certificate or key file does not exist; reselect it or click Generate Self-signed Certificate.', 'save.sslInvalid': 'Cannot read the certificate file; choose a valid PEM certificate.', 'save.davPort': 'DAV port', 'save.mcpPort': 'MCP port', 'save.methodDegraded': 'Search Mode Degraded', 'save.methodDegradedMsg': 'Semantic search initialization failed; automatically fell back to built-in keyword search.\nCheck model files or API configuration and try again.'})


_ZH.update({'cert.generated': '自签名证书已生成：\n{path}\n\n请将此证书添加到系统的信任列表中。\n\nmacOS: 双击 cert.pem → 钥匙串 → 信任 → 始终信任\niOS: 通过 Safari 下载安装描述文件', 'cert.generateFailed': '生成失败', 'cert.guideTitle': '手动创建自签名证书', 'cert.guide': '一键生成的证书适用于基本使用场景。如果系统要求严格（如 iOS 16+ 证书要求），或需要指定更多参数，可按以下步骤手动创建。\n\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n方法一：使用 OpenSSL（推荐）\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n1. 安装 OpenSSL\n   Windows: 从 https://slproweb.com/products/Win32OpenSSL.html 下载安装\n   macOS:   brew install openssl\n   Linux:   sudo apt install openssl\n\n2. 在终端中运行以下命令：\n\n   openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 3650 -nodes -subj "/CN=localhost"\n\n   参数说明:\n     -x509      生成自签名证书\n     -newkey rsa:2048  创建 2048 位 RSA 密钥\n     -keyout    私钥输出文件\n     -out       证书输出文件\n     -days 3650 有效期 10 年\n     -nodes     不加密私钥（服务器需要）\n     -subj      /CN=localhost  指定通用名\n\n3. 将生成的 cert.pem 和 key.pem 放入同一个目录，\n   然后在设置中选择这两个文件即可。\n\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n信任证书（苹果设备必须）\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\nmacOS:\n   双击 cert.pem 打开钥匙串访问，\n   找到该证书 → 右键"显示简介" → 信任 → 改为"始终信任"\n\niOS:\n   将 cert.pem 上传至可下载的位置，\n   用 Safari 打开 → 会提示安装描述文件 → 前往"设置"→"已下载的描述文件"安装\n   → 进入"通用"→"关于本机"→"证书信任设置"中开启该证书\n\nWindows:\n   双击 cert.pem → 安装证书 → 选择"受信任的根证书颁发机构"\n\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n验证证书是否正确\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n  openssl x509 -in cert.pem -text -noout\n\n查看输出中的 Subject: CN = localhost 和\nX509v3 Subject Alternative Name: DNS:localhost 是否正确。', 'cert.status': '证书状态: 颁发者={issuer} | 有效期至={valid_to} (剩余{days}天)', 'cert.statusMissing': '证书状态: 未选择证书或无法读取'})
_EN.update({'cert.generated': "Self-signed certificate generated:\n{path}\n\nAdd this certificate to your system's trusted list.\n\nmacOS: double-click cert.pem → Keychain → Trust → Always Trust\niOS: download and install the profile via Safari", 'cert.generateFailed': 'Generation failed', 'cert.guideTitle': 'Create Self-signed Certificate Manually', 'cert.guide': 'The one-click certificate works for basic scenarios. If your system has strict requirements (such as iOS 16+), or you need more parameters, create one manually with these steps.\n\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\nOption 1: Use OpenSSL (recommended)\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n1. Install OpenSSL\n   Windows: download and install from https://slproweb.com/products/Win32OpenSSL.html\n   macOS:   brew install openssl\n   Linux:   sudo apt install openssl\n\n2. Run the following command in a terminal:\n\n   openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 3650 -nodes -subj "/CN=localhost"\n\n   Parameters:\n     -x509      generate a self-signed certificate\n     -newkey rsa:2048  create a 2048-bit RSA key\n     -keyout    private key output file\n     -out       certificate output file\n     -days 3650 valid for 10 years\n     -nodes     do not encrypt the private key (required by the server)\n     -subj      /CN=localhost  set common name\n\n3. Put the generated cert.pem and key.pem in the same folder,\n   then select both files in Settings.\n\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\nTrust the certificate (required on Apple devices)\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\nmacOS:\n   Double-click cert.pem to open Keychain Access,\n   find the certificate → right-click "Get Info" → Trust → "Always Trust"\n\niOS:\n   Upload cert.pem to a downloadable location,\n   open it in Safari → install profile → Settings → Downloaded Profiles to install\n   → General → About → Certificate Trust Settings to enable it\n\nWindows:\n   Double-click cert.pem → Install Certificate → "Trusted Root Certification Authorities"\n\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\nVerify the certificate\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n  openssl x509 -in cert.pem -text -noout\n\nCheck that Subject: CN = localhost and\nX509v3 Subject Alternative Name: DNS:localhost are correct.', 'cert.status': 'Certificate status: issuer={issuer} | valid until={valid_to} ({days} days left)', 'cert.statusMissing': 'Certificate status: no certificate selected or unable to read'})


_ZH.update({'option.allowAll': '允许所有操作', 'option.confirm': '需要确认', 'option.safe': '禁止写操作', 'option.notEnabled': '不启用', 'option.tentative': '待定', 'option.confirmed': '已确认', 'option.cancelled': '已取消', 'option.busy': '忙碌', 'option.free': '空闲', 'option.neverRepeat': '不重复', 'option.daily': '每天', 'option.weekly': '每周', 'option.biweekly': '每两周', 'option.monthly': '每月', 'option.yearly': '每年', 'option.custom': '自定义', 'option.neverEnds': '永不结束', 'option.endByDate': '按日期结束', 'option.endByCount': '按次数结束', 'option.inlineBase64': '内联 Base64', 'option.httpLink': 'HTTP 链接', 'option.currentTime': '当前时间', 'option.snap5': '5整数倍', 'option.snap10': '10整数倍', 'option.snap15': '15整数倍', 'option.snap30': '30整数倍'})
_EN.update({'option.allowAll': 'Allow all operations', 'option.confirm': 'Require confirmation', 'option.safe': 'Disable writes', 'option.notEnabled': 'Disabled', 'option.tentative': 'Tentative', 'option.confirmed': 'Confirmed', 'option.cancelled': 'Cancelled', 'option.busy': 'Busy', 'option.free': 'Free', 'option.neverRepeat': 'No repeat', 'option.daily': 'Daily', 'option.weekly': 'Weekly', 'option.biweekly': 'Every 2 weeks', 'option.monthly': 'Monthly', 'option.yearly': 'Yearly', 'option.custom': 'Custom', 'option.neverEnds': 'Never ends', 'option.endByDate': 'Ends on date', 'option.endByCount': 'Ends after count', 'option.inlineBase64': 'Inline Base64', 'option.httpLink': 'HTTP link', 'option.currentTime': 'Current time', 'option.snap5': 'Multiple of 5', 'option.snap10': 'Multiple of 10', 'option.snap15': 'Multiple of 15', 'option.snap30': 'Multiple of 30'})


_ZH.update({'drop.unregistered': '无法注册全局拖拽: {error}', 'drop.wrongTab': '请切换到联系人或日历标签页进行导入', 'drop.readFailed': '读取文件失败 {file}: {error}', 'drop.source': '拖拽文件', 'tray.show': '显示窗口', 'tray.quit': '退出', 'log.enabled': '日志文件已启用，路径: {path}，级别: {level}', 'log.createFailed': '无法创建日志文件: {error}', 'app.adminGuideFailed': '引导创建管理员账户失败', 'app.syncStarted': '定时同步已启动，间隔 {n} 分钟', 'app.certRenewed': 'SSL证书已自动续期', 'app.certRenewFailed': 'SSL证书自动续期失败: {error}', 'app.restartServer': '重启服务器', 'app.settingsRestored': '设置已恢复。\n是否立即重启服务器使更改生效？', 'app.serverRestarted': '服务器已重启', 'app.partialRestart': '部分更改将在下次启动服务器时生效。', 'app.httpsChanged': 'HTTPS 设置已更改，是否立即重启服务器以生效？', 'app.httpsNext': 'HTTPS 设置将在下次启动服务器时生效。', 'app.settingsSaved': '设置已保存', 'app.exitConfirm': '退出确认', 'app.closeAction': '关闭窗口时执行的操作：', 'app.remember': '记住选择，不再询问', 'app.trayNotify': '仍在后台运行，点击托盘图标可恢复窗口', 'app.checkingUpdate': '正在检查更新…', 'app.checkUpdate': '检查更新', 'app.latest': '已是最新版本（v{version}）', 'app.newVersion': '发现新版本 v{version}', 'app.versionCompare': '当前版本: v{current}  →  最新版本: v{latest}', 'app.releaseNotes': '以下版本更新内容:', 'app.latestTag': '  ★ v{version}（最新）', 'app.downloadHint': '下载按钮将下载最新版本。', 'app.download': '下载'})
_EN.update({'drop.unregistered': 'Failed to register global drag-and-drop: {error}', 'drop.wrongTab': 'Switch to the Contacts or Calendar tab to import', 'drop.readFailed': 'Failed to read file {file}: {error}', 'drop.source': 'Dropped File', 'tray.show': 'Show Window', 'tray.quit': 'Exit', 'log.enabled': 'Log file enabled, path: {path}, level: {level}', 'log.createFailed': 'Failed to create log file: {error}', 'app.adminGuideFailed': 'Failed to open admin account guide', 'app.syncStarted': 'Scheduled sync started, interval {n} minutes', 'app.certRenewed': 'SSL certificate auto-renewed', 'app.certRenewFailed': 'SSL certificate auto-renew failed: {error}', 'app.restartServer': 'Restart Server', 'app.settingsRestored': 'Settings restored.\nRestart the server now to apply changes?', 'app.serverRestarted': 'Server restarted', 'app.partialRestart': 'Some changes will take effect on the next server start.', 'app.httpsChanged': 'HTTPS settings changed. Restart the server now to apply?', 'app.httpsNext': 'HTTPS settings will take effect on the next server start.', 'app.settingsSaved': 'Settings saved', 'app.exitConfirm': 'Exit Confirmation', 'app.closeAction': 'Action when closing the window:', 'app.remember': "Remember choice and don't ask again", 'app.trayNotify': 'Still running in the background. Click the tray icon to restore the window.', 'app.checkingUpdate': 'Checking for updates…', 'app.checkUpdate': 'Check for Updates', 'app.latest': 'Already the latest version (v{version})', 'app.newVersion': 'New version v{version} found', 'app.versionCompare': 'Current: v{current}  →  Latest: v{latest}', 'app.releaseNotes': 'Changes in the following versions:', 'app.latestTag': '  ★ v{version} (latest)', 'app.downloadHint': 'The download button downloads the latest version.', 'app.download': 'Download'})

_ZH.update({'option.display': '显示', 'option.sound': '声音', 'option.email': '邮件'})
_EN.update({'option.display': 'Display', 'option.sound': 'Sound', 'option.email': 'Email'})
_ZH.update({'se.refresh': '刷新'})
_EN.update({'se.refresh': 'Refresh'})

_ZH.update({'event.triggerAt': '发生时', 'event.minBefore': '{n}分钟前', 'event.hourBefore': '{n}小时前', 'event.dayBefore': '{n}天前', 'event.customDuration': '自定义: {text}', 'event.hours': '{n}小时', 'event.minutes': '{n}分钟', 'event.zeroMin': '0分钟', 'option.halfDay': '半天', 'option.allDay': '全天', 'option.30m': '30分钟', 'option.1h': '1小时', 'option.2h': '2小时'})
_EN.update({'event.triggerAt': 'At event time', 'event.minBefore': '{n} min before', 'event.hourBefore': '{n} hr before', 'event.dayBefore': '{n} days before', 'event.customDuration': 'Custom: {text}', 'event.hours': '{n}h', 'event.minutes': '{n}m', 'event.zeroMin': '0m', 'option.halfDay': 'Half day', 'option.allDay': 'All day', 'option.30m': '30 min', 'option.1h': '1 hour', 'option.2h': '2 hours'})
_ZH.update({'preset.atEvent': '日程发生时', 'preset.atEventShort': '发生时', 'preset.5m': '5分钟前', 'preset.15m': '15分钟前', 'preset.30m': '30分钟前', 'preset.1h': '1小时前', 'preset.2h': '2小时前', 'preset.1d': '1天前', 'preset.2d': '2天前', 'preset.7d': '7天前', 'preset.allday0': '当天上午9点', 'preset.allday1': '1天前上午9点', 'preset.allday2': '2天前上午9点', 'preset.allday3': '3天前上午9点', 'preset.allday5': '5天前上午9点', 'preset.allday7': '7天前上午9点'})
_EN.update({'preset.atEvent': 'At event time', 'preset.atEventShort': 'At event time', 'preset.5m': '5 minutes before', 'preset.15m': '15 minutes before', 'preset.30m': '30 minutes before', 'preset.1h': '1 hour before', 'preset.2h': '2 hours before', 'preset.1d': '1 day before', 'preset.2d': '2 days before', 'preset.7d': '7 days before', 'preset.allday0': '9:00 AM on the day', 'preset.allday1': '9:00 AM 1 day before', 'preset.allday2': '9:00 AM 2 days before', 'preset.allday3': '9:00 AM 3 days before', 'preset.allday5': '9:00 AM 5 days before', 'preset.allday7': '9:00 AM 7 days before'})
_ZH.update({'event.dayAfter': '{n}天', 'event.hourAfter': '{n}小时', 'event.minAfter': '{n}分钟'})
_EN.update({'event.dayAfter': '{n} days', 'event.hourAfter': '{n} hours', 'event.minAfter': '{n} min'})
_ZH.update({'timezone.localTag': ' [本地]'})
_EN.update({'timezone.localTag': ' [Local]'})
_ZH.update({'rem.defaultAlarmDesc': '半小时前提示音'})
_EN.update({'rem.defaultAlarmDesc': '30-minute reminder sound'})
_ZH.update({'splash.openingDb': '正在打开数据库...', 'splash.readingSettings': '正在读取设置...', 'splash.checkingDataDir': '正在检查数据目录...', 'splash.migratingData': '正在迁移数据...', 'splash.preparingServices': '正在准备服务...', 'splash.loadingUi': '正在加载界面组件...', 'splash.buildingUi': '正在构建主界面...', 'setting.ui_language': '界面语言:', 'option.langZh': '简体中文', 'option.langEn': 'English', 'shell.languageRestartMessage': '语言设置已保存，是否立即重启程序？', 'shell.restartTitle': '重启程序', 'shell.restartNow': '立即重启', 'shell.restartLater': '稍后'})
_EN.update({'splash.openingDb': 'Opening database...', 'splash.readingSettings': 'Reading settings...', 'splash.checkingDataDir': 'Checking data directory...', 'splash.migratingData': 'Migrating data...', 'splash.preparingServices': 'Preparing services...', 'splash.loadingUi': 'Loading interface components...', 'splash.buildingUi': 'Building main window...', 'setting.ui_language': 'Interface language:', 'option.langZh': 'Chinese (Simplified)', 'option.langEn': 'English', 'shell.languageRestartMessage': 'Language saved. Restart the application now?', 'shell.restartTitle': 'Restart Application', 'shell.restartNow': 'Restart now', 'shell.restartLater': 'Later'})
_ZH.update({'splash.startFailedTitle': '启动失败', 'splash.startFailedMsg': '{name} 启动失败：{error}'})
_EN.update({'splash.startFailedTitle': 'Startup Failed', 'splash.startFailedMsg': '{name} failed to start: {error}'})
_ZH.update({'s2.calCloud': '云存储与通知', 's2.calBackup': '备份'})
_EN.update({'s2.calCloud': 'Cloud & Notifications', 's2.calBackup': 'Backup'})
_ZH.update({'settings.tab.general': '通用设置', 's2.genBasic': '基本设置'})
_EN.update({'settings.tab.general': 'General', 's2.genBasic': 'General'})
_ZH.update({'view.userLabel': '查看用户:', 'view.allUsers': '全部用户'})
_EN.update({'view.userLabel': 'View user:', 'view.allUsers': 'All users'})
_ZH.update({'app.refreshFailed': '刷新数据失败'})
_EN.update({'app.refreshFailed': 'Failed to refresh data'})
_ZH.update({'plugin.selectHint': '选择上方插件查看说明', 'plugin.noDesc': '（无描述）', 'plugin.loadedWarn': '已加载（待配置）', 'plugin.colMessage': '提示 / 错误', 'plugin.warningLabel': '提示', 'plugin.dirLabel': '目录'})
_EN.update({'plugin.selectHint': 'Select a plugin above to view its description', 'plugin.noDesc': '(No description)', 'plugin.loadedWarn': 'Loaded (needs config)', 'plugin.colMessage': 'Note / Error', 'plugin.warningLabel': 'Note', 'plugin.dirLabel': 'Folder'})
_ZH.update({'plugin.colMessage': '内容', 'plugin.colUnread': '未读', 'plugin.detailTitle': '插件详情', 'plugin.colLevel': '级别', 'plugin.colTime': '时间', 'plugin.noIssues': '暂无错误或警告', 'plugin.close': '关闭', 'plugin.levelWarning': '警告', 'plugin.levelError': '错误'})
_EN.update({'plugin.colMessage': 'Message', 'plugin.colUnread': 'Unread', 'plugin.detailTitle': 'Plugin Details', 'plugin.colLevel': 'Level', 'plugin.colTime': 'Time', 'plugin.noIssues': 'No errors or warnings', 'plugin.close': 'Close', 'plugin.levelWarning': 'Warning', 'plugin.levelError': 'Error'})
_ZH.update({'plugin.settingsTitle': '插件设置', 'plugin.noSettings': '该插件没有可配置项', 'plugin.saveSettings': '保存并重载', 'plugin.selectHint': '选择上方插件查看说明，双击打开详情和设置'})
_EN.update({'plugin.settingsTitle': 'Plugin Settings', 'plugin.noSettings': 'This plugin has no configurable settings', 'plugin.saveSettings': 'Save & Reload', 'plugin.selectHint': 'Select a plugin for description; double-click for details and settings'})
