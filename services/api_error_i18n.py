"""HTTP API 错误消息的英文翻译。

API 内部仍使用中文 detail；FastAPI 异常处理器根据请求头 Accept-Language 返回英文。
未收录的 detail 原样返回，由 WebUI 的 translateText 兜底。
"""

import re

_EXACT = {
    '浏览器指纹被拒绝': 'Browser fingerprint rejected',
    '用户名或密码错误': 'Invalid username or password',
    '需要双重验证码或验证码错误': 'Two-factor verification code required or invalid',
    '密码错误': 'Wrong password',
    '未设置密码，无法生成令牌': 'No password set; cannot generate token',
    '联系人不存在': 'Contact not found',
    '事件不存在': 'Event not found',
    '名片识别未启用，请先在设置中开启': 'Business card OCR is not enabled; enable it in Settings first',
    '名片图片不能超过 10 MB': 'Card image must not exceed 10 MB',
    '图片为空': 'Image is empty',
    '缺少 vcard_data': 'Missing vcard_data',
    '缺少 ical_data': 'Missing ical_data',
    '设置不存在': 'Setting not found',
    '该设置不支持通过 API 修改': 'This setting cannot be modified through the API',
    '条目不存在': 'Item not found',
    'scopes 必须是数组': 'scopes must be an array',
    '至少需要选择一个权限': 'Select at least one scope',
    '当前令牌没有绑定用户': 'Current token is not bound to a user',
    '用户不存在': 'User not found',
    '单用户模式请在设置中修改访问密码': 'In single-user mode, change the password in Settings',
    '仅多用户模式支持双重验证': 'Two-factor authentication is only available in multi-user mode',
    '管理员账户已存在': 'Administrator account already exists',
    '通行密钥不存在': 'Passkey not found',
    '用户不存在或已停用': 'User not found or disabled',
    '该账户尚未添加通行密钥': 'This account has no passkey yet',
    '文件不存在': 'File not found',
    '上传文件过大': 'Uploaded file is too large',
    '不是上传请求': 'Not an upload request',
    '分享链接不存在、已过期或已撤销': 'Share link does not exist, has expired, or was revoked',
    '文件名无效': 'Invalid filename',
    '需要访问密码': 'Access password required',
    '路径不存在': 'Path not found',
    '该文件是二进制文件，不支持文本预览': 'Binary file; text preview is not supported',
    '无法识别文本编码': 'Unable to detect text encoding',
    '暂不支持该压缩格式': 'This archive format is not supported',
    '预览 7z 需要安装 py7zr': 'Previewing 7z requires py7zr',
    '压缩文件需要密码，或密码错误': 'Archive password required or wrong',
    '预览 rar 需要安装 rarfile，并配置 unrar': 'Previewing rar requires rarfile and unrar',
    '压缩包内不存在该文件': 'File not found in archive',
    '该压缩包使用了暂不支持的压缩或加密方式': 'The archive uses an unsupported compression or encryption method',
    '该压缩包使用了暂不支持的压缩方式': 'The archive uses an unsupported compression method',
    '该文件不是可播放的媒体格式': 'This file is not a playable media format',
    '缺少 path': 'Missing path',
    'HLS 文件不存在': 'HLS file not found',
    '需要 LibreOffice: soffice 未安装': 'LibreOffice required: soffice is not installed',
    '文档转换失败': 'Document conversion failed',
    '未配置 ONLYOFFICE 服务器地址': 'ONLYOFFICE server address is not configured',
    '不支持预览该文件类型': 'Preview is not supported for this file type',
    '缺少 path 或 content': 'Missing path or content',
    '文件已被其他程序修改，请重新打开后再保存': 'File was changed by another program; reopen it before saving',
    '历史版本不存在': 'File version not found',
    '历史版本内容不存在': 'File version content not found',
    '还原失败': 'Restore failed',
    '缺少 path 或 entry': 'Missing path or entry',
    '压缩包内文件超过 10 MB，请先解压': 'File in archive exceeds 10 MB; extract it first',
    '目标目录不存在': 'Target directory not found',
    '不是联系人/日历文件': 'Not a contact or calendar file',
    '无法解析联系人文件，可能缺少 UID': 'Unable to parse contact file; UID may be missing',
    '无法解析日历文件，可能缺少 UID': 'Unable to parse calendar file; UID may be missing',
    '缺少 path 或 kind': 'Missing path or kind',
    '目标不是目录': 'Target is not a directory',
    '名称不合法': 'Invalid name',
    '目标名称已存在': 'Target name already exists',
    '远程连接仅支持远程文件只读预览和下载': 'Remote connections only support read-only preview and download',
    '远程连接仅支持只读预览和下载': 'Remote connections only support read-only preview and download',
}

_PATTERNS = [
    (re.compile(r'^解析联系人失败 \(UID=(.*)\)$'), 'Failed to parse contact (UID={})', 1),
    (re.compile(r'^解析事件失败 \(UID=(.*)\)$'), 'Failed to parse event (UID={})', 1),
    (re.compile(r'^名片识别失败: (.*)$'), 'Card OCR failed: {}', 1),
    (re.compile(r'^创建联系人失败: (.*)$'), 'Failed to create contact: {}', 1),
    (re.compile(r'^导入联系人失败: (.*)$'), 'Failed to import contacts: {}', 1),
    (re.compile(r'^更新联系人失败: (.*)$'), 'Failed to update contact: {}', 1),
    (re.compile(r'^更新联系人异常: (.*)$'), 'Contact update error: {}', 1),
    (re.compile(r'^创建事件失败: (.*)$'), 'Failed to create event: {}', 1),
    (re.compile(r'^导入事件失败: (.*)$'), 'Failed to import events: {}', 1),
    (re.compile(r'^更新事件失败: (.*)$'), 'Failed to update event: {}', 1),
    (re.compile(r'^更新事件异常: (.*)$'), 'Event update error: {}', 1),
    (re.compile(r'^未知权限: (.*)$'), 'Unknown scopes: {}', 1),
    (re.compile(r'^不能授予当前令牌没有的权限: (.*)$'), 'Cannot grant scopes the current token does not have: {}', 1),
    (re.compile(r'^文本文件超过 (\d+) MB，暂不支持在线编辑$'), 'Text file exceeds {} MB; online editing is not supported', 1),
    (re.compile(r'^文本内容超过 (\d+) MB，未保存$'), 'Text content exceeds {} MB; not saved', 1),
    (re.compile(r'^内容包含 (.*) 无法表示的字符，未保存$'), 'Content has characters not representable in {}; not saved', 1),
    (re.compile(r'^无法读取压缩文件: (.*)$'), 'Unable to read archive: {}', 1),
    (re.compile(r'^不支持的编码: (.*)$'), 'Unsupported encoding: {}', 1),
]


def translate_api_detail(detail, accept_language: str = ''):
    """把中文 HTTPException detail 翻译为英文；无法翻译时原样返回。"""
    if not detail or not str(accept_language).lower().startswith('en'):
        return detail
    if not isinstance(detail, str):
        return detail
    if detail in _EXACT:
        return _EXACT[detail]
    for pattern, template, count in _PATTERNS:
        match = pattern.match(detail)
        if match:
            groups = match.groups()[:count]
            try:
                return template.format(*groups)
            except Exception:
                return detail
    return detail
