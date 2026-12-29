import { reactive } from 'vue'

const saved = (typeof localStorage !== 'undefined' && localStorage.getItem('pdav-locale')) || 'zh'

export const i18nState = reactive({
  locale: saved === 'en' ? 'en' : 'zh',
})

const messages = {
  zh: {
    'nav.dashboard': '概览',
    'nav.contacts': '联系人',
    'nav.calendar': '月视图',
    'nav.schedule': '日程视图',
    'nav.files': '文件',
    'nav.users': '用户管理',
    'nav.security': '账号安全',
    'nav.settings': '设置',
    'nav.expand': '展开侧栏',
    'nav.collapse': '收缩侧栏',
    'nav.logout': '退出登录',
    'nav.notLoggedIn': '未登录',
    'role.admin': '管理员',
    'role.editor': '编辑者',
    'role.viewer': '查看者',
    'role.user': '用户',
    'login.subtitle': '全能 DAV 服务管理界面',
    'login.username': '用户名',
    'login.usernamePlaceholder': '多用户模式填写，单用户可留空',
    'login.password': '密码',
    'login.passwordPlaceholder': '请输入密码...',
    'login.totp': '双重验证码（如已开启）',
    'login.totpPlaceholder': '6 位验证码或恢复码，可留空',
    'login.submit': '进入控制台',
    'login.passkey': '使用通行密钥登录',
    'login.passkeyWaiting': '等待验证器...',
    'login.passkeyHint': '通行密钥登录需先填写用户名',
    'login.secure': '安全连接已建立',
    'login.setupTitle': '首次使用：创建管理员账户',
    'login.setupDesc': '还没有任何用户账户。创建管理员后即可登录网页端并管理其他用户，原有联系人和日程会自动归入该管理员。',
    'login.setupUsername': '管理员用户名',
    'login.setupDisplay': '显示名（可选）',
    'login.setupDisplayPlaceholder': '例如：管理员',
    'login.setupPassword': '密码',
    'login.setupPasswordPlaceholder': '至少 6 位',
    'login.setupConfirm': '确认密码',
    'login.setupConfirmPlaceholder': '再次输入密码',
    'login.setupSubmit': '创建管理员账户并登录',
    'login.setupSkip': '暂不创建，继续单用户模式',
    'settings.server': '核心配置',
    'settings.app': '通用选项',
    'settings.mounts': '文件挂载',
    'settings.media': '媒体工具',
    'settings.plugins': '插件',
    'settings.backup': '备份',
    'settings.reminders': '提醒设置',
    'settings.apple-config': 'Apple 配置',
    'settings.mcp': 'AI 服务',
    'settings.logs': '安全审计',
    'settings.syslogs': '系统日志',
    'settings.theme': '视觉主题',
    'settings.language': '界面语言',
    'lang.zh': '简体中文',
    'lang.en': 'English',
  },
  en: {
    'nav.dashboard': 'Overview',
    'nav.contacts': 'Contacts',
    'nav.calendar': 'Calendar',
    'nav.schedule': 'Schedule',
    'nav.files': 'Files',
    'nav.users': 'Users',
    'nav.security': 'Account Security',
    'nav.settings': 'Settings',
    'nav.expand': 'Expand sidebar',
    'nav.collapse': 'Collapse sidebar',
    'nav.logout': 'Log out',
    'nav.notLoggedIn': 'Not signed in',
    'role.admin': 'Admin',
    'role.editor': 'Editor',
    'role.viewer': 'Viewer',
    'role.user': 'User',
    'login.subtitle': 'All-in-one DAV service console',
    'login.username': 'Username',
    'login.usernamePlaceholder': 'For multi-user mode; leave empty in single-user mode',
    'login.password': 'Password',
    'login.passwordPlaceholder': 'Enter password...',
    'login.totp': '2FA code (if enabled)',
    'login.totpPlaceholder': '6-digit code or recovery code (optional)',
    'login.submit': 'Sign in',
    'login.passkey': 'Sign in with passkey',
    'login.passkeyWaiting': 'Waiting for authenticator...',
    'login.passkeyHint': 'Enter your username before using a passkey',
    'login.secure': 'Secure connection established',
    'login.setupTitle': 'First run: create administrator account',
    'login.setupDesc': 'There are no user accounts yet. Create an administrator to sign in and manage other users. Existing contacts and events will be assigned to this administrator.',
    'login.setupUsername': 'Admin username',
    'login.setupDisplay': 'Display name (optional)',
    'login.setupDisplayPlaceholder': 'e.g. Administrator',
    'login.setupPassword': 'Password',
    'login.setupPasswordPlaceholder': 'At least 6 characters',
    'login.setupConfirm': 'Confirm password',
    'login.setupConfirmPlaceholder': 'Enter the password again',
    'login.setupSubmit': 'Create admin account and sign in',
    'login.setupSkip': 'Skip for now and use single-user mode',
    'settings.server': 'Server',
    'settings.app': 'General',
    'settings.mounts': 'File Mounts',
    'settings.media': 'Media Tools',
    'settings.plugins': 'Plugins',
    'settings.backup': 'Backup',
    'settings.reminders': 'Reminders',
    'settings.apple-config': 'Apple Config',
    'settings.mcp': 'AI Service',
    'settings.logs': 'Audit Log',
    'settings.syslogs': 'System Log',
    'settings.theme': 'Appearance',
    'settings.language': 'Language',
    'lang.zh': '简体中文',
    'lang.en': 'English',
  },
}

export function t(key) {
  const dict = messages[i18nState.locale] || messages.zh
  return dict[key] ?? messages.zh[key] ?? key
}

export function getLocale() {
  return i18nState.locale
}

export function setLocale(locale) {
  i18nState.locale = locale === 'en' ? 'en' : 'zh'
  try {
    localStorage.setItem('pdav-locale', i18nState.locale)
  } catch (e) { /* ignore */ }
  if (typeof document !== 'undefined') {
    document.documentElement.lang = i18nState.locale === 'en' ? 'en' : 'zh-CN'
  }
}

export function applySavedLocale() {
  setLocale(i18nState.locale)
}
