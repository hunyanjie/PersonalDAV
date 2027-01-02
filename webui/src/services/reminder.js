import api from '../api.js'
import { t } from '../i18n.js'
import { pad } from '../utils/format.js'

const CHECK_INTERVAL = 60000
const LOOKAHEAD_MINUTES = 15
const ENABLED_KEY = 'pdav_browser_notifications'
const _notified = new Set()

function toYMD(d) {
  return `${d.getFullYear()}${pad(d.getMonth()+1)}${pad(d.getDate())}`
}

function toISO(d) {
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:00`
}

function parseDT(raw) {
  raw = raw.replace('T', ' ').split('+')[0].split('Z')[0].trim()
  const m = Date.parse(raw.replace(' ', 'T'))
  return isNaN(m) ? null : new Date(m)
}

let _timer = null

export function isBrowserNotificationEnabled() {
  try { return localStorage.getItem(ENABLED_KEY) === '1' } catch (e) { return false }
}

export async function requestReminderPermission() {
  if (!('Notification' in window)) return 'unsupported'
  if (Notification.permission === 'granted') {
    try { localStorage.setItem(ENABLED_KEY, '1') } catch (e) {}
    return 'granted'
  }
  if (Notification.permission === 'denied') return 'denied'
  try {
    const result = await Notification.requestPermission()
    if (result === 'granted') {
      try { localStorage.setItem(ENABLED_KEY, '1') } catch (e) {}
    }
    return result
  } catch (e) {
    return 'error'
  }
}

export function setBrowserNotificationsEnabled(enabled) {
  try { localStorage.setItem(ENABLED_KEY, enabled ? '1' : '0') } catch (e) {}
  if (enabled) return requestReminderPermission()
  return Promise.resolve('disabled')
}

export function startReminderCheck() {
  if (!('Notification' in window)) return
  stopReminderCheck()
  if (isBrowserNotificationEnabled() && Notification.permission === 'granted') check()
  _timer = setInterval(check, CHECK_INTERVAL)
}

export function stopReminderCheck() {
  if (_timer) { clearInterval(_timer); _timer = null }
}

async function check() {
  // 页面最小化/切到后台时不要创建系统通知，避免浏览器被重新带回前台。
  if (document.hidden || !isBrowserNotificationEnabled()) return
  if (Notification.permission !== 'granted') return
  const now = new Date()
  const later = new Date(now.getTime() + LOOKAHEAD_MINUTES * 60000)
  const dateFrom = toYMD(now)
  const dateTo = toYMD(new Date(later.getTime() + 86400000))

  try {
    const data = await api.listEvents(0, 200, dateFrom, dateTo)
    const items = data.items || []
    const nowMs = now.getTime()
    const laterMs = later.getTime()

    for (const ev of items) {
      if (!ev.uid || _notified.has(ev.uid)) continue
      const start = parseDT(ev.dtstart)
      if (!start) continue
      const startMs = start.getTime()
      if (startMs >= nowMs && startMs <= laterMs) {
        _notified.add(ev.uid)
        try {
          const n = new Notification(t('reminder.title'), {
            body: t('reminder.body', { summary: ev.summary || t('common.untitled'), time: start.toLocaleTimeString(undefined, {hour:'2-digit',minute:'2-digit'}) }),
            icon: '/icons/icon.svg',
          })
          setTimeout(() => n.close(), 8000)
        } catch (e) {
          // 通知失败静默处理
        }
      }
    }
  } catch (e) {
    // 网络错误静默处理（离线时不报错）
  }
}
