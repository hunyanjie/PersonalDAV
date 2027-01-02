import { t as _t, getLocale } from './i18n.js'

const BASE = '/api'

function token() {
  return localStorage.getItem('token') || ''
}

async function request(method, path, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    'Accept-Language': getLocale() === 'en' ? 'en' : 'zh-CN',
  }
  const t = token()
  if (t) headers['Authorization'] = `Bearer ${t}`

  const body = options.body ? JSON.stringify(options.body) : undefined
  const params = options.params ? '?' + new URLSearchParams(options.params).toString() : ''

  const res = await fetch(`${BASE}${path}${params}`, { method, headers, body })
  if (!res.ok && (res.status === 401 || res.status === 403) && !options.noAuthRedirect) {
    localStorage.removeItem('token')
    window.location.hash = '#/login'
    throw new Error(_t('msg.notLoggedIn'))
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    const error = new Error(body.detail || _t('msg.requestFailedStatus', { status: res.status }))
    error.status = res.status
    throw error
  }
  const ct = res.headers.get('content-type') || ''
  if (ct.includes('application/json')) {
    return res.json()
  }
  return res
}

function qs(params) {
  return Object.fromEntries(
    Object.entries(params).filter(([_, v]) => v !== '' && v !== null && v !== undefined)
  )
}

export default {
  // Auth
  login(password, fingerprint = '', username = '', totp_code = '') {
    return request('POST', '/auth/token', { body: { password, fingerprint, username, totp_code } })
  },
  me() { return request('GET', '/auth/me') },
  setupStatus() { return request('GET', '/auth/setup/status', { noAuthRedirect: true }) },
  setupAdmin(data) { return request('POST', '/auth/setup/admin', { body: data, noAuthRedirect: true }) },
  skipSetup() { return request('POST', '/auth/setup/skip', { noAuthRedirect: true }) },

  // Contacts
  listContacts(offset = 0, limit = 50, group = '') { return request('GET', '/contacts', { params: qs({ offset, limit, group }) }) },
  contactGroups() { return request('GET', '/contacts/groups') },
  getContact(uid) { return request('GET', `/contacts/${uid}`) },
  createContact(data) { return request('POST', '/contacts', { body: data }) },
  updateContact(uid, data) { return request('PUT', `/contacts/${uid}`, { body: data }) },
  deleteContact(uid) { return request('DELETE', `/contacts/${uid}`) },
  importContactVcf(vcardData) { return request('POST', '/contacts/import', { body: { vcard_data: vcardData } }) },
  async ocrContactCard(file) {
    const t = token()
    const form = new FormData()
    form.append('file', file)
    const res = await fetch(`${BASE}/contacts/ocr`, {
      method: 'POST',
      headers: t ? { Authorization: `Bearer ${t}` } : {},
      body: form,
    })
    if (!res.ok) {
      const body = await res.json().catch(() => ({}))
      const err = new Error(body.detail || _t('msg.cardRecognizeFailed'))
      err.status = res.status
      throw err
    }
    return res.json()
  },
  searchContacts(q, offset = 0, limit = 50, group = '') { return request('GET', '/contacts/search', { params: qs({ q, offset, limit, group }) }) },

  // Events
  listEvents(offset = 0, limit = 50, dateFrom = '', dateTo = '') { return request('GET', '/events', { params: qs({ offset, limit, date_from: dateFrom, date_to: dateTo }) }) },
  getEvent(uid) { return request('GET', `/events/${uid}`) },
  createEvent(data) { return request('POST', '/events', { body: data }) },
  updateEvent(uid, data) { return request('PUT', `/events/${uid}`, { body: data }) },
  deleteEvent(uid) { return request('DELETE', `/events/${uid}`) },
  importEventIcs(icalData) { return request('POST', '/events/import', { body: { ical_data: icalData } }) },
  async exportEventsIcs(params = {}) {
    const t = token()
    const qs = Object.entries(params).filter(([_, v]) => v).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&')
    const url = `${BASE}/events/export${qs ? '?' + qs : ''}`
    const headers = t ? { Authorization: `Bearer ${t}` } : {}
    const res = await fetch(url, { headers })
    if (!res.ok) throw new Error(_t('msg.exportFailed'))
    const blob = await res.blob()
    const dlUrl = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = dlUrl; a.download = 'events.ics'; a.click()
    URL.revokeObjectURL(dlUrl)
  },
  searchEvents(q, dateFrom = '', dateTo = '', offset = 0, limit = 200) {
    return request('GET', '/events/search', { params: qs({ q, date_from: dateFrom, date_to: dateTo, offset, limit }) })
  },
  suggestEventTimes(params) { return request('GET', '/events/suggest', { params: qs(params) }) },

  // Trash
  listTrash() { return request('GET', '/trash') },
  restoreTrash(uuid, targetPath = '', conflictStrategy = 'error') {
    return request('POST', '/trash/restore', { params: qs({ uuid, target_path: targetPath, conflict_strategy: conflictStrategy }) })
  },
  deleteTrashItem(uuid) { return request('DELETE', '/trash', { params: { uuid } }) },
  purgeTrash(days = 0) { return request('POST', '/trash/purge', { params: { days } }) },

  // Auth tokens
  listApiTokens() { return request('GET', '/auth/tokens') },
  createApiToken(scopes, note, expiresAt) { return request('POST', '/auth/tokens', { body: { scopes, note, expires_at: expiresAt } }) },
  deleteApiToken(id) { return request('DELETE', `/auth/tokens/${id}`) },
  updateTokenNote(id, note) { return request('PUT', `/auth/tokens/${id}/note`, { body: { note } }) },

  // Users (v4.0)
  listUsers() { return request('GET', '/users') },
  createUser(data) { return request('POST', '/users', { body: data }) },
  updateUser(id, data) { return request('PUT', `/users/${id}`, { body: data }) },
  deleteUser(id) { return request('DELETE', `/users/${id}`) },
  resetUserMfa(id) { return request('POST', `/users/${id}/reset-mfa`) },

  // MFA (v4.0)
  mfaStatus() { return request('GET', '/auth/mfa/status') },
  setupMfa() { return request('POST', '/auth/mfa/setup') },
  enableMfa(code) { return request('POST', '/auth/mfa/enable', { body: { code } }) },
  disableMfa(password) { return request('POST', '/auth/mfa/disable', { body: { password } }) },
  changePassword(oldPassword, newPassword) {
    return request('POST', '/auth/password', { body: { old_password: oldPassword, new_password: newPassword } })
  },

  // WebAuthn passkeys (v4.0)
  listPasskeys() { return request('GET', '/auth/webauthn/credentials') },
  passkeyRegisterOptions() { return request('POST', '/auth/webauthn/register/options') },
  verifyPasskeyRegistration(credential, name) {
    return request('POST', '/auth/webauthn/register/verify', { body: { credential, name } })
  },
  deletePasskey(credentialId) { return request('DELETE', `/auth/webauthn/credentials/${encodeURIComponent(credentialId)}`) },
  passkeyLoginOptions(username) {
    return request('POST', '/auth/webauthn/login/options', { body: { username }, noAuthRedirect: true })
  },
  verifyPasskeyLogin(username, credential) {
    return request('POST', '/auth/webauthn/login/verify', { body: { username, credential }, noAuthRedirect: true })
  },

  // File versions (v4.0)
  listFileVersions(path) { return request('GET', '/files/versions', { params: { path } }) },
  restoreFileVersion(id, path) { return request('POST', `/files/versions/${id}/restore`, { body: { path } }) },
  deleteFileVersion(id) { return request('DELETE', `/files/versions/${id}`) },
  fileVersionDownloadUrl(id) {
    const t = token()
    return `${BASE}/files/versions/${id}/download${t ? '?token=' + encodeURIComponent(t) : ''}`
  },

  // Backup (v4.0)
  backupStatus() { return request('GET', '/backup/status') },
  runBackup() { return request('POST', '/backup/run') },
  restoreBackup(file, password = '') { return request('POST', '/backup/restore', { body: { file, password } }) },

  // Plugins (v4.0)
  listPlugins() { return request('GET', '/plugins') },
  enablePlugin(id) { return request('POST', `/plugins/${encodeURIComponent(id)}/enable`) },
  disablePlugin(id) { return request('POST', `/plugins/${encodeURIComponent(id)}/disable`) },
  reloadPlugin(id) { return request('POST', `/plugins/${encodeURIComponent(id)}/reload`) },

  // Shares (v4.0)
  listShares() { return request('GET', '/shares') },
  createShare(data) { return request('POST', '/shares', { body: data }) },
  revokeShare(id) { return request('DELETE', `/shares/${id}`) },

  // Files
  listFiles(path = '/') { return request('GET', '/files', { params: { path } }) },
  uploadFile(file, path = '/', overwrite = false) {
    const t = token()
    const form = new FormData()
    form.append('file', file)
    form.append('path', path)
    form.append('overwrite', overwrite ? 'True' : 'False')
    return fetch(`${BASE}/files/upload`, {
      method: 'POST',
      headers: t ? { Authorization: `Bearer ${t}` } : {},
      body: form,
    }).then(r => r.json())
  },
  uploadFileWithProgress(file, path = '/', onProgress, overwrite = false, filename = null) {
    return new Promise((resolve, reject) => {
      const t = token()
      const form = new FormData()
      form.append('file', file, filename || file.name)
      form.append('path', path)
      form.append('overwrite', overwrite ? 'True' : 'False')
      const xhr = new XMLHttpRequest()
      xhr.open('POST', `${BASE}/files/upload`)
      if (t) xhr.setRequestHeader('Authorization', `Bearer ${t}`)
      xhr.setRequestHeader('Accept-Language', getLocale() === 'en' ? 'en' : 'zh-CN')
      xhr.upload.onprogress = e => {
        if (e.lengthComputable && onProgress) onProgress(Math.round((e.loaded / e.total) * 100))
      }
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            resolve(JSON.parse(xhr.responseText))
          } catch(e) {
            reject(new Error(_t('msg.responseFormatError')))
          }
        }
        else reject(new Error(_t('msg.uploadFailedStatus', { status: xhr.status })))
      }
      xhr.onerror = () => reject(new Error(_t('msg.networkError')))
      xhr.send(form)
    })
  },
  downloadUrl(path) {
    const t = token()
    return `${BASE}/files/download?path=${encodeURIComponent(path)}`
  },
  previewUrl(path) {
    const t = token()
    return `${BASE}/files/preview?path=${encodeURIComponent(path)}`
  },
  downloadFile(path) {
    // 直接交给浏览器下载，避免把大文件先读成 Blob（大 GIF/视频会内存翻倍）。
    const url = this.withToken(`${BASE}/files/download?path=${encodeURIComponent(path)}`)
    const a = document.createElement('a')
    a.href = url
    a.download = path.split('/').pop() || 'download'
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
  },
  withToken(path) {
    if (!path) return path
    const t = token()
    if (!t) return path
    return path + (path.includes('?') ? '&' : '?') + `token=${encodeURIComponent(t)}`
  },
  mediaUrl(path) {
    return this.withToken(`${BASE}/files/media?path=${encodeURIComponent(path)}`)
  },
  mediaInfo(path) { return request('GET', '/files/media/info', { params: { path } }) },
  ffmpegStatus(path = null) {
    return request('GET', '/files/media/ffmpeg', { params: path ? { path } : {} })
  },
  installFFmpeg() { return request('POST', '/files/media/ffmpeg/install') },
  startMediaHls(path) { return request('POST', '/files/media/hls', { body: { path } }) },
  mediaHlsStatus(path) { return request('GET', '/files/media/hls/status', { params: { path } }) },
  readText(path) { return request('GET', '/files/text', { params: { path } }) },
  saveText(path, content, encoding = 'utf-8', expectedMtime = null) {
    return request('PUT', '/files/text', { body: { path, content, encoding, expected_mtime: expectedMtime } })
  },
  archiveList(path, password = '') { return request('POST', '/files/archive/list', { body: { path, password } }) },
  archivePreview(path, entry, password = '') { return request('POST', '/files/archive/preview', { body: { path, entry, password } }) },
  archiveExtract(path, entry, targetDir = '', password = '', overwrite = false) {
    return request('POST', '/files/archive/extract', { body: { path, entry, target_dir: targetDir, password, overwrite } })
  },
  readCard(path) { return request('GET', '/files/card', { params: { path } }) },
  saveCard(path, kind, data, uid = '') { return request('PUT', '/files/card', { body: { path, kind, data, uid } }) },
  async previewFile(path) {
    const t = token()
    const url = `${BASE}/files/preview?path=${encodeURIComponent(path)}`
    const headers = t ? { Authorization: `Bearer ${t}` } : {}
    const res = await fetch(url, { headers })
    if (!res.ok) throw new Error(_t('msg.previewRequestFailed'))
    const blob = await res.blob()
    return URL.createObjectURL(blob)
  },
  renameFile(path, newName) {
    return request('PUT', '/files/rename', { params: qs({ path, new_name: newName }) })
  },
  deleteFile(path) { return request('DELETE', '/files', { params: { path } }) },
  mkdir(path) { return request('POST', '/files/mkdir', { params: { path } }) },

  // Mounts
  listMounts() { return request('GET', '/files/mounts') },
  addMount(name, path, quotaMb = null) { return request('POST', '/files/mounts', { body: { name, path, quota_mb: quotaMb } }) },
  updateMount(name, newName, newPath, quotaMb = null) { return request('PUT', `/files/mounts/${encodeURIComponent(name)}`, { body: { name: newName, path: newPath, quota_mb: quotaMb } }) },
  deleteMount(name) { return request('DELETE', `/files/mounts/${encodeURIComponent(name)}`) },

  // Settings
  listSettings() { return request('GET', '/settings') },
  getSetting(key) { return request('GET', `/settings/${key}`) },
  updateSetting(key, value) { return request('PUT', `/settings/${key}`, { body: { value } }) },

  // Server
  serverConfig() { return request('GET', '/server/config') },
  stats() { return request('GET', '/stats') },
  authLogs(limit = 100, protocol = '') {
    return request('GET', '/auth/logs', { params: qs({ limit, protocol }) })
  },
  systemLogs() { return request('GET', '/logs') },
  health() { return request('GET', '/health') },
  async downloadAppleConfig(host) {
    const t = token()
    const url = `${BASE}/apple/config?host=${encodeURIComponent(host)}`
    const headers = t ? { Authorization: `Bearer ${t}` } : {}
    const res = await fetch(url, { headers })
    if (!res.ok) throw new Error(_t('msg.downloadFailed'))
    const blob = await res.blob()
    const dlUrl = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = dlUrl; a.download = 'personaldav.mobileconfig'; a.click()
    URL.revokeObjectURL(dlUrl)
  },
  async appleConfigQr(host) {
    const t = token()
    const url = `${BASE}/apple/qr?host=${encodeURIComponent(host)}`
    const headers = t ? { Authorization: `Bearer ${t}` } : {}
    const res = await fetch(url, { headers })
    if (!res.ok) throw new Error(_t('msg.qrGenerateFailed'))
    return URL.createObjectURL(await res.blob())
  },
  get(path) { return request('GET', path) },
  post(path, body) { return request('POST', path, { body }) },
  put(path, body) { return request('PUT', path, { body }) },
  delete(path) { return request('DELETE', path) },
}
