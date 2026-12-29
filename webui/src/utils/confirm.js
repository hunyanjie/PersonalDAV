import { reactive } from 'vue'
import { translateText } from '../i18n.js'

const state = reactive({ visible: false, title: '', message: '', type: 'info', confirmText: '确定', cancelText: '取消', extraText: null, showCancel: true })
let _resolve = null

export function showConfirm({ title, message, type, confirmText, cancelText, extraText, showCancel = true } = {}) {
  state.visible = true
  state.title = translateText(title || '确认')
  state.message = translateText(message || '')
  state.type = type || 'info'
  state.confirmText = translateText(confirmText || '确定')
  state.cancelText = translateText(cancelText || '取消')
  state.extraText = extraText ? translateText(extraText) : null
  state.showCancel = showCancel
  return new Promise(resolve => { _resolve = resolve })
}

export function resolveConfirm(result) {
  if (_resolve) _resolve(result)
  _resolve = null
  state.visible = false
}

export function useConfirm() {
  return { state, showConfirm, resolveConfirm }
}
