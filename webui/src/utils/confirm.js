import { reactive } from 'vue'
import { t, translateText } from '../i18n.js'

const state = reactive({ visible: false, title: '', message: '', type: 'info', confirmText: '', cancelText: '', extraText: null, showCancel: true })
let _resolve = null

export function showConfirm({ title, message, type, confirmText, cancelText, extraText, showCancel = true } = {}) {
  state.visible = true
  state.title = translateText(title || t('common.confirm'))
  state.message = translateText(message || '')
  state.type = type || 'info'
  state.confirmText = translateText(confirmText || t('common.ok'))
  state.cancelText = translateText(cancelText || t('common.cancel'))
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
