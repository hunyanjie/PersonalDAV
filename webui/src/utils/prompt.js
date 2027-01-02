import { reactive } from 'vue'
import { t, translateText } from '../i18n.js'

const state = reactive({ visible: false, title: '', message: '', initialValue: '', confirmText: '', cancelText: '' })
let _resolve = null

export function showPrompt({ title, message, initialValue, confirmText, cancelText } = {}) {
  state.visible = true
  state.title = translateText(title || t('common.input', {}))
  state.message = translateText(message || '')
  state.initialValue = initialValue || ''
  state.confirmText = translateText(confirmText || t('common.ok'))
  state.cancelText = translateText(cancelText || t('common.cancel'))
  return new Promise(resolve => { _resolve = resolve })
}

export function resolvePrompt(result) {
  if (_resolve) _resolve(result)
  _resolve = null
  state.visible = false
}

export function usePrompt() {
  return { state, showPrompt, resolvePrompt }
}
