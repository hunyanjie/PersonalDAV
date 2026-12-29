import { reactive } from 'vue'
import zh from './locales/zh.json'
import en from './locales/en.json'
import legacyEn from './locales/legacy-en.json'

const localeFiles = { zh, en }
const FALLBACK_MODES = ['en', 'zh', 'raw']

function readStorage(key, fallback) {
  try {
    return localStorage.getItem(key) || fallback
  } catch (e) {
    return fallback
  }
}

function writeStorage(key, value) {
  try {
    localStorage.setItem(key, value)
  } catch (e) { /* ignore */ }
}

const savedLocale = readStorage('pdav-locale', 'zh')
const savedFallback = readStorage('pdav-i18n-fallback', 'en')

export const i18nState = reactive({
  locale: savedLocale === 'en' ? 'en' : 'zh',
  devMode: readStorage('pdav-dev-mode', 'false') === 'true',
  fallback: FALLBACK_MODES.includes(savedFallback) ? savedFallback : 'en',
})

/**
 * 根据当前语言读取 key 对应的文字。
 * 查找顺序：目标语言文件 → 回退语言（开发者模式可设为 en / zh / raw）→ 原始 key。
 */
export function t(key, vars) {
  if (key === null || key === undefined || key === '') return ''
  let value = localeFiles[i18nState.locale]?.[key]
  if (value === undefined) {
    if (i18nState.fallback === 'raw') return String(key)
    const fallbackLang = i18nState.fallback === 'zh' ? 'zh' : 'en'
    value = localeFiles[fallbackLang]?.[key]
    if (value === undefined) value = key
  }
  if (vars && typeof vars === 'object') {
    value = String(value).replace(/\{(\w+)\}/g, (match, name) => (
      vars[name] === undefined ? match : String(vars[name])
    ))
  }
  return value
}

export function translateText(text) {
  if (i18nState.locale !== 'en') return text
  return legacyEn[text] || localeFiles.en[text] || text
}

export function getLocale() {
  return i18nState.locale
}

export function setLocale(locale) {
  i18nState.locale = locale === 'en' ? 'en' : 'zh'
  writeStorage('pdav-locale', i18nState.locale)
  if (typeof document !== 'undefined') {
    document.documentElement.lang = i18nState.locale === 'en' ? 'en' : 'zh-CN'
  }
}

export function setFallback(mode) {
  i18nState.fallback = FALLBACK_MODES.includes(mode) ? mode : 'en'
  writeStorage('pdav-i18n-fallback', i18nState.fallback)
}

export function setDevMode(enabled) {
  i18nState.devMode = !!enabled
  writeStorage('pdav-dev-mode', i18nState.devMode ? 'true' : 'false')
}

export function toggleDevMode() {
  setDevMode(!i18nState.devMode)
  return i18nState.devMode
}

export function applySavedLocale() {
  setLocale(i18nState.locale)
}
