import { t as tr } from '../i18n.js'

// 原始预设字符串（同时是数据库存储值）→ 翻译 key
export const PRESET_KEYS = {
  '15分钟前': 'ui.15_minutes_before',
  '1天前': 'ui.1_day_before',
  '1天前上午9点': 'ui.9_am_1_day_before',
  '1小时前': 'ui.1_hour_before',
  '2天前': 'ui.2_days_before',
  '2天前上午9点': 'ui.9_am_2_days_before',
  '2小时前': 'ui.2_hours_before',
  '30分钟前': 'ui.30_minutes_before',
  '3天前上午9点': 'ui.9_am_3_days_before',
  '5分钟前': 'ui.5_minutes_before',
  '5天前上午9点': 'ui.9_am_5_days_before',
  '7天前': 'ui.7_days_before',
  '7天前上午9点': 'ui.9_am_7_days_before',
  '当天上午9点': 'ui.9_am_on_the_day',
  '日程发生时': 'ui.when_event_starts',
}

export function presetLabel(raw) {
  const key = PRESET_KEYS[raw]
  return key ? tr(key) : raw
}

export function presetRaw(label) {
  for (const [raw, key] of Object.entries(PRESET_KEYS)) {
    if (tr(key) === label) return raw
  }
  return label
}
