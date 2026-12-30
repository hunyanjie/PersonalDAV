from ui.i18n import tr

PRESET_KEYS = {
    "日程发生时": "preset.atEvent", "发生时": "preset.atEventShort",
    "5分钟前": "preset.5m", "15分钟前": "preset.15m", "30分钟前": "preset.30m",
    "1小时前": "preset.1h", "2小时前": "preset.2h", "1天前": "preset.1d",
    "2天前": "preset.2d", "7天前": "preset.7d",
    "1天前上午9点": "preset.allday1", "2天前上午9点": "preset.allday2",
    "3天前上午9点": "preset.allday3", "5天前上午9点": "preset.allday5",
    "7天前上午9点": "preset.allday7", "当天上午9点": "preset.allday0",
}


def preset_display(raw):
    key = PRESET_KEYS.get(raw)
    return tr(key) if key else raw


def preset_raw(display):
    for raw, key in PRESET_KEYS.items():
        if tr(key) == display:
            return raw
    return display
