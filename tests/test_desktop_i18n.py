"""桌面端多语言基础模块检查。"""

from types import SimpleNamespace

from ui import i18n


def test_translate_switches_language():
    i18n.set_language("zh")
    assert i18n.tr("shell.tab.contacts") == "联系人"
    i18n.set_language("en")
    assert i18n.tr("shell.tab.contacts") == "Contacts"


def test_translate_unknown_key_falls_back_to_key():
    i18n.set_language("en")
    assert i18n.tr("shell.notExistsKey") == "shell.notExistsKey"


def test_init_reads_setting_and_defaults_to_zh():
    svc = SimpleNamespace(get_setting=lambda key, default="": "en" if key == "ui_language" else default)
    assert i18n.init_desktop_i18n(svc) == "en"
    assert i18n.get_language() == "en"
    svc2 = SimpleNamespace(get_setting=lambda key, default="": default)
    assert i18n.init_desktop_i18n(svc2) == "zh"
    assert i18n.get_language() == "zh"


def test_desktop_dictionaries_have_same_keys():
    assert i18n._ZH.keys() == i18n._EN.keys()
    assert not [k for k, v in i18n._ZH.items() if not v]
