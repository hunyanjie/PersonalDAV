"""桌面端多语言基础模块检查。"""

import ast
import re
from pathlib import Path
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


def test_all_literal_tr_keys_exist_in_both_dictionaries():
    ui_root = Path(__file__).resolve().parents[1] / "ui"
    pattern = re.compile(r"tr\(\s*(['\"])([A-Za-z0-9_.]+)\1\s*(?:,|\))")
    missing = []
    for path in sorted(ui_root.rglob("*.py")):
        if path.name == "i18n.py":
            continue
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            for match in pattern.finditer(line):
                key = match.group(2)
                if key not in i18n._ZH or key not in i18n._EN:
                    missing.append(f"{path.relative_to(ui_root.parent)}:{line_no}:{key}")
    assert not missing, missing


def test_no_literal_tr_text_inside_strings():
    """防止 f-string 中忘记加花括号，把 tr('key') 当普通文字显示。"""
    ui_root = Path(__file__).resolve().parents[1] / "ui"
    hits = []
    for path in sorted(ui_root.rglob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and "tr('" in node.value:
                hits.append(f"{path.relative_to(ui_root.parent)}:{node.lineno}")
    assert not hits, hits


def test_dynamic_translation_keys_exist():
    from ui.dialogs import settings_dialog as sd
    missing = []
    for setting in sd.SIMPLE_SETTINGS:
        if setting.label:
            key = "setting." + setting.key
            if key not in i18n._ZH or key not in i18n._EN:
                missing.append(key)
    for key in sd.OPTION_KEYS.values():
        if key not in i18n._ZH or key not in i18n._EN:
            missing.append(key)
    assert not missing, missing
