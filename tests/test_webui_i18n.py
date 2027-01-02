"""WebUI 语言文件完整性检查。"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "webui" / "src"


def _load(lang):
    return json.loads((SRC / "locales" / f"{lang}.json").read_text(encoding="utf-8"))


def test_locale_files_have_same_keys():
    zh = _load("zh")
    en = _load("en")
    assert zh.keys() == en.keys()
    assert not [k for k, v in zh.items() if "${" in v]


def test_referenced_literal_keys_exist():
    zh = _load("zh")
    en = _load("en")
    pattern = re.compile(r"(?:\$t|(?<![\w.])tr)\(\s*['\"]([^'\"]+)['\"]")
    missing = []
    for path in SRC.rglob("*"):
        if path.suffix not in (".vue", ".js"):
            continue
        if "locales" in path.parts or path.name == "i18n.js":
            continue
        text = path.read_text(encoding="utf-8")
        for key in pattern.findall(text):
            # 动态拼接前缀（如 $t('weekday.' + d)）和开发者面板故意缺失的示例 key 跳过
            if key.endswith('.') or key == 'demo.missing.key':
                continue
            if key not in zh or key not in en:
                missing.append(f"{path.relative_to(ROOT)}: {key}")
    assert not missing, "\n".join(missing)


def test_templates_have_no_raw_chinese_ui_text():
    cjk = re.compile("[\u4e00-\u9fff]")
    hits = []
    for path in SRC.rglob("*.vue"):
        text = path.read_text(encoding="utf-8")
        match = re.search(r"<template>(.*)</template>", text, re.S)
        if not match:
            continue
        tpl = re.sub(r"<!--.*?-->", "", match.group(1), flags=re.S)
        tpl = re.sub(r"\{\{.*?\}\}", "", tpl, flags=re.S)
        for m in re.finditer(r">([^<>]+)<", tpl):
            value = m.group(1).strip()
            if value and cjk.search(value):
                hits.append(f"{path.relative_to(ROOT)}: text {value[:60]}")
        for m in re.finditer(r"\b(placeholder|title|aria-label|label)=\"([^\"]*)\"", tpl):
            if cjk.search(m.group(2)):
                hits.append(f"{path.relative_to(ROOT)}: {m.group(1)} {m.group(2)[:60]}")
    assert not hits, "\n".join(hits)


def test_tr_calls_have_import():
    pattern = re.compile(r"(?<![\w$.])tr\s*\(")
    missing = []
    for path in SRC.rglob("*"):
        if path.suffix not in (".vue", ".js"):
            continue
        if "locales" in path.parts or path.name == "i18n.js":
            continue
        text = path.read_text(encoding="utf-8")
        if not pattern.search(text):
            continue
        if re.search(r"import\s*\{[^}]*\btr\b[^}]*\}\s*from\s*['\"][^'\"]*i18n", text):
            continue
        if re.search(r"(?:const|let|var|function)\s+tr\b", text):
            continue
        missing.append(str(path.relative_to(ROOT)))
    assert not missing, "\n".join(missing)


def test_i18n_fallback_chain_documented_in_module():
    source = (SRC / "i18n.js").read_text(encoding="utf-8")
    assert "localeFiles[i18nState.locale]" in source
    assert "i18nState.fallback" in source
    assert "raw" in source
    assert "toggleDevMode" in source
