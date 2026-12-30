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


def test_i18n_fallback_chain_documented_in_module():
    source = (SRC / "i18n.js").read_text(encoding="utf-8")
    assert "localeFiles[i18nState.locale]" in source
    assert "i18nState.fallback" in source
    assert "raw" in source
    assert "toggleDevMode" in source
