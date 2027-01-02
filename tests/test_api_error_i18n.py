"""HTTP API 错误消息英文翻译检查。"""

import ast
import re
from pathlib import Path

from services.api_error_i18n import translate_api_detail

_CJK = re.compile("[\u4e00-\u9fff]")


def test_all_chinese_http_exception_details_have_translation():
    root = Path(__file__).resolve().parents[1]
    found = set()
    for folder in ("personaldavd", "services"):
        for path in (root / folder).rglob("*.py"):
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
                if name != "HTTPException":
                    continue
                candidates = []
                if len(node.args) >= 2:
                    candidates.append(node.args[1])
                candidates.extend(kw.value for kw in node.keywords if kw.arg == "detail")
                for value in candidates:
                    if isinstance(value, ast.Constant) and isinstance(value.value, str) and _CJK.search(value.value):
                        found.add(value.value)
    missing = sorted(s for s in found if translate_api_detail(s, "en") == s)
    assert not missing, missing


def test_exact_chinese_error_translated_for_english():
    assert translate_api_detail("联系人不存在", "en-US") == "Contact not found"
    assert translate_api_detail("压缩文件需要密码，或密码错误", "en") == "Archive password required or wrong"


def test_pattern_error_translated():
    assert translate_api_detail("解析联系人失败 (UID=abc)", "en-US") == "Failed to parse contact (UID=abc)"
    assert translate_api_detail("内容包含 ascii 无法表示的字符，未保存", "en") == "Content has characters not representable in ascii; not saved"


def test_non_english_and_unknown_kept():
    assert translate_api_detail("联系人不存在", "zh-CN") == "联系人不存在"
    assert translate_api_detail("一些未知错误", "en") == "一些未知错误"
    assert translate_api_detail({"a": 1}, "en") == {"a": 1}
