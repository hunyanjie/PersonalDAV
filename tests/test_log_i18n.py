"""英文界面日志翻译完整性检查。"""

import ast
import re
from pathlib import Path

from utils.log_i18n import translate_log_message
from utils.log_translations import LOG_TRANSLATIONS

_CJK = re.compile("[\u4e00-\u9fff]")
_LEVELS = {"debug", "info", "warning", "error", "exception", "critical"}


def _canonical(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return re.sub(r"%[sdifr]", "{}", node.value)
    if isinstance(node, ast.JoinedStr):
        return "".join(
            v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else "{}"
            for v in node.values
        )
    return None


def test_all_chinese_logger_templates_have_english_translations():
    root = Path(__file__).resolve().parents[1]
    missing = set()
    for sub in ("main.py", "personaldavd", "services", "network", "utils",
                "database", "ui", "mcp_tools", "plugins"):
        target = root / sub
        paths = [target] if target.is_file() else list(target.rglob("*.py"))
        for path in paths:
            if path.suffix != ".py" or path.name in ("i18n.py", "log_translations.py"):
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                attr = node.func.attr
                ok = attr in _LEVELS or (attr == "log" and "plugins" in path.parts)
                if not ok or not node.args:
                    continue
                text = _canonical(node.args[0])
                if text and _CJK.search(text) and text not in LOG_TRANSLATIONS:
                    missing.add(text)
    assert not missing, sorted(missing)[:20]


def test_translations_contain_no_chinese_and_keep_placeholders():
    for zh, en in LOG_TRANSLATIONS.items():
        assert zh.count("{}") == en.count("{}"), zh
        assert not _CJK.search(en), (zh, en)
        rendered = translate_log_message(zh.replace("{}", "X"))
        assert not _CJK.search(rendered), (zh, rendered)
    for sample in (
        "[127.0.0.1] 登录失败 [ASGI] No credentials",
        "[127.0.0.1] 登录成功 [WebDAV] 用户=admin",
    ):
        out = translate_log_message(sample)
        assert not _CJK.search(out), out
