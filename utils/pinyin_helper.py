"""中文姓名转拼音，用于 vCard 拼音排序字段。"""

from __future__ import annotations

import re

_CJK_RE = re.compile(r"[\u3400-\u9fff]")
_NON_PINYIN_RE = re.compile(r"[^a-z]")

# 常见复姓，避免把「欧阳」拆成「欧 / 阳」。
_COMPOUND_SURNAMES = {
    "欧阳", "司马", "上官", "诸葛", "东方", "皇甫", "尉迟", "公孙",
    "慕容", "长孙", "宇文", "司徒", "司空", "令狐", "夏侯", "轩辕",
    "独孤", "南宫", "西门", "东郭", "呼延", "端木", "百里", "钟离",
    "万俟", "澹台", "公冶", "宗政", "濮阳", "淳于", "单于", "太叔",
    "申屠", "公羊", "公良", "漆雕", "乐正", "宰父", "谷梁", "拓跋",
    "夹谷", "段干", "南门", "归海", "羊舌", "微生", "梁丘", "左丘",
    "东门", "第五",
}

# 多音字姓氏按姓氏读音单独修正，避免「曾」被读成 ceng、「单」被读成 dan。
_SURNAME_PINYIN = {
    "曾": "zeng", "单": "shan", "解": "xie", "仇": "qiu", "区": "ou",
    "查": "zha", "朴": "piao", "乐": "yue", "覃": "qin", "盖": "ge",
    "种": "chong", "重": "chong", "祭": "zhai", "繁": "po", "员": "yun",
    "能": "nai", "阚": "kan", "都": "du", "隗": "wei", "郗": "xi",
    "秘": "bi", "洗": "xian", "折": "she", "尉": "yu",
    "万俟": "moqi", "尉迟": "yuchi", "澹台": "tantai", "单于": "chanyu",
    "乐正": "yuezheng",
}


def _pinyin(text: str) -> str:
    if not text:
        return ""
    from pypinyin import lazy_pinyin

    return _NON_PINYIN_RE.sub("", "".join(lazy_pinyin(text, errors="ignore")).lower())


def name_to_phonetic(name: str) -> tuple[str, str]:
    """返回 (名字拼音, 姓氏拼音)。

    - 中文姓名按「姓在前、名在后」处理，支持常见复姓；
    - ``Smith, John`` 按西式逗号格式处理；
    - 其他西文姓名按最后一个词作为姓氏。
    """
    raw = (name or "").strip()
    if not raw:
        return "", ""

    if "," in raw:
        last_part, first_part = raw.split(",", 1)
        return first_part.strip(), last_part.strip()

    compact = re.sub(r"\s+", "", raw)
    if _CJK_RE.search(compact):
        chinese = "".join(_CJK_RE.findall(compact))
        surname = chinese[:2] if chinese[:2] in _COMPOUND_SURNAMES else chinese[:1]
        given = chinese[len(surname):]
        last = _SURNAME_PINYIN.get(surname) or _pinyin(surname)
        return _pinyin(given), last

    parts = raw.split()
    if len(parts) == 1:
        return parts[0], ""
    return " ".join(parts[:-1]), parts[-1]
