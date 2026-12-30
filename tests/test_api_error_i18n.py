"""HTTP API 错误消息英文翻译检查。"""

from services.api_error_i18n import translate_api_detail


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
