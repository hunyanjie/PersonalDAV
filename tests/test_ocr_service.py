"""名片 OCR 文本字段解析测试（不依赖 OCR 引擎）。"""

import unittest

from services.ocr_service import parse_business_card

SAMPLE = """张伟
销售经理
星辰科技有限公司
电话：13800138000
邮箱：zhangwei@example.com
地址：北京市朝阳区建国路88号
"""


class TestBusinessCardParser(unittest.TestCase):
    def test_extract_common_fields(self):
        fields = parse_business_card(SAMPLE)
        self.assertEqual(fields["full_name"], "张伟")
        self.assertEqual(fields["phone"], "13800138000")
        self.assertEqual(fields["email"], "zhangwei@example.com")
        self.assertEqual(fields["org"], "星辰科技有限公司")
        self.assertIn("建国路88号", fields["address"])

    def test_name_is_not_company_or_title(self):
        fields = parse_business_card("产品总监\n示例集团\n张三\nzhangsan@example.com")
        self.assertEqual(fields["full_name"], "张三")
        self.assertEqual(fields["org"], "示例集团")

    def test_missing_fields_are_empty(self):
        fields = parse_business_card("李四")
        self.assertEqual(fields["full_name"], "李四")
        self.assertEqual(fields["phone"], "")
        self.assertEqual(fields["email"], "")


if __name__ == "__main__":
    unittest.main()
