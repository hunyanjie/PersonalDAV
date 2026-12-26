import unittest

from utils.pinyin_helper import name_to_phonetic


class TestPinyinHelper(unittest.TestCase):
    def test_single_surname(self):
        self.assertEqual(name_to_phonetic("张三"), ("san", "zhang"))
        self.assertEqual(name_to_phonetic("李小龙"), ("xiaolong", "li"))

    def test_compound_surname(self):
        self.assertEqual(name_to_phonetic("欧阳娜娜"), ("nana", "ouyang"))
        self.assertEqual(name_to_phonetic("司马光"), ("guang", "sima"))
        self.assertEqual(name_to_phonetic("万俟明"), ("ming", "moqi"))
        self.assertEqual(name_to_phonetic("尉迟恭"), ("gong", "yuchi"))

    def test_polyphonic_surnames(self):
        self.assertEqual(name_to_phonetic("曾小明"), ("xiaoming", "zeng"))
        self.assertEqual(name_to_phonetic("单田芳"), ("tianfang", "shan"))
        self.assertEqual(name_to_phonetic("解缙"), ("jin", "xie"))
        self.assertEqual(name_to_phonetic("区志强"), ("zhiqiang", "ou"))
        self.assertEqual(name_to_phonetic("查良镛"), ("liangyong", "zha"))

    def test_spaces_and_western_names(self):
        self.assertEqual(name_to_phonetic("张 三"), ("san", "zhang"))
        self.assertEqual(name_to_phonetic("John Smith"), ("John", "Smith"))
        self.assertEqual(name_to_phonetic("Smith, John"), ("John", "Smith"))

    def test_empty_name(self):
        self.assertEqual(name_to_phonetic(""), ("", ""))


if __name__ == "__main__":
    unittest.main()
