import unittest

from utils.pinyin_helper import name_to_phonetic


class TestPinyinHelper(unittest.TestCase):
    def test_single_surname(self):
        self.assertEqual(name_to_phonetic("张三"), ("san", "zhang"))
        self.assertEqual(name_to_phonetic("李小龙"), ("xiaolong", "li"))

    def test_compound_surname(self):
        self.assertEqual(name_to_phonetic("欧阳娜娜"), ("nana", "ouyang"))
        self.assertEqual(name_to_phonetic("司马光"), ("guang", "sima"))

    def test_spaces_and_western_names(self):
        self.assertEqual(name_to_phonetic("张 三"), ("san", "zhang"))
        self.assertEqual(name_to_phonetic("John Smith"), ("John", "Smith"))
        self.assertEqual(name_to_phonetic("Smith, John"), ("John", "Smith"))

    def test_empty_name(self):
        self.assertEqual(name_to_phonetic(""), ("", ""))


if __name__ == "__main__":
    unittest.main()
