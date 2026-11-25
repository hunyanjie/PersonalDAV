"""联系人对话框：新建/OCR 预填与“原始数据”行为。"""
import unittest
from unittest.mock import patch

from tests.conftest import TK_ROOT as ROOT, TK_AVAILABLE

if TK_AVAILABLE:
    import tkinter as tk
else:
    tk = None


@unittest.skipUnless(TK_AVAILABLE, "tkinter not available")
class TestContactDialogRaw(unittest.TestCase):
    def _make(self, **initial):
        from ui.dialogs.contact_dialog import ContactDialog
        with patch.object(tk.Toplevel, "wait_window", lambda self, window: None):
            return ContactDialog(ROOT, initial=initial)

    def test_new_contact_builds_raw_vcard_without_saving(self):
        dlg = self._make(name="测试用户", phone="13800138000", org="测试公司",
                         address="测试地址", note="备注")
        try:
            content = dlg._serialize_vcard(dlg._build_vcard())
            dlg.show_raw()
            raw_windows = [w for w in dlg.winfo_children() if isinstance(w, tk.Toplevel)]
            self.assertEqual(len(raw_windows), 1)
            raw_windows[0].destroy()
        finally:
            dlg.destroy()
        self.assertIn("FN:测试用户", content)
        self.assertIn("13800138000", content)
        self.assertIn("测试公司", content)
        self.assertEqual(dlg.result, None)

    def test_fill_phonetic_from_chinese_name(self):
        dlg = self._make(name="张三")
        try:
            with patch("ui.dialogs.contact_dialog.Toast"):
                dlg.fill_phonetic_from_name()
            self.assertEqual(dlg.first_phonetic_entry.get(), "san")
            self.assertEqual(dlg.last_phonetic_entry.get(), "zhang")
        finally:
            dlg.destroy()

    def test_new_contact_prefills_ocr_fields(self):
        dlg = self._make(name="张三", phone="13900139000", org="星辰科技",
                         address="北京市朝阳区", note="销售经理")
        try:
            self.assertEqual(dlg.name_entry.get(), "张三")
            self.assertEqual(dlg.phone_entry.get(), "13900139000")
            self.assertEqual(dlg.org_entry.get(), "星辰科技")
            self.assertIn("北京市朝阳区", dlg.adr_text.get("1.0", "end-1c"))
            self.assertIn("销售经理", dlg.note_text.get("1.0", "end-1c"))
        finally:
            dlg.destroy()


if __name__ == "__main__":
    unittest.main()
