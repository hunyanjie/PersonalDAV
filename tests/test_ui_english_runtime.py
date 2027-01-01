"""桌面端英文界面运行时巡检：创建主要窗口并检查可见静态文本无残留中文。"""
import re
import unittest

from tests.conftest import TK_ROOT as ROOT, TK_AVAILABLE

if TK_AVAILABLE:
    import tkinter as tk
    from tkinter import ttk
else:
    tk = None
    ttk = None

_CJK = re.compile("[\u4e00-\u9fff]")


def _scan_widgets(widget, out):
    """收集控件中显示出来的静态文本（不含用户表格数据行）。"""
    stack = [widget]
    while stack:
        w = stack.pop(0)
        try:
            if isinstance(w, (tk.Tk, tk.Toplevel)):
                title = w.title()
                if title and _CJK.search(title):
                    out.append(f"title: {title}")
            try:
                if "text" in w.keys():
                    text = w.cget("text")
                    if isinstance(text, str) and _CJK.search(text):
                        out.append(f"text: {text}")
            except Exception:
                pass
            if isinstance(w, ttk.Notebook):
                for i in range(w.index("end")):
                    text = w.tab(i, "text")
                    if text and _CJK.search(text):
                        out.append(f"tab: {text}")
            elif isinstance(w, ttk.Combobox):
                values = w.cget("values")
                if isinstance(values, str):
                    values = (values,)
                for value in values or ():
                    if isinstance(value, str) and _CJK.search(value):
                        out.append(f"combo: {value}")
            elif isinstance(w, tk.Listbox):
                for i in range(w.size()):
                    value = w.get(i)
                    if isinstance(value, str) and _CJK.search(value):
                        out.append(f"list: {value}")
            elif isinstance(w, ttk.Treeview):
                for col in w["columns"]:
                    text = w.heading(col).get("text", "")
                    if text and _CJK.search(text):
                        out.append(f"heading: {text}")
        except Exception:
            pass
        try:
            stack.extend(w.winfo_children())
        except Exception:
            pass


@unittest.skipUnless(TK_AVAILABLE, "tkinter not available")
class TestEnglishRuntime(unittest.TestCase):
    def test_major_dialogs_have_no_residual_chinese_in_english(self):
        from ui import i18n
        from services.settings_service import SettingsService
        i18n.set_language("en")
        original_wait = tk.Misc.wait_window
        # 避免 ContactDialog / EventDialog 构造时阻塞在模态 wait_window
        tk.Misc.wait_window = lambda *args, **kwargs: None
        dialogs = []
        try:
            from ui.dialogs.settings_dialog import SettingsDialog
            from ui.dialogs.about_dialog import AboutDialog
            from ui.dialogs.mount_dialog import MountDialog
            from ui.dialogs.text_import_dialog import TextImportDialog
            from ui.dialogs.user_manager_dialog import UserManagerDialog, UserEditDialog
            from ui.tabs.remote_tab import RemoteTab
            from ui.tabs.trash_tab import TrashTab
            from ui.dialogs.contact_dialog import ContactDialog
            from ui.dialogs.event_dialog import EventDialog
            from ui.dialogs.import_preview_dialog import ImportPreviewDialog, CompareDialog
            from ui.dialogs.admin_setup_dialog import AdminSetupDialog
            from ui.dialogs.setup_wizard import SetupWizard
            from ui.dialogs.detailed_reminder_editor import DetailedReminderEditor
            from ui.dialogs.webdav_import_dialog import WebDAVImportDialog
            from services.user_service import UserService

            settings = SettingsService()
            dialogs.append(SettingsDialog(ROOT, settings, lambda s: None))
            dialogs.append(AboutDialog(ROOT))
            dialogs.append(MountDialog(ROOT))
            dialogs.append(TextImportDialog(ROOT, "Import"))
            dialogs.append(UserManagerDialog(ROOT))
            dialogs.append(UserEditDialog(ROOT, UserService(), None))
            dialogs.append(AdminSetupDialog(ROOT))
            dialogs.append(SetupWizard(ROOT))
            dialogs.append(DetailedReminderEditor(ROOT))
            dialogs.append(WebDAVImportDialog(ROOT, "WebDAV Import", lambda *a: None))
            dialogs.append(RemoteTab(ROOT, settings))
            dialogs.append(TrashTab(ROOT))
            dialogs.append(ContactDialog(ROOT, initial={"name": "Test"}))
            dialogs.append(EventDialog(ROOT, initial={"summary": "Test"}, db=settings))
            items = [{
                "uid": "urn:uuid:1", "title": "Test",
                "raw": "BEGIN:VCARD\nUID:1\nFN:Test\nEND:VCARD",
                "is_new": True, "has_dup": False,
            }]
            dialogs.append(ImportPreviewDialog(ROOT, "contacts", lambda sel: None, items=items))
            dialogs.append(CompareDialog(ROOT, [
                {"uid": "u1", "title": "a", "raw": "BEGIN:VCARD\nUID:u1\nFN:a\nEND:VCARD"},
                {"uid": "u2", "title": "b", "raw": "BEGIN:VCARD\nUID:u2\nFN:b\nEND:VCARD"},
            ]))
            ROOT.update()

            leftover = []
            for dialog in dialogs:
                _scan_widgets(dialog, leftover)
            self.assertEqual(leftover, [])
        finally:
            tk.Misc.wait_window = original_wait
            for dialog in dialogs:
                try:
                    dialog.destroy()
                except Exception:
                    pass
            i18n.set_language("zh")
