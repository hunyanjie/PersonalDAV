from ui.i18n import tr
import tkinter as tk
from tkinter import ttk
from ui.widgets.right_click_menu import RightClickMenu

class TextImportDialog(tk.Toplevel):
    """文本粘贴导入对话框"""
    def __init__(self, parent, title):
        super().__init__(parent)
        self.title(title)
        # self.geometry("600x500")
        self.transient(parent)
        self.grab_set()

        self.create_widgets()
        from utils.window_utils import center_window
        center_window(self, parent)

    def create_widgets(self):
        f = ttk.Frame(self); f.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        ttk.Label(f, text=tr('textImport.label'), foreground="blue").pack(anchor="w", pady=5)

        self.text_area = tk.Text(f, undo=True, wrap=tk.NONE)
        self.text_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        RightClickMenu(self.text_area, "text")

        sb_y = ttk.Scrollbar(f, orient=tk.VERTICAL, command=self.text_area.yview)
        sb_y.pack(side=tk.RIGHT, fill=tk.Y)
        self.text_area.config(yscrollcommand=sb_y.set)

        sb_x = ttk.Scrollbar(self, orient=tk.HORIZONTAL, command=self.text_area.xview)
        self.text_area.config(xscrollcommand=sb_x.set)

        btn_f = ttk.Frame(self); btn_f.pack(fill=tk.X, padx=10, pady=10)
        ttk.Button(btn_f, text=tr('textImport.preview'), command=self.ok).pack(side=tk.RIGHT, padx=5)
        ttk.Button(btn_f, text=tr('textImport.cancel'), command=self.destroy).pack(side=tk.RIGHT, padx=5)
        ttk.Button(btn_f, text=tr('textImport.clear'), command=lambda: self.text_area.delete("1.0", tk.END)).pack(side=tk.LEFT)

        self.result = None

    def ok(self):
        self.result = self.text_area.get("1.0", "end-1c").strip()
        self.destroy()

def show_raw_dialog(parent, title, raw_data):
    """显示原始数据对话框"""
    win = tk.Toplevel(parent)
    win.title(tr('textImport.rawTitle', title=title))
    sb_v = ttk.Scrollbar(win, orient=tk.VERTICAL)
    txt = tk.Text(win, wrap=tk.CHAR, yscrollcommand=sb_v.set)
    RightClickMenu(txt, "text", actions=["copy", None, "select_all"])
    sb_v.config(command=txt.yview)
    sb_v.pack(side=tk.RIGHT, fill=tk.Y)
    txt.pack(fill=tk.BOTH, expand=True)
    txt.insert(tk.END, raw_data)
    txt.config(state=tk.DISABLED)
    from utils.window_utils import center_window; center_window(win, parent)


