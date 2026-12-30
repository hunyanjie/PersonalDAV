from ui.i18n import tr
import tkinter as tk
from tkinter import ttk, messagebox, filedialog


class MountDialog(tk.Toplevel):
    def __init__(self, parent, initial_name="", initial_path="", initial_quota=None):
        super().__init__(parent)
        self.title(tr('mount.title'))
        self.transient(parent)
        self.grab_set()
        self.resizable(False, False)
        self.result = None

        ttk.Label(self, text=tr('mount.name')).grid(row=0, column=0, sticky="w", padx=10, pady=(10, 2))
        self.name_var = tk.StringVar(value=initial_name)
        ttk.Entry(self, textvariable=self.name_var, width=40).grid(row=0, column=1, padx=10, pady=(10, 2))

        ttk.Label(self, text=tr('mount.path')).grid(row=1, column=0, sticky="w", padx=10, pady=2)
        self.path_var = tk.StringVar(value=initial_path)
        ttk.Entry(self, textvariable=self.path_var, width=40).grid(row=1, column=1, padx=10, pady=2)
        ttk.Button(self, text=tr('mount.browse'), command=lambda: self.path_var.set(filedialog.askdirectory(parent=self))).grid(row=1, column=2, padx=5, pady=2)

        ttk.Label(self, text=tr('mount.quota')).grid(row=2, column=0, sticky="w", padx=10, pady=2)
        self.quota_var = tk.StringVar(value="" if initial_quota in (None, "") else str(initial_quota))
        ttk.Entry(self, textvariable=self.quota_var, width=40).grid(row=2, column=1, columnspan=2, sticky="w", padx=10, pady=2)
        ttk.Label(self, text=tr('mount.quotaHint'),
                  foreground="gray", wraplength=460, justify="left").grid(row=3, column=0, columnspan=3, sticky="w", padx=10)

        btn_f = ttk.Frame(self)
        btn_f.grid(row=4, column=0, columnspan=3, pady=10)
        ttk.Button(btn_f, text=tr('common.ok'), command=self.confirm).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_f, text=tr('common.cancel'), command=self.destroy).pack(side=tk.LEFT, padx=5)

        from utils.window_utils import center_window
        center_window(self, parent)

    def confirm(self):
        name = self.name_var.get().strip()
        path = self.path_var.get().strip()
        if not name or not path:
            messagebox.showwarning(tr('common.prompt'), tr('mount.fillRequired'), parent=self)
            return
        quota_text = self.quota_var.get().strip()
        quota = None
        if quota_text:
            try:
                quota = float(quota_text)
            except ValueError:
                messagebox.showwarning(tr('common.prompt'), tr('mount.quotaNumber'), parent=self)
                return
            if quota <= 0:
                messagebox.showwarning(tr('common.prompt'), tr('mount.quotaPositive'), parent=self)
                return
        self.result = {"name": name, "path": path, "quota_mb": quota}
        self.destroy()
