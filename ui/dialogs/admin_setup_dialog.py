"""首次启动 / 升级后引导创建管理员账户的对话框。"""

from ui.i18n import tr
import tkinter as tk
from tkinter import ttk, messagebox

from services.settings_service import SettingsService
from services.user_service import UserService
from utils.window_utils import center_window


class AdminSetupDialog(tk.Toplevel):
    """创建首位管理员账户；跳过时写入 admin_setup_skipped 避免每次提示。"""

    def __init__(self, parent):
        super().__init__(parent)
        self.parent = parent
        self.created = False
        self.title(tr('admin.title'))
        self.transient(parent)
        self.resizable(False, False)
        self.grab_set()
        center_window(self, parent)

        f = ttk.Frame(self, padding=20)
        f.pack(fill=tk.BOTH, expand=True)

        ttk.Label(f, text=tr('admin.welcome'), font=("", 15, "bold")).pack(anchor="w")
        ttk.Label(
            f,
            text=tr('admin.desc'),
            justify=tk.LEFT, foreground="#555555", wraplength=520,
        ).pack(anchor="w", pady=(6, 14))

        form = ttk.Frame(f)
        form.pack(fill=tk.X)

        ttk.Label(form, text=tr('admin.username')).grid(row=0, column=0, sticky="w", pady=4)
        self.username_var = tk.StringVar(value="admin")
        ttk.Entry(form, textvariable=self.username_var, width=26).grid(
            row=0, column=1, sticky="w", padx=8, pady=4)
        ttk.Label(form, text=tr('admin.usernameHint'), foreground="gray").grid(
            row=0, column=2, sticky="w")

        ttk.Label(form, text=tr('admin.displayName')).grid(row=1, column=0, sticky="w", pady=4)
        self.display_var = tk.StringVar(value=tr('admin.admin'))
        ttk.Entry(form, textvariable=self.display_var, width=26).grid(
            row=1, column=1, sticky="w", padx=8, pady=4)

        ttk.Label(form, text=tr('admin.password')).grid(row=2, column=0, sticky="w", pady=4)
        self.password_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.password_var, width=26, show="*").grid(
            row=2, column=1, sticky="w", padx=8, pady=4)
        ttk.Label(form, text=tr('admin.passwordHint'), foreground="gray").grid(row=2, column=2, sticky="w")

        ttk.Label(form, text=tr('admin.confirmPassword')).grid(row=3, column=0, sticky="w", pady=4)
        self.confirm_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.confirm_var, width=26, show="*").grid(
            row=3, column=1, sticky="w", padx=8, pady=4)

        btn_f = ttk.Frame(f)
        btn_f.pack(fill=tk.X, pady=(16, 0))
        ttk.Button(btn_f, text=tr('admin.create'), command=self._create).pack(side=tk.RIGHT, padx=4)
        ttk.Button(btn_f, text=tr('admin.skip'), command=self._skip).pack(side=tk.RIGHT, padx=4)
        self.protocol("WM_DELETE_WINDOW", self._skip)
        self.bind("<Return>", lambda _e: self._create())
        self.bind("<Escape>", lambda _e: self._skip())

    def _create(self):
        password = self.password_var.get()
        if password != self.confirm_var.get():
            messagebox.showwarning(tr('common.prompt'), tr('admin.mismatch'), parent=self)
            return
        try:
            user = UserService().create_first_admin(
                username=self.username_var.get().strip(),
                password=password,
                display_name=self.display_var.get().strip() or tr('admin.admin'),
            )
        except ValueError as exc:
            messagebox.showerror(tr('admin.createFailed'), str(exc), parent=self)
            return
        except Exception as exc:
            messagebox.showerror(tr('admin.createFailed'), tr('admin.createAdminFailed', error=exc), parent=self)
            return
        self.created = True
        try:
            from services.user_context import set_default_user_id
            set_default_user_id(user["id"])
        except Exception:
            pass
        try:
            SettingsService().set_setting("admin_setup_skipped", "False")
        except Exception:
            pass
        messagebox.showinfo(
            tr('admin.createdTitle'),
            tr('admin.createdMsg', username=user['username']),
            parent=self.parent,
        )
        self.destroy()

    def _skip(self):
        try:
            SettingsService().set_setting("admin_setup_skipped", "True")
        except Exception:
            pass
        self.destroy()
