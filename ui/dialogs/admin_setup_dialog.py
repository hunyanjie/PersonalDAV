"""首次启动 / 升级后引导创建管理员账户的对话框。"""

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
        self.title("创建管理员账户")
        self.transient(parent)
        self.resizable(False, False)
        self.grab_set()
        center_window(self, parent)

        f = ttk.Frame(self, padding=20)
        f.pack(fill=tk.BOTH, expand=True)

        ttk.Label(f, text="欢迎使用 PersonalDAV", font=("", 15, "bold")).pack(anchor="w")
        ttk.Label(
            f,
            text=("检测到尚未创建任何用户账户。\n"
                  "创建管理员账户后，即可使用用户名和密码登录网页端，\n"
                  "并通过“用户管理”为其他成员创建编辑者或查看者账户。\n\n"
                  "原有联系人和日程会自动归入该管理员，不会丢失。"),
            justify=tk.LEFT, foreground="#555555",
        ).pack(anchor="w", pady=(6, 14))

        form = ttk.Frame(f)
        form.pack(fill=tk.X)

        ttk.Label(form, text="用户名:").grid(row=0, column=0, sticky="w", pady=4)
        self.username_var = tk.StringVar(value="admin")
        ttk.Entry(form, textvariable=self.username_var, width=26).grid(
            row=0, column=1, sticky="w", padx=8, pady=4)
        ttk.Label(form, text="3-32 位小写字母、数字、_ . -", foreground="gray").grid(
            row=0, column=2, sticky="w")

        ttk.Label(form, text="显示名:").grid(row=1, column=0, sticky="w", pady=4)
        self.display_var = tk.StringVar(value="管理员")
        ttk.Entry(form, textvariable=self.display_var, width=26).grid(
            row=1, column=1, sticky="w", padx=8, pady=4)

        ttk.Label(form, text="密码:").grid(row=2, column=0, sticky="w", pady=4)
        self.password_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.password_var, width=26, show="*").grid(
            row=2, column=1, sticky="w", padx=8, pady=4)
        ttk.Label(form, text="至少 6 位", foreground="gray").grid(row=2, column=2, sticky="w")

        ttk.Label(form, text="确认密码:").grid(row=3, column=0, sticky="w", pady=4)
        self.confirm_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.confirm_var, width=26, show="*").grid(
            row=3, column=1, sticky="w", padx=8, pady=4)

        btn_f = ttk.Frame(f)
        btn_f.pack(fill=tk.X, pady=(16, 0))
        ttk.Button(btn_f, text="创建管理员账户", command=self._create).pack(side=tk.RIGHT, padx=4)
        ttk.Button(btn_f, text="以后再说", command=self._skip).pack(side=tk.RIGHT, padx=4)
        self.protocol("WM_DELETE_WINDOW", self._skip)
        self.bind("<Return>", lambda _e: self._create())
        self.bind("<Escape>", lambda _e: self._skip())

    def _create(self):
        password = self.password_var.get()
        if password != self.confirm_var.get():
            messagebox.showwarning("提示", "两次输入的密码不一致", parent=self)
            return
        try:
            user = UserService().create_first_admin(
                username=self.username_var.get().strip(),
                password=password,
                display_name=self.display_var.get().strip() or "管理员",
            )
        except ValueError as exc:
            messagebox.showerror("创建失败", str(exc), parent=self)
            return
        except Exception as exc:
            messagebox.showerror("创建失败", f"创建管理员失败：{exc}", parent=self)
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
            "创建成功",
            f"管理员账户「{user['username']}」已创建，\n现在可以使用该用户名和密码登录网页端。",
            parent=self.parent,
        )
        self.destroy()

    def _skip(self):
        try:
            SettingsService().set_setting("admin_setup_skipped", "True")
        except Exception:
            pass
        self.destroy()
