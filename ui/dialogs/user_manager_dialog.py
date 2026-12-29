import tkinter as tk
from tkinter import ttk, messagebox

from services.user_service import UserService
from ui.dialogs.confirm_dialog import ConfirmDialog
from utils.window_utils import center_window

ROLE_LABELS = {"admin": "管理员", "editor": "编辑者", "viewer": "查看者"}
ROLE_CODES = {v: k for k, v in ROLE_LABELS.items()}


class UserEditDialog(tk.Toplevel):
    """新建 / 编辑用户对话框。"""

    def __init__(self, parent, service: UserService, user: dict | None = None):
        super().__init__(parent)
        self.parent = parent
        self.svc = service
        self.user = user
        self.saved = False
        self.title("编辑用户" if user else "新建用户")
        self.transient(parent)
        self.resizable(False, False)
        self.grab_set()
        center_window(self, parent)

        f = ttk.Frame(self, padding=16)
        f.pack(fill=tk.BOTH, expand=True)

        ttk.Label(f, text="用户名:").grid(row=0, column=0, sticky="w", pady=4)
        self.username_var = tk.StringVar(value=(user or {}).get("username", ""))
        username_entry = ttk.Entry(f, textvariable=self.username_var, width=28)
        username_entry.grid(row=0, column=1, sticky="w", padx=8, pady=4)
        if user:
            username_entry.config(state="disabled")
        else:
            ttk.Label(f, text="3-32 位小写字母、数字、_ . -", foreground="gray").grid(
                row=0, column=2, sticky="w")

        ttk.Label(f, text="显示名:").grid(row=1, column=0, sticky="w", pady=4)
        self.display_var = tk.StringVar(value=(user or {}).get("display_name", "") or "")
        ttk.Entry(f, textvariable=self.display_var, width=28).grid(
            row=1, column=1, sticky="w", padx=8, pady=4)

        ttk.Label(f, text="角色:").grid(row=2, column=0, sticky="w", pady=4)
        current_role = (user or {}).get("role", "viewer")
        self.role_var = tk.StringVar(value=ROLE_LABELS.get(current_role, "查看者"))
        ttk.Combobox(f, textvariable=self.role_var, values=list(ROLE_CODES.keys()),
                     state="readonly", width=12).grid(row=2, column=1, sticky="w", padx=8, pady=4)

        ttk.Label(f, text="文件配额(MB):").grid(row=3, column=0, sticky="w", pady=4)
        quota = (user or {}).get("quota_mb")
        self.quota_var = tk.StringVar(value="" if quota in (None, "") else str(quota))
        ttk.Entry(f, textvariable=self.quota_var, width=14).grid(
            row=3, column=1, sticky="w", padx=8, pady=4)
        ttk.Label(f, text="留空表示不限", foreground="gray").grid(row=3, column=2, sticky="w")

        ttk.Label(f, text="密码:").grid(row=4, column=0, sticky="w", pady=4)
        self.password_var = tk.StringVar()
        ttk.Entry(f, textvariable=self.password_var, width=28, show="*").grid(
            row=4, column=1, sticky="w", padx=8, pady=4)
        ttk.Label(f, text="编辑时留空则不改密码" if user else "至少 6 位", foreground="gray").grid(
            row=4, column=2, sticky="w")

        ttk.Label(f, text="确认密码:").grid(row=5, column=0, sticky="w", pady=4)
        self.confirm_var = tk.StringVar()
        ttk.Entry(f, textvariable=self.confirm_var, width=28, show="*").grid(
            row=5, column=1, sticky="w", padx=8, pady=4)

        self.active_var = tk.BooleanVar(value=bool((user or {}).get("is_active", True)))
        if user:
            ttk.Checkbutton(f, text="启用此用户", variable=self.active_var).grid(
                row=6, column=1, sticky="w", padx=8, pady=4)

        btn_f = ttk.Frame(f)
        btn_f.grid(row=7, column=0, columnspan=3, pady=(12, 0))
        ttk.Button(btn_f, text="保存", command=self._save).pack(side=tk.LEFT, padx=6)
        ttk.Button(btn_f, text="取消", command=self.destroy).pack(side=tk.LEFT, padx=6)
        self.bind("<Return>", lambda _e: self._save())
        self.bind("<Escape>", lambda _e: self.destroy())

    def _save(self):
        password = self.password_var.get()
        if password != self.confirm_var.get():
            messagebox.showwarning("提示", "两次输入的密码不一致", parent=self)
            return
        quota_text = self.quota_var.get().strip()
        quota = None
        if quota_text:
            try:
                quota = float(quota_text)
                if quota < 0:
                    raise ValueError
            except ValueError:
                messagebox.showwarning("提示", "文件配额必须是非负数字", parent=self)
                return
        role = ROLE_CODES.get(self.role_var.get(), "viewer")
        display_name = self.display_var.get().strip()
        try:
            if self.user:
                fields = {
                    "display_name": display_name,
                    "role": role,
                    "is_active": bool(self.active_var.get()),
                    "quota_mb": quota,
                }
                if password:
                    fields["password"] = password
                self.svc.update_user(self.user["id"], **fields)
            else:
                self.svc.create_user(
                    username=self.username_var.get().strip(),
                    password=password,
                    role=role,
                    display_name=display_name,
                    quota_mb=quota,
                )
            self.saved = True
            self.destroy()
        except ValueError as exc:
            messagebox.showerror("保存失败", str(exc), parent=self)
        except Exception as exc:
            messagebox.showerror("保存失败", f"保存用户失败：{exc}", parent=self)


class UserManagerDialog(tk.Toplevel):
    """桌面端用户管理窗口。"""

    def __init__(self, parent):
        super().__init__(parent)
        self.parent = parent
        self.svc = UserService()
        self.title("用户管理")
        self.geometry("860x480")
        self.minsize(740, 420)
        self.transient(parent)
        center_window(self, parent)
        self._build()
        self.refresh()

    def _build(self):
        top = ttk.Frame(self, padding=(12, 10))
        top.pack(fill=tk.X)
        ttk.Label(top, text="管理管理员、编辑者和查看者账户；用户数据与文件互相隔离。",
                  foreground="gray").pack(side=tk.LEFT)

        btns = ttk.Frame(self, padding=(12, 0))
        btns.pack(fill=tk.X)
        ttk.Button(btns, text="新建用户", command=self._new_user).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text="编辑", command=self._edit_user).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text="重置密码", command=self._reset_password).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text="启用 / 停用", command=self._toggle_active).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text="解除 MFA", command=self._reset_mfa).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text="删除", command=self._delete_user).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text="刷新", command=self.refresh).pack(side=tk.RIGHT, padx=3)

        wrap = ttk.Frame(self, padding=12)
        wrap.pack(fill=tk.BOTH, expand=True)
        cols = ("username", "display_name", "role", "active", "quota", "created")
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
        headings = {
            "username": ("用户名", 130), "display_name": ("显示名", 140),
            "role": ("角色", 90), "active": ("状态", 70),
            "quota": ("文件配额", 100), "created": ("创建时间", 170),
        }
        for col, (text, width) in headings.items():
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="center" if col != "username" else "w")
        scroll = ttk.Scrollbar(wrap, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<Double-1>", lambda _e: self._edit_user())
        self.tree.bind("<Button-3>", self._show_menu)
        self._menu = tk.Menu(self, tearoff=0)
        self._menu.add_command(label="编辑", command=self._edit_user)
        self._menu.add_command(label="重置密码", command=self._reset_password)
        self._menu.add_command(label="启用 / 停用", command=self._toggle_active)
        self._menu.add_command(label="解除双重验证", command=self._reset_mfa)
        self._menu.add_separator()
        self._menu.add_command(label="删除", command=self._delete_user)

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        self._users = {}
        try:
            users = self.svc.list_users()
        except Exception as exc:
            messagebox.showerror("错误", f"读取用户列表失败：{exc}", parent=self)
            return
        for u in users:
            iid = u["id"]
            self._users[iid] = u
            quota = u.get("quota_mb")
            self.tree.insert("", tk.END, iid=iid, values=(
                u["username"],
                u.get("display_name") or "-",
                ROLE_LABELS.get(u.get("role", ""), u.get("role", "")),
                "启用" if u.get("is_active") else "停用",
                f"{quota:g} MB" if quota not in (None, "") else "不限",
                u.get("created_at", "")[:19].replace("T", " "),
            ))

    def _show_menu(self, event):
        iid = self.tree.identify_row(event.y)
        if iid:
            self.tree.selection_set(iid)
            self._menu.tk_popup(event.x_root, event.y_root)
            self._menu.grab_release()

    def _selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先选择一个用户", parent=self)
            return None
        return self._users.get(sel[0])

    def _new_user(self):
        dlg = UserEditDialog(self, self.svc)
        self.wait_window(dlg)
        if dlg.saved:
            self.refresh()

    def _edit_user(self):
        user = self._selected()
        if not user:
            return
        dlg = UserEditDialog(self, self.svc, user)
        self.wait_window(dlg)
        if dlg.saved:
            self.refresh()

    def _reset_password(self):
        user = self._selected()
        if not user:
            return
        dialog = tk.Toplevel(self)
        dialog.title("重置密码")
        dialog.transient(self)
        dialog.resizable(False, False)
        dialog.grab_set()
        center_window(dialog, self)
        f = ttk.Frame(dialog, padding=16)
        f.pack(fill=tk.BOTH, expand=True)
        ttk.Label(f, text=f"为用户「{user['username']}」设置新密码").pack(anchor="w", pady=(0, 6))
        pw1 = tk.StringVar()
        pw2 = tk.StringVar()
        ttk.Label(f, text="新密码:").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(f, textvariable=pw1, show="*", width=24).grid(row=0, column=1, padx=6, pady=4)
        ttk.Label(f, text="确认密码:").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(f, textvariable=pw2, show="*", width=24).grid(row=1, column=1, padx=6, pady=4)

        def save():
            if pw1.get() != pw2.get():
                messagebox.showwarning("提示", "两次输入的密码不一致", parent=dialog)
                return
            try:
                self.svc.update_user(user["id"], password=pw1.get())
                dialog.destroy()
                messagebox.showinfo("完成", "密码已重置", parent=self)
            except Exception as exc:
                messagebox.showerror("失败", str(exc), parent=dialog)

        bf = ttk.Frame(f)
        bf.grid(row=2, column=0, columnspan=2, pady=(10, 0))
        ttk.Button(bf, text="保存", command=save).pack(side=tk.LEFT, padx=4)
        ttk.Button(bf, text="取消", command=dialog.destroy).pack(side=tk.LEFT, padx=4)

    def _toggle_active(self):
        user = self._selected()
        if not user:
            return
        target = not bool(user.get("is_active"))
        try:
            self.svc.update_user(user["id"], is_active=target)
            self.refresh()
        except Exception as exc:
            messagebox.showerror("失败", str(exc), parent=self)

    def _reset_mfa(self):
        user = self._selected()
        if not user:
            return
        if not ConfirmDialog.ask(
            self, "解除双重验证",
            f"确定解除用户「{user['username']}」的双重验证并删除其所有通行密钥吗？\n解除后该用户可只用密码登录。",
        ):
            return
        try:
            result = self.svc.reset_mfa(user["id"])
            messagebox.showinfo(
                "完成",
                f"已解除双重验证，并删除 {result.get('passkeys_deleted', 0)} 个通行密钥。",
                parent=self,
            )
        except Exception as exc:
            messagebox.showerror("失败", str(exc), parent=self)

    def _delete_user(self):
        user = self._selected()
        if not user:
            return
        if not ConfirmDialog.ask(self, "确认删除", f"确定删除用户「{user['username']}」吗？\n该用户的 API 令牌会失效。"):
            return
        try:
            self.svc.delete_user(user["id"])
            self.refresh()
        except Exception as exc:
            messagebox.showerror("删除失败", str(exc), parent=self)
