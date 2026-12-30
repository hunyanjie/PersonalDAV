import tkinter as tk
from tkinter import ttk, messagebox

from services.user_service import UserService
from ui.dialogs.confirm_dialog import ConfirmDialog
from ui.i18n import tr
from utils.window_utils import center_window

def role_labels():
    return {"admin": tr("um.roleAdmin"), "editor": tr("um.roleEditor"), "viewer": tr("um.roleViewer")}


def role_codes():
    return {v: k for k, v in role_labels().items()}


class UserEditDialog(tk.Toplevel):
    """新建 / 编辑用户对话框。"""

    def __init__(self, parent, service: UserService, user: dict | None = None):
        super().__init__(parent)
        self.parent = parent
        self.svc = service
        self.user = user
        self.saved = False
        self.title(tr('um.editUser') if user else tr('um.newUser'))
        self.transient(parent)
        self.resizable(False, False)
        self.grab_set()
        center_window(self, parent)

        f = ttk.Frame(self, padding=16)
        f.pack(fill=tk.BOTH, expand=True)

        ttk.Label(f, text=tr('um.username')).grid(row=0, column=0, sticky="w", pady=4)
        self.username_var = tk.StringVar(value=(user or {}).get("username", ""))
        username_entry = ttk.Entry(f, textvariable=self.username_var, width=28)
        username_entry.grid(row=0, column=1, sticky="w", padx=8, pady=4)
        if user:
            username_entry.config(state="disabled")
        else:
            ttk.Label(f, text=tr('um.usernameHint'), foreground="gray").grid(
                row=0, column=2, sticky="w")

        ttk.Label(f, text=tr('um.displayName')).grid(row=1, column=0, sticky="w", pady=4)
        self.display_var = tk.StringVar(value=(user or {}).get("display_name", "") or "")
        ttk.Entry(f, textvariable=self.display_var, width=28).grid(
            row=1, column=1, sticky="w", padx=8, pady=4)

        ttk.Label(f, text=tr('um.role')).grid(row=2, column=0, sticky="w", pady=4)
        current_role = (user or {}).get("role", "viewer")
        self.role_var = tk.StringVar(value=role_labels().get(current_role, tr('um.roleViewer')))
        ttk.Combobox(f, textvariable=self.role_var, values=list(role_codes().keys()),
                     state="readonly", width=12).grid(row=2, column=1, sticky="w", padx=8, pady=4)

        ttk.Label(f, text=tr('um.quota')).grid(row=3, column=0, sticky="w", pady=4)
        quota = (user or {}).get("quota_mb")
        self.quota_var = tk.StringVar(value="" if quota in (None, "") else str(quota))
        ttk.Entry(f, textvariable=self.quota_var, width=14).grid(
            row=3, column=1, sticky="w", padx=8, pady=4)
        ttk.Label(f, text=tr('um.quotaUnlimited'), foreground="gray").grid(row=3, column=2, sticky="w")

        ttk.Label(f, text=tr('um.password')).grid(row=4, column=0, sticky="w", pady=4)
        self.password_var = tk.StringVar()
        ttk.Entry(f, textvariable=self.password_var, width=28, show="*").grid(
            row=4, column=1, sticky="w", padx=8, pady=4)
        ttk.Label(f, text=tr('um.passwordKeepHint') if user else tr('um.passwordMinHint'), foreground="gray").grid(
            row=4, column=2, sticky="w")

        ttk.Label(f, text=tr('um.confirmPassword')).grid(row=5, column=0, sticky="w", pady=4)
        self.confirm_var = tk.StringVar()
        ttk.Entry(f, textvariable=self.confirm_var, width=28, show="*").grid(
            row=5, column=1, sticky="w", padx=8, pady=4)

        self.active_var = tk.BooleanVar(value=bool((user or {}).get("is_active", True)))
        if user:
            ttk.Checkbutton(f, text=tr('um.active'), variable=self.active_var).grid(
                row=6, column=1, sticky="w", padx=8, pady=4)

        btn_f = ttk.Frame(f)
        btn_f.grid(row=7, column=0, columnspan=3, pady=(12, 0))
        ttk.Button(btn_f, text=tr('rm.save'), command=self._save).pack(side=tk.LEFT, padx=6)
        ttk.Button(btn_f, text=tr('common.cancel'), command=self.destroy).pack(side=tk.LEFT, padx=6)
        self.bind("<Return>", lambda _e: self._save())
        self.bind("<Escape>", lambda _e: self.destroy())

    def _save(self):
        password = self.password_var.get()
        if password != self.confirm_var.get():
            messagebox.showwarning(tr('common.prompt'), tr('um.mismatch'), parent=self)
            return
        quota_text = self.quota_var.get().strip()
        quota = None
        if quota_text:
            try:
                quota = float(quota_text)
                if quota < 0:
                    raise ValueError
            except ValueError:
                messagebox.showwarning(tr('common.prompt'), tr('um.quotaInvalid'), parent=self)
                return
        role = role_codes().get(self.role_var.get(), 'viewer')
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
            messagebox.showerror(tr('um.saveFailed'), str(exc), parent=self)
        except Exception as exc:
            messagebox.showerror(tr('um.saveFailed'), tr('um.saveUserFailed', error=exc), parent=self)


class UserManagerDialog(tk.Toplevel):
    """桌面端用户管理窗口。"""

    def __init__(self, parent):
        super().__init__(parent)
        self.parent = parent
        self.svc = UserService()
        self.title(tr('um.manageTitle'))
        self.geometry("860x480")
        self.minsize(740, 420)
        self.transient(parent)
        center_window(self, parent)
        self._build()
        self.refresh()

    def _build(self):
        top = ttk.Frame(self, padding=(12, 10))
        top.pack(fill=tk.X)
        ttk.Label(top, text=tr('um.manageDesc'),
                  foreground="gray").pack(side=tk.LEFT)

        btns = ttk.Frame(self, padding=(12, 0))
        btns.pack(fill=tk.X)
        ttk.Button(btns, text=tr('um.newBtn'), command=self._new_user).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text=tr('common.edit'), command=self._edit_user).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text=tr('um.resetPw'), command=self._reset_password).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text=tr('um.toggleActive'), command=self._toggle_active).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text=tr('um.resetMfa'), command=self._reset_mfa).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text=tr('common.delete'), command=self._delete_user).pack(side=tk.LEFT, padx=3)
        ttk.Button(btns, text=tr('um.refresh'), command=self.refresh).pack(side=tk.RIGHT, padx=3)

        wrap = ttk.Frame(self, padding=12)
        wrap.pack(fill=tk.BOTH, expand=True)
        cols = ("username", "display_name", "role", "active", "quota", "created")
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
        headings = {
            "username": (tr('um.colUsername'), 130), "display_name": (tr('um.colDisplayName'), 140),
            "role": (tr('um.colRole'), 90), "active": (tr('um.colActive'), 70),
            "quota": (tr('um.colQuota'), 100), "created": (tr('um.colCreated'), 170),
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
        self._menu.add_command(label=tr('common.edit'), command=self._edit_user)
        self._menu.add_command(label=tr('um.resetPw'), command=self._reset_password)
        self._menu.add_command(label=tr('um.toggleActive'), command=self._toggle_active)
        self._menu.add_command(label=tr('um.mfaFull'), command=self._reset_mfa)
        self._menu.add_separator()
        self._menu.add_command(label=tr('common.delete'), command=self._delete_user)

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        self._users = {}
        try:
            users = self.svc.list_users()
        except Exception as exc:
            messagebox.showerror(tr('common.error'), tr('um.readFailed', error=exc), parent=self)
            return
        for u in users:
            iid = u["id"]
            self._users[iid] = u
            quota = u.get("quota_mb")
            self.tree.insert("", tk.END, iid=iid, values=(
                u["username"],
                u.get("display_name") or "-",
                role_labels().get(u.get('role', ''), u.get('role', '')),
                tr('um.activeYes') if u.get('is_active') else tr('um.activeNo'),
                (f'{quota:g} MB' if quota not in (None, '') else tr('um.unlimited')),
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
            messagebox.showinfo(tr('common.prompt'), tr('um.selectUser'), parent=self)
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
        dialog.title(tr('um.resetPwTitle'))
        dialog.transient(self)
        dialog.resizable(False, False)
        dialog.grab_set()
        center_window(dialog, self)
        f = ttk.Frame(dialog, padding=16)
        f.pack(fill=tk.BOTH, expand=True)
        ttk.Label(f, text=tr('um.resetPwPrompt', username=user['username'])).pack(anchor="w", pady=(0, 6))
        pw1 = tk.StringVar()
        pw2 = tk.StringVar()
        ttk.Label(f, text=tr('um.newPassword')).grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(f, textvariable=pw1, show="*", width=24).grid(row=0, column=1, padx=6, pady=4)
        ttk.Label(f, text=tr('um.confirmPassword')).grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(f, textvariable=pw2, show="*", width=24).grid(row=1, column=1, padx=6, pady=4)

        def save():
            if pw1.get() != pw2.get():
                messagebox.showwarning(tr('common.prompt'), tr('um.mismatch'), parent=dialog)
                return
            try:
                self.svc.update_user(user["id"], password=pw1.get())
                dialog.destroy()
                messagebox.showinfo(tr('files.done'), tr('um.pwReset'), parent=self)
            except Exception as exc:
                messagebox.showerror(tr('um.failed'), str(exc), parent=dialog)

        bf = ttk.Frame(f)
        bf.grid(row=2, column=0, columnspan=2, pady=(10, 0))
        ttk.Button(bf, text=tr('rm.save'), command=save).pack(side=tk.LEFT, padx=4)
        ttk.Button(bf, text=tr('common.cancel'), command=dialog.destroy).pack(side=tk.LEFT, padx=4)

    def _toggle_active(self):
        user = self._selected()
        if not user:
            return
        target = not bool(user.get("is_active"))
        try:
            self.svc.update_user(user["id"], is_active=target)
            self.refresh()
        except Exception as exc:
            messagebox.showerror(tr('um.failed'), str(exc), parent=self)

    def _reset_mfa(self):
        user = self._selected()
        if not user:
            return
        if not ConfirmDialog.ask(
            self, tr('um.mfaConfirmTitle'),
            tr('um.mfaConfirmMsg', username=user['username']),
        ):
            return
        try:
            result = self.svc.reset_mfa(user["id"])
            messagebox.showinfo(
                tr('files.done'),
                tr('um.mfaDoneMsg', n=result.get('passkeys_deleted', 0)),
                parent=self,
            )
        except Exception as exc:
            messagebox.showerror(tr('um.failed'), str(exc), parent=self)

    def _delete_user(self):
        user = self._selected()
        if not user:
            return
        if not ConfirmDialog.ask(self, tr('um.deleteConfirmTitle'), tr('um.deleteConfirmMsg', username=user['username'])):
            return
        try:
            self.svc.delete_user(user["id"])
            self.refresh()
        except Exception as exc:
            messagebox.showerror(tr('um.deleteFailed'), str(exc), parent=self)
