from ui.i18n import tr
import tkinter as tk
from tkinter import ttk, messagebox
from ui.widgets.enhanced_tooltip import EnhancedTooltip
from services.auth_service import AuthService
from utils.validators import validate_port, validate_ip_list, validate_password_strength


class SecuritySettingsSection:
    """安全设置 — 从 SettingsDialog 提取"""
    def __init__(self, dialog):
        self.dialog = dialog
        self._parent_frame = None

    def create_ui(self, parent):
        self._parent_frame = parent
        sub = ttk.Notebook(parent)
        sub.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)

        pw_frame = ttk.Frame(sub); sub.add(pw_frame, text=tr('sec.tab.password'))
        ip_frame = ttk.Frame(sub); sub.add(ip_frame, text=tr('sec.tab.ip'))
        rate_frame = ttk.Frame(sub); sub.add(rate_frame, text=tr('sec.tab.rate'))
        url_frame = ttk.Frame(sub); sub.add(url_frame, text=tr('sec.tab.url'))
        user_frame = ttk.Frame(sub); sub.add(user_frame, text=tr('sec.tab.users'))

        self._create_password_ui(pw_frame)
        self._create_ip_ui(ip_frame)
        self._create_rate_ui(rate_frame)
        self._create_url_auth_ui(url_frame)
        self._create_user_ui(user_frame)
        self._refresh()

    def _create_user_ui(self, parent):
        frame = ttk.LabelFrame(parent, text=tr('sec.usersFrame'))
        frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        ttk.Label(
            frame,
            text=tr('sec.usersDesc'),
            justify=tk.LEFT,
        ).pack(anchor="w", padx=10, pady=(10, 6))
        ttk.Button(frame, text=tr('sec.openUsers'), command=self._open_user_manager).pack(
            anchor="w", padx=10, pady=4)

    def _open_user_manager(self):
        from ui.dialogs.user_manager_dialog import UserManagerDialog
        UserManagerDialog(self.dialog)

    def _create_password_ui(self, parent):
        pw_f = ttk.LabelFrame(parent, text=tr('sec.pwFrame'))
        pw_f.pack(fill=tk.X, padx=5, pady=5)
        self._auth_status_label = ttk.Label(pw_f, text="", font=('', 10))
        self._auth_status_label.grid(row=0, column=0, columnspan=3, sticky="w", padx=5, pady=5)
        self._set_pw_btn = ttk.Button(pw_f, text=tr('sec.setPw'), command=self._set_password)
        self._set_pw_btn.grid(row=1, column=0, padx=5, pady=5)
        self._change_pw_btn = ttk.Button(pw_f, text=tr('sec.changePw'), command=self._change_password)
        self._change_pw_btn.grid(row=1, column=1, padx=5, pady=5)
        self._clear_pw_btn = ttk.Button(pw_f, text=tr('sec.clearPw'), command=self._clear_password)
        self._clear_pw_btn.grid(row=1, column=2, padx=5, pady=5)
        ttk.Label(pw_f, text=tr('sec.pwDesc'),
                  foreground="gray", wraplength=500).grid(row=2, column=0, columnspan=3, sticky="w", padx=5, pady=2)

        self.dialog.force_password_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(parent, text=tr('sec.forcePw'),
                        variable=self.dialog.force_password_var).pack(anchor="w", padx=10, pady=5)

    def _create_ip_ui(self, parent):
        ip_f = ttk.LabelFrame(parent, text=tr('sec.ipFrame'))
        ip_f.pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(ip_f, text=tr('sec.whitelist'),
                  foreground="gray").grid(row=0, column=0, sticky="w", padx=5, pady=(5, 0))
        self._ip_whitelist_text = tk.Text(ip_f, height=3, width=60)
        self._ip_whitelist_text.grid(row=1, column=0, padx=5, pady=2, sticky="ew")
        self._ip_wl_hint = ttk.Label(ip_f, text="", font=("", 8))
        self._ip_wl_hint.grid(row=1, column=1, sticky="w", padx=5)
        ttk.Label(ip_f, text=tr('sec.blacklist'),
                  foreground="gray").grid(row=2, column=0, sticky="w", padx=5, pady=(5, 0))
        self._ip_blacklist_text = tk.Text(ip_f, height=3, width=60)
        self._ip_blacklist_text.grid(row=3, column=0, padx=5, pady=2, sticky="ew")
        self._ip_bl_hint = ttk.Label(ip_f, text="", font=("", 8))
        self._ip_bl_hint.grid(row=3, column=1, sticky="w", padx=5)
        ttk.Label(ip_f, text=tr('sec.ipExample'),
                  foreground="gray", font=('', 8)).grid(row=4, column=0, sticky="w", padx=5, pady=(0, 5))

        def _ip_check(text_widget, hint_label, *_, name="IP"):
            val = text_widget.get("1.0", tk.END).strip()
            errors = validate_ip_list(val)
            if errors:
                hint_label.config(text=tr('sec.invalidFormat', n=len(errors)), foreground='red')
            else:
                hint_label.config(text="", foreground="")
        self._ip_whitelist_text.bind("<KeyRelease>", lambda *a: _ip_check(self._ip_whitelist_text, self._ip_wl_hint, name=tr('sec.whitelistName')))
        self._ip_blacklist_text.bind("<KeyRelease>", lambda *a: _ip_check(self._ip_blacklist_text, self._ip_bl_hint, name=tr('sec.blacklistName')))

        self.dialog._bypass_localhost_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(parent, text=tr('sec.bypassLocalhost'),
                        variable=self.dialog._bypass_localhost_var).pack(anchor="w", padx=10, pady=(5, 0))

        bypass_f = ttk.LabelFrame(parent, text=tr('sec.bypassFrame'))
        bypass_f.pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(bypass_f, text=tr('sec.bypassHint'),
                  foreground="gray").grid(row=0, column=0, sticky="w", padx=5, pady=(5, 0))
        self._ip_bypass_text = tk.Text(bypass_f, height=3, width=60)
        self._ip_bypass_text.grid(row=1, column=0, padx=5, pady=2, sticky="ew")
        self._ip_bypass_hint = ttk.Label(bypass_f, text="", font=("", 8))
        self._ip_bypass_hint.grid(row=1, column=1, sticky="w", padx=5)
        def _bypass_check(*_):
            val = self._ip_bypass_text.get("1.0", tk.END).strip()
            errors = validate_ip_list(val)
            self._ip_bypass_hint.config(text=tr('sec.invalidFormat', n=len(errors)) if errors else '', foreground='red' if errors else '')
        self._ip_bypass_text.bind("<KeyRelease>", _bypass_check)

    def _create_rate_ui(self, parent):
        rate_f = ttk.LabelFrame(parent, text=tr('sec.rateFrame'))
        rate_f.pack(fill=tk.X, padx=5, pady=5)
        self.dialog.rate_limit_enabled_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(rate_f, text=tr('sec.rateEnable'),
                        variable=self.dialog.rate_limit_enabled_var).grid(row=0, column=0, sticky="w", padx=5, pady=5)
        ttk.Label(rate_f, text=tr('sec.rateMax')).grid(row=1, column=0, sticky="w", padx=5, pady=2)
        self.dialog.rate_limit_max_var = tk.StringVar(value="60")
        ttk.Entry(rate_f, textvariable=self.dialog.rate_limit_max_var, width=10).grid(row=1, column=1, sticky="w", padx=5, pady=2)
        ttk.Label(rate_f, text=tr('sec.rateNote'),
                  foreground="gray", font=('', 8)).grid(row=2, column=0, columnspan=2, sticky="w", padx=5, pady=(0, 5))

    def _create_url_auth_ui(self, parent):
        # ── URL 鉴权 ──
        url_f = ttk.LabelFrame(parent, text=tr('sec.urlFrame'))
        url_f.pack(fill=tk.X, padx=5, pady=5)
        self.dialog.url_auth_enabled_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(url_f, text=tr('sec.urlEnable'),
                        variable=self.dialog.url_auth_enabled_var).grid(row=0, column=0, sticky="w", padx=5, pady=5)
        ttk.Label(url_f, text=tr('sec.urlExpiry')).grid(row=1, column=0, sticky="w", padx=5, pady=2)
        self.dialog.url_auth_expiry_var = tk.StringVar(value="300")
        ttk.Entry(url_f, textvariable=self.dialog.url_auth_expiry_var, width=10).grid(row=1, column=1, sticky="w", padx=5, pady=2)
        ttk.Label(url_f, text=tr('sec.urlNote1'),
                  foreground="gray", font=('', 8)).grid(row=2, column=0, columnspan=2, sticky="w", padx=5, pady=(0, 2))
        ttk.Label(url_f, text=tr('sec.urlNote2'),
                  foreground="gray", font=('', 8)).grid(row=3, column=0, columnspan=2, sticky="w", padx=5, pady=(0, 5))

        # ── Referer 鉴权 ──
        ref_f = ttk.LabelFrame(parent, text=tr('sec.refFrame'))
        ref_f.pack(fill=tk.X, padx=5, pady=5)
        self.dialog.referer_enabled_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(ref_f, text=tr('sec.refEnable'),
                        variable=self.dialog.referer_enabled_var).grid(row=0, column=0, sticky="w", padx=5, pady=5)
        ttk.Label(ref_f, text=tr('sec.refPrefix'),
                  foreground="gray").grid(row=1, column=0, sticky="w", padx=5, pady=(0, 2))
        self._referer_text = tk.Text(ref_f, height=4, width=60)
        self._referer_text.grid(row=2, column=0, padx=5, pady=2, sticky="ew")
        ttk.Label(ref_f, text=tr('sec.refExample'),
                  foreground="gray", font=('', 8)).grid(row=3, column=0, sticky="w", padx=5, pady=(0, 5))

        # ── 远程鉴权 ──
        remote_f = ttk.LabelFrame(parent, text=tr('sec.remoteFrame'))
        remote_f.pack(fill=tk.X, padx=5, pady=5)
        self.dialog.remote_auth_enabled_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(remote_f, text=tr('sec.remoteEnable'),
                        variable=self.dialog.remote_auth_enabled_var).grid(row=0, column=0, columnspan=2, sticky="w", padx=5, pady=5)
        ttk.Label(remote_f, text=tr('sec.remoteUrl')).grid(row=1, column=0, sticky="w", padx=5, pady=2)
        self.dialog.remote_auth_url_var = tk.StringVar(value="")
        ttk.Entry(remote_f, textvariable=self.dialog.remote_auth_url_var, width=50).grid(row=1, column=1, sticky="w", padx=5, pady=2)
        ttk.Label(remote_f, text=tr('sec.remoteTimeout')).grid(row=2, column=0, sticky="w", padx=5, pady=2)
        self.dialog.remote_auth_timeout_var = tk.StringVar(value="10")
        ttk.Entry(remote_f, textvariable=self.dialog.remote_auth_timeout_var, width=10).grid(row=2, column=1, sticky="w", padx=5, pady=2)
        ttk.Label(remote_f, text=tr('sec.remoteNote'),
                  foreground="gray", font=('', 8)).grid(row=3, column=0, columnspan=2, sticky="w", padx=5, pady=(0, 2))
        ttk.Label(remote_f, text=tr('sec.remoteBody'),
                  foreground="gray", font=('', 8)).grid(row=4, column=0, columnspan=2, sticky="w", padx=5, pady=(0, 5))

    def _refresh(self):
        svc = AuthService()
        enabled = svc.is_enabled()
        self._auth_status_label.config(
            text=tr('sec.pwStatusSet') if enabled else tr('sec.pwStatusUnset'),
            foreground="green" if enabled else "orange")
        
        # 如果未设置，启用设置密码，禁用更改/清除
        # 如果已设置，禁用设置密码，启用更改/清除
        self._set_pw_btn.config(state=tk.DISABLED if enabled else tk.NORMAL)
        self._change_pw_btn.config(state=tk.NORMAL if enabled else tk.DISABLED)
        self._clear_pw_btn.config(state=tk.NORMAL if enabled else tk.DISABLED)

    def _set_password(self):
        self._password_dialog(change=False)

    def _change_password(self):
        if not AuthService().is_enabled():
            messagebox.showinfo(tr('common.prompt'), tr('sec.noPw'), parent=self._parent_frame)
            return
        self._password_dialog(change=True)

    def _password_dialog(self, change=False):
        dialog = tk.Toplevel(self._parent_frame)
        dialog.title(tr('sec.changeTitle') if change else tr('sec.setTitle'))
        dialog.transient(self._parent_frame)
        dialog.grab_set()
        from utils.window_utils import center_window; center_window(dialog, self._parent_frame)
        row = 0
        old_entry = None
        if change:
            ttk.Label(dialog, text=tr('sec.currentPw')).grid(row=row, column=0, sticky="w", padx=10, pady=5)
            old_var = tk.StringVar()
            old_entry = ttk.Entry(dialog, textvariable=old_var, show="*", width=30)
            old_entry.grid(row=row, column=1, padx=5)
            row += 1
        ttk.Label(dialog, text=tr('sec.newPw')).grid(row=row, column=0, sticky="w", padx=10, pady=5)
        new_var = tk.StringVar()
        new_entry = ttk.Entry(dialog, textvariable=new_var, show="*", width=30)
        new_entry.grid(row=row, column=1, padx=5)
        row += 1
        ttk.Label(dialog, text=tr('sec.confirmPw')).grid(row=row, column=0, sticky="w", padx=10, pady=5)
        confirm_var = tk.StringVar()
        confirm_entry = ttk.Entry(dialog, textvariable=confirm_var, show="*", width=30)
        confirm_entry.grid(row=row, column=1, padx=5)
        row += 1
        hint = ttk.Label(dialog, text="", foreground="red")
        hint.grid(row=row, column=0, columnspan=2, sticky="w", padx=10, pady=(0, 5))
        row += 1

        def _pw_keyup(*_):
            pw = new_var.get()
            pw2 = confirm_var.get()
            if not pw and not pw2:
                hint.config(text="", foreground="red"); return
            if pw and pw2 and pw != pw2:
                hint.config(text=tr('sec.mismatch'), foreground='red'); return
            ok, msg = validate_password_strength(pw) if pw else (True, "")
            if ok:
                hint.config(text=('' if not pw2 else tr('sec.match')) if pw else '', foreground='green')
            else:
                hint.config(text=msg, foreground="red")
        new_entry.bind("<KeyRelease>", _pw_keyup)
        confirm_entry.bind("<KeyRelease>", _pw_keyup)

        def do_save(*_):
            if change and not AuthService().verify_password(old_var.get()):
                messagebox.showerror(tr('common.error'), tr('sec.wrongCurrent'), parent=dialog)
                return
            pw = new_var.get()
            if not pw:
                hint.config(text=tr('sec.pwEmpty'), foreground='red'); return
            ok, msg = validate_password_strength(pw)
            if not ok:
                hint.config(text=msg, foreground="red"); return
            if pw != confirm_var.get():
                hint.config(text=tr('sec.mismatch'), foreground='red'); return
            AuthService().set_password(pw)
            self._refresh()
            dialog.destroy()
            messagebox.showinfo(tr('sec.success'), tr('sec.pwUpdated'), parent=self._parent_frame)
        btn_f = ttk.Frame(dialog)
        btn_f.grid(row=row, column=0, columnspan=2, pady=15)
        ttk.Button(btn_f, text=tr('common.ok'), command=do_save).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_f, text=tr('common.cancel'), command=dialog.destroy).pack(side=tk.LEFT, padx=5)
        for w in ([old_entry, new_entry, confirm_entry] if change else [new_entry, confirm_entry]):
            if w: w.bind("<Return>", do_save)

    def _clear_password(self):
        svc = AuthService()
        if not svc.is_enabled():
            return
        dialog = tk.Toplevel(self._parent_frame)
        dialog.title(tr('sec.clearTitle'))
        dialog.transient(self._parent_frame)
        dialog.grab_set()
        from utils.window_utils import center_window; center_window(dialog, self._parent_frame)
        ttk.Label(dialog, text=tr('sec.clearPrompt')).pack(pady=(10, 5))
        pw_var = tk.StringVar()
        pw_entry = ttk.Entry(dialog, textvariable=pw_var, show="*", width=25)
        pw_entry.pack(pady=2)
        def do_clear(*_):
            if not svc.verify_password(pw_var.get()):
                messagebox.showerror(tr('common.error'), tr('sec.wrongPw'), parent=dialog)
                return
            dialog.destroy()
            svc.clear_password()
            self._refresh()
            messagebox.showinfo(tr('sec.success'), tr('sec.pwCleared'), parent=self._parent_frame)
        btn_f = ttk.Frame(dialog)
        btn_f.pack(pady=10)
        ttk.Button(btn_f, text=tr('sec.clearBtn'), command=do_clear).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_f, text=tr('common.cancel'), command=dialog.destroy).pack(side=tk.LEFT, padx=5)
        pw_entry.bind("<Return>", do_clear)
        pw_entry.focus()

    def load(self):
        s = self.dialog.db
        self.dialog._load_text_widget_lines(self._ip_whitelist_text, s.get_setting("ip_whitelist", ""))
        self.dialog._load_text_widget_lines(self._ip_blacklist_text, s.get_setting("ip_blacklist", ""))
        self.dialog._load_text_widget_lines(self._ip_bypass_text, s.get_setting("ip_bypass_auth", ""))
        self.dialog._bypass_localhost_var.set(s.get_setting("bypass_localhost", "True") == "True")
        self.dialog.force_password_var.set(s.get_setting("force_password", "True") == "True")
        self.dialog.url_auth_enabled_var.set(s.get_setting("url_auth_enabled", "False") == "True")
        self.dialog.url_auth_expiry_var.set(s.get_setting("url_auth_expiry", "300"))
        self.dialog.referer_enabled_var.set(s.get_setting("referer_enabled", "False") == "True")
        self.dialog._load_text_widget_lines(self._referer_text, s.get_setting("referer_whitelist", ""))
        self.dialog.remote_auth_enabled_var.set(s.get_setting("remote_auth_enabled", "False") == "True")
        self.dialog.remote_auth_url_var.set(s.get_setting("remote_auth_url", ""))
        self.dialog.remote_auth_timeout_var.set(s.get_setting("remote_auth_timeout", "10"))

    def reset(self):
        self.dialog._bypass_localhost_var.set(True)
        self._ip_whitelist_text.delete("1.0", tk.END)
        self._ip_blacklist_text.delete("1.0", tk.END)
        self._ip_bypass_text.delete("1.0", tk.END)
        self.dialog.url_auth_enabled_var.set(False)
        self.dialog.url_auth_expiry_var.set("300")
        self.dialog.referer_enabled_var.set(False)
        self._referer_text.delete("1.0", tk.END)
        self.dialog.remote_auth_enabled_var.set(False)
        self.dialog.remote_auth_url_var.set("")
        self.dialog.remote_auth_timeout_var.set("10")

    def save(self):
        s = self.dialog.db
        whitelist = self._ip_whitelist_text.get("1.0", tk.END).strip()
        blacklist = self._ip_blacklist_text.get("1.0", tk.END).strip()
        bypass = self._ip_bypass_text.get("1.0", tk.END).strip()
        for name, val in [(tr('sec.whitelistName'), whitelist), (tr('sec.blacklistName'), blacklist), (tr('sec.bypassName'), bypass)]:
            errors = validate_ip_list(val)
            if errors:
                lines = "\n".join(f"  {p}: {m}" for p, m in errors)
                messagebox.showerror(tr('sec.ipFormatError'), tr('sec.invalidEntries', name=name, lines=lines), parent=self._parent_frame)
                return
        s.set_setting("ip_whitelist", whitelist)
        s.set_setting("ip_blacklist", blacklist)
        s.set_setting("ip_bypass_auth", bypass)
        s.set_setting("bypass_localhost", str(self.dialog._bypass_localhost_var.get()))
        s.set_setting("force_password", str(self.dialog.force_password_var.get()))
        s.set_setting("url_auth_enabled", str(self.dialog.url_auth_enabled_var.get()))
        s.set_setting("url_auth_expiry", self.dialog.url_auth_expiry_var.get())
        s.set_setting("referer_enabled", str(self.dialog.referer_enabled_var.get()))
        s.set_setting("referer_whitelist", self._referer_text.get("1.0", tk.END).strip())
        s.set_setting("remote_auth_enabled", str(self.dialog.remote_auth_enabled_var.get()))
        s.set_setting("remote_auth_url", self.dialog.remote_auth_url_var.get())
        s.set_setting("remote_auth_timeout", self.dialog.remote_auth_timeout_var.get())
