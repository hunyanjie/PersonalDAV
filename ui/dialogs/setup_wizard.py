from ui.i18n import tr
import tkinter as tk
from tkinter import ttk, messagebox
from services.auth_service import AuthService
from services.settings_service import SettingsService
from config import SOFTWARE_NAME, SOFTWARE_VERSION
from utils.validators import validate_port, validate_password_strength


class SetupWizard(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.parent = parent
        self.title(tr('wizard.title', name=SOFTWARE_NAME))
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.settings_svc = SettingsService()
        self._step = 0
        self._result = None

        self._build()
        self._show_step(0)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        from utils.window_utils import center_window; center_window(self, parent)

    def _build(self):
        self.step_frame = ttk.Frame(self, padding=20)
        self.step_frame.pack(fill=tk.BOTH, expand=True)

        self.btn_frame = ttk.Frame(self, padding=(20, 0, 20, 10))
        self.btn_frame.pack(fill=tk.X)

        self.prev_btn = ttk.Button(self.btn_frame, text=tr('wizard.prev'), command=self._prev_step)
        self.prev_btn.pack(side=tk.LEFT)

        self.next_btn = ttk.Button(self.btn_frame, text=tr('wizard.next'), command=self._next_step)
        self.next_btn.pack(side=tk.RIGHT)

        self.finish_btn = ttk.Button(self.btn_frame, text=tr('wizard.finish'), command=self._finish)
        self.skip_btn = ttk.Button(self.btn_frame, text=tr('wizard.skip'), command=self._on_close)

    def _clear(self):
        for w in self.step_frame.winfo_children():
            w.destroy()

    def _show_step(self, idx):
        self._step = idx
        self._clear()
        steps = [self._step_welcome, self._step_password, self._step_port]
        if 0 <= idx < len(steps):
            steps[idx]()

    def _step_welcome(self):
        ttk.Label(self.step_frame, text=tr('wizard.welcome', name=SOFTWARE_NAME, version=SOFTWARE_VERSION),
                  font=("", 16, "bold")).pack(pady=(0, 10))
        ttk.Label(self.step_frame, text=tr('wizard.subtitle'),
                  font=("", 10)).pack(pady=(0, 15))
        msg = tr('wizard.intro')
        ttk.Label(self.step_frame, text=msg, justify=tk.LEFT, wraplength=560).pack(pady=(0, 20))
        self.prev_btn.pack_forget()
        self.skip_btn.pack(side=tk.RIGHT, before=self.next_btn)
        self.next_btn.pack(side=tk.RIGHT)

    def _step_password(self):
        ttk.Label(self.step_frame, text=tr('wizard.pwTitle'), font=("", 14, "bold")).pack(pady=(0, 15))
        ttk.Label(self.step_frame, text=tr('wizard.pwDesc'),
                  justify=tk.LEFT, wraplength=560).pack(pady=(0, 10))

        ttk.Label(self.step_frame, text=tr('wizard.password')).pack(anchor=tk.W)
        self.pw_var = tk.StringVar()
        pw_entry = ttk.Entry(self.step_frame, textvariable=self.pw_var, show="*", width=30)
        pw_entry.pack(fill=tk.X, pady=(0, 5))

        ttk.Label(self.step_frame, text=tr('wizard.confirmPassword')).pack(anchor=tk.W)
        self.pw2_var = tk.StringVar()
        pw2_entry = ttk.Entry(self.step_frame, textvariable=self.pw2_var, show="*", width=30)
        pw2_entry.pack(fill=tk.X, pady=(0, 5))

        self.pw_hint = ttk.Label(self.step_frame, text="", foreground="red")
        self.pw_hint.pack(anchor=tk.W)

        def _pw_keyup(*_):
            pw = self.pw_var.get()
            pw2 = self.pw2_var.get()
            if not pw and not pw2:
                self.pw_hint.config(text="", foreground="red"); return
            if pw and pw2 and pw != pw2:
                self.pw_hint.config(text=tr('wizard.mismatch'), foreground='red'); return
            ok, msg = validate_password_strength(pw) if pw else (True, "")
            if ok:
                self.pw_hint.config(text=('' if not pw2 else tr('wizard.match')) if pw else '', foreground='green')
            else:
                self.pw_hint.config(text=msg, foreground="red")
        pw_entry.bind("<KeyRelease>", _pw_keyup)
        pw2_entry.bind("<KeyRelease>", _pw_keyup)

        self.skip_btn.pack(side=tk.RIGHT, before=self.next_btn)
        self.prev_btn.pack(side=tk.LEFT)
        self.next_btn.pack(side=tk.RIGHT)

        def _next_enter(*_): self._next_step()
        pw_entry.bind("<Return>", _next_enter)
        pw2_entry.bind("<Return>", _next_enter)
        pw_entry.focus()

    def _step_port(self):
        ttk.Label(self.step_frame, text=tr('wizard.portTitle'), font=("", 14, "bold")).pack(pady=(0, 15))
        ttk.Label(self.step_frame, text=tr('wizard.portDesc'),
                  justify=tk.LEFT, wraplength=560).pack(pady=(0, 10))

        f = ttk.Frame(self.step_frame)
        f.pack(fill=tk.X)
        ttk.Label(f, text=tr('wizard.port')).pack(side=tk.LEFT)
        current_port = self.settings_svc.get_setting("default_port", "8000")
        self.port_var = tk.StringVar(value=current_port)
        port_entry = ttk.Entry(f, textvariable=self.port_var, width=10)
        port_entry.pack(side=tk.LEFT, padx=(5, 0))

        self.port_hint = ttk.Label(self.step_frame, text="", foreground="red")
        self.port_hint.pack(anchor=tk.W, pady=(5, 0))

        def _port_keyup(*_):
            ok, msg = validate_port(self.port_var.get())
            if not ok:
                self.port_hint.config(text=msg, foreground="red")
            elif msg:
                self.port_hint.config(text=msg, foreground="orange")
            else:
                self.port_hint.config(text=tr('wizard.portValid'), foreground='green')
        port_entry.bind("<KeyRelease>", _port_keyup)

        self.prev_btn.pack(side=tk.LEFT)
        self.finish_btn.pack(side=tk.RIGHT)
        self.skip_btn.pack_forget()
        self.next_btn.pack_forget()
        port_entry.bind("<Return>", lambda *_: self._finish())
        port_entry.focus()

    def _prev_step(self):
        self._show_step(self._step - 1)

    def _next_step(self):
        if self._step == 0:
            self._show_step(self._step + 1)
        elif self._step == 1:
            pw = self.pw_var.get()
            pw2 = self.pw2_var.get()
            if pw or pw2:
                if pw != pw2:
                    self.pw_hint.config(text=tr('wizard.mismatch'))
                    return
                ok, msg = validate_password_strength(pw)
                if not ok:
                    self.pw_hint.config(text=msg)
                    return
                AuthService().set_password(pw)
            self._show_step(self._step + 1)

    def _finish(self):
        port = self.port_var.get().strip()
        if port:
            ok, msg = validate_port(port)
            if not ok:
                self.port_hint.config(text=msg, foreground="red")
                return
            self.settings_svc.set_setting("default_port", port)
        self._result = True
        self.destroy()

    def _on_close(self):
        self._result = False
        self.destroy()
