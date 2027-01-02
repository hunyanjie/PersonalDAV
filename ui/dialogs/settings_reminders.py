from ui.i18n import tr
import tkinter as tk
from tkinter import ttk, messagebox
from datetime import timedelta
import json
from ui.dialogs.detailed_reminder_editor import DetailedReminderEditor, save_alarm_trigger, load_alarm_trigger, _rem_display
from ui.preset_i18n import preset_display, preset_raw
from models.constants import ALARM_ACTION_MAPPING, ALARM_ACTION_REV_MAPPING


class ReminderPresetSection:
    """预设提醒设置 — 从 SettingsDialog 提取"""

    def __init__(self, dialog):
        self.dialog = dialog
        self._custom_reminders_data = []
        self._custom_allday_reminders_data = []

    def create_ui(self, parent):
        p_m_f = ttk.LabelFrame(parent, text=tr('rem.presetsFrame'))
        p_m_f.pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(p_m_f, text=tr('rem.normalPresets')).grid(row=0, column=0, sticky="w", padx=5)
        p_r_f = ttk.Frame(p_m_f); p_r_f.grid(row=1, column=0, padx=5, sticky="nsew")
        self.preset_reminders_listbox = tk.Listbox(p_r_f, height=4, exportselection=False)
        self.preset_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        p_r_sb = ttk.Scrollbar(p_r_f, orient=tk.VERTICAL, command=self.preset_reminders_listbox.yview)
        p_r_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.preset_reminders_listbox.config(yscrollcommand=p_r_sb.set)
        self.preset_reminders_listbox.bind("<Double-1>", lambda e: self._edit_preset_reminder())

        ttk.Label(p_m_f, text=tr('rem.allDayPresets')).grid(row=0, column=1, sticky="w", padx=5)
        p_a_f = ttk.Frame(p_m_f); p_a_f.grid(row=1, column=1, padx=5, sticky="nsew")
        self.preset_allday_reminders_listbox = tk.Listbox(p_a_f, height=4, exportselection=False)
        self.preset_allday_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        p_a_sb = ttk.Scrollbar(p_a_f, orient=tk.VERTICAL, command=self.preset_allday_reminders_listbox.yview)
        p_a_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.preset_allday_reminders_listbox.config(yscrollcommand=p_a_sb.set)
        self.preset_allday_reminders_listbox.bind("<Double-1>", lambda e: self._edit_preset_reminder())

        p_btn = ttk.Frame(p_m_f); p_btn.grid(row=2, column=0, columnspan=2, sticky="ew", padx=5, pady=5)
        ttk.Button(p_btn, text=tr('rem.addPreset'), command=self._add_preset_reminder).pack(side=tk.LEFT, padx=2)
        ttk.Button(p_btn, text=tr('rem.editPreset'), command=self._edit_preset_reminder).pack(side=tk.LEFT, padx=2)
        ttk.Button(p_btn, text=tr('rem.deletePreset'), command=self._delete_preset_reminder).pack(side=tk.LEFT, padx=2)

        a_c_f = ttk.LabelFrame(parent, text=tr('rem.autoFrame'))
        a_c_f.pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(a_c_f, text=tr('rem.normalAuto')).grid(row=0, column=0, sticky="w", padx=5)
        d_r_f = ttk.Frame(a_c_f); d_r_f.grid(row=1, column=0, padx=5, sticky="nsew")
        self.default_reminders_listbox = tk.Listbox(d_r_f, selectmode='multiple', height=4, exportselection=False)
        self.default_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        d_r_sb = ttk.Scrollbar(d_r_f, orient=tk.VERTICAL, command=self.default_reminders_listbox.yview)
        d_r_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.default_reminders_listbox.config(yscrollcommand=d_r_sb.set)
        for opt in ["日程发生时", "5分钟前", "15分钟前", "30分钟前", "1小时前", "2小时前", "1天前", "2天前", "7天前"]:
            self.default_reminders_listbox.insert(tk.END, preset_display(opt))

        ttk.Label(a_c_f, text=tr('rem.allDayAuto')).grid(row=0, column=1, sticky="w", padx=5)
        d_a_f = ttk.Frame(a_c_f); d_a_f.grid(row=1, column=1, padx=5, sticky="nsew")
        self.default_allday_reminders_listbox = tk.Listbox(d_a_f, selectmode='multiple', height=4, exportselection=False)
        self.default_allday_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        d_a_sb = ttk.Scrollbar(d_a_f, orient=tk.VERTICAL, command=self.default_allday_reminders_listbox.yview)
        d_a_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.default_allday_reminders_listbox.config(yscrollcommand=d_a_sb.set)
        for opt in ["当天上午9点", "1天前上午9点", "2天前上午9点", "3天前上午9点", "5天前上午9点", "7天前上午9点"]:
            self.default_allday_reminders_listbox.insert(tk.END, preset_display(opt))

        c_d_f = ttk.LabelFrame(parent, text=tr('rem.customFrame'))
        c_d_f.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        ttk.Label(c_d_f, text=tr('rem.normalCustom')).grid(row=0, column=0, sticky="w", padx=5)
        c_r_f = ttk.Frame(c_d_f); c_r_f.grid(row=1, column=0, padx=5, sticky="nsew")
        self.custom_default_reminders_listbox = tk.Listbox(c_r_f, height=3, exportselection=False)
        self.custom_default_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        c_r_sb = ttk.Scrollbar(c_r_f, orient=tk.VERTICAL, command=self.custom_default_reminders_listbox.yview)
        c_r_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.custom_default_reminders_listbox.config(yscrollcommand=c_r_sb.set)
        self.custom_default_reminders_listbox.bind("<Double-1>", lambda e: self._edit_custom_default_reminder(False))

        ttk.Label(c_d_f, text=tr('rem.allDayCustom')).grid(row=0, column=1, sticky="w", padx=5)
        c_a_f = ttk.Frame(c_d_f); c_a_f.grid(row=1, column=1, padx=5, sticky="nsew")
        self.custom_default_allday_reminders_listbox = tk.Listbox(c_a_f, height=3, exportselection=False)
        self.custom_default_allday_reminders_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        c_a_sb = ttk.Scrollbar(c_a_f, orient=tk.VERTICAL, command=self.custom_default_allday_reminders_listbox.yview)
        c_a_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.custom_default_allday_reminders_listbox.config(yscrollcommand=c_a_sb.set)
        self.custom_default_allday_reminders_listbox.bind("<Double-1>", lambda e: self._edit_custom_default_reminder(True))

        c_btn = ttk.Frame(c_d_f); c_btn.grid(row=2, column=0, columnspan=2, sticky="ew", padx=5, pady=5)
        ttk.Button(c_btn, text=tr('rem.addNormal'), command=lambda: self._add_custom_default_reminder(False)).pack(side=tk.LEFT, padx=2)
        ttk.Button(c_btn, text=tr('rem.editNormal'), command=lambda: self._edit_custom_default_reminder(False)).pack(side=tk.LEFT, padx=2)
        ttk.Button(c_btn, text=tr('rem.deleteNormal'), command=lambda: self._delete_custom_default_reminder(False)).pack(side=tk.LEFT, padx=2)
        ttk.Button(c_btn, text=tr('rem.addAllDay'), command=lambda: self._add_custom_default_reminder(True)).pack(side=tk.LEFT, padx=2)
        ttk.Button(c_btn, text=tr('rem.editAllDay'), command=lambda: self._edit_custom_default_reminder(True)).pack(side=tk.LEFT, padx=2)
        ttk.Button(c_btn, text=tr('rem.deleteAllDay'), command=lambda: self._delete_custom_default_reminder(True)).pack(side=tk.LEFT, padx=2)

    # ── 预设提醒增删改 ──

    def _make_quick_buttons(self, parent, entry):
        common = ["5分钟前", "15分钟前", "30分钟前", "1小时前", "2小时前", "1天前", "2天前", "7天前"]
        allday_common = ["日程发生时", "当天上午9点", "1天前上午9点", "2天前上午9点", "7天前上午9点"]
        qf = ttk.LabelFrame(parent, text=tr('rem.commonFrame'))
        qf.pack(fill=tk.X, padx=10, pady=5)
        nf = ttk.Frame(qf); nf.pack(fill=tk.X, padx=5, pady=2)
        ttk.Label(nf, text=tr('rem.normal'), font=('', 9)).pack(side=tk.LEFT)
        for t in common:
            ttk.Button(nf, text=preset_display(t), width=16,
                       command=lambda v=preset_display(t): [entry.delete(0, tk.END), entry.insert(0, v)]).pack(side=tk.LEFT, padx=1)
        af = ttk.Frame(qf); af.pack(fill=tk.X, padx=5, pady=2)
        ttk.Label(af, text=tr('rem.allDay'), font=('', 9)).pack(side=tk.LEFT)
        for t in allday_common:
            ttk.Button(af, text=preset_display(t), width=20,
                       command=lambda v=preset_display(t): [entry.delete(0, tk.END), entry.insert(0, v)]).pack(side=tk.LEFT, padx=1)

    def _add_preset_reminder(self):
        self._tmp_val = None
        dialog = tk.Toplevel(self.dialog); dialog.title(tr('rem.addTitle')); dialog.transient(self.dialog); dialog.grab_set()
        from utils.window_utils import center_window; center_window(dialog, self.dialog)
        ttk.Label(dialog, text=tr('rem.addTitle'), font=('Arial', 12, 'bold')).pack(anchor='w', padx=10, pady=(10, 0))
        ttk.Label(dialog, text=tr('rem.addHint'), foreground="gray").pack(anchor='w', padx=10)
        ttk.Label(dialog, text=tr('rem.presetContent')).pack(anchor='w', padx=10, pady=(10, 0))
        entry = ttk.Entry(dialog, width=40); entry.pack(padx=10, pady=5, fill=tk.X)
        entry.focus_set()
        self._make_quick_buttons(dialog, entry)
        var = tk.StringVar(value='normal')
        rf = ttk.Frame(dialog); rf.pack(padx=10, pady=5, anchor='w')
        ttk.Radiobutton(rf, text=tr('rem.normalEvent'), variable=var, value='normal').pack(side=tk.LEFT, padx=2)
        ttk.Radiobutton(rf, text=tr('rem.allDayEvent'), variable=var, value='allday').pack(side=tk.LEFT, padx=2)
        def _confirm(*_):
            v = entry.get().strip()
            if v:
                self._tmp_val = v; dialog.destroy()
        entry.bind("<Return>", _confirm)
        bf = ttk.Frame(dialog); bf.pack(fill=tk.X, padx=10, pady=10)
        ttk.Button(bf, text=tr('common.ok'), command=_confirm).pack(side=tk.RIGHT, padx=2)
        ttk.Button(bf, text=tr('common.cancel'), command=dialog.destroy).pack(side=tk.RIGHT, padx=2)
        dialog.wait_window()
        v = getattr(self, '_tmp_val', None)
        if v:
            lb = self.preset_allday_reminders_listbox if var.get() == 'allday' else self.preset_reminders_listbox
            lb.insert('end', v)

    def _edit_preset_reminder(self):
        n_sel = self.preset_reminders_listbox.curselection()
        a_sel = self.preset_allday_reminders_listbox.curselection()
        if not (n_sel or a_sel):
            messagebox.showinfo(tr('common.prompt'), tr('rem.selectEditPreset'))
            return
        lb = self.preset_reminders_listbox if n_sel else self.preset_allday_reminders_listbox
        idx = n_sel[0] if n_sel else a_sel[0]
        cur = lb.get(idx)
        dialog = tk.Toplevel(self.dialog); dialog.title(tr('rem.editTitle')); dialog.transient(self.dialog); dialog.grab_set()
        from utils.window_utils import center_window; center_window(dialog, self.dialog)
        ttk.Label(dialog, text=tr('rem.editTitle'), font=('Arial', 12, 'bold')).pack(anchor='w', padx=10, pady=(10, 0))
        ttk.Label(dialog, text=tr('rem.editHint'), foreground="gray").pack(anchor='w', padx=10)
        ttk.Label(dialog, text=tr('rem.presetContent')).pack(anchor='w', padx=10, pady=(10, 0))
        entry = ttk.Entry(dialog, width=40); entry.insert(0, cur); entry.pack(padx=10, pady=5, fill=tk.X)
        entry.focus_set(); entry.selection_range(0, tk.END)
        self._make_quick_buttons(dialog, entry)
        def _confirm(*_):
            v = entry.get().strip()
            if v: lb.delete(idx); lb.insert(idx, v); dialog.destroy()
        entry.bind("<Return>", _confirm)
        bf = ttk.Frame(dialog); bf.pack(fill=tk.X, padx=10, pady=10)
        ttk.Button(bf, text=tr('common.ok'), command=_confirm).pack(side=tk.RIGHT, padx=2)
        ttk.Button(bf, text=tr('common.cancel'), command=dialog.destroy).pack(side=tk.RIGHT, padx=2)

    def _delete_preset_reminder(self):
        for lb in [self.preset_reminders_listbox, self.preset_allday_reminders_listbox]:
            sel = lb.curselection()
            if sel:
                lb.delete(sel[0])
                return
        messagebox.showinfo(tr('common.prompt'), tr('rem.selectDeletePreset'))

    def _add_custom_default_reminder(self, is_allday):
        data_list = self._custom_allday_reminders_data if is_allday else self._custom_reminders_data
        listbox = self.custom_default_allday_reminders_listbox if is_allday else self.custom_default_reminders_listbox
        def on_save(new_alarm):
            save_data = new_alarm.copy()
            save_data['trigger'] = save_alarm_trigger(save_data['trigger'])
            if 'duration' in save_data and isinstance(save_data['duration'], timedelta):
                save_data['duration'] = save_data['duration'].total_seconds()
            data_list.append(save_data)
            self._refresh_custom_listbox(listbox, data_list)
        DetailedReminderEditor(self.dialog, callback=on_save)

    def _edit_custom_default_reminder(self, is_allday):
        data_list = self._custom_allday_reminders_data if is_allday else self._custom_reminders_data
        listbox = self.custom_default_allday_reminders_listbox if is_allday else self.custom_default_reminders_listbox
        sel = listbox.curselection()
        if not sel:
            messagebox.showinfo(tr('common.prompt'), tr('rem.selectEditDefault'))
            return
        idx = sel[0]
        try:
            initial_data = data_list[idx].copy()
            initial_data['trigger'] = load_alarm_trigger(initial_data.get('trigger'))
            if 'duration' in initial_data and isinstance(initial_data['duration'], (int, float)):
                initial_data['duration'] = timedelta(seconds=initial_data['duration'])
        except Exception:
            initial_data = None
        def on_save(new_alarm):
            save_data = new_alarm.copy()
            save_data['trigger'] = save_alarm_trigger(save_data['trigger'])
            if 'duration' in save_data and isinstance(save_data['duration'], timedelta):
                save_data['duration'] = save_data['duration'].total_seconds()
            data_list[idx] = save_data
            self._refresh_custom_listbox(listbox, data_list)
        DetailedReminderEditor(self.dialog, initial_alarm=initial_data, callback=on_save)

    def _delete_custom_default_reminder(self, is_allday):
        data_list = self._custom_allday_reminders_data if is_allday else self._custom_reminders_data
        listbox = self.custom_default_allday_reminders_listbox if is_allday else self.custom_default_reminders_listbox
        sel = listbox.curselection()
        if not sel:
            messagebox.showinfo(tr('common.prompt'), tr('rem.selectDeleteDefault'))
            return
        del data_list[sel[0]]
        self._refresh_custom_listbox(listbox, data_list)

    def _refresh_custom_listbox(self, listbox, data_list):
        listbox.delete(0, tk.END)
        for alarm_data in data_list:
            listbox.insert(tk.END, self._format_alarm_display(alarm_data))

    @staticmethod
    def _format_alarm_display(alarm_data):
        action = _rem_display(ALARM_ACTION_REV_MAPPING.get(alarm_data.get('action', ''), alarm_data.get('action', '')))
        trigger = alarm_data.get('trigger', {})
        if isinstance(trigger, dict):
            t_type = trigger.get('type')
            if t_type == 'td':
                seconds = trigger.get('seconds', 0)
                prefix = "before" if seconds < 0 else ""
                seconds = abs(seconds)
                days = int(seconds // 86400)
                hours = int((seconds % 86400) // 3600)
                mins = int((seconds % 3600) // 60)
                parts = []
                if days: parts.append(tr('event.dayBefore' if prefix else 'event.dayAfter', n=days))
                if hours: parts.append(tr('event.hourBefore' if prefix else 'event.hourAfter', n=hours))
                if mins: parts.append(tr('event.minBefore' if prefix else 'event.minAfter', n=mins))
                trigger_str = " ".join(parts) if parts else (tr('event.triggerAt') if prefix else str(seconds))
            elif t_type == 'dt':
                trigger_str = trigger.get('iso', '')
            else:
                trigger_str = str(trigger)
        elif isinstance(trigger, str):
            trigger_str = trigger
        else:
            trigger_str = str(trigger)
        desc = alarm_data.get('description', '')
        if desc == '半小时前提示音':
            desc = tr('rem.defaultAlarmDesc')
        result = f"{action} - {trigger_str}"
        if desc: result += tr('rem.descSuffix', desc=desc)
        return result

    def load(self):
        s = self.dialog.db
        for key, lb in [('preset_reminders', self.preset_reminders_listbox),
                        ('preset_allday_reminders', self.preset_allday_reminders_listbox)]:
            val = s.get_setting(key, '')
            if val:
                for item in val.split(';'):
                    if item: lb.insert(tk.END, preset_display(item))
        self._custom_reminders_data = []
        self._custom_allday_reminders_data = []
        for key, data_list, lb in [
            ('custom_default_reminders', self._custom_reminders_data, self.custom_default_reminders_listbox),
            ('custom_default_allday_reminders', self._custom_allday_reminders_data, self.custom_default_allday_reminders_listbox)
        ]:
            val = s.get_setting(key, '')
            if val:
                for item_str in val.split(';'):
                    if not item_str: continue
                    if not item_str.startswith('{'):
                        parts = item_str.split(':', 3)
                        if len(parts) >= 3:
                            act = ALARM_ACTION_MAPPING.get(parts[0], "DISPLAY")
                            trig_str = parts[2]
                            if ":" in trig_str:
                                h, m = map(int, trig_str.split(':'))
                                t_val = {'type': 'td', 'seconds': h*3600 + m*60}
                            else:
                                t_val = {'type': 'td', 'seconds': -900}
                            item_str = json.dumps({'action': act, 'trigger': t_val, 'description': parts[3] if len(parts)>3 else ""}, ensure_ascii=False)
                    try:
                        alarm_data = json.loads(item_str)
                        data_list.append(alarm_data)
                    except Exception:
                        data_list.append({'action': 'DISPLAY', 'trigger': {'type': 'td', 'seconds': -900}, 'description': item_str})
            self._refresh_custom_listbox(lb, data_list)

        for key, lb in [('default_reminders', self.default_reminders_listbox),
                        ('default_allday_reminders', self.default_allday_reminders_listbox)]:
            sel_str = s.get_setting(key, '')
            for i in range(lb.size()):
                if preset_raw(lb.get(i)) in sel_str.split(';'): lb.selection_set(i)

    def reset(self):
        self.preset_reminders_listbox.delete(0, tk.END)
        for p in ["5分钟前", "15分钟前", "30分钟前", "1小时前", "2小时前", "1天前"]:
            self.preset_reminders_listbox.insert(tk.END, preset_display(p))
        self.preset_allday_reminders_listbox.delete(0, tk.END)
        for p in ["日程发生时", "1天前", "2天前", "7天前"]:
            self.preset_allday_reminders_listbox.insert(tk.END, preset_display(p))
        self.default_reminders_listbox.selection_clear(0, tk.END)
        self.default_allday_reminders_listbox.selection_clear(0, tk.END)
        self._custom_reminders_data.clear()
        self._custom_allday_reminders_data.clear()
        self.custom_default_reminders_listbox.delete(0, tk.END)
        self.custom_default_allday_reminders_listbox.delete(0, tk.END)

    def save(self):
        s = self.dialog.db
        s.set_setting('preset_reminders', ';'.join([preset_raw(self.preset_reminders_listbox.get(i)) for i in range(self.preset_reminders_listbox.size())]))
        s.set_setting('preset_allday_reminders', ';'.join([preset_raw(self.preset_allday_reminders_listbox.get(i)) for i in range(self.preset_allday_reminders_listbox.size())]))
        s.set_setting('default_reminders', ';'.join([preset_raw(self.default_reminders_listbox.get(i)) for i in self.default_reminders_listbox.curselection()]))
        s.set_setting('default_allday_reminders', ';'.join([preset_raw(self.default_allday_reminders_listbox.get(i)) for i in self.default_allday_reminders_listbox.curselection()]))
        s.set_setting('custom_default_reminders', ';'.join([json.dumps(item, ensure_ascii=False) for item in self._custom_reminders_data]))
        s.set_setting('custom_default_allday_reminders', ';'.join([json.dumps(item, ensure_ascii=False) for item in self._custom_allday_reminders_data]))
