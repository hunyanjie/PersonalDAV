import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from ui.dialogs.contact_dialog import ContactDialog
from ui.dialogs.webdav_import_dialog import WebDAVImportDialog
from ui.widgets.right_click_menu import RightClickMenu
from ui.tabs.base_tab import BaseTreeTab
from ui.i18n import tr
from tkinterdnd2 import DND_FILES
import vobject
import re

from utils.event_bus import event_bus, EVENT_CONTACTS_CHANGED
from utils.logger import logger
import os
import threading
import queue


class ContactsTab(BaseTreeTab):
    """联系人管理标签页"""
    COLUMNS = ("uid", "name", "email", "phone", "groups", "created_at", "updated_at")
    HEADINGS = {
        "uid": "ID",
        "name": tr('contacts.col.name'),
        "email": tr('contacts.col.email'),
        "phone": tr('contacts.col.phone'),
        "groups": tr('contacts.col.groups'),
        "created_at": tr('contacts.col.created'),
        "updated_at": tr('contacts.col.updated')
    }

    def __init__(self, parent, contact_service, app_root):
        self.db = contact_service
        self.app_root = app_root

        super().__init__(parent)
        self._import_type = 'contacts'
        self._tk_queue = queue.Queue()

        self.create_widgets()
        # 首次加载放到主窗口显示后执行，避免启动阶段争抢资源。
        self.after(150, self.refresh_contacts)
        self.after(100, self._poll_tk_queue)

        # 订阅数据变更事件
        event_bus.subscribe(EVENT_CONTACTS_CHANGED, self.refresh_contacts)

    def get_column_width(self, col):
        widths = {"uid": 100, "name": 150, "email": 200, "phone": 150, "groups": 120, "created_at": 160, "updated_at": 160}
        return widths.get(col, 100)

    def create_widgets(self):
        # 搜索栏 (放在列表框架上方)
        self.setup_search_ui(self)

        # 分组筛选
        filter_frame = ttk.Frame(self)
        filter_frame.pack(fill=tk.X, padx=10, pady=(0, 5))
        ttk.Label(filter_frame, text=tr('contacts.filter')).pack(side=tk.LEFT, padx=(0, 5))
        self._group_filter_var = tk.StringVar(value=tr('contacts.all'))
        self._group_filter_combo = ttk.Combobox(filter_frame, textvariable=self._group_filter_var,
                                                  values=[tr('contacts.all')], state="readonly", width=18)
        self._group_filter_combo.pack(side=tk.LEFT)
        self._group_filter_var.trace("w", lambda *a: self._apply_group_filter())

        # 列表框架
        list_frame = ttk.LabelFrame(self, text=tr('contacts.list'))
        list_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # 操作提示
        hint_label = ttk.Label(list_frame, text=tr('contacts.hint'), foreground="blue", wraplength=900, justify=tk.LEFT)
        hint_label.pack(fill=tk.X, padx=5, pady=5)

        # 初始化 Treeview
        self.setup_treeview(list_frame, self.edit_contact)
        for _col, _key in (("name", "contacts.col.name"), ("email", "contacts.col.email"), ("phone", "contacts.col.phone"), ("groups", "contacts.col.groups"), ("created_at", "contacts.col.created"), ("updated_at", "contacts.col.updated")):
            self.tree.heading(_col, text=tr(_key))

        # 右键菜单
        RightClickMenu(self.tree)

        # 按钮栏
        btn_frame = ttk.Frame(self)
        btn_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Button(btn_frame, text=tr('contacts.add'), command=self.add_contact).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text=tr('contacts.ocr'), command=self.ocr_business_card).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text=tr('contacts.edit'), command=self.edit_contact).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text=tr('contacts.delete'), command=self.delete_contact).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text=tr('contacts.raw'), command=self.show_raw).pack(side=tk.LEFT, padx=2)

        # 导入菜单
        import_btn = ttk.Menubutton(btn_frame, text=tr('contacts.import'))
        import_menu = tk.Menu(import_btn, tearoff=0)
        import_menu.add_command(label=tr('contacts.importFile'), command=self._import_file)
        import_menu.add_command(label=tr('contacts.importUrl'), command=self._import_url)
        import_menu.add_command(label=tr('contacts.importClipboard'), command=self._import_clipboard)
        import_menu.add_command(label=tr('contacts.importText'), command=self.show_text_import)
        import_menu.add_command(label=tr('contacts.importWebdav'), command=self.import_webdav)
        import_menu.add_separator()
        import_menu.add_command(label=tr('contacts.importPreview'), command=self.show_import_preview)
        import_btn.config(menu=import_menu)
        import_btn.pack(side=tk.LEFT, padx=2)

        ttk.Button(btn_frame, text=tr('contacts.export'), command=self.export_selected).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text=tr('contacts.sync'), command=self._sync_contacts).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text=tr('contacts.refresh'), command=self.refresh_contacts).pack(side=tk.RIGHT, padx=10)

    def _sync_contacts(self):
        from services.sync_service import SyncService
        svc = SyncService()
        if not svc.is_configured():
            messagebox.showinfo(tr('contacts.prompt'), tr('contacts.syncConfig'), parent=self)
            return
        from ui.widgets.toast import Toast
        Toast.show(self, tr('contacts.syncStart'))
        try:
            pulled, pushed = svc.sync_contacts()
            self.refresh_contacts()
            Toast.show(self, tr('contacts.syncDone', pulled=pulled, pushed=pushed))
        except Exception as e:
            messagebox.showerror(tr('contacts.syncFailed'), str(e), parent=self)

    def refresh_contacts(self):
        """刷新联系人列表（异步版本）。"""
        self.cancel_pending()
        token = self._cancel_token
        
        def _scan():
            raw = self.db.get_list_data()
            if self._cancel_token != token: return
            self._all_raw = raw
            
            groups = set()
            for c in raw:
                if self._cancel_token != token: return
                gs = c[4] # groups
                if gs:
                    for g in gs.split(';'):
                        if g.strip(): groups.add(g.strip())
            
            self._tk_queue.put((token, groups))
        
        threading.Thread(target=_scan, daemon=True).start()

    def _poll_tk_queue(self):
        try:
            while True:
                token, groups = self._tk_queue.get_nowait()
                if self._cancel_token != token: continue
                all_vals = [tr('contacts.all')] + sorted(groups)
                self._group_filter_combo['values'] = all_vals
                if self._group_filter_var.get() not in all_vals:
                    self._group_filter_var.set(tr('contacts.all'))
                self.apply_filter(getattr(self, 'search_var', None) and self.search_var.get().lower() or "")
                self._after_refresh()
        except queue.Empty:
            pass
        self.after(100, self._poll_tk_queue)

    def _apply_group_filter(self):
        query = getattr(self, 'search_var', None) and self.search_var.get().lower() or ""
        self.apply_filter(query)

    def apply_filter(self, query):
        """执行过滤（虚拟滚动版 — 只过滤数据，不操作 Treeview）。"""
        selected_group = self._group_filter_var.get()
        self._all_data = []
        for contact in self._all_raw:
            uid, name, emails, phones, gs, created_at, updated_at = contact
            match = not query or any(query in str(v).lower() for v in contact)
            if match and (selected_group == tr('contacts.all') or (gs and selected_group in gs.split(';'))):
                disp_emails = emails.replace(";", "; ") if emails else ""
                disp_phones = phones.replace(";", "; ") if phones else ""
                self._all_data.append((" ", uid, name, disp_emails, disp_phones, gs, created_at, updated_at))
        self._rerender()

    def ocr_business_card(self):
        """选择名片图片，识别后打开预填的新建联系人对话框。"""
        from services.ocr_service import OcrService
        from services.settings_service import SettingsService
        from ui.widgets.toast import Toast

        if SettingsService().get_setting("ocr_enabled", "False") != "True":
            messagebox.showinfo(
                tr('contacts.ocrDisabledTitle'),
                tr('contacts.ocrDisabledMsg'),
                parent=self,
            )
            return

        if not OcrService.dependency_available():
            messagebox.showinfo(
                tr('contacts.ocrDepsTitle'),
                tr('contacts.ocrDepsMsg'),
                parent=self,
            )
            return

        path = filedialog.askopenfilename(
            title=tr('contacts.ocrPickTitle'),
            filetypes=[(tr('contacts.imageFiles'), '*.jpg *.jpeg *.png *.bmp *.webp')],
            parent=self,
        )
        if not path:
            return
        try:
            with open(path, "rb") as fp:
                image_bytes = fp.read()
        except OSError as exc:
            messagebox.showerror(tr('contacts.readFailed'), tr('contacts.readImageFailed', error=exc), parent=self)
            return

        Toast.show(self, tr('contacts.recognizing'))

        def _worker():
            try:
                result = OcrService().recognize(image_bytes)
                fields = result.get("fields") or {}
                self.after(0, lambda: self._open_ocr_contact(fields))
            except Exception as exc:
                self.after(0, lambda: messagebox.showerror(tr('contacts.ocrFailed'), str(exc), parent=self))

        threading.Thread(target=_worker, daemon=True).start()

    def _open_ocr_contact(self, fields):
        initial = {
            "name": fields.get("full_name", ""),
            "email": fields.get("email", ""),
            "phone": fields.get("phone", ""),
            "org": fields.get("org", ""),
            "address": fields.get("address", ""),
            "note": fields.get("note", ""),
        }
        dialog = ContactDialog(self.app_root, initial=initial)
        if dialog.result:
            self.db.add_contact(dialog.result['vcard'])
            self.refresh_contacts()

    def add_contact(self):
        dialog = ContactDialog(self.app_root)
        if dialog.result:
            self.db.add_contact(dialog.result['vcard'])
            self.refresh_contacts()

    def edit_contact(self):
        uids = list(self._selected_uids)
        if not uids:
            messagebox.showinfo(tr('contacts.prompt'), tr('contacts.selectEdit'), parent=self)
            return
        uid = uids[0]
        data = self.db.get_by_uid(uid)
        if not data:
            messagebox.showinfo(tr('contacts.prompt'), tr('contacts.contactDataMissing'), parent=self)
            return
        if data:
            try:
                v = vobject.readOne(data)
                init = {
                    'uid': uid,
                    'name': v.fn.value if hasattr(v, 'fn') else '',
                    'email': getattr(v, 'email', None).value if hasattr(v, 'email') else '',
                    'phone': getattr(v, 'tel', None).value if hasattr(v, 'tel') else ''
                }
                dialog = ContactDialog(self.app_root, initial=init, vcard=v)
            except Exception:
                logger.warning(f"vCard 解析失败，尝试手动恢复字段: {uid}")
                from utils.vcard_parser import RobustVCardParser
                parsed = RobustVCardParser.manual_parse(data)
                if parsed:
                    init = {
                        'uid': parsed.get('uid', uid),
                        'name': parsed.get('full_name', ''),
                        'email': parsed.get('email', ''),
                        'phone': parsed.get('phone', '')
                    }
                else:
                    init = {'uid': uid}
                dialog = ContactDialog(self.app_root, initial=init, raw_vcard=data)
            if dialog.result:
                self.db.add_contact(dialog.result['vcard'])
                self.refresh_contacts()

    def delete_contact(self):
        uids = list(self._selected_uids)
        if not uids:
            messagebox.showinfo(tr('contacts.prompt'), tr('contacts.selectDelete'), parent=self)
            return
        from ui.dialogs.confirm_dialog import ConfirmDialog
        if ConfirmDialog.ask(self, tr('contacts.confirm'), tr('contacts.deleteConfirm', n=len(uids))):
            for uid in uids:
                self.db.delete(uid)
            self.refresh_contacts()
    
    def _on_delete(self):
        """处理删除事件（来自右键菜单或Delete键）"""
        self.delete_contact()

    def show_raw(self):
        uids = list(self._selected_uids)
        if not uids:
            messagebox.showinfo(tr('contacts.prompt'), tr('contacts.selectRaw'), parent=self)
            return
        raws = self.db.get_selected_raw(uids)
        data = ''.join(raws) if len(uids) > 1 else (raws[0] if raws else "")
        if not data:
            messagebox.showinfo(tr('contacts.prompt'), tr('contacts.rawMissing'), parent=self)
            return
        if data:
            win = tk.Toplevel(self); win.title(tr('contacts.rawTitle'))
            from utils.window_utils import center_window; center_window(win, self)
            sb_v = ttk.Scrollbar(win, orient=tk.VERTICAL)
            txt = tk.Text(win, wrap=tk.CHAR, yscrollcommand=sb_v.set)
            RightClickMenu(txt, "text", actions=["copy", None, "select_all"])
            sb_v.config(command=txt.yview)
            sb_v.pack(side=tk.RIGHT, fill=tk.Y)
            txt.pack(fill=tk.BOTH, expand=True)
            txt.insert(tk.END, data); txt.config(state=tk.DISABLED)

    def import_webdav(self):
        dialog = WebDAVImportDialog(self, tr('contacts.webdavTitle'), self.db.add_contact)
        self.wait_window(dialog)

    def _import_add_item(self, raw, force=False, publish=True):
        return self.db.add_contact(raw, force=force, publish=publish)

    def _import_refresh_list(self):
        self.refresh_contacts()

    def _parse_data_to_items(self, data):
        """将原始 vCard 数据解析为 item 列表，供 ImportPreviewDialog 使用"""
        items = []
        if "BEGIN:VCARD" not in data:
            return items
        vcards = re.findall(r'BEGIN:VCARD.*?END:VCARD', data, re.DOTALL | re.IGNORECASE)
        for v in vcards:
            try:
                vobj = vobject.readOne(v)
                uid = vobj.uid.value if hasattr(vobj, 'uid') else ""
                fn = vobj.fn.value if hasattr(vobj, 'fn') else tr('contacts.noName')
                existing = self.db.get_by_uid(uid) is not None
                items.append({"uid": uid, "title": fn, "raw": v, "is_new": not existing, "has_dup": False})
            except Exception:
                items.append({"uid": "?", "title": tr('contacts.parseFailed'), "raw": v, "is_new": True, "has_dup": False})
        return items

    def export_selected(self):
        uids = list(self._selected_uids)
        if not uids:
            messagebox.showinfo(tr('contacts.prompt'), tr('contacts.selectExport'), parent=self)
            return
        vcards = self.db.get_selected_raw(uids)

        initial = ""
        if len(uids) == 1:
            name = ""
            for row in self._all_data:
                if row[1] == uids[0]:  # uid 在第 2 列
                    name = row[2]      # 姓名在第 3 列
                    break
            if name:
                import re
                name = re.sub(r'[<>:"/\\|?*]', '_', name)
                initial = name

        path = filedialog.asksaveasfilename(
            defaultextension=".vcf",
            filetypes=[("vCard", "*.vcf"), (tr('contacts.allFiles'), '*.*')],
            initialfile=initial
        )
        if path:
            if not path.endswith('.vcf'):
                path += '.vcf'
            # vCard 组件末尾已有换行符，直接连接
            content = "".join(vcards)
            with open(path, 'w', encoding='utf-8') as f: f.write(content)
            from ui.widgets.toast import Toast
            Toast.show(self, tr('contacts.exported', n=len(vcards)))
