from ui.i18n import tr
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog
from ui.widgets.toast import Toast
from ui.dialogs.confirm_dialog import ConfirmDialog
import threading
import os
from typing import Any
from utils.logger import logger


class RemoteFileOps:
    """远程文件操作管理器 — 从 RemoteTab 提取"""

    def __init__(self, tab):
        self.tab = tab

    # ── 辅助方法 ──

    def is_ftp_connected(self):
        return self.tab._is_connected and self.tab._current_protocol not in ("SMB",)

    def get_selected_name(self):
        sel = self.tab.tree.selection()
        if not sel:
            return None
        return self.tab.tree.item(sel[0], "values")[0]

    def get_selected_path(self):
        name = self.get_selected_name()
        if not name:
            return None
        return self.tab._current_path.rstrip("/") + "/" + name

    def set_ops_state(self, disabled):
        state = tk.DISABLED if disabled else tk.NORMAL
        for btn in (self.tab.upload_btn, self.tab.download_btn,
                     self.tab.delete_btn, self.tab.rename_btn, self.tab.newdir_btn):
            btn.config(state=state)

    # ── 右键菜单 ──

    def show_tree_context_menu(self, event):
        tree = self.tab.tree
        item = tree.identify_row(event.y)
        sel = tree.selection()
        if item and item not in sel:
            tree.selection_set(item)
        sel = tree.selection()
        has_sel = bool(sel)
        sel_names = [tree.item(i, "values")[0] for i in sel if tree.item(i, "values")]
        sel_types = [tree.item(i, "values")[1] for i in sel if len(tree.item(i, "values")) > 1]
        has_file = any(t == "文件" for t in sel_types)
        single_mode = len(sel) == 1

        menu = tk.Menu(tree, tearoff=0)
        if self.is_ftp_connected():
            if has_file:
                menu.add_command(label=tr('ro.download') + (f' ({len(sel)})' if len(sel) > 1 else ''),
                                 command=self.download_selected)
            elif has_sel:
                menu.add_command(label=tr('ro.downloadSelected'), state=tk.DISABLED)
            menu.add_separator()
            menu.add_command(label=tr('ro.deleteSelected') + (f' ({len(sel)})' if len(sel) > 1 else ''),
                             state=tk.NORMAL if has_sel else tk.DISABLED,
                             command=self.delete_selected)
            if single_mode and has_sel:
                menu.add_command(label=tr('ro.rename'), command=self.rename_file)
            else:
                menu.add_command(label=tr('ro.rename'), state=tk.DISABLED)
            menu.add_separator()
            if single_mode and has_sel:
                menu.add_command(label=tr('ro.copyPath'),
                                 command=lambda n=sel_names[0]: self._copy_path(n))
        menu.add_command(label=tr('ro.uploadHere'), command=self.upload_file)
        menu.tk_popup(event.x_root, event.y_root)
        menu.grab_release()

    def _copy_path(self, name):
        path = self.tab._current_path.rstrip("/") + "/" + name
        self.tab.clipboard_clear()
        self.tab.clipboard_append(path)

    # ── 上传 ──

    def upload_file(self):
        if not self.is_ftp_connected():
            Toast.warning(self.tab, tr('ro.uploadUnsupported'))
            return
        file_path = filedialog.askopenfilename(title=tr('ro.pickUpload'))
        if not file_path:
            return
        remote_name = os.path.basename(file_path)
        remote_path = self.tab._current_path.rstrip("/") + "/" + remote_name
        self.set_ops_state(True)
        threading.Thread(target=self._upload_thread, args=(file_path, remote_path), daemon=True).start()

    def _get_client(self):
        if self.tab._current_protocol == "WebDAV":
            return self.tab.dav_client
        return self.tab.ftp_client

    def _get_default_port(self):
        return 80 if self.tab._current_protocol == "WebDAV" else 21

    def _upload_thread(self, local, remote):
        server, port = self.tab._parse_server(self.tab._current_server, self._get_default_port())
        username = self.tab.username_var.get().strip() or "anonymous"
        password = self.tab.password_var.get()
        client = self._get_client()
        result = client.upload(
            self.tab._current_protocol.lower(), server, port, username, password, local, remote,
            encoding=self.tab.encoding_var.get())
        self.tab.after(0, lambda: self._op_done(result, tr('ro.upload')))

    # ── 下载 ──

    def download_selected(self):
        if not self.is_ftp_connected():
            Toast.warning(self.tab, tr('ro.downloadUnsupported'))
            return
        sel = self.tab.tree.selection()
        if not sel:
            Toast.warning(self.tab, tr('ro.pickDownload'))
            return
        targets = []
        for item in sel:
            values = self.tab.tree.item(item, "values")
            if len(values) >= 2 and values[1] == "文件":
                remote = self.tab._current_path.rstrip("/") + "/" + values[0]
                targets.append((values[0], remote))
        if not targets:
            Toast.warning(self.tab, tr('ro.noDownloadable'))
            return
        if len(targets) == 1:
            name, remote = targets[0]
            save = filedialog.asksaveasfilename(title=tr('ro.saveTo'), initialfile=name, parent=self.tab)
            if not save:
                return
            files_to_dl = [(save, remote)]
        else:
            save_dir = filedialog.askdirectory(title=tr('ro.pickSaveDir'), parent=self.tab)
            if not save_dir:
                return
            files_to_dl = [(os.path.join(save_dir, name), remote) for name, remote in targets]
        self.set_ops_state(True)
        threading.Thread(target=self._download_all_thread, args=(files_to_dl,), daemon=True).start()

    def _download_all_thread(self, files):
        server, port = self.tab._parse_server(self.tab._current_server, self._get_default_port())
        username = self.tab.username_var.get().strip() or "anonymous"
        password = self.tab.password_var.get()
        encoding = self.tab.encoding_var.get()
        proto = self.tab._current_protocol.lower()
        client = self._get_client()
        ok = 0
        for local, remote in files:
            r = client.download(proto, server, port, username, password, remote, local, encoding)
            if r["success"]:
                ok += 1
        self.tab.after(0, lambda: self._multi_op_done(ok, len(files), tr('ro.download')))

    # ── 删除 ──

    def delete_selected(self):
        if not self.is_ftp_connected():
            Toast.warning(self.tab, tr('ro.deleteUnsupported'))
            return
        sel = self.tab.tree.selection()
        if not sel:
            Toast.warning(self.tab, tr('ro.pickDelete'))
            return
        paths = []
        for item in sel:
            values = self.tab.tree.item(item, "values")
            if not values:
                continue
            paths.append(self.tab._current_path.rstrip("/") + "/" + values[0])
        label = "\n".join(paths[:5])
        if len(paths) > 5:
            label += tr('ro.moreItems', n=len(paths))
        if not ConfirmDialog.ask(self.tab, tr('ro.confirmDelete'), tr('ro.confirmDeleteMsg', n=len(paths), label=label)):
            return
        self.set_ops_state(True)
        threading.Thread(target=self._delete_all_thread, args=(paths,), daemon=True).start()

    def _delete_all_thread(self, paths):
        server, port = self.tab._parse_server(self.tab._current_server, self._get_default_port())
        username = self.tab.username_var.get().strip() or "anonymous"
        password = self.tab.password_var.get()
        encoding = self.tab.encoding_var.get()
        proto = self.tab._current_protocol.lower()
        client = self._get_client()
        ok = sum(1 for p in paths
                 if client.delete(proto, server, port, username, password, p, encoding)["success"])
        self.tab.after(0, lambda: self._multi_op_done(ok, len(paths), tr('ro.deleteOp')))

    # ── 重命名 ──

    def rename_file(self):
        old_path = self.get_selected_path()
        if not old_path:
            Toast.warning(self.tab, tr('ro.pickRename'))
            return
        if not self.is_ftp_connected():
            Toast.warning(self.tab, tr('ro.renameUnsupported'))
            return
        name = self.get_selected_name()
        new_name = simpledialog.askstring(tr('ro.rename'), tr('ro.newName'), initialvalue=name, parent=self.tab)
        if not new_name:
            return
        new_path = self.tab._current_path.rstrip("/") + "/" + new_name
        self.set_ops_state(True)
        threading.Thread(target=self._rename_thread, args=(old_path, new_path), daemon=True).start()

    def _rename_thread(self, old, new):
        server, port = self.tab._parse_server(self.tab._current_server, self._get_default_port())
        username = self.tab.username_var.get().strip() or "anonymous"
        password = self.tab.password_var.get()
        client = self._get_client()
        result = client.rename(
            self.tab._current_protocol.lower(), server, port, username, password, old, new,
            encoding=self.tab.encoding_var.get())
        self.tab.after(0, lambda: self._op_done(result, tr('ro.rename')))

    # ── 新建文件夹 ──

    def new_folder(self):
        if not self.is_ftp_connected():
            Toast.warning(self.tab, tr('ro.mkdirUnsupported'))
            return
        dir_name = simpledialog.askstring(tr('ro.newFolder'), tr('ro.folderName'), parent=self.tab)
        if not dir_name:
            return
        new_path = self.tab._current_path.rstrip("/") + "/" + dir_name
        self.set_ops_state(True)
        threading.Thread(target=self._mkdir_thread, args=(new_path,), daemon=True).start()

    def _mkdir_thread(self, path):
        server, port = self.tab._parse_server(self.tab._current_server, self._get_default_port())
        username = self.tab.username_var.get().strip() or "anonymous"
        password = self.tab.password_var.get()
        client = self._get_client()
        result = client.mkdir(
            self.tab._current_protocol.lower(), server, port, username, password, path,
            encoding=self.tab.encoding_var.get())
        self.tab.after(0, lambda: self._op_done(result, tr('ro.newFolder')))

    # ── 操作结果 ──

    def _op_done(self, result, op_name):
        if result["success"]:
            logger.info(tr('ro.remoteSuccess', op=op_name))
            self.tab.browse_share(self.tab._current_share, self.tab._current_path)
        else:
            self.set_ops_state(False)
            messagebox.showerror(tr('ro.opFailed', op=op_name), result.get('error', tr('rm.unknownError')), parent=self.tab)

    def _multi_op_done(self, ok, total, op_name):
        logger.info(tr('ro.multiSuccess', op=op_name, ok=ok, total=total))
        if ok == total:
            self.tab.browse_share(self.tab._current_share, self.tab._current_path)
        else:
            self.set_ops_state(False)
            Toast.warning(self.tab, tr('ro.itemsSuccess', ok=ok, total=total, op=op_name))
