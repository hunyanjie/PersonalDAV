"""启动画面：在主窗口创建前立即显示，并展示后台初始化进度。"""

from __future__ import annotations

import tkinter as tk
from tkinter import font as tkfont
from ui.i18n import tr


class SplashScreen:
    """轻量启动画面，使用 Canvas 绘制并带平滑进度条动画。"""

    WIDTH = 460
    HEIGHT = 270
    BRAND = "#2563eb"
    BRAND_LIGHT = "#93c5fd"
    TRACK = "#e8eef8"
    TITLE = "#1e293b"
    MUTED = "#64748b"
    STATUS = "#334155"

    def __init__(self, root: tk.Tk, app_name: str = "PersonalDAV",
                 version: str = "", message: str = ""):
        if not message:
            message = tr('splash.starting')
        self.root = root
        self._target = 0.04
        self._current = 0.04
        self._phase = 0
        self._status = message
        self._after_id = None
        self._closed = False
        self._fill_id = None
        self._shimmer_id = None

        families = set(tkfont.families(root))
        for name in ("Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", "Segoe UI"):
            if name in families:
                self._font_family = name
                break
        else:
            self._font_family = "TkDefaultFont"

        win = tk.Toplevel(root)
        self.win = win
        win.overrideredirect(True)
        try:
            win.attributes("-topmost", True)
        except tk.TclError:
            pass
        x = max(0, (win.winfo_screenwidth() - self.WIDTH) // 2)
        y = max(0, (win.winfo_screenheight() - self.HEIGHT) // 2 - 30)
        win.geometry(f"{self.WIDTH}x{self.HEIGHT}+{x}+{y}")
        win.configure(bg="#dbe4f3")

        self.canvas = tk.Canvas(
            win, width=self.WIDTH - 2, height=self.HEIGHT - 2,
            bg="#ffffff", highlightthickness=0, bd=0,
        )
        self.canvas.pack(padx=1, pady=1)

        self._draw_static(app_name, version)
        self._draw_dynamic()
        self._tick()

    def _font(self, size: int, weight: str = "normal"):
        return (self._font_family, size, weight)

    def _draw_static(self, app_name: str, version: str):
        c = self.canvas
        # 顶部品牌色细条
        c.create_rectangle(0, 0, self.WIDTH, 4, fill=self.BRAND, outline="")
        # Logo
        c.create_oval(32, 32, 72, 72, fill=self.BRAND, outline="")
        c.create_text(52, 52, text="P", fill="#ffffff", font=self._font(18, "bold"))
        # 标题与版本
        c.create_text(84, 44, text=app_name, anchor="w", fill=self.TITLE,
                      font=self._font(18, "bold"))
        subtitle = tr('splash.subtitle') + (f' · v{version}' if version else '')
        c.create_text(85, 68, text=subtitle, anchor="w", fill=self.MUTED,
                      font=self._font(10))
        # 状态文字（允许换行，避免长文案被裁切）
        self._status_id = c.create_text(32, 122, text=self._status, anchor="nw",
                                        width=self.WIDTH - 64, justify="left",
                                        fill=self.STATUS, font=self._font(11))
        # 进度条轨道
        self._bar_x0 = 32
        self._bar_x1 = self.WIDTH - 32
        self._bar_y0 = 186
        self._bar_y1 = 196
        c.create_rectangle(self._bar_x0, self._bar_y0, self._bar_x1, self._bar_y1,
                           fill=self.TRACK, outline="")
        # 百分比
        self._percent_id = c.create_text(self._bar_x1, 168, text="0%", anchor="e",
                                         fill=self.MUTED, font=self._font(10))
        # 底部提示（自动换行，触发多行排版）
        c.create_text(32, 214, text=tr('splash.firstRun'),
                      anchor="nw", width=self.WIDTH - 64, justify="left",
                      fill="#94a3b8", font=self._font(9))

    def _draw_dynamic(self):
        c = self.canvas
        if self._fill_id is not None:
            c.delete(self._fill_id)
            self._fill_id = None
        if self._shimmer_id is not None:
            c.delete(self._shimmer_id)
            self._shimmer_id = None
        width = self._bar_x1 - self._bar_x0
        filled = max(0, int(width * max(0.0, min(1.0, self._current))))
        if filled > 0:
            self._fill_id = c.create_rectangle(
                self._bar_x0, self._bar_y0, self._bar_x0 + filled, self._bar_y1,
                fill=self.BRAND, outline="",
            )
            # 进度条上的流动高光
            seg = 40
            shim_width = min(seg, filled)
            travel = max(1, width + shim_width)
            shim_x = self._bar_x0 + (self._phase * 6) % travel
            left = max(self._bar_x0, min(shim_x, self._bar_x0 + filled - shim_width))
            right = min(self._bar_x0 + filled, left + shim_width)
            if right > left:
                self._shimmer_id = c.create_rectangle(
                    left, self._bar_y0, right, self._bar_y1,
                    fill=self.BRAND_LIGHT, outline="",
                )
        c.itemconfigure(self._status_id, text=self._status)
        c.itemconfigure(self._percent_id, text=f"{int(round(self._current * 100))}%")

    def _tick(self):
        if self._closed:
            return
        diff = self._target - self._current
        if abs(diff) < 0.002:
            self._current = self._target
        else:
            self._current += diff * 0.18
        self._phase += 1
        self._draw_dynamic()
        try:
            self._after_id = self.win.after(30, self._tick)
        except tk.TclError:
            self._after_id = None

    def set_progress(self, value: float, text: str | None = None):
        """设置目标进度（0~1）和状态文字；动画会在后续帧平滑追上。"""
        if self._closed:
            return
        self._target = max(0.0, min(1.0, float(value)))
        if text:
            self._status = text

    def update_now(self):
        """立即刷新一次画面（主线程即将执行耗时构建前调用）。"""
        try:
            self._draw_dynamic()
            self.win.update_idletasks()
        except tk.TclError:
            pass

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self._after_id is not None:
            try:
                self.win.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None
        try:
            self.win.destroy()
        except tk.TclError:
            pass
