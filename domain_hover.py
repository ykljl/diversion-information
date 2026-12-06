"""表格中的域名和场景评分悬浮提示。"""

# Python 自带 Tkinter，用不可焦点的小窗口显示纯文本。
import tkinter as tk
from tkinter import ttk
import webbrowser

from sites import official_url


class DomainHover:
    """服务列显示官网链接，纯净度列显示本轮场景建议。"""

    def __init__(self, tree: ttk.Treeview, hosts: set[str], purity_hint):
        self.tree = tree
        self.hosts = hosts
        self.purity_hint = purity_hint
        self.column = ""
        self.item = ""
        self.timer = None
        self.popup = None
        self.leave_timer = None
        tree.bind("<Motion>", self.move, add="+")
        tree.bind("<Leave>", self.schedule_leave, add="+")
        for event in ("<ButtonPress>", "<MouseWheel>", "<Unmap>"):
            tree.bind(event, self.clear, add="+")

    def clear(self, _event=None) -> None:
        """取消等待并关闭提示，滚动和切换分类时调用。"""
        self.cancel_leave()
        if self.timer is not None:
            self.tree.after_cancel(self.timer)
            self.timer = None
        if self.popup is not None:
            self.popup.destroy()
            self.popup = None
        self.item = ""
        self.column = ""

    def cancel_leave(self, _event=None) -> None:
        """经过服务列和浮层之间的间隙时给鼠标留出过渡时间。"""
        if self.leave_timer is not None:
            self.tree.after_cancel(self.leave_timer)
            self.leave_timer = None

    def schedule_leave(self, _event=None) -> None:
        """鼠标离开后收起提示，进入链接则取消收起。"""
        self.cancel_leave()
        self.leave_timer = self.tree.after(320, self.clear)

    def open_site(self, _event=None) -> None:
        """只在用户点击时打开已知服务官网。"""
        if self.item:
            webbrowser.open(official_url(self.item))
        self.clear()

    def move(self, event) -> None:
        """识别鼠标所在站点，只在离开旧站点时重新计时。"""
        row = self.tree.identify_row(event.y)
        column = self.tree.identify_column(event.x)
        item = row if row in self.hosts and column in ("#0", "#3") else ""
        if item == self.item and column == self.column:
            self.cancel_leave()
            return
        if not item and self.popup is not None:
            if self.leave_timer is None:
                self.schedule_leave()
            return
        self.clear()
        if item:
            self.item, self.column = item, column
            self.timer = self.tree.after(440, self.show)

    def show(self) -> None:
        """重新确认鼠标仍停在同一个服务行，再把提示放在指针旁。"""
        self.timer = None
        x, y = self.tree.winfo_pointerxy()
        local_x, local_y = x - self.tree.winfo_rootx(), y - self.tree.winfo_rooty()
        if not self.item or self.tree.identify_column(local_x) != self.column or self.tree.identify_row(local_y) != self.item:
            return
        message = self.item + "  ↗" if self.column == "#0" else self.purity_hint(self.item)
        if not message:
            return
        self.popup = tk.Toplevel(self.tree)
        self.popup.overrideredirect(True)
        self.popup.attributes("-topmost", True)
        is_link = self.column == "#0"
        link = tk.Label(self.popup, text=message, padx=12, pady=8, background="#173441",
                        foreground="#ffffff", cursor="hand2" if is_link else "arrow",
                        font=("Microsoft YaHei UI", 10, "underline") if is_link else ("Microsoft YaHei UI", 10),
                        justify="left")
        link.pack()
        link.bind("<Enter>", self.cancel_leave)
        link.bind("<Leave>", self.schedule_leave)
        if is_link:
            link.bind("<Button-1>", self.open_site)
        self.popup.update_idletasks()
        left = min(x + 14, self.tree.winfo_vrootwidth() - self.popup.winfo_reqwidth())
        top = min(y + 18, self.tree.winfo_vrootheight() - self.popup.winfo_reqheight())
        self.popup.geometry(f"{left:+d}{top:+d}")
