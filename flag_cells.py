"""显示地址归属地的 PNG 旗帜。图标来自随程序分发的本地资源。"""

# Python 标准库：Path 定位图标；Tkinter 提供表格及透明 PNG 图像。
from pathlib import Path
import tkinter as tk
from tkinter import ttk


class FlagCells:
    """把小图标放入 Treeview 的归属地列，文本和选中状态仍由表格控制。"""

    def __init__(self, tree: ttk.Treeview):
        self.tree = tree
        self.directory = Path(__file__).with_name("flags")
        self.images = {}
        self.countries = {}
        self.labels = {}
        self.scheduled = False
        for signal in ("<Configure>", "<B1-Motion>", "<ButtonRelease-1>", "<<TreeviewOpen>>",
                       "<<TreeviewClose>>", "<<TreeviewSelect>>"):
            self.tree.bind(signal, self.refresh, add="+")

    def icon(self, code: str) -> tk.PhotoImage | None:
        """根据两字母国家或地区代码返回缓存图像，未知地区返回空值。"""
        code = code.lower()
        if len(code) != 2 or not code.isascii() or not code.isalpha():
            return None
        if code not in self.images:
            try:
                source = tk.PhotoImage(master=self.tree, file=self.directory / f"{code}.png")
                scale = max(1, (source.width() + 19) // 20, (source.height() + 15) // 16)
                self.images[code] = source.subsample(scale, scale)
            except tk.TclError:
                self.images[code] = None
        return self.images[code]

    def location(self, host: str, codes: tuple[str, ...], text: str) -> str:
        """登记此行的旗帜，并在归属地文本前留出图标空间。"""
        icons = tuple(image for code in dict.fromkeys(codes) if (image := self.icon(code)) is not None)
        self.countries[host] = icons
        self.refresh()
        return "\u3000\u2009" * (2 * len(icons)) + text if icons else text

    def reset(self) -> None:
        """清空旧行。随后重新登记当前分类中的站点。"""
        self.countries.clear()
        self.refresh()

    def refresh(self, _event=None) -> None:
        """等表格完成布局后执行一次重绘，合并连续的滚动或刷新事件。"""
        if not self.scheduled:
            self.scheduled = True
            self.tree.after_idle(self.paint)

    def paint(self) -> None:
        """根据可见区域和行高摆放 PNG，并在滚动时隐藏离开视图的图标。"""
        self.scheduled = False
        selected = set(self.tree.selection())
        style = ttk.Style(self.tree)
        normal = style.lookup("Treeview", "background") or "#ffffff"
        selection = style.lookup("Treeview", "background", ("selected",)) or "#4a6984"
        visible = set()
        for host, icons in self.countries.items():
            if not icons:
                continue
            cell = self.tree.bbox(host, "location")
            if not cell:
                continue
            x, y, width, height = cell
            for index, flag in enumerate(icons):
                left = x + 5 + 23 * index
                top = y + (height - flag.height()) // 2
                if left + flag.width() > x + width or self.tree.identify_region(left, top) != "cell":
                    break
                key = (host, index)
                visible.add(key)
                label = self.labels.get(key)
                if label is None:
                    label = tk.Label(self.tree, borderwidth=0, highlightthickness=0, padx=0, pady=0)
                    label.bind("<Button-1>", lambda _, item=host: self.tree.selection_set(item))
                    label.bind("<MouseWheel>", lambda event: self.tree.event_generate("<MouseWheel>", delta=event.delta))
                    self.labels[key] = label
                label.configure(image=flag, background=selection if host in selected else normal)
                label.place(x=left, y=top, width=flag.width(), height=flag.height())
        for key, label in self.labels.items():
            if key not in visible:
                label.place_forget()
