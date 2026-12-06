"""分流检测桌面界面与命令行入口。"""

# Python 标准库：Queue 把扫描结果安全地送回界面线程，Thread 让窗口保持响应。
from queue import Empty, Queue
from threading import Thread
# Python 标准库：csv 提供 CSV 格式异常，Path 指向用户选择的文件。
import csv
from pathlib import Path
import sys
# Python 自带的 Tkinter 创建窗口、表格、文件对话框及中文提示。
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import webbrowser
# 项目模块负责网站清单、网络请求和 DNS 证据读取。
from sites import SITES, official_url
from scan import ScanDetails, collect
from flag_cells import FlagCells
from domain_hover import DomainHover
from ip_quality import risk_grade
from quality_site import QualitySite, REFERENCE_RATIOS
from scenario_policy import assess_scenes
from probe import Result, local_proxy
from dns_evidence import dns_label, load_evidence

# 按网站所属类别组织清单。出口归属地在检测结果列单独显示。
REGION_GROUPS = (
    ("国内", (("国内", "国内"),)),
    ("国外", (("谷歌", "谷歌"), ("人工智能", "人工智能"),
             ("媒体社交", "媒体社交"), ("开发", "开发"), ("国际", "其他国际网站"))),
)
FILTERS = {"全部网站": None, "国内": ("国内",), "国外": tuple(group for group, _ in REGION_GROUPS[1][1])}
FILTERS.update({f"国外 · {label}": (group,) for group, label in REGION_GROUPS[1][1]})

MODES = ("系统静态代理", "本机网络／虚拟网卡", "本机代理端口")
# 每种说明与 probe.proxy_for 的连接选择保持一致。
MODE_HINTS = {
    MODES[0]: "读取 Windows 手动代理或代理环境变量，遵循绕过设置。未配置时走本机网络。自动代理脚本（PAC）不在此模式处理。",
    MODES[1]: "走本机网络路由。开启了虚拟网卡（TUN）时，由它接管匹配的流量。",
    MODES[2]: "使用代理客户端显示的 HTTP 或 SOCKS5 端口，例如 http://127.0.0.1:7890。",
}
HELP = """Clash Verge 可用时，软件会自动读取本轮 Mihomo 日志。
「观测到应答」来自本轮网站请求的日志；「逐域对照」是同一内核另发的 DNS 查询。
「命中缓存」和「主解析池配置」说明缓存或配置情况。
同节点对照用于估计未回显站点的出口；目标站点仍可能看到不同公网地址。

Windows 可在管理员终端启用 DNS 客户端日志，然后重新检测：

wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true

关闭日志时将命令末尾改为 /e:false。日志由 Windows 写入系统事件日志，可能包含其他程序查询的域名。工具只读取检测时段的查询发送事件。

若使用代理侧 DNS 或命中缓存，Windows 可能没有本次查询记录。可用「导入证据」加载从代理或路由器日志核实的逐域结果，格式见 README.md。

使用虚拟网卡模式时选择「本机网络／虚拟网卡」。使用代理客户端的本地监听端口时，选择「本机代理端口」并填写客户端显示的端口。系统静态代理模式读取环境变量或 Windows 手动代理设置，自动代理脚本需改用本机代理端口。
"""


# 用本次 HTTPS 响应耗时划分质量，单位为毫秒。
SLOW_MS = 1500
VERY_SLOW_MS = 3500
QUALITY = {
    "good": ("#168346", "连通良好"),
    "slow": ("#ba7900", "较慢或响应受限"),
    "bad": ("#c52f38", "过慢、服务异常或连接失败"),
    "pending": ("#8a98a1", "待检测"),
}


def quality_for(result: Result | None) -> str:
    """返回状态圆点类型。HTTP 跳转视为可连通，拒绝或限流显示为黄色。"""
    if result is None:
        return "pending"
    if result.ms is None or result.ms >= VERY_SLOW_MS or result.http_status >= 500:
        return "bad"
    if result.ms >= SLOW_MS or result.http_status >= 400:
        return "slow"
    return "good"


def make_dot(root: tk.Tk, color: str) -> tk.PhotoImage:
    """生成透明背景的状态圆点，供站点行和图例使用。"""
    size = 12
    center = (size - 1) / 2
    dot = tk.PhotoImage(master=root, width=size, height=size)
    for y in range(size):
        for x in range(size):
            if (x - center) ** 2 + (y - center) ** 2 <= 25:
                dot.put(color, (x, y))
    return dot


class App:
    """保存一轮检测的界面状态。窗口控件只由主线程更新。"""

    def __init__(self, root: tk.Tk):
        """创建主窗口 root 内的网络设置、出口汇总、列表和提示。"""
        self.root = root
        self.scan = ScanDetails()
        self.results = {}
        self.evidence = {}
        self.quality_site = QualitySite()

        self.updates = Queue()
        self.running = False
        # 持有图像引用，确保 Tkinter 圆点在表格刷新后仍可见。
        self.dots = {kind: make_dot(root, color) for kind, (color, _) in QUALITY.items()}
        root.title("网络分流测试")
        root.geometry("1230x760")
        root.minsize(830, 510)
        root.configure(background="#edf3f7")
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(".", font=("Microsoft YaHei UI", 10), background="#edf3f7")
        style.configure("Treeview", rowheight=29, background="#ffffff", fieldbackground="#ffffff", foreground="#172e41")
        style.configure("Treeview.Heading", background="#d9e8f0", foreground="#172e41", padding=6)
        style.configure("Accent.TButton", background="#176866", foreground="#ffffff", padding=(10, 5))
        style.map("Accent.TButton", background=[("active", "#227d78"), ("disabled", "#637e82")])
        main = ttk.Frame(root, padding=21)
        main.pack(fill="both", expand=True)
        ttk.Label(main, text="网络分流测试", font=("Microsoft YaHei UI", 23, "bold"), foreground="#163349").pack(anchor="w")
        self.summary = tk.StringVar(value="点击「开始检测」查看出口汇总。")
        ttk.Label(main, textvariable=self.summary, wraplength=1000, padding=(0, 10)).pack(anchor="w")
        identity_bar = ttk.Frame(main, padding=(0, 0, 0, 8))
        identity_bar.pack(fill="x")
        self.identity = tk.StringVar(value="本机地址与直连公网将在检测后显示。")
        ttk.Label(identity_bar, textvariable=self.identity).pack(side="left")
        self.direct_label = ttk.Label(identity_bar, compound="left", wraplength=640)
        self.direct_label.pack(side="left", padx=(10, 0))
        bar = ttk.Frame(main)
        bar.pack(fill="x", pady=(0, 10))
        self.mode = tk.StringVar(value=MODES[1])
        mode_box = ttk.Combobox(bar, state="readonly", values=MODES, textvariable=self.mode, width=17)
        mode_box.pack(side="left")
        self.proxy = ttk.Entry(bar, width=25)
        mode_box.bind("<<ComboboxSelected>>", self.switch_mode)
        self.group_label = ttk.Label(bar, text="分类")
        self.group_label.pack(side="left", padx=(12, 4))
        self.group = tk.StringVar(value="全部网站")
        group_box = ttk.Combobox(bar, state="readonly", textvariable=self.group, values=tuple(FILTERS), width=19)
        group_box.pack(side="left")
        group_box.bind("<<ComboboxSelected>>", lambda _: self.render(reset_scroll=True))
        self.run_button = ttk.Button(bar, width=10, text="开始检测", command=self.start, style="Accent.TButton")
        self.run_button.pack(side="left", padx=8)
        self.scan_complete = ttk.Label(bar, text="检测完成", foreground="#176866")
        self.import_button = ttk.Button(bar, text="导入证据", command=self.import_evidence)
        self.import_button.pack(side="left")
        ttk.Button(bar, text="DNS 说明", command=lambda: messagebox.showinfo("DNS 说明", HELP)).pack(side="left", padx=5)
        self.mode_hint = tk.StringVar(value=MODE_HINTS[self.mode.get()])
        ttk.Label(main, textvariable=self.mode_hint, wraplength=770, foreground="#38566b").pack(anchor="w", pady=(0, 7))
        self.status = tk.StringVar(value="就绪。选择分类可单独检测，例如「国外 · 谷歌」。")
        ttk.Label(main, textvariable=self.status, wraplength=770).pack(anchor="w", pady=(0, 8))

        legend = ttk.Frame(main)
        legend.pack(fill="x", pady=(0, 7))
        # 阈值和状态判定共用常量，修改时图例会同步更新。
        slow = f"{SLOW_MS / 1000:g}"
        very_slow = f"{VERY_SLOW_MS / 1000:g}"
        notes = (
            ("good", f"绿色 · 正常响应或跳转，少于 {slow} 秒"),
            ("slow", f"黄色 · {slow} 秒至不足 {very_slow} 秒，或 HTTP 4xx"),
            ("bad", f"红色 · 连接失败、HTTP 5xx，或达到 {very_slow} 秒"),
            ("pending", "灰色 · 尚未检测"),
        )
        for index, (kind, label) in enumerate(notes):
            ttk.Label(legend, text=label, image=self.dots[kind], compound="left",
                      padding=(0, 0, 18, 2)).grid(row=index // 2, column=index % 2, sticky="w")

        ttk.Label(main, text="人机比按 ASN；悬停纯净度查看场景评分。% 为风险系数，/100 为纯净分，* 表示覆盖不全。",
                  padding=(0, 0, 0, 6)).pack(anchor="w")
        frame = ttk.Frame(main)
        frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(frame, columns=("endpoint", "traffic", "purity", "location", "status", "latency"), selectmode="browse")
        for key, title, width, minimum in (
            ("#0", "服务", 178, 135), ("endpoint", "出口 IP", 175, 137),
            ("traffic", "人机流量比（人／机）", 184, 150), ("purity", "IP 纯净度", 150, 122),
            ("location", "地址归属地", 215, 130), ("status", "响应状态", 195, 140), ("latency", "耗时", 88, 72),
        ):
            self.tree.heading(key, text=title, anchor="w")
            self.tree.column(key, width=width, minwidth=minimum, stretch=key != "latency")
        self.tree.tag_configure("region", background="#d9e8f0", foreground="#163349",
                                font=("Microsoft YaHei UI", 10, "bold"))
        self.tree.tag_configure("category", background="#e7eff4", foreground="#37576c",
                                font=("Microsoft YaHei UI", 10, "bold"))
        self.tree.tag_configure("dns", background="#eff5f8", foreground="#37576c")
        self.flags = FlagCells(self.tree)
        self.hover = DomainHover(self.tree, {site.host for site in SITES}, self.scenario_hint)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)

        def sync_scroll(first: str, last: str) -> None:
            """更新滚动条，同时让旗帜跟随可见行移动。"""
            scroll.set(first, last)
            self.hover.clear()
            self.flags.refresh()

        horizontal = ttk.Scrollbar(frame, orient="horizontal", command=self.tree.xview)

        def sync_horizontal(first: str, last: str) -> None:
            """同步横向滚动的位置及旗帜和域名提示。"""
            horizontal.set(first, last)
            self.hover.clear()
            self.flags.refresh()

        self.tree.configure(yscrollcommand=sync_scroll, xscrollcommand=sync_horizontal)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        self.details = tk.StringVar(value="悬停服务名可点域名打开官网。点 IP 复制，点指标打开质量网页。")
        self.tree.bind("<<TreeviewSelect>>", self.show_details)
        footer = ttk.Frame(main)
        footer.pack(fill="x")
        self.quality_button = ttk.Button(footer, text="打开 IP 质量网页", command=self.show_quality, state="disabled")
        self.quality_button.pack(side="right", padx=(8, 0), pady=5)
        self.detail_label = ttk.Label(footer, textvariable=self.details, wraplength=780,
                                      padding=(0, 8), compound="left")
        self.detail_label.pack(side="left", fill="x", expand=True)
        self.tree.bind("<ButtonRelease-1>", self.open_table_action, add="+")
        self.action_menu = tk.Menu(self.tree, tearoff=False)
        self.tree.bind("<Button-3>", self.open_actions, add="+")
        self.tree.bind("<Control-c>", lambda _: self.copy_selected_ip())
        self.tree.bind("<Double-1>", self.open_official_from_table, add="+")
        self.render()

    def switch_mode(self, _event) -> None:
        """按所选模式显示地址框和提示，保留用户上次输入的端口。"""
        mode = self.mode.get()
        self.mode_hint.set(MODE_HINTS[mode])
        if mode == MODES[2]:
            self.proxy.pack(side="left", padx=(6, 0), before=self.group_label)
            if not self.proxy.get():
                self.proxy.insert(0, "http://127.0.0.1:7890")
        else:
            self.proxy.pack_forget()

    def visible(self) -> tuple:
        """按国内及国外子类的显示顺序返回所选网站，供表格与检测使用。"""
        allowed = FILTERS[self.group.get()]
        return tuple(
            site for _, groups in REGION_GROUPS for group, _ in groups
            if allowed is None or group in allowed
            for site in SITES if site.group == group
        )

    def render(self, reset_scroll: bool = False) -> None:
        """重画地区和类别树，并在同一分类更新时恢复展开与滚动状态。"""
        position = 0 if reset_scroll else self.tree.yview()[0]
        selected = () if reset_scroll else self.tree.selection()
        open_state = {}

        def remember(parent: str) -> None:
            """递归记录已有目录及网站的展开状态。"""
            for item in self.tree.get_children(parent):
                children = self.tree.get_children(item)
                if children:
                    open_state[item] = self.tree.item(item, "open")
                    remember(item)

        if not reset_scroll:
            remember("")
        self.hover.clear()
        self.tree.delete(*self.tree.get_children())
        self.flags.reset()
        targets = self.visible()
        for region, categories in REGION_GROUPS:
            region_sites = tuple(site for site in targets if site.group in dict(categories))
            if not region_sites:
                continue
            region_id = f"region:{region}"
            self.tree.insert("", "end", iid=region_id, text=f"{region}（{len(region_sites)}）",
                             open=open_state.get(region_id, True), tags=("region",))
            for group, label in categories:
                sites = tuple(site for site in region_sites if site.group == group)
                if not sites:
                    continue
                parent = region_id
                if region == "国外":
                    parent = f"category:{group}"
                    self.tree.insert(region_id, "end", iid=parent, text=f"{label}（{len(sites)}）",
                                     open=open_state.get(parent, True), tags=("category",))
                for site in sites:
                    # 站点默认只显示结果行，手动展开的 DNS 在同一视图刷新时保留。
                    self.tree.insert(parent, "end", iid=site.host, text=site.name,
                                     open=open_state.get(site.host, False))
                    self.tree.insert(site.host, "end", iid=site.host + ":dns", text="DNS／出口来源", tags=("dns",))
                    self.update_row(site)
        self.tree.yview_moveto(position)
        if selected and self.tree.exists(selected[0]):
            self.tree.selection_set(selected[0])

    def outlets_for(self, host: str) -> tuple[tuple[tuple[str, str], ...], str]:
        """返回该站点的出口及证据来源，优先使用可验证的站点回显。"""
        result = self.results.get(host)
        if result and result.egress:
            return ((result.egress, result.region),), "站点回显"
        _, imported = self.evidence.get(host, ("", ""))
        if imported:
            return ((imported, ""),), "导入证据"
        return self.scan.addresses.get(host, ((), ""))

    def ratio_for(self, address: str) -> tuple[float, float] | None:
        """按 ASN 查询统计，并优先保留用户核对后录入的比例。"""
        asn = self.scan.asns.get(address)
        return self.scan.ratios.get(asn)

    def update_row(self, site) -> None:
        """刷新该站点的摘要行及默认折叠的证据行。"""
        if not self.tree.exists(site.host):
            return
        result = self.results.get(site.host, Result("待检测"))
        imported_dns, _ = self.evidence.get(site.host, ("", ""))
        outlets, source = self.outlets_for(site.host)
        ip = "本轮无出口证据" if site.host in self.results else "待检测"
        traffic, purity = "—", "—"
        if outlets:
            address = outlets[0][0]
            ip = address
            ratio = self.ratio_for(address)
            score = self.scan.purity.get(address)
            estimated = self.scan.ipnet.get(address)
            if ratio:
                stale = "（缓存）" if self.scan.traffic_meta.get(self.scan.asns.get(address), {}).get("stale") else ""
                traffic = f"{ratio[0]:.2f}%／{ratio[1]:.2f}%{stale}"
            elif reference := REFERENCE_RATIOS.get(self.scan.asns.get(address)):
                traffic = f"{reference[0]:.2f}%／{reference[1]:.2f}%（参考）"
            else:
                traffic = "暂无实测"
            if score is not None:
                grade, _ = risk_grade(score, "IPPure")
                purity = f"{score:g}% {grade}"
            elif estimated is not None:
                value, complete = estimated
                grade, _ = risk_grade(value, "IPNET")
                purity = f"{value:g}/100 {grade}{'*' if not complete else ''}"
            else:
                purity = "未评分"
            if len(outlets) > 1:
                ip += f"  +{len(outlets) - 1}"
                traffic, purity = "查看各出口", "查看各出口"
        locations = "；".join(dict.fromkeys(self.scan.location(address, region) for address, region in outlets))
        locations_codes = tuple(self.scan.country(address, region) for address, region in outlets)
        dns = dns_label(self.scan.windows.get(site.host, set()), result.pid)
        if site.host in self.results:
            fake_peer = result.peer.startswith(("198.18.", "198.19."))
            proxy_observed = bool(self.scan.candidates or self.scan.observed.routes
                                  or site.host in self.scan.observed.answers or site.host in self.scan.diagnostic.answers)
            if proxy_observed:
                tun_dns = self.scan.machine.tun_dns if fake_peer else ""
                core_dns = self.scan.dns(site.host, tun_dns)
                dns = "；".join(part for part in (core_dns, dns) if part)
            dns = dns or "本轮无上游证据"
        if imported_dns:
            dns = "；".join(part for part in (f"{imported_dns}（导入证据）", dns) if part)
        quality = quality_for(self.results.get(site.host))
        locations = self.flags.location(site.host, locations_codes, locations)
        self.tree.item(site.host, image=self.dots[quality],
                       values=(ip, traffic, purity, locations, result.status,
                               f"{result.ms} 毫秒" if result.ms is not None else "—"))
        title = "代理连接对端" if result.proxied else "虚拟网卡地址" if result.peer.startswith(("198.18.", "198.19.")) else "连接对端"
        peer = f"{title} {result.peer}" if result.peer else ""
        self.tree.item(site.host + ":dns", values=(dns or "待检测", "", "", source, peer, ""))

    def start(self) -> None:
        """校验代理输入、清空上一轮证据，并开启后台检测。"""
        mode = self.mode.get()
        try:
            proxy = local_proxy(self.proxy.get()) if mode == MODES[2] else ""
        except ValueError as error:
            messagebox.showerror("代理地址有误", str(error))
            return
        self.results.clear()
        self.scan = ScanDetails()
        self.identity.set("正在识别本机网卡和直连公网……")
        self.direct_label.configure(text="", image="")
        self.detail_label.configure(image="")
        self.quality_button.state(["disabled"])
        self.evidence.clear()
        self.details.set("悬停服务名可点域名打开官网。点 IP 复制，点指标打开质量网页。")
        self.running = True
        self.scan_complete.pack_forget()
        self.run_button.configure(text="检测中")
        self.run_button.state(["disabled"])
        self.import_button.state(["disabled"])
        targets = self.visible()
        self.total = len(targets)
        self.status.set(f"正在检测 0／{self.total}")
        self.summary.set("正在收集网站出口 IP……")
        self.render(reset_scroll=True)
        Thread(target=collect, args=(targets, mode, proxy, self.updates), daemon=True).start()
        self.root.after(100, self.poll)

    def poll(self) -> None:
        """处理后台消息并更新进度。全部完成后允许再测。"""
        try:
            while True:
                site, data = self.updates.get_nowait()
                if site is None:
                    self.scan = data
                    lan = "、".join(data.machine.lan) or "未识别"
                    direct = "；".join(f"{address}（{data.location(address, region)}）" for address, region in data.direct)
                    self.identity.set(f"本机局域网 IP  {lan}")
                    countries = {data.country(address, region) for address, region in data.direct}
                    icon = self.flags.icon(next(iter(countries))) if len(countries) == 1 else None
                    self.direct_label.configure(text=f"  直连公网 IP  {direct or '本轮未确认直连出口'}",
                                                image=icon or "")
                    self.running = False
                    self.run_button.configure(text="开始检测")
                    self.scan_complete.pack(side="left", padx=(0, 8), before=self.import_button)
                    self.run_button.state(["!disabled"])
                    self.import_button.state(["!disabled"])
                    self.status.set(f"已检测 {self.total} 个网站。{data.note}")
                    self.render()
                    self.show_details()
                else:
                    self.results[site.host] = data
                    self.update_row(site)
                    if set(self.tree.selection()).intersection({site.host, site.host + ":dns"}):
                        self.show_details()
                    if len(self.results) == self.total:
                        self.status.set("网站请求完成，正在补充出口、归属地和可用的 IP 指标……")
                    else:
                        self.status.set(f"正在检测 {len(self.results)}／{self.total}")
                self.update_summary()
        except Empty:
            if self.running:
                self.root.after(100, self.poll)

    def update_summary(self) -> None:
        """按确切地址统计每个出口覆盖的站点数。"""
        counts = {}
        for site in SITES:
            result = self.results.get(site.host)
            _, imported = self.evidence.get(site.host, ("", ""))
            address = (result.egress if result else "") or imported
            if address:
                counters = counts.setdefault(address, [0, 0])
                counters[0] += 1
                continue
            samples, _ = self.scan.addresses.get(site.host, ((), ""))
            for sample, _ in samples:
                counters = counts.setdefault(sample, [0, 0])
                counters[1] += 1
        preview = "　".join(f"{ip}（{actual + reference} 站）"
                            for ip, (actual, reference) in list(counts.items())[:6])
        if len(counts) > 6:
            preview += f"　共 {len(counts)} 个地址，完整结果见各站点。"
        self.summary.set(f"出口汇总　{preview or '暂未观测到出口地址'}")

    def show_details(self, _event=None) -> None:
        """在底部显示选中服务的完整地址、出口证据、DNS 和路由。"""
        selection = self.tree.selection()
        host = selection[0].removesuffix(":dns") if selection else ""
        if not self.tree.exists(host + ":dns"):
            self.detail_label.configure(image="")
            self.quality_button.state(["disabled"])
            self.details.set("悬停服务名可点域名打开官网。点 IP 复制，点指标打开质量网页。")
            return
        outlets, source = self.outlets_for(host)
        self.quality_button.state(["!disabled"] if outlets else ["disabled"])
        icons = self.flags.countries.get(host, ())
        self.detail_label.configure(image=icons[0] if icons else "")
        _, _, _, location, status, latency = self.tree.item(host, "values")
        dns, _, _, _, peer, _ = self.tree.item(host + ":dns", "values")
        route = self.scan.route(host, self.results.get(host, Result("")))
        extras = [item for item in (location.strip(), f"命中路由 {route}" if route else "", peer,
                                    latency if latency != "—" else "") if item]
        result = self.results.get(host)
        imported_ip = self.evidence.get(host, ("", ""))[1]
        if result and result.egress and imported_ip and imported_ip != result.egress:
            extras.append(f"导入出口 {imported_ip} 与站点回显不同")
        addresses = "、".join(ip for ip, _ in outlets) or "暂无"
        evidence = f"（{source}）" if source else ""
        name = next(site.name for site in SITES if site.host == host)
        self.details.set(f"{name}　出口 {addresses}{evidence}　·　DNS {dns}\n{status}　" + "　·　".join(extras))

    def copy_ips(self, addresses: tuple[str, ...]) -> None:
        """复制原始出口 IP，每行一个，多出口都保留完整。"""
        if not addresses:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(addresses))
        self.status.set("已复制出口 IP" if len(addresses) == 1 else f"已复制 {len(addresses)} 个出口 IP")

    def copy_selected_ip(self):
        """支持键盘快捷键复制选中站点的全部出口。"""
        selection = self.tree.selection()
        if selection:
            outlets, _ = self.outlets_for(selection[0].removesuffix(":dns"))
            self.copy_ips(tuple(ip for ip, _ in outlets))
        return "break"

    def open_table_action(self, event):
        """点击出口地址复制，点击人机比或纯净度打开内置网站。"""
        if self.tree.identify_region(event.x, event.y) != "cell":
            return None
        row = self.tree.identify_row(event.y)
        outlets, _ = self.outlets_for(row)
        if not outlets:
            return None
        column = self.tree.identify_column(event.x)
        if column == "#1":
            self.copy_ips(tuple(ip for ip, _ in outlets))
        elif column in ("#2", "#3"):
            self.show_quality(outlets[0][0])
        return None

    def open_official_from_table(self, event):
        """双击服务名称可直接访问官网，箭头仍用于展开。"""
        if self.tree.identify_column(event.x) != "#0":
            return None
        row = self.tree.identify_row(event.y)
        if row in self.hover.hosts and self.tree.identify_element(event.x, event.y).rsplit(".", 1)[-1] in ("text", "image"):
            webbrowser.open(official_url(row))
            return "break"
        return None

    def open_actions(self, event):
        """右键提供逐个出口的复制、详情链接和官网入口。"""
        host = self.tree.identify_row(event.y).removesuffix(":dns")
        if host not in self.hover.hosts:
            return
        menu = self.action_menu
        menu.delete(0, "end")
        menu.add_command(label="打开服务官网 ↗", command=lambda: webbrowser.open(official_url(host)))
        outlets, _ = self.outlets_for(host)
        for address, _ in outlets:
            menu.add_command(label=f"复制 {address}", command=lambda ip=address: self.copy_ips((ip,)))
            menu.add_command(label=f"查看 {address} 的质量", command=lambda ip=address: self.show_quality(ip))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def quality_snapshot(self, address: str) -> dict:
        """收集一个出口的同轮证据，供悬浮提示和自有网页共用。"""
        snapshot = self.scan
        hosts = {}
        region = ""
        for host, result in self.results.items():
            outlets, source = self.outlets_for(host)
            matches = [code for ip, code in outlets if ip == address]
            if matches:
                region = region or matches[0]
                if result.egress == address and source == "站点回显" and result.http_status:
                    hosts[host] = result.http_status
        asn = snapshot.asns.get(address)
        return {"asn": asn, "ratio": self.ratio_for(address), "traffic": snapshot.traffic_meta.get(asn),
                "ippure": snapshot.purity.get(address), "location": snapshot.location(address, region),
                "intelligence": snapshot.intelligence.get(address), "observed": hosts,
                "country": snapshot.country(address, region)}

    def scenario_hint(self, host: str) -> str:
        """从本轮缓存直接生成悬浮推荐，鼠标停留时不联网。"""
        outlets, _ = self.outlets_for(host)
        if not outlets:
            return ""
        address = outlets[0][0]
        data = self.quality_snapshot(address)
        scenes = assess_scenes(data["intelligence"] or {}, data["observed"], scan_country=data["country"],
                               traffic=data["traffic"], ippure_risk=data["ippure"])
        lines = ["场景推荐（满分 10）"]
        previous = ""
        for item in scenes:
            category = item["category"]
            if category == "AI 应用" and previous != category:
                lines.append(category)
            previous = category
            score_text = f"{item['score']}/10" if item["score"] is not None else "—"
            indent = "  " if category == "AI 应用" else ""
            lines.append(f"{indent}{item['name']}　{score_text}　{item['status']}")
        if len(outlets) > 1:
            lines.append("显示首个出口，其他地址可从右键打开。")
        return "\n".join(lines)

    def show_quality(self, address: str = "") -> None:
        """在自己的质量网页查看选中出口，携带同轮的网络证据。"""
        if not address:
            selection = self.tree.selection()
            if selection:
                outlets, _ = self.outlets_for(selection[0].removesuffix(":dns"))
                address = outlets[0][0] if outlets else ""
        if address:
            self.quality_site.snapshots[address] = self.quality_snapshot(address)
            self.quality_site.open(address)

    def import_evidence(self) -> None:
        """导入经用户核实的 CSV，保留其证据来源标签。"""
        filename = filedialog.askopenfilename(title="选择 DNS 或出口证据", filetypes=[("证据表格", "*.csv")])
        if not filename:
            return
        try:
            self.evidence = load_evidence(Path(filename), {site.host for site in SITES})
        except (ValueError, OSError) as error:
            message = str(error) if type(error) is ValueError else "请确认文件可读，并使用 UTF-8 编码。"
            messagebox.showerror("导入失败", message)
            return
        except csv.Error:
            messagebox.showerror("导入失败", "请检查 CSV 分隔符和引号。")
            return
        self.render()
        self.update_summary()
        self.show_details()
        self.status.set(f"已导入 {len(self.evidence)} 个域名的证据。本轮重测会清空导入数据。")


def main() -> int:
    """默认启动中文桌面窗口。传入 --site 可在终端练习单站检测。"""
    if sys.argv[1:]:
        if len(sys.argv) != 3 or sys.argv[1] != "--site":
            print("用法：py -3.13 -B app.py --site www.google.com")
            return 2
        site = next((site for site in SITES if site.host == sys.argv[2].lower()), None)
        if site is None:
            print("站点不在检测清单中，请检查域名。")
            return 2
        updates = Queue()
        collect((site,), MODES[1], "", updates)
        _, result = updates.get_nowait()
        _, details = updates.get_nowait()
        samples, source = details.addresses.get(site.host, ((), ""))
        print(f"网站 {site.name}（{site.host}）")
        if result.egress:
            print(f"出口 IP {result.egress}（站点回显） {details.location(result.egress, result.region)}")
        elif samples:
            for address, region in samples:
                print(f"出口 IP {address}（{source}） {details.location(address, region)}")
        else:
            print("本轮无出口证据")
        windows = dns_label(details.windows.get(site.host, set()), result.pid)
        print(f"DNS {details.dns(site.host, details.machine.tun_dns)}")
        if windows:
            print(windows)
        print(f"{result.status}　耗时 {str(result.ms) + ' 毫秒' if result.ms is not None else '未测得'}")
        print(details.note)
        return 0 if result.ms is not None else 1
    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
