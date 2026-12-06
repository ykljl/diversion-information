"""汇总一轮实测结果，保持回显、同路由对照和 DNS 来源可区分。"""

# Python 标准库：在后台并行检测网站和有限数量的出口归属地。
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from queue import Queue
from threading import Timer

# 项目模块提供网络检测、本地代理观测及地理位置查询。
from dns_evidence import read_events
from mihomo import Monitor, Observations, dns_candidates
from probe import Result, probe
from route_details import Machine, REGIONS, get_machine, locate, node_checks, node_echoes, node_name
from sites import SITES
from ip_quality import ipnet_report, ipnet_score, traffic_for_asn, read_ippure

DIRECT_CONTROLS = ("necaptcha.nosdn.127.net", "www.qualcomm.cn", "www.cloudflare-cn.com")


@dataclass
class ScanDetails:
    """保存扫描结束后的证据及地址显示信息。"""

    windows: dict = field(default_factory=dict)
    observed: Observations = field(default_factory=Observations)
    diagnostic: Observations = field(default_factory=Observations)
    machine: Machine = field(default_factory=Machine)
    candidates: tuple = ()
    addresses: dict = field(default_factory=dict)
    locations: dict = field(default_factory=dict)
    asns: dict = field(default_factory=dict)
    purity: dict = field(default_factory=dict)
    ipnet: dict = field(default_factory=dict)
    intelligence: dict = field(default_factory=dict)
    ratios: dict = field(default_factory=dict)
    traffic_meta: dict = field(default_factory=dict)
    direct: tuple = ()
    note: str = ""

    def route(self, host: str, result: Result) -> str:
        """通过 curl 的本地源端口和目标域名匹配代理规则日志。"""
        return self.observed.routes.get((result.local_port, host), "")

    def dns(self, host: str, frontend: str) -> str:
        """展示原请求的 DNS 证据，按需补充从同一内核发起的对照查询。"""
        if host in self.observed.answers or host in self.observed.attempted:
            return self.observed.dns(host, (), frontend)
        if host in self.diagnostic.answers:
            values = "、".join(sorted(self.diagnostic.answers[host]))
            return f"{values}（Mihomo 逐域对照应答）"
        if host in self.diagnostic.attempted:
            values = "、".join(sorted(self.diagnostic.attempted[host]))
            return f"{values}（Mihomo 逐域对照已发查询）"
        if host in self.diagnostic.cache:
            label = "Mihomo 逐域对照命中缓存，上游未确认"
            if self.candidates:
                label += "；主解析池配置 " + "、".join(self.candidates)
            return label
        return self.observed.dns(host, self.candidates, frontend)

    def location(self, address: str, region: str = "") -> str:
        """优先返回城市和运营商，保留站点回显提供的地区作为后备。"""
        if not address:
            return ""
        label, _ = self.locations.get(address, ("", ""))
        if label:
            return label
        return REGIONS.get(region, region) if region else "归属地待确认"


    def country(self, address: str, region: str = "") -> str:
        """返回与显示归属地对应的国家代码，回显地区可作为后备。"""
        _, country = self.locations.get(address, ("", ""))
        return country or region


def collect(targets: tuple, mode: str, proxy: str, updates: Queue) -> None:
    """并行发出检测请求，随后按路由补充出口对照、DNS 和 IP 位置。"""
    start = datetime.now(timezone.utc)
    requested = {site.host for site in targets}
    sites = tuple(site for site in SITES if site.host in requested or site.host in DIRECT_CONTROLS)
    monitor = Monitor({site.host for site in sites})
    listening = monitor.start()
    results = {}
    try:
        with ThreadPoolExecutor(max_workers=7) as pool:
            machine_task = pool.submit(get_machine)
            tasks = {pool.submit(probe, site, mode, proxy): site for site in sites}
            for task in as_completed(tasks):
                site = tasks[task]
                try:
                    result = task.result()
                except (ValueError, OSError):
                    result = Result("读取本机网络设置失败")
                results[site.host] = result
                if site.host in requested:
                    updates.put((site, result))
            machine = machine_task.result()
            if listening:
                monitor.stop.wait(0.12)
    finally:
        monitor.finish()
    events, windows_note = read_events(start)
    # 仅对缺少应答的域名发起独立查询。继续使用当前内核的 DNS，不改生产设置。
    diagnostic = Monitor(requested - monitor.observed.answers.keys()) if monitor.ready.is_set() else None
    if diagnostic and diagnostic.hosts:
        try:
            if diagnostic.start():
                clock = Timer(7, diagnostic.stop.set)
                clock.start()
                try:
                    with ThreadPoolExecutor(max_workers=3) as pool:
                        tuple(pool.map(diagnostic.query, sorted(diagnostic.hosts)))
                        diagnostic.stop.wait(0.12)
                        # 另一种记录有机会触发上游查询，同时保留原有生产缓存。
                        for record_type in ("AAAA", "HTTPS"):
                            pending = diagnostic.hosts - diagnostic.observed.answers.keys()
                            if not pending or diagnostic.stop.is_set():
                                break
                            tuple(pool.map(lambda host: diagnostic.query(host, record_type), sorted(pending)))
                            diagnostic.stop.wait(0.12)
                finally:
                    clock.cancel()
        finally:
            diagnostic.finish()
    details = ScanDetails(windows=events, observed=monitor.observed,
                          diagnostic=diagnostic.observed if diagnostic else Observations(),
                          machine=machine, candidates=dns_candidates(monitor.config))
    # 同规则链有多个地址时保留多个对照值，避免随意挑选一个。
    comparable = {}
    egresses = {}
    for host, result in results.items():
        if result.egress:
            egresses.setdefault(result.egress, result.region)
            chain = details.route(host, result)
            if chain:
                comparable.setdefault(chain, {})[result.egress] = result.region
    details.direct = tuple(comparable.get("DIRECT", {}).items())
    needed = {details.route(host, result) for host, result in results.items() if not result.egress}
    nodes = {node_name(chain) for chain in needed - comparable.keys() if chain and chain != "DIRECT"}
    samples = node_echoes(monitor.config, machine.core, nodes)
    for host, result in results.items():
        chain = details.route(host, result)
        if result.egress or not chain:
            continue
        if chain in comparable:
            evidence = "已确认直连规则的对照" if chain == "DIRECT" else "同路由站点对照"
            details.addresses[host] = (tuple(comparable[chain].items()), evidence)
        elif node_name(chain) in samples:
            sample = samples[node_name(chain)]
            details.addresses[host] = ((sample,), "独立同节点实测对照")
            egresses.setdefault(*sample)
    with ThreadPoolExecutor(max_workers=4) as pool:
        ippure = pool.submit(read_ippure, mode, proxy) if egresses else None
        for address, (label, code, asn) in zip(egresses, pool.map(locate, egresses)):
            if label or code:
                details.locations[address] = (label, code)
            if asn:
                details.asns[address] = asn
        observations = [ippure.result()] if ippure else []
        confirmed = {address for address, score, _ in observations if score is not None}
        # 针对各已观测节点测试它访问 IPPure 时实际用到的地址，
        # 只承认与本轮确切出口地址一致的结果。
        leaves = {node_name(chain) for chain, addresses in comparable.items()
                  if chain != "DIRECT" and any(":" not in ip and ip not in confirmed for ip in addresses)}
        leaves.update(name for name, (ip, _) in samples.items() if ":" not in ip and ip not in confirmed)
        observations.extend(node_checks(monitor.config, machine.core, leaves,
                                        lambda endpoint: read_ippure("本机代理端口", endpoint)).values())
        for address, score, asn in observations:
            if address in egresses and score is not None:
                details.purity[address] = score
            if address in egresses and asn:
                details.asns[address] = asn
        details.intelligence = {address: report for address, report in zip(egresses, pool.map(ipnet_report, egresses))
                                if report}
        details.ipnet = {address: score for address, report in details.intelligence.items()
                         if (score := ipnet_score(report)) is not None}
        # 只查询检测中出现的不同 ASN。每轮限制少量查询，重复项由缓存复用。
        networks = tuple(dict.fromkeys(details.asns.values()))[:12]
        details.traffic_meta = {asn: sample for asn, sample in zip(networks, pool.map(traffic_for_asn, networks))
                                if sample is not None}
        details.ratios = {asn: sample["ratio"] for asn, sample in details.traffic_meta.items()}
    details.note = "已采集 Mihomo 路由日志与逐域 DNS 对照。" if monitor.ready.is_set() else windows_note
    updates.put((None, details))
