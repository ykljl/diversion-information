"""读取 DNS 事件与用户从代理日志整理的逐域证据。"""

# Python 标准库：csv 解析逗号分隔表格，datetime 生成事件查询的 UTC 时间。
import csv
from datetime import datetime, timezone
# Python 标准库：Path 读取文件，subprocess 启动 Windows 日志工具。
from pathlib import Path
import subprocess
# Python 标准库：urlsplit 检查加密 DNS 地址，ElementTree 解析系统事件 XML。
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET
# 项目模块 probe 提供 IP 校验和 Windows 系统程序路径。
from probe import HIDDEN, SYSTEM, clean_ip

CHANNEL = "Microsoft-Windows-DNS-Client/Operational"
NS = "{http://schemas.microsoft.com/win/2004/08/events}"


def parse_events(xml: str) -> dict[str, set[tuple[str, int]]]:
    """从事件 XML 提取域名对应的 (DNS 服务器, 客户进程编号) 集合。"""
    records = {}
    root = ET.fromstring(xml.lstrip("\ufeff"))
    for event in root.iter(f"{NS}Event"):
        fields = {element.attrib.get("Name"): element.text or "" for element in event.iter(f"{NS}Data")}
        name = fields.get("QueryName", "").lower().rstrip(".")
        address = clean_ip(fields.get("DnsServerIpAddress", ""))
        pid_text = fields.get("ClientPID", "")
        pid = int(pid_text) if pid_text.isascii() and pid_text.isdecimal() and len(pid_text) <= 10 else 0
        if name and address:
            records.setdefault(name, set()).add((address, pid))
    return records


def read_events(start: datetime) -> tuple[dict, str]:
    """读取 start 至当前时刻的 DNS 发送事件，返回逐域记录与中文状态。"""
    # 3010 记录查询发送目标。缓存命中、浏览器私有 DNS、代理远端解析可能没有对应事件。
    stamp = start.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    query = f"*[System[EventID=3010 and TimeCreated[@SystemTime >= '{stamp}']]]"
    try:
        command = str(SYSTEM / "wevtutil.exe")
        config = subprocess.run([command, "gl", CHANNEL, "/f:xml", "/uni:true"],
                                capture_output=True, timeout=5, check=True, creationflags=HIDDEN)
        settings = ET.fromstring(config.stdout.decode("utf-16-le").lstrip("\ufeff"))
        if settings.attrib.get("enabled", "").lower() == "false":
            return {}, "Windows DNS 日志已关闭，可从「DNS 说明」查看启用方法。"
        events = subprocess.run([command, "qe", CHANNEL, f"/q:{query}", "/c:2000", "/rd:true",
                                 "/f:xml", "/e:Events", "/uni:true"],
                                capture_output=True, timeout=6, check=True, creationflags=HIDDEN)
        xml = events.stdout.decode("utf-16-le").strip("\ufeff\r\n ")
        return parse_events(xml) if xml else {}, "已读取本轮 Windows DNS 日志。"
    except (OSError, subprocess.SubprocessError, UnicodeError, ET.ParseError):
        return {}, "无法读取 Windows DNS 日志，请检查日志是否启用及当前账户权限。"


def dns_label(entries: set, pid: int) -> str:
    """按客户端进程归属显示 DNS；旧版无进程号的事件标为同时间观测。"""
    exact = sorted({address for address, owner in entries if pid and pid == owner})
    if exact:
        return "、".join(exact) + "（Windows 查询发送）"
    nearby = sorted({address for address, owner in entries if not owner})
    if nearby:
        return "、".join(nearby) + "（Windows 同域同时间，进程未确认）"
    return ""


def valid_dns(value: str) -> bool:
    """允许 IP、HTTPS DoH 和 TLS/QUIC 地址，阻止带凭据或控制字符的文本。"""
    if clean_ip(value):
        return True
    if not value or len(value) > 220 or any(c.isspace() or not c.isprintable() for c in value):
        return False
    try:
        url = urlsplit(value)
        return (url.scheme in {"https", "tls", "quic"} and bool(url.hostname)
                and "@" not in url.netloc and not url.query and not url.fragment
                and (url.port is None or url.port > 0))
    except ValueError:
        return False


def load_evidence(path: Path, hosts: set[str]) -> dict[str, tuple[str, str]]:
    """读取 CSV 中已核实的域名、DNS 和出口 IP，每个域名仅接受一行。"""
    with path.open(encoding="utf-8-sig", newline="") as source:
        content = source.read(100_001)
    if len(content) > 100_000:
        raise ValueError("证据文件过大。")
    rows = csv.DictReader(content.splitlines(), strict=True)
    if rows.fieldnames not in (["域名", "DNS", "出口IP"], ["域名", "DNS", "出口IP", "备注"]):
        raise ValueError("表头应为：域名,DNS,出口IP")
    evidence = {}
    for line, row in enumerate(rows, start=2):
        host = (row["域名"] or "").strip().lower().rstrip(".")
        dns = (row["DNS"] or "").strip()
        raw_ip = (row["出口IP"] or "").strip()
        ip = clean_ip(raw_ip, public=True)
        if None in row or any(value is None for value in row.values()) or host not in hosts or host in evidence:
            raise ValueError(f"第 {line} 行的列数、域名或重复项有误。")
        if (dns and not valid_dns(dns)) or (raw_ip and not ip) or not (dns or ip):
            raise ValueError(f"第 {line} 行的 DNS 或出口 IP 格式有误。")
        evidence[host] = (dns, ip)
    if not evidence:
        raise ValueError("证据文件没有数据行。")
    return evidence
