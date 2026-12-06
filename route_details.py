"""测量同节点对照出口，并查询已发现的公网 IP 归属地。"""

# Python 标准库：子进程调用系统组件，临时目录限制独立内核的数据位置。
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import re
import socket
import subprocess
import time

# 项目模块提供运行配置的块读取、探测参数和站点模型。
from mihomo import config_section, yaml_text
from probe import HIDDEN, SYSTEM, clean_ip, probe
from sites import Site, TRACE

ECHO = Site("Cloudflare 节点对照", "对照", "www.cloudflare.com", TRACE, "trace")
REGIONS = {"CN": "中国大陆", "HK": "中国香港", "MO": "中国澳门", "TW": "中国台湾",
           "US": "美国", "JP": "日本", "SG": "新加坡", "KR": "韩国", "GB": "英国",
           "DE": "德国", "CA": "加拿大", "AU": "澳大利亚", "NL": "荷兰", "FR": "法国"}
LOCAL_NAMES = {"Guangxi Zhuangzu Zizhiqu": "广西壮族自治区", "Liuzhou": "柳州",
               "Tokyo": "东京", "Hyōgo": "兵库县", "Hyogo": "兵库县",
               "Pennsylvania": "宾夕法尼亚州", "Philadelphia": "费城",
               "California": "加利福尼亚州", "San Jose": "圣何塞", "New York": "纽约",
               "Hong Kong": "香港", "Singapore": "新加坡", "Virginia": "弗吉尼亚州",
               "Seattle": "西雅图", "Washington": "华盛顿州"}
POWERSHELL = SYSTEM / "WindowsPowerShell" / "v1.0" / "powershell.exe"


@dataclass(frozen=True)
class Machine:
    """本机物理网卡地址、虚拟网卡 DNS，以及已运行的 Clash Verge 所在目录。"""

    lan: tuple = ()
    tun_dns: str = ""
    core: Path | None = None


def get_machine() -> Machine:
    """从 Windows 获取硬件网卡与正在运行的 Clash Verge 程序位置。"""
    command = r"""
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding
$lan = @(Get-NetIPConfiguration | Where-Object { $_.NetAdapter.HardwareInterface -and $_.NetAdapter.Status -eq 'Up' } | ForEach-Object { $_.IPv4Address.IPAddress })
$fake = @(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object ServerAddresses | Where-Object { $_ -match '^198\.(18|19)\.' })
$verge = Get-Process -Name 'clash-verge' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Path
[pscustomobject]@{lan=$lan; fake=$fake; verge=$verge} | ConvertTo-Json -Compress
"""
    try:
        process = subprocess.run([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", command],
                                 capture_output=True, timeout=10, check=True, creationflags=HIDDEN)
        data = json.loads(process.stdout.decode("utf-8-sig"))
        lan = tuple(address for address in data["lan"] if clean_ip(address or ""))
        dns = "、".join(address for address in data["fake"] if clean_ip(address or ""))
        core = Path(data["verge"]).with_name("verge-mihomo.exe") if data["verge"] else None
        return Machine(lan, dns, core if core and core.is_file() else None)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return Machine()


def node_name(chain: str) -> str:
    """从 Mihomo 日志的策略链取出实际节点。"""
    return chain.rsplit("[", 1)[-1][:-1] if "[" in chain and chain.endswith("]") else chain


def allocate_ports(count: int) -> list[int]:
    """为各节点的本地监听预留互不重复的回环端口，然后交回给独立内核。"""
    sockets = [socket.socket() for _ in range(count)]
    try:
        for item in sockets:
            item.bind(("127.0.0.1", 0))
        return [item.getsockname()[1] for item in sockets]
    finally:
        for item in sockets:
            item.close()


def node_checks(config: str, core: Path | None, nodes: set[str], worker) -> dict:
    """通过独立本机内核，为各节点调用指定的回显检测函数。"""
    if core is None or not nodes:
        return {}
    sections = re.findall(r"(?ms)^- name: ([^\r\n]+)\r?\n(.*?)(?=^- name: |\Z)", config_section(config, "proxies"))
    supported = [(name, body) for raw, body in sections if (name := yaml_text(raw)) in nodes
                 and not re.search(r"(?m)^  (?:dialer-proxy|interface-name|routing-mark):", body)]
    if not supported:
        return {}
    ports = dict(zip((name for name, _ in supported), allocate_ports(len(supported))))
    proxy_lines = []
    listen_lines = []
    for index, (name, body) in enumerate(supported):
        proxy_lines.append(f"- name: sample-{index}\n{body.rstrip()}")
        listen_lines.append(f"- name: check-{index}\n  type: http\n  listen: 127.0.0.1\n"
                            f"  port: {ports[name]}\n  proxy: sample-{index}")
    sample_config = ("log-level: error\nmode: rule\nallow-lan: false\n"
                     + "proxies:\n" + "\n".join(proxy_lines) + "\nlisteners:\n" + "\n".join(listen_lines)
                     + "\nrules:\n- MATCH,REJECT\n")
    try:
        with TemporaryDirectory(prefix="node-check-", dir=Path(__file__).resolve().parent) as directory:
            with subprocess.Popen([str(core), "-d", directory, "-f", "-"], stdin=subprocess.PIPE,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  creationflags=HIDDEN) as process:
                try:
                    process.stdin.write(sample_config.encode("utf-8"))
                    process.stdin.close()
                    # 等待第一个监听端口就绪，避免启动竞态导致误报。
                    deadline = time.monotonic() + 2
                    first_port = next(iter(ports.values()))
                    while time.monotonic() < deadline and process.poll() is None:
                        try:
                            with socket.create_connection(("127.0.0.1", first_port), timeout=0.15):
                                break
                        except OSError:
                            time.sleep(0.08)
                    else:
                        return {}
                    with ThreadPoolExecutor(max_workers=4) as pool:
                        futures = {name: pool.submit(worker, f"http://127.0.0.1:{port}")
                                   for name, port in ports.items()}
                        return {name: task.result() for name, task in futures.items()}
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=3)
    except (OSError, subprocess.SubprocessError):
        return {}


def node_echoes(config: str, core: Path | None, nodes: set[str]) -> dict[str, tuple[str, str]]:
    """测量指定节点实际访问回显站时的公网地址。"""
    results = node_checks(config, core, nodes, lambda proxy: probe(ECHO, "本机代理端口", proxy))
    return {name: (result.egress, result.region) for name, result in results.items() if result.egress}


def locate(address: str) -> tuple[str, str, int | None]:
    """从公网 IP 数据库查询归属地文字、国家代码及运营商 ASN。"""
    if not clean_ip(address, public=True):
        return "", "", None
    url = f"https://ipwho.is/{address}?fields=success,country,country_code,region,city,connection.isp,connection.asn"
    try:
        result = subprocess.run([str(SYSTEM / "curl.exe"), "-q", "--silent", "--proto", "=https",
                                 "--max-time", "5", "--max-filesize", "16384", "--url", url],
                                capture_output=True, timeout=7, check=True, creationflags=HIDDEN)
        data = json.loads(result.stdout)
        if not data.get("success"):
            return "", "", None
        code = str(data.get("country_code", "")).upper()
        if not (len(code) == 2 and code.isascii() and code.isalpha()):
            code = ""
        values = [REGIONS.get(code, data.get("country")), data.get("region"),
                  data.get("city"), data.get("connection", {}).get("isp")]
        label = " · ".join(dict.fromkeys(LOCAL_NAMES.get(value, value[:90]) for value in values if isinstance(value, str) and value.isprintable()))
        network = data.get("connection", {}).get("asn")
        asn = network if type(network) is int and 0 < network <= 4294967295 else None
        return label, code, asn
    except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
        return "", "", None
