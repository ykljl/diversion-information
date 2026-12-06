"""只读采集 Clash Verge 的 Mihomo 规则和 DNS 日志。"""

# Python 标准库：Windows 管道、HTTP 分块解码、JSON 解码和线程协调。
import ctypes
from dataclasses import dataclass, field
import http.client
import io
import json
import msvcrt
import os
from pathlib import Path
import re
from threading import Event, Thread
from urllib.parse import urlencode, urlsplit

from probe import clean_ip

ROOT = Path(os.environ.get("APPDATA", "")) / "io.github.clash-verge-rev.clash-verge-rev"
LINK = re.compile(r"^\[TCP\] \S+:(\d+) --> ([^ :]+):443(?: .*?)? using (.+)$")
ANSWER = re.compile(r"^\[DNS\] ([\w.-]+) --> \[[^\]]*\] \w+ from (\S+)")
REQUEST = re.compile(r"^\[DNS\] resolve ([\w.-]+) \w+ from (\S+)")
CACHE = re.compile(r"^\[DNS\] cache hit ([\w.-]+) -->")
PIPE_NAME = re.compile(r"verge-mihomo-(?:production|sidecar-release)-[a-f0-9]{32,128}$")


def endpoint_label(value: str) -> str:
    """移除上游日志中的凭据或查询参数，只保留协议、主机、端口和标准 DoH 路径。"""
    direct = clean_ip(value)
    if direct:
        return direct
    candidate = value.removeprefix("system(").rstrip(")")
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme not in {"https", "h3", "tls", "quic", "udp", "tcp"} or not parsed.hostname:
            return ""
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        port = f":{parsed.port}" if parsed.port else ""
        path = "/dns-query" if parsed.path == "/dns-query" else ""
        return f"{parsed.scheme}://{host}{port}{path}"
    except ValueError:
        return ""


def running_config() -> str:
    """读取 Clash Verge 生成的运行配置。配置内容只在内存中使用。"""
    try:
        with (ROOT / "clash-verge.yaml").open(encoding="utf-8-sig") as source:
            config = source.read(2_000_001)
        return config if len(config) <= 2_000_000 else ""
    except (OSError, UnicodeError):
        return ""


def config_section(config: str, key: str) -> str:
    """从 Clash Verge 生成的 YAML 中提取一个顶层块。"""
    match = re.search(rf"(?m)^{re.escape(key)}:[ \t]*\r?$", config)
    if not match:
        return ""
    return re.split(r"(?m)^\w[\w-]*:", config[match.end():], maxsplit=1)[0]


def yaml_text(value: str) -> str:
    """读取 Verge 常见的 YAML 标量写法，用于节点名称和 DNS 地址。"""
    value = value.strip()
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    if value.startswith('"'):
        try:
            return json.loads(value)
        except ValueError:
            return ""
    return value


def dns_candidates(config: str) -> tuple[str, ...]:
    """读取主解析池地址，供无逐域应答日志时显示配置参考。"""
    section = config_section(config, "dns")
    pool = re.search(r"(?m)^  nameserver:[ \t]*\r?\n((?:  - [^\n]+\n?)+)", section)
    if not pool:
        return ()
    values = (endpoint_label(yaml_text(line.removeprefix("  - "))) for line in pool[1].splitlines())
    return tuple(dict.fromkeys(value for value in values if value))


class PipeStream(io.RawIOBase):
    """以短轮询读取 Windows 命名管道，使日志订阅可随测试结束而取消。"""

    def __init__(self, filename: Path, stop: Event):
        super().__init__()
        self.file = None
        self.stop = stop
        for _ in range(15):
            try:
                self.file = filename.open("r+b", buffering=0)
                break
            except OSError as error:
                if error.winerror != 231 or stop.wait(0.025):
                    raise
        if self.file is None:
            raise OSError("本机代理管道暂忙")
        self.peek = ctypes.windll.kernel32.PeekNamedPipe
        self.peek.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
                              ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p]
        self.handle = msvcrt.get_osfhandle(self.file.fileno())

    def readable(self) -> bool:
        """告知 BufferedReader 可以从此对象读取数据。"""
        return True

    def readinto(self, target) -> int:
        """最多读取管道已到达的数据，取消后返回文件结束。"""
        count = ctypes.c_ulong()
        while not self.stop.is_set():
            if not self.peek(self.handle, None, 0, None, ctypes.byref(count), None):
                return 0
            if count.value:
                data = self.file.read(min(count.value, len(target)))
                target[:len(data)] = data
                return len(data)
            self.stop.wait(0.015)
        return 0

    def close(self) -> None:
        """清理当前请求使用的命名管道句柄。"""
        if self.file is not None:
            self.file.close()
        super().close()

    def makefile(self, *_args):
        """向标准库 HTTPResponse 提供已缓冲的可读流。"""
        return io.BufferedReader(self)


@dataclass
class Observations:
    """按端口与域名索引路由。DNS 应答、尝试、缓存分别记录。"""

    routes: dict = field(default_factory=dict)
    answers: dict = field(default_factory=dict)
    attempted: dict = field(default_factory=dict)
    cache: set = field(default_factory=set)

    def add(self, message: str, target_hosts: set) -> None:
        """仅保留清单内域名的路由与 DNS 元数据。"""
        match = LINK.match(message)
        if match:
            port, host, chain = match.groups()
            if host.lower() in target_hosts:
                self.routes[(int(port), host.lower())] = chain
            return
        for pattern, records in ((ANSWER, self.answers), (REQUEST, self.attempted)):
            match = pattern.match(message)
            if match:
                host, source = match.groups()
                label = endpoint_label(source)
                if host.lower() in target_hosts and label:
                    records.setdefault(host.lower(), set()).add(label)
                return
        match = CACHE.match(message)
        if match and match[1].lower() in target_hosts:
            self.cache.add(match[1].lower())

    def dns(self, host: str, candidates: tuple[str, ...], wall_dns: str) -> str:
        """返回指定域名的上游证据、缓存或清楚标注的配置参考。"""
        if host in self.answers:
            return "、".join(sorted(self.answers[host])) + "（Mihomo 观测到应答）"
        if host in self.attempted:
            return "、".join(sorted(self.attempted[host])) + "（Mihomo 已发查询）"
        if host in self.cache:
            state = "Mihomo 命中缓存，本轮无上游应答"
        elif wall_dns:
            state = f"本机 DNS {wall_dns}，未观测到上游"
        else:
            state = "未观测到该域上游"
        if candidates:
            state += "；主解析池配置 " + "、".join(candidates)
        return state


class Monitor:
    """在一轮扫描里维护本地 Mihomo 日志订阅，配置保持原样。"""

    def __init__(self, hosts: set):
        self.hosts = hosts
        self.observed = Observations()
        self.stop = Event()
        self.ready = Event()
        self.config = ""
        self.pipe = None
        self.thread = None
        try:
            pipes = [path for path in Path("//./pipe/").iterdir() if PIPE_NAME.fullmatch(path.name)]
            self.pipe = next((path for path in pipes if "-production-" in path.name), None)
            self.pipe = self.pipe or next(iter(pipes), None)
        except OSError:
            pass
        if self.pipe is not None:
            self.config = running_config()

    def get(self, path: str) -> http.client.HTTPResponse:
        """向已验证名称的本机管道发送只读 GET，返回标准 HTTP 响应。"""
        source = PipeStream(self.pipe, self.stop)
        try:
            source.file.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode("ascii"))
            response = http.client.HTTPResponse(source)
            response.begin()
            return response
        except (OSError, http.client.HTTPException):
            source.close()
            raise

    def listen(self) -> None:
        """处理 Mihomo 流式日志响应。每一条 JSON 由换行分隔。"""
        try:
            with self.get("/logs?level=debug") as response:
                if response.status != 200:
                    return
                self.ready.set()
                while line := response.readline(65536):
                    try:
                        data = json.loads(line)
                    except (ValueError, UnicodeError):
                        continue
                    payload = data.get("payload", "") if isinstance(data, dict) else ""
                    if isinstance(payload, str):
                        self.observed.add(payload, self.hosts)
        except (OSError, http.client.HTTPException):
            pass

    def start(self) -> bool:
        """建立日志流后才开始检测，避免漏掉最快完成的请求。"""
        if self.pipe is None:
            return False
        self.thread = Thread(target=self.listen, daemon=True)
        self.thread.start()
        # Mihomo 可能等到第一条日志才刷新 HTTP 响应头；此时不能阻塞后续探测。
        self.ready.wait(0.15)
        return True

    def query(self, host: str, record_type: str = "A") -> None:
        """向内核补做逐域地址记录查询，保留缓存命中及上游应答等观测。"""
        try:
            with self.get("/dns/query?" + urlencode({"name": host, "type": record_type})) as response:
                response.read(65536)
        except (OSError, http.client.HTTPException):
            pass

    def finish(self) -> None:
        """结束日志订阅并等待采集线程退出。"""
        self.stop.set()
        if self.thread is not None:
            self.thread.join(0.4)
