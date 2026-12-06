"""运行单站 HTTPS 检测并区分出口 IP 与连接对端。"""

# Python 标准库：dataclass 定义结果结构，ip_address 检验 IPv4/IPv6。
from dataclasses import dataclass
from ipaddress import ip_address
# Python 标准库：os 读取 Windows 目录，Path 构建系统程序绝对路径。
import os
from pathlib import Path
# Python 标准库：subprocess 直接传递参数，不借助命令解释器。
import subprocess
# Python 标准库：urlsplit 拆解代理地址，getproxies 读取环境或 Windows 静态代理。
from urllib.parse import urlsplit
from urllib.request import getproxies, proxy_bypass
# 项目模块 sites 提供目标记录。
from sites import Site

SYSTEM = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
MARKER = b"\n__ROUTE_TEST_META__\n"
ERRORS = {
    5: "代理域名解析失败", 6: "网站域名解析失败", 7: "连接失败",
    28: "连接或响应超时", 35: "安全连接握手失败", 52: "服务器未返回响应",
    56: "接收响应失败", 60: "证书验证失败", 63: "响应超过大小限制",
    97: "代理连接失败",
}


@dataclass(frozen=True)
class Result:
    """单站结果。出口、连接对端与国家地区代码来自不同字段。"""

    status: str
    ms: int | None = None
    egress: str = ""
    peer: str = ""
    region: str = ""
    pid: int = 0
    proxied: bool = False
    local_port: int = 0
    http_status: int = 0


def clean_ip(value: str, public: bool = False) -> str:
    """校验文本 value；public 为真时要求公网地址。失败返回空字符串。"""
    try:
        address = ip_address(value.strip())
    except ValueError:
        return ""
    if public and (not address.is_global or address.is_multicast or "%" in value):
        return ""
    return str(address)


def local_proxy(value: str) -> str:
    """校验用户填写的回环代理 URL，返回规范地址，格式错误抛出 ValueError。"""
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
        if (parsed.scheme in {"http", "socks5h"} and parsed.hostname in {"127.0.0.1", "::1", "localhost"}
                and port and not parsed.username and not parsed.password
                and parsed.path in {"", "/"} and not parsed.query and not parsed.fragment):
            host = "[::1]" if parsed.hostname == "::1" else parsed.hostname
            return f"{parsed.scheme}://{host}:{port}"
    except ValueError:
        pass
    raise ValueError("请填写本机代理地址，例如 http://127.0.0.1:7890 或 socks5h://127.0.0.1:7890。")


def proxy_for(host: str, mode: str, manual: str) -> str:
    """根据域名和界面模式返回实际代理地址，空值表示由本机网络接管。"""
    if mode == "本机代理端口":
        return manual
    if mode == "系统静态代理" and not proxy_bypass(host):
        proxies = getproxies()
        proxy = proxies.get("https") or proxies.get("all") or ""
        if proxy:
            proxy = proxy if "://" in proxy else f"http://{proxy}"
            if urlsplit(proxy).scheme not in {"http", "https", "socks5h"}:
                raise ValueError("系统代理协议不受支持")
            return proxy
    return ""


def extract_echo(site: Site, payload: bytes, status: int) -> tuple[str, str]:
    """从当前站点的已知回显字段提取公网 IP 和地区代码。"""
    if not site.echo:
        return "", ""
    headers, _, body = payload.partition(b"\r\n\r\n")
    if site.echo == "trace":
        if status != 200:
            return "", ""
        fields = dict(line.split("=", 1) for line in body.decode("ascii", "replace").splitlines() if "=" in line)
        if fields.get("h") != site.host or not fields.get("colo"):
            return "", ""
        address = clean_ip(fields.get("ip", ""), public=True)
        region = fields.get("loc", "")
        return address, region if address and len(region) == 2 and region.isascii() and region.isalpha() else ""
    for line in headers.decode("ascii", "replace").splitlines():
        name, _, value = line.partition(":")
        if name.lower() == site.echo:
            return clean_ip(value, public=True), ""
    return "", ""


def probe(site: Site, mode: str, manual: str = "") -> Result:
    """对 site 发起一个有时限的请求，使用 mode 和 manual 选择网络路径。"""
    try:
        proxy = proxy_for(site.host, mode, manual)
    except ValueError:
        return Result("代理设置不受支持")
    # -q 禁用 curl 用户配置。空的 --proxy 禁用环境代理；显式代理的绕过由程序处理。
    # 不跟随重定向，不加载网页资源，避免把新域名的数据归给原域名。
    args = [str(SYSTEM / "curl.exe"), "-q", "--silent", "--proto", "=https",
            "--proxy", proxy, "--noproxy", "", "--connect-timeout", "5",
            "--max-time", "8", "--max-filesize", "131072", "--suppress-connect-headers",
            "--include", "--write-out", MARKER.decode("ascii") + "%{response_code} %{remote_ip} %{time_total} %{local_port}",
            "--url", site.url]
    if site.echo != "trace":
        args.append("--head")
    try:
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              creationflags=HIDDEN) as process:
            try:
                output, _ = process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                return Result("检测超时", pid=process.pid, proxied=bool(proxy))
            pid, code = process.pid, process.returncode
    except OSError:
        return Result("无法启动 Windows 自带的 curl")
    # curl 遇到响应超限仍会输出连接元数据。保留端口供 Mihomo 对照，丢弃正文。
    if code and code != 63:
        return Result(ERRORS.get(code, f"传输失败（代码 {code}）"), pid=pid, proxied=bool(proxy))
    payload, _, info = output.rpartition(MARKER)
    try:
        status_text, peer, elapsed, port = info.decode("ascii").strip().split(" ")
        status = int(status_text)
        ms = round(float(elapsed) * 1000)
        local_port = int(port)
    except (ValueError, OverflowError):
        return Result(ERRORS.get(code, "无法读取检测结果"), pid=pid, proxied=bool(proxy))
    if not status:
        return Result("未收到网站 HTTP 响应", pid=pid, proxied=bool(proxy))
    if code == 63:
        return Result(ERRORS[63], ms, "", clean_ip(peer), "", pid, bool(proxy), local_port, status)
    address, region = extract_echo(site, payload, status)
    label = ("请求成功" if 200 <= status < 300 else "站点返回跳转" if 300 <= status < 400
             else "站点拒绝请求" if status in {401, 403, 405, 429} else "收到站点响应")
    return Result(f"{label}（HTTP {status}）", ms, address, clean_ip(peer), region, pid, bool(proxy), local_port, status)
