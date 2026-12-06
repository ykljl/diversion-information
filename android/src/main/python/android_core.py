"""安卓检测规则：复用站点清单，校验公网回显并判定连通质量。"""

# Python 标准库：asdict 将站点对象转为字典，ip_address 校验返回的地址。
from dataclasses import asdict
from ipaddress import ip_address
# Python 标准库：以 JSON 在安卓界面和 Python 检测代码间传递数据。
import json
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener
# 项目共用模块：Windows 与 Android 使用相同的检测域名和回显方式。
from sites import SITES, Site
from ip_quality import NoRedirect, ipnet_report, ipnet_score, risk_grade, traffic_for_asn
from scenario_policy import assess_scenes


def site_list() -> str:
    """按国内、国外子分类返回包含完整 HTTPS 地址的站点清单。"""
    groups = ("国内", "谷歌", "人工智能", "媒体社交", "开发", "国际")
    return json.dumps([asdict(site) | {"url": site.url} for group in groups
                       for site in SITES if site.group == group], ensure_ascii=False)


def public_ip(value: str) -> str:
    """规范化可用于归属地查询的公网 IP；异常、内网、组播地址返回空值。"""
    try:
        address = ip_address(value.strip())
    except ValueError:
        return ""
    if address.is_global and not address.is_multicast and "%" not in value:
        return str(address)
    return ""


def probe_result(host: str, echo: str, status: int, ms: int, value: str) -> str:
    """通过响应状态、耗时和受信站点回显字段生成一条检测结果。"""
    code = int(status)
    elapsed = int(ms)
    address, region = "", ""
    if echo == "trace" and code == 200:
        fields = dict(line.split("=", 1) for line in value.splitlines() if "=" in line)
        if fields.get("h") == host and fields.get("colo"):
            address = public_ip(fields.get("ip", ""))
            country = fields.get("loc", "")
            if address and len(country) == 2 and country.isascii() and country.isalpha():
                region = country
    elif echo and echo != "trace" and code >= 200:
        address = public_ip(value)
    quality = "red" if code <= 0 or code >= 500 or elapsed >= 3500 else (
        "yellow" if code >= 400 or elapsed >= 1500 else "green"
    )
    return json.dumps({"address": address, "region": region, "quality": quality})


def quality_lookup(address: str, country: str, market: str) -> str:
    """读取指定出口的纯净度与 ASN 人机比，用桌面同款规则计算场景分。"""
    report = ipnet_report(address)
    score = ipnet_score(report)
    raw = str((report.get("network") or {}).get("asn", "")).upper().removeprefix("AS")
    asn = int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 10 else None
    traffic = traffic_for_asn(asn) if asn else None
    # 安卓仅使用确认的站点出口；来源和扣分依据随结果一并返回给详情页。
    return json.dumps({
        "available": bool(report), "asn": asn, "traffic": traffic,
        "score": score[0] if score else None,
        "risk": risk_grade(score[0], "IPNET")[0] if score else "",
        "scenes": assess_scenes(report, {}, market, country, traffic),
    }, ensure_ascii=False)


def route_references(hosts: str, proxy: str) -> str:
    """从 ADB 转发的回环端口获取同代理对照，只允许项目清单中的域名。"""
    requested = set(hosts.split(","))
    if not requested or not requested <= {site.host for site in SITES}:
        return "{}"
    url = "http://127.0.0.1:18764/android-routes?" + urlencode({"sites": hosts, "proxy": proxy})
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(url, timeout=65) as response:
            data = json.loads(response.read(65537))
    except (OSError, ValueError):
        return "{}"
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, dict):
        return "{}"
    return json.dumps({host: row for host, row in rows.items()
                       if host in requested and isinstance(row, dict) and public_ip(str(row.get("ip", "")))},
                      ensure_ascii=False)
