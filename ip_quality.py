"""获取预览版的 IP 风险评分和 ASN 人机流量统计。"""

# Python 标准库：math 验证百分数，subprocess 使用已有 Windows 网络探测路径。
from datetime import datetime, timezone
from functools import lru_cache
import json
from time import time
import math
from os import environ
import subprocess
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

# 项目模块：沿用代理模式、公网地址验证和系统程序路径。
from probe import HIDDEN, SYSTEM, clean_ip, proxy_for

IPPURE = "https://my.ippure.com/v1/info"
RADAR = "https://api.cloudflare.com/client/v4/radar/http/summary/BOT_CLASS"


def percent(value) -> float | None:
    """校验 0 到 100 的数值，保留合法的 0，未知值返回 None。"""
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return number if math.isfinite(number) and 0 <= number <= 100 else None


def read_ippure(mode: str, manual: str) -> tuple[str, float | None, int | None]:
    """读取 IPPure 眼中的当前 IPv4；评分只能用于其回显的确切地址。"""
    try:
        proxy = proxy_for("my.ippure.com", mode, manual)
        if proxy.startswith("socks5h://"):
            # urllib 不支持 SOCKS，沿用 curl 的域名远端解析。
            args = [str(SYSTEM / "curl.exe"), "-q", "--silent", "--fail", "--ipv4",
                    "--proto", "=https", "--proxy", proxy, "--noproxy", "", "--max-time", "6",
                    "--max-filesize", "16384", "--header", "Accept: application/json", "--url", IPPURE]
            query = subprocess.run(args, capture_output=True, check=True, timeout=8, creationflags=HIDDEN)
            data = json.loads(query.stdout)
        else:
            proxies = {"https": proxy} if proxy else {}
            request = Request(IPPURE, headers={"Accept": "application/json", "User-Agent": "Diversion-Information/1.1"})
            with build_opener(ProxyHandler(proxies), NoRedirect()).open(request, timeout=6) as response:
                data = json.loads(response.read(16385))
        address = clean_ip(str(data.get("ip", "")), public=True)
        if not address or ":" in address:
            return "", None, None
        number = data.get("asn")
        asn = number if type(number) is int and 0 < number <= 4294967295 else None
        return address, percent(data.get("fraudScore")), asn
    except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
        return "", None, None


class NoRedirect(HTTPRedirectHandler):
    """拒绝重定向，防止认证头离开固定 API。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_ratio(data: dict) -> tuple[float, float] | None:
    """解释 Cloudflare Radar 百分比分布，拒绝两项合计有误的响应。"""
    if not isinstance(data, dict) or not data.get("success"):
        return None
    result = data.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("summary_0"), dict):
        return None
    values = {key.upper(): value for key, value in result["summary_0"].items()}
    human = percent(values.get("LIKELY_HUMAN", values.get("HUMAN")))
    bot = percent(values.get("LIKELY_AUTOMATED", values.get("BOT")))
    if human is None or bot is None or abs(human + bot - 100) > 0.15:
        return None
    return human, bot


def query_ratio(asn: int) -> tuple[float, float] | None:
    """用本机配置的 API 令牌读取指定 ASN 最近七天的 HTTP 人机比例。"""
    token = environ.get("DIVERSION_RADAR_API_TOKEN", "").strip()
    if not token:
        return None
    url = RADAR + "?" + urlencode({"asn": asn, "dateRange": "7d"})
    try:
        request = Request(url, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
        with build_opener(NoRedirect()).open(request, timeout=6) as response:
            data = json.loads(response.read(65537))
        return parse_ratio(data)
    except (OSError, ValueError, TypeError):
        return None

def ipnet_report(address: str) -> dict:
    """读取并验证指定公网地址的 IPNET 基础报告。"""
    address = clean_ip(address, public=True)
    if not address:
        return {}
    # 同一请求携带 TikTok 和 Meta 的地区证据，避免为每个平台重复查询。
    url = f"https://ipnet.coffee/api/v1/ip/{address}?scenarios=all"
    try:
        request = Request(url, headers={"Accept": "application/json", "User-Agent": "Diversion-Information/1.1"})
        with build_opener(NoRedirect()).open(request, timeout=8) as response:
            data = json.loads(response.read(65537))
        if not isinstance(data, dict) or clean_ip(str(data.get("ip", "")), public=True) != address:
            return {}
        return data
    except (OSError, ValueError, TypeError):
        return {}


def ipnet_score(report: dict) -> tuple[float, bool] | None:
    """提取纯净分和数据完整度。"""
    score = percent(report.get("score"))
    return (score, report.get("data_complete") is True) if score is not None else None


def query_ipnet(address: str) -> tuple[float, bool] | None:
    """兼容只需要纯净分的调用方式。"""
    return ipnet_score(ipnet_report(address))


def risk_grade(score: float, source: str) -> tuple[str, str]:
    """把两个方向不同的评分映射到统一的文字等级，保留各自原值。"""
    if source == "IPNET":
        if score < 40:
            return "高风险", "high"
        if score < 60:
            return "中度风险", "medium"
        if score < 75:
            return "轻度风险", "mild"
    else:
        if score >= 70:
            return "高风险", "high"
        if score >= 50:
            return "中度风险", "medium"
        if score >= 25:
            return "轻度风险", "mild"
    return "低风险", "low"

def parse_public_traffic(asn: int, data: dict) -> dict | None:
    """验证公开统计的 ASN、口径和比例，再保留来源与统计日期。"""
    if (not isinstance(data, dict) or data.get("asn") != asn or data.get("status") not in ("ready", "stale")
            or data.get("window") != "7d" or data.get("contentType") != "HTML" or data.get("scope") != "ASN-wide"
            or data.get("sourceId") != "cloudflare_radar_http_summary"):
        return None
    human, bot = percent(data.get("human")), percent(data.get("bot"))
    if human is None or bot is None or abs(human + bot - 100) > 0.15:
        return None
    try:
        end = datetime.fromisoformat(data.get("endTime", "")).astimezone(timezone.utc)
        start = datetime.fromisoformat(data.get("startTime", "")).astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None
    if not 6 <= (end - start).total_seconds() / 86400 <= 8:
        return None
    stale = data.get("sourceStale") is True or data["status"] == "stale"
    return {"ratio": (human, bot), "source": "Cloudflare Radar / IPJury · 近 7 天 HTML",
            "period": f"{start:%Y-%m-%d} 至 {end:%Y-%m-%d %H:%M} UTC",
            "url": f"https://radar.cloudflare.com/traffic/as{asn}", "stale": stale, "public": True}


@lru_cache(maxsize=64)
def _traffic_lookup(asn: int, bucket: int) -> dict | None:
    """同一时段同一 ASN 只取一次，优先使用官方已配置的 API。"""
    ratio = query_ratio(asn)
    if ratio is not None:
        return {"ratio": ratio, "source": "Cloudflare Radar API · 近 7 天",
                "period": "", "url": f"https://radar.cloudflare.com/traffic/as{asn}", "stale": False, "public": False}
    url = f"https://ipjury.com/api/v1/asn/{asn}/traffic"
    try:
        request = Request(url, headers={"Accept": "application/json", "User-Agent": "Diversion-Information/1.1.2"})
        with build_opener(NoRedirect()).open(request, timeout=7) as response:
            data = json.loads(response.read(65537))
        return parse_public_traffic(asn, data)
    except (OSError, ValueError, TypeError):
        return None


def traffic_for_asn(asn: int) -> dict | None:
    """返回带来源的数据。按 15 分钟复用结果，避免重复向服务请求。"""
    if type(asn) is not int or not 1 <= asn <= 4294967295:
        return None
    return _traffic_lookup(asn, int(time() // 900))
