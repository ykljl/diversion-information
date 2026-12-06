"""分流检测软件自己的 IP 质量站点，可随程序打开或单独在本机启动。"""

# Python 标准库：HTTP 回环服务、输入解析、JSON 和线程。
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from threading import Thread, Event
import sys
from urllib.parse import parse_qs, urlencode, urlsplit
import webbrowser

# 项目模块提供数据源与评分规则，界面和桌面主表使用同一口径。
from ip_quality import ipnet_report, ipnet_score, risk_grade, traffic_for_asn
from probe import clean_ip
from scenario_policy import assess_scenes, VERSION

REFERENCE_RATIOS = {16509: (5.58, 94.42), 7029: (74.7, 25.3)}
BASE = Path(__file__).resolve().parent


def build_report(address: str, snapshot: dict, market: str = "") -> dict:
    """合并主程序同轮观测、公开评分以及 ASN 统计。"""
    report = snapshot.get("intelligence") or ipnet_report(address)
    network = report.get("network")
    network = network if isinstance(network, dict) else {}
    asn = snapshot.get("asn")
    if not asn:
        raw = str(network.get("asn", "")).upper().removeprefix("AS")
        asn = int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 10 else None
        if asn and not 0 < asn <= 4294967295:
            asn = None
    traffic = snapshot.get("traffic") or (traffic_for_asn(asn) if asn else None)
    ratio = traffic["ratio"] if traffic else snapshot.get("ratio")
    ratio_source = traffic.get("source", "") if traffic else "Cloudflare Radar" if ratio else ""
    if not ratio and asn in REFERENCE_RATIOS:
        ratio = REFERENCE_RATIOS[asn]
        ratio_source = f"参考截图 · AS{asn}"
    risk = snapshot.get("ippure")
    estimate = ipnet_score(report)
    if risk is not None:
        score, source = risk, "IPPure"
    elif estimate is not None:
        score, source = estimate[0], "IPNET"
    else:
        score, source = None, ""
    label, tone = risk_grade(score, source) if score is not None else ("未评分", "")
    geography = report.get("location")
    geography = geography if isinstance(geography, dict) else {}
    location = snapshot.get("location") or " · ".join(geography[key] for key in ("country", "region", "city")
                                                     if isinstance(geography.get(key), str) and geography[key])
    return {"ip": address, "asn": asn, "organization": network.get("as_name") or network.get("org") or "",
            "location": location,
            "score": score, "source": source, "risk": label, "tone": tone,
            "complete": report.get("data_complete") is True,
            "ratio": ratio, "ratioSource": ratio_source, "traffic": traffic,
            "scenes": assess_scenes(report, snapshot.get("observed", {}), market, snapshot.get("country", ""), traffic, risk),
            "rulesVersion": VERSION}


class QualitySite:
    """维护应用拥有的本机查询网站，桌面和浏览器共享同一份内存观测。"""

    def __init__(self):
        self.server = None
        self.snapshots = {}

    def serve(self) -> str:
        """按需启动本机 HTTP 服务，复用既有监听端口。"""
        if self.server is None:
            self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler())
            Thread(target=self.server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.server.server_port}/"

    def open(self, address: str) -> None:
        """打开自己的网页，并自动加载用户选中的公网出口。"""
        webbrowser.open(self.serve() + "?" + urlencode({"ip": address}))

    def handler(self):
        """只提供固定网页资源及受限的公网 IP 查询。"""
        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def send(self, status, content, body):
                """限制缓存并保护本机返回的网络证据。"""
                self.send_response(status)
                self.send_header("Content-Type", content)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                """仅处理来自本机网页的请求，完成输入验证后才查数据。"""
                if (self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}"
                        or self.headers.get("Sec-Fetch-Site") == "cross-site"):
                    self.send_error(403)
                    return
                url = urlsplit(self.path)
                if url.path in ("/", "/app.js", "/style.css"):
                    file, mime = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
                                  "/style.css": ("style.css", "text/css")}[url.path]
                    self.send(200, f"{mime}; charset=utf-8", (BASE / "quality_web" / file).read_bytes())
                    return
                if url.path != "/api/quality":
                    self.send_error(404)
                    return
                parameters = parse_qs(url.query)
                address = clean_ip(parameters.get("ip", [""])[0], public=True)
                market = parameters.get("market", [""])[0].upper()
                if not address or (market and (len(market) != 2 or not market.isascii() or not market.isalpha())):
                    data, status = {"error": "请输入有效的公网 IP。目标市场可留空或填两字母地区代码。"}, 400
                else:
                    data, status = build_report(address, site.snapshots.get(address, {}), market), 200
                self.send(status, "application/json; charset=utf-8", json.dumps(data, ensure_ascii=False).encode())

        return Handler


if __name__ == "__main__":
    site = QualitySite()
    url = site.serve()
    print(url, flush=True)
    if "--serve-only" not in sys.argv:
        webbrowser.open(url)
    try:
        Event().wait()
    except KeyboardInterrupt:
        site.server.shutdown()
        site.server.server_close()
