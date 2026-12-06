"""安卓同代理出口对照。只监听 Windows 回环，由 ADB reverse 转发。"""

# 标准库负责固定的本地 HTTP 入口，复用 PC 扫描规则。
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
import json
from queue import Queue
from urllib.parse import parse_qs, urlsplit

from scan import collect
from sites import SITES

PORT = 18764


def serve(expected_proxy: str, port: int) -> None:
    """只接收已绑定安卓代理地址的清单查询，避免误用其他网络的出口。"""
    class Handler(BaseHTTPRequestHandler):
        def send_json(self, data: dict, status: int = 200) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self) -> None:
            request = urlsplit(self.path)
            if (self.headers.get("Host") != f"127.0.0.1:{PORT}" or request.path != "/android-routes"
                    or self.headers.get("Origin") or self.headers.get("Sec-Fetch-Site")):
                self.send_json({}, 404)
                return
            try:
                query = parse_qs(request.query, max_num_fields=4)
            except ValueError:
                self.send_json({}, 400)
                return
            if query.get("proxy") != [expected_proxy]:
                self.send_json({"error": "安卓系统代理与 Windows 对照入口不一致。"}, 409)
                return
            requested = set(query.get("sites", [""])[0].split(","))
            if not requested or not requested <= {site.host for site in SITES}:
                self.send_json({}, 400)
                return
            # 全表只探测一次，带回显的其他站点用于同规则链的出口对照。
            updates = Queue()
            collect(SITES, "本机代理端口", f"http://127.0.0.1:{port}", updates)
            rows = {}
            observed = {}
            while not updates.empty():
                site, item = updates.get()
                if site is None:
                    details = item
                    break
                if item.egress:
                    observed[site.host] = ((item.egress, item.region),)
            else:
                self.send_json({"error": "未取得 Windows 路由证据。"}, 503)
                return
            for host in requested:
                candidates, source = details.addresses.get(host, ((), ""))
                if not candidates:
                    candidates = observed.get(host, ())
                    source = "本站 PC 回显对照"
                if not candidates:
                    continue
                # 同路由可能出现 IPv4 和 IPv6 等多个地址，选样本用于行摘要，保留完整地址在详情。
                ordered = sorted(candidates, key=lambda entry: (ip_address(entry[0]).version, entry[0]))
                address, region = ordered[0]
                rows[host] = {"ip": address, "country": details.country(address, region),
                              "location": details.location(address, region), "source": source,
                              "candidates": [value for value, _ in ordered]}
            self.send_json({"rows": rows})

        def log_message(self, *_args) -> None:
            """不记录含代理地址和检测域名的请求参数。"""

    with HTTPServer(("127.0.0.1", PORT), Handler) as server:
        print(f"安卓同路由对照已开启，入口 {expected_proxy}，ADB 转发端口 {PORT}。", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="在 Windows 为 ADB 已连接的安卓设备提供同 Mihomo 入口对照。")
    parser.add_argument("--android-proxy", required=True, help="安卓系统 HTTP 代理地址，例如 192.168.1.64:7897")
    args = parser.parse_args()
    host, separator, text_port = args.android_proxy.rpartition(":")
    try:
        address = ip_address(host)
        port = int(text_port)
        if not separator or address.version != 4 or not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        parser.error("请输入有效的局域网 IPv4 和 HTTP 代理端口。")
    serve(f"{address}:{port}", port)
