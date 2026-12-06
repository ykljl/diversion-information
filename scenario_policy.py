"""自有场景评估规则，桌面和网页共用。"""

# 按平台配置扣分，顺序对应机房、代理、VPN、Tor、DNS 黑名单、同出口拒绝和市场不符。
RULES = {
    "TikTok": (("www.tiktok.com",), (2, 3, 2, 4, 2, 2, 3)),
    "社媒运营": (("www.instagram.com",), (1, 2, 2, 4, 2, 2, 2)),
    "ChatGPT": (("chatgpt.com",), (1, 2, 1, 4, 1, 2, 0)),
    "Gemini 网页版": (("gemini.google.com",), (0, 1, 1, 3, 1, 2, 0)),
    "Claude": (("claude.ai",), (2, 3, 2, 5, 1, 3, 0)),
}
VERSION = "2026-12-06.4"
AI_PRODUCTS = ("ChatGPT", "Gemini 网页版", "Claude")
POLICY_CHECKED = "2026-12-06"
# ASN 统计是同一运营网络的背景信息。机器人比例达到 60% 或 85% 才分档扣分。
TRAFFIC_WEIGHTS = {
    "ChatGPT": (1, 2), "Claude": (1, 2), "Gemini 网页版": (0, 1),
    "TikTok": (1, 2), "社媒运营": (1, 2),
}
# 机房出口的组合风险上限，按 ASN 机器流量达到 85% 和 95% 分档。
# 这是项目的保守使用建议。第三方平台各自的账户判定不参与这些常量。
HOSTING_TRAFFIC_LIMITS = {
    "TikTok": (3, 1), "社媒运营": (4, 2), "ChatGPT": (6, 4),
    "Gemini 网页版": (7, 5), "Claude": (5, 3),
}
IPNET_DOC = "https://ipnet.coffee/en/api/docs"

# 已逐项复核的常见出口地区。未覆盖地区留待核对，防止把缺项误判成禁用。
COMMON = "US JP SG TW KR GB DE FR CA AU NL TH MY VN IN ID PH NZ IT ES".split()
POLICIES = {
    "ChatGPT": (
        "https://help.openai.com/en/articles/7947663-chatgpt-supported-countries",
        COMMON, "CN HK MO RU IR KP SY CU".split(),
    ),
    "Claude": (
        "https://www.anthropic.com/legal/supported-regions",
        COMMON, "CN HK MO RU IR KP SY CU".split(),
    ),
    "Gemini 网页版": (
        "https://support.google.com/gemini/answer/13575153?hl=en",
        COMMON + ["HK", "MO"], [],
    ),
}
VENDOR_KEYS = {"TikTok": "tiktok", "社媒运营": "meta", "ChatGPT": "gpt", "Claude": "claude"}


def fields(value: object) -> dict:
    """外部字段类型变化时按缺证处理，避免破坏整份报告。"""
    return value if isinstance(value, dict) else {}


def country_code(value: object) -> str:
    """仅接受两位 ASCII 地区代码，空串表示数据源没有提供有效值。"""
    return value.upper() if isinstance(value, str) and len(value) == 2 and value.isascii() and value.isalpha() else ""


def check_region(name: str, country: str, report: dict) -> tuple[str, str, str]:
    """按产品返回地区状态、证据和出处，区分官方与第三方规则。"""
    if name in POLICIES:
        link, supported, unsupported = POLICIES[name]
        if name == "Gemini 网页版" and country == "CN":
            return "limited", "官方名单仅列 Workspace，个人版场景地区受限", link
        if country in supported:
            return "supported", f"官方支持名单列出 {country}（{POLICY_CHECKED} 核对）", link
        if country in unsupported:
            return "blocked", f"官方支持名单未列出 {country}（{POLICY_CHECKED} 核对）", link

    verdict = fields(fields(report.get("scenarios")).get(VENDOR_KEYS.get(name, "")))
    if country and isinstance(verdict.get("reasons"), list) and "REGION_UNSUPPORTED" in verdict["reasons"]:
        return "restricted", f"IPNET 的 {name} 地区规则标记 {country} 受限", IPNET_DOC
    if country and verdict.get("verdict") in ("ok", "risky") and isinstance(verdict.get("reasons"), list):
        return "supported", f"IPNET 未对 {country} 标记地区限制", IPNET_DOC
    link = POLICIES[name][0] if name in POLICIES else IPNET_DOC
    return "unknown", "未取得此地区的平台政策结论，分数依据已取得的网络指标", link


def assess_scenes(report: dict, observed: dict, market: str = "", scan_country: str = "",
                  traffic: dict | None = None, ippure_risk: float | None = None) -> list[dict]:
    """按场景扣分，并用已知信誉和组合风险约束最高推荐等级。"""
    flags = fields(report.get("flags"))
    blacklist = fields(report.get("blacklist"))
    checked, listed = blacklist.get("checked"), blacklist.get("listed")
    dnsbl = (listed > 0) if type(checked) is int and type(listed) is int and 0 <= listed <= checked and checked else None
    provider_country = country_code(fields(report.get("location")).get("country_code"))
    scan_country = country_code(scan_country)
    conflict = bool(provider_country and scan_country and provider_country != scan_country)
    country = "" if conflict else provider_country or scan_country
    market = country_code(market)
    hosting_conflict = flags.get("datacenter") is True and report.get("type") in ("residential", "mobile")
    hosting = None if hosting_conflict else flags.get("datacenter")
    evidence = (hosting, flags.get("proxy"), flags.get("vpn"), flags.get("tor"), dnsbl)
    traffic = fields(traffic)
    ratio = traffic.get("ratio")
    valid_ratio = (bool(traffic.get("source")) and isinstance(ratio, (tuple, list)) and len(ratio) == 2
                   and all(type(value) in (int, float) and 0 <= value <= 100 for value in ratio)
                   and abs(sum(ratio) - 100) <= 0.1)
    purity = report.get("score")
    reputation_source = "IPNET 纯净分"
    if not (type(purity) in (int, float) and 0 <= purity <= 100):
        purity = None
        if type(ippure_risk) in (int, float) and 0 <= ippure_risk <= 100:
            purity = 100 - ippure_risk
            reputation_source = "IPPure 系数折算信誉"
    results = []
    for name, (hosts, weights) in RULES.items():
        region, region_detail, link = check_region(name, country, report)
        if conflict:
            region, region_detail = "conflict", f"地区证据冲突，IPNET 为 {provider_country}，本轮扫描为 {scan_country}"
        elif not country:
            region_detail = "缺少有效的出口地区"
        codes = [observed[host] for host in hosts if type(observed.get(host)) is int]
        refused = any(code in (401, 403, 429, 451) for code in codes)
        reachable = any(200 <= code < 400 for code in codes)
        # HTTP 响应只用于同出口网络判断，地区政策和账号资格有各自的证据口径。
        response_signal = True if refused else False if reachable else None
        mismatch = (market != country) if market and country else None
        reasons = [region_detail]
        if name == "社媒运营":
            reasons.append("以 Meta／Instagram 的地区和网络信号为样本")
        if country:
            reasons.append(f"出口地区 {country} · " + ("IPNET 与本轮扫描一致" if provider_country and scan_country
                                                      else "来源 IPNET" if provider_country else "来源本轮扫描"))
        if weights[-1] and not market:
            reasons.append("未填写目标市场，本项未计入")
        if hosting_conflict:
            reasons.append("网络类型证据冲突，IPNET 类型为住宅或移动网络，同时带机房标记")
        if dnsbl is not None:
            reasons.append(f"IPNET DNS 黑名单查询 {checked} 项，命中 {listed} 项")
        if codes:
            reasons.append("同出口 HTTP " + "、".join(map(str, codes)))

        points = 10
        labels = ("机房 IP", "代理", "VPN", "Tor", "DNS 黑名单", "同出口请求受限", "目标市场不符")
        for present, weight, label in zip(evidence + (response_signal, mismatch), weights, labels):
            if present is True:
                reasons.append(f"{label} · 扣 {weight} 分" if weight else f"{label} · 此场景不扣分")
                points -= weight
            elif present is not False and weight:
                reasons.append(f"{label} · 本轮未计入")
        if valid_ratio:
            bot = ratio[1]
            mild, high = TRAFFIC_WEIGHTS[name]
            cost = high if bot >= 85 else mild if bot >= 60 else 0
            points -= cost
            cached = " · 缓存" if traffic.get("stale") else ""
            reasons.append(f"ASN 人类 {ratio[0]:.2f}% / 机器 {bot:.2f}% · {traffic['source']}{cached} · 扣 {cost} 分")
        else:
            reasons.append("本轮无可用于评分的 ASN 人机统计，人机比未计入")
        # 信誉分只压低上限，避免把和机房、黑名单重叠的证据再扣一次。
        ceilings = []
        if purity is not None:
            reputation_limit = next(limit for threshold, limit in ((90, 10), (75, 8), (60, 7),
                                                                    (45, 6), (30, 4), (0, 3))
                                    if purity >= threshold)
            if reputation_limit < 10:
                ceilings.append((reputation_limit, f"{reputation_source} {purity:g}/100"))
        if hosting is True and valid_ratio and ratio[1] >= 85:
            severe = ratio[1] >= 95
            limit = HOSTING_TRAFFIC_LIMITS[name][int(severe)]
            # 强风险上限保留独立的市场和本站拒绝影响，同类信誉项仍只约束上限。
            independent = (weights[-1] if mismatch else 0) + (weights[-2] if refused else 0)
            if independent:
                reasons.append("组合风险已触发，目标市场不符或本站拒绝进一步降低上限")
            ceilings.append((max(0, limit - independent),
                             f"{name}：机房出口且 ASN 机器流量达到 {95 if severe else 85}%"))
        vendor = fields(fields(report.get("scenarios")).get(VENDOR_KEYS.get(name, "")))
        disposition = fields(vendor.get("disposition"))
        if vendor.get("verdict") == "risky" and type(disposition.get("level")) is int:
            reasons.append(f"IPNET 第三方场景评估提示风险（等级 {disposition['level']}）")
        # “极佳”要求本站响应、地区与信誉等核心项目都有可核对的正面记录。
        if region != "supported" or not reachable or not valid_ratio or purity is None or not all(
                type(value) is bool for value in evidence):
            ceilings.append((9, "满分需要可核对的地区、信誉、人机比和同出口响应"))
        for limit, reason in ceilings:
            reasons.append(f"{reason} · 评分最高 {limit}/10")
            points = min(points, limit)
        has_network = any(type(value) is bool for value in evidence) or response_signal is not None or valid_ratio or purity is not None
        score = max(0, points) if has_network else None
        if region in ("blocked", "restricted", "limited", "conflict"):
            score = None
            status, tone = {
                "blocked": ("地区不支持", "high"), "restricted": ("地区受限（第三方）", "high"),
                "limited": ("仅限 Workspace", "medium"), "conflict": ("地区证据冲突", "medium"),
            }[region]
        elif score is None:
            status, tone = "暂无评分", "neutral"
        elif score >= 8:
            status, tone = ("极佳" if score == 10 else "推荐"), "low"
        elif score >= 6:
            status, tone = "可用", "mild"
        elif score >= 4:
            status, tone = "可以尝试", "medium"
        else:
            status, tone = "不推荐", "high"
        results.append({"name": name, "category": "AI 应用" if name in AI_PRODUCTS else name, "score": score, "status": status, "tone": tone, "reasons": reasons, "policyUrl": link})
    return results
