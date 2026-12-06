"use strict";
const byId = id => document.getElementById(id);
const text = (id, value) => { byId(id).textContent = value; };
const tones = new Set(["low", "mild", "medium", "high", "neutral"]);
let activeIp = "";
function tag(content, tone) {
    const label = document.createElement("span");
    label.className = "tone " + (tones.has(tone) ? tone : "neutral");
    label.textContent = content;
    return label;
}
function render(data) {
    activeIp = data.ip;
    text("ip", data.ip);
    const ratio = Array.isArray(data.ratio) && data.ratio.length === 2 ? data.ratio : null;
    text("ratio", ratio ? "人类 " + ratio[0].toFixed(2) + "% ／ 机器人 " + ratio[1].toFixed(2) + "%" : "暂无可验证比例");
    const traffic = data.traffic;
    byId("ratio-source").replaceChildren();
    const label = (data.ratioSource || "该 ASN 暂无可验证统计") +
        (traffic?.period ? " · " + traffic.period : "") + (traffic?.stale ? " · 缓存" : "");
    byId("ratio-source").append(label);
    if (traffic?.public) {
        const source = document.createElement("a");
        source.href = "https://ipjury.com/api";
        source.target = "_blank";
        source.rel = "noopener noreferrer";
        source.textContent = " · 数据接口 / CC BY-NC 4.0";
        byId("ratio-source").append(source);
    }
    byId("bar").hidden = !ratio;
    byId("bar").firstElementChild.style.width = ratio ? ratio[0] + "%" : "0";
    byId("risk").replaceChildren();
    if (data.score != null) {
        byId("risk").append(data.source === "IPPure" ? data.score + "% " : data.score + "/100 ", tag(data.risk, data.tone));
    } else {
        text("risk", "未评分");
    }
    text("risk-source", data.source === "IPPure" ? "IPPure 风险系数 · 越低越好" :
        data.source === "IPNET" ? "IPNET 纯净分 · 越高越好" + (data.complete ? "" : " · 数据覆盖不全") : "暂未取得评分");
    text("asn", data.asn ? "AS" + data.asn + (data.organization ? " · " + data.organization : "") : "未识别");
    text("location", data.location || "暂无归属地");
    text("rules-version", " 规则版本 " + data.rulesVersion);
    const grid = byId("scenes");
    grid.replaceChildren();
    const groups = new Map();
    for (const scene of data.scenes) {
        if (!groups.has(scene.category)) {
            const section = document.createElement("section");
            section.className = "scene-group";
            const title = document.createElement("h3");
            title.textContent = scene.category;
            const cards = document.createElement("div");
            cards.className = "scene-grid";
            section.append(title, cards);
            grid.append(section);
            groups.set(scene.category, cards);
        }
        const article = document.createElement("article");
        article.className = "scene";
        const heading = document.createElement("h4");
        heading.textContent = scene.name;
        const list = document.createElement("ul");
        for (const reason of scene.reasons) {
            const item = document.createElement("li");
            item.textContent = reason;
            list.append(item);
        }
        const grade = document.createElement("div");
        grade.className = "scene-grade";
        if (Number.isInteger(scene.score)) {
            const mark = document.createElement("span");
            mark.className = "score-ring " + (tones.has(scene.tone) ? scene.tone : "neutral");
            mark.style.setProperty("--progress", scene.score * 10 + "%");
            mark.setAttribute("aria-label", scene.score + " 分，满分 10 分");
            const number = document.createElement("b");
            number.textContent = scene.score;
            mark.append(number);
            grade.append(mark);
        }
        grade.append(tag(scene.status, scene.tone));
        if (scene.name !== scene.category) article.append(heading);
        article.append(grade, list);
        if (scene.policyUrl) {
            const policy = document.createElement("a");
            policy.href = scene.policyUrl;
            policy.target = "_blank";
            policy.rel = "noopener noreferrer";
            policy.textContent = "查看地区判断来源";
            article.append(policy);
        }
        groups.get(scene.category).append(article);
    }
    byId("report").hidden = false;
}
async function lookup() {
    byId("submit").disabled = true;
    byId("report").hidden = true;
    text("notice", "正在查询…");
    const params = new URLSearchParams({ip: byId("address").value.trim(), market: byId("market").value.trim()});
    try {
        const response = await fetch("/api/quality?" + params);
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "查询失败，请重试。");
        render(data);
        text("notice", "");
    } catch (error) {
        text("notice", error.message || "查询失败，请重试。");
    } finally {
        byId("submit").disabled = false;
    }
}
byId("query").addEventListener("submit", event => { event.preventDefault(); lookup(); });
byId("copy").addEventListener("click", async () => {
    try {
        await navigator.clipboard.writeText(activeIp);
        text("notice", "已复制出口 IP。");
    } catch (error) {
        text("notice", "可选中出口 IP 手动复制。");
    }
});
const initial = new URLSearchParams(location.search).get("ip");
if (initial) {
    byId("address").value = initial;
    lookup();
}
