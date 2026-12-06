"""站点清单。每个域名独立测试，避免把其他域名的出口归到当前网站。"""

# 从 Python 标准库导入 dataclass，用来声明结构固定、可读性高的数据记录。
from dataclasses import dataclass


@dataclass(frozen=True)
class Site:
    """描述一个检测目标，包含显示名、分类、域名及出口回显方式。"""

    name: str
    group: str
    host: str
    path: str = "/"
    echo: str = ""

    @property
    def url(self) -> str:
        """把配置中的域名和路径拼为 HTTPS 地址，返回 curl 的请求目标。"""
        return f"https://{self.host}{self.path}"


# trace 表示从 Cloudflare 诊断正文读取访客地址，其余非空值是特定 CDN 回显头。
TRACE = "/cdn-cgi/trace"
SITES = (
    Site("Google 搜索", "谷歌", "www.google.com", "/generate_204"),
    Site("YouTube", "谷歌", "www.youtube.com"),
    Site("Gmail", "谷歌", "mail.google.com"),
    Site("Gemini", "谷歌", "gemini.google.com"),
    Site("Google 云端硬盘", "谷歌", "drive.google.com"),
    Site("Google Play 商店", "谷歌", "play.google.com"),
    Site("Google 地图", "谷歌", "maps.google.com"),
    Site("Google 账号", "谷歌", "accounts.google.com"),
    Site("网易 CDN", "国内", "necaptcha.nosdn.127.net", "/", "cdn-user-ip"),
    Site("字节跳动测速", "国内", "perfops.byte-test.com", "/", "x-request-ip"),
    Site("淘宝", "国内", "www.taobao.com"),
    Site("微信", "国内", "weixin.qq.com"),
    Site("高通中国", "国内", "www.qualcomm.cn", TRACE, "trace"),
    Site("Cloudflare 中国", "国内", "www.cloudflare-cn.com", TRACE, "trace"),
    Site("ChatGPT", "人工智能", "chatgpt.com", TRACE, "trace"),
    Site("OpenAI", "人工智能", "openai.com", TRACE, "trace"),
    Site("Claude", "人工智能", "claude.ai", TRACE, "trace"),
    Site("Anthropic", "人工智能", "anthropic.com", TRACE, "trace"),
    Site("Grok", "人工智能", "grok.com", TRACE, "trace"),
    Site("Perplexity", "人工智能", "www.perplexity.ai", TRACE, "trace"),
    Site("Discord 网关", "媒体社交", "gateway.discord.gg", TRACE, "trace"),
    Site("X", "媒体社交", "x.com", TRACE, "trace"),
    Site("Medium", "媒体社交", "medium.com", TRACE, "trace"),
    Site("Reddit", "媒体社交", "www.reddit.com"),
    Site("Instagram", "媒体社交", "www.instagram.com"),
    Site("TikTok", "媒体社交", "www.tiktok.com"),
    Site("Twitch", "媒体社交", "www.twitch.tv"),
    Site("Cloudflare", "国际", "www.cloudflare.com", TRACE, "trace"),
    Site("GitHub", "开发", "github.com"),
    Site("GitLab", "开发", "gitlab.com", TRACE, "trace"),
    Site("npm 软件包仓库", "开发", "registry.npmjs.org", TRACE, "trace"),
    Site("Node.js", "开发", "nodejs.org", TRACE, "trace"),
    Site("cdnjs", "开发", "cdnjs.cloudflare.com", TRACE, "trace"),
    Site("Zoom", "国际", "zoom.us", TRACE, "trace"),
    Site("Notion", "国际", "notion.so", TRACE, "trace"),
    Site("Shopify", "国际", "shopify.com", TRACE, "trace"),
    Site("Coinbase", "国际", "coinbase.com", TRACE, "trace"),
    Site("币安", "国际", "www.binance.com"),
)


# 测速或服务接口可能不是网站主页，以下入口用于主动点击访问。
OFFICIAL_SITES = {
    "necaptcha.nosdn.127.net": "https://www.163.com/",
    "perfops.byte-test.com": "https://www.bytedance.com/",
    "gateway.discord.gg": "https://discord.com/",
    "registry.npmjs.org": "https://www.npmjs.com/",
}


def official_url(host: str) -> str:
    """为清单内的服务返回 HTTPS 官网地址。"""
    return OFFICIAL_SITES.get(host, f"https://{host}/")
