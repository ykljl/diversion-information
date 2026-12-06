# 分流检测软件

> 你还在为分流是否有效而苦恼吗？你还在为 AI 检测而烦闷吗？一键快速检测，一眼就能看出你的流量方向。

一个面向 Windows 和 Android 的中文网络分流检测工具。选好网站分类后点击「开始检测」，可对比连接状态、耗时、出口 IP、归属地和可观测的 DNS 证据。

[下载正式版](https://github.com/ykljl/diversion-information/releases/latest) · [看实测案例](https://ykljl.github.io/lo-blog/notes/network-routing)

![Windows 实测摘要，淘宝为出口 A，Google 搜索和 Claude 为出口 B，ChatGPT 为出口 C](assets/routing-case.png)

本轮实测覆盖四个站点，出口按字母脱敏。淘宝和 Google 搜索显示路由对照，ChatGPT 和 Claude 显示站点回显。

## 下载与使用

| 平台 | 安装包 | 使用方式 |
| --- | --- | --- |
| Windows 10／11，64 位 x64 | [下载 EXE](https://github.com/ykljl/diversion-information/releases/download/v1.1.3/Diversion-Information-Windows-x64-v1.1.3.exe) | 双击运行，无需预装 Python |
| Android 7.0 或以上，ARM64／x86_64 | [下载 APK](https://github.com/ykljl/diversion-information/releases/download/v1.1.3/Diversion-Information-Android-v1.1.3.apk) | 传到手机，打开 APK 安装后启动 |
| 文件完整性 | [SHA-256 校验值](https://github.com/ykljl/diversion-information/releases/latest/download/SHA256SUMS.txt) | 核对下载文件的摘要 |

两端都无需登录。安卓安装时，请按系统提示允许当前文件管理器安装此应用。Windows 版未使用 Windows 代码签名证书，由系统策略决定是否显示提示。

## 项目功能

- **38 个网站或服务**。国内站点优先，国外细分为谷歌、人工智能、媒体社交、开发和其他国际网站。内置 Google 搜索、YouTube、Gmail、Gemini、ChatGPT、Claude、GitHub 等目标。
- **一键检测和颜色状态**。绿色代表响应正常且少于 1.5 秒，黄色代表响应较慢或 HTTP 4xx，红色代表连接失败、HTTP 5xx 或响应达到 3.5 秒，灰色代表待检测。
- **公网出口与归属地**。支持站点回显时直接显示出口 IP，并查询地区及运营商。有国家或地区代码时，归属地旁显示对应旗帜。Windows 配合 Clash Verge/Mihomo 时可以读取命中路由并补测同节点的对照出口。
- **IP 质量与场景评估**。Windows 可悬停查看评分并打开自带详情页。Android 列表直接显示人机比和纯净度，展开站点可查看出口来源和评分。两端共用评分规则，查询时将公网出口 IP 发给 IPNET，将 ASN 发给统计服务。场景分使用近七天 ASN 人机比、机房、代理、VPN、Tor、DNS 黑名单和地区规则。

- **Android 同路由出口对照**。具备 ADB 和同一 Windows Mihomo 入口时，可补查缺少站点回显的服务，列表以 `≈` 标注。Windows 助手和手机连接条件见 [发布与安装说明](发布与安装说明.md)。
- **分平台场景建议**。按 TikTok、社媒运营、AI 应用组织，AI 包含 ChatGPT、Gemini 网页版和 Claude。详情显示触发的风险因素。
- **检测进度**。检测中按钮暂时禁用，出口和质量数据处理完后，按钮旁提示「检测完成」，按钮恢复「开始检测」。

- **单行列表和 DNS 详情**。Windows 点击站点可在底部查看详情，也可以展开 DNS 行。Android 的每个站点默认只占一行，点开查看完整 IP、归属地与当前系统或 VPN 的 DNS 配置。顶部「网络详情」可查看全部已回显出口。
- **Windows 本机地址对照**。展示物理网卡局域网地址。发现命中直连规则的站点回显后，可展示确认到的直连公网出口。

## 如何解读结果

出口 IP 的来源会标为站点回显、对照或导入证据。Google 等站点可能只返回 HTTP 状态，缺少访客 IP 回显时，只有 Windows 已取得同路由或同节点的证据才会提供对照值。

DNS 的实际上游取决于系统、代理内核、缓存和远端节点。Windows 能读取已有的系统 DNS 事件，也能在 Clash Verge/Mihomo 可用时展示内核日志及逐域对照。Android 使用系统公开的网络 DNS 配置，具体域名的代理侧解析仍需对应日志。绿色表示此检测请求收到及时响应，账号登录、AI 功能可用性和地区资格仍取决于对应服务。

程序按本机设置发出 HTTPS 探测。查询归属地时，会将观测到的公网 IP 提交给 ipwho.is。

## 源码与学习

| 文件或目录 | 作用 |
| --- | --- |
| `app.py`、`scan.py` | Windows 界面、后台检测和结果汇总 |
| `sites.py` | 两个平台共用的网站清单 |
| `probe.py`、`mihomo.py`、`dns_evidence.py` | HTTPS 请求、代理路由日志、DNS 证据 |
| `route_details.py` | 本机网卡识别、同节点对照和公网归属地 |
| `android/` | 安卓界面、网络适配和 Python 检测逻辑 |

- [安装、源码运行与构建说明](发布与安装说明.md)
- [中文知识文档，从单站检测开始](知识文档.md)
- [问题反馈](https://github.com/ykljl/diversion-information/issues)

[更新日志](CHANGELOG.md) · [v1.1.3 发布说明](发行说明-v1.1.3.md)
