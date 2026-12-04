# Loyalsoldier Rules

面向 Mihomo 和 Surge 的分流规则。基础数据来自 [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) 的 `geosite.dat`，LAN 和 Telegram 的 IP 网段来自 [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules)。

GitHub Actions 每天北京时间 08:37 拉取上游最新发布并重新生成规则。也可以从 Actions 手动运行。每次同步固定到具体的上游发布标签，校验 `geosite.dat` 的 SHA-256，再提交完整产物。下载、校验或生成失败时继续使用上一版。当前上游版本、规则条数和转换时跳过的正则记录在 [sources.json](rule/sources.json)。

## 规则与策略

| 文件名 | 内容 | 建议策略 |
| --- | --- | --- |
| Advertising | 广告 | REJECT |
| LocalNetwork | 局域网、私有域名和地址 | DIRECT |
| AI | 海外 AI 服务，包括 OpenAI、Claude、Gemini 和 GitHub Copilot | AI |
| Domestic | 大陆站点、Cloudflare 中国服务 | DIRECT |
| Finance | 金融、交易所、支付 | FINANCE |
| Gaming | 海外游戏平台和游戏 | GAMING |
| Download | PT、网盘和下载服务 | DOWNLOAD |
| Media | 社交、通讯、影视、音乐、YouTube | MEDIA |
| Work | 开发平台、技术服务和云基础设施 | WORK |
| Google | Google 通用服务 | GOOGLE |
| Platform | Apple、Microsoft、Bing、OneDrive | PLATFORM |

`rule/Clash/` 和 `rule/Surge/` 下提供各客户端的 `<文件名>.list`。Mihomo 使用 `behavior: classical` 和 `format: text`。Surge 使用 `RULE-SET`。Surge 保留精确域名、后缀和关键词。Mihomo 也支持不含分隔逗号的域名正则。

[OverseasAI_Custom.list](custom/OverseasAI_Custom.list) 原样取自 [viewer12/OverseasAI.list](https://github.com/viewer12/OverseasAI.list/blob/c0b4ce4a2d60399c8636ee534be3fd2420f5541b/rule/Surge/OverseasAI/OverseasAI_Custom.list)。给该文件和 Loyalsoldier 的 AI 规则各建一个 provider，均指向同一个 AI 策略。把这两条规则放到通用的 Google、Apple、Microsoft、开发平台和支付规则之前，因为自定义规则也含有 AI 服务依赖的第三方域名。

## 许可

生成脚本和 `rule/` 中的 Loyalsoldier 衍生规则遵循 [GPL-3.0](LICENSE)。`custom/OverseasAI_Custom.list` 以 [GPL-2.0](custom/LICENSE) 单独提供并保留来源。Loyalsoldier 上游数据的其他来源和归属见其仓库说明。
