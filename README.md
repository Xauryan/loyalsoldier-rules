# Loyalsoldier Rules

面向 Mihomo 和 Surge 的分流规则。基础数据来自 [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) 的 `geosite.dat`，LAN 和 Telegram 的 IP 网段来自 [Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules)。

GitHub Actions 每天北京时间 08:37 调度同步，也可以从 Actions 手动运行。每次同步分别固定两个上游发布标签，校验 GeoSite 和两份 CIDR 文件的 SHA-256，生成并验证规则后提交。下载、校验或生成失败时不发布新产物。[sources.json](rule/sources.json) 记录上游版本、文件摘要、各客户端规则条数和正则处理统计。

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
| GooglePlayCN | GeoSite 的 `google-play@cn` 子集，含国内缓存节点和重定向域名 | DIRECT，排在通用 Google 规则之前 |
| Google | Google 通用服务 | GOOGLE |
| Platform | Apple、Microsoft、Bing、OneDrive | PLATFORM |

`rule/Clash/` 和 `rule/Surge/` 下提供各客户端的 `<文件名>.list`。Mihomo 使用 `behavior: classical` 和 `format: text`。Surge 使用 `RULE-SET`。两者均保留精确域名、后缀和关键词。Mihomo 还支持不含分隔逗号的域名正则。

[OverseasAI_Custom.list](custom/OverseasAI_Custom.list) 原样取自 [viewer12/OverseasAI.list](https://github.com/viewer12/OverseasAI.list/blob/c0b4ce4a2d60399c8636ee534be3fd2420f5541b/rule/Surge/OverseasAI/OverseasAI_Custom.list)。给该文件和 Loyalsoldier 的 AI 规则各建一个 provider，均指向同一个 AI 策略。把这两条规则放到通用的 Google、Apple、Microsoft、开发平台和支付规则之前，因为自定义规则也含有 AI 服务依赖的第三方域名。

## Google Play 下载

同一下载域名后缀可能指向境内或境外节点。保留通用 Google 列表作为兜底，将需要直连的例外放在会命中它的通用规则前。下面两种方式选一种即可。

**按目标 IP 分流**。只让解析到中国大陆 IP 的 Play 下载域名直连。适用于本地 DNS 和 GeoIP 数据可用的场景。将下列一行放入 Mihomo 的 `rules` 数组，或去掉开头的 `- ` 后加入 Surge 的 `[Rule]`。

```yaml
- AND,((DOMAIN-SUFFIX,xn--ngstr-lra8j.com),(GEOIP,CN)),DIRECT
```

**按上游域名属性分流**。如果需要按上游标注处理整个 `google-play@cn` 子集，可使用独立的 [Mihomo](rule/Clash/GooglePlayCN.list) 或 [Surge](rule/Surge/GooglePlayCN.list) 列表。该子集还包含少量 `googlevideo.com` 主机和 Play 重定向域名。若需要这些例外生效，优先级也要高于对应的媒体与自定义规则。

```yaml
rule-providers:
  google-play-cn:
    type: http
    behavior: classical
    format: text
    url: https://raw.githubusercontent.com/Xauryan/loyalsoldier-rules/main/rule/Clash/GooglePlayCN.list
    path: ./ruleset/google-play-cn.list
    interval: 86400
rules:
  - RULE-SET,google-play-cn,DIRECT
  # 此后保留原有规则
```

Surge 的 `GooglePlayCN` 将已知 CDN 正则转换成 `DOMAIN-WILDCARD`，仅覆盖 `r` 或 `rr` 加一到两位数字、两种分隔符和上游指定的城市码。未知结构会中止发布，避免用过宽的通配符误分流。其他 Surge 列表继续跳过正则。通用 Google 列表仍会命中这些域名，单独删除其中一条正则或后缀无法实现上述分流。

## 生成与验证

在 [categories.tsv](categories.tsv) 的第二列用空格分隔 GeoSite 分类。裸分类保留全部条目，`分类@属性` 只选择带有对应键的条目。一个域名可以有多个属性，`!cn` 可作为上游定义的字面键。缺少分类、选中的子集为空、同名输出或无效网段都会阻止生成。

使用 Python 3.10 或更新版本。运行离线测试无需第三方依赖。复现时，按 [sources.json](rule/sources.json) 中的标签准备 `geosite.dat`、`geosite.dat.sha256sum`、`lancidr.txt`、`telegramcidr.txt`，将它们放在同一目录。运行下列命令时替换三个环境变量。去掉 `--check` 会重新生成文件。

```sh
python3 -m unittest discover -s tests -v
python3 sync_rules.py --source "$SOURCE_DIR" --geosite-tag "$GEOSITE_TAG" --clash-tag "$CLASH_TAG" --check
```

## 许可

生成脚本和 `rule/` 中的 Loyalsoldier 衍生规则遵循 [GPL-3.0](LICENSE)。`custom/OverseasAI_Custom.list` 以 [GPL-2.0](custom/LICENSE) 单独提供并保留来源。Loyalsoldier 上游数据的其他来源和归属见其仓库说明。
