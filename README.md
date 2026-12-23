# My Proxy Subscription

自动收集公开发布的代理分享链接，按连接参数去重，并生成 v2rayN 与 Clash/Mihomo 两种订阅。项目不测速。

## 固定订阅地址

- v2rayN（Base64）：https://woshixuluqi-dotcom.github.io/My-Proxy-Subscription/v2ray.txt
- Clash / Mihomo： https://woshixuluqi-dotcom.github.io/My-Proxy-Subscription/clash.yaml
- 原始分享链接：https://woshixuluqi-dotcom.github.io/My-Proxy-Subscription/v2ray-raw.txt
- 采集与校验报告：https://woshixuluqi-dotcom.github.io/My-Proxy-Subscription/report.json

## 来源

配置位于 `config/sources.json`。当前配置了 43 个采集入口：

- GitHub：13 个直接订阅文件（包含一个上游仓库的多个分片）
- Google：10 个通过搜索发现的公开发布页（实际内容托管在 Telegram / GitHub 等上游站点；该分类记录发现渠道，不代表 Google 托管节点）
- YouTube：10 个公开视频，通过公开 Invidious / Piped API 读取视频描述中的节点与公开订阅链接
- Telegram：10 个公开频道页面

“配置了来源”不等于每个入口每次都能贡献节点。Google/YouTube 搜索可能被限流，视频描述也可能没有公开节点链接；报告会分别记录成功、空结果和错误。只有实际解析出兼容节点的来源才算有效来源。不要把空结果伪装成有效来源。

## 解析、兼容与校验

- 解析 VMess、VLESS、Shadowsocks、Trojan。
- 解析 Base64 / 明文分享链接 / Telegram HTML / Clash YAML。
- VLESS Reality 保留 `security=reality`、公钥、short-id、指纹、flow、SNI 等参数。
- VMess 保留原始 JSON 字段；WS、gRPC、HTTPUpgrade 传输分别映射到 Clash 对应选项。
- 只收录 VMess/VLESS/Trojan/SS 且传输方式属于 TCP、WS、gRPC、HTTPUpgrade 的共同子集。暂不收录 XHTTP、Hysteria、TUIC、AnyTLS 等无法保证两端共同兼容的类型。
- 按完整连接参数去重，不按名称去重；输出时确保 Clash 节点名称唯一。
- 发布前重新解析 V2Ray 分享链接、解析 Clash YAML，并检查节点数和名称唯一性。校验不通过时工作流失败，不发布新版本。

## 自动更新

- 每 6 小时自动运行。
- 对 main 分支的代码或来源配置提交会自动运行。
- 也可在 GitHub Actions → Aggregate subscriptions → Run workflow 手动运行。

## 安全提示

公开订阅文件包含节点地址和认证参数，仓库与 GitHub Pages 均为公开时，任何人都能读取。不要添加私人订阅或带个人令牌的 URL。免费节点由未知第三方运营，可能失效或观察经过节点的流量；不要用于银行、邮箱、工作账号等敏感活动。项目不进行测速，也不保证节点可用性、安全性或在特定网络环境下可连接。
