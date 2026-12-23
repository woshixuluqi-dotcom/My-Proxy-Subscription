# My Proxy Subscription

自动聚合公开分享的代理节点，按完整连接参数去重，输出 v2rayN 与 Clash/Mihomo 两种订阅，并通过 GitHub Actions 定时更新 GitHub Pages。

> 免责声明：公开免费节点由第三方运营，可能随时失效或被监控。不要用于银行、邮箱、工作账号等敏感流量。发布到 Pages 的订阅是公开的，任何人都能读取。

## 订阅地址

启用 GitHub Pages（Settings → Pages → Build and deployment → GitHub Actions）并成功运行一次 Actions 后：

- v2rayN：https://woshixuluqi-dotcom.github.io/My-Proxy-Subscription/v2ray.txt
- Clash/Mihomo：https://woshixuluqi-dotcom.github.io/My-Proxy-Subscription/clash.yaml
- 采集报告：https://woshixuluqi-dotcom.github.io/My-Proxy-Subscription/report.json

## 更新

- 自动：每 6 小时。
- 手动：Actions → Aggregate subscriptions → Run workflow。
- 订阅客户端也可设置每 6 小时更新。

## 来源管理

编辑 config/sources.json。每项包含 platform、name、url、format、enabled。支持 base64（常见 v2rayN Base64 订阅）、uri（每行一个分享链接）。

当前先接入已能确认有直接订阅文件的公开来源。Google 搜索、YouTube 描述、Telegram 公开频道属于发现入口，不等于稳定订阅接口；必须逐个确认页面中确实存在可抓取的节点/订阅地址，才加入配置。不会把搜索页面或频道主页伪装成订阅源。后续可在该文件中逐步补齐每个平台 10 个经过验证的来源。

## 去重规则

按协议和连接参数构造指纹（协议、主机、端口、用户/密码/UUID、加密方式、传输层、TLS/SNI、路径、Host、Flow 等），不按节点名称去重。相同连接参数只保留一份。

## 兼容性

目前输出面向 v2rayN 与 Clash/Mihomo 的共同协议子集：VMess、VLESS、Shadowsocks、Trojan。Hysteria、TUIC、AnyTLS 等不进入双客户端共同订阅，避免把不兼容节点混入 v2rayN。Clash 文件是完整配置，非单纯代理列表。

## 注意

- 此项目只做聚合和去重，不承诺节点速度、可用性或安全性。
- Actions 托管在 GitHub 云端；它不能证明节点在中国大陆网络环境可用。
- 仓库与 Pages 为公开状态，输出订阅中的服务器和凭据也会公开。不要添加私人订阅或带个人令牌的 URL。
