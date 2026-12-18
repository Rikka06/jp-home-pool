# jp-home-pool

日本家宽节点池（VPN Gate 公开志愿者节点），每天 09:00 (Asia/Shanghai) 自动重筛：
JP + TCP + 非公共中继段 → TCP 可达性探测 → 按信誉度排序
（当前会话数越少越靠前，其次 VPNGate 分数/延迟/速度/在线时长，住宅运营商加分，机房段扣分）。

`jp-home.yaml` 是 Mihomo proxy-provider 格式，节点已带 `dialer-proxy: 前置-日本IEPL`，
在主配置里以 provider 引用即可热更新。排名明细见 `report.md`。

节点是陌生人家的电脑：重要账号、密码、支付不要走这条线。
