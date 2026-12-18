# MMPanel · Xray 多服务器管理与订阅系统

参考「妙妙屋X」的功能清单自研的 **Master-Agent 架构** Xray 面板：
一台主控管所有节点服务器，网页上点几下就能创建入站、下发配置、签发订阅。

> 纯 Go 单二进制（主控和 Agent 同一个程序），SQLite 存储，前端内嵌。
> 不依赖 Docker / Node / PostgreSQL。

## 功能（v0.7 已实现）

- **Master-Agent 架构**：Agent 通过 WebSocket 连回主控（自动重连），主控下发 Xray 配置、Agent 落盘 + 校验 + 重启
- **服务器管理**：添加/删除/改地址、轮换 token、一键安装命令（curl 一条命令装 Agent）
- **入站管理**：7 种协议
  - xray 核心：VLESS（含 REALITY）/ VMess / Trojan / Shadowsocks / **SOCKS5**；传输 tcp / ws / **xhttp**（vless/vmess+reality/xhttp）
  - sing-box 核心：**Hysteria2** / **AnyTLS** / **TUIC**（bbr + h3，证书来自证书库）
  - 内核 WireGuard：生成 `/etc/wireguard/wg-<name>.conf`（含 iptables NAT 规则），Agent 用 `wg-quick up` 拉起
  - 外部进程（agent 托管二进制 + systemd unit）：**Snell v4 / Snell v5**（snell-server）、**Snell+ShadowTLS**（shadow-tls v3 前置 + snell 后端）
  - **Cloudflare 一键签证书**：设置里存 CF API Token（Zone:Read + DNS:Edit），证书页点一下走 DNS-01 签发 + 自动续期
  - 协议决定核心（自动），部署时同时下发 xray 配置、sing-box 配置、wireguard 配置和证书文件
- **Xray 配置自动生成**：stats、sniffing、geoip:private 阻断、freedom/blackhole 出站
- **订阅**：一个订阅对应一组入站；三种格式自动识别（Clash/mihomo YAML、V2Ray base64、sing-box JSON）
- **Web UI**：登录 / 概览 / 服务器 / 入站 / 订阅 / 证书 / 设置
- **改密**：`POST /api/password`（旧密码校验，改完失效旧会话）
- **证书**：上传 PEM 或 ACME DNS-01 自动申请（Cloudflare / 阿里云 / 腾讯云 / Namesilo）；tls 入站按证书名引用，部署时自动下发到节点 `/usr/local/etc/xray/certs/<name>.crt|.key`
- **流量统计**：生成的 xray 配置自带 api inbound（127.0.0.1:10085），主控每 60s 让 Agent 跑 `xray api statsquery -reset`，按入站累加 up/down；订阅响应头带 `Subscription-Userinfo`（含流量上限与到期）
- **订阅配额/到期**：创建订阅时可填 流量上限(GB) 与 到期日
- **Telegram 通知**：服务器上下线、证书 7 天内到期 → 发 TG 消息（设置页配置 bot token/chat id，可发测试消息）
- **MCP 接口**：`POST /mcp` JSON-RPC 2.0，`Authorization: Bearer <mcp_token>`；9 个工具（overview/list_servers/list_inbounds/create_inbound/deploy_server/deploy_inbound/poll_traffic/list_certs/create_subscription）
- **用户/套餐**：用户名 + 自动 UUID/密码，可设 流量上限/到期日/节点范围；该用户会作为额外 client 注入所选入站（email `u-<name>@mmpanel`），有自己的订阅 `/sub/u/<uuid>`；到期或超额自动停用 + 下发 + TG 通知
- **订阅 6 种格式**：Clash/mihomo/stash、V2Ray(base64)、sing-box、Surge、Loon、QuantumultX；按 `?format=` 或 UA 自动识别（Surge/Loon/Quantumult/stash 都认）；Surge/Loon/QX 三种按公开语法生成，**还没用真实客户端验证过**
- **订阅过期/超额拦截**：`/sub/<token>` 命中过期或超额返回 403
- **证书三种拿法**：① 上传 PEM；② DNS-01（Cloudflare/阿里/腾讯/Namesilo，域名证书）；③ **HTTP-01 节点申请**（`POST /api/certs/acme-http`，或证书页「用节点申请」）—— 节点临时占 80 端口，支持 **IP 证书**（Let's Encrypt `shortlived` profile，约 6 天，到期前 2 天自动续）
- **ACME 自动续期**：每天检查 `source=acme` 证书，到期前 15 天内自动重签并下发到引用它的服务器（凭据存本地 sqlite `acme_meta` 表）
- **sing-box / WireGuard 流量计数**：agent 每 300ms 轮询 sing-box 的 Clash API（`/connections` + 全局 upload/download 总量）按入站归属；WireGuard 读 `wg show transfer`。这样 hysteria2/anytls/wg 也进流量日账了（sing-box 用户无 per-user 计数，只有入站级）
- **用户流量周期重置**：用户可设 `cycle_days`，到期自动清零用量并恢复启用（在 60s 轮询里检查）
- **登录安全**：每次登录成功/失败写 `security_events`；同一 IP 10 分钟内失败 5 次自动封禁 10 分钟（`ip_bans`，可手动解封），并走通知
- **延迟测速**：服务器页「测延迟」→ 主控对本机到每个入站端口做 3 次 TCP 握手测 RTT
- **流量日账**：按天按用户/入站落库（`traffic_daily`），「流量」页看近 7/30/90 天柱状图 + 用户/入站排行
- **订阅模板**：Clash 模板 YAML 存库，占位符 `{{proxies}}`/`{{proxy-groups}}`/`{{rules}}`/`{{name}}`，可设为默认；「模板」页编辑
- **日志**：读 journald 的 mmpanel 日志（最近 N 行 / 下载 2000 行）
- **备份/恢复**：`GET /api/backup/download`（`VACUUM INTO` 导出一致的 SQLite 快照），`POST /api/backup/restore` 上传后替换并自动重启
- **Webhook 通知**：除 TG 外，可填 webhook URL（POST JSON，含 text/content/msgtype）
- **TOTP 两步验证**：`/api/2fa/setup → enable → 登录带 code`；设置页可用
- **HTTPS**：设置页填 `tls_cert_name` → 重启主控即用该证书起 TLS（每次握手实时从证书库读，续期自动生效）；也可以走 Cloudflare Tunnel

## 快速开始（主控）

```bash
# 编译
go build -o bin/mmpanel ./cmd/mmpanel

# 启动主控（首次启动会打印随机管理员密码）
./bin/mmpanel -port 12889 -data ./data -admin admin
```

打开 `http://主控IP:12889`，用打印出来的账号密码登录。

## 接入一台节点服务器

1. Web 上「服务器」→ 添加服务器（填名称 + 公网 IP）
2. 点「安装」复制命令，在节点服务器（root）上执行：

```bash
curl -fsSL http://主控IP:12889/agent.sh | sudo bash -s -- --master http://主控IP:12889 --token <token>
```

脚本会：下载 agent 程序到 `/usr/local/bin/mmpanel` → 没有 xray 就调用 XTLS 官方脚本安装 →
写 systemd `mmpanel-agent.service` → 启动。刷新主控即可看到该服务器 `online`。

3. 「入站」→ 选服务器、协议、端口 → 添加入站 → 点「部署」下发到节点
4. 「订阅」→ 填名称创建 → 拿到 `http://主控IP:12889/sub/<token>`：
   - `?format=clash` / `v2ray` / `singbox`，不传按 User-Agent 自动判断

## 接口速查

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/login` | `{username,password}` → 种 cookie |
| GET | `/api/overview` | 统计 |
| GET/POST | `/api/servers` | 列表 / 新建 |
| PUT/DELETE | `/api/servers/{id}` | 改 / 删 |
| POST | `/api/servers/{id}/token` | 轮换 token |
| GET | `/api/servers/{id}/install` | 返回安装命令 |
| GET | `/api/servers/{id}/config` | 预览生成的 xray 配置 |
| POST | `/api/servers/{id}/deploy` | 下发并重启 |
| GET/POST | `/api/inbounds` | 列表 / 新建（自动补 uuid、reality 密钥、shortId） |
| PUT/DELETE | `/api/inbounds/{id}` | 改 / 删 |
| POST | `/api/inbounds/{id}/deploy` | 下发该入站所在服务器 |
| GET/POST | `/api/subscriptions` | 列表 / 新建 |
| PUT/DELETE | `/api/subscriptions/{id}` | 改 / 删 |
| GET/POST | `/api/users` | 用户列表 / 新建（`name,traffic_limit,expire_at,inbound_ids`） |
| PUT/DELETE | `/api/users/{id}` | 改 / 删用户 |
| POST | `/api/users/{id}/deploy` | 下发该用户所属入站的服务器 |
| GET | `/sub/{token}` | 公开订阅（clash/v2ray/singbox/surge/loon/qx） |
| GET | `/sub/u/{uuid}` | 用户专属订阅 |
| POST | `/api/password` | 改密码 `{old,new}` |
| GET/POST | `/api/certs` | 证书列表 / 上传（`name,cert_pem,key_pem`） |
| POST | `/api/certs/acme` | ACME 申请（`domain,email,provider,creds{}`） |
| DELETE | `/api/certs/{id}` | 删证书 |
| GET/POST | `/api/settings` | 通知/MCP 配置 |
| POST | `/api/settings/test-notify` | 发 TG 测试消息 |
| POST | `/api/servers/{id}/traffic` | 立即拉取该服务器流量 |
| POST | `/mcp` | MCP（JSON-RPC 2.0，Bearer token） |
| GET | `/agent/ws` | Agent WebSocket（`?token=`） |
| GET | `/agent.sh` | Agent 一键安装脚本 |

## 目录结构

```
cmd/mmpanel/main.go       主控 + agent 入口（同一二进制：`mmpanel` / `mmpanel agent`）
internal/store/           SQLite（modernc.org/sqlite，纯 Go）
internal/xray/            xray 配置生成 + 分享链接 + Clash/sing-box 出站转换
internal/sub/             订阅格式（Clash YAML / V2Ray base64 / sing-box JSON）
internal/api/             HTTP API + Agent WebSocket Hub
internal/web/index.html   单页前端（go:embed）
```

## 路线图（待实现，按参考产品功能对齐）

- [x] 改密码
- [x] 证书：上传 + ACME（DNS-01）+ 下发到节点（**自动续期还没做**，目前手动再点一次申请）
- [x] 流量统计：xray stats API 采集 → 入站流量，订阅配额/到期（**超额自动断网还没做**）
- [x] Telegram 通知（上下线 / 证书将过期）
- [x] MCP 接口
- [x] 用户 / 套餐 / 专属订阅 / 到期与超额自动停用
- [x] 订阅格式扩展到 6 种
- [x] ACME 自动续期
- [ ] 用户/套餐体系（流量、周期、限速、节点范围）、Telegram 绑定 + Mini App
- [x] 更多协议：Hysteria2 / AnyTLS（sing-box）+ WireGuard（内核 wg-quick）；**Snell / Mieru / Miu 没做**（Snell 闭源分发、Mieru 有自己的客户端配置体系、Miu 是原产品自研协议）
- [ ] 模板系统（V2 ACL4SSR → V3 mihomo）、12+ 客户端格式
- [ ] 节点测速、限速器、端口转发 / 反向隧道 / XHTTP
- [x] Webhook 通知
- [x] 备份/恢复（下载/上传）
- [x] 流量日账 + 仪表盘图
- [x] 订阅模板（Clash）
- [x] TOTP 两步验证
- [x] 日志查看
- [ ] SMTP 通知 / S3 备份
- [ ] 过期/超额自动停用订阅

## HTTPS（当前是明文 HTTP）

主控默认明文监听 `:12889`。套 Cloudflare Tunnel（本机的 cloudflared 是 token 托管模式、本地改不了 ingress）：

1. 打开 CF 面板 → Networks → Tunnels → 选中本机的隧道 → Configure → Public hostnames
2. Add a public hostname：`panel.404.wiki` → Service `HTTP` → `127.0.0.1:12889`

保存即生效（DNS 记录会自动建）。这样登录 cookie 才走 HTTPS。也可以自己在 nginx 上做 443 反代。

## 已知限制（v0.7）

- 节点申请证书期间会占用该节点 80 端口（几秒钟）
- IP 证书有效期约 6 天，靠每天检查、剩 2 天时自动续；节点离线时续期会失败并告警

- sing-box 入站有入站级流量计数（1s 轮询 Clash API），**没有用户级**计数 → sing-box 入站上挂的用户不参与配额判定
- 周期重置、到期停用都是 60 秒轮询判定，不是精确到秒
- 订阅模板只支持 Clash 格式（其它格式还是内置生成）
- 没有套餐/周期体系、没有节点库、没有转发链/负载均衡/反隧道（自用暂时不做）

- 流量统计只覆盖 xray 核心的入站（sing-box 官方 release 没有编译 v2ray_api，WireGuard 走内核没有计数）
- WireGuard 只支持单 peer（多 peer 需要每个 peer 一个客户端公钥，目前接口没开放）
- Snell / Mieru / Miu 三种协议未实现（原因见路线图）
- Surge / Loon / QuantumultX 三种订阅格式是按公开语法生成的，没用真客户端验证过

## 注意事项

- 默认 REALITY target 是 `www.microsoft.com:443`，xray 会警告“可能提高被封概率”，生产建议换成自己的冷门目标域名
- WS 传输在新版 xray 里已标 deprecated（建议 XHTTP），按需切换
- 面板默认 HTTP 明文，公网部署请套 HTTPS（反代 / Cloudflare Tunnel）
- 首次启动后请尽快修改管理员密码（v0.1 暂无改密界面，可删 `data/mmpanel.db` 重新初始化）
