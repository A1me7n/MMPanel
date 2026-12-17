# MMPanel · Xray 多服务器管理与订阅系统

参考「妙妙屋X」的功能清单自研的 **Master-Agent 架构** Xray 面板：
一台主控管所有节点服务器，网页上点几下就能创建入站、下发配置、签发订阅。

> 纯 Go 单二进制（主控和 Agent 同一个程序），SQLite 存储，前端内嵌。
> 不依赖 Docker / Node / PostgreSQL。

## 功能（v0.1 已实现）

- **Master-Agent 架构**：Agent 通过 WebSocket 连回主控（自动重连），主控下发 Xray 配置、Agent 落盘 + 校验 + 重启
- **服务器管理**：添加/删除/改地址、轮换 token、一键安装命令（curl 一条命令装 Agent）
- **入站管理**：VLESS（含 REALITY 自动生成 x25519 密钥对）/ VMess / Trojan / Shadowsocks；
  传输 tcp / ws；安全层 reality / tls / none
- **Xray 配置自动生成**：stats、sniffing、geoip:private 阻断、freedom/blackhole 出站
- **订阅**：一个订阅对应一组入站；三种格式自动识别（Clash/mihomo YAML、V2Ray base64、sing-box JSON）
- **Web UI**：登录 / 概览 / 服务器 / 入站 / 订阅 三个 Tab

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
| GET | `/sub/{token}` | 公开订阅（clash/v2ray/singbox） |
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

- [ ] ACME 证书自动申请/续期（Cloudflare/阿里/腾讯/Namesilo）并分发到引用它的服务器
- [ ] 流量统计：xray stats API 采集 → 用户/订阅流量配额、到期时间
- [ ] 用户/套餐体系（流量、周期、限速、节点范围）、Telegram 绑定 + Mini App
- [ ] 更多协议：Hysteria2 / AnyTLS / Snell / Mieru / WireGuard / Miu
- [ ] 模板系统（V2 ACL4SSR → V3 mihomo）、12+ 客户端格式
- [ ] 节点测速、限速器、端口转发 / 反向隧道 / XHTTP
- [ ] 通知（Telegram/SMTP/各种 webhook）、WebDAV/S3 备份
- [ ] MCP 接口（让 AI 管控面板）

## 注意事项

- 默认 REALITY target 是 `www.microsoft.com:443`，xray 会警告“可能提高被封概率”，生产建议换成自己的冷门目标域名
- WS 传输在新版 xray 里已标 deprecated（建议 XHTTP），按需切换
- 面板默认 HTTP 明文，公网部署请套 HTTPS（反代 / Cloudflare Tunnel）
- 首次启动后请尽快修改管理员密码（v0.1 暂无改密界面，可删 `data/mmpanel.db` 重新初始化）
