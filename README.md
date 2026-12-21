# MMPanel · v0.23.2

**[正式版与更新说明](https://github.com/A1me7n/MMPanel/releases/tag/v0.23.2)**　Linux 单文件安装包适用于 systemd 主机。按架构下载 [AMD64 / x86_64](https://github.com/A1me7n/MMPanel/releases/download/v0.23.2/MMPanel-install-linux-amd64.sh) 或 [ARM64 / aarch64](https://github.com/A1me7n/MMPanel/releases/download/v0.23.2/MMPanel-install-linux-arm64.sh)，[核对 SHA-256 后安装](docs/install.md#单文件离线包)。

**[工作台与常用操作](docs/workspace.md)**　登录后查看 VPS、业务流量、待处理事项和最近部署。按 Ctrl+K 搜索菜单。[任务中心](docs/tasks.md)集中显示十类任务、下次执行时间和通知投递结果。完整清单见[本轮开发任务](docs/work-plan.md)。

| 模块 | 新增功能 |
| --- | --- |
| 节点 | [部署前检查、超时核对和历史草稿](docs/deployment-history.md)，[批量和定时测试、线路趋势、客户端选路](docs/line-quality.md) |
| 订阅 | [独立设备、下载记录、暂停和异常访问提醒](docs/devices.md)，[外部来源用量、过滤、命名与历史恢复](docs/source-management.md) |
| 备份 | [每日加密备份、本机轮换和可选 Cloudflare R2](docs/scheduled-backups.md)，支持下载、解密和恢复预检 |
| VPS | [专用目录文件管理](docs/vps.md#文件管理)、[Xray 与 sing-box 组件管理](docs/components.md)、[多币种成本、续费日历和按机器查看流量](docs/assets.md) |

自动备份、定时线路测试、文件管理和组件变更默认关闭。旧 Agent 不会自动升级。启用新版远程功能前，请先备份数据库，然后分别升级主控和所需的完整管理 Agent。

**[安全中心](docs/security-center.md)**　在「系统 → 安全中心」检查主控设置、管理登录设备、接收异常登录提醒、设置[管理 IP 白名单](docs/allowlist.md)、核对操作审计和逐台调整 [Agent 权限](docs/vps.md)。支持[加密下载及恢复数据库备份](docs/operations.md#备份与恢复)。白名单默认关闭，已有服务器保留原权限。

**[0.21.1 正式版](https://github.com/A1me7n/MMPanel/releases/tag/v0.21.1)**　忘记管理员密码时，使用新版标准安装的主控可执行 `sudo -u mmpanel /usr/local/bin/mmpanel --reset-password`，按提示输入两次新密码。无需原密码或重启。旧版主控可以单独下载新程序重置。在线升级、Docker 和旧版的用法见[本机重置管理员密码](docs/install.md#本机重置管理员密码)。

**[0.21.0 正式版](https://github.com/A1me7n/MMPanel/releases/tag/v0.21.0)**　新增 [VPS 地图、流量统计和续费提醒](docs/monitor-fleet.md)、[服务监控和公开状态页](docs/service-monitor.md)、[多地探测与 Agent 在线升级](docs/agent-updates.md)。[Agent 终端](docs/terminal.md)经 VPS 本机一次授权后，可直接从浏览器连接，无需填写 VPS 凭据或开放公网 SSH。仅监控模式仍只上报指标。

已有部署请先下载数据库备份，再到「系统 → 在线更新」[升级主控](docs/updates.md)。主控升级不会自动替换 Agent。符合条件的旧版完整管理 Agent 可在「服务器管理 → 升级 Agent」通过 SSH 完成首次升级，后续升级走 Agent 通道。使用下方一键安装命令会构建所克隆的源码。

**0.18.1 更新**　[批量创建节点](docs/operations.md#多台-vps-批量部署)支持自定义方案、复制线路和逐台调整。可与推荐方案混选，每台每批最多 16 条。[在线更新](docs/updates.md)在新版本旁显示安装按钮，受限时直接说明原因和操作步骤。已有部署只需升级主控。

**0.18.0 新增**　[一键接入 Cloudflare Tunnel](docs/tunnel.md)。用临时 HTTPS 登录，填一次 Cloudflare API 令牌，主控自动创建隧道并安装连接器。绑定面板域名并从新域名登录后，点「完成配置并关闭 IP 入口」，主控自动切换到本机监听。

**0.17.1 修复**　[在线更新](docs/updates.md)可直接检查和下载公开正式版，无需 GitHub 令牌。保存面板 HTTP / HTTPS 切换设置后，可在[证书管理、系统设置或域名管理](docs/domains.md#面板-https)重启面板 Web 服务。

**0.17.0 新增** [Cloudflare Tunnel 向导](docs/tunnel.md)。新建专用隧道，在主控机安装连接器，预览并绑定独立的面板和订阅域名。可分别解绑，保留原回源设置。

**0.16.0 新增** [自建和外部节点合并订阅](docs/imports.md)，同一链接可按客户端自动返回 Clash / Mihomo、sing-box 或 V2Ray 配置。新增各格式可导出数量、跳过原因和 [TLS 校验失败排查](docs/operations.md)。

**0.15.0 新增** [导入分享链接和上游订阅](docs/imports.md)、[VPS 服务与防火墙](docs/vps.md)、[主控在线更新](docs/updates.md)、[证书自动续期与失败重试](docs/renewal.md)。

**0.14.0 新增** [节点一键体检、多台 VPS 批量部署、数据库恢复预检与回退](docs/operations.md)。

MMPanel 是自托管的个人 VPS、节点和订阅管理面板。主控集中展示机器状态、历史曲线、部署变更和到期日。每台 Linux VPS 可以只上报系统指标，也可以交给主控管理节点和证书。

**自用快速上手**请看 [从接入第一台 VPS 到更新固定订阅](docs/personal-panel.md)。单个管理员就能使用全部功能，无需注册、套餐或商业授权。

**域名管理**支持分别设置面板、订阅和各台 VPS 的节点域名。参见 [Cloudflare 解析、域名绑定与证书管理](docs/domains.md)。订阅专用域名可限制为仅提供 `/sub/`，并选用独立的 HTTPS 证书。

主控和 Agent 共用一个 Go 二进制文件。主控内嵌网页，用 SQLite 存储数据。Agent 主动通过 WebSocket 连接主控，节点无需为监控单独开放入站端口。

## 一键安装

在支持 systemd 的 Linux 上，进入没有同名目录的路径后执行。

```bash
git clone --depth 1 https://github.com/A1me7n/MMPanel.git && cd MMPanel && sudo bash ./install.sh
```

新装的 systemd 主控默认监听 `0.0.0.0:12889`，请先用安全组或防火墙限制为自己的管理 IP。脚本不会自动放行端口。首次打开 `https://主控IP:12889/#/domains`，核对临时自签证书的 SHA-256 指纹后登录。执行 `sudo journalctl -u mmpanel -n 40 --no-pager` 可查看首次登录信息和指纹。已有部署升级时保留原启动参数。详见[安装、升级与回退](docs/install.md)和[项目现状与验证范围](docs/readiness.md)。

## 一键卸载主控

在使用一键脚本安装的 Linux 主控机上执行。**面板、订阅和主控托管的 Tunnel 连接器将停止，数据、证书和备份会保留。** 想先预览，在命令末尾加 `--dry-run`。

```bash
curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/A1me7n/MMPanel/main/install.sh | sudo bash -s -- --uninstall
```

已有最新源码时可直接执行 `sudo bash ./install.sh --uninstall`。无需升级主控。不会卸载 Agent、删除节点服务、改动防火墙或清理 Cloudflare 记录。重装时运行新版 `sudo bash ./install.sh` 即可沿用原配置和数据。详见[卸载和重装](docs/install.md#卸载和重装)。

## 启动主控

从源码构建需要 Go 1.26.0 或更高版本，首次构建需下载模块。以下命令在 Linux 的项目根目录执行。无需安装 Node.js 或独立数据库。

```bash
go build -trimpath -o bin/mmpanel ./cmd/mmpanel
./bin/mmpanel -bind 127.0.0.1 -port 12889 -data ./data -admin admin
```

1. 在主控本机打开 [管理面板](http://127.0.0.1:12889/)。远程试用可先通过 SSH 将本地端口转发到主控的 `127.0.0.1:12889`。
2. 空数据库首次启动时，终端会输出随机管理员密码。登录后点击侧栏的「管理员」修改密码，重新登录，在「系统设置」启用 TOTP 两步验证。
3. 接入远程节点前，准备一个节点可达的 HTTPS 地址。在「域名管理 → 面板域名」保存该地址。未设置时，安装命令会根据访问面板的地址生成。

| 参数 | 默认值 | 用途 |
| --- | --- | --- |
| `-bind` | 所有接口 | 监听地址，示例限制为仅本机 |
| `-port` | `12889` | 主控 HTTP 或 HTTPS 端口 |
| `-cloudflare-origin` | 关闭 | 独立 Cloudflare HTTPS 回源监听地址，需同时指定 `-bind 127.0.0.1` 或 `-bind ::1`。也可通过 `MMPANEL_CLOUDFLARE_ORIGIN` 环境变量设置。参见[回源设置](docs/domains.md#独立-cloudflare-回源入口) |
| `-data` | `./data` | 存放 `mmpanel.db`，长期运行建议指定绝对路径 |
| `-admin` | `admin` | 仅初始化管理员时生效，无法用来重置已有账号 |

**公网部署请先配置 HTTPS。** 同机反向代理可保留上述回环地址，转发原始 `Host`、`Authorization` 和 `/agent/ws` 的 WebSocket 升级请求。由代理覆盖设置 `X-Forwarded-Proto` 和客户端 IP 头，限制其他来源直接访问后端。也可以在「证书管理」导入证书，在「系统设置」选择主控服务证书，配置所需监听地址，重启后通过 HTTPS 访问。

也可用以下方式运行主控。请在启动前确认监听范围，同一数据库只运行一个主控实例。

- 使用 **systemd** 时，在仓库根目录执行 `sudo bash ./install.sh --port 12889`。脚本使用 `/usr/local/bin/mmpanel`、`/opt/mmpanel/data` 和 `mmpanel.service`。通过 `sudo journalctl -u mmpanel -n 30 --no-pager` 查看启动记录。
- 使用 **Docker Compose** 时，在干净的源码目录中执行 `docker compose up -d --build`，再用 `docker compose logs --tail 30 mmpanel` 查看日志。仓库配置使用宿主机网络，挂载 `./data` 到 `/app/data`。

## 接入 VPS

两种 Agent 都支持 systemd 和 [Alpine Linux（OpenRC）](docs/alpine.md)。Alpine 的支持范围限于 Agent，主控一键安装仍需 systemd。

在「VPS 总览」或「服务器管理」点击「添加服务器」，填写名称、分组、到期日和备注。仅监控时可以留空地址，提供订阅时请填写客户端可达的节点 IP 或域名。

| 接入方式 | 仅监控（默认） | 完整管理 |
| --- | --- | --- |
| 适用场景 | 查看现有 VPS 的运行状况 | 由主控管理节点服务 |
| 安装脚本 | `/monitor.sh` | `/agent.sh` |
| 服务名 | `mmpanel-monitor` | `mmpanel-agent` |
| 运行方式 | `agent -monitor-only`，使用低权限用户 | `agent`，以 root 运行 |
| 节点操作 | 只上报系统指标，拒绝执行管理命令 | 监控、配置下发、HTTP-01 证书申请和业务流量采集 |

1. 点击「添加并获取安装命令」，或在已有服务器旁点击「安装」。选择一种模式，检查主控 HTTPS 地址。脚本从主控的 `/bin/mmpanel` 下载当前程序，自动安装要求两端同为 Linux 且 CPU 架构一致（amd64 或 arm64）。跨架构部署时请从相同版本源码为节点单独构建。
2. 在对应 VPS 上执行新复制的命令。systemd 节点需有 Bash 和 curl。Alpine 节点可直接粘贴到 root 的 `sh`，命令会自动补装 curl 和 ca-certificates。非 root 用户可通过 sudo 或 doas 提权。
3. 回到面板确认服务器在线，核对接入模式和 Agent 版本。Agent 首次采样建立计数基线，通常约 5 秒后显示首批指标。

**安装命令包含专属令牌。** 每台 VPS 单独登记，同一令牌只运行一个 Agent。轮换令牌会断开原连接，需更新节点凭据并重启服务。切换模式时先停用原 Agent 服务，避免两个进程反复抢占连接。

完整管理脚本会安装或替换 `/usr/local/bin/mmpanel-agent` 及对应服务，请先备份已有配置。在 systemd 节点上，脚本会尝试安装 Xray、sing-box 和 WireGuard 工具，并尝试开启 IPv4 转发。

**Alpine（OpenRC）** 可在复制完整管理命令前勾选「允许安装和更新组件（Alpine）」（默认关闭）。Agent 上线后，在「VPS 管理 → 组件管理」为目标 VPS 打开「组件变更」，检查稳定版并由管理员确认安装 Xray 或 sing-box。首次安装后服务保持停止，请到「节点管理」复核部署。WireGuard 工具、防火墙和转发规则需自行准备。详见 [Alpine 部署前检查](docs/alpine.md#部署线路前的准备)。

仅监控脚本使用独立的 `/usr/local/bin/mmpanel-monitor`，不会安装线路组件。完整管理和仅监控分别通过 `/etc/mmpanel-agent.env` 和 `/etc/mmpanel-monitor.env` 向服务传入 `MMP_AGENT_TOKEN`。

## 查看监控

总览可切换卡片、列表和地图，按名称、IP、位置、备注搜索，按分组、在线状态、流量预警或近期到期筛选。点击服务器名称查看详情。暂停页面刷新不会停止 Agent 采样。

- **VPS 管理**入口在 VPS 详情和服务器管理。完整管理 Agent 支持 [分类日志、服务启停和浏览器终端](docs/terminal.md)。在 VPS 本机为普通账号授权一次，即可通过「Agent 终端」连接，免填 VPS 凭据，无需公网 SSH。也可以选择「手动 SSH」。服务操作和两种终端都要验证面板管理员身份。UFW 默认只读，按需开启已部署节点的 IPv4 UFW 放行与撤销。详见 [VPS 管理](docs/vps.md)。
- **服务监控**支持 HTTP(S)、面板回源、订阅导出、订阅回源、节点协议和 Cloudflare Tunnel 检查。可按小时查看结果、故障及恢复时间，选择公开别名后启用独立状态页。详见 [服务监控](docs/service-monitor.md)。
- **节点运维**可从多台 VPS 比较到主控的连接质量，并逐台预览和确认 [Agent 更新](docs/agent-updates.md)。
- **主机详情**展示 CPU、内存、Swap、系统负载、运行时间、操作系统、内核和架构。磁盘容量只统计根文件系统。
- **网络**展示网卡累计收发字节、实时上下行速率和 TCP / UDP 在用套接字数。采样过滤回环和常见重复计数的虚拟接口。主控约每 15 秒通过 WebSocket Ping/Pong 测量到 Agent 的往返延迟，在历史曲线中显示有效样本的中位数和 P95。详情中的「一键体检」会按成功部署记录检查监听、防火墙、解析、证书和客户端实际连接。
- **历史曲线**可选最近 15 分钟、1 小时、24 小时或 7 天，较长区间会抽样显示。Agent 每 5 秒采样，主控按接收时间记录。每条连接在内存中保留最近 180 个点，约 15 分钟，重连后重新积累。每台服务器每分钟最多保存一个样本到 SQLite，保留 7 天。
- **资源告警**支持 Telegram、Webhook、飞书、企业微信和 Resend 邮件。在「系统设置」为 CPU、内存、磁盘设置整数百分比阈值，范围为 1–100，填 0 停用。主控每分钟检查一次，连续 3 次达到阈值时发送告警，连续 3 次低于阈值时发送恢复通知。

## 完整管理功能

「添加节点」提供日常直连、XHTTP 直连、域名接入、标准 TLS、UDP 线路五种[推荐方案](docs/personal-panel.md#如何选择节点)。也可自定义。面板会提示所选协议的端口、证书和客户端要求。提示只能反映已登记的节点，实际的主机监听、防火墙和云端规则需分别核对。

在[批量创建](docs/operations.md#多台-vps-批量部署)中可以混选推荐和自定义方案。同一协议可复制多条，统一设置后逐台调整，预览并保存草稿，再复核部署。

在「节点管理」选择完整管理的 VPS，新增节点并保存草稿。一个节点对应一个入站。点击「复核部署」，检查变更、目标机器和最终配置，再确认下发。部署会重新生成整台服务器上已启用入站的配置，并可能重启相关服务。复核后若草稿变化，面板会要求重新核对。

「运维中心」汇总离线、临期、部署失败与待核对项目，可查看近期部署和下载数据库备份。每台机器保留最近 10 条回执和最后一次成功的节点快照。上次成功表示收到了 Agent 的成功回执，无法保证网络可达，也不追踪绕过面板对远端配置的修改。移除 WireGuard 或独立进程时，请按提示核对实际接口和服务。

| 节点组件 | 协议与限制 |
| --- | --- |
| Xray | VLESS、VMess、Trojan、Shadowsocks、SOCKS5。根据协议选择 TCP、WebSocket 或 XHTTP，VLESS 支持 REALITY |
| sing-box | Hysteria2、AnyTLS、TUIC。使用 TLS 时请准备匹配的证书 |
| WireGuard | 使用内核接口及 `wg-quick`，当前每个入站支持一个 peer |
| 外部服务 | Snell v4、Snell v5、Snell + ShadowTLS。内置下载地址面向 Linux AMD64，组合模式还会占用相邻的下一端口 |

### 外部节点与上游订阅

已有客户端分享链接时，选择「节点管理 → 导入链接」。整份订阅点击「导入订阅源」并填写 HTTPS 地址，先查看节点预览再保存。到「我的订阅」中自行勾选单条或跟随整个来源。选好自建节点范围，保存后选择「自动识别」并复制链接。也可手动固定格式。现有订阅不会默认带上新导入的外部线路，分享链接也不会写进 VPS 配置。详见[导入指南](docs/imports.md)。

### 用户、订阅和流量

新建或轮换普通订阅时生成 192 位随机令牌。可为临时设备设置到期时间。普通和用户专属链接共用来源 IP 限流，同一窗口内 60 秒累计 12 次无效尝试后返回 429 并提示等待秒数。详见[订阅泄露与防护](docs/personal-panel.md#如何保护订阅链接)。

- **我的订阅**通过 `/sub/{token}` 分发节点。新建时默认使用「已部署版」，可动态包含全部启用的节点，或手动选择固定名单。保存草稿或部署失败时沿用最后成功的版本。停用或删除会立即移出订阅，远端撤销需另行部署。切换为「当前草稿」后，编辑会直接影响订阅。支持格式预览、单独指定 Clash 模板、复制链接、本地生成二维码和主动轮换令牌。
- **兼容旧数据**。旧订阅继续使用原令牌与草稿发布方式，可手动切换。用量按所含启用入站的累计流量计算，多个订阅可能共享统计。已有的到期或超额限制会使请求返回 403，已导入客户端的凭据仍可能有效。
- **高级功能**内保留用户管理和 `/sub/u/{uuid}` 专属链接。创建用户、变更绑定或删除用户后，请重新部署所有受影响的服务器，包括移出的节点。
- **订阅格式**按客户端自动识别，也可在链接末尾添加 `?format=clash`，参数值可选 `clash`、`v2ray`、`singbox`、`surge`、`loon` 或 `qx`。Clash 系列支持 YAML 模板，占位符为 `{{proxies}}`、`{{proxy-groups}}`、`{{rules}}` 和 `{{name}}`。各客户端支持的协议不同，分发前请实际导入验证。
- **业务流量**由主控约每 60 秒向完整 Agent 拉取，与 VPS 网卡统计分开。「流量统计」提供近 7、30、90 天的入站日账和排行。用户超额、到期和周期重置也在此轮询中检查，离线节点需要恢复连接后确认配置已同步。
- **用户流量统计**依赖 Xray 的用户计数。sing-box 根据 Clash API 分摊入站流量，WireGuard 按内核接口计数差值上报，Agent 重启间隔内的流量不计入。两者均不提供独立用户计数。Snell 等外部服务没有同等的流量采集。请勿把这些数据直接用于精确计费。

### 证书与登录安全

证书库支持上传 PEM、ACME DNS-01（Cloudflare、阿里云、腾讯云、NameSilo）和节点 HTTP-01（域名或 IP）。HTTP-01 需要完整管理节点在线，且外部可访问其临时监听的 TCP 80 端口。

主控启动约 1 分钟后首次检查 ACME 证书，此后每小时检查。通常剩余三分之一有效期时开始续期，总有效期不足 10 天时会提前到剩余一半。可单独暂停、立即续期、查看失败原因与下次重试时间。详见[证书续期](docs/renewal.md)。成功后会尝试向引用该证书的 TLS 入站重新下发。手动上传的证书需自行更新。证书和用户自动任务遇到没有成功记录、节点或地址有未确认修改、上次部署失败时会跳过下发，请及时人工复核并部署。

「日志与安全」可查看登录事件和解除 IP 封禁。同一 IP 在 10 分钟内累计验证失败 5 次会被临时封禁 10 分钟。启用 TOTP 后，登录需输入验证器生成的 6 位动态码。「安全中心 → 安全通知」默认通过已配置的通知渠道发送新 IP 登录、临时封禁和管理员密码变更提醒，请先核对接收人。

## 升级、备份与回滚

0.15.0 起可在「在线更新」检查正式版，支持非 root Linux systemd 主控在校验和备份后切换版本。首次从旧版本更新仍需使用安装脚本或替换程序，旧版服务需启用更新配置。详见[在线更新和回退](docs/updates.md)。

1. **备份**时在「系统设置」下载加密的 `.mmpbak` 文件，分开保管备份密码，另存当前二进制文件、服务单元、启动参数、节点配置和反向代理配置。数据库含证书私钥、令牌和 DNS 凭据，请限制原库和自动快照的访问。
2. **升级主控**时用新版本重新构建，停止旧进程，替换程序，沿用原来的 `-data` 路径和监听参数启动。检查登录和服务器列表。旧 Agent 可继续连接，但不会上报新增的系统指标。
3. **逐台升级 Agent** 时先选一台旧节点，保留原服务器记录和令牌。标准 systemd 完整管理 Agent 优先使用[节点运维](docs/agent-updates.md)中的「升级 Agent」。[Alpine 节点](docs/alpine.md)在主控升级后重新复制同一模式的安装命令执行。其他仅监控模式和自定义服务按原方式维护。确认新版本已连接并能显示指标后再升级其余节点。
4. **回滚**时停止对应服务，换回备份的二进制和服务配置。若需回退数据库，将升级前快照另存为干净数据目录下的 `mmpanel.db`，用旧版本指向该目录启动。核对数据和节点后再恢复访问，保留升级后的目录以便排查。

如需保留自定义服务单元，可只替换程序。以下示例使用 0.18.1 完整 Agent 的默认路径。先将与节点架构匹配、已核对来源和版本的新程序放在节点当前目录的 `./mmpanel`。旧版可能仍与主控共用同一个文件，请先用 `systemctl cat mmpanel-agent` 检查 `ExecStart`，避免误替换主控。

```bash
sudo install -m 0755 ./mmpanel /usr/local/bin/mmpanel-agent.new &&
sudo cp -p /usr/local/bin/mmpanel-agent "/usr/local/bin/mmpanel-agent.bak-$(date +%Y%m%d-%H%M%S)" &&
sudo mv /usr/local/bin/mmpanel-agent.new /usr/local/bin/mmpanel-agent &&
sudo systemctl restart mmpanel-agent
sudo journalctl -u mmpanel-agent -n 30 --no-pager
```

仅监控节点检查日志时使用 `mmpanel-monitor`。删除服务器记录会删除关联的入站和监控历史，节点上的服务需单独停用。

**恢复**　在系统设置上传备份并预检，核对记录数量和摘要后，验证当前管理员身份，确认下次启动时应用。重启前可撤销。主控会先保存原库快照，再在事务中恢复，成功后需使用备份中的账号重新登录。详见[备份与恢复](docs/operations.md#备份与恢复)。

## 常用接口

登录使用 `POST /api/login`，提交 JSON 字段 `username`、`password`，启用两步验证时携带 `code`。登录成功后保存 `mmp_s` Cookie。管理接口需要有效会话，调用方需检查 HTTP 状态码和响应的 `ok` 字段。

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/api/me`、`/api/overview` | 检查会话、资源数量 |
| POST | `/api/password`、`/api/logout` | 改密、退出登录。改密须提交 `old` 和 `new`，成功后该账号的全部会话失效 |
| GET | `/api/monitor` | 服务器状态、分组、最新指标和 CPU 趋势 |
| GET | `/api/servers/{id}/metrics?range=15m` | 历史指标，支持 `15m`、`1h`、`24h`、`7d` |
| PUT | `/api/servers/{id}/meta` | 更新 `group`、`note` 和 `expires_at` |
| GET / POST | `/api/servers`、`/api/inbounds`、`/api/users`、`/api/subscriptions` | 列表和创建，路径追加 `/{id}` 后可用 PUT 编辑或 DELETE 删除 |
| GET | `/api/servers/{id}/install`、`/api/servers/{id}/config` | 两种安装命令、配置预览 |
| GET | `/api/deployments` | 各服务器的草稿版本、已部署版本、差异、警告和回执 |
| POST | `/api/servers/{id}/deploy?version=…` | 传入配置预览的 `deployment.draft_version`，草稿已变化时返回 409。旧接口仍允许省略版本 |
| GET | `/api/subscriptions/{id}/preview?format=clash` | 节点列表和输出内容。附加 `&nodes_only=1` 只读取节点摘要和流量 |
| GET | `/api/subscriptions?summary=1` | 仅返回订阅元数据和短令牌订阅编号 `legacy_ids`，省略全部令牌 |
| POST | `/api/subscriptions/{id}/link?format=v2ray` | 登录后获取一条订阅的当前链接 |
| GET | `/api/subscriptions/{id}/qr?format=clash` | 主控生成的私有订阅二维码 |
| GET | `/api/domains` | 面板、订阅地址及订阅专用模式 |
| PUT | `/api/domains/panel`、`/api/servers/{id}/domain` | 保存面板 HTTPS 地址和服务证书、单台服务器的节点域名 |
| PUT | `/api/subscriptions/base-url` | 设置 `base_url`、`subscription_only` 和可选的 `subscription_tls_cert` |
| POST / DELETE | `/api/cf/token` | 验证并保存或解绑 Cloudflare 令牌 |
| GET | `/api/cf/zones` | 查询授权区域 |
| GET | `/api/cf/tunnel` | 查看专用 Tunnel、连接状态、无令牌的安装命令和域名 |
| POST | `/api/cf/tunnel/create`、`/api/cf/tunnel/token` | 确认新建专用 Tunnel、按需读取连接令牌 |
| POST | `/api/cf/tunnel/install`、`/api/cf/tunnel/finish` | 主控安装或修复连接器、经已绑定的面板域名确认转为回环监听 |
| POST | `/api/cf/tunnel/preview`、`/api/cf/tunnel/apply` | 预览及确认面板或订阅的 Tunnel 路由和 DNS 变更 |
| POST | `/api/cf/dns/preview`、`/api/cf/dns/apply` | 预览、确认创建或修改 A / AAAA 记录 |
| POST | `/api/certs/cf` | 使用已连接的 Cloudflare 令牌签发 DNS-01 证书 |
| POST | `/api/subscriptions/{id}/rotate` | 轮换订阅令牌，原链接立即失效 |
| POST | `/api/servers/{id}/token`、`/api/servers/{id}/deploy`、`/api/servers/{id}/traffic` | 轮换令牌、部署、拉取业务流量 |
| GET | `/api/traffic/daily?days=30` | 流量日账和排行 |
| GET / POST | `/api/certs`、`/api/settings` | 读取证书列表或上传 PEM、读取或保存设置 |
| POST | `/api/certs/acme`、`/api/certs/acme-http` | DNS-01、HTTP-01 签发证书 |
| POST | `/api/servers/{id}/diagnose` | 只读体检，选填 `?inbound_id=数字` 限定单一节点 |
| POST | `/api/servers/{id}/batch-inbounds` | 带 `version` 和 `items` 原子创建单台机器的 1–16 条草稿。自定义项使用 `profile=custom` 和 `protocol`、`transport`、`security`。部署另行确认 |
| GET / POST | `/api/imports`、`/api/sources` | 列出或添加外部节点、HTTPS 订阅源 |
| POST | `/api/imports/preview`、`/api/sources/preview` | 识别单条链接，或抓取并预览上游订阅 |
| PUT / DELETE | `/api/imports/{id}`、`/api/sources/{id}` | 修改或移除外部节点及来源 |
| POST | `/api/sources/{id}/refresh` | 手动刷新，失败保留上一次成功的线路 |
| GET | `/api/servers/{id}/vps` | 读取节点服务和 IPv4 UFW 规则 |
| GET | `/api/security/center`、`/api/security/events` | 安全配置体检与操作记录 |
| GET / POST | `/api/security/sessions`、`/api/security/sessions/revoke` | 查看本账号会话、注销其他会话 |
| GET / PUT | `/api/security/allowlist` | 读取或设置管理 IP 白名单 |
| PUT | `/api/security/alerts` | 调整三类安全通知 |
| GET / PUT | `/api/servers/{id}/vps/permissions` | 读取或设置该 VPS 的六项管理权限 |
| GET / POST | `/api/servers/{id}/files` | 查看文件管理能力，读取或更新专用目录 |
| POST | `/api/servers/{id}/components/{status,check,apply}` | 查询、复核和确认组件变更 |
| POST | `/api/servers/{id}/{deployment-check,deployment-task,deployment-restore}` | 部署预检、回执核对和历史草稿 |
| GET / PUT | `/api/costs`、`/api/costs/{id}` | 查看资产或更新单台 VPS 成本 |
| GET / POST | `/api/lines` | 查看线路与趋势、设置标记和计划或运行测试 |
| GET / POST | `/api/subscriptions/{id}/activity` | 设备、成功下发记录、访问与选路 |
| GET / PUT | `/api/backup/schedule` | 查看和调整定时备份计划 |
| POST | `/api/backup/schedule/{run,download}` | 立即备份或下载指定的加密文件 |
| GET | `/api/tasks` | 后台任务与通知投递 |
| POST | `/api/tasks/alerts/{id}/retry` | 复核并补发失败通知 |
| POST | `/api/servers/{id}/vps/service` | 服务分类日志、启停和重启 |
| POST / WebSocket GET | `/api/servers/{id}/vps/terminal` | 申请一次性票据、连接 SSH |
| GET / POST | `/api/watches` | 汇总服务、主机覆盖率和故障记录，新增监控 |
| PUT / DELETE / POST | `/api/watches/{id}`、`/api/watches/{id}/run` | 修改、删除或立即检查 |
| PUT / GET | `/api/watches/status`、`/api/watches/preview` | 选择状态页内容、管理员预览 |
| GET / PUT / POST | `/api/watches/channels`、`/api/watches/channels/test` | 通知渠道配置和试发 |
| GET / PUT / POST | `/api/agent-ops`、`/api/agent-ops/quality`、`/api/agent-ops/quality/run` | 运维状态、选择探测机、立即探测 |
| POST | `/api/servers/{id}/agent-update/check`、`/api/servers/{id}/agent-update/apply` | 预览、确认单台 Agent 更新 |
| POST | `/api/servers/{id}/agent-update/bootstrap/check`、`/api/servers/{id}/agent-update/bootstrap/apply` | 预览、确认通过 SSH 首次升级旧版 Agent |
| POST | `/api/servers/{id}/vps/preview`、`/api/servers/{id}/vps/apply` | 预览并确认节点 UFW 操作 |
| GET | `/api/update` | 主控版本、平台与更新状态 |
| POST | `/api/update/check`、`/api/update/apply` | 检查 GitHub 正式版，确认校验、备份和安装 |
| PUT | `/api/certs/{id}/renewal` | 暂停或恢复 ACME 自动续期 |
| POST | `/api/certs/{id}/renew` | 确认后提交单张证书的续期任务 |
| GET | `/api/backup/download` | 下载已校验的快照，剔除会话及恢复计划 |
| GET / POST / DELETE | `/api/backup/restore` | 查看计划、上传文件预检、按计划 ID 取消 |
| POST | `/api/backup/restore/confirm` | 提交 `id`、`password` 及可选的 `code`，确认在下次启动时导入 |
| GET | `/agent/ws` | Agent WebSocket，使用节点专属 Bearer 令牌 |
| POST | `/mcp` | JSON-RPC 2.0，使用独立的 MCP Bearer 令牌，`tools/list` 可查可用工具 |

订阅链接本身即为访问凭据，请勿公开。API 中流量上限使用字节，时间戳使用 Unix 秒。

## 开发与测试

```bash
go test ./...
go build -o bin/mmpanel ./cmd/mmpanel
```

程序入口位于 `cmd/mmpanel`。`internal/monitor` 负责 Linux 采集，`internal/api` 处理 HTTP 与 WebSocket，`internal/store` 管理 SQLite。`internal/xray`、`internal/sb` 和 `internal/sub` 负责配置与订阅转换。网页源码位于 `internal/web`，修改后需重新编译。

### Linux 隔离集成测试

具备命名空间权限的 Linux 测试机需安装 Xray、sing-box、Python 3、curl、OpenSSL、iproute2 和 util-linux。在仓库根目录编译后运行 `sudo sh tests/node-lab.sh "$PWD/bin/mmpanel"`。脚本使用独立网络、进程和挂载空间，在内存盘启动临时主控、Agent 和两个内核，以本地进程管理器代替宿主机 systemd。测试 13 组节点组合的订阅与回环传输（含 Xray 客户端读取 VLESS + XHTTP + REALITY 链接）、无效配置拒绝、停用、双域名 HTTPS 及订阅隔离。WireGuard 仅验证客户端配置，未建立内核隧道。该脚本不访问公网，无法验证外部线路、Cloudflare 实际授权或公网签发。
