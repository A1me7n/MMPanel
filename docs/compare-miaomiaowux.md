# 妙妙屋X 官方镜像分析（本地试用实例）与 mmpanel 差距清单

> 分析对象：`ghcr.io/iluobei/miaomiaowux:latest`（0.6.5，2026-12-10 构建）
> 实例：容器 `mmwx-official`，`127.0.0.1:12900 → 12889`，数据 `/opt/mmwx-official/data/mmwx.db`
> 许可证：TRIAL（5 服务器 / 5 节点 / 5 用户，到期 2027-01-16，features: limiter, speed_test, embedded, server_share, reality_pool, mesh_servers, app_push）
> 仅做黑盒观察（UI / API 流量 / SQLite schema / 设置项），未复制其代码或 UI。

## 一、它怎么跑的

- **单容器**：Debian 13 + nginx 1.31.11（njs、acme.sh 0.4.2）+ 一个 61MB 的 Go 二进制 `/app/server` + SQLite（首次初始化可选 PostgreSQL）。
- `entrypoint.sh` 做的事：nginx 配置和证书持久化到 `/app/data/nginx`；PUID/PGID；可选 `mmwx-guardd`（Action Guard，镜像已去 Guard 化）；**面板内在线升级**（新二进制写 `/app/data/server` + `server.version`，重启后取较新那份）；`DOCKER=1` 标记。
- **API 走加密通道**：`POST /api/securechan/handshake` 交换密钥（x25519，密钥落 `/app/data/mmwx_app_x25519.key` / `mmwx_app_x25519_user.key` / `mmwx_master.key`），之后所有业务请求都是 `POST /api/v3u` 密文；未握手直接 403 `SECURE_CHANNEL_REQUIRED`。
- **主控 ↔ Agent**：主控主动轮询（`heartbeat_interval=30s`；转发状态轮询 17s）；`remote_servers` 表存 token/status/last_heartbeat，还有 `server_xray_config_snapshots` 存下发配置历史。
- **License**：`system_settings.license_key` + `license_status`（含 `entitlement` 签名、`signing_key_certificate`、`last_check` 时间）→ 在线校验、绑定本机，按档位限制服务器/节点/用户数并开关功能。
- **协议**（节点页文案）：VMess / VLESS / Trojan / Shadowsocks / Hysteria / Socks / AnyTLS / Snell / TUIC（仅导入）/ WireGuard。
- **订阅格式/模板**：Clash(mihomo yaml) / Surge / Loon / QuanX / sing-box；镜像自带 6 个模板文件（`default__singbox.json`、`fake_ip__v3.yaml`、`icon_ruleset__v3.yaml`、`redirhost__v3.yaml`、`starter__qx.qx`、`surge_cn__surge.conf`）。
- **定时任务**（`task_runs`）：cert_renewal、traffic_collector、traffic_enforcer、traffic_ledger_audit、traffic_snapshot_backfill、traffic_leak_watch、speed_collector、rule_provider_refresh、server_traffic_reset_guard、probe_quality_alert、server_resource_alert。
- **系统设置 15 个页签**：Subscriptions / Features / Users / Notifications / Security / Probe / Appearance / Announcements / TG Bot / Plugins / MeowNest / Verification / System / Database / License。
- **MCP**：通过 API Token（`user_api_tokens` / `open_api_keys` 带 scopes、IP 白名单）+「一键接入」提示词（粘贴给 Claude Code / Codex / OpenClaw / Hermes / Cursor 自动配好）。
- **数据模型 147 张表**（节选）：
  - 用户/套餐：`users` `packages` `user_package_assignments` `share_packages` `share_package_assignments` `invite_codes` `renewal_requests` `user_settings` `user_tokens` `user_subaccounts` `user_package_overlays` `user_routed_outbounds` `deleted_nodes`
  - 节点：`nodes`（从 URI 解析，带 clash_config/parsed_config）`node_unlocks`（流媒体解锁检测）`node_reachability` `speed_test_results` `speed_testers` `wg_devices` `wg_leases`
  - 流量账本：`traffic_daily_users` `traffic_daily_nodes` `traffic_daily_user_nodes` `traffic_daily_user_emails` `traffic_daily_system_servers` `traffic_audit_hourly`（按小时+host+分类）`traffic_leak_watch` `server_daily_guard` `traffic_snapshots` `traffic_daily_meta` `user_speed_peaks` `server_traffic_samples`
  - 服务器：`remote_servers` `server_groups` `shared_servers` `federated_servers` `mesh_accounts/sites` `reverse_tunnel_hubs/links` `server_return_routes` `server_xray_config_snapshots` `xray_servers` `server_unlocks`
  - 证书：`certificates` `dns_providers` `xray_cert_sync_state`（auto_renew、challenge_mode、webroot）
  - 订阅：`subscribe_files` `templates` `rule_providers` `rule_versions` `custom_rules` `custom_rule_applications` `override_scripts` `override_optins` `override_shares` `proxy_provider_configs` `external_subscriptions` `user_merged_subscriptions`
  - 转发：`forward_chains` 及 20 张关联表（hops/groups/paths/line_maps/port_ranges/addr_pool/hop_metrics/…）
  - 插件：`plugins`（manifest/digest/signed/trusted）+ `plugin_files` `plugin_kv` `plugin_logs` `plugin_dev_sessions`
  - 通知：`notify_channels` `app_push_devices` `announcements` `tg_audit` `tg_user_expiry_reminders`
  - 安全：`ip_bans` `security_events` `webauthn_credentials` `firewall_whitelist` `mobile_devices` `mobile_device_policy` + `system_settings.machine-id`
  - 运维：`task_runs` `traffic_records` `system_config`（30+ 开关）`system_settings`（18 项）

## 二、mmpanel 对比：我们缺什么

### P0（不补就卖不动 / 用户直接用不了）

| # | 缺的能力 | 说明 |
|---|---|---|
| 1 | **套餐/周期体系** | 他们：套餐模板（流量上限、周期天数、重置日、节点集合+倍率）→ 分配给用户 → 自动周期重置；还有「共享套餐」（把套餐额度分享给别人）。我们只有用户身上的单组字段，没有套餐、没有周期重置、没有节点倍率。 |
| 2 | **流量账本** | 他们按 日×用户 / 日×节点 / 日×服务器 / 日×email / 小时×host 记录，带快照回填、未归属流量监测（leak watch）、服务器配额守卫、自动限流/停用。我们只有入站累计值和用户累计值，没有按天、没有历史回填、没有未归属检测。 |
| 3 | **节点库模型** | 他们「节点」= 从 URI 解析出来的配置（可手输、可导入外部），与服务器解耦；可建链式代理、节点解锁检测、可达性探测。我们只有「服务器上的入站」，没有节点库这一层。 |
| 4 | **订阅模板系统** | 他们内置 Clash/Surge/Loon/QX/sing-box 模板文件，支持 include-all/filter/proxy-groups 注入、rule-providers、custom_rules、override_scripts、外部订阅合并。我们是代码里生成，无法换模板、无法加规则集。 |
| 5 | **用户续费/邀请码/TG 绑定** | 他们：`invite_codes`（注册码，带绑定用户/套餐/次数/有效期）、`renewal_requests`（用户提交续费申请，管理员审批）、TG 绑定与审计。我们都没有。 |
| 6 | **账户安全** | 他们：Passkey/WebAuthn；IP 封禁；安全事件表；会话 idle；防火墙白名单。我们只有 bcrypt + cookie 会话。 |

### P1（竞争力）

| # | 缺的能力 |
|---|---|
| 7 | 多通道通知 + 约 20 个事件开关（TG Bot / Webhook / SMTP 等），我们只有 TG 三类 |
| 8 | 备份/恢复（下载、上传恢复，ZIP 或加密）、日志管理中心（系统/Agent/定时任务/安全）、定时任务页 |
| 9 | 插件系统（安装、签名/信任、KV、日志、开发会话） |
| 10 | 端口转发链（hops/groups/paths/DNS 线路/端口池/健康指标/画布编排） |
| 11 | 负载均衡、反向隧道、mesh 服务器组网 |
| 12 | 外部订阅同步、proxy provider、短链/自定义短码 |
| 13 | 节点解锁检测（Netflix/OpenAI 等）、服务端+客户端测速 |
| 14 | 分享服务器（把某台服务器共享给其他主控/用户）、联邦（federation） |
| 15 | Nginx 网站管理（站点/证书/stream 配置）、ACME 支持通配符与多 CA/HTTP-01 部署 |
| 16 | 中英双语、外观/公告/自定义品牌、MeowNest、探针（probe） |
| 17 | 在线热升级（面板内更新二进制）、PostgreSQL 支持 |

### P2（不必抄）
- License 在线校验/授权签名（我们自用，不需要）
- Action Guard / machine-id 机器绑定（商业保护手段）
- APNs 移动端推送

### 我们比它强的地方
- 协议大体对齐：他们节点页列的是 VMess/VLESS/Trojan/SS/Hysteria/Socks/AnyTLS/Snell/TUIC(仅导入)/WireGuard；我们已有 vless/vmess/trojan/ss（xray）+ hysteria2/anytls（sing-box）+ wireguard（wg-quick），缺 Snell、TUIC、Socks、Hysteria(1)。差别是我们直接在服务器上建入站，他们是「节点 URI 解析成节点库」再下发 Xray 配置。
- Agent 用 WebSocket 长连（秒级上下线通知），他们是 30s 心跳轮询。
- 我们已有内置 MCP（9 工具）、Telegram 直连通知；他们 MCP 要通过 API Token + 一键接入提示词。

## 三、建议下一步（按实现成本/收益）

1. **套餐 + 周期重置**（packages 表 + user_package_assignments + 周期任务每天重置额度）— 最影响「卖套餐」。
2. **按天流量账本**（每日落 `traffic_daily_users` / `traffic_daily_nodes` / `traffic_daily_servers`，支持查询 30 天图表）+ 自动超额停用已有基础。
3. **节点库**（把入站抽象成「节点」，支持手输 URI 解析/导入）— 为订阅模板和共享打底。
4. **订阅模板 + rule_providers**（至少 Clash/sing-box 两个模板 + include-all/filter）。
5. **邀请码 + 续费申请 + TG 绑定**。
6. Passkey/2FA、IP 封禁、日志中心、备份恢复。
