# MMPanel 0.21.0 自用评估

**结论**　单人管理几台 VPS 的主要流程已经可用。可以从接入、观察、选方案、复核部署，一直走到按设备分发和更新订阅。首次使用建议保留独立的 SSH 通道和离线备份，先用一台可回退的机器。已支持恢复演练、节点协议体检及跨机批量部署，仍需关注实际设备线路和独立服务部署失败后的处理。套餐、计费与授权不属于自用验收范围。

## 哪些功能可以依赖

| 模块 | 已验证 | 边界 |
| --- | --- | --- |
| 外部节点与上游订阅 | [链接解析](../internal/sub/import_test.go)、[混合订阅及客户端识别](../internal/api/merged_test.go)。Mihomo v1.19.35 和 sing-box 1.14.10 已校验合成配置 | 外部节点支持 V2Ray、Clash / Mihomo 和 sing-box。跳过无法完整转换的节点。上游可达性、凭据和配额需单独确认 |
| VPS 防火墙 | [主控预览与复核](../internal/api/vps_test.go)、[Agent 规则检查](../cmd/mmpanel/vps_test.go) | 写入默认停用，仅支持已启用 UFW 的指定 IPv4 节点，变更测试使用模拟 UFW |
| 主控在线更新 | [匿名下载与文件校验](../internal/update/update_test.go)、[启动与回退演练](../tests/update-lab.py) | 与 Agent 升级分开执行。信任 GitHub 正式版本，程序回退不自动覆盖数据库 |
| Agent 升级 | [旧版首次升级与回退](../internal/api/agent_bootstrap_script_test.go)、[在线升级](../internal/api/agent_ops_test.go)及[程序备份](../internal/update/agent_test.go) | 仅完整管理 Agent。首次升级脚本使用隔离环境模拟，未在真实 VPS 上验证系统服务重启 |
| 浏览器终端 | [手动 SSH](../internal/api/terminal_test.go)、[Agent 通道与会话撤销](../internal/api/terminal_channel_test.go)、[本机公钥认证](../cmd/mmpanel/terminal_local_test.go) | 联调用本机 SSH 回显服务。实际登录取决于 VPS 的 OpenSSH 配置，Linux 文件权限测试本次仅交叉编译 |
| VPS 总览与服务监控 | [流量统计](../internal/store/fleet_test.go)、[监控与公开状态页](../internal/api/watches_test.go) | 历史数据依赖 Agent 采样。实际网络质量、第三方通知送达和公网域名可达性需单独核对 |
| 面板协议切换 | [管理员复核与冲突检查](../internal/api/panel_restart_test.go)、[本机端口 HTTP / HTTPS 双向切换](../internal/api/listener_test.go) | 只重启面板 Web 服务。外部代理及 Agent 的回源协议需要单独核对 |
| VPS 管理和监控 | [只监控握手](../internal/api/agent_ws_test.go)、[延迟采样](../internal/api/monitor_rtt_test.go)、[历史存储](../internal/store/monitor_test.go)及[告警阈值](../internal/api/alerts_test.go)有测试 | 指标采集面向 Linux，磁盘只看根分区。断网期间没有 Agent 历史回填。尚未做大规模或长时间压力测试 |
| 节点向导 | [五种推荐与冲突检查](../tests/node-profiles.test.mjs)、[服务端参数和端口](../internal/api/node_profiles_test.go)。桌面和窄屏浏览器完成添加、保存、失败重试 | 面板只知道登记的节点。主机进程、云安全组、NAT、公共网络质量需要另验 |
| 节点部署 | [版本和成功回执](../internal/api/deployment_test.go)、[核心配置回退](../cmd/mmpanel/apply_test.go)、[默认证书诊断](../internal/api/deployment_tls_test.go)。[隔离实验](../tests/node-lab.sh)通过 13 组实际连接，含全部推荐方案 | 回环环境使用临时进程管理器。WireGuard 只验证客户端配置。Snell、ShadowTLS 未做端到端验证 |
| 批量部署 | [单机事务、12 种协议和版本冲突](../internal/api/batch_test.go)、[向导和部分失败](../tests/node-batch.test.mjs)有测试。本机浏览器与 SQLite 联调，向两台模拟 VPS 保存 8 条混合草稿。此前 Linux 隔离实测一批三条线路同时使用 Xray 和 sing-box，三条 HTTPS 回测通过 | 跨 VPS 按台执行。自定义组合未逐一实机部署 |
| 主动体检 | [五种推荐方案](../tests/node-lab.sh)经实际内核请求隔离的 HTTPS 主控，[监听和规则识别](../cmd/mmpanel/diagnostics_test.go)有测试 | 云安全组不可直接读取，动态规则、旧版 Agent 与缺失内核会显示未确认。主控回测无法代表用户设备到 VPS 的路由 |
| 备份恢复 | [重启演练](../tests/restore-lab.py)、[数据校验及回滚](../internal/store/restore_test.go)和[接口鉴权](../internal/api/backup_test.go)有测试 | 需主动重启，原库备份自行保管。业务数据恢复后需核对远端服务和证书 |
| 订阅 | [按最近成功部署发布、预览与格式](../internal/api/subscriptions_test.go)、[过期及轮换](../internal/api/sub_links_test.go)、[失败限流和可信来源](../internal/api/sub_access_test.go)。浏览器验证了选择时间、单条复制、二维码 | 预览成功无法保证所有客户端版本都能导入。高级用户 UUID 链接沿用原逻辑。多个链接可指向相同节点凭据 |
| Cloudflare Tunnel | [创建与绑定、回退、路由隔离](../internal/api/tunnel_test.go)、[连接器安装](../internal/api/tunnel_install_test.go) 和 [API 测试](../internal/api/tunnel_provider_test.go) | 使用模拟 Cloudflare 和服务管理器。需在真实账户核对边缘证书、端口规则和连接器可达性 |
| 首次接入 | [临时 HTTPS](../internal/api/setup_https_test.go)、[连接器下载与托管](../internal/api/managed_connector_test.go)、[验证新域名并切换监听](../internal/api/tunnel_setup_test.go) | 通过本机真实端口、模拟 Cloudflare 及测试子进程验证。未在公网实际绑定或运行 Linux 连接器 |
| 域名与证书 | [订阅专用域名](../internal/api/domains_test.go)、[证书引用](../internal/api/certs_test.go)、[续期、暂停与重试](../internal/api/renewal_test.go)、[Cloudflare API 模拟](../internal/api/cf_test.go)、[回源访问控制](../internal/api/listener_test.go) | 需要实际区域权限和正确的回源规则。尚未观察完整的公网证书到期、续签及多机更新周期 |
| 流量和通知 | 有[计数](../cmd/mmpanel/traffic_test.go)及[持久化测试](../internal/store/traffic_test.go)。支持 Webhook、Telegram | 网卡流量、入站流量和用户流量口径各异。离线、计数重置和多用户分摊会影响统计。外部通知送达需用实际渠道核对 |
| 登录和凭据 | 登录失败限制、可选 TOTP、[管理员改密注销所有会话](../internal/store/password_sessions_test.go)。订阅列表按需取链接 | 兼容管理 API 仍可读令牌。数据库与备份含可用密钥和 DNS 凭据，需严格控制文件和备份权限 |
| 安装与维护 | Windows、Linux AMD64 和 ARM64 已编译。[安装脚本回归](../tests/install-smoke.sh)覆盖错误和回退。[AMD64 离线包](../tests/install-linux.sh)在隔离 Linux 中真实启动主控并升级 | 服务管理使用模拟命令。完整 systemd 新机安装、ARM64 实机、Docker 部署和长期升级尚未全部覆盖 |

## 优先补齐的三件事

1. **定期演练恢复。** 用有代表性的历史数据离线验证还原结果，定期演练可用磁盘不足、突然断电、旧版数据库迁移和外部备份恢复。
2. **补充实际设备和多出口验证。** [节点体检](operations.md#节点一键体检)已覆盖从主控出发的协议链路。对于多条 A/AAAA 记录、CDN、NAT 和不同运营商，还需在目标设备从实际网络复测。
3. **降低远端升级风险。** 完整 Agent [安装脚本](../internal/api/util.go)依赖第三方在线安装，部分组件失败后 Agent 仍能在线。主控分发的是本机架构的二进制。建议先做架构和组件预检、版本与摘要校验，再补充 WireGuard、Snell 等组件的撤销和失败回退。独立组件下载允许 120 秒，主控部署等待 60 秒，超时后应核对远端结果再重试。

## 复测

在项目根目录运行以下命令。独立的 Linux 集成测试需具备命名空间权限，环境说明见[节点实验](personal-panel.md#验证范围)与[安装回归](install.md#回归检查)。

```bash
go test -count=1 ./...
go vet ./...
node --test tests/node-profiles.test.mjs tests/node-batch.test.mjs
python3 tests/restore-lab.py ./bin/mmpanel
python3 -B scripts/test_package_install.py -v
bash tests/install-smoke.sh
```

浏览器手动验收时，先在临时数据库添加测试服务器，分别以 375、820、1440 像素宽度打开页面。检查切换五张方案卡、端口保留、证书匹配、移动端滚动和部署复核。用一个临时订阅测试复制、限期、预览、轮换和旧链接失效。不要把可用链接、扫码图片、私钥或登录日志放进测试报告。
