# MMPanel 0.13.0 自用评估

**结论**　单人管理几台 VPS 的主要流程已经可用。可以从接入、观察、选方案、复核部署，一直走到按设备分发和更新订阅。首次使用建议保留独立的 SSH 通道和离线备份，先用一台可回退的机器。最大的缺口是恢复演练、客户端侧连通性诊断，以及独立服务部署失败后的处理。套餐、计费与授权不属于自用验收范围。

## 哪些功能可以依赖

| 模块 | 已验证 | 边界 |
| --- | --- | --- |
| VPS 管理和监控 | [只监控握手](../internal/api/agent_ws_test.go)、[延迟采样](../internal/api/monitor_rtt_test.go)、[历史存储](../internal/store/monitor_test.go)及[告警阈值](../internal/api/alerts_test.go)有测试 | 指标采集面向 Linux，磁盘只看根分区。断网期间没有 Agent 历史回填。尚未做大规模或长时间压力测试 |
| 节点向导 | [五种推荐与冲突检查](../tests/node-profiles.test.mjs)、[服务端参数和端口](../internal/api/node_profiles_test.go)。桌面和窄屏浏览器完成添加、保存、失败重试 | 面板只知道登记的节点。主机进程、云安全组、NAT、公共网络质量需要另验 |
| 节点部署 | [版本和成功回执](../internal/api/deployment_test.go)、[核心配置回退](../cmd/mmpanel/apply_test.go)。[隔离实验](../tests/node-lab.sh)通过 13 组实际连接，含全部推荐方案 | 回环环境使用临时进程管理器。WireGuard 只验证客户端配置。Snell、ShadowTLS 未做端到端验证 |
| 订阅 | [按最近成功部署发布、预览与格式](../internal/api/subscriptions_test.go)、[过期及轮换](../internal/api/sub_links_test.go)、[失败限流和可信来源](../internal/api/sub_access_test.go)。浏览器验证了选择时间、单条复制、二维码 | 预览成功无法保证所有客户端版本都能导入。高级用户 UUID 链接沿用原逻辑。多个链接可指向相同节点凭据 |
| 域名与证书 | [订阅专用域名](../internal/api/domains_test.go)、[证书引用与续期](../internal/api/certs_test.go)、[Cloudflare API 模拟](../internal/api/cf_test.go)、[回源访问控制](../internal/api/listener_test.go) | 需要实际区域权限和正确的回源规则。尚未观察完整的公网证书到期、续签及多机更新周期 |
| 流量和通知 | 有[计数](../cmd/mmpanel/traffic_test.go)及[持久化测试](../internal/store/traffic_test.go)。支持 Webhook、Telegram | 网卡流量、入站流量和用户流量口径各异。离线、计数重置和多用户分摊会影响统计。外部通知送达需用实际渠道核对 |
| 登录和凭据 | 登录失败限制、可选 TOTP、[管理员改密注销所有会话](../internal/store/password_sessions_test.go)。订阅列表按需取链接 | 兼容管理 API 仍可读令牌。数据库与备份含可用密钥和 DNS 凭据，需严格控制文件和备份权限 |
| 安装与维护 | Windows、Linux AMD64 和 ARM64 已编译。[安装脚本回归](../tests/install-smoke.sh)覆盖错误和回退。[AMD64 离线包](../tests/install-linux.sh)在隔离 Linux 中真实启动主控并升级 | 服务管理使用模拟命令。完整 systemd 新机安装、ARM64 实机、Docker 部署和长期升级尚未全部覆盖 |

## 优先补齐的三件事

1. **先验证备份能恢复。** [在线恢复](../internal/api/security.go)只读取前 200 MiB，缺少完整性和业务表检查，数据库仍打开时就替换文件，且未检查原库重命名结果。建议先下载快照，在没有外网和 Agent 的环境用独立目录恢复，执行 SQLite `PRAGMA integrity_check`，核对登录、服务器、证书、节点和订阅数量后再安排停服切换。只保留一份数据时避免使用在线覆盖恢复。
2. **区分在线、已部署和客户端可用。** 当前[测延迟](../internal/api/security.go)只测服务器地址的 TCP 握手，可能和节点域名指向不同，也不能判断 UDP、证书、REALITY 或代理流量。优先加入实际发布地址、协议类型与客户端回测结果。验收时应能分别识别未监听、防火墙阻断、域名指错和 TLS 失败。
3. **降低远端升级风险。** 完整 Agent [安装脚本](../internal/api/util.go)依赖第三方在线安装，部分组件失败后 Agent 仍能在线。主控分发的是本机架构的二进制。建议先做架构和组件预检、版本与摘要校验，再补充 WireGuard、Snell 等组件的撤销和失败回退。独立组件下载允许 120 秒，主控部署等待 60 秒，超时后应核对远端结果再重试。

## 复测

在项目根目录运行以下命令。独立的 Linux 集成测试需具备命名空间权限，环境说明见[节点实验](personal-panel.md#验证范围)与[安装回归](install.md#回归检查)。

```bash
go test -count=1 ./...
go vet ./...
node --test tests/node-profiles.test.mjs
python3 -B scripts/test_package_install.py -v
bash tests/install-smoke.sh
```

浏览器手动验收时，先在临时数据库添加测试服务器，分别以 375、820、1440 像素宽度打开页面。检查切换五张方案卡、端口保留、证书匹配、移动端滚动和部署复核。用一个临时订阅测试复制、限期、预览、轮换和旧链接失效。不要把可用链接、扫码图片、私钥或登录日志放进测试报告。
