# 在 Alpine Linux 上接入 Agent

从 v0.23.1 起，面板生成的「仅监控」和「完整管理」命令都能自动识别 Alpine Linux 上运行的 OpenRC。主控的[一键安装](install.md)仍需 systemd。脚本从主控下载正在运行的程序，因此主控和节点需同为 Linux，且 CPU 架构一致（两端均为 amd64 或均为 arm64）。

远程接入须使用节点信任的 HTTPS 主控地址。仅在本机回环测试时可使用 HTTP（`127.0.0.1`、`[::1]` 或 `localhost`）。

## 安装和检查

1. 在「服务器管理」添加服务器，点击「添加并获取安装命令」。已有记录点击「安装」。选择接入方式，展开「查看完整安装命令」，确认 VPS 能访问命令中的主控地址。
2. 复制**新生成的命令**，直接粘贴到 Alpine 节点的 root `sh` 终端。非 root 用户可使用已获授权的 sudo 或 doas。命令会通过 apk 补装 curl 和 ca-certificates，无需 Bash。
3. 回到面板，确认服务器在线、接入模式正确并能看到系统指标。若未上线，在 VPS 上按下表检查对应服务，再核对主控地址、架构和令牌是否有效。

| 模式 | 运行身份 | 查看状态 | 重启 |
| --- | --- | --- | --- |
| 仅监控 | 低权限用户 `mmpanel-monitor` | `rc-service mmpanel-monitor status` | `rc-service mmpanel-monitor restart` |
| 完整管理 | root | `rc-service mmpanel-agent status` | `rc-service mmpanel-agent restart` |

安装脚本将服务加入 OpenRC 的 `default` 运行级别，使用 `supervise-daemon` 看管进程。程序位于 `/usr/local/bin/mmpanel-monitor` 或 `/usr/local/bin/mmpanel-agent`。对应的 `/etc/mmpanel-monitor.env` 或 `/etc/mmpanel-agent.env` 保存专属令牌。请勿分享安装命令或环境文件。

**一个令牌只运行一个 Agent。** 切换模式时先停止原服务并取消其开机自启。例如从仅监控改为完整管理时，执行以下两条命令，再复制完整管理命令安装。反向切换时将服务名换为 `mmpanel-agent`。

```sh
rc-service mmpanel-monitor stop
rc-update del mmpanel-monitor default
```

重装时保留原服务器记录，复制同一模式的新安装命令执行。若要升级 Agent，请先升级主控，再重装 Agent。Alpine 不支持面板内依赖 systemd 的 Agent 在线升级。

## 部署线路前的准备

仅监控模式无需安装线路组件。完整管理模式下，请先备份已有配置。Alpine 安装脚本不会安装代理内核或 WireGuard 工具，也不会修改防火墙或 IP 转发设置。

- 当前所有线路预检都需要 `xray` 程序和同名 OpenRC 服务。使用 Hysteria2、AnyTLS 或 TUIC 时，还需安装 `sing-box` 程序及同名 OpenRC 服务。用 `rc-service xray status` 或 `rc-service sing-box status` 核对服务。
- 确认服务读取的文件与 Agent 写入的文件一致。默认路径为 `/etc/xray/config.json` 和 `/etc/sing-box/config.json`。若某个组件仅在 `/usr/local/etc/` 下已有对应配置，Agent 会沿用该配置。部署时会覆盖托管配置并重启相关服务。
- 按需配置开机自启、防火墙、云安全组和转发。WireGuard 需自行准备 `wg`、`wg-quick` 和内核支持。Snell、ShadowTLS 等依赖 systemd 的独立服务暂不支持部署。

面板可查看和启停已安装的 Xray、sing-box 服务。组件安装与升级、UFW 规则写入和 journal 日志在 Alpine 上不可用，请在 VPS 本机维护。

## 主控仍为 v0.23.0 时

旧面板生成的命令要求 Bash 和 systemd。可从新版仓库下载 [agent-alpine.sh](../internal/api/agent-alpine.sh) 的原始文件，核对内容后放到同架构的 Alpine 节点上。在旧面板点「安装」，选择「完整管理」，从命令中取出 `--master` 后的主控地址和 `--token` 后的服务器令牌。两种模式使用同一令牌。替换下方示例后，以 root 在脚本目录执行。以下示例为仅监控。

```sh
apk add --no-cache ca-certificates curl
sh ./agent-alpine.sh --master https://panel.example.com --token '替换为该服务器的令牌' --monitor-only
```

需要完整管理时去掉 `--monitor-only`。脚本下载的仍是 v0.23.0 程序，旧 Agent 无法通过 OpenRC 管理线路服务。请先升级主控并重装新版 Agent，再部署线路。
