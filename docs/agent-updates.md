# 节点运维

在「运维 → 节点运维」可以从多台 VPS 比较面板连接质量，逐台升级完整管理 Agent。两项功能独立启用。仅监控 Agent 继续上报指标，不会接收探测或升级指令。

## 在管理端升级 Agent

先把主控升级到 0.21.0 或更新版本。通过主控原生 HTTPS、托管 Cloudflare Tunnel 或本机回环地址登录。点击「服务器管理 → Agent 版本 → 升级 Agent」，也可以从 VPS 详情或「运维 → 节点运维」进入。面板会根据这台服务器的在线状态、模式和版本选择升级方式。

| 服务器状态 | 升级方式 |
| --- | --- |
| 在线完整管理 Agent，版本低于 0.21.0 | 通过 SSH 完成首次升级，目标为当前主控版本 |
| 已支持在线升级的完整管理 Agent | 检查并安装 GitHub 正式版，无需 SSH 凭据 |
| 离线或仅监控 | 不下发升级。先恢复连接，或由 VPS 管理员维护仅监控程序 |
| Alpine Linux（OpenRC） | 升级主控后，用[同一模式的新安装命令](alpine.md)重装 Agent |
| 容器、自定义服务或不符合安装要求 | 先核对原服务配置，再由 VPS 管理员使用 [对应架构的程序](https://github.com/A1me7n/MMPanel/releases) 手动升级 |

两种方式都需在弹窗内核对目标，输入面板管理员密码和已启用的两步验证码，勾选确认后点击「备份并升级 Agent」。每次预览仅限当前登录会话和当前 Agent 连接使用，3 分钟有效。过期可点「重新检查」。提交后可关闭窗口，到「节点运维」查看进度和结果。面板不会自动批量升级，也不会改动 Xray、sing-box、WireGuard、节点配置或防火墙。

### 旧版 Agent 首次升级

以从 0.18.1 升至 0.21.0 为例。先保留独立 SSH 或 VPS 控制台入口，备份原服务配置与环境文件。无需重新执行完整安装脚本。

1. 打开「节点运维」，在目标服务器旁点「SSH 首次升级」。核对登记地址、实际连接 IP 和目标版本。此时主控仅进行预览，没有登录 VPS。登记地址须为主控可直连的公网 IP 或解析到该 VPS 的域名。请勿使用 CDN 或 Tunnel 代理地址。
2. 在可信的 VPS 控制台运行下面的只读命令，将完整输出行或其中的 `SHA256:…` 粘贴到「Ed25519 主机指纹」。如与已知指纹不符，停止操作并核实机器身份。

   ```sh
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256
   ```

3. 填写实际 SSH 端口。此功能使用 root，选择 SSH 密码或私钥文件，可填写私钥口令。文件大小上限 16 KiB。主控在内存中临时使用凭据，不保存 SSH 密码、私钥或口令。只在你信任的主控上输入。如果 VPS 禁止 root 登录，保留原安全策略，使用手动升级。
4. 完成管理员二次验证并确认。主控校验主机指纹后登录，核对正在运行的 Agent 身份、systemd 服务和架构。主控与 VPS 同为相同架构的 Linux 时，直接传输当前主控程序。其他情况从 GitHub 获取主控同版本、目标架构的正式文件。缺少对应发行文件时停止升级。
5. VPS 验证程序大小、架构和 SHA-256，备份到 `/usr/local/bin/.mmpanel-agent-bootstrap/agent.previous`，设置独立的 90 秒回退定时器，再替换程序并重启 Agent。主控确认新版回连后解除保护。若验证失败，主控尝试立即恢复旧版。SSH 中断时 VPS 仍会尝试定时回退。如显示「未确认结果」，先核对实际版本、服务状态和日志，再决定是否重试。

首次升级支持 Linux AMD64、ARM64 和标准安装的完整管理服务。要求 `mmpanel-agent.service` 以 root 运行，使用 `/usr/local/bin/mmpanel-agent agent --master https://…`、`/etc/mmpanel-agent.env` 中的 `MMP_AGENT_TOKEN` 及 `Restart=always`。主机需有 Bash、systemd-run、flock、timeout 和 sha256sum。覆盖配置、另有更新目录、手动禁用更新或身份无法核实都会阻止首次升级。无需为此放宽现有 SSH 权限。

升级期间请保持 VPS 开机。SSH 断开后，VPS 上的临时 systemd 定时器仍可运行，但无法跨整机重启保留。若此时主机意外重启，请从控制台核对 Agent 版本与服务状态，先保留备份和 `pending` 文件。日志与安全页可查看升级请求及结果。

## 多地探测

点击「选择探测机」，勾选位于不同地区的 VPS，保存后点击「立即探测」。每批最多 16 台，首次自动采样在 1 分钟内进行，之后约每 5 分钟一次。每台手动补测间隔至少 1 分钟。取消勾选并保存会删除这台 VPS 的采样历史。

每台 Agent 只探测自己启动参数 `--master` 中的公网 HTTPS 443 入口。多个入口之间的延迟差异可能来自 CDN 或域名路由，建议按相同目标比较。更换入口后探测暂停，需重新保存选择才能开始记录新目标。

- Agent 向根路径发送一次匿名 HEAD 请求，不携带 Cookie 或令牌，不跟随重定向。DNS 结果含本机、内网或保留地址时整次拒绝，最多尝试两个经核验的地址，总超时 7 秒。
- TCP 显示建连耗时。HTTPS 总耗时包含解析、连接、TLS 和等待响应头，成功平均值只统计 2xx 和 3xx。图中保留最近 48 次，各行独立缩放。点「明细」可看最近 24 小时内至多 288 条样本。
- 失败率包括 HTTP 错误、连接失败、超时、Agent 离线和无效回执。若启用 Cloudflare Access 等访问控制，匿名请求可能返回 403。升级期间暂停采样。
- 此功能反映 VPS 到面板入口的链路质量。要测试具体节点协议、证书和监听状态，请在节点管理使用一键体检。

## 后续在线升级与回退

在「节点运维」点「升级 Agent」。主控会先检查正式版，有更新时展示主机、架构、版本和 GitHub SHA-256。若当前面板入口不符合安全要求，只能查看版本。主控在读取密码前校验请求来源和连接，单独转发 HTTPS 请求头无法启用安装。

主控按远端架构读取 MMPanel 最新正式版。Agent 独立访问 GitHub 复核相同版本和摘要，核验文件大小与 Go 构建信息，并备份当前可执行程序。主控不会下发管理员密码、GitHub 令牌、下载地址或命令。升级只重启 Agent，不会重启 Xray、sing-box、WireGuard 或改动防火墙。

标准 systemd 入口保持原样。升级状态位于 `/usr/local/bin/.mmpanel-agent-updates/state.json`，上一版程序副本为同目录下的 `agent.previous`。新版试运行需在 45 秒内通过主控认证并收到握手确认。试运行失败时，下一次 systemd 启动会尝试使用之前确认过的程序或基础入口。主控收到新连接并成功读取状态后才显示已验证。可在日志与安全页核对升级审计事件。

若不能在线升级，请检查 VPS 的网络、磁盘和 systemd 状态。Agent 在接入和安装时通过 systemctl show 检查实际生效的服务配置。要求主进程 PID 与 Agent 一致、服务正在运行、Restart=always、NeedDaemonReload=no，且没有阻止自动重启的退出状态。服务覆盖配置或修改后未重载可能使升级不可用。可在 VPS 上只读检查以下信息。

```sh
sudo systemctl status mmpanel-agent --no-pager
sudo systemctl show mmpanel-agent.service --property=MainPID,Restart,RestartPreventExitStatus,NeedDaemonReload,ActiveState,SubState,Type,FragmentPath
sudo journalctl -u mmpanel-agent -n 60 --no-pager
```

如遇 systemd 重启被限流或候选程序无法执行，先保留更新目录和日志。必要时由 VPS 管理员停止 Agent，将整个更新目录重命名留存，再启动 Agent，系统会使用原始入口版本。此时请核对连接和基础版本。

如需在 VPS 本机禁止新的在线升级或主动探测，可使用 `sudo systemctl edit mmpanel-agent` 添加以下服务配置，再由管理员重载 systemd 并重启 Agent。设置为 0 关闭对应能力，删除该行可恢复。禁止升级不会停用已确认的版本。

```ini
[Service]
Environment=MMPANEL_AGENT_UPDATE=0
Environment=MMPANEL_AGENT_PROBE=0
```
