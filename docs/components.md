# VPS 组件管理

从「VPS 管理 → 组件管理」选择服务器，或打开 `#/components/服务器编号`。面板通过 Agent 分别核对 Xray 和 sing-box 的程序版本、CPU 架构、服务状态、配置校验结果和可回退副本。检查版本和读取状态都不会安装程序。

## 开启变更权限

支持 Linux AMD64 或 ARM64 上的 systemd 和 [Alpine Linux（OpenRC）](alpine.md)。管理 Alpine 节点时，主控和完整管理 Agent 均需 v0.23.2 或更新版本。组件写入默认关闭，未授权时仍可读取状态、检查稳定版。仅监控 Agent 不接收组件命令。

1. 使用 HTTPS 或本机回环地址登录面板。启用管理 IP 白名单时，当前地址必须在允许范围。
2. 让完整管理 Agent 以 root 运行并通过 WSS 连接主控。在目标 VPS 的 `/etc/mmpanel-agent.env` 设置 `MMP_ALLOW_COMPONENTS=1`，保留原令牌，重启 Agent。Alpine 也可在「服务器管理 → 安装 → 完整管理」勾选「允许安装和更新组件（Alpine）」后复制新命令到 VPS 执行。此选项默认关闭，只授予本机权限。
3. 在「管理 Agent 权限」为这台 VPS 打开「组件变更」。此设置独立于 Agent 自身升级和服务启停权限。
4. 点击「检查稳定版」或「回退到…」，核对服务器、版本、架构和 SHA-256。输入当前管理员密码，已启用两步验证时还需验证码，再勾选并确认。复核结果绑定当前会话、Agent 连接和权限版本，三分钟过期，执行一次即失效。

要撤销本机授权，将 `MMP_ALLOW_COMPONENTS` 改为 `0`，然后执行 `rc-service mmpanel-agent restart`（Alpine）或 `systemctl restart mmpanel-agent`（systemd）。Alpine 重装时不勾选该选项会保留原本机权限。也可随时在面板关闭该 VPS 的「组件变更」。

## 程序和配置范围

| 组件 | 官方稳定版来源 | systemd 配置 | Alpine / OpenRC 配置 |
| --- | --- | --- | --- |
| Xray | [XTLS/Xray-core](https://github.com/XTLS/Xray-core/releases) | `/usr/local/etc/xray/config.json` | `/etc/xray/config.json` |
| sing-box | [SagerNet/sing-box](https://github.com/SagerNet/sing-box/releases) | `/usr/local/etc/sing-box/config.json` | `/etc/sing-box/config.json` |

- **Alpine / OpenRC** 只管理 `/usr/local/bin/xray` 和 `/usr/local/bin/sing-box`，对应的 `/etc/init.d/xray` 和 `/etc/init.d/sing-box` 使用 MMPanel 固定模板。已有 apk 软件包、自定义服务或其他配置路径请在 VPS 本机维护。Alpine 的 sing-box 使用官方 `musl` 包。若稳定版缺少对应架构的 `musl` 包，检查将停止。
- **systemd** 支持 `/usr/local/bin` 或 `/usr/bin` 下的同名常规程序文件，服务为 `xray.service` 和 `sing-box.service`。首次安装使用 `/usr/local/bin`。发行版包管理器后续可能替换程序，变更前请确定由谁负责维护。

自定义启动参数、非标准服务名、路径为符号链接、程序或目录权限不符合要求等情况，请在 VPS 本机管理。

主控从固定仓库的 [GitHub Releases API](https://docs.github.com/en/rest/releases/assets) 读取正式版本、资产编号、架构、大小和 SHA-256。Agent 独立复核最新正式版，下载指定资产并核验大小、摘要、ELF 架构、程序自报版本和已有配置。只提取预期程序文件。缺少有效摘要或版本已变化时停止操作。校验依赖官方仓库及 GitHub 发布信息，不提供独立的发行方签名验证。

## 服务变化和故障恢复

- 首次安装会写入程序，缺少服务时创建 OpenRC 脚本或 systemd 服务定义。**安装后服务保持停止**，不会创建或替换配置、设置开机自启或开放端口。请在「节点管理」保存节点并复核部署，再按需在 VPS 设置开机自启。
- 已运行的服务会重启，连接可能短暂中断。Agent 复核主进程对应的程序、服务状态和配置。已停止的服务不会被自动拉起。
- 升级时在程序同目录保留一份 `.mmpanel-prev` 和摘要。执行回退时核对副本、版本、架构与当前配置，成功后把回退前的程序留作下一份副本。首次安装没有旧程序可回退。
- 下载、程序或配置检查失败时不替换程序。替换或重启后复核失败会尝试恢复原文件和原运行状态。如果显示恢复未确认、连接中断或主机在切换期间断电，请先核对实际文件、服务状态和日志，再决定下一步。切勿直接重复提交。
- 「安全中心」保留组件操作请求和结果。日志仅记录 VPS、组件、版本、动作和结果分类。请求中不接收命令、程序路径、包地址或自定义参数。

## 接口

均为同源面板会话的 JSON POST 请求，前缀为 `/api/servers/{id}/components/`。

| 接口 | 请求 |
| --- | --- |
| `status` | `name` 为 `xray` 或 `sing-box` |
| `check` | `name` 及可选的 `rollback: true`。可执行且有写入授权时返回一次性 `id` |
| `apply` | `id`、`password`、按需提供 `code`，以及 `confirm: true` |

OpenRC 节点的组件状态含 `data.openrc: true`，systemd 节点省略该字段。需要 musl 包时，组件状态和目标发行包均含 `musl: true`。
