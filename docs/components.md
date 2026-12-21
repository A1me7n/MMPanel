# VPS 组件管理

从「VPS 管理 → 组件管理」选择服务器，或打开 `#/components/服务器编号`。面板通过 Agent 分别核对 Xray 和 sing-box 的程序版本、CPU 架构、服务状态、配置校验结果和可回退副本。检查版本和读取状态都不会安装程序。

## 开启变更权限

组件写入默认关闭。需要 Linux AMD64 或 ARM64、标准 systemd 服务、支持组件管理的完整管理 Agent。仅监控 Agent 不接收组件命令。

1. 使用 HTTPS 或本机回环地址登录面板。启用管理 IP 白名单时，当前地址必须在允许范围。
2. 在目标 VPS 的 `/etc/mmpanel-agent.env` 增加 `MMP_ALLOW_COMPONENTS=1`，让 Agent 以 root 权限通过 WSS 连接主控，重启该 Agent。移除变量并重启即可撤销本机授权。
3. 在「管理 Agent 权限」为这台 VPS 打开「组件变更」。此设置独立于 Agent 自身升级和服务启停权限。
4. 点击「检查稳定版」或「回退到…」，核对服务器、版本、架构和 SHA-256。输入当前管理员密码，已启用两步验证时还需验证码，再勾选并确认。复核结果绑定当前会话、Agent 连接和权限版本，三分钟过期，执行一次即失效。

## 程序和配置范围

| 组件 | 官方稳定版来源 | 固定配置 | 默认服务 |
| --- | --- | --- | --- |
| Xray | [XTLS/Xray-core](https://github.com/XTLS/Xray-core/releases) | `/usr/local/etc/xray/config.json` | `xray.service` |
| sing-box | [SagerNet/sing-box](https://github.com/SagerNet/sing-box/releases) | `/usr/local/etc/sing-box/config.json` | `sing-box.service` |

支持 `/usr/local/bin` 或 `/usr/bin` 下同名的常规程序文件。首次安装使用 `/usr/local/bin`。自定义启动参数、非标准服务名、路径为符号链接、程序或目录权限不符合要求等情况，请在 VPS 本机管理。通过发行版包管理器安装的程序后续可能被系统更新替换，变更前请确定由谁负责维护。

主控从固定仓库的 [GitHub Releases API](https://docs.github.com/en/rest/releases/assets) 读取正式版本、资产编号、架构、大小和 SHA-256。Agent 独立复核最新正式版，下载指定资产并核验大小、摘要、ELF 架构、程序自报版本和已有配置。只提取预期程序文件。缺少有效摘要或版本已变化时停止操作。校验依赖官方仓库及 GitHub 发布信息，不提供独立的发行方签名验证。

## 服务变化和故障恢复

- 首次安装不会替换现有配置。若没有 systemd 服务，将创建对应的服务定义并重新加载 systemd，保持停止状态。请在「节点管理」复核配置并部署。按需在本机设置开机自启。
- 已运行的服务会重启，连接可能短暂中断。Agent 复核主进程对应的程序、服务状态和配置。已停止的服务不会被自动拉起。
- 升级时在程序同目录保留一份 `.mmpanel-prev` 和摘要。执行回退时核对副本、版本、架构与当前配置，成功后把回退前的程序留作下一份副本。首次安装没有旧程序可回退。
- 下载、程序或配置检查失败时不替换程序。替换或重启后复核失败会尝试恢复原文件和原运行状态。如果显示恢复未确认、连接中断或主机在切换期间断电，请先核对实际文件、systemd 服务和日志，再决定下一步。切勿直接重复提交。
- 「安全中心」保留组件操作请求和结果。日志仅记录 VPS、组件、版本、动作和结果分类。请求中不接收命令、程序路径、包地址或自定义参数。

## 接口

均为同源面板会话的 JSON POST 请求，前缀为 `/api/servers/{id}/components/`。

| 接口 | 请求 |
| --- | --- |
| `status` | `name` 为 `xray` 或 `sing-box` |
| `check` | `name` 及可选的 `rollback: true`。可执行且有写入授权时返回一次性 `id` |
| `apply` | `id`、`password`、按需提供 `code`，以及 `confirm: true` |
