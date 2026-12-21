# VPS 服务操作和 SSH 终端

打开「服务器管理 → VPS 管理」。建议先查看日志，再决定是否需要重启服务或打开 SSH。仅监控 Agent 无法使用这些功能。

## 使用条件

- 主控和 Linux 完整管理 Agent 均升级到 0.21.0 或更高版本，Agent 已在线，通过 WSS 或本机回环连接主控。
- 浏览器通过 HTTPS 直连主控、使用面板已验证的 Cloudflare Tunnel，或通过本机回环地址访问。SSH 本地端口转发请使用 `127.0.0.1` 或 `[::1]`。公网明文 HTTP 下不显示服务操作和 SSH。
- 自建反向代理请保留原 Host、Origin 及 WebSocket 升级头，使用 HTTPS 回源。主控不会仅凭 `X-Forwarded-Proto` 放行明文回源。通过外部代理访问时，只有在信任该代理及主控环境的前提下才输入 SSH 凭据。
- 审计与登录限流采用主控直接看到的连接地址。通过 MMPanel 已验证的 Cloudflare 回源或 Tunnel 时采用已核实的访客地址。其他代理的 `X-Forwarded-For` 和 `CF-Connecting-IP` 不参与判断，经同一代理访问的用户会共享登录失败次数。

## 先看日志

选择 Xray 或 sing-box 卡片上的「日志」，可以刷新或仅看警告和错误。无需 SSH 登录。Agent 按需读取指定 systemd 单元最近 40 条 journal 记录，在 VPS 本地归类后，仅返回时间、级别和事件类别。配置加载失败、权限不足、连接超时、端口占用等有独立提示，其余内容可能显示「其他服务事件」。应用只写文件或系统未启用 journal 时可能没有记录。

需要看原文时，在可信 VPS 控制台执行以下只读命令。原文可能含密钥、地址或用户信息，请勿直接转发。

```sh
sudo journalctl -u xray.service -n 40 --no-pager
sudo journalctl -u sing-box.service -n 40 --no-pager
```

## 启动、停止或重启

使用默认单元 `xray.service`、`sing-box.service` 时可读服务日志。启动、停止和重启另需以 root 运行完整管理 Agent。核对目标和影响，输入当前管理员密码及已启用的两步验证码，勾选确认。启动会使用 VPS 已有配置，重启会中断此内核的所有连接，停止后关联节点持续不可用，直到再次启动。

主控和 Agent 都限定服务及操作范围。服务操作不部署草稿，不改开机自启，也不修改 [UFW 防火墙](vps.md)。如果回执超时，请刷新状态并查看日志，先核对实际结果。下一次部署可能重新启动这些服务。

## Agent 终端

适合内网、NAT 或不允许主控直连 SSH 的 VPS。先在每台 VPS 授权一次，之后进入「服务器管理 → VPS 管理 → Agent 终端」，核对显示的账号，输入面板管理员密码和已启用的两步验证码，勾选确认即可。浏览器无需填写 VPS 用户名、密码或私钥。

### 首次授权

1. 确认主控和完整管理 Agent 都包含此功能。Agent 须以 root 运行，通过 `wss://` 连接主控。VPS 本机 OpenSSH 要允许通过 `127.0.0.1` 登录，支持 Ed25519 主机密钥和公钥登录。默认端口为 `22`。如使用非标准端口，在 `/etc/mmpanel-agent.env` 另起一行写入 `MMP_SSH_PORT=2222` 并替换为实际端口。保留原有 Agent 令牌。
2. 选择一个已存在、允许交互登录的专用普通账号。建议使用没有 sudo 权限的账号。UID 需至少为 1000，不能使用 root 或 UID 65534。授权后，面板管理员和掌握主控的人员可以该账号的权限操作 VPS。只有在信任主控时才启用。
3. 在 VPS 的可信控制台执行下方命令，把 `ops` 换成该账号。需使用包含 `terminal-setup` 的新版程序。

   ```sh
   sudo /usr/local/bin/mmpanel-agent terminal-setup --user ops
   ```

4. 按提示将输出的整行公钥追加到该账号的 `~/.ssh/authorized_keys`，保留行首 `from="127.0.0.1",restrict,pty` 以及其他已有公钥。确认文件属于该账号，建议 `.ssh` 权限 `0700`，`authorized_keys` 权限 `0600`。不要把私钥复制到面板。该命令会生成或复用本机专用密钥，不会替你写入公钥、创建用户、开放端口或修改 sshd。
5. 执行 `sudo systemctl restart mmpanel-agent`，待 Agent 上线后刷新「VPS 管理」。出现「Agent 终端」后点击连接。若页面显示了账号但登录失败，请检查所选用户的公钥授权、sshd 的本机监听、认证策略与 `/etc/ssh/ssh_host_ed25519_key.pub`。需要额外交互认证的 SSH 配置请继续使用原有登录工具。

Agent 通过已有的加密连接收发终端输入、输出和窗口尺寸。每次连接时重新读取本机授权，只向回环地址上的 sshd 发起 SSH 登录，并核对本机主机公钥。面板无法指定其他目标、端口或登录账号。`/etc/mmpanel-agent-terminal` 由 root 持有，目录权限为 `0700`，其中 `user` 和 `id_ed25519` 权限为 `0600`。

### 关闭或撤销

要立即停止 Agent 终端，在 `/etc/mmpanel-agent.env` 单独一行设置 `MMPANEL_AGENT_TERMINAL_USER=0`，重启 Agent。永久撤销时还应从普通账号的 `authorized_keys` 移除刚才添加的那一行公钥，保留其他登录方式。仅删除公钥不会中断已经建立的 SSH 会话。首次授权和停用都无需重启 Xray 或 sing-box。

用 `agent.sh` 重新安装 Agent 会重写 `/etc/mmpanel-agent.env`。更换主控前，先移除旧公钥授权。重新安装后，请核对停用设置和本机 SSH 端口。

## 手动 SSH

1. 为该服务器填写本机网卡上的公网 IP 或解析到该 IP 的直连域名。主控在连接前核对 Agent 的网卡地址和服务器记录，固定解析后的 IP。仅内网地址、NAT 公网映射及 CDN 代理通常无法通过核对。浏览器无法指定其他主机。
2. 主控需能访问 VPS 的 SSH 端口，默认 `22`。非标准端口可在对应 Agent 的 `/etc/mmpanel-agent.env` 单独一行写入 `MMP_SSH_PORT=2222`，替换为实际端口，保留已有令牌。保存后重启该 Agent。此设置不会改动 sshd、监听端口或防火墙。
3. 点击「手动 SSH」。Agent 仅从 `/etc/ssh/ssh_host_ed25519_key.pub` 读取 Ed25519 主机公钥。请通过供应商控制台独立运行 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256`，将结果中的 `SHA256:…` 和页面逐字核对。有差异时先停止连接并确认主机身份。
4. 填写日常运维账户的 SSH 用户名和密码，或选择最多 16 KiB 的受支持私钥文件，按需填写私钥口令。再输入面板管理员密码和已启用的两步验证码，确认后连接。主控在 SSH 握手中校验已确认的主机指纹。只支持密码或私钥认证，不支持交互式问答。

手动模式下主控通过 SSH 直接连接 VPS。SSH 凭据经同源 WebSocket 首帧发给主控，在主控内存中处理。Agent 只协助核对服务器信息。

## 两种终端的会话限制

使用「断开并返回」或关闭弹窗结束会话。手机可使用 Esc、Tab 和 Ctrl+C 按钮。每台 VPS 最多 1 个终端，整个主控最多 2 个，连续 10 分钟无输入或连接满 60 分钟自动断开。管理员会话撤销、Agent 重连或服务器地址变化时，主控会在后续检查中关闭会话。

权限由远端 SSH 账户决定，终端命令可能改变远端配置。单次授权 30 秒内有效，绑定浏览器登录会话和当前 Agent 连接。面板安全事件记录申请、建立、失败和断开，Agent 模式还会记录已授权的账号。面板不保存 SSH 凭据或终端内容。VPS 自身的 shell 历史、审计配置及代理日志仍可能留痕。

## 浏览器组件

终端使用 [xterm.js](https://xtermjs.org/docs/guides/security/) 和 FitAddon。本地嵌入固定 npm 版本的 ES 模块及样式，模块扩展名从 `.mjs` 改为 `.js`。原许可证分别保留在 [xterm](../internal/web/assets/vendor/xterm-xterm-6.0.0/LICENSE) 和 [addon-fit](../internal/web/assets/vendor/xterm-addon-fit-0.11.0/LICENSE) 目录。下载后校验的原始 npm 归档完整性值如下。

```text
@xterm/xterm@6.0.0       sha512-TQwDdQGtwwDt+2cgKDLn0IRaSxYu1tSUjgKarSDkUM0ZNiSRXFpjxEsvc/Zgc5kq5omJ+V0a8/kIM2WD3sMOYg==
@xterm/addon-fit@0.11.0  sha512-jYcgT6xtVYhnhgxh3QgYDnnNMYTcf8ElbxxFzX0IZo+vabQqSPAjC3c1wJrKB5E19VwQei89QCiZZP86DCPF7g==
```
