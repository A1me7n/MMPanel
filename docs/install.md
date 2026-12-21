# 安装、更新和卸载主控

适用于带 systemd 的 Linux AMD64 或 ARM64。主控安装脚本只管理 `mmpanel.service`。添加节点、安装 Agent、修改防火墙和 DNS 均需单独操作。使用 Alpine Linux 的 VPS 请参见 [OpenRC Agent 接入说明](alpine.md)。

## 选择安装方式

### 已有仓库权限

在 VPS 上以能访问该仓库的用户执行。私有仓库请先[配置好 GitHub SSH 身份](https://docs.github.com/en/repositories/creating-and-managing-repositories/cloning-a-repository)。只有执行安装脚本时需要 sudo。

```bash
git clone --depth 1 git@github.com:A1me7n/MMPanel.git && cd MMPanel && sudo bash ./install.sh
```

已在项目目录中时，直接执行 `sudo bash ./install.sh`。安装程序自动识别脚本旁边的 `go.mod`。首次安装可追加 `--port 12889`。使用 root 登录时可省略 sudo。

要固定到本地仓库中已审核的提交，可以指定完整 SHA。以下命令仅打包该提交的文件，忽略工作区中尚未提交的修改。

```bash
ref=$(git rev-parse HEAD) && sudo env MMPANEL_REF="$ref" bash ./install.sh
```

也可用 `MMPANEL_REPO` 指定另一份本地源码路径、HTTPS 或 SSH 仓库地址。远程模式由安装脚本执行 Git，私有仓库优先采用上面的先克隆后安装方式，避免在 root 账号保存密钥或将令牌写入 URL。

脚本检查系统 Go 版本。没有合适的 Go 时，它会临时下载 [Go 官方发布的 1.26.11](https://go.dev/dl/#go1.26.11)，用脚本内对应架构的 SHA256 校验，构建后移除临时工具链。构建时需要访问 Go 模块源，首次下载和编译需要额外的内存和磁盘空间。

### 单文件离线包

在 [v0.23.2 发布页](https://github.com/A1me7n/MMPanel/releases/tag/v0.23.2) 下载与 `uname -m` 对应的安装包和 `SHA256SUMS`，放在同一目录。`x86_64` 选 `MMPanel-install-linux-amd64.sh`，`aarch64` 选 `MMPanel-install-linux-arm64.sh`。首次安装前先用安全组限制管理入口，已有主控请先备份数据。

```bash
case "$(uname -m)" in
  x86_64) package=MMPanel-install-linux-amd64.sh ;;
  aarch64|arm64) package=MMPanel-install-linux-arm64.sh ;;
  *) echo "仅支持 Linux AMD64 和 ARM64" >&2; exit 1 ;;
esac
awk -v file="$package" '$2 == file' SHA256SUMS | sha256sum -c - && sudo bash "./$package"
```

如需自行制作离线包，可按照下方步骤构建。发布页的 `mmpanel-linux-amd64` 和 `mmpanel-linux-arm64` 也用于主控和 Agent 的在线更新。

在可信电脑构建并生成 Linux 离线包。需要 Go 1.26 以上和 Python 3.10 以上。在 Bash 中执行以下命令。

```bash
mkdir -p bin
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w" -o "bin/mmpanel-linux-$arch" ./cmd/mmpanel || exit 1
done
python3 scripts/package_install.py
```

将 `bin/MMPanel-install-linux-amd64.sh` 或 `bin/MMPanel-install-linux-arm64.sh` 传到目标机。用 `sha256sum` 和构建时输出的摘要进行核对。在目标机运行下方命令，ARM64 主机替换文件名即可。离线包带有安装器和主控程序，解压需 Bash、GNU coreutils 和 gzip。请直接以文件执行，不支持管道输入。升级时省略 `--port`。

```bash
sudo bash ./MMPanel-install-linux-amd64.sh --port 12889
```

### 已有 Linux 二进制

从可信渠道取得 `install.sh`、对应 CPU 架构的 Linux 程序及 SHA256 摘要。将示例摘要替换为发布方给出的完整摘要。此模式无需联网、Git 或 Go。

```bash
sudo bash ./install.sh --binary ./mmpanel-linux-amd64 --sha256 '<64 位 SHA256>'
```

ARM64 主机使用对应的 ARM64 文件和摘要。脚本在复制后先验证 SHA256、ELF64 架构，再检查主控和 Agent 的命令行参数。摘要用于核对文件的一致性，请独立确认分发来源可信。

### 公开仓库的固定版本

仅当仓库已公开并能匿名读取时，才可使用以下方式。私有仓库的匿名下载通常返回 404。先下载并检查脚本，再执行相同提交的安装。

```bash
ref='<40 位提交 SHA>'
curl -fLsS --proto '=https' --proto-redir '=https' "https://raw.githubusercontent.com/A1me7n/MMPanel/$ref/install.sh" -o install.sh
sudo env MMPANEL_REF="$ref" bash ./install.sh
```

## 首次登录

1. 从 0.18.0 起，脚本新装的 systemd 主控以 `mmpanel` 用户监听 `0.0.0.0:12889`。安装前请在安全组或防火墙限制该端口的来源。脚本不会自动开放防火墙。自定义端口请替换下文的 12889。
2. 打开 `https://主控IP:12889/#/domains`。初始自签证书会触发浏览器警告。查看证书详情，用安装终端中显示的 SHA-256 指纹逐位核对，确认一致后再登录。通过 `sudo journalctl -u mmpanel -n 40 --no-pager` 可查看初始管理员、随机密码和指纹。请勿分享日志。登录后更换密码并启用两步验证。
3. 在「域名管理」完成[一键接入 Tunnel](tunnel.md)。主控会在确认新域名可用后将监听改为 `127.0.0.1:12889`，后续使用面板域名登录。在完成切换前，临时 IP 入口会继续监听。
4. 端口不通或指纹不符时不要提交凭据。可在自己的电脑上执行 `ssh -N -L 127.0.0.1:18089:127.0.0.1:12889 用户@服务器`，保持连接后打开 [SSH 本地入口](http://127.0.0.1:18089/#/domains)。

## 本机重置管理员密码

从 0.21.1 起，忘记面板登录密码时，可在**主控机**的可信交互终端里重置。标准脚本安装且入口程序已升级时执行以下命令。使用 `sudo` 时系统可能先要求输入操作系统密码。

```bash
sudo -u mmpanel /usr/local/bin/mmpanel --reset-password
```

核对显示的数据库路径与管理员用户名，输入两次新密码。输入隐藏，至少 6 个字符，最多 72 字节。建议使用密码管理器生成独立的长密码。第一次直接按回车可以取消。命令不接受密码参数、环境变量或管道输入。

重置无需旧密码或重启。成功后该管理员的所有面板会话失效，在「日志与安全」可看到本机重置记录。已启用的两步验证、IP 封禁、节点配置和订阅保持原样。若提示已安排数据库恢复，先核实并完成或取消该计划。

### 已通过面板在线升级

在线升级可能保留原来的 `/usr/local/bin/mmpanel`。若运行中的主控已是 0.21.1 或更高版本，可用 systemd 当前进程对应的程序执行。以下命令适用于标准 Linux 安装。

```bash
pid=$(systemctl show -p MainPID --value mmpanel.service) &&
  [ "$pid" -gt 0 ] &&
  sudo -u mmpanel "/proc/$pid/exe" --reset-password --data /opt/mmpanel/data
```

### 旧版本、Docker 和自定义部署

- **仍在使用 0.21.0** 时，可以单独使用 [0.21.1 发布页的 Linux 程序](https://github.com/A1me7n/MMPanel/releases/tag/v0.21.1)重置，无需登录面板或覆盖现有程序。按架构下载并核对 SHA-256。将已验证的程序放到 `mmpanel` 可执行的路径，例如 `/usr/local/bin/mmpanel-recovery`。执行 `sudo -u mmpanel /usr/local/bin/mmpanel-recovery --reset-password --data /opt/mmpanel/data`。旧版主控若有其他人正在登录，建议在维护窗口暂停主控后重置，再恢复服务，避免正在进行的旧登录签发会话。
- **Docker Compose** 使用含该命令的镜像时，在项目目录运行 `docker compose exec mmpanel /usr/local/bin/mmpanel --reset-password --data /app/data`。
- **自定义部署** 用数据库所属账号执行，`--data` 指向包含 `mmpanel.db` 的目录。Linux 默认使用 `/opt/mmpanel/data`，其他平台默认使用 `./data`。数据库只有一名管理员时自动识别。多个账号时追加 `--admin 用户名`。找不到已有数据库或指定账号时退出，不创建新数据库或管理员。

## 升级与恢复

在现有仓库目录中执行 `git pull --ff-only && sudo bash ./install.sh`，或使用新版本二进制和配套摘要重新安装。检查命令和数据路径是否与当前服务一致。建议先通过面板下载数据库快照并独立保存。

- 安装目标为 `/usr/local/bin/mmpanel`、`/etc/systemd/system/mmpanel.service` 和 `/opt/mmpanel/data`。发现已有其他程序、非标准服务、孤立数据或符号链接时会停止，避免覆盖。
- 升级先准备好新程序，随后短暂停止旧服务，在 `/opt/mmpanel/backups/` 下备份旧程序、单元文件和数据目录，包含 SQLite WAL 文件。备份中含私钥和令牌，受限保存。脚本不会自动清理旧备份。
- 升级保留已有服务单元、端口、覆盖配置和启停状态。如果旧服务监听公网，升级后仍沿用原来的监听范围。已有端口与 `--port` 不一致时，请省略该参数。修改监听地址或端口需单独调整 systemd 配置。
- 新版本启动失败时自动尝试还原旧程序、数据库和服务状态。检查 `sudo systemctl status mmpanel --no-pager` 和安装输出中的备份目录。手动恢复前请先停服并保存失败现场。同一数据库只能由一个主控使用。

## 卸载和重装

适用于一键脚本安装、以 `mmpanel` 用户运行的标准 systemd 主控。在主控机操作，保留独立 SSH 入口。建议先下载一份数据库备份保存在其他设备。Docker、手动运行、旧版 root 服务和自定义部署请按原部署方式管理。

旧版脚本和已经下载的旧离线包不含卸载功能。无需先升级主控，在主控机空目录下载当前脚本即可。以下命令只预览，不会停服。

```bash
curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/A1me7n/MMPanel/main/install.sh -o install.sh &&
  sudo bash ./install.sh --uninstall --dry-run
```

确认要卸载后运行以下命令。它会立即执行，无需再次确认。

```bash
sudo bash ./install.sh --uninstall
```

- 停止并禁用 `mmpanel.service`，移除 `/etc/systemd/system/mmpanel.service` 和 `/usr/local/bin/mmpanel`。面板和订阅停止访问，证书自动续期暂停。主控托管的 cloudflared 随主控停止。
- 保留 `/opt/mmpanel/data`、`/opt/mmpanel/backups`、系统账号、systemd 覆盖配置和源码目录。原服务文件保存在仅 root 可访问的 `/opt/mmpanel/.uninstalled/mmpanel.service`。保留的数据中可能包含私钥和令牌，仍需妥善保护。
- 不会卸载完整管理或仅监控 Agent、停止已部署的节点内核、改动防火墙、删除独立 cloudflared 服务或清理 Cloudflare 端的 Tunnel 与 DNS 记录。若旧 Agent 共用主控程序，脚本会在停服前拒绝卸载，请先将 Agent 迁移到独立程序。
- 再次卸载不会删除保留数据。重装用当前版本的安装脚本执行 `sudo bash ./install.sh`，无需指定端口。脚本先备份数据，再恢复原服务配置、启用并启动主控。使用原账号和原入口登录。若主控原先仅监听回环，仍可用 SSH 转发访问。
- 用本次修改后的打包脚本新生成的离线包也支持 `sudo bash ./MMPanel-install-linux-amd64.sh --uninstall --dry-run` 和 `--uninstall`。ARM64 请替换对应文件名。

## 回归检查

Linux 上可用 `sudo bash tests/install-linux.sh bin/MMPanel-install-linux-amd64.sh` 验证自包含安装包。需要允许独立的挂载、网络、PID 命名空间，并安装 Bash、util-linux、iproute2 和 curl。该测试运行真实主控，将主机配置路径隔离到临时内存盘，用脚本模拟 systemd，检查首次启动、非特权运行、管理接口权限和升级备份。

在项目根目录运行 `bash tests/install-smoke.sh`。测试在临时目录中模拟系统服务和网络请求，覆盖首次安装、参数错误、SHA256 和架构错误、保留设置、意外中断后的回退、已停用状态、卸载预览、共享程序保护、重复卸载及重装。Linux 上可追加已验证来源的程序路径，例如 `bash tests/install-smoke.sh ./bin/mmpanel-linux-amd64`，实际运行二进制的帮助命令。此测试不会启用真实 systemd 服务。
