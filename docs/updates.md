# 主控在线更新

进入「配置 → 在线更新」。面板显示运行中的版本、系统架构和上次更新结果。只有点击「检查更新」时才会联系 GitHub。不会自动安装、批量替换 Agent 或重启节点内核。

## 从私有仓库读取版本

1. 使用有权访问 [A1me7n/MMPanel](https://github.com/A1me7n/MMPanel/releases) 的 GitHub 账号，[创建细粒度令牌](https://github.com/settings/personal-access-tokens/new?name=MMPanel%20updates&target_name=A1me7n&contents=read)。选择仓库所有者，只选择 MMPanel，Contents 选 Read-only，设置合适的有效期。参见 [GitHub 正式版读取权限](https://docs.github.com/en/rest/releases/releases#get-the-latest-release)。
2. 通过 HTTPS 或本机访问面板，输入 GitHub 令牌，点击「检查更新」。该令牌只用于本次检查和安装，不写入数据库，离开页面后需重新填写。GitHub 和 Cloudflare 令牌不能混用。也可以在主控私有的 systemd EnvironmentFile 中配置 `MMPANEL_GITHUB_TOKEN`，文件仅允许服务管理员读取。不要把令牌写进仓库、URL 或命令历史。
3. 查看版本、发布说明、CPU 架构、程序大小和 SHA256。首次安装仍请使用[安装说明](install.md)。未发布正式版或没有私有仓库访问权时，GitHub 都可能返回 404。仅向 main 推送提交不会触发更新。
4. 确认没有活跃部署或签发任务，另存数据库备份并保留 SSH。点「复核并安装」，输入当前管理员密码和已开启的两步验证码。已存在的数据库恢复计划必须先完成或取消。
5. 主控重新读取发布信息，只接受已确认的版本和摘要。校验下载大小、GitHub SHA256 和 Go 程序路径、架构，创建 `before-update-*/mmpanel.db` 快照，再退出并由 systemd 重新启动。主控会短暂离线，Agent 将重新连接。刷新后核对版本、HTTPS 入口和各台服务器的在线情况。

更新信任 GitHub 上这个私有仓库的发布权限和平台提供的摘要。摘要与程序来自同一发布源，无法防范维护者账号或仓库写权限失陷。请保护有发布权限的账号。

## 启用安装

新装的标准 systemd 主控已启用。升级自旧版的服务会保留原配置。请先按[旧版升级步骤](install.md)安装支持在线更新的程序，再检查实际服务账号、重启策略和监听配置。仅支持使用独立非 root 用户的 Linux AMD64 或 ARM64 主控，数据目录须支持执行文件。Windows、root 或未启用的主控只能检查发布信息。容器实例请重新构建镜像。

标准服务运行 `sudo systemctl edit mmpanel`，在编辑器中添加以下内容。自定义部署需使用实际的主控服务名。服务需允许退出码 75 触发重新启动。

```ini
[Service]
Environment=MMPANEL_ONLINE_UPDATE=1
Restart=on-failure
```

确认没有待恢复的计划，保存后执行 `sudo systemctl daemon-reload && sudo systemctl restart mmpanel`。不需要授予面板 sudo 权限或让它写入系统程序目录。

## 启动检查和回退

原始安装路径中的程序充当启动器。通过在线更新下载的程序保存在数据目录的 `.updates` 下。每次启动都核对所选版本的文件摘要。试运行会实际请求本机网页资源，已配置 HTTPS 时还会核对相应的证书。若试运行退出且没有记录成功，下次服务启动时会恢复此前可用的程序。启动检查无法替代从公网验证 Cloudflare、客户端和各条线路。服务卡死或超过 systemd 的启动次数限制时请从 SSH 查看日志。

如需手动退回基础版本，先停止主控并备份完整数据目录，移走 `.updates` 目录，再恢复已核对的原程序与服务配置。程序回退不会自动覆盖数据库。新版本的数据库迁移应向后兼容。若需要恢复更新前的数据，请按[恢复与回退](operations.md#备份与恢复)单独操作。备份及旧程序由管理员按需保留或清理。

## 发布新版本

维护者先更新 `internal/api/version.go` 的版本号，测试并从同一提交构建 Linux 二进制文件。使用 `v主版本.次版本.修订号` 创建 GitHub 正式 Release，为两个架构分别上传 `mmpanel-linux-amd64` 和 `mmpanel-linux-arm64`。需要 GitHub 提供的 SHA256 摘要，单个程序上限 96 MiB。主控只检查最新正式版，拒绝草稿、预发布、同版本重装和降级。不要覆盖同版本的文件。

在非 root Linux 临时环境可以用 `python3 tests/update-lab.py 旧版路径 旧版本号 新版路径 新版本号` 测试启动器、试运行和损坏回退。两个程序都要支持在线更新，版本号不带 v。
