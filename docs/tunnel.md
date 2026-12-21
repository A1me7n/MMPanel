# 用 Cloudflare Tunnel 接入面板、订阅和状态页

从 0.18.0 起，标准 Linux 主控可在「域名管理 → Cloudflare Tunnel」用一个 Cloudflare API 令牌完成接入。面板和订阅可以共用一条专用隧道。只绑定订阅时，面板原入口会保留。接入隧道无需升级 Agent。

| 用途 | 公网示例 | 到达主控的请求 |
| --- | --- | --- |
| 面板 | `https://panel.example.com` | 登录页、管理接口及 Agent 的 `/agent/ws` 等 |
| 订阅 | `https://sub.example.com` | 只允许读取 `/sub/{token}`、`/sub/u/{uuid}` 和无凭据回源检查 `/sub/health`。管理页和 API 返回 404 |
| 状态页 | `https://status.example.com` | 0.21.0 起可选。只允许读取首页和 `/api/public/status`，未开启公开时返回 404 |

状态页可以与其他两个域名共用隧道，必须使用独立主机名。绑定后去「服务监控 → 状态页」，选择项目、填写公开别名并保存，预览确认后启用。详见 [状态页与独立探测](service-monitor.md)。

Cloudflare 负责公网 HTTPS，主控机上的 `cloudflared` 主动连接 Cloudflare，再转到同机回环 HTTP。向导不会另外开放公网监听，也不改节点域名、节点证书、端口或防火墙。请用独立子域名，检查边缘证书是否已覆盖，尤其注意多级子域名。

## 1. 登录面板并连接 Cloudflare

- 保留可以直连主控的 SSH 管理方式，确认能登录，设置强管理员密码和两步验证。面板域名绑定后会对公网开放登录页。
- 新安装或旧版使用 `0.0.0.0:12889` 的 HTTP 主控，升级后可打开 `https://主控IP:12889/#/domains`。在浏览器确认临时自签证书 SHA-256 指纹与安装终端一致后再登录。也可以从主控执行 `sudo journalctl -u mmpanel -b --no-pager | grep 'MMPanel setup HTTPS SHA256=' | tail -1` 查指纹。公网使用临时 HTTPS，连接器同时能通过同端口的本机 HTTP 回源。原有 HTTP 部署保留兼容入口，请尽快完成迁移。
- 已经是回环 HTTP 的主控无需改监听。可以保留独立 Cloudflare HTTPS 回源。若主监听本身使用正式证书提供 HTTPS，请先确认代理、Agent 的访问方式和备用入口，再按[面板 HTTPS 设置](domains.md#面板-https)处理。
- 在「连接 Cloudflare」或「更换令牌」中使用具备目标区域 **Zone Read、DNS Edit** 和对应账户 **Cloudflare Tunnel Edit / Write** 权限的 API 令牌。令牌作用范围应包含正在续签的区域。区域列表验证成功仅确认了区域读取权限。[创建 Tunnel 和路由的权限说明](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel-api/)

## 2. 一键创建并连接

选择区域，填写 Tunnel 名称，点击「一键创建并连接」。主控通过 Cloudflare API 创建专用 Tunnel，先以 404 兜底，然后自动获取该隧道的连接令牌，在本机下载并启动 cloudflared。此步不改 DNS。页面自动检查连接，超时可点击「检查连接」。创建成功后安装失败，可在同一条 Tunnel 上重试。

自动安装适用于以非 root 用户运行的 Linux AMD64、ARM64 主控。主控从 [Cloudflare 官方发布页](https://github.com/cloudflare/cloudflared/releases/tag/2026.12.2) 下载指定版本，校验大小、架构和预置 SHA-256。专用连接器由主控以同一低权限账号托管，无需授予主控 sudo 权限。子进程异常退出后会自动重试，主控重启后使用本机已校验的程序及凭据恢复连接。专用文件存放在主控数据目录的 `.cloudflared/` 中，请将其作为敏感数据保管。数据库快照不包含这些文件。

### 已有独立服务或需手动安装时

已通过 0.17.x 安装独立服务的主控继续使用原服务，避免重复连接。手动安装只能作为备用方式，不要和托管连接器同时使用。

1. 在「安装 cloudflared 到主控机」复制安装命令，登录**主控所在的 Linux 主机**，在交互式 Bash 中运行。命令不含密钥。使用 root 或能够执行 sudo 的账户。请先查看脚本并确认系统要求。
2. 出现隐藏输入提示后，返回同一页面复制**连接令牌**，粘贴到终端并回车。输入时没有字符显示。请勿使用 Cloudflare API 令牌，也不要把连接令牌贴进命令行、聊天或工单。若系统启用了剪贴板历史，复制后请及时清理。
3. 等待服务启动，返回面板点「检查连接」。只有状态为「已连接」且回环设置正确时才能新绑定。请确保只有本主控运行该专用 Tunnel 的连接器。

安装命令使用独立的 `mmpanel-cloudflared.service`，需要 systemd 247 或以上及支持 [--token-file](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/run-parameters/#token-file) 的 cloudflared 2025.4.0 或以上。系统已有符合要求的程序时优先复用。Debian / Ubuntu 的 amd64、arm64 主机缺少程序时，会从 [Cloudflare 签名 APT 源](https://pkg.cloudflare.com/) 获取独立副本，需有 curl、APT 和 dpkg。其他系统请先安装 cloudflared。独立副本不会自动更新。

令牌保存在主控机 `/opt/mmpanel-cloudflared/token`，仅 root 可读。服务通过 systemd 凭据读取文件。脚本会检查 Tunnel ID，拒绝覆盖其他同名服务。已轮换连接令牌时可重新运行相同安装命令并粘贴新令牌。原有系统 cloudflared 服务无需卸载。

## 3. 绑定面板与订阅域名

1. 建议先选空闲的 `panel-test.example.com`。点「绑定面板域名」，填子域名前缀或完整域名，预览回源地址、DNS 变化和新链接。确认后验证 HTTPS 登录及管理接口。已有 Agent 继续使用原地址，新生成的安装命令改用已绑定的面板域名。
2. 再绑定独立的 `sub.example.com`。新复制的订阅链接和二维码会更新地址，令牌不变。用浏览器访问该域名首页与 `/api/me` 应返回 404。使用可信客户端更新订阅，验证自动识别格式。旧客户端需要自行更新链接中的域名。
3. 使用已有域名前，先核对源站端口规则、缓存、WAF、Access 和边缘证书。原来针对 2053 的 Origin Rule 不会自动移除。不要给 `/agent/ws` 或订阅更新请求加浏览器交互式验证。请避免缓存管理页、接口和订阅响应。

面板与订阅可位于同一 Cloudflare 账户的不同区域。每个绑定使用指向 `<Tunnel ID>.cfargotunnel.com` 的[代理 CNAME](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/dns/)。空闲域名直接预览创建。单条 A 或 AAAA 需额外确认替换，原地址、TTL 与代理状态会保存在本地。修改记录类型通过 [DNS 批量操作](https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/) 完成，记录 ID 会改变，DNS 传播可能短暂不一致。多条冲突记录、其他 CNAME、特殊 DNS 设置及不属于本应用的路由会阻止写入。

预览有效期五分钟。应用时会重新读取配置版本和 DNS，核对令牌及请求一致。不要同时在 Cloudflare 控制台修改这条专用 Tunnel。路由更新、DNS 写入和本地存储分步完成。发生错误时会尝试恢复可确认的修改，若提示未确认，请先人工复核，避免重复覆盖。

## 4. 确认关闭 IP 入口

点「打开新面板」，在新标签页通过绑定域名登录。先迁移仍在使用 IP 直连的 Agent 和订阅地址，再点击「完成配置并关闭 IP 入口」。主控验证本次访问确实经过面板 Tunnel、连接健康、路由及 DNS 记录一致，随后自动重启面板 Web 服务并改为 `127.0.0.1:原端口`。仅从旧 IP 登录、健康检查失败或域名解析异常都无法触发切换。已有回环主控不需要这一步。

切换结果保存在数据目录的 `.tunnel-loopback` 中，优先于启动参数中的通配地址。重启、更新和恢复数据库不会移除该限制。若需回退到 0.18.0 之前的程序，先将服务单元中的监听参数明确设为 `-bind 127.0.0.1`，旧程序无法识别此标记。

## 排查和回退

- **无法通过域名登录**　可用 SSH 本地转发进入[备用入口](install.md#首次登录)。先验证本地登录，再处理绑定和连接器。解绑不会自动重新开放公网端口。
- **未连接**　主控托管时在向导里检查连接、修复连接器。手动安装的独立服务可执行 `systemctl is-active mmpanel-cloudflared.service`。核对主机时间、DNS、到 Cloudflare 的[出站 7844](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/) 和首次获取安装包所需的 HTTPS。无需开放 7844 入站。
- **403 或 404**　确认访问的是 HTTPS，Cloudflare 保留 `CF-Connecting-IP` 和原主机信息，勿启用移除访客 IP 的请求头转换。主控会校验回环来源、专用回源 Host 和订阅路径。请勿手工改写向导生成的 HTTP Host Header。订阅域名打开首页返回 404 属于预期。
- **无法写入**　核对账户的 Tunnel Write、区域 DNS Edit 及同名记录。若专用 Tunnel 被手工添加了其他服务，面板会拒绝覆盖。更换或解绑 API 令牌不会停止已运行的连接器。
- **独立解绑**　先确认原管理入口可用，点对应域名的「预览解绑」。确认后移除该条路由，恢复原地址。自动新建的记录会移除，替换过的地址记录会恢复，预先存在的同目标 CNAME 予以保留。连接器离线时也可通过其他入口办理解绑，需有 Cloudflare API 访问权限。原 Agent 和客户端不会自动切换。
- **停止使用**　解绑两个域名后，专用 Tunnel 和连接器仍保留。确认无流量依赖后，手动安装的服务可执行 `sudo systemctl disable --now mmpanel-cloudflared.service`。托管模式下可在停服期间把数据目录中的 `.cloudflared` 私密备份到另一位置再启动主控。向导不接管其他隧道。
