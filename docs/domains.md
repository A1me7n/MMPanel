# 域名、证书与 Cloudflare

只在自己电脑上管理 VPS 时，保留 SSH 隧道就够了。若手机也要更新订阅，可以单独开放订阅入口，让管理面板继续走隧道。

## 先选域名用途

打开「运维 → 域名管理 → 域名绑定」。下表中的域名均为示例，请换成自己的域名。

| 用途 | 示例 | 保存后的作用 |
| --- | --- | --- |
| 面板域名 | `https://panel.example.com` | 新生成的 Agent 安装命令使用此地址，已有 Agent 仍沿用原配置。可带端口，不带路径。 |
| 订阅域名 | `https://sub.example.com` | 用于新复制的链接和二维码。原令牌不变，已导入的设备需要更新地址。 |
| 节点域名 | `hk.example.com` | 选一台 VPS，填写不含协议和端口的域名。该机节点共用此域名，原始服务器 IP 保留。 |

**保存绑定、写入 DNS 和提供 HTTPS 是三个独立操作。** DNS 由其他服务商管理时，可以跳过 Cloudflare 连接，直接绑定已配置的地址。

测试面板默认只监听 `127.0.0.1:12889`。把域名指向 VPS 公网 IP 或开启 Cloudflare 代理，都无法直接访问这个回环地址。可在同机用 HTTPS 反向代理转发到该地址，或配置 [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/)。先检查 443 端口是否已有服务，保留原有访问方式。

## 使用专用 Tunnel

在「域名管理 → Cloudflare Tunnel」创建隧道并安装主控机连接器。连接正常后预览和确认面板、订阅域名，向导会一并处理路由与代理 CNAME。新域名无需预建 A 记录或开放公网管理端口。已有独立回源可以先保留，详细步骤和回退方法见 [Tunnel 接入](tunnel.md)。

## 连接 Cloudflare 并设置解析

1. 在 Cloudflare [创建 API 令牌](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/)，仅勾选目标区域的 [Zone Read 和 DNS Edit](https://go-acme.github.io/lego/dns/cloudflare/)。通过 HTTPS 或本机 SSH 隧道进入面板，点「连接 Cloudflare → 验证并保存」。验证仅确认能列出区域，写入时才会检查编辑权限。
2. 选择已激活的区域，主机名填 `hk`，根域名填 `@`。查询后检查现有 A、AAAA 和 CNAME。可点「用于域名绑定」将查询结果填入当前用途，核对后再保存。
3. 选择服务器或填写目标 IP，IPv4 对应 A，IPv6 对应 AAAA。直连节点默认选「仅 DNS」，这会公开源站 IP。普通 Cloudflare 代理适用于[受支持的 HTTP 和 HTTPS 端口](https://developers.cloudflare.com/fundamentals/reference/network-ports/)，例如 HTTPS 443，不含 12889，也不转发任意 TCP 或 UDP 服务。
4. 点「预览 DNS 变更」，核对名称、IP 和代理状态后确认。预览有效期为 5 分钟。令牌、记录或目标变化后需重新预览。遇到同名 CNAME、多条同类型地址记录或同名 A 与 AAAA 的[代理状态冲突](https://developers.cloudflare.com/dns/proxy-status/)，面板会停止写入。请到 Cloudflare 核对，保留原记录以便恢复。

## 签发和使用证书

在查询结果点「申请证书 · DNS-01」，选择域名、填写证书名称并确认签发。主控会临时写入验证用的 TXT 记录，无需开放 80 端口或先创建地址记录。[DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge) 支持通配符。例如 `*.example.com` 覆盖 `hk.example.com`，不覆盖 `example.com` 或 `a.hk.example.com`。

也可在「证书管理 → 手动上传」分别填入 PEM 证书链和匹配的未加密 PEM 私钥。服务器证书放在最前面，后接中间证书。私钥只填入私钥栏，避免粘贴到聊天、日志或截图。主控数据库和备份含私钥及令牌，请加密保管。

### 面板 HTTPS

由反向代理或 Tunnel 终止 HTTPS 时，在代理上配置证书，主控 HTTP 入口的服务证书留空。代理面板时保留原始 `Host` 并支持 `/agent/ws` 的 WebSocket 升级。通过 Cloudflare 代理 HTTPS 源站时，核对源站证书并使用 [Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/)。

若由 MMPanel 直接提供 HTTPS，请先保留 SSH 通道，再按以下步骤切换。

1. 在「域名管理 → 面板域名」或「系统设置 → 主控 HTTPS」选择覆盖面板域名的证书并保存。先核对反向代理与 Agent 下次连接使用的协议。**保存后，下次主控进程启动也会应用该设置。**
2. 确实需要切换 HTTP 与 HTTPS 时，保存位置和「证书管理」都会出现「重启面板服务」。通过 HTTPS 或本机回环地址打开，核对协议、地址和端口，输入管理员密码及已启用的两步验证码。替换或续签正在使用的 HTTPS 证书时，新连接直接使用新证书，无需重启。
3. 面板仅重启 Web 服务，沿用原监听地址和端口，节点服务继续运行。直连时按新协议重新访问原端口，使用代理时同步调整回源协议。该操作不会执行待处理的数据库恢复计划。

已绑定的 Tunnel 需要保留本机 HTTP 入口。面板不允许把非回环 HTTPS 监听直接降级为明文 HTTP。已配置独立 Cloudflare 回源入口时，证书变更即时生效，主监听不变。

### 独立 Cloudflare 回源入口

如果 443 已由节点占用，又希望使用 `https://panel.example.com`，从 0.12.1 开始可以保留本地 HTTP，在另一个空闲端口接收 Cloudflare 的 HTTPS 请求。此模式会向公网提供面板登录页。先更换初始密码、开启两步验证并保留 SSH 管理入口。

1. 在「面板域名」保存完整地址，选择覆盖这个域名的有效证书。先用 DNS-01 签发即可。确认主机的 `-bind` 明确设置为 `127.0.0.1` 或 `::1`。
2. 在服务的环境变量中设置 `MMPANEL_CLOUDFLARE_ORIGIN=0.0.0.0:2053`，也可以给启动命令增加 `-cloudflare-origin 0.0.0.0:2053`。将 2053 换成实际空闲端口。重启主控，检查「面板域名」显示本机 HTTP 和独立 HTTPS 两个监听地址。独立入口会在握手时读取当前证书，更换证书无需再重启。
3. 防火墙和上游安全组需允许 [Cloudflare 回源 IP](https://www.cloudflare.com/ips/) 访问该端口。程序校验连接来源、SNI 和主机名。直接从非 Cloudflare 地址测试这个端口时，TLS 握手会被拒绝。地址段来自内置清单，Cloudflare 将来修改网段时需同步更新。
4. 在 Cloudflare 选中域名，进入「规则 → 概述 → 创建规则 → 源站规则（Origin Rule）」。匹配条件用 `(http.host eq "panel.example.com")`，将目标端口改为 2053。保留原始主机名和 SNI。详见[官方端口覆盖示例](https://developers.cloudflare.com/rules/origin-rules/examples/change-port/)。通过 API 自动化时还需该区域的 Origin Rules 编辑权限。管理 DNS 和续签不需要这项权限。
5. 核对源站加密模式，推荐 Full (strict)。区域级设置会影响其他站点，先确认兼容性。核实面板子域名解析到正确的 VPS，将该记录设为已代理。直接打开 `https://panel.example.com` 验证，不在浏览器地址中加回源端口。旧解析在本地缓存过期前可能仍指向原地址。

回退时，先通过 SSH 管理入口确认可以登录，再恢复之前的 DNS 和源站规则。若要关闭独立入口并保持 HTTP 隧道，先取消独立订阅证书和主控服务证书，再移除回源参数并重启。否则原有主监听会按证书设置切换成 HTTPS。

### 订阅专用域名

在「订阅域名」填入与面板不同的 HTTPS 主机名，勾选「订阅专用域名」。主控根据请求的 `Host` 或 TLS 的 SNI 识别该域名，只允许 `/sub/` 路径，首页和管理 API 返回 404。此限制只针对该主机名，仍需单独限制面板和源站 IP 的访问。

反向代理应保留原始 `Host`，只转发 `/sub/` 并移除自定义路径前缀。由代理管理 HTTPS 时，「订阅服务证书」留空。主控已开启 HTTPS 时，可选覆盖订阅域名的独立证书，主控按 SNI 自动切换。若沿用主控证书，确保证书也覆盖订阅域名。

### 节点 TLS

在「节点管理」编辑 TLS 节点，选择匹配证书并核对 SNI，保存后复核部署。草稿订阅会直接使用新域名，已部署版在成功部署后才更新。用真实客户端测试后，再撤下旧地址。

## 续期和恢复

在「证书管理」查看每张证书的续期时间、上次结果和失败原因。主控每小时检查一次 ACME 证书，在剩余三分之一有效期时开始续签。总有效期不足 10 天的短期证书在过半时开始。上传的证书需自行更新。更换令牌时请保留原区域权限，解绑会影响依赖该令牌的自动续签。详见[证书续期与通知](renewal.md)。

切换前记下旧解析、代理状态、域名和证书名称。新证书用不同名称保存，便于切回。

1. 访问异常时，通过原管理入口恢复旧绑定和证书。更换或取消订阅专用域名前，先限制旧域名的代理路由或移除旧解析，避免意外暴露管理页。关闭主控 HTTPS 前先取消独立订阅证书。
2. 恢复节点域名后重新部署。外部 DNS 和反向代理需分别恢复。写入请求超时时，先重新查询再决定是否提交。
3. 从客户端验证旧链接可更新、节点可连接，再移除不再使用的记录。
