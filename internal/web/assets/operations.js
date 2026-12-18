import { listenerView, confirmTLS, tlsSaved } from './bindings.js'

// A fresh container keeps late responses from painting over a different view.
export async function renderOperations(view, host, ctx) {
  const root = document.createElement('section')
  root.className = 'stack'
  host.replaceChildren(root)
  await ({ settings, templates, logs, certs })[view](root, ctx)
}

function onSubmit(form, action, progress = '提交中…') {
  form.addEventListener('submit', async event => {
    event.preventDefault()
    const button = event.submitter || form.querySelector('button[type=submit]')
    if (button.disabled) return
    const text = button.textContent
    const fields = Object.fromEntries(new FormData(form))
    button.disabled = true
    button.textContent = progress
    try {
      await action(fields)
    } finally {
      button.disabled = false
      button.textContent = text
    }
  })
}

const post = (body = {}) => ({ method: 'POST', body })
const dateTime = seconds => new Date(seconds * 1000).toLocaleString('zh-CN', { hour12: false })

function setupTOTP(box, enabled, { api, esc, toast, copyText }) {
  box.innerHTML = `
    <div class="row"><h3>两步验证</h3>
      <span class="tag ${enabled ? 'on' : ''}">${enabled ? '已启用' : '未启用'}</span>
    </div>
    <p class="muted">${enabled ? '关闭前请用验证器确认身份。' : '启用后，登录时还需要输入验证器生成的 6 位动态码。'}</p>
    <div data-step></div>`
  const step = box.querySelector('[data-step]')

  function verify(secret) {
    step.innerHTML = `
      ${enabled ? '' : `<p>在验证器中添加基于时间的账户，输入以下密钥。</p>
        <div class="row"><code class="ops-long">${esc(secret)}</code><button type="button">复制密钥</button></div>`}
      <form class="row">
        <input aria-label="动态验证码" name="code" placeholder="6 位验证码" autocomplete="one-time-code"
          inputmode="numeric" maxlength="6" pattern="[0-9]{6}" required>
        <button class="${enabled ? 'del' : 'pri'}" type="submit">${enabled ? '关闭两步验证' : '验证并启用'}</button>
      </form>`
    if (!enabled) step.querySelector('button').onclick = () => copyText(secret)
    onSubmit(step.querySelector('form'), async ({ code }) => {
      await api('/api/2fa/' + (enabled ? 'disable' : 'enable'), post({ code }))
      toast(enabled ? '两步验证已关闭' : '两步验证已启用')
      setupTOTP(box, !enabled, { api, esc, toast, copyText })
    })
  }

  if (enabled) return verify()
  step.innerHTML = '<button type="button">获取验证密钥</button>'
  step.querySelector('button').onclick = async event => {
    const button = event.currentTarget
    button.disabled = true
    try {
      const { secret } = await api('/api/2fa/setup', post())
      verify(secret)
    } finally {
      button.disabled = false
    }
  }
}

async function settings(root, ctx) {
  const { api, esc, toast, copyText, certs } = ctx
  const data = await api('/api/settings')
  const current = data.tls_cert_name
  const missing = current && !certs.some(c => c.name === current)
  const expired = c => !c.not_after || c.not_after * 1000 <= Date.now()
  root.innerHTML = `
    <div class="grid2">
      <div class="card" data-totp></div>
      <form class="card stack" data-settings="tls">
        <h3>${data.listener?.https_address?'独立 HTTPS 入口':'主控 HTTPS'}</h3>
        <label>服务证书<select name="tls_cert_name">
          <option value="">${data.listener?.https_address?'不使用独立 HTTPS 证书':'使用 HTTP'}</option>
          ${missing ? `<option disabled value="${esc(current)}">${esc(current)}（证书缺失）</option>` : ''}
          ${certs.map(c => `<option value="${esc(c.name)}" ${expired(c) ? 'disabled' : ''}>${esc(c.name)} · ${esc(c.domain)}${expired(c) ? '（已过期或有效期未知）' : ''}</option>`).join('')}
        </select></label>
        <div data-listener></div>
        <div class="row"><button type="submit" class="pri">保存 HTTPS 设置</button><a href="#/domains">域名管理 ›</a></div>
      </form>
      <form class="card stack" data-settings="telegram" autocomplete="off">
        <h3>Telegram 通知</h3>
        <label>机器人令牌<input type="password" name="tg_bot_token" autocomplete="new-password" placeholder="Bot token"></label>
        <label>会话 ID<input name="tg_chat_id" placeholder="Chat ID"></label>
        <div class="row"><button type="submit" class="pri">保存通知</button>
          <button type="button" data-test>测试已保存的配置</button></div>
      </form>
      <form class="card stack" data-settings="webhook">
        <h3>Webhook 通知</h3>
        <label>接收地址<input type="url" name="webhook_url" autocomplete="off" placeholder="https://example.com/webhook"></label>
        <p class="muted">主控将以 POST 发送 JSON 消息。清空地址并保存可停用通知。</p>
        <div><button type="submit" class="pri">保存 Webhook</button></div>
      </form>
    </div>
    <form class="card stack" data-settings="alerts">
      <h3>VPS 资源告警</h3>
      <p class="muted">所有节点每分钟检查一次。连续 3 次达到或超过阈值时告警，连续 3 次低于阈值时通知恢复。消息通过已配置的 Telegram 和 Webhook 发送。</p>
      <div class="row">
        <label>CPU（%）<input type="number" name="alert_cpu" min="0" max="100" step="1" required></label>
        <label>内存（%）<input type="number" name="alert_memory" min="0" max="100" step="1" required></label>
        <label>磁盘（%）<input type="number" name="alert_disk" min="0" max="100" step="1" required></label>
      </div>
      <div class="row"><button type="submit" class="pri">保存告警阈值</button>
        <span class="muted">填写 1 至 100 的整数，填 0 关闭该项告警。</span></div>
    </form>
    <div class="card stack">
      <h3>MCP 接口</h3>
      <div class="row"><code class="ops-long">POST ${esc(location.origin)}/mcp</code><button data-copy>复制令牌</button></div>
      <p class="muted">请求格式为 JSON-RPC 2.0，在 Authorization 请求头中使用 Bearer 令牌。令牌可用于管理节点，请妥善保存。</p>
      <details><summary>查看令牌与工具列表</summary>
        <pre class="ops-long">${esc(data.mcp_token)}</pre>
        <p class="mono ops-long">overview / list_servers / list_inbounds / create_inbound / deploy_server / deploy_inbound / poll_traffic / list_certs / create_subscription</p>
      </details>
    </div>
    <div class="card stack">
      <h3>备份与恢复</h3>
      <p class="muted">备份包含账户信息和服务密钥，请保存在安全位置。恢复会覆盖现有数据并停止主控，未配置自动重启时需要手动启动。</p>
      <div><a href="/api/backup/download" download>下载数据库备份</a></div>
      <details><summary>从备份恢复</summary>
        <form class="row" data-restore>
          <input type="file" name="backup" aria-label="数据库备份" accept=".db" required>
          <button type="submit" class="del">上传并恢复</button>
        </form>
      </details>
    </div>`
  setupTOTP(root.querySelector('[data-totp]'), data.totp_enabled, ctx)
  for (const form of root.querySelectorAll('form[data-settings]')) {
    for (const field of form.querySelectorAll('[name]')) field.value = data[field.name] ?? ''
    const tls=form.elements.tls_cert_name
    if (tls) {
      tls.onchange=()=>{form.querySelector('[data-listener]').innerHTML=listenerView(data.listener,tls.value)}
      tls.onchange()
    }
    onSubmit(form, async fields => {
      if (tls) {
        if (fields.tls_cert_name == null) return toast('请重新选择有效证书或明确停用 HTTPS')
        if (fields.tls_cert_name !== (data.tls_cert_name || '') && !confirmTLS(data.listener,fields.tls_cert_name)) return
      }
      if (form.dataset.settings === 'alerts') {
        for (const name of Object.keys(fields)) fields[name] = Number(fields[name])
      }
      const saved = await api('/api/settings', post(fields))
      if (tls) {
        data.tls_cert_name = fields.tls_cert_name
        data.listener = saved.listener || data.listener
        tls.onchange()
        toast(tlsSaved(data.listener,fields.tls_cert_name))
      } else toast(form.dataset.settings === 'alerts' ? '告警阈值已保存' : '通知设置已保存')
    })
  }
  root.querySelector('[data-test]').onclick = async () => {
    await api('/api/settings/test-notify', post())
    toast('测试请求已提交，请在 Telegram 中确认')
  }
  root.querySelector('[data-copy]').onclick = () => copyText(data.mcp_token)
  onSubmit(root.querySelector('[data-restore]'), async ({ backup }) => {
    if (backup.size > 200 * 1024 * 1024) return toast('备份不能超过 200 MiB')
    if (!confirm(`确定用「${backup.name}」覆盖当前数据库并停止主控？请先下载备份。`)) return
    await api('/api/backup/restore', post(backup))
    toast('已替换数据库，等待主控重新启动')
    setTimeout(() => location.reload(), 3500)
  }, '恢复中…')
}

const example = `mixed-port: 7890
mode: rule
log-level: info
proxies:
{{proxies}}
proxy-groups:
{{proxy-groups}}
rules:
{{rules}}
`

async function templates(root, { api, esc, toast }) {
  const { data, active } = await api('/api/templates')
  let selected
  let defaultId = active
  root.innerHTML = `
    <div class="card stack">
      <div class="row"><h3>Clash 订阅模板</h3><span class="tag" data-default></span></div>
      <div class="row">
        <select aria-label="选择模板"><option value="">新建模板</option>
          ${data.map(t => `<option value="${t.id}">${esc(t.name)}</option>`).join('')}
        </select>
        <button data-new>新建</button>
        <button data-unset>取消默认模板</button>
        <button class="del" data-delete>删除所选模板</button>
      </div>
      <form class="stack">
        <label>模板名称<input name="name" placeholder="输入名称" required></label>
        <label>YAML 内容<textarea name="content" class="ops-code" rows="16" spellcheck="false" required></textarea></label>
        <p class="muted">将 {{proxies}}、{{proxy-groups}}、{{rules}} 分别顶格写在单独一行。{{name}} 会替换为订阅名称。</p>
        <div class="row"><button type="submit" class="pri">保存并设为默认</button>
          <span class="muted">更改会应用于后续的 Clash 订阅请求。</span></div>
      </form>
    </div>`
  const form = root.querySelector('form')
  const select = root.querySelector('select')
  const remove = root.querySelector('[data-delete]')
  const unset = root.querySelector('[data-unset]')
  function showDefault() {
    const current = data.find(t => String(t.id) === defaultId)
    root.querySelector('[data-default]').textContent = current ? '默认 · ' + current.name : '使用内置配置'
    unset.hidden = !defaultId
  }
  function choose(id) {
    if (selected && (selected.name !== form.elements.name.value || selected.content !== form.elements.content.value)
        && !confirm('当前模板还有未保存的更改。确定放弃这些更改？')) {
      select.value = selected.id || ''
      return
    }
    selected = data.find(t => String(t.id) === id) || { id: 0, name: '', content: example }
    select.value = selected.id || ''
    form.elements.name.value = selected.name
    form.elements.content.value = selected.content
    remove.hidden = !selected.id
  }
  showDefault()
  choose(defaultId || select.options[1]?.value)
  select.onchange = () => choose(select.value)
  root.querySelector('[data-new]').onclick = () => choose('')
  unset.onclick = async () => {
    await api('/api/templates/default', { method: 'DELETE' })
    defaultId = ''
    showDefault()
    toast('已恢复内置配置')
  }
  remove.onclick = async () => {
    if (!confirm(`确定删除「${selected.name}」及其未保存的修改？`)) return
    await api('/api/templates/' + selected.id, { method: 'DELETE' })
    toast('模板已删除')
    await templates(root, { api, esc, toast })
  }
  onSubmit(form, async fields => {
    await api('/api/templates', post({ ...fields, id: selected.id, active: true }))
    toast('模板已保存并设为默认')
    await templates(root, { api, esc, toast })
  })
}

async function logs(root, ctx) {
  const { api, esc, toast } = ctx
  const [journal, events, bans] = await Promise.all([
    api('/api/logs?lines=300'), api('/api/security/events?limit=50'), api('/api/security/bans'),
  ])
  const names = new Map([['login_ok', '登录成功'], ['login_fail', '登录失败']])
  root.innerHTML = `
    <div class="card stack">
      <div class="row">
        <h3>主控日志</h3><span class="muted">最近 300 行</span>
        <button data-reload>刷新</button><button data-download>下载最近 2000 行</button>
      </div>
      <pre class="ops-log" tabindex="0"></pre>
    </div>
    <div class="card stack">
      <h3>IP 封禁</h3>
      ${bans.data.map(b => `<div class="row">
        <span class="mono">${esc(b.ip)}</span><span>${esc(b.reason)}</span>
        <span class="muted">${b.expires_at ? dateTime(b.expires_at) + ' 到期' : '永久'}</span>
        <button data-unban="${esc(b.ip)}">解封</button></div>`).join('') || '<p class="muted">当前没有被封禁的 IP。</p>'}
    </div>
    <div class="card stack">
      <h3>登录安全事件</h3>
      <div class="table-wrap"><table>
        <thead><tr><th>时间</th><th>IP 地址</th><th>事件</th><th>用户名</th></tr></thead>
        <tbody>${events.data.map(e => `<tr><td>${dateTime(e.at)}</td><td class="mono">${esc(e.ip)}</td>
          <td><span class="tag ${e.kind === 'login_ok' ? 'on' : ''}">${esc(names.get(e.kind) || e.kind)}</span></td>
          <td>${esc(e.username || '—')}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">暂无登录事件</td></tr>'}
        </tbody>
      </table></div>
    </div>`
  const output = root.querySelector('pre')
  output.textContent = journal.lines.join('\n').trimEnd() || '暂无服务日志'
  output.scrollTop = output.scrollHeight
  root.querySelector('[data-reload]').onclick = () => logs(root, ctx)
  root.querySelector('[data-download]').onclick = async () => {
    const { lines } = await api('/api/logs?lines=2000')
    const file = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' })
    const link = document.createElement('a')
    link.href = URL.createObjectURL(file)
    link.download = 'mmpanel-' + new Date().toISOString().slice(0, 10) + '.log'
    link.click()
    setTimeout(() => URL.revokeObjectURL(link.href), 10000)
  }
  for (const button of root.querySelectorAll('[data-unban]')) {
    button.onclick = async () => {
      const ip = button.dataset.unban
      if (!confirm(`确定解除对 ${ip} 的封禁？`)) return
      await api('/api/security/bans/' + encodeURIComponent(ip), { method: 'DELETE' })
      toast('已解除封禁')
      await logs(root, ctx)
    }
  }
}

const dnsExamples = {
  cloudflare: 'CLOUDFLARE_DNS_API_TOKEN=…',
  alidns: 'ALICLOUD_ACCESS_KEY=…\nALICLOUD_SECRET_KEY=…',
  tencentcloud: 'TENCENTCLOUD_SECRET_ID=…\nTENCENTCLOUD_SECRET_KEY=…',
  namesilo: 'NAMESILO_API_KEY=…',
}

function certs(root, { api, certs, servers, esc, refresh, toast, tlsCertName, subCertName }) {
  const source = new Map([['upload', '手动上传'], ['acme', 'DNS-01'], ['acme-http', 'HTTP-01']])
  const contact = '<label>联系邮箱<input type="email" name="email" placeholder="admin@example.com" required></label>'
  const name = '<label>证书名称<input name="name" placeholder="留空使用域名或 IP"></label>'
  const domain = '<label>域名<input name="domain" placeholder="example.com 或 *.example.com" required></label>'
  root.innerHTML = `
    <div class="card stack">
      <div class="between">
        <div class="row"><h3>证书库</h3><span class="tag">${certs.length} 张</span></div>
        <a href="#/domains">Cloudflare 解析与签发 ›</a>
      </div>
      <div class="table-wrap"><table>
        <thead><tr><th>名称</th><th>域名或 IP</th><th>来源</th><th>到期时间</th><th>操作</th></tr></thead>
        <tbody>${certs.map(c => `<tr>
          <td>${esc(c.name)} ${c.name === tlsCertName ? '<span class="tag on">主控 HTTPS</span>' : ''} ${c.name === subCertName ? '<span class="tag on">订阅 HTTPS</span>' : ''}</td><td class="mono">${esc(c.domain || '—')}</td>
          <td>${esc(source.get(c.source) || c.source)}${c.source === 'acme' && c.provider ? ' · ' + esc(c.provider) : ''}</td>
          <td>${c.not_after ? dateTime(c.not_after) : '—'}
            ${c.not_after && c.not_after * 1000 < Date.now() ? '<span class="warn">已过期</span>' :
              c.not_after && c.not_after * 1000 - Date.now() < 30 * 86400000 ? '<span class="tag">即将到期</span>' : ''}</td>
          <td>${c.name === subCertName || c.name === tlsCertName ? '<a href="#/domains">切换证书</a>' : `<button class="del" data-delete="${c.id}">删除</button>`}</td>
        </tr>`).join('') || '<tr><td class="muted" colspan="5">暂无证书。可上传已有的 PEM 文件内容或申请新证书。</td></tr>'}
        </tbody>
      </table></div>
    </div>
    <div class="card stack">
      <div class="row">
        <h3>添加证书</h3>
        <select aria-label="添加证书方式" data-method>
          <option value="upload">上传 PEM</option>
          <option value="acme-http">节点验证 · HTTP-01</option>
          <option value="cf">Cloudflare 快速签发</option>
          <option value="acme">DNS 服务商 · DNS-01</option>
        </select>
      </div>
      <form class="stack" data-method-panel="upload" data-cert="upload">
        <div class="grid2">
          <label>证书名称<input name="name" required placeholder="用于节点和主控引用"></label>
          <label>域名或 IP<input name="domain" placeholder="留空自动识别证书中的地址"></label>
        </div>
        <p class="muted">请提供匹配的证书链和私钥。指定域名或 IP 时，证书应覆盖该地址。</p>
        <div class="grid2">
          <label>证书链<textarea name="cert_pem" class="ops-code" rows="6" spellcheck="false"
            required placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>
          <label>私钥<textarea name="key_pem" class="ops-code" rows="6" spellcheck="false" autocomplete="off"
            required placeholder="-----BEGIN PRIVATE KEY-----"></textarea></label>
        </div>
        <div><button type="submit" class="pri">上传证书</button></div>
      </form>
      <form class="stack" data-method-panel="acme-http" data-cert="acme-http" hidden>
        <p class="muted">完整管理节点需要临时监听 TCP 80，且公网能访问该端口。主控会在域名证书到期前 15 天内、IP 证书到期前 2 天内尝试续期。</p>
        <div class="grid2">
          <label>验证节点<select name="server_id" required>
            <option value="">${servers.length ? '选择在线节点' : '请先接入节点'}</option>
            ${servers.map(s => `<option value="${s.id}" ${s.online && !s.monitor_only ? '' : 'disabled'}>
              ${esc(s.name)}${s.monitor_only ? '（仅监控）' : s.online ? '' : '（离线）'}</option>`).join('')}
          </select></label>
          <label>域名或 IP<input name="domain" required placeholder="节点的公网地址"></label>
          ${contact}${name}
        </div>
        <div><button type="submit" class="pri">申请证书</button></div>
      </form>
      <div class="stack" data-method-panel="cf" hidden>
        <p class="muted">在域名管理连接 Cloudflare，选择域名并通过 DNS-01 签发，可选单域名或通配符证书。</p>
        <div><a href="#/domains">前往域名管理 ›</a></div>
      </div>
      <form class="stack" data-method-panel="acme" data-cert="acme" hidden>
        <p class="muted">凭据用于修改 DNS 验证记录，主控会保存凭据并在证书到期前 15 天内尝试续期。</p>
        <p class="muted" data-credential-hint>此处单独保存凭据。若要复用已连接的 Cloudflare 令牌，请到<a href="#/domains">域名管理</a>申请。</p>
        <div class="grid2">
          <label>DNS 服务商<select name="provider">
            <option value="cloudflare">Cloudflare</option><option value="alidns">阿里云 DNS</option>
            <option value="tencentcloud">腾讯云 DNS</option><option value="namesilo">NameSilo</option>
          </select></label>
          ${domain}${contact}${name}
        </div>
        <label>凭据（每行一组 KEY=VALUE）<textarea name="creds" class="ops-code" rows="4" spellcheck="false"
          autocomplete="off" required placeholder="${dnsExamples.cloudflare}"></textarea></label>
        <div><button type="submit" class="pri">申请证书</button></div>
      </form>
    </div>`

  for (const button of root.querySelectorAll('[data-delete]')) {
    button.onclick = async () => {
      const cert = certs.find(c => c.id === Number(button.dataset.delete))
      if (!confirm(`确定从证书库删除「${cert.name}」？已签发的证书不会因此被吊销。`)) return
      await api('/api/certs/' + cert.id, { method: 'DELETE' })
      toast('证书已删除')
      await refresh()
    }
  }
  const provider = root.querySelector('[name=provider]')
  provider.onchange = () => {
    const field = provider.form.elements.creds
    field.value = ''
    field.placeholder = dnsExamples[provider.value]
    root.querySelector('[data-credential-hint]').hidden = provider.value !== 'cloudflare'
  }
  root.querySelector('[data-method]').onchange = event => {
    const method = event.target.value
    for (const panel of root.querySelectorAll('[data-method-panel]')) panel.hidden = panel.dataset.methodPanel !== method
  }
  for (const form of root.querySelectorAll('form[data-cert]')) {
    const method = form.dataset.cert
    const upload = method === 'upload'
    onSubmit(form, async fields => {
      for (const key of Object.keys(fields)) fields[key] = fields[key].trim()
      if (method === 'acme-http') fields.server_id = Number(fields.server_id)
      if (method === 'acme') {
        const creds = Object.create(null)
        for (const line of fields.creds.split('\n').filter(line => line.trim())) {
          const split = line.indexOf('=')
          const key = line.slice(0, split).trim()
          const value = line.slice(split + 1).trim()
          if (split < 1 || !key || !value) return toast('请按 KEY=VALUE 格式填写每行凭据')
          creds[key] = value
        }
        if (!Object.keys(creds).length) return toast('请填写 DNS 凭据')
        fields.creds = creds
      }
      const alias = fields.name || fields.domain.toLowerCase().replace(/\.$/, '').replace(/^\*\./, 'wildcard-').replaceAll(':', '-')
      const existing = certs.find(c => c.name === alias)
      if (existing) {
        if (!confirm(`确定替换「${alias}」的证书和私钥？请确认新证书仍覆盖 ${existing.domain || '原域名'}。`)) return
        fields.replace_id = existing.id
      }
      await api('/api/certs' + (upload ? '' : '/' + method), post(fields))
      form.reset()
      if (method === 'acme') provider.onchange()
      toast((upload ? '证书已保存' : '证书已签发') + '，若用于节点请复核并部署')
      await refresh()
    }, upload ? '上传中…' : '正在验证并签发…')
  }
}
