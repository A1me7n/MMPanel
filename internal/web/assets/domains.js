import { bindingTarget, renderBindings } from './bindings.js'
import { esc, icon, formDialog } from './ui.js'
import { tunnelPanel, canConfigureCF, httpsGuide } from './tunnel.js'

const post = body => ({ method:'POST', body })
const shortDate = t => new Date(t * 1000).toLocaleDateString('zh-CN')
const normal = s => (s || '').trim().toLowerCase().replace(/\.$/, '')
const badge = (text, ok = false) => `<span class="tag ${ok ? 'on' : ''}"><i class="dot"></i>${esc(text)}</span>`
const cloud = `<span class="badge dm-cloud"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M7 18a4 4 0 1 1 0-8 6 6 0 0 1 11.8 1A3.5 3.5 0 0 1 18 18Z"/></svg></span>`
const tokenGuide = `<ol class="dm-steps">
  <li>在 <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener noreferrer">Cloudflare ${icon('arrow')}</a> 创建 API 令牌，选择「编辑区域 DNS」模板。</li>
  <li>设置区域读取（Zone Read）和 DNS 编辑（DNS Edit）权限，资源范围仅选择需要管理的域名。</li>
  <li>使用 Tunnel 时，额外授予对应账户的 Cloudflare Tunnel 编辑权限（Edit）。此处请使用 API 令牌，连接令牌仅用于安装 cloudflared。</li>
  <li>将令牌粘贴到下方。主控会保存令牌，用于管理解析与自动续签。请妥善保管数据库及备份。</li>
</ol>`

function tokenDialog(current, ctx) {
  if (!canConfigureCF()) return
  const box = formDialog(current ? '更换 Cloudflare 令牌' : '连接 Cloudflare', `
    ${tokenGuide}
    ${current ? '<p class="dm-notice">新令牌将替换主控保存的令牌。请确保它仍有已有域名的权限，避免自动续签失败。</p>' : ''}
    <label>API 令牌<input name="token" type="password" required autocomplete="new-password" spellcheck="false" placeholder="粘贴 API Token"></label>
    <p class="muted">保存前会读取可访问的区域列表，实际写入时才会验证 DNS 编辑权限。</p>`,
    async ({ token }) => {
      if (!canConfigureCF()) throw Error('请先通过 HTTPS 或本机回环地址打开面板')
      if (!token.trim()) throw Error('请填写 API 令牌')
      field.value = ''
      const saved = await ctx.api('/api/cf/token', {...post({token:token.trim()}),redirect:'error'})
      ctx.toast('令牌已保存')
      await ctx.refresh({configured:true,...saved})
    }, '验证并保存')
  const field = box.querySelector('[name=token]')
  field.focus()
  box.addEventListener('close', () => { field.value = '' }, { once:true })
}

function disconnect(ctx) {
  formDialog('解绑 Cloudflare', `<p>解绑后，主控将移除已保存的令牌。DNS 操作、Tunnel 管理和依赖此令牌的证书自动续签将无法执行。</p>
    <p class="muted">已有 DNS 记录、Tunnel 路由和证书会保留。如需回退 Tunnel 绑定，请先在面板中解除绑定。</p>
    <label><input type="checkbox" required>我已了解对自动续签的影响</label>`,
  async () => {
    await ctx.api('/api/cf/token', {method:'DELETE', body:{confirm:true}})
    ctx.toast('已解绑 Cloudflare')
    await ctx.refresh()
  }, '确认解绑')
}

function fullName(zone, raw) {
  const prefix = normal(raw)
  if (!prefix) throw Error('请输入主机名，根域名请填 @')
  if (prefix === '@' || prefix === zone) return zone
  if (prefix.includes('.') && !prefix.endsWith('.' + zone)) {
    throw Error(`请填单个主机名或以 .${zone} 结尾的完整域名`)
  }
  const name = prefix.includes('.') ? prefix : prefix + '.' + zone
  if (name.length > 253 || name.split('.').some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw Error('请填写有效的子域名前缀，国际化域名请使用 Punycode')
  }
  return name
}

function ipAddress(value) {
  const addr = value.trim()
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(addr) && addr.split('.').every(n => Number(n) <= 255 && String(Number(n)) === n)) return addr
  const v6 = addr.replace(/^\[([^\]]+)\]$/, '$1')
  if (v6.includes(':') && /^[a-f0-9:.]+$/i.test(v6)) {
    try { return new URL('https://[' + v6 + ']/').hostname.slice(1,-1) } catch {}
  }
  return ''
}

function displayRecord(record) {
  return `<div class="dm-record">
    <strong>${esc(record.type)}</strong><code>${esc(record.content)}</code>
    <span class="tag">${record.proxied ? '已代理' : '仅 DNS'}</span>
    <small>TTL ${record.ttl === 1 ? '自动' : esc(record.ttl) + ' 秒'}</small>
  </div>`
}

function records(data) {
  return `<div class="dm-records">${data.records?.map(displayRecord).join('') ||
     '<p class="muted">该主机名没有 A、AAAA 或 CNAME 记录。</p>'}</div>`
}

function previewDialog(data, draft, ctx, refresh) {
  const current = data.records.find(r => r.type === draft.type)
  const action = data.action === 'create' ? '新增' : '更新'
  const deproxy = current?.proxied && !draft.proxied
  let submitted = false
  const box = formDialog('确认 DNS 变更', `
    <div class="dm-name">${esc(data.name)}</div>
    <div class="stack dm-review">
      <div><small>当前 ${esc(draft.type)} 记录</small>${current ? displayRecord(current) : '<p>无</p>'}</div>
      <div><small>写入后</small>${displayRecord(data.desired)}</div>
    </div>
    <p class="dm-notice">${deproxy ? '关闭代理会暴露源站 IP。' : draft.proxied ? '请确认服务使用 Cloudflare 支持的 HTTP 或 HTTPS 端口。' : '仅 DNS 模式会公开源站 IP。'}更改公网记录可能影响现有访问，解析缓存需要时间刷新。</p>
    <label><input type="checkbox" name="confirm" required>我已核对域名、IP 和代理状态</label>`,
  async () => {
    if (submitted) throw Error('请返回重新预览')
    submitted = true
    try {
      await ctx.api('/api/cf/dns/apply', post({...draft, revision:data.revision, confirm:true}))
    } catch (error) {
      // Never resubmit an old revision after a conflict or ambiguous timeout.
      const submit = box.querySelector('button[type=submit]')
      submit.hidden = true
      const retry = box.querySelector('form button[type=button]')
      retry.textContent = '返回重新预览'
      throw error
    }
    ctx.toast('Cloudflare 已接受变更，正在重新读取记录')
    await refresh()
  }, `确认${action} ${draft.type}`)
}

function dnsEditor(target, entry, ctx, serverID, existing, forPanel) {
  const options = ctx.servers.map(server => {
    const address = ipAddress(server.address)
    return `<option value="${esc(address)}" ${address ? '' : 'disabled'}>${esc(server.name)} · ${address ? esc(address) : '未填写 IP'}</option>`
  }).join('')
  target.innerHTML = `<form class="stack">
    <div class="between"><h3>设置解析</h3><span class="tag" data-rrtype>A / AAAA</span></div>
    <div class="dm-fields">
      <label>目标服务器<select name="server"><option value="">手动填写 IP</option>${options}</select></label>
      <label>目标 IP<input name="address" required spellcheck="false" autocomplete="off" placeholder="IPv4 或 IPv6 地址"></label>
    </div>
    <label>代理状态<select name="proxy"><option value="dns">仅 DNS · 直连 VPS</option><option value="proxy">已代理 · Cloudflare</option></select></label>
    <p class="muted" data-hint></p>
    <p class="error" role="alert" hidden></p>
    <div class="row"><button type="submit" class="pri">预览 DNS 变更</button><small>确认前不会写入</small></div>
  </form>`
  const form = target.querySelector('form')
  const {server,address,proxy} = form.elements
  const hint = form.querySelector('[data-hint]')
  const error = form.querySelector('.error')
  const readout = target.closest('.dm-dns').querySelector('[data-records]')
  let proxyEdited = false
  const update = () => {
    const ip = ipAddress(address.value)
    const type = ip ? ip.includes(':') ? 'AAAA' : 'A' : 'A / AAAA'
    form.querySelector('[data-rrtype]').textContent = type
    if (!proxyEdited) {
      const current = existing.find(r=>r.type===type) || existing.find(r=>['A','AAAA'].includes(r.type))
      proxy.value = (current?.proxied ?? (forPanel && ctx.listener?.https_cloudflare)) ? 'proxy' : 'dns'
    }
    const limited = forPanel && ctx.listener?.https_cloudflare
    hint.className = proxy.value === 'proxy' || limited ? 'dm-notice' : 'muted'
    hint.textContent = limited
      ? '此面板入口只接受 Cloudflare 回源。请启用代理，按上方端口提示配置源站规则。'
      : proxy.value === 'proxy'
        ? 'Cloudflare 普通代理不支持 12889 端口或任意 TCP、UDP 转发。网页可通过 HTTPS 443 反向代理或 Cloudflare Tunnel 接入。'
        : '仅 DNS 会公开目标 IP。请确认服务支持直接访问。'
    error.hidden = true
  }
  server.onchange = () => { address.value = server.value; update() }
  address.oninput = () => { server.value = ''; update() }
  proxy.onchange = () => { proxyEdited = true; update() }
  const suggested = ctx.servers.find(s => s.id === serverID || (!serverID && normal(s.node_domain) === entry.name))
  if (suggested) server.value = ipAddress(suggested.address)
  server.onchange()
  form.onsubmit = async event => {
    event.preventDefault()
    const ip = ipAddress(address.value)
    const submit = form.querySelector('button[type=submit]')
    if (submit.disabled) return
    error.hidden = true
    const draft = {...entry, type:ip.includes(':') ? 'AAAA' : 'A', content:ip, proxied:proxy.value === 'proxy'}
    try {
      if (!ip) throw Error('请填写有效的 IPv4 或 IPv6 地址，不含协议和端口')
      for (const input of form.elements) input.disabled = true
      submit.textContent = '读取记录中…'
      const data = await ctx.api('/api/cf/dns/preview', post(draft))
      if (!form.isConnected) return
      readout.innerHTML = records(data)
      if (data.action === 'unchanged') return ctx.toast('现有解析已符合目标，无需写入')
      if (!['create','update'].includes(data.action) || !data.revision || !data.desired) {
        throw Error(data.reason || '无法安全修改此记录，请在 Cloudflare 核对')
      }
      previewDialog(data, draft, ctx, async () => {
        if (!form.isConnected) return
        readout.innerHTML = '<p class="muted">正在重新读取解析…</p>'
        try {
          const latest = await ctx.api('/api/cf/dns/preview', post(entry))
          existing = latest.records
          readout.innerHTML = records(latest)
        } catch {
          readout.innerHTML = '<p class="warn">写入已成功，重新读取失败。请重新查询。</p>'
        }
      })
    } catch (e) {
      error.hidden = false
      error.textContent = e.message
    } finally {
      for (const input of form.elements) input.disabled = false
      submit.textContent = '预览 DNS 变更'
    }
  }
}

function issueCertificate(data, ctx, refreshCertificates) {
  const names = [data.name, '*.' + data.name]
  if (data.name !== data.zone.name) names.push('*.' + data.name.slice(data.name.indexOf('.') + 1))
  const box = formDialog('Cloudflare 签发证书', `
    <label>证书域名<select name="domain">
      ${names.map(n => `<option value="${esc(n)}">${esc(n)}</option>`).join('')}
    </select></label>
    <small data-cover hidden>通配符只匹配下一级子域名，不包含其父域。</small>
    <label>证书名称<input name="name" autocomplete="off" spellcheck="false"></label>
    <label>联系邮箱<input type="email" name="email" placeholder="建议填写有效邮箱"></label>
    <p class="dm-notice" data-replace hidden></p>
    <p class="muted">主控将使用已保存的令牌在 Cloudflare 临时写入 TXT 记录。新证书默认自动续签，请保留令牌的区域读取和 DNS 编辑权限。若用于节点，请在签发后复核并部署。</p>
    <label><input type="checkbox" name="consent" required>我确认申请并同意 Let's Encrypt 的<a href="https://letsencrypt.org/repository/" target="_blank" rel="noopener noreferrer">订户协议</a></label>`,
  async ({domain,email,name}) => {
    const alias = name.trim() || defaultName()
    const old = ctx.certs.find(x => x.name === alias)
    const request = {zone_id:data.zone.id,domain,email:email.trim(),name:alias,replace_id:old?.id || 0}
    for (const el of form.elements) el.disabled = true
    submit.textContent = '等待 DNS 验证与签发…'
    try {
      await ctx.api('/api/certs/cf', post(request))
      await refreshCertificates()
    } finally {
      for (const el of form.elements) el.disabled = false
      update()
    }
  }, '确认签发')
  const form = box.querySelector('form')
  const {name,domain,consent} = form.elements
  const submit = form.querySelector('button[type=submit]')
  const defaultName = () => domain.value.replace(/^\*\./, 'wildcard-')
  const update = () => {
    name.placeholder = defaultName()
    consent.checked = false
    const old = ctx.certs.find(x => x.name === (name.value.trim() || defaultName()))
    const notice = form.querySelector('[data-replace]')
    notice.hidden = !old
    if (old) notice.textContent = `这将替换已有证书「${old.name}」和私钥，需继续覆盖 ${old.domain || '原域名'}。${ctx.tlsCertName === old.name ? '这张证书正用于主控 HTTPS。' : ''}`
    form.querySelector('[data-cover]').hidden = !domain.value.startsWith('*.')
    submit.textContent = old ? '确认替换并签发' : '确认签发'
  }
  name.oninput = domain.onchange = update
  update()
}

function certificateList(data, ctx) {
  const matches = ctx.certs.filter(c => {
    const d = normal(c.domain)
    return d === data.name || d === '*.' + data.name ||
      (d.startsWith('*.') && d.slice(2) === data.name.slice(data.name.indexOf('.') + 1))
  })
  return matches.map(c => {
    const days = Math.ceil((c.not_after - Date.now() / 1000) / 86400)
    const state = !c.not_after ? '到期日未知' : days <= 0 ? '已过期' : days <= 30 ? '剩余 ' + days + ' 天' : '有效期内'
    return `<div class="dm-cert">
      <div class="between"><strong>${esc(c.name)}</strong>${badge(state,days>30)}</div>
      <p class="muted">${esc(c.domain)}${c.not_after ? ' · '+shortDate(c.not_after)+' 到期' : ''}</p>
      <a class="muted" href="#/certs">${!c.renewal ? '上传更新' : c.renewal.busy ? '续期处理中' : c.renewal.problem || c.renewal.last_error ? '检查续期' : c.renewal.paused ? '自动续期已暂停' : '自动续期已开启'} ›</a>
      ${normal(c.domain) === '*.' + data.name ? '<p class="warn">仅覆盖下一级子域名，不包含当前主机。</p>' : ''}
      ${ctx.tlsCertName === c.name ? '<small>用于主控 HTTPS</small>' : ''}
    </div>`
  }).join('') || '<p class="muted">证书库中未找到对应域名的条目。</p>'
}

function showDetails(target, data, ctx, bindings, serverID) {
  const active = data.zone.status === 'active'
  const entry = {zone_id:data.zone.id,name:data.name,type:'A'}
  target.innerHTML = `
    <div class="between dm-selected">
      <div class="row"><span class="dm-name">${esc(data.name)}</span>${badge(active ? '区域已激活' : data.zone.status,active)}</div>
      <button data-bind>用于域名绑定 ${icon('next')}</button>
    </div>
    ${active ? '' : '<p class="dm-notice">该区域尚未激活。请先在 Cloudflare 核对名称服务器和区域状态。</p>'}
    ${data.zone.paused ? '<p class="dm-notice">该区域已暂停 Cloudflare 代理，请核对实际路由。</p>' : ''}
    <div class="dm-columns">
      <section class="stack dm-dns">
        <h3>Cloudflare 记录</h3>
        <div data-records>${records(data)}</div>
        ${active ? '<div class="dm-edit"></div>' : ''}
      </section>
      <section class="stack dm-certificates">
        <div class="between"><h3>证书</h3><a href="#/certs">证书库 ${icon('next')}</a></div>
        <div data-matched>${certificateList(data,ctx)}</div>
        ${active ? `<p class="muted">可单独申请单域名或通配符证书，无需开放 80 端口，也无需先添加 A 或 AAAA 记录。</p>
          <div><button data-issue>${icon('certs')} 申请证书 · DNS-01</button></div>` : ''}
        <div class="dm-next stack">
          <a href="#/settings">主控 HTTPS ${icon('next')}</a>
          <a href="#/inbounds">节点证书与部署 ${icon('next')}</a>
          <a href="#/subs">我的订阅 ${icon('next')}</a>
          <small>如需在其他设备使用订阅，请先确认目标域名已提供可访问的 HTTPS 服务。</small>
        </div>
      </section>
    </div>`
  target.querySelector('[data-bind]').onclick = () => {
    bindings.dispatchEvent(new CustomEvent('pick-domain',{detail:{domain:data.name}}))
  }
  if (!active) return
  const selected = bindingTarget(bindings)
  const forPanel = selected?.role==='panel' && normal(selected.domain)===entry.name
  dnsEditor(target.querySelector('.dm-edit'), entry, ctx, serverID, data.records || [], forPanel)
  target.querySelector('[data-issue]').onclick = () => issueCertificate(data,ctx,async () => {
    try {
      const response = await ctx.api('/api/certs')
      ctx.certs = response.data || []
      ctx.tlsCertName = response.tls_cert_name || ''
      if (!target.isConnected) return
      target.querySelector('[data-matched]').innerHTML = certificateList(data,ctx)
      bindings.dispatchEvent(new CustomEvent('certificates-changed'))
      ctx.toast('证书已存入证书库。请在上方选择证书并保存，或前往节点管理部署。')
    } catch {
      ctx.toast('证书已签发，证书库读取失败，请刷新')
    }
  })
}

function queryForm(section, zones, ctx, bindings) {
  const readyZones = zones.slice().sort((a,b) => Number(b.status==='active')-Number(a.status==='active') || a.name.localeCompare(b.name))
  section.innerHTML = `<form class="dm-query">
    <label>托管区域<select name="zone" required>
      ${readyZones.map(z => `<option value="${esc(z.id)}">${esc(z.name)}${z.status==='active'?'':' · '+esc(z.status)}</option>`).join('')}
    </select></label>
    <label>主机名<input name="prefix" type="text" required placeholder="例如 panel，根域名填 @" autocomplete="off" spellcheck="false" autocapitalize="none"></label>
    <button type="submit" class="pri">${icon('search')} 查询记录</button>
  </form>
  <p class="muted" data-hint></p>
  <div class="stack" data-result hidden></div>`
  const form = section.querySelector('form')
  const {zone,prefix} = form.elements
  const submit = form.querySelector('button')
  const label = submit.innerHTML
  const hint = section.querySelector('[data-hint]')
  const results = section.querySelector('[data-result]')
  const currentZone = () => zones.find(z => z.id === zone.value)
  let serverID = 0
  function update() {
    results.replaceChildren()
    results.hidden = true
    submit.disabled = false
    submit.innerHTML = label
    hint.hidden = false
    hint.className = 'muted'
    serverID = 0
    try {
      hint.textContent = prefix.value.trim() ? '将查询 '+fullName(currentZone().name,prefix.value)+'，可在结果中设置解析或申请证书。' : '填入主机名并查询，再设置解析或申请证书。'
    } catch (e) {
      hint.className = 'error'
      hint.textContent = e.message
    }
  }
  function extractHost() {
    if (/^https?:\/\//i.test(prefix.value.trim())) {
      try {
        const pasted = new URL(prefix.value.trim())
        if (pasted.hostname && !pasted.username && !pasted.password) {
          prefix.value = pasted.hostname
          return true
        }
      } catch {}
    }
  }
  prefix.oninput = event => {
    if (event.inputType==='insertFromPaste') extractHost()
    update()
  }
  prefix.onchange = () => { if (extractHost()) update() }
  zone.onchange = update
  update()
  form.onsubmit = async e => {
    e.preventDefault()
    if (submit.disabled) return
    extractHost()
    updateHint('读取记录中…')
    const current = document.createElement('div')
    current.className = 'stack'
    results.replaceChildren(current)
    results.hidden = true
    try {
      const name = fullName(currentZone().name,prefix.value)
      submit.disabled = true
      submit.textContent = '正在查询…'
      const data = await ctx.api('/api/cf/dns/preview',post({zone_id:zone.value,name,type:'A'}))
      if (!current.isConnected) return
      showDetails(current, data, ctx, bindings, serverID)
      hint.hidden = true
      results.hidden = false
    } catch (error) {
      if (current.isConnected) updateHint(error.message,'error')
    } finally {
      if (current.isConnected) {
        submit.disabled = false
        submit.innerHTML = label
      }
    }
  }
  function updateHint(text,style='muted') {
    hint.className = style
    hint.textContent = text
    hint.hidden = false
  }
  return (detail, run=true) => {
    const domain = normal(detail.domain)
    const found = zones.filter(z => z.name === domain || domain.endsWith('.'+z.name)).sort((a,b) => b.name.length-a.name.length)[0]
    if (!found) {
      if (!run) return
      update()
      return updateHint('令牌无权访问 '+domain+' 所属区域，请检查托管状态和令牌范围。','error')
    }
    zone.value = found.id
    const sub = domain.slice(0,-found.name.length-1)
    prefix.value = domain === found.name ? '@' : sub.includes('.') ? domain : sub
    update()
    serverID = Number(detail.serverID)
    if (run) form.requestSubmit()
  }
}

async function cloudPanel(root, bindings, ctx, tunnel) {
  let pick, pending, loading, disconnected
  bindings.addEventListener('pick-dns', event => {
    root.scrollIntoView({block:'start'})
    if (pick) pick(event.detail)
    else {
      pending = event.detail
      if (!loading && disconnected) root.querySelector('[data-token]')?.focus()
    }
  })
  async function load(saved) {
    pick = null
    loading = true
    let data = saved, error
    root.innerHTML = `<div class="row">${cloud}<p class="muted" role="status">读取 Cloudflare 区域中…</p></div>`
    try { data ||= await ctx.api('/api/cf/zones') }
    catch (e) { error = e.message }
    loading = false
    if (!root.isConnected) return
    const configured = data?.configured, safe = canConfigureCF()
    disconnected = !configured && !error
    const zones = data?.zones || []
    const status = error ? '连接异常' : configured ? '已连接' : '未连接'
    const desc = error ? '区域读取失败，请重新读取或检查令牌权限。' :
      configured ? `可访问 ${zones.length} 个区域${data.verified_at ? ' · 令牌上次验证 '+shortDate(data.verified_at) : ''}` :
        '请连接 Cloudflare，再查询域名、设置解析和申请证书。'
    root.innerHTML = `<div class="between">
      <div class="dm-identity">${cloud}<div>
        <div class="row"><h2>Cloudflare</h2>${badge(status,configured)}</div>
        <p class="muted">${esc(desc)}</p>
      </div></div>
      <div class="row">
        ${configured || error ? `<button data-refresh>${icon('refresh')} 重新读取</button>` : ''}
        ${safe?`<button data-token class="${configured?'':'pri'}">${configured || error ? '更换令牌' : '连接 Cloudflare'}</button>
        ${configured || error ? '<button class="del" data-unbind>解绑</button>' : ''}`:''}
      </div>
    </div>
    ${safe?'':httpsGuide()}
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    ${configured && !zones.length ? '<p class="dm-notice">未读取到区域，请检查区域读取权限和令牌的资源范围。</p>' : ''}
    ${safe && zones.length ? '<section class="dm-main stack"></section>' : ''}`
    const openToken = root.querySelector('[data-token]')
    const options = {...ctx,refresh:load}
    if (openToken) openToken.onclick = () => tokenDialog(configured || error,options)
    if (configured || error) {
      root.querySelector('[data-refresh]').onclick = () => load()
      if (openToken) root.querySelector('[data-unbind]').onclick = () => disconnect(options)
    }
    if (safe && zones.length) {
      pick = queryForm(root.querySelector('.dm-main'),zones,ctx,bindings)
      const current = bindingTarget(bindings)
      if (pending && current?.domain===pending.domain) pick(current)
      else if (current) pick(current,false)
      pending = null
    }
    await tunnel(zones, () => openToken?.click())
  }
  await load()
}

export async function renderDomains(host,ctx) {
  host.innerHTML = `<div class="stack">
    <section class="card stack dm-panel dm-tunnel" data-tunnel>
      <div class="between"><h2>Cloudflare Tunnel</h2><span role="status" class="muted">正在读取区域…</span></div>
    </section>
    <div data-bindings></div>
    <section class="card stack dm-panel" data-cloudflare></section>
  </div>`
  const bindings = host.querySelector('[data-bindings]')
  renderBindings(bindings,ctx)
  const tunnel = tunnelPanel(host.querySelector('[data-tunnel]'),bindings,ctx,fullName)
  await cloudPanel(host.querySelector('[data-cloudflare]'),bindings,ctx,tunnel)
}
