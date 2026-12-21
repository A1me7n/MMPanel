import { api, esc, icon, modal, toast } from './ui.js'
import { size } from './charts.js'
import {
  profiles, portProtocol, conflict, proposedPort, suggestedCert, core, protocols,
  transportsFor, modesFor, transportName, securityName, maxPort,
} from './node-profiles.js'
import { batchWizard } from './node-batch.js'
import { checkDeployment, preflightSummary, versionList, bindVersionRestore, pendingTask, bindTask } from './deployment-review.js'
import { importAction, importEditor, importedGroup } from './node-import.js'
import { sourceAction, sourceEditor } from './sources.js'

const statuses = new Map([
  ['unverified', '待核对'], ['pending', '待部署'], ['synced', '已同步'],
  ['failed', '部署失败'], ['deploying', '部署中'], ['unconfirmed','结果待核对'],
])
const changes = new Map([['added', '新增'], ['changed', '修改'], ['removed', '移除']])
const protocolName = p => protocols.get(p) || p
const date = at => at ? new Date(at * 1000).toLocaleString('zh-CN', { hour12: false }) : '暂无记录'
const chip = (label, tone = '') => `<span class="tag nd-chip ${tone}">${esc(label)}</span>`
const options = list => [...list].map(([key, name]) => `<option value="${esc(key)}">${esc(name)}</option>`).join('')

export function deploymentBadge(deployment) {
  const state = deployment?.status
  return chip(statuses.get(state) || '待核对', statuses.has(state) ? state : 'unverified')
}

function historyList(deployment) {
  const records = deployment.history || []
  if (!records.length) return ''
  return `<details class="nd-history">
    <summary>最近部署记录 · ${records.length}</summary>
    ${records.map(r => `<div class="nd-record">
      ${r.ok ? chip('成功', 'synced') : chip('失败', 'failed')}
      <code>${esc(r.version)}</code><small>${date(r.at)}</small>
      ${r.task_id ? `<span>任务 · <code>${esc(r.task_id)}</code></span>` : ''}
      ${r.error ? `<span class="warn">${esc(r.error)}</span>` : ''}
    </div>`).join('')}
  </details>`
}

function nodeRow(item, server, change, applied) {
  const { name, enabled, protocol, port, transport, security, up, down } = item
  const badge = changes.has(change) ? chip(changes.get(change), change) : ''
  return `<li class="nd-node" data-node="${item.id}">
    <div class="nd-id"><strong>${esc(name)}</strong>${badge}</div>
    <div class="nd-protocol">
      <b>${esc(protocolName(protocol))}</b>
      <small>${esc(core(protocol))} · ${esc(transportName(protocol, transport))}${security === 'none' ? '' : ' / ' + esc(security.toUpperCase())}</small>
    </div>
    <code class="nd-port">${port}</code>
    <div class="nd-flow">
      <span title="累计上传">${icon('up')}${size(up)}</span>
      <span title="累计下载">${icon('down')}${size(down)}</span>
    </div>
    <div class="nd-state">
      <button role="switch" aria-label="${esc(name)} 草稿启用状态" aria-checked="${enabled}" data-op="switch"
        ${server.monitor_only && !enabled ? 'disabled' : ''}><i></i>${enabled ? '启用' : '停用'}</button>
    </div>
    <div class="nd-actions">
      ${!server.monitor_only && enabled && applied && !change ? `<button data-check-node="${item.id}" data-server-id="${server.id}">体检</button>` : ''}
      ${server.monitor_only ? '' : '<button data-op="edit">编辑</button>'}
      <button class="del" data-op="remove">删除</button>
    </div>
  </li>`
}

function groupCard(server, all, visible, deployment) {
  const { monitor_only: readOnly, online, id, name, group, address } = server
  const { status, error, applied_at, changes: diff } = deployment
  const kinds = new Map((diff || []).map(change => [change.id, change.kind]))
  const revoked = (diff || []).filter(c => c.kind === 'removed')
  const total = all.reduce((sum, n) => sum + n.up + n.down, 0)
  const showReview = !readOnly && (all.length || deployment.task || deployment.applied_version || diff?.length || error)
  const reviewLabel = status === 'unconfirmed' ? '核对任务' : !online || status === 'deploying' ? '查看配置' : status === 'failed' ? '重试部署' : '复核部署'
  const selected = all.length === visible.length ? '' : '，匹配 ' + visible.length + ' 个'
  return `<article class="nd-group" data-vps="${id}">
    <header class="between">
      <div class="node-head">
        <span class="badge ${online ? 'teal' : ''}">${icon('servers')}</span>
        <div>
          <div class="row"><a href="#/monitor/${id}" class="node-name">${esc(name)}</a>
            <span class="nd-online ${online ? 'is-on' : ''}"><i class="dot"></i>${online ? '在线' : '离线'}</span>
            ${readOnly ? chip('仅监控') : showReview ? deploymentBadge(deployment) : ''}
          </div>
          <p class="muted">${esc([group, server.node_domain || address].filter(Boolean).join(' · ') || '未填写地址')}</p>
        </div>
      </div>
      <div class="nd-group-actions">
        ${!readOnly ? `<button data-check-vps="${id}">${icon('monitor')}一键体检</button>` : ''}
        ${!readOnly ? `<button data-op="add">${icon('plus')}添加节点</button>` : ''}
        ${showReview ? `<button data-op="review" class="${online && ['pending','failed'].includes(status) ? 'pri' : ''}">${reviewLabel}${icon('next')}</button>` : ''}
      </div>
    </header>
    ${error ? `<p class="nd-notice nd-error">上次部署失败 · ${esc(error)}</p>` : ''}
    ${deployment.task ? `<p class="nd-notice">任务 ${esc(deployment.task.id)} · ${date(deployment.task.started_at)} 下发，等待有效回执</p>` : ''}
    ${deployment.warning ? `<p class="nd-notice">${esc(deployment.warning)}</p>` : ''}
    ${revoked.length ? `<p class="nd-notice">待从远端撤销 · ${revoked.map(c => esc(c.name)).join('、')}${!online ? '。请在恢复连接后完成部署。' : ''}</p>` : ''}
    ${visible.length ? `
      <div class="nd-columns"><span>节点名称</span><span>协议 / 传输</span><span>端口</span><span>累计流量</span><span>草稿状态</span><span>操作</span></div>
      <ul>${visible.map(n => nodeRow(n, server, kinds.get(n.id), deployment.applied_version)).join('')}</ul>`
      : `<p class="nd-none muted">${readOnly ? '当前 Agent 仅提供监控。管理节点需接入完整管理 Agent。' : '此服务器还没有节点。'}</p>`}
    <footer class="between">
      <span>${all.length} 个节点${selected} · 累计 ${size(total)}</span>
      ${readOnly ? '' : `<span>上次成功部署 · ${date(applied_at)}</span>`}
    </footer>
    ${historyList(deployment)}
  </article>`
}

export function renderNodes(host, ctx) {
  const { servers, inbounds, deployments, imports = [], sources = [], id, refresh } = ctx
  const byId = new Map(servers.map(s => [s.id, s]))
  const plans = new Map(deployments.map(d => [d.server_id, d]))
  const groups = new Map(servers.map(s => [s.id, []]))
  for (const item of inbounds) groups.get(item.server_id)?.push(item)
  const page = document.createElement('section')
  host.replaceChildren(page)
  page.className = 'nd-library stack'
  if (!servers.length && !imports.length && !sources.length) {
    page.innerHTML = `<div class="card empty"><span class="badge teal">${icon('servers')}</span>
      <h2>添加第一个节点</h2><p>已有分享链接可直接导入。如需创建和部署节点，请接入完整管理 Agent。</p>
      <div class="row"><button class="pri" data-op="import">${icon('subs')}导入链接</button>
        <button data-source-op="add">${icon('down')}导入订阅源</button></div>
      <a href="#/servers">前往服务器管理 ${icon('next')}</a></div>`
    page.querySelector('[data-op=import]').onclick = () => importEditor(refresh)
    page.querySelector('[data-source-op=add]').onclick = () => sourceEditor(refresh)
    return
  }
  const nodes = [...inbounds,...imports]
  const active = n => n.enabled && (!n.source_id || n.source_enabled)
  const enabled = nodes.filter(active).length
  const externalGroups = new Map([[0,[]],...sources.map(s=>[s.id,[]])])
  for (const n of imports) externalGroups.get(n.source_id || 0)?.push(n)
  const manageable = servers.filter(s => !s.monitor_only)
  const needsReview = s => {
    const state = plans.get(s.id)?.status
    return !s.monitor_only && (['pending','failed','unconfirmed'].includes(state) || state === 'unverified' && groups.get(s.id).length > 0)
  }
  const pending = manageable.filter(needsReview).length
  const filters = [['', '全部节点', nodes.length], ['enabled', '启用', enabled],
    ['disabled', '停用', nodes.length - enabled], ['todo', '待处理', pending + ' 台']]
  page.innerHTML = `
    <div class="between nd-top">
      <div class="nd-tabs" role="group" aria-label="节点筛选">
        ${filters.map(([key, label, n]) => `<button data-tab="${key}" aria-pressed="${!key}">${label} <b>${n}</b></button>`).join('')}
      </div>
      <div class="row nd-create">
        <a href="#/quality">线路质量</a>
        <button data-op="import">${icon('subs')}导入链接</button>
        <button data-source-op="add">${icon('down')}导入订阅源</button>
        ${manageable.length ? `
        <button data-op="batch">${icon('grid')}批量创建</button>
        <button class="pri" data-op="add">${icon('plus')}添加节点</button>` : '<a href="#/servers">接入完整管理 Agent</a>'}
      </div>
    </div>
    <div class="nd-filters">
      <label class="search">${icon('search')}<input type="search" placeholder="搜索节点、服务器、IP 或端口" aria-label="搜索节点"></label>
      <select aria-label="选择服务器" data-server><option value="">全部来源</option>${imports.length ? '<option value="external">外部节点</option>' : ''}
        ${options(sources.map(s => ['src-'+s.id, '订阅源 · '+s.name]))}${options(servers.map(s => [s.id, s.name]))}</select>
      <select aria-label="筛选协议" data-protocol><option value="">全部协议</option>
        ${options([...new Set(nodes.map(n => n.protocol))].map(p => [p, protocolName(p)]))}</select>
      <span role="status" class="muted"></span>
    </div>
    <div data-groups class="stack"></div>`
  const filter = page.querySelector('[data-server]')
  const protocol = page.querySelector('[data-protocol]')
  const search = page.querySelector('input')
  const results = page.querySelector('[data-groups]')
  let tab = ''
  if (byId.has(id)) filter.value = id
  function paint() {
    const q = search.value.trim().toLowerCase()
    const cards = []
    let count = 0
    for (const server of servers) {
      if (filter.value && server.id !== Number(filter.value)) continue
      const plan = plans.get(server.id) || {}
      if (tab === 'todo' && !needsReview(server)) continue
      const all = groups.get(server.id)
      const match = [server.name, server.address, server.node_domain, server.group].join(' ').toLowerCase().includes(q)
      const visible = all.filter(item => {
        if (protocol.value && item.protocol !== protocol.value) return false
        if (tab === 'enabled' && !item.enabled || tab === 'disabled' && item.enabled) return false
        return match || [item.name, item.port, protocolName(item.protocol)].join(' ').toLowerCase().includes(q)
      })
      if (!visible.length && (all.length || !match || protocol.value || tab === 'enabled' || tab === 'disabled')) continue
      count += visible.length
      cards.push(groupCard(server, all, visible, plan))
    }
    const serverCount=cards.length
    if (tab !== 'todo' && !Number(filter.value)) {
      const external=[]
      for (const source of [null,...sources]) {
        if (filter.value.startsWith('src-') && filter.value!=='src-'+source?.id) continue
        const all = externalGroups.get(source?.id || 0)
        const visible = all.filter(n => {
          if (protocol.value && n.protocol!==protocol.value) return false
          if (tab==='enabled' && !active(n) || tab==='disabled' && active(n)) return false
          return ['外部节点',source?.name,source?.host,n.name,n.address,n.port,protocolName(n.protocol),n.transport,n.security].join(' ').toLowerCase().includes(q)
        })
        if (visible.length || (source && !all.length && !q && !protocol.value && !tab))
          external.push(importedGroup(all,visible,source,q || protocol.value || tab || filter.value.startsWith('src-')))
        count+=visible.length
      }
      cards.unshift(...external)
    }
    page.querySelector('[role=status]').textContent = `${serverCount} 台服务器 · ${count} 个节点`
    results.innerHTML = cards.join('') || '<div class="empty card">没有符合条件的节点<button data-op="clear">清除筛选</button></div>'
    page.querySelectorAll('[data-tab]').forEach(b => b.setAttribute('aria-pressed', b.dataset.tab === tab))
  }
  search.oninput = protocol.onchange = paint
  filter.onchange = () => {
    history.replaceState(history.state, '', '#/inbounds' + (Number(filter.value) ? '/' + filter.value : ''))
    paint()
  }
  page.onclick = event => {
    const button = event.target.closest('button')
    if (!button) return
    if (button.hasAttribute('data-tab')) {
      tab = button.dataset.tab
      return paint()
    }
    const op = button.dataset.op
    if (button.dataset.sourceOp) return sourceAction(button,sources,refresh)
    if (op === 'import') return importEditor(refresh)
    const external = button.closest('[data-import]')
    if (external) return importAction(op,imports.find(n=>n.id===Number(external.dataset.import)),refresh)
    if (op === 'clear') {
      search.value = filter.value = protocol.value = tab = ''
      return filter.onchange()
    }
    const server = byId.get(Number(button.closest('[data-vps]')?.dataset.vps || filter.value))
    const item = inbounds.find(n => n.id === Number(button.closest('[data-node]')?.dataset.node))
    if (op === 'batch') return batchWizard(ctx, server)
    if (op === 'add') return nodeEditor(ctx, server?.monitor_only ? null : server)
    if (op === 'review') return reviewDeployment(server, refresh)
    if (op === 'edit') return nodeEditor(ctx, server, item)
    if (op === 'switch' && !item.enabled && conflict(inbounds, server.id, item.protocol, item.port, item.id)) {
      return toast('同一 VPS 已有节点占用该端口，请先编辑端口或停用冲突节点')
    }
    if (op === 'switch' || op === 'remove') return changeState(server, item, op, refresh)
  }
  paint()
}

function changeState(server, item, op, refresh) {
  const remove = op === 'remove'
  const label = remove ? '删除' : item.enabled ? '停用' : '启用'
  const box = modal(label + '节点', `<div class="stack">
    <p>确定${label}「${esc(server.name)}」中的「${esc(item.name)}」？</p>
    ${remove || item.enabled
      ? `<p class="nd-notice">${remove ? '删除后无法恢复。' : ''}节点将从订阅中移除。已发出的凭据仍可能有效，请在服务器上部署并核对撤销结果。</p>`
      : '<p class="muted">启用后请复核部署。仅发布已部署节点的订阅会等待部署成功。</p>'}
    <div class="row end"><button data-cancel>取消</button>
      <button data-save class="${remove || item.enabled ? 'del' : 'pri'}">确认${label}</button></div></div>`)
  box.querySelector('[data-cancel]').onclick = () => box.close()
  box.querySelector('[data-save]').onclick = async event => {
    const btn = event.currentTarget
    btn.disabled = true
    try {
      await api('/api/inbounds/' + item.id, remove ? { method:'DELETE' } : { method:'PUT', body:{ enabled:!item.enabled } })
      if (btn.isConnected) box.close()
      toast('已' + label + '，请复核服务器并部署')
      await refresh()
    } finally {
      btn.disabled = false
    }
  }
}

function nodeEditor({ servers, inbounds, certs, refresh }, current, item = {}) {
  const editing = !!item.id
  const params = JSON.parse(item.params || '{}') || {}
  const targets = servers.filter(s => !s.monitor_only)
  let server = current || targets.find(s => s.online) || targets[0]
  if (!server || server.monitor_only) return toast('请先接入完整管理 Agent')
  let step = editing ? 1 : 0
  let preset = editing ? null : profiles[0]
  let portEdited = editing, certEdited = editing
  const certificates = certs.map(c => [c.name, c.name + (c.domain && c.domain !== c.name ? ' · ' + c.domain : '')])
  if (params.cert_name && !certs.some(c => c.name === params.cert_name)) {
    certificates.push([params.cert_name, params.cert_name + '（已缺失）'])
  }
  const box = modal(editing ? '编辑节点' : '添加节点', `
    <form class="nd-wizard stack">
      <div class="nd-steps">${['选择 VPS','配置节点','核对草稿'].map((name,i) =>
        `<span><b>${i + 1}</b>${name}</span>`).join('')}</div>
      <section data-step="0" class="stack">
        <button type="button" data-import-link>${icon('subs')}已有分享链接？导入外部节点 ${icon('next')}</button>
        <button type="button" data-import-source>${icon('down')}已有订阅地址？导入订阅源 ${icon('next')}</button>
        <h3>部署到哪台服务器？</h3>
        <div class="nd-targets">${targets.map(s => `<label>
          <input type="radio" name="server" value="${s.id}" ${s.id === server.id ? 'checked' : ''}>
          <span><strong>${esc(s.name)}</strong><small>${esc(s.node_domain || s.address || '未填写地址')}</small></span>
          <span class="nd-online ${s.online ? 'is-on' : ''}"><i class="dot"></i>${s.online ? '在线' : '离线'}</span>
        </label>`).join('')}</div>
        <p class="muted">仅显示可管理的服务器。离线时可先保存草稿，重新连接后再部署。</p>
      </section>
      <section data-step="1" class="stack" hidden>
        ${editing ? '' : `<div class="nd-presets">
          <div class="between"><h3>推荐方案</h3><button type="button" class="plain" data-profile="custom">自定义</button></div>
          <div class="nd-options" role="group" aria-label="推荐节点方案">${profiles.map(p=>`<button type="button" data-profile="${p.id}">
            <span>${icon(p.icon)} ${p.title}</span><small>${p.caption}</small>
          </button>`).join('')}</div>
          <p data-guide aria-live="polite"></p>
        </div>`}
        <div class="grid2">
          <label>节点名称<input name="name" placeholder="留空按协议和端口命名" value="${esc(item.name)}" ${editing ? 'required' : ''}></label>
          <label><span>端口 <small data-network></small></span><input type="number" name="port" min="1" max="65535" required placeholder="1 – 65535" value="${item.port || ''}"></label>
          <label>协议<select name="protocol" ${editing ? 'disabled' : ''}>${options(protocols)}</select></label>
          <label>传输方式<select name="transport"></select></label>
          <label>安全层<select name="security"></select></label>
          ${editing ? `<label>草稿状态<select name="enabled">
            <option value="true">启用</option><option value="false" ${item.enabled ? '' : 'selected'}>停用</option>
          </select></label>` : ''}
          <label data-tls>证书<select name="cert_name"><option value="">服务器默认路径</option>${options(certificates)}</select></label>
          <label data-tls>SNI<input name="sni" placeholder="可选，填写证书对应域名" value="${esc(params.sni)}"></label>
          <label data-path>请求路径<input name="path" placeholder="使用默认路径" value="${esc(params.path)}"></label>
          <label data-path>Host<input name="host" placeholder="可选" value="${esc(params.host)}"></label>
        </div>
        ${editing ? '<p class="muted">更换服务器、协议、传输方式或安全层时，请新建节点。已有凭据将保留。</p>' : ''}
        <p class="nd-notice" data-warning hidden></p>
        ${editing ? '' : '<p class="nd-port-note muted">建议端口仅避开面板内已启用的同类节点。请核对机器实际占用及防火墙，保存或部署不会自动开放端口。</p>'}
      </section>
      <div class="nd-snapshot" data-preview hidden></div>
      <section data-step="2" class="stack" hidden>
        <div data-summary></div>
        <p class="nd-notice" data-network-summary></p>
        <p class="muted">保存只更新主控草稿。部署前可复核该服务器的全部变更和最终配置。</p>
      </section>
      <div class="between nd-bottom">
        <button type="button" data-back></button>
        <button type="submit" class="pri"></button>
      </div>
    </form>`)
  const form = box.querySelector('form')
  form.querySelector('[data-import-link]').onclick = () => importEditor(refresh)
  form.querySelector('[data-import-source]').onclick = () => sourceEditor(refresh)
  const fields = form.elements
  const get = selector => form.querySelector(selector)
  const { protocol, transport, security, cert_name: cert, port } = fields
  const preview = get('[data-preview]')
  const next = get('[type=submit]')
  const back = get('[data-back]')
  const error = box.querySelector('.error')
  if (editing) {
    if (!protocols.has(item.protocol)) protocol.add(new Option(item.protocol, item.protocol))
    protocol.value = item.protocol
    cert.value = params.cert_name || ''
  }
  function configure() {
    const p = protocol.value
    const modes = editing ? [item.security] : modesFor(p)
    const transports = editing ? [item.transport] : transportsFor(p)
    transport.innerHTML = options(transports.map(t => [t, transportName(p, t)]))
    security.innerHTML = options(modes.map(s => [s, securityName(s)]))
    transport.disabled = transports.length === 1
    security.disabled = modes.length === 1
  }
  function selectProfile(p) {
    preset = p
    if (p) {
      protocol.value = p.protocol
      configure()
      transport.value = p.transport
      security.value = p.security
      if (!portEdited) port.value = proposedPort(p, inbounds, server.id)
      if (!certEdited) cert.value = p.security === 'tls' ? suggestedCert(certs, server.node_domain || server.address || '') : ''
    }
    update()
  }
  if (!editing) {
    for (const b of form.querySelectorAll('[data-profile]')) b.onclick = () => {
      selectProfile(profiles.find(p => p.id === b.dataset.profile))
    }
  }
  const nodeName = () => fields.name.value.trim() || protocol.value + '-' + port.value
  const tls = () => security.value === 'tls' && protocol.value !== 'shadowtls'
  const path = () => ['ws', 'xhttp'].includes(transport.value)
  const enabled = () => !editing || fields.enabled.value === 'true'
  function update() {
    server = targets.find(s => s.id === Number(fields.server.value))
    for (const label of form.querySelectorAll('[data-tls]')) label.hidden = !tls()
    for (const label of form.querySelectorAll('[data-path]')) label.hidden = !path()
    const network = portProtocol(protocol.value)
    get('[data-network]').textContent = network
    port.max = maxPort(protocol.value)
    const duplicate = conflict(inbounds, server.id, protocol.value, port.value, item.id)
    const notice = get('[data-warning]')
    if (!editing) {
      for (const b of form.querySelectorAll('[data-profile]')) b.setAttribute('aria-pressed', b.dataset.profile === (preset?.id || 'custom'))
      get('[data-guide]').textContent = preset?.detail || '自行选择协议、传输和安全层。请核对客户端是否支持所选组合，密钥由主控生成。'
    }
    const notes = []
    if (protocol.value==='shadowtls') notes.push('下一端口留给本机 Snell 后端，无需对外开放。')
    if (duplicate && enabled()) notes.push(`此 VPS 的 ${network} 端口与其他节点冲突，请换一个端口或先停用原节点。`)
    if (!server.node_domain && !server.address) notes.push('此 VPS 未填写客户端可达的地址，无法发布到订阅。')
    if (tls() && !cert.value) notes.push('请选匹配的证书，或确认节点默认路径已有可用证书和私钥。')
    if (tls() && cert.value && !certs.some(c => c.name===cert.value && c.not_after*1000>Date.now())) notes.push('所选证书缺失、已过期或无法确定有效期，请在部署前检查。')
    if (preset?.id==='ws' && port.value && ![443,2053,2083,2087,2096,8443].includes(Number(port.value))) notes.push('普通 Cloudflare 代理不支持此 HTTPS 访问端口，直连时可使用。')
    notice.textContent = notes.join(' ')
    notice.hidden = !notice.textContent
    const address = server.node_domain || server.address || '未填写地址'
    fields.sni.placeholder = '默认使用 '+address
    const endpoint = address.includes(':') && !address.startsWith('[') ? '[' + address + ']' : address
    preview.innerHTML = `<div class="between">
        <span class="muted">节点预览 · ${esc(server.name)}</span>
        ${enabled() ? chip('启用', 'synced') : chip('停用')}
      </div>
      <strong>${esc(fields.name.value.trim() || (port.value ? nodeName() : '未命名节点'))}</strong>
      <div class="row"><code>${esc(endpoint)}:${esc(port.value || '—')}</code>
        <span>${esc(protocolName(protocol.value))} · ${esc(transport.selectedOptions[0].text)} · ${esc(security.selectedOptions[0].text)}</span>
      </div>`
  }
  function values() {
    const body = { name:nodeName(), port:Number(port.value) }
    if (editing) body.enabled = enabled()
    else Object.assign(body, { server_id:server.id, protocol:protocol.value, transport:transport.value, security:security.value })
    // PUT replaces the entire object. Preserve credentials and all fields the editor does not own.
    const keys = [...(tls() ? ['cert_name', 'sni'] : []), ...(path() ? ['path', 'host'] : [])]
    for (const key of keys) {
      const value = fields[key].value.trim()
      if (value === (params[key] || '')) continue
      body.params ??= { ...params }
      if (value) body.params[key] = value
      else delete body.params[key]
    }
    return body
  }
  function summary() {
    const body = values()
    const rows = [
      ...(!editing ? [['方案', '', preset?.title || '自定义']] : []),
      ['节点名称', item.name, body.name], ['端口', item.port, body.port],
      ['状态', item.enabled ? '启用' : '停用', enabled() ? '启用' : '停用'],
    ]
    if (tls()) rows.push(['证书', params.cert_name, cert.value], ['SNI', params.sni, fields.sni.value.trim()])
    if (path()) rows.push(['请求路径', params.path, fields.path.value.trim()], ['Host', params.host, fields.host.value.trim()])
    const net = portProtocol(protocol.value)
    get('[data-network-summary]').textContent = enabled()
      ? `部署前核对 ${net} ${body.port} 的入站规则、云安全组和端口映射。部署后在 VPS 详情中点击一键体检，再用客户端验证。${net.includes('UDP')?'TCP 测延迟无法验证 UDP。':''}`
      : '停用草稿不会自动清理防火墙规则。'
    get('[data-summary]').innerHTML = rows.map(([label, old, value]) =>
      `<div class="nd-compare"><small>${label}</small><div>
        ${editing && (old ?? '') !== value ? `<s>${esc(old || '默认')}</s>${icon('next')}` : ''}
        <b>${esc(value || '默认')}</b></div></div>`).join('')
      + (!enabled() ? '<p class="nd-notice">停用后会从订阅移除，请部署并核对远端凭据已撤销。</p>' : '')
  }
  function showStep(index) {
    step = index
    form.noValidate = step !== 1
    error.textContent = ''
    for (const part of form.querySelectorAll('[data-step]')) {
      part.hidden = Number(part.dataset.step) !== step
    }
    form.querySelectorAll('.nd-steps span').forEach((element, i) => {
      element.classList.toggle('passed', i < step)
      element.classList.toggle('current', i === step)
    })
    preview.hidden = !step
    back.textContent = step === 0 || (editing && step === 1) ? '取消' : '上一步'
    next.textContent = ['下一步', '核对草稿', '保存草稿'][step]
    if (step === 2) summary()
    if (step === 1 && editing) fields.name.focus()
    box.scrollTop = 0
  }
  if (editing) { configure(); update() }
  else selectProfile(preset)
  showStep(step)
  form.oninput = event => {
    error.textContent = ''
    if (event.target === port) portEdited = !!port.value
    if (event.target === cert) certEdited = true
    if (!editing && event.target.name === 'server') {
      server = targets.find(s => s.id === Number(fields.server.value))
      certEdited = false
      if (preset) return selectProfile(preset)
    }
    if (!editing && [protocol, transport, security].includes(event.target)) preset = null
    if (event.target === protocol) configure()
    update()
  }
  back.onclick = () => step === 0 || (editing && step === 1) ? box.close() : showStep(step - 1)
  form.onsubmit = async event => {
    event.preventDefault()
    if (next.disabled) return
    if (step === 1 && editing && !fields.name.value.trim()) {
      error.textContent = '请填写节点名称'
      return
    }
    if (step === 1 && enabled() && conflict(inbounds,server.id,protocol.value,port.value,item.id)) {
      port.focus()
      return
    }
    if (step < 2) return showStep(step + 1)
    back.disabled = next.disabled = true
    try {
      await api('/api/inbounds' + (editing ? '/' + item.id : ''), { method:editing ? 'PUT' : 'POST', body:values() })
      if (form.isConnected) box.close()
      if (location.hash.startsWith('#/inbounds/')) history.replaceState(history.state, '', '#/inbounds/' + server.id)
      toast('已保存「' + server.name + '」的草稿，尚未部署')
      await refresh()
    } catch (e) {
      if (form.isConnected && box.open) error.textContent = e.message
      else toast(e.message)
    } finally {
      back.disabled = next.disabled = false
    }
  }
}

function versionSummary(plan) {
  const diff = plan.changes || []
  return `
    <div class="nd-versions">
      <div><small>上次成功部署 · ${plan.applied_count || 0} 个节点</small><code>${esc(plan.applied_version || '暂无记录')}</code></div>
      ${icon('next')}
      <div><small>当前草稿 · ${plan.enabled_count || 0} 个节点</small><code>${esc(plan.draft_version || '未知')}</code></div>
    </div>
    ${!plan.applied_version ? '<p class="nd-notice">尚无成功部署记录。请先确认远端已有配置可以被覆盖。</p>' : ''}
    ${plan.warning ? `<p class="nd-notice">${esc(plan.warning)}</p>` : ''}
    ${plan.error ? `<p class="nd-notice nd-error">上次部署失败 · ${esc(plan.error)}</p>` : ''}
    <div>
      <div class="between"><h3>节点变更</h3>${deploymentBadge(plan)}</div>
      ${diff.map(c => `<div class="nd-diff">${chip(changes.get(c.kind) || '变更', changes.has(c.kind) ? c.kind : '')}
        <div><b>${esc(c.name)}</b><p class="muted">${esc((c.details || []).join(' · '))}</p></div><small>#${esc(c.id)}</small></div>`).join('') ||
        `<p class="muted">${plan.status === 'synced' ? '与上次成功部署一致。' : '无单独的节点差异，请核对完整配置。'}</p>`}
    </div>`
}

export async function reviewDeployment(server, refresh) {
  if (server.monitor_only) return toast('该服务器仅用于监控，无法部署节点')
  const base = '/api/servers/' + server.id
  const box = modal(server.name + ' · 部署复核', '<section class="nd-review stack">正在读取最新配置…</section>')
  const view = box.querySelector('.nd-review')
  const error = box.querySelector('.error')
  const current = () => box.open && view.isConnected
  const reload = () => reviewDeployment(server, refresh)
  let failed = false
  box.addEventListener('close', () => {
    if (!box.open && view.isConnected) {
      view.replaceChildren()
      if (failed) refresh()
    }
  }, { once:true })
  try {
    const [response, monitor] = await Promise.all([api(base + '/config'), api('/api/monitor')])
    if (!current()) return
    const target = monitor.data?.find(s => s.id === server.id)
    if (!target) throw Error('该服务器已不存在')
    const { ok, deployment: plan, ...config } = response
    if (!plan?.draft_version) throw Error('未获取到草稿版本，请刷新后重新复核')
    let blocked = target.monitor_only ? '仅监控模式不支持下发配置。'
      : plan.status === 'deploying' ? '服务器正在部署，请稍后刷新。'
      : plan.task ? '确认任务结果后才能继续部署。'
      : !target.online ? '服务器离线。恢复连接后请重新复核。'
      : plan.blocked ? '请修正配置后重新复核。' : ''
    let report
    if (!blocked) {
      view.textContent = '正在只读检查 Agent、组件、证书和监听端口…'
      try {
        report = await checkDeployment(server.id, plan.draft_version)
        if (report.blocked) blocked = '请处理预检问题后重新复核。'
      } catch (e) { blocked = e.message }
      if (!current()) return
    }
    view.innerHTML = `
      ${versionSummary(plan)}
      ${plan.status !== 'deploying' ? pendingTask(plan.task) : ''}
      ${preflightSummary(report)}
      ${report?.checks.some(c => ['xray','sing-box'].includes(c.label) && c.state !== 'pass') ? `<a href="#/components/${server.id}">前往组件管理，检查或安装所需程序</a>` : ''}
      <details class="nd-config"><summary>查看最终配置（含敏感凭据）</summary><pre class="ops-log"></pre></details>
      ${historyList(plan)}
      ${!target.monitor_only ? versionList(plan, date) : ''}
      ${blocked ? `<p class="nd-notice">${esc(blocked)}</p>` : `
        <label class="nd-confirm"><input type="checkbox" data-confirm>
          <span>我已核对「${esc(target.name)}」的全部变更，允许覆盖配置并重启相关服务。</span>
        </label>`}
      <div class="row end nd-bottom">
        <button data-reload>${icon('refresh')}重新复核</button>
        ${blocked ? '' : `<button class="pri" data-deploy disabled>${plan.status === 'failed' ? '确认重试' : '确认部署'}</button>`}
      </div>`
    const details = view.querySelector('.nd-config')
    details.ontoggle = () => {
      details.querySelector('pre').textContent = details.open ? JSON.stringify(config, null, 2) : ''
    }
    const review = view.querySelector('[data-reload]')
    review.onclick = reload
    bindVersionRestore(view, base, plan, reload, refresh, error)
    bindTask(view, base, plan.task, reload, refresh)
    if (blocked) return
    const checkbox = view.querySelector('[data-confirm]')
    const deploy = view.querySelector('[data-deploy]')
    checkbox.onchange = () => { deploy.disabled = !checkbox.checked }
    deploy.onclick = async () => {
      if (!checkbox.checked || deploy.disabled) return
      checkbox.disabled = deploy.disabled = review.disabled = true
      for (const b of view.querySelectorAll('[data-version]')) b.disabled = true
      deploy.textContent = '正在部署…'
      try {
        const result = await api(base + '/deploy?version=' + encodeURIComponent(plan.draft_version), { method:'POST' })
        if (result.version !== plan.draft_version) throw Error('部署回执版本不符，请重新核对')
      } catch (e) {
        if (!current()) {
          toast(e.message)
          return refresh()
        }
        error.textContent = e.message
        failed = true
        review.disabled = false
        deploy.hidden = true
        checkbox.checked = false
        return
      }
      if (current()) box.close()
      toast(target.name + ' 已部署 · ' + plan.draft_version)
      await refresh()
    }
  } catch (e) {
    if (!current()) return
    view.innerHTML = '<button data-reload>重新读取</button>'
    view.querySelector('button').onclick = reload
    error.textContent = e.message
  }
}
