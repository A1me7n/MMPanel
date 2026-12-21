import { api, esc, icon, modal } from './ui.js'
import { checkDeployment, preflightSummary } from './deployment-review.js'
import {
  profiles, portProtocol, proposedPort, conflict, suggestedCert, protocols, core, maxPort,
  modesFor, transportsFor, transportName, securityName,
} from './node-profiles.js'

const address = server => server.node_domain || server.address || ''
const localCert = '@local'
const network = row => portProtocol(row.profile.protocol)
const limit = 16
const tls = p => p.security === 'tls' && p.protocol !== 'shadowtls'
const web = p => p.custom && ['ws', 'xhttp'].includes(p.transport)
const defaultName = (server, {profile:p, port}) => core(p.protocol) === 'Snell'
  ? `${server.id}-${p.protocol}-${port}`
  : `${server.name} · ${p.custom ? protocols.get(p.protocol) : p.title}-${port}`

function customProfile(p, i) {
  const { protocol, transport, security } = p
  return {
    ...p, custom:true, title:`自定义 ${i + 1}`,
    caption:`${protocols.get(protocol)} · ${transportName(protocol, transport)} · ${securityName(security)}`,
  }
}

function prepareRow(profile, server, certs, old) {
  // Preserve local overrides on Back, but propagate changed template fields.
  const prev = old?.profile
  const unchanged = key => prev && prev[key] === profile[key]
  const row = { profile, port: profile.custom && profile.port ? Number(profile.port) : null }
  if (unchanged('port') && unchanged('protocol') && old.port !== old.suggested) row.port = old.port
  if (old && old.name !== defaultName(server, old)) row.name = old.name
  if (tls(profile)) {
    row.sni = unchanged('sni') && tls(prev) ? old.sni : profile.sni || ''
    row.cert = unchanged('cert') && unchanged('sni') && tls(prev)
      ? old.cert : profile.cert || suggestedCert(certs, row.sni.trim() || address(server))
  }
  if (web(profile)) {
    for (const key of ['path','host']) row[key] = unchanged(key) && web(prev) ? old[key] : profile[key] || ''
  }
  return row
}

export function prepareBatch(ctx, serverIDs, profileIDs, previous = [], customs = []) {
  const selected = [...profiles.filter(p => profileIDs.includes(p.id)), ...customs.map(customProfile)]
  return ctx.servers.filter(s => !s.monitor_only && serverIDs.includes(s.id)).map(server => {
    const before = ctx.deployments.find(p => p.server_id === server.id)
    const existing = ctx.inbounds.filter(n => n.server_id === server.id && n.enabled)
    const reserved = [...existing]
    const old = previous.find(g => g.server.id === server.id)
    const rows = selected.map(p => prepareRow(p, server, ctx.certs, old?.rows.find(r => r.profile.id === p.id)))
    const reserve = row => reserved.push({ id: row.profile.id, server_id: server.id, enabled: true, protocol: row.profile.protocol, port: Number(row.port) })
    // A user-specified port takes precedence over a suggestion, even on a later line.
    rows.filter(row => row.port != null).forEach(reserve)
    for (const row of rows) {
      if (row.port == null) {
        const p = row.profile
        row.port = proposedPort(p.custom ? {...p, port:24447} : p, reserved, server.id)
        row.suggested = row.port
        reserve(row)
      }
      row.name ??= defaultName(server, row)
    }
    return { server, before, existing, rows }
  })
}

function fieldProblem(p, row) {
  if (web(p)) {
    const path = row.path.trim()
    if (path && (!path.startsWith('/') || /[\s\\#\x00-\x1f\x7f]|%(?![0-9a-f]{2})|%(?:0[0-9a-f]|1[0-9a-f]|7f)/i.test(path) ||
      new TextEncoder().encode(path).length > 1024)) return '请求路径需以 / 开头，不能包含空白、#、反斜杠或无效转义，最多 1024 字节'
  }
  for (const key of ['host','sni']) {
    if (key === 'host' ? !web(p) : !tls(p)) continue
    const value = row[key].trim()
    if (value && !validHost(value)) return `${key === 'host' ? 'Host' : 'SNI'} 请填完整域名或 IP，不含协议、端口和路径`
  }
  return ''
}

function validHost(value) {
  if (value.includes(':')) {
    try { return new URL(`http://[${value}]/`).hostname.startsWith('[') && !/[\s\[\]]/.test(value) }
    catch { return false }
  }
  const host = value.replace(/\.$/, '')
  if (/^[\d.]+$/.test(host)) return host.split('.').length === 4 && host.split('.').every(n => String(Number(n)) === n && Number(n) <= 255)
  return host.length <= 253 && host.includes('.') && host.split('.').every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s))
}

export function rowProblem(group, row, certs) {
  const port = Number(row.port)
  const p = row.profile
  if (!Number.isInteger(port) || port < 1 || port > maxPort(p.protocol)) return `端口范围为 1–${maxPort(p.protocol)}`
  if (!row.name.trim()) return '请填写节点名称'
  if (core(p.protocol) === 'Snell' && !/^[a-z0-9-]{1,80}$/i.test(row.name.trim())) return '名称只能使用英文字母、数字和短横线，最多 80 个字符'
  const proposed = group.rows.map(r => ({
    id: r.profile.id, name: r.name.trim(), server_id: group.server.id,
    protocol: r.profile.protocol, enabled: true, port: Number(r.port),
  }))
  const others = [...group.existing, ...proposed.filter(n => n.id !== row.profile.id)]
  if (p.protocol === 'wireguard' && others.some(n => n.protocol === 'wireguard')) return 'WireGuard 共用固定网段，每台 VPS 只可启用一条'
  if (conflict(others, group.server.id, row.profile.protocol, port)) return `${network(row)} ${port} 已被占用`
  if (others.some(n => n.name === row.name.trim())) return '同一 VPS 已使用该名称'
  if (tls(p) && row.cert !== localCert) {
    if (!row.cert) return '请选择证书或明确使用节点默认路径'
    if (!certs.some(c => c.name === row.cert && c.not_after * 1000 > Date.now())) return '证书已失效，请重新选择'
  }
  return fieldProblem(p, row)
}

function requestItem(row) {
  const p = row.profile
  const item = { name: row.name.trim(), profile: p.custom ? 'custom' : p.id, port: Number(row.port) }
  if (p.custom) Object.assign(item, {protocol:p.protocol, transport:p.transport, security:p.security})
  if (web(p)) {
    if (row.path.trim()) item.path = row.path.trim()
    if (row.host.trim()) item.host = row.host.trim()
  }
  if (tls(p)) {
    if (row.cert === localCert) item.default_cert = true
    else item.cert_name = row.cert
    if (row.sni.trim()) item.sni = row.sni.trim()
  }
  return item
}

export async function saveGroup(group, request = api) {
  if (group.ids || group.saving) return
  group.saving = true
  group.saveError = ''
  try {
    const body = { version: group.before.draft_version, items: group.rows.map(requestItem) }
    const result = await request(`/api/servers/${group.server.id}/batch-inbounds`, { method: 'POST', body })
    if (!Array.isArray(result.ids) || result.ids.length !== body.items.length || !result.ids.every(id => id > 0)) {
      throw Error('未获取完整保存回执，请刷新节点列表核对')
    }
    group.ids = result.ids
  } catch (e) {
    group.saveError = e.message
  } finally {
    group.saving = false
  }
}

// Always discard old authorizations. A retry must run through review again.
export function prepareReview(group, servers, plans) {
  group.selected = false
  group.review = null
  group.preflight = null
  if (!group.ids || group.done) return
  const live = servers.find(s => s.id === group.server.id)
  const plan = plans.find(p => p.server_id === group.server.id)
  group.review = plan
  if (plan?.status === 'synced' && group.attempt && plan.applied_version === group.attempt) {
    group.done = group.attempt
    group.deployError = ''
    return
  }
  group.blocked = !live || !plan?.draft_version ? '未读取到服务器或草稿版本'
    : live.monitor_only ? '当前为仅监控模式'
    : !live.online ? '服务器离线，恢复连接后请重新复核'
    : address(live) !== address(group.server) ? '节点地址已变化，请回节点列表复核'
    : plan.status === 'deploying' ? '该服务器正在部署，请稍后重新复核'
    : plan.task || plan.status === 'unconfirmed' ? '部署结果待核对，请等待回执或在节点列表查询任务'
    : plan.blocked ? '配置有误，请在节点列表修正'
    : !group.ids.every((id, i) => plan.changes?.some(c => c.id === id && c.kind === 'added' && c.name === group.rows[i].name.trim()))
      ? '本批节点已变化或已被部署，请回节点列表核对' : ''
  group.selected = !group.blocked && !group.excluded && !plan?.changes?.some(c => !group.ids.includes(c.id))
}

export async function preflightGroup(group, request = api) {
  if (!group.review || group.done || group.blocked) return
  const plan = group.review
  try {
    const report = await checkDeployment(group.server.id, plan.draft_version, request)
    if (group.review !== plan) return
    group.preflight = report
    if (report.blocked) group.blocked = '请处理预检问题后重新复核'
    if (report.blocked || report.checks.some(c => c.state !== 'pass')) group.selected = false
  } catch (e) {
    if (group.review !== plan) return
    group.blocked = e.message
    group.selected = false
  }
}

export async function deployGroup(group, request = api) {
  if (group.done || !group.selected || group.blocked || !group.ids || !group.review?.draft_version) return
  group.selected = false
  group.attempt = group.review.draft_version
  group.deployError = ''
  group.review = null
  try {
    const result = await request(`/api/servers/${group.server.id}/deploy?version=${encodeURIComponent(group.attempt)}`, { method: 'POST' })
    if (result.version !== group.attempt) throw Error('部署回执版本不符，请重新核对')
    group.taskID = result.task_id
    group.done = group.attempt
  } catch (e) {
    group.deployError = e.message
  }
}

function changes(plan, ids = []) {
  const labels = { added: '新增', changed: '修改', removed: '移除' }
  return (plan?.changes || []).map(c => `<div class="nd-diff">
    <span class="tag nd-chip ${ids.includes(c.id) ? 'added' : 'pending'}">${ids.includes(c.id) ? '本批' : '其他'} · ${labels[c.kind] || '变更'}</span>
    <b>${esc(c.name)}</b><small>${esc((c.details || []).join(' · '))}</small></div>`).join('')
}

function serverTitle(server) {
  return `<div><strong>${esc(server.name)}</strong><small>${esc(address(server) || '未填写地址')}</small></div>`
}

function choice(item, checked) {
  return `<label><input type="checkbox" data-profile="${item.id}" ${checked ? 'checked' : ''}>
    <span><strong>${item.title}</strong><small>${item.caption}</small></span></label>`
}

function extraFields(p, row, certs, shared = false) {
  const certOptions = tls(p) ? certs.map(c => `<option value="${esc(c.name)}" ${row.cert === c.name ? 'selected' : ''} ${c.not_after * 1000 > Date.now() ? '' : 'disabled'}>
    ${esc(c.name)} · ${esc(c.domain)}${c.not_after * 1000 > Date.now() ? '' : '（已失效）'}</option>`).join('') : ''
  return `${tls(p) ? `<label>证书<select name="cert"><option value="">${shared ? '逐台匹配证书' : '选择证书'}</option>
      <option value="${localCert}" ${row.cert === localCert ? 'selected' : ''}>使用节点默认路径</option>${certOptions}</select></label>
      <label>SNI<input name="sni" value="${esc(row.sni)}" placeholder="默认使用节点地址"></label>` : ''}
    ${web(p) ? `<label>请求路径<input name="path" value="${esc(row.path)}" placeholder="${p.transport === 'xhttp' ? '留空逐条生成' : '默认 /'}"></label>
      <label>Host<input name="host" value="${esc(row.host)}" placeholder="可选，域名或 IP"></label>` : ''}`
}

function selector(label, key, value, options) {
  return `<label>${label}<select name="${key}" ${options.length === 1 ? 'disabled' : ''}>
    ${options.map(([k,v]) => `<option value="${k}" ${value === k ? 'selected' : ''}>${esc(v)}</option>`).join('')}
    </select></label>`
}

function customHint(p) {
  if (p.protocol === 'wireguard') return '每台仅可启用一条。部署会使用 172.19.0.0/24，并通过 wg-quick 添加转发与 NAT 规则。'
  if (core(p.protocol) === 'Snell') return '内置安装包适用于 Linux AMD64。' + (p.protocol === 'shadowtls' ? '下一 TCP 端口会留给本机 Snell。' : '')
  if (['socks','shadowsocks'].includes(p.protocol) && (p.security !== 'none' || p.transport !== 'tcp')) return '当前订阅无法完整导出此组合，需要在客户端手动配置。'
  if (p.transport === 'xhttp') return (p.protocol === 'vless' ? 'sing-box' : 'Clash 和 sing-box') + ' 订阅会跳过此组合，请确认客户端支持 XHTTP。'
  if (['socks','vless'].includes(p.protocol) && p.security === 'none') return '该组合不加密连接，请在可信网络中使用。'
  return ''
}

function customEditor(p, i, certs) {
  const hint = customHint(p)
  return `<section class="nb-custom" data-custom="${i}">
    <div class="between"><strong>自定义 ${i + 1} · ${core(p.protocol)}</strong>
      <div class="row">
        ${p.protocol === 'wireguard' ? '' : `<button data-action="duplicate" aria-label="复制自定义方案 ${i + 1}">复制一条</button>`}
        <button class="plain" data-action="remove" aria-label="移除自定义方案 ${i + 1}">移除</button>
      </div></div>
    <div class="nb-fields">
      ${selector('协议', 'protocol', p.protocol, [...protocols])}
      ${selector('传输方式', 'transport', p.transport, transportsFor(p.protocol).map(t => [t, transportName(p.protocol, t)]))}
      ${selector('安全层', 'security', p.security, modesFor(p.protocol).map(s => [s, securityName(s)]))}
      <label>统一端口<input type="number" name="port" min="1" max="${maxPort(p.protocol)}" inputmode="numeric" value="${esc(p.port)}" placeholder="留空自动分配"></label>
      ${extraFields(p, p, certs, true)}
    </div>
    ${hint ? `<small>${hint}</small>` : ''}
    <small class="warn" role="status"></small>
  </section>`
}

function lineEditor(row, certs, i) {
  const p = row.profile
  return `<div class="nb-line" data-line="${i}">
    <div class="nb-type"><b>${p.title}</b><small>${p.caption}</small></div>
    <label>节点名称<input name="name" maxlength="80" value="${esc(row.name)}"></label>
    <label>${network(row)} 端口<input name="port" type="number" inputmode="numeric" min="1" max="${maxPort(p.protocol)}" value="${esc(row.port)}"></label>
    ${web(p) ? `<div class="nb-fields">${extraFields(p, row, certs)}</div>` : extraFields(p, row, certs)}
    <small class="warn" role="status"></small>
  </div>`
}

function linePreview(row) {
  const certificate = row.cert === localCert ? '节点默认路径' : row.cert
  return `<div class="nd-diff"><b>${esc(row.name)}</b><span>${row.profile.caption}</span>
    <code>${network(row)} ${esc(row.port)}</code>
    ${tls(row.profile) ? `<small>证书 · ${esc(certificate)} / SNI · ${esc(row.sni.trim() || '节点地址')}</small>` : ''}
    ${web(row.profile) ? `<small>路径 · ${esc(row.path.trim() || (row.profile.transport === 'xhttp' ? '自动生成' : '/'))}　Host · ${esc(row.host.trim() || '默认')}</small>` : ''}
  </div>`
}

export function batchWizard(ctx, current) {
  const targets = ctx.servers.filter(s => !s.monitor_only)
  let serverIDs = current && !current.monitor_only ? [current.id] : []
  let profileIDs = [], sequence = 0
  const customs = []
  let groups = [], step = 0, busy = false, dirty = false, progress = '', readError = ''
  const box = modal('批量创建节点', '<section class="nb-wizard stack"></section>')
  const view = box.querySelector('.nb-wizard')
  const close = box.querySelector('header button')
  const active = () => box.open && view.isConnected
  const get = selector => view.querySelector(selector)
  const open = () => groups.filter(g => !g.ids)
  const ready = () => groups.filter(g => g.review && !g.blocked && !g.done)
  const selected = () => ready().filter(g => g.selected)
  const locked = () => groups.some(g => g.ids)
  const cancel = e => { if (busy) e.preventDefault() }
  box.addEventListener('cancel', cancel)
  box.addEventListener('close', () => {
    box.removeEventListener('cancel', cancel)
    if (dirty && view.isConnected && !box.open && location.hash.startsWith('#/inbounds')) ctx.refresh()
  }, { once: true })

  function choose() {
    return `<div class="between"><h3>目标 VPS</h3><div class="row">
      <button data-action="online">选中在线</button><button data-action="all">全选</button><button data-action="clear">清空</button>
    </div></div>
    <div class="nd-targets nb-targets">${targets.map(s => `<label>
      <input type="checkbox" data-vps="${s.id}" ${serverIDs.includes(s.id) ? 'checked' : ''}>
      ${serverTitle(s)}<small>${s.online ? '在线' : '离线'}${ctx.deployments.find(p => p.server_id === s.id)?.changes?.length ? ' · 有草稿' : ''}</small>
      </label>`).join('')}</div>
    <p class="muted">仅显示完整管理的 VPS。离线可保存草稿，恢复连接后再部署。</p>
    <div class="between"><h3>为每台 VPS 添加线路</h3><small>可混选推荐与自定义方案，每台最多 ${limit} 条</small></div>
    <div class="nd-targets nb-profiles">${profiles.map(p => choice(p, profileIDs.includes(p.id))).join('')}
      <button data-action="add-custom">${icon('plus')} 自定义方案</button>
    </div>
    <div class="nb-guides muted"></div>
    ${customs.length ? `<p class="muted">以下参数应用到每台 VPS，下一步可以逐台调整。主控会为每条线路单独生成凭据。</p>
      ${customs.map((p,i) => customEditor(p,i,ctx.certs)).join('')}` : ''}
    <div class="between nd-bottom"><b data-count aria-live="polite"></b><button class="pri" data-action="edit">配置线路${icon('next')}</button></div>`
  }

  function count() {
    serverIDs = Array.from(view.querySelectorAll('[data-vps]:checked'), e => Number(e.dataset.vps))
    profileIDs = Array.from(view.querySelectorAll('[data-profile]:checked'), e => e.dataset.profile)
    const lines = profileIDs.length + customs.length
    let valid = serverIDs.length > 0 && lines > 0 && lines <= limit
    customs.forEach((p, i) => {
      const card = get(`[data-custom="${i}"]`)
      const message = !card.querySelector('[name=port]').validity.valid ? `端口范围为 1–${maxPort(p.protocol)}`
        : p.protocol === 'wireguard' && customs.filter(c => c.protocol === 'wireguard').length > 1
          ? '每台 VPS 仅可启用一条 WireGuard' : fieldProblem(p, p)
      if (message) valid = false
      card.querySelector('.warn').textContent = message
    })
    get('[data-count]').textContent = `${serverIDs.length} 台 × ${lines} 条 = ${serverIDs.length * lines} 条线路`
    for (const button of view.querySelectorAll('[data-action="add-custom"],[data-action="duplicate"]')) button.disabled = lines >= limit
    for (const input of view.querySelectorAll('[data-profile]')) input.disabled = !input.checked && lines >= limit
    get('[data-action="edit"]').disabled = !valid
    get('.nb-guides').innerHTML = profiles.filter(p => profileIDs.includes(p.id)).map(p => `<p><b>${p.title}</b> · ${p.detail}</p>`).join('')
  }

  function drafts() {
    const preview = step === 2
    return `<p class="nd-notice">${locked() ? '已保存的 VPS 不会重复写入。' : ''}${preview
      ? '只在主控保存草稿。已有变更会保留，部署时将一起下发。未限制为已部署节点的订阅可能提前包含草稿。'
      : '建议端口会避开本批及已启用的节点。请核对主机占用、防火墙和安全组。选择默认路径时，请确认节点已放置有效证书和私钥。'}</p>
      ${open().map((g, i) => `<article class="nb-vps" data-group="${i}">
        <div class="between">${serverTitle(g.server)}<small>${g.server.online ? '在线' : '离线'} · 现有 ${g.existing.length} 条启用线路</small></div>
        ${g.before?.changes?.length ? `<div class="nb-prior"><b>已有 ${g.before.changes.length} 项未部署变更</b>${preview ? changes(g.before) : ''}</div>` : ''}
        ${g.before?.warning ? `<p class="nd-notice">${esc(g.before.warning)}</p>` : ''}
        ${g.rows.map((row, j) => preview ? linePreview(row) : lineEditor(row, ctx.certs, j)).join('')}
        <p class="warn" data-problem></p>
      </article>`).join('')}
      <div class="between nd-bottom">
        <button data-action="back">${step === 1 && locked() ? '返回结果' : '上一步'}</button>
        <button class="pri" data-action="${preview ? 'save' : 'preview'}">${preview ? `保存 ${open().reduce((n, g) => n + g.rows.length, 0)} 条草稿` : '预览草稿'}</button>
      </div>`
  }

  function validate() {
    let valid = true
    open().forEach((g, i) => {
      const card = get(`[data-group="${i}"]`)
      const issue = !address(g.server) ? '请先为该 VPS 填写节点地址，或返回取消选择'
        : !g.before?.draft_version || g.before.status === 'deploying' ? '草稿版本不可用，请刷新后重试' : ''
      card.querySelector('[data-problem]').textContent = issue
      if (issue) valid = false
      g.rows.forEach((row, j) => {
        const message = rowProblem(g, row, ctx.certs)
        if (message) valid = false
        const line = card.querySelector(`[data-line="${j}"] .warn`)
        if (line) line.textContent = message || (row.profile.id === 'ws' && ![443,2053,2083,2087,2096,8443].includes(Number(row.port))
          ? '该端口不在普通 Cloudflare 代理的 HTTPS 端口列表中' : '')
        else if (message) card.querySelector('[data-problem]').textContent = message
      })
    })
    get('.nd-bottom .pri').disabled = !valid
    return valid
  }

  function card(g, i) {
    const plan = g.review
    const state = g.done ? '部署成功' : g.saving ? '保存中' : g.saveError ? '保存未确认'
      : !g.ids ? '等待保存' : g.deployError ? '部署未确认' : g.blocked ? '暂不可部署' : '草稿已保存'
    const message = g.saveError || g.deployError
    return `<article class="nb-vps">
      <div class="between">${serverTitle(g.server)}<span class="tag nd-chip ${g.done ? 'synced' : message ? 'failed' : 'pending'}">${state}</span></div>
      ${message ? `<p class="nd-notice nd-error">${esc(message)}</p>` : ''}
      ${g.done ? `<code>已部署 · ${esc(g.done)}</code>${g.taskID ? `<small>任务 · ${esc(g.taskID)}</small>` : ''}` : `
        ${g.blocked ? `<p class="nd-notice">${esc(g.blocked)}</p>` : ''}
        ${plan ? `<small>上次部署 ${esc(plan.applied_version || '暂无记录')} → 当前草稿 ${esc(plan.draft_version)} · 启用 ${plan.enabled_count} 条</small>
          ${plan.warning ? `<p class="nd-notice">${esc(plan.warning)}</p>` : ''}
          ${plan.task ? `<p class="nd-notice">任务 · ${esc(plan.task.id)} · 版本 ${esc(plan.task.version)}</p>` : ''}
          ${preflightSummary(g.preflight)}
          ${g.preflight?.checks.some(c => ['xray','sing-box'].includes(c.label) && c.state === 'fail') ? `<a href="#/components/${Number(g.server.id)}" target="_blank" rel="noopener">打开这台 VPS 的组件管理</a>` : ''}
          ${!plan.applied_version ? '<p class="nd-notice">首次部署，现有远端配置可能被覆盖。</p>' : ''}
          ${plan.changes?.some(c => !g.ids.includes(c.id)) ? '<p class="nb-prior">还有本批以外的变更，请逐项核对后手动勾选。</p>' : ''}
          ${changes(plan, g.ids)}
          ${!g.blocked && !busy ? `<label class="nd-confirm"><input type="checkbox" data-deploy="${i}" ${g.selected ? 'checked' : ''}>部署这台 VPS 的完整草稿</label>` : ''}`
          : g.rows.map(linePreview).join('')}`}
    </article>`
  }

  function review() {
    const done = groups.filter(g => g.done).length
    return `<div class="between"><b role="status">${busy ? esc(progress) : `已保存 ${groups.length - open().length}/${groups.length} 台 · 已部署 ${done} 台`}</b>
      ${!busy && groups.some(g => g.ids && !g.done) ? '<button data-action="review">重新复核</button>' : ''}</div>
      ${readError ? `<p class="nd-notice nd-error">${esc(readError)}</p>` : ''}
      ${groups.map(card).join('')}
      ${!busy ? `${open().length ? `<div class="row"><button data-action="fix">修改未保存项</button><button data-action="retry">重试保存 ${open().length} 台</button></div>` : ''}
      ${ready().length ? `${ready().some(g => [...g.existing,...g.rows.map(r => r.profile)].some(p => p.protocol === 'wireguard'))
        ? '<p class="nd-notice">WireGuard 启动时会为隧道配置转发和 NAT 规则，请核对网段与已有防火墙规则。</p>' : ''}
        <label class="nd-confirm"><input type="checkbox" data-confirm>我已核对所选 VPS 的完整变更，允许覆盖现有配置并重启相关服务。部署不会开放入站端口。</label>` : ''}
      <div class="between nd-bottom"><button data-action="close">${done === groups.length ? '完成' : '关闭并保留草稿'}</button>
        ${ready().length ? '<button class="pri" disabled data-action="deploy"></button>' : ''}
      </div>` : '<p class="muted">正在逐台处理，请勿关闭页面。</p>'}`
  }

  function confirm() {
    const deploy = get('[data-action="deploy"]')
    if (!deploy) return
    const retry = selected().length > 0 && selected().every(g => g.deployError)
    deploy.textContent = `${retry ? '重试部署' : '确认部署'} ${selected().length} 台`
    deploy.disabled = !selected().length || !get('[data-confirm]').checked
  }

  function render(scroll = true) {
    if (!active()) return
    close.disabled = busy
    view.innerHTML = `<div class="nd-steps">${['选择范围', '配置线路', '预览草稿', '复核部署'].map((title, i) =>
      `<span class="${i === step ? 'current' : i < step ? 'passed' : ''}"><b>${i + 1}</b>${title}</span>`).join('')}</div>
      ${step === 0 ? choose() : step === 3 ? review() : drafts()}`
    if (!step) count()
    else if (step < 3) validate()
    else confirm()
    if (scroll) box.scrollTop = 0
  }

  async function run(action) {
    if (busy || !active()) return
    const queue = action === 'deploy' ? selected() : action === 'review' ? [] : open()
    busy = true
    readError = ''
    step = 3
    try {
      for (const [i, g] of queue.entries()) {
        if (!active()) return
        dirty = true
        progress = `${action === 'deploy' ? '部署' : '保存'} ${i + 1}/${queue.length} · ${g.server.name}`
        const work = action === 'deploy' ? deployGroup(g) : saveGroup(g)
        render(i === 0)
        await work
      }
      if (!active() || !groups.some(g => g.ids && !g.done)) return
      for (const g of groups) { g.selected = false; g.review = null }
      progress = '正在读取最新草稿及服务器状态…'
      render(false)
      const [live, plans] = await Promise.all([api('/api/monitor'), api('/api/deployments')])
      for (const g of groups) prepareReview(g, live.data || [], plans.data || [])
      const checking = ready()
      for (const [i, g] of checking.entries()) {
        if (!active()) return
        progress = `只读预检 ${i+1}/${checking.length} · ${g.server.name}`
        render(false)
        await preflightGroup(g)
      }
    } catch (e) {
      readError = e.message
    } finally {
      busy = false
      render()
    }
  }

  view.oninput = event => {
    const el = event.target
    if (!step) {
      const card = el.closest('[data-custom]')
      if (card) {
        const i = Number(card.dataset.custom)
        const p = customs[i]
        p[el.name] = el.value
        if (['protocol','transport','security'].includes(el.name)) {
          if (el.name === 'protocol') {
            p.transport = transportsFor(p.protocol)[0]
            p.security = modesFor(p.protocol)[0]
          }
          if (!tls(p)) p.cert = p.sni = ''
          if (!web(p)) p.path = p.host = ''
          card.outerHTML = customEditor(p, i, ctx.certs)
          get(`[data-custom="${i}"] [name="${el.name}"]`).focus({preventScroll:true})
        }
      }
      count()
    } else if (step === 1) {
      const group = open()[Number(el.closest('[data-group]').dataset.group)]
      const line = el.closest('[data-line]')
      const row = group.rows[Number(line.dataset.line)]
      const rename = el.name === 'port' && row.name === defaultName(group.server, row)
      row[el.name] = el.value
      if (rename) {
        row.name = defaultName(group.server, row)
        line.querySelector('[name=name]').value = row.name
      }
      validate()
    } else if (step === 3) {
      if (el.hasAttribute('data-deploy')) {
        const group = groups[Number(el.dataset.deploy)]
        group.selected = el.checked
        group.excluded = !el.checked
        get('[data-confirm]').checked = false
      }
      confirm()
    }
  }
  view.onclick = event => {
    const button = event.target.closest('button[data-action]')
    if (busy || !button || button.disabled) return
    const action = button.dataset.action
    if (action === 'add-custom' || action === 'duplicate') {
      const source = action === 'duplicate' ? customs[Number(button.closest('[data-custom]').dataset.custom)]
        : { custom:true, protocol:'vless', transport:'tcp', security:'reality', cert:'', sni:'', path:'', host:'' }
      customs.push({ ...source, id:`custom-${++sequence}`, port:'' })
      render(false)
      const card = get(`[data-custom="${customs.length - 1}"]`)
      card.scrollIntoView({block:'center'})
      card.querySelector('select').focus({preventScroll:true})
      return
    }
    if (action === 'remove') {
      customs.splice(Number(button.closest('[data-custom]').dataset.custom), 1)
      return render(false)
    }
    if (['online','all','clear'].includes(action)) {
      serverIDs = targets.filter(s => action === 'all' || action === 'online' && s.online).map(s => s.id)
    } else if (action === 'edit') {
      groups = prepareBatch(ctx, serverIDs, profileIDs, groups, customs)
      step = 1
    } else if (action === 'back') step = step === 1 && locked() ? 3 : step - 1
    else if (action === 'preview') { if (validate()) step = 2 }
    else if (action === 'save') { if (validate()) return run('save') }
    else if (action === 'fix') step = 1
    else if (action === 'close') return box.close()
    else if (action === 'deploy') {
      if (get('[data-confirm]')?.checked && selected().length) return run('deploy')
    } else if (action === 'review' || action === 'retry') return run(action)
    render()
  }
  render()
}
