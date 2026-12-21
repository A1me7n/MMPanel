import { api, esc, icon, modal, toast } from './ui.js'
import { manageVPS } from './vps.js'

const names = new Map([['xray','Xray'],['sing-box','sing-box']])
const services = new Map([['active','运行中'],['inactive','已停止'],['failed','启动失败'],['missing','未安装服务'],['unknown','未确认']])
const configs = new Map([['valid','校验通过'],['invalid','校验失败'],['missing','尚无配置'],['unchecked','暂未校验']])
const reasons = new Map([
  ['platform','架构不支持或程序架构不匹配'],['custom','使用自定义程序、服务名或配置路径，请在节点本机管理'],
  ['unsafe','程序、服务文件或上级目录权限异常'],['version','无法识别本机正式版本'],
  ['service','服务启动参数、运行程序或状态不符合标准安装条件'],['config','运行中的服务无法通过当前配置校验'],
  ['backup','本机回退副本缺失或校验失败，请在节点核对'],
])
const path = (id, action) => `/api/servers/${id}/components/${action}`
const post = (id, action, body) => api(path(id,action),{method:'POST',body})
const displayVersion = v => v ? 'v' + esc(v) : '未安装'
const currentVersion = s => s.reason && !s.version ? '未确认' : displayVersion(s.version)
const row = (label,value) => `<div><dt>${label}</dt><dd>${value}</dd></div>`
const platform = s => 'Linux / ' + esc(s.arch) + (s.openrc ? ' · OpenRC' : '') + (s.musl ? ' · musl' : '')
const writable = result => result.allowed && result.agent_write && !result.data.reason

function componentReason(s) {
  if (s.openrc && s.reason === 'platform') return '请核对程序架构及 OpenRC 的 openrc-run、supervise-daemon 是否可用。'
  if (s.openrc && s.reason === 'custom') return '面板不接管 apk 安装的组件、自定义服务或非标准路径，请在 VPS 本机维护。'
  if (s.openrc && s.reason === 'service') return 'OpenRC 服务脚本、进程或状态不符合要求，请在 VPS 本机核对。'
  return reasons.get(s.reason)
}

export function componentPermissions(result) {
  if (!result || result.allowed && result.agent_write) return ''
  return `<div class="nd-notice">
    <b>只读模式</b>
    ${!result.allowed ? '<p>请为此 VPS 开启组件变更权限。 <button data-permissions>管理 Agent 权限</button></p>' : ''}
    ${!result.agent_write ? `<p>完整管理 Agent 需以 root 运行并通过 WSS 接入。</p>
      ${result.data.openrc ? '<p>在<a href="#/servers">服务器管理</a>选择「安装 → 完整管理」，勾选「允许安装和更新组件（Alpine）」后，复制新命令到 VPS 执行。</p>' : ''}
      <p>${result.data.openrc ? '也可' : '请'}在 /etc/mmpanel-agent.env 设置 MMP_ALLOW_COMPONENTS=1 并重启 Agent。</p>` : ''}
  </div>`
}

export function componentCard(id, result) {
  const s = result.data
  const name = names.get(s.name)
  if (!name) throw Error('组件名称无效')
  const reason = componentReason(s)
  let hint = '支持此架构与安装方式。候选版本会在替换前再次校验。'
  if (s.openrc && !s.version && writable(result)) {
    hint = `点击「检查稳定版」，核对版本后即可确认安装 ${name}。`
  } else if (s.openrc && s.version && s.config === 'missing') {
    hint = `请到<a href="#/inbounds/${Number(id)}">节点管理</a>复核部署，生成配置并启动服务。`
  }
  return `<article class="card stack cm-card">
    <div class="between"><h2>${name}</h2><span class="tag ${s.service === 'active' ? 'teal' : ''}">${services.get(s.service) || '状态未知'}</span></div>
    <dl class="cm-values">
      ${row('当前版本',currentVersion(s))}
      ${row('系统架构',platform(s))}
      ${row('当前配置',configs.get(s.config) || '未确认')}
      ${row('回退副本',s.previous ? displayVersion(s.previous) : '暂无')}
    </dl>
    ${reason ? `<p class="nd-notice">${reason}</p>` : `<small>${hint}</small>`}
    ${s.digest ? `<details><summary>当前程序 SHA-256</summary><code>${esc(s.digest)}</code></details>` : ''}
    <div class="row cm-actions">
      <button data-check="${s.name}">${icon('updates')}检查稳定版</button>
      ${writable(result) && s.previous ? `<button data-rollback="${s.name}">回退到 ${displayVersion(s.previous)}</button>` : ''}
    </div>
    <div role="status" data-message="${s.name}"></div>
  </article>`
}

export function componentPreview(server, result, rollback) {
  const s = result.data
  const target = rollback ? s.previous : result.image?.version
  const kind = rollback ? '回退' : s.version ? '升级' : '安装'
  const hash = rollback ? s.previous_digest : result.image?.sha256
  const enabled = Boolean(result.id && writable(result) && result.available)
  const note = s.reason ? componentReason(s) :
    !result.available ? '没有可用的变更，当前程序将保持不变。' :
    !enabled ? '当前只有查看权限，请先启用面板与 Agent 的组件变更权限。' : ''
  const source = rollback ? '本机上次保留的程序' : s.name === 'xray' ? 'GitHub · XTLS/Xray-core' : 'GitHub · SagerNet/sing-box'
  const changes = s.openrc && !s.version
    ? `首次安装只写入程序和 OpenRC 服务脚本，没有旧版本可回退。不会创建或替换配置、启动服务、设置开机自启或开放端口。安装后请到「节点管理」复核部署，写入 /etc/${esc(s.name)}/config.json。`
    : `${s.service === 'active' ? '将重启该服务，连接可能短暂中断。复核失败时尝试恢复原程序和服务。' : '当前服务未运行，操作完成后也不会自动启动。'} ${s.version ? '仅保留当前程序作为下一次回退副本。' : '首次安装没有旧版本可回退。'} 不会替换配置或开放端口。`
  return `<form class="stack cm-preview">
    <h3>${esc(server.name)} · ${esc(names.get(s.name))} · ${platform(s)}</h3>
    <dl class="cm-values">
      ${row('当前版本',currentVersion(s))}
      ${row(rollback ? '回退版本' : '官方稳定版',displayVersion(target))}
      ${enabled && s.openrc ? row('程序','/usr/local/bin/'+esc(s.name))+row('OpenRC 服务','/etc/init.d/'+esc(s.name)) : ''}
    </dl>
    <small>${source} · ${rollback ? '程序' : '发布包'} SHA-256</small><code>${esc(hash)}</code>
    ${note ? `<p class="nd-notice">${esc(note)}</p>` : ''}
    ${enabled ? `<p class="nd-notice">${changes}</p>
      <label>管理员密码<input type="password" name="password" autocomplete="current-password" required></label>
      ${result.totp ? '<label>两步验证码<input name="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" required></label>' : ''}
      <label class="nd-confirm"><input type="checkbox" required>已核对目标 VPS、版本和摘要，确认${kind}。</label>
      <div class="row end"><button type="submit" class="pri">确认${kind}</button></div>` : ''}
  </form>`
}

export async function renderComponents(host,ctx) {
  const servers = ctx.servers || []
  const server = ctx.id ? servers.find(s=>s.id===Number(ctx.id)) : servers.find(s=>s.online && !s.monitor_only) || servers[0]
  if (!server) {
    host.innerHTML = `<div class="card empty"><h2>${ctx.id ? '目标 VPS 已不存在' : '请先接入完整管理 Agent'}</h2><a href="#/servers">服务器管理</a></div>`
    return
  }
  host.innerHTML = `<section class="stack cm-panel">
    <div class="between cm-toolbar">
      <label>目标 VPS<select>${servers.map(s=>`<option value="${s.id}" ${s.id===server.id?'selected':''}>${esc(s.name)}${s.monitor_only?' · 仅监控':!s.online?' · 离线':''}</option>`).join('')}</select></label>
      <button data-refresh>${icon('refresh')}刷新状态</button>
    </div>
    <div role="status" data-info></div>
    <div class="cm-grid"></div>
    <p class="muted">检查稳定版只读取官方发布信息。安装和升级会在 VPS 独立核对发布包、版本和架构。回退使用本机上次保留的程序。</p>
  </section>`
  const panel = host.querySelector('.cm-panel')
  const info = panel.querySelector('[data-info]')
  const grid = panel.querySelector('.cm-grid')
  let busy = false
  panel.querySelector('select').onchange = event => { location.hash = '#/components/'+Number(event.target.value) }
  const lock = value => {
    busy = value
    for (const b of panel.querySelectorAll('button,select')) b.disabled = value
  }
  async function load() {
    if (!server.online || server.monitor_only) {
      info.textContent = server.monitor_only ? '仅监控 Agent 不支持组件管理。' : 'Agent 离线，恢复连接后请刷新。'
      return
    }
    lock(true)
    grid.replaceChildren()
    info.textContent = '正在核对程序和本机服务状态…'
    let permission = null
    try {
      for (const [name,label] of names) {
        if (!panel.isConnected) return
        try {
          const response = await post(server.id,'status',{name})
          permission = response
          grid.insertAdjacentHTML('beforeend',componentCard(server.id,response))
        } catch (e) {
          grid.insertAdjacentHTML('beforeend',`<article class="card stack"><h2>${label}</h2><p class="error">${esc(e.message)}</p></article>`)
        }
      }
      info.innerHTML = componentPermissions(permission)
    } finally { lock(false) }
  }
  function showPreview(result, rollback) {
    const box = modal('复核组件版本',componentPreview(server,result,rollback))
    const form = box.querySelector('form')
    const button = form.querySelector('[type=submit]')
    if (!button) return
    form.onsubmit = async event => {
      event.preventDefault()
      if (busy || button.disabled) return
      const body = {...Object.fromEntries(new FormData(form)), id:result.id, confirm:true}
      form.reset()
      button.disabled = true
      button.textContent = '正在校验并复核服务…'
      lock(true)
      try {
        const apply = post(server.id,'apply',body)
        body.password = body.code = ''
        await apply
        if (form.isConnected) box.close()
        toast('已核对 '+server.name+' 的组件版本和服务状态')
      } catch (e) {
        if (form.isConnected && box.open) {
          button.hidden = true
          box.querySelector('.error').textContent = e.message+' 请关闭后重新检查。'
        } else toast(e.message)
      } finally {
        if (panel.isConnected) await load()
      }
    }
  }
  panel.onclick = async event => {
    const button = event.target.closest('button')
    if (!button || busy) return
    if (button.hasAttribute('data-refresh')) return ctx.refresh()
    if (button.hasAttribute('data-permissions')) return manageVPS(server,'permissions',ctx.refresh)
    const name = button.dataset.check || button.dataset.rollback
    if (!names.has(name)) return
    const rollback = Boolean(button.dataset.rollback)
    const note = grid.querySelector(`[data-message="${name}"]`)
    lock(true)
    note.textContent = rollback ? '正在核对回退副本…' : '正在读取官方稳定版…'
    try {
      const result = await post(server.id,'check',{name,rollback})
      note.textContent = ''
      if (panel.isConnected) showPreview(result,rollback)
    } catch (e) {note.textContent = e.message}
    finally {lock(false)}
  }
  await load()
}
