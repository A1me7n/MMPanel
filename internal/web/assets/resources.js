import { formDialog, icon, modal } from './ui.js'
import { size as bytes } from './charts.js'
import { reviewDeployment } from './nodes.js'

const GiB = 1024 ** 3
const formats = [
  ['', '自动识别'], ['clash', 'Clash / Mihomo'], ['v2ray', 'V2Ray'], ['singbox', 'sing-box'],
  ['surge', 'Surge'], ['loon', 'Loon'], ['qx', 'Quantumult X'],
]

function localDate(seconds) {
  if (!seconds) return ''
  const d = new Date(seconds * 1000)
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10)
}

function enabledField(item) {
  if (!item.id) return ''
  return `<label>状态<select name="enabled">
    <option value="true">启用</option><option value="false" ${item.enabled ? '' : 'selected'}>停用</option>
  </select></label>`
}

function userEditor(form, item, { inbounds, esc }) {
  const selected = item.id ? (item.inbound_ids || []) : inbounds.map(i => i.id)
  const removed = selected.filter(id => !inbounds.some(i => i.id === id))
  const choices = [...inbounds, ...removed.map(id => ({ id, name: '已删除的节点 #' + id }))]
  const expiry = localDate(item.expire_at)
  form.querySelector('[data-fields]').innerHTML = `
    <div class="grid2">
      <label>用户名
        <input name="name" required value="${esc(item.name || '')}" maxlength="32" placeholder="字母、数字、- 和 _">
      </label>
      <label>流量上限（GiB）<input name="quota" type="number" min="0" step="any" placeholder="0 表示不限"
        value="${item.traffic_limit ? item.traffic_limit / GiB : ''}"></label>
      <label>到期日<input type="date" name="expires" value="${expiry}"></label>
      <label>重置周期（天）<input name="cycle" type="number" min="0" placeholder="0 表示不重置" value="${item.cycle_days || ''}"></label>
      <label>备注<input name="note" value="${esc(item.note || '')}"></label>
      ${enabledField(item)}
    </div>
    <div class="row">
      <span class="muted">选择节点</span>
      ${choices.map(i => `<label class="row"><input type="checkbox" name="ids" value="${i.id}" ${selected.includes(i.id) ? 'checked' : ''}>
        ${esc(i.name)}${i.port ? ' · ' + i.port : ''}</label>`).join('') || '<span class="muted">暂无节点</span>'}
    </div>
    <p class="muted">变更后请重新部署涉及的服务器，包括已移除的节点。到期日按本地时间当天结束计算。</p>`
  const fields = form.elements
  return () => {
    const name = fields.name.value.trim()
    if (!name) throw new Error('请填写名称')
    const ids = new FormData(form).getAll('ids').map(Number)
    const date = fields.expires.value
    const body = {
      name, inbound_ids: ids,
      traffic_limit: Math.round(Number(fields.quota.value) * GiB),
      expire_at: date === expiry ? item.expire_at || 0 : date ? Date.parse(date + 'T23:59:59') / 1000 : 0,
    }
    body.cycle_days = Number(fields.cycle.value)
    body.note = fields.note.value.trim()
    if (item.id) body.enabled = fields.enabled.value === 'true'
    return body
  }
}

function reviewUserServers(item, { servers, inbounds, esc, refresh }) {
  const selected = new Set(item.inbound_ids)
  const ids = new Set(inbounds.filter(n => selected.has(n.id)).map(n => n.server_id))
  const targets = servers.filter(s => ids.has(s.id))
  const box = modal(item.name + ' · 部署复核', `<div class="stack">
    <p class="muted">请选择关联服务器，逐台核对全部变更。已移除的节点请在「节点管理」中撤销。</p>
    ${targets.map(s => `<div class="between"><strong>${esc(s.name)}</strong>
      ${s.monitor_only ? '<span class="tag">仅监控</span>' :
        `<button data-review="${s.id}">${s.online ? '复核部署' : '离线 · 查看配置'}${icon('next')}</button>`}</div>`).join('') ||
      '<p class="muted">暂无关联服务器，请先编辑用户的节点范围。</p>'}
    <a href="#/inbounds">前往节点管理 ${icon('next')}</a></div>`)
  for (const button of box.querySelectorAll('[data-review]')) {
    button.onclick = () => reviewDeployment(targets.find(s => s.id === Number(button.dataset.review)), refresh)
  }
}

function userTable(root, ctx) {
  const { api, toast, copyText, refresh, esc, users } = ctx
  const title = '用户'
  const url = '/api/users'
  const columns = ['名称', '状态', '已用 / 上限', '重置周期', '到期日', '节点', '订阅链接']
  root.innerHTML = `
    <div class="row">
      <button class="pri" data-add>${icon('plus')}添加${title}</button>
      <input type="search" aria-label="搜索${title}" placeholder="搜索${title}名称">
      <select aria-label="订阅格式">
        ${formats.map(([key, label]) => `<option value="${key}">${label}</option>`).join('')}
      </select>
    </div>
    <div class="table-wrap">
      <table><thead><tr>${columns.map(c => `<th>${c}</th>`).join('')}<th>操作</th></tr></thead><tbody></tbody></table>
    </div>`
  const tbody = root.querySelector('tbody')
  const search = root.querySelector('input[type=search]')
  const format = root.querySelector('select')
  const link = item => location.origin + '/sub/u/' + item.uuid
    + (format.value ? '?format=' + format.value : '')
  const tag = enabled => `<span class="tag ${enabled ? 'on' : ''}">${enabled ? '启用' : '停用'}</span>`
  function details(item) {
    const used = item.used
    const status = item.expire_at && item.expire_at * 1000 < Date.now() ? '已过期'
      : item.traffic_limit && used >= item.traffic_limit ? '已达上限' : tag(item.enabled)
    return `
      <td>${status}</td><td>${bytes(used)} / ${item.traffic_limit ? bytes(item.traffic_limit) : '不限'}</td>
      <td>${item.cycle_days ? item.cycle_days + ' 天' : '—'}</td>
      <td>${localDate(item.expire_at) || '不限'}</td><td>${item.inbound_ids?.length || 0}</td>
      <td><a href="${esc(link(item))}" target="_blank" rel="noreferrer">打开</a> <button data-action="copy">复制</button></td>`
  }
  function renderList() {
    const query = search.value.trim().toLowerCase()
    const rows = users.filter(item => item.name.toLowerCase().includes(query))
    tbody.innerHTML = rows.map(item => `
      <tr data-id="${item.id}">
        <td>${esc(item.name)}</td>${details(item)}
        <td><div class="row">
          <button data-action="edit">编辑</button>
          <button data-action="deploy">部署</button>
          <button class="del" data-action="delete">删除</button>
        </div></td>
      </tr>`).join('') || `<tr><td class="muted" colspan="${columns.length + 1}">${query ? '没有匹配的' : '暂无'}${title}</td></tr>`
  }
  function edit(item = {}) {
    const box = formDialog((item.id ? '编辑' : '添加') + title, '<div class="stack" data-fields></div>', async () => {
      await api(url + (item.id ? '/' + item.id : ''), { method: item.id ? 'PUT' : 'POST', body: values() })
      toast(title + '已保存')
      await refresh()
    }, '保存' + title)
    const form = box.querySelector('form')
    const values = userEditor(form, item, ctx)
    form.elements.name.focus()
  }
  root.querySelector('[data-add]').onclick = () => edit()
  search.oninput = renderList
  format.onchange = renderList
  tbody.onclick = async event => {
    const button = event.target.closest('[data-action]')
    if (!button) return
    const item = users.find(r => r.id === Number(button.closest('tr').dataset.id))
    const action = button.dataset.action
    if (action === 'edit') return edit(item)
    if (action === 'copy') return copyText(link(item))
    if (action === 'deploy') return reviewUserServers(item, ctx)
    if (!confirm(`确定删除${title}「${item.name}」？删除后请重新部署对应服务器。`)) return
    button.disabled = true
    button.textContent = '删除中…'
    try {
      await api(url + '/' + item.id, { method:'DELETE' })
      toast(title + '已删除')
      await refresh()
    } finally {
      button.disabled = false
      button.textContent = '删除'
    }
  }
  renderList()
}

async function traffic(root, { api, esc, id }) {
  root.innerHTML = `
    <div class="card stack">
      <div class="row"><h3>每日入站流量</h3>
        <select aria-label="统计周期">
          <option value="7">近 7 天</option><option value="30" selected>近 30 天</option><option value="90">近 90 天</option><option value="365">近 365 天</option>
        </select>
        <select aria-label="按服务器筛选" data-traffic-server><option value="">全部服务器</option></select>
      </div>
      <div class="row" data-summary></div>
      <p class="muted">图表和服务器汇总只计算入站流量，用户排行不重复计入。主机网卡流量和每 GiB 成本见<a href="#/costs">VPS 资产</a>。</p>
      <div class="ops-chart" data-chart></div>
      <div class="muted" data-focus aria-live="polite"></div>
    </div>
    <div data-groups></div>
    <div class="grid2" data-rank></div>`
  const period = root.querySelector('select')
  const server = root.querySelector('[data-traffic-server]')
  const focus = root.querySelector('[data-focus]')
  const chart = root.querySelector('[data-chart]')
  function ranking(title, list, names, groups=false) {
    return `<div class="card stack">
      <h3>${title}${groups?'汇总':'排行'}</h3>
      <div class="table-wrap"><table>
        <thead><tr><th>${title}</th><th>上行</th><th>下行</th><th>合计</th></tr></thead>
        <tbody>${(list || []).map(item => `<tr><td>${groups?
          `<button data-drill="${item.server_id}">${esc(names.get(item.server_id))}</button>`:
          esc(item.name)+(item.server_id?`<br><small>${esc(names.get(item.server_id))}</small>`:'')}</td><td>${bytes(item.up)}</td>
          <td>${bytes(item.down)}</td><td>${bytes(item.up + item.down)}</td></tr>`).join('')
          || '<tr><td colspan="4" class="muted">暂无记录</td></tr>'}</tbody>
      </table></div>
    </div>`
  }
  let request = 0
  async function update(initial='') {
    const seq = ++request
    const days = period.value
    const selected = initial || server.value
    const { totals, users, inbounds, servers=[] } = await api('/api/traffic/daily?days=' + days+(selected?'&server_id='+selected:''))
    if (seq!==request) return
    const names=new Map((servers||[]).map(s=>[s.server_id,s.name+' #'+s.server_id]))
    if (selected && !names.has(Number(selected))) names.set(Number(selected),'服务器 #'+selected)
    server.innerHTML='<option value="">全部服务器</option>'+[...names].map(([key,name])=>`<option value="${key}">${esc(name)}</option>`).join('')
    server.value=selected
    const rows = totals || []
    const up = rows.reduce((sum, row) => sum + row.up, 0)
    const down = rows.reduce((sum, row) => sum + row.down, 0)
    const peak = Math.max(1, ...rows.map(row => row.up + row.down))
    root.querySelector('[data-summary]').innerHTML = `
      <strong>${bytes(up + down)}</strong>
      <span class="muted">上行 ${bytes(up)} · 下行 ${bytes(down)}</span>`
    chart.innerHTML = rows.map(row => {
      const hint = esc(`${row.date}　上行 ${bytes(row.up)}　下行 ${bytes(row.down)}`)
      const height = Math.max(1, (row.up + row.down) * 100 / peak)
      return `<div class="ops-bar" role="img" tabindex="0" aria-label="${hint}" title="${hint}" style="height:${height}%"></div>`
    }).join('') || '<span class="muted">该时段暂无入站流量</span>'
    const range = rows.length ? `${rows[0].date} 至 ${rows.at(-1).date} · 仅显示有记录的日期` : ''
    focus.textContent = range
    chart.onfocusin = chart.onmouseover = chart.onclick = event => {
      focus.textContent = event.target.title || range
    }
    chart.onfocusout = chart.onmouseleave = () => { focus.textContent = range }
    const groups=root.querySelector('[data-groups]')
    groups.hidden=!!selected
    groups.innerHTML=selected?'':ranking('服务器',servers,names,true)
    groups.onclick=e=>{
      const key=e.target.closest('[data-drill]')?.dataset.drill
      if (!key) return
      server.value=key
      server.focus()
      update()
    }
    root.querySelector('[data-rank]').innerHTML = ranking('用户',users,names) + ranking('入站',inbounds,names)
  }
  period.onchange = server.onchange = ()=>update()
  await update(id>0?String(id):'')
}

export async function renderResources(view, host, ctx) {
  const root = document.createElement('section')
  root.className = 'stack'
  host.replaceChildren(root)
  if (view === 'traffic') return traffic(root, ctx)
  userTable(root, ctx)
}
