import { formDialog, modal } from './ui.js'
import { sourceAction, sourceHeading } from './sources.js'

const endpoint = '/api/subscriptions'
const formats = [
  ['', '自动识别'], ['clash', 'Clash / Mihomo'], ['v2ray', 'V2Ray'],
  ['singbox', 'sing-box'], ['surge', 'Surge'], ['loon', 'Loon'], ['qx', 'Quantumult X'],
]
const formatOptions = formats.map(([key, label]) => `<option value="${key}">${label}</option>`).join('')
const qrIcon = `<svg class="icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><path d="M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 13v4h3v4M21 13v4h-4M13 21h1M21 20v2"/></svg>`
const copyIcon = `<svg class="icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><rect x="8" y="8" width="13" height="13" rx="2"/><path d="M15 5V3H3v12h2"/></svg>`

function scopeIDs(sub, key='inbound_ids') {
  const ids = sub[key]
  return (typeof ids === 'string' ? JSON.parse(ids || '[]') : ids) || []
}

function chooseNodes(root, ids, { inbounds, serverNames, deployments = [], esc, icon, followed }) {
  const changes = new Map()
  for (const server of deployments) {
    for (const change of server.changes || []) changes.set(change.id, change.kind)
  }
  function state(node) {
    if (!node.enabled) return '已停用 · '
    if (changes.get(node.id) === 'added') return '未部署 · '
    if (changes.get(node.id) === 'changed') return '待更新 · '
    return ''
  }
  const groups = new Map()
  const nodes = new Map(inbounds.map(node => [node.id, node]))
  for (const id of ids) {
    if (!nodes.has(id)) nodes.set(id, { id, name: '已删除的节点 #' + id, removed: true })
  }
  for (const node of nodes.values()) {
    if (!groups.has(node.server_id)) groups.set(node.server_id, [])
    groups.get(node.server_id).push(node)
  }
  const selected = new Set(ids)
  root.innerHTML = `
    <div class="sub-find">
      <label class="search">${icon('search')}<input type="search" aria-label="${followed?'搜索外部节点':'搜索节点'}" placeholder="${followed?'搜索来源或节点':'搜索服务器或节点'}"></label>
      <span class="muted" data-count aria-live="polite"></span>
    </div>
    <div class="sub-picker">
      <div class="sub-check"><label><input type="checkbox" data-all><span>全选当前结果</span></label></div>
      <div data-groups></div>
    </div>`
  const list = root.querySelector('[data-groups]')
  const all = root.querySelector('[data-all]')
  const search = root.querySelector('input[type=search]')
  const check = (box, inputs) => {
    const count = inputs.filter(i => i.checked).length
    box.checked = inputs.length > 0 && count === inputs.length
    box.indeterminate = count > 0 && count < inputs.length
    box.disabled = !inputs.length
  }
  const choices = el => [...el.querySelectorAll('input[data-node]')]
  function sync() {
    const count = [...selected].filter(id => !followed?.has(nodes.get(id)?.server_id)).length
    root.querySelector('[data-count]').textContent = `已选 ${count} 个节点`
    check(all, choices(list))
    for (const group of list.children) {
      const box = group.querySelector('[data-group]')
      if (box) check(box, choices(group))
    }
  }
  function filter() {
    const q = search.value.trim().toLowerCase()
    list.innerHTML = [...groups].map(([serverID, entries]) => {
      if (followed?.has(serverID)) return ''
      const name = serverNames.get(serverID) || (followed?'已移除的外部节点':'原服务器不可用')
      const matching = entries.filter(n => [name, n.name, n.protocol, n.port].join(' ').toLowerCase().includes(q))
      if (!matching.length) return ''
      return `<section>
        <label class="sub-group"><input type="checkbox" data-group>${esc(name)}<small>${matching.length} 个</small></label>
        ${matching.map(n => `<label class="sub-choice">
          <input type="checkbox" data-node="${n.id}" ${selected.has(n.id) ? 'checked' : ''}>
          <span>${esc(n.name)}</span>
          <small>${n.removed ? '已移除' : state(n) + esc(n.protocol) + ' · ' + n.port}</small>
        </label>`).join('')}
      </section>`
    }).join('') || `<p class="muted">${q ? '没有匹配的节点' : followed?.size ? '已整组跟随的节点无需重复选择' : '暂无节点，请先添加节点'}</p>`
    sync()
  }
  root.onchange = e => {
    const target = e.target
    if (target.type !== 'checkbox') return
    const rows = target.hasAttribute('data-node') ? [target] : choices(target.closest('section') || list)
    for (const row of rows) {
      row.checked = target.checked
      const id = Number(row.dataset.node)
      if (row.checked) selected.add(id)
      else selected.delete(id)
    }
    sync()
  }
  search.oninput = filter
  search.onkeydown = e => { if (e.key === 'Enter') e.preventDefault() }
  filter()
  return selected
}

function localTime(seconds) {
  const d=new Date(seconds*1000)
  if(!seconds || !Number.isFinite(d.getTime())) return ''
  return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,19)
}

function editSubscription(item, ctx) {
  const { api, esc, toast, refresh, templates = [], sources = [], imports = [] } = ctx
  const ids = scopeIDs(item)
  const importIDs = scopeIDs(item, 'import_ids')
  const followed = new Set(scopeIDs(item, 'source_ids'))
  const sourceChoices = new Map(sources.map(s=>[s.id,s]))
  for (const id of followed) {
    if (!sourceChoices.has(id)) sourceChoices.set(id,{id,name:'已移除的订阅源 #'+id,removed:true})
  }
  const hasImports = imports.length || importIDs.length || sourceChoices.size || item.imports_only
  const importsOnly = item.imports_only || (!item.id && hasImports && !ctx.inbounds.length)
  const deployed = item.deployed_only ?? !item.id
  const originalTime=localTime(item.expire_at)
  const choices = [...templates]
  if (item.template_id && !templates.some(t => t.id === item.template_id)) {
    choices.push({ id:item.template_id, name:'原模板已移除，请重新选择' })
  }
  const box = formDialog(item.id ? '编辑订阅' : '新建订阅', `
    <div class="sub-fields">
      <label>订阅名称<input name="name" value="${esc(item.name)}" required placeholder="例如 日常、备用、测试" autocomplete="off"></label>
      <label data-template>Clash 模板<select name="template">
        <option value="0">使用全局默认模板</option>
        ${choices.map(t => `<option value="${t.id}" ${item.template_id === t.id ? 'selected' : ''}>${esc(t.name)}</option>`).join('')}
      </select></label>
    </div>
    <fieldset class="sub-switch" data-managed>
      <legend>托管节点发布版本</legend>
      <label><input type="radio" name="source" value="live" ${deployed ? 'checked' : ''}>已部署版</label>
      <label><input type="radio" name="source" value="draft" ${deployed ? '' : 'checked'}>当前草稿</label>
      <p data-explain></p>
    </fieldset>
    <fieldset class="sub-switch sub-scope">
      <legend>托管节点范围</legend>
      <label><input type="radio" name="scope" value="all" ${ids.length || importsOnly ? '' : 'checked'}>动态全部</label>
      <label><input type="radio" name="scope" value="fixed" ${ids.length ? 'checked' : ''}>手动选择</label>
      ${hasImports ? `<label><input type="radio" name="scope" value="none" ${importsOnly ? 'checked' : ''}>仅外部节点</label>` : ''}
      <p class="muted" data-scope></p>
    </fieldset>
    <div data-picker></div>
    ${hasImports ? `<section class="sub-imports">
      <strong>外部节点 · 使用 V2Ray 格式</strong>
      <p class="muted">勾选的外部节点立即生效，不计入 VPS 流量。其他输出格式仅提供托管节点。</p>
      ${sourceChoices.size ? `<div class="src-follow">
        <strong>整组跟随订阅源</strong>
        <p class="muted">自动加入该来源以后新增的节点。取消整组跟随后，可在下方选择单条。</p>
        ${[...sourceChoices.values()].map(s=>`<label>
          <input type="checkbox" data-follow="${s.id}" ${followed.has(s.id)?'checked':''}>
          <span>${esc(s.name)}</span><small>${s.removed?'已移除':s.enabled?s.count+' 个节点':'已停用'}</small>
        </label>`).join('')}
      </div><strong>按条选择</strong>` : ''}
      <div data-import-picker></div>
    </section>` : ''}
    <label>链接到期时间（可选）<input name="expires" type="datetime-local" step="1" value="${originalTime}">
      <small>按当前设备时间，留空长期有效。到期只会停止更新，已导入的节点仍可使用。</small>
    </label>
    ${item.traffic_limit ? '<label class="sub-legacy"><input type="checkbox" name="preserve" checked>保留原流量限制</label>' : ''}`,
    async ({ name, source, scope, preserve, template, expires }) => {
      const nameValue = name.trim()
      if (!nameValue) throw Error('请填写订阅名称')
      if (scope === 'fixed' && !selected.size) throw Error('请至少选择一个节点，或使用动态全部')
      const individual = [...external].filter(id=>!followed.has(importSources.get(id)))
      if (scope === 'none' && !individual.length && !followed.size) throw Error('请至少选择一个外部节点或订阅源')
      if (individual.length>256 || followed.size>16) throw Error('每条订阅最多选择 256 个单独节点和 16 个订阅源')
      const at=expires ? Math.trunc(new Date(expires).getTime()/1000) : 0
      if (!Number.isFinite(at) || (expires && at!==item.expire_at && at*1000<=Date.now())) throw Error('请选择将来的到期时间，或留空长期使用')
      const body = {
        name: nameValue, template_id:Number(template), deployed_only: source === 'live', inbound_ids: scope === 'fixed' ? [...selected] : [],
        import_ids:individual, source_ids:[...followed], imports_only:scope==='none',
        traffic_limit: preserve ? item.traffic_limit : 0, expire_at: at,
      }
      await api(endpoint + (item.id ? '/' + item.id : '')+'?summary=1', { method:item.id ? 'PUT' : 'POST', body })
      toast(item.id ? '订阅已更新，原链接继续有效' : '订阅已创建')
      await refresh()
    }, item.id ? '保存修改' : '创建订阅')
  const form = box.querySelector('form')
  const picker = form.querySelector('[data-picker]')
  const selected = chooseNodes(picker, ids, ctx)
  const importSources = new Map(imports.map(n=>[n.id,n.source_id || 0]))
  const externalPicker = form.querySelector('[data-import-picker]')
  const external = hasImports ? chooseNodes(externalPicker, importIDs, {
    ...ctx, followed, inbounds:imports.map(n=>({...n,server_id:n.source_id || 0,enabled:n.enabled && (!n.source_id || n.source_enabled)})),
    deployments:[], serverNames:new Map([[0,'单条导入'],...sources.map(s=>[s.id,s.name])]),
  }) : new Set()
  for (const choice of form.querySelectorAll('[data-follow]')) choice.onchange = () => {
    if (choice.checked) followed.add(+choice.dataset.follow)
    else followed.delete(+choice.dataset.follow)
    externalPicker.querySelector('[type=search]').dispatchEvent(new Event('input'))
  }
  function update() {
    const live = form.elements.source.value === 'live'
    const hint = form.querySelector('[data-explain]')
    hint.className = live ? 'muted' : 'warn'
    hint.textContent = live ? '发布最近成功部署的配置。停用或删除的节点会从订阅中移除。'
      : '已启用的草稿会立即进入订阅，未部署的改动可能导致连接失败。'
    const scope = form.elements.scope.value
    picker.hidden = scope !== 'fixed'
    form.querySelector('[data-managed]').hidden = scope === 'none'
    form.querySelector('[data-template]').hidden = scope === 'none'
    form.querySelector('[data-scope]').textContent = {
      all:'自动包含全部启用的托管节点，以后新增的托管节点也会加入。',
      fixed:'仅包含勾选的托管节点，全选后也不会自动加入新节点。',
      none:'不包含托管节点。可整组跟随订阅源或手动选择外部节点。',
    }[scope]
  }
  form.onchange = update
  update()
  // Keep server-side validation messages in view even with a long list.
  form.insertBefore(box.querySelector('.error'), form.lastElementChild)
  form.elements.name.focus()
}

function addressWarning(base) {
  const { hostname, protocol } = new URL(base)
  if (/^(?:localhost\.?|127\..*|0\.0\.0\.0|\[::1?\])$/i.test(hostname)) {
    return '此地址指向本机。手机或其他设备使用前，请设置它们能访问的订阅地址。'
  }
  return protocol === 'http:' ? '当前地址使用明文 HTTP。跨网络传输订阅凭据时请使用 HTTPS。' : ''
}

function editAddress({ baseURL, api, esc, toast, refresh }) {
  const box = formDialog('订阅地址设置', `
    <label>订阅基础地址<input name="base" type="url" inputmode="url" autocomplete="off" spellcheck="false"
      value="${esc(baseURL)}" placeholder="https://panel.example.com"></label>
    <p class="muted">所有订阅共用该地址，可包含端口和路径前缀。留空使用当前面板地址。</p>
    <div class="sub-example"><small>链接示例</small><p class="mono"></p></div>
    <p class="warn" data-warning></p>
    <p class="muted">更改地址不会更新客户端已保存的链接。可到<a href="#/domains" data-domains>域名管理</a>设置订阅专用域名和证书。</p>`,
    async ({ base }) => {
      validate(base)
      await api(endpoint + '/base-url', { method:'PUT', body:{ base_url:base.trim() } })
      toast('订阅地址已保存')
      await refresh()
    })
  box.querySelector('[data-domains]').onclick=()=>box.close()
  function validate(value) {
    const base = (value.trim() || location.origin).replace(/\/+$/, '')
    let url
    try { url = new URL(base) } catch {}
    if (!url || !/^https?:\/\//i.test(base) || url.username || url.password || /[?#\\]/.test(base)) {
      throw Error('请输入 HTTP 或 HTTPS 地址，请勿包含凭据、查询参数或片段')
    }
    return base
  }
  const input = box.querySelector('input')
  const hint = box.querySelector('[data-warning]')
  const example = box.querySelector('.sub-example p')
  input.oninput = () => {
    try {
      const base = validate(input.value)
      hint.textContent = addressWarning(base)
      example.textContent = base + '/sub/••••••••'
    } catch(e) {
      hint.textContent = e.message
      example.textContent = '—'
    }
  }
  input.oninput()
  input.focus()
}

// Keep the bearer URL out of the DOM and generate QR images only via the controller.
function share(item, format, qr, ctx) {
  const { base, copyText, esc, warning } = ctx
  const query = format ? '?format=' + format : ''
  const params = new URLSearchParams()
  if (format) params.set('format', format)
  if (!ctx.baseURL) params.set('origin', location.origin)
  const suffix=params.size ? '?' + params : ''
  if (qr) {
    const box = modal(item.name + ' · 订阅二维码', `<div class="stack sub-qr">
      <span>${formats.find(([id]) => id === format)[1]}</span>
      ${warning ? `<p class="sub-warning">${esc(warning)}</p>` : ''}
      <img alt="订阅链接二维码" width="232" height="232" referrerpolicy="no-referrer">
      <p class="muted">由当前主控生成。二维码含访问凭据，请勿分享或公开截图。</p>
    </div>`)
    const img = box.querySelector('img')
    img.onerror = () => { img.replaceWith('二维码生成失败，请刷新后重试或直接复制链接') }
    img.src = endpoint + '/' + item.id + '/qr' + suffix
    box.addEventListener('close', () => img.remove(), { once:true })
    return
  }
  const copy = async () => {
    try {
      const {link} = await ctx.api(endpoint+'/'+item.id+'/link'+suffix,{method:'POST'})
      if(!link?.startsWith(base+'/sub/')) throw Error('订阅地址已变化，请刷新后核对')
      await copyText(link)
    } catch(e) {ctx.toast(e.message)}
  }
  if (!warning) return copy()
  const box = modal('确认订阅地址', `<div class="stack">
    <p class="mono sub-example">${esc(base)}/sub/••••••••${query}</p>
    <p>${esc(warning)}</p>
    <div class="row end"><button data-continue>继续复制</button><button class="pri" data-address>修改地址</button></div>
  </div>`)
  box.querySelector('[data-address]').onclick = () => editAddress(ctx)
  box.querySelector('[data-continue]').onclick = async () => {
    await copy()
    box.close()
  }
}

function nodeList(nodes, { serverNames, sources=[], esc }) {
  if (!nodes.length) return '<p class="muted">订阅范围内暂无节点。</p>'
  const sourceNames = new Map(sources.map(s=>[s.id,s.name]))
  return [true, false].map(included => {
    const group = nodes.filter(n => n.included === included)
    if (!group.length) return ''
    return `<section class="sub-node-list">
      <h3>${included ? '已包含' : '暂未发布'} · ${group.length}</h3>
      ${group.map(n => `<div>
        <div><b>${esc(n.name || '节点 #' + n.id)}</b>
          <small>${esc([n.imported ? sourceNames.get(n.source_id) || '外部节点' : serverNames.get(n.server_id), n.protocol, n.port].filter(Boolean).join(' · '))}</small></div>
        <span class="${included ? 'muted' : 'sub-caution'}">${esc(n.reason || (included ? '已包含' : '暂未发布'))}</span>
      </div>`).join('')}
    </section>`
  }).join('')
}

function preview(item, format, { api, copyText }) {
  const box = modal(item.name + ' · 配置预览', `<div class="stack sub-preview">
    <div class="between">
      <select aria-label="预览格式">${formats.slice(1).filter(([k]) => !item.imports_only || k==='v2ray').map(([k, l]) => `<option value="${k}">${l}</option>`).join('')}</select>
      <button data-copy disabled>${copyIcon}复制内容</button>
    </div>
    <p class="muted">${format ? '' : '自动识别由客户端决定，这里默认预览 Clash。'}配置中含节点凭据，请勿公开。</p>
    <pre tabindex="0" aria-live="polite"></pre>
  </div>`)
  const select = box.querySelector('select')
  const copy = box.querySelector('[data-copy]')
  const content = box.querySelector('pre')
  select.value = format || 'clash'
  let request = 0
  async function load() {
    const current = ++request
    copy.disabled = true
    content.textContent = '正在读取配置…'
    try {
      const data = await api(endpoint + '/' + item.id + '/preview?format=' + select.value)
      if (current !== request || !box.open || !content.isConnected) return
      content.textContent = data.content || '当前格式没有可用内容'
      copy.disabled = !data.content
    } catch (e) {
      if (current === request) content.textContent = e.message
    }
  }
  copy.onclick = async () => {
    await copyText(content.textContent)
    copy.textContent = '已复制'
  }
  box.addEventListener('close', () => { request++; content.remove() }, { once:true })
  select.onchange = () => { copy.innerHTML = copyIcon + '复制内容'; load() }
  load()
}

function confirmChange(item, rotate, { api, esc, toast, refresh }) {
  const action = rotate ? '轮换链接' : '删除订阅'
  const box = formDialog(action, `<p>确认${rotate ? '为' : '删除'}「${esc(item.name)}」${rotate ? '生成新链接' : ''}？</p>
    <p class="muted">${rotate ? '旧链接和二维码将立即失效。请将新链接重新导入所有设备。若曾泄露配置，还需更换节点凭据并部署。'
      : '此订阅链接将失效。已创建的节点仍然保留，删除后无法恢复原链接。'}</p>`,
    async () => {
      await api(endpoint + '/' + item.id + (rotate ? '/rotate?summary=1' : ''), { method:rotate ? 'POST' : 'DELETE' })
      toast(rotate ? '已轮换，请重新复制订阅链接' : '订阅已删除')
      await refresh()
    }, '确认' + action)
  if (!rotate) box.querySelector('button[type=submit]').className = 'del'
}

function subscriptionCard(item, ctx) {
  const { esc, icon } = ctx
  const fixed = scopeIDs(item).length > 0
  const external = scopeIDs(item, 'import_ids').length
  const followed = scopeIDs(item, 'source_ids').length
  const scope = item.imports_only ? '仅外部节点' : (fixed ? '手动选择' : '动态全部') + ' · ' + (item.deployed_only ? '已部署版' : '当前草稿')
  const expired = item.expire_at && item.expire_at * 1000 < Date.now()
  return `<article class="card sub-card" data-id="${item.id}" data-version="${item.deployed_only ? 'live' : 'draft'}">
    <div class="sub-heading">
      <span class="badge">${icon('subs')}</span>
      <div><h2>${esc(item.name)}</h2><small>${scope}${followed ? ' · 跟随 '+followed+' 组':''}${external ? ' · 单选 ' + external : ''}</small></div>
      <button data-op="edit" class="plain">${icon('edit')}编辑</button>
    </div>
    ${ctx.legacyLinks?.has(item.id)?'<p class="warn">此订阅使用旧版短令牌。建议轮换链接并更新设备。</p>':''}
    ${item.expire_at && !expired ? `<small>${icon('clock')} 链接到期 · ${esc(new Date(item.expire_at*1000).toLocaleString('zh-CN'))}</small>` : ''}
    <p class="warn" data-limit ${expired ? '' : 'hidden'}>链接已到期，编辑订阅可修改有效期。</p>
    <button class="sub-summary" data-op="nodes" disabled>正在核对节点…</button>
    <div class="sub-share">
      <select aria-label="订阅格式">${item.imports_only ? '<option value="v2ray">V2Ray</option>' : formatOptions}</select>
      <button data-op="copy" class="pri">${copyIcon}复制链接</button>
      <button data-op="qr" aria-label="订阅二维码" title="订阅二维码">${qrIcon}</button>
    </div>
    <div class="sub-foot">
      <button data-op="preview">${icon('templates')}配置预览</button>
      <button data-op="rotate">${icon('refresh')}轮换链接</button>
      <button data-op="delete" class="del">删除</button>
    </div>
  </article>`
}

function wireCard(card, item, ctx) {
  const { api, esc, icon } = ctx
  const format = card.querySelector('select')
  if (scopeIDs(item,'import_ids').length || scopeIDs(item,'source_ids').length) format.value='v2ray'
  const summary = card.querySelector('[data-op=nodes]')
  let nodes
  let request = 0
  async function update() {
    const current = ++request
    summary.disabled = true
    try {
      const type = format.value || 'clash'
      const result = await api(`${endpoint}/${item.id}/preview?format=${type}&nodes_only=1`)
      if (request !== current || !card.isConnected) return
      nodes = result.nodes || []
      if (item.traffic_limit && result.used >= item.traffic_limit) {
        const limit = card.querySelector('[data-limit]')
        limit.hidden = false
        limit.textContent = '原有流量已用尽，请在编辑中检查限制。'
      }
      const published = nodes.filter(n => n.included)
      const count = published.length
      const pending = nodes.length - count
      const names = published.slice(0, 3).map(n => n.name).join('、')
      summary.innerHTML = `<span class="sub-stat">
        <span><i class="dot"></i>已包含 <b>${count}</b></span>
        <span class="${pending ? 'sub-caution' : ''}">暂未发布 <b>${pending}</b></span>
        ${format.value ? '' : '<small>以 Clash 为例</small>'}
      </span>
      <span class="sub-names">${count ? esc(names) + (count > 3 ? ' 等' : '') : '暂无可用节点'}</span>
      ${icon('next')}`
    } catch {
      if (request !== current) return
      nodes = null
      summary.textContent = '节点状态读取失败，点击重试'
    } finally {
      if (request === current) summary.disabled = false
    }
  }
  format.onchange = update
  card.onclick = event => {
    const op = event.target.closest('[data-op]')?.dataset.op
    if (op === 'nodes') {
      if (!nodes) return update()
      const detail = format.value ? format.selectedOptions[0].textContent : '自动识别使用客户端对应的格式，以下以 Clash 为例。'
      modal(item.name + ' · 节点明细', `<div class="stack"><p class="muted">${esc(detail)}</p>${nodeList(nodes, ctx)}</div>`)
    }
    if (op === 'edit') editSubscription(item, ctx)
    if (op === 'preview') preview(item, format.value, ctx)
    if (op === 'copy' || op === 'qr') return share(item, format.value, op === 'qr', ctx)
    if (op === 'rotate' || op === 'delete') confirmChange(item, op === 'rotate', ctx)
  }
  return update
}

export async function renderSubscriptions(host, ctx) {
  const { subs = [], servers = [], sources = [], esc, icon } = ctx
  const base = (ctx.baseURL || location.origin).replace(/\/+$/, '')
  const warning = addressWarning(base)
  const view = { ...ctx, base, warning, serverNames: new Map(servers.map(s => [s.id, s.name])) }
  host.innerHTML = `<div class="stack sub-center">
    <div class="between sub-tools">
      <button class="sub-base" data-address>
        ${icon('settings')}<span>订阅地址</span><span class="mono">${esc(base)}</span>${icon('edit')}
      </button>
      <div class="row src-tools"><button data-source-op="add">${icon('down')}导入订阅源</button>
        ${subs.length ? `<button data-new class="pri">${icon('plus')}新建订阅</button>` : ''}</div>
    </div>
    ${sources.length ? `<details class="sub-security src-directory" ${!subs.length?'open':''}>
      <summary>${icon('subs')} 外部订阅源 · ${sources.length} 个 <small>${sources.some(s=>s.error)?'有刷新失败的来源':'查看同步状态和管理来源'}</small></summary>
      <p>整组跟随会自动包含新增线路。也可在<a href="#/inbounds">节点管理</a>查看每条线路，或编辑现有订阅选择其发布范围。</p>
      ${sources.map(s=>`<div data-src="${s.id}">${sourceHeading(s,true)}</div>`).join('')}
    </details>` : ''}
    ${warning ? `<div class="sub-warning">${icon('certs')}<span>${esc(warning)}</span><button data-address>修改地址</button></div>` : ''}
    <details class="sub-security">
      <summary>${icon('certs')} 订阅链接保护 <small>随机令牌 · 无效请求限流</small></summary>
      <p>新建和轮换的链接使用 192 位随机令牌。同一来源一分钟内累计 12 次无效尝试后会暂时受限。遇到 429 请等待后再更新。</p>
      <p>链接和二维码都能读取节点凭据。建议每台设备单独建订阅，使用 HTTPS，临时链接可设到期时间。泄露后立即轮换链接，并更换已导出的节点凭据。</p>
    </details>
    ${subs.length
      ? `<div class="sub-grid">${subs.map(item => subscriptionCard(item, view)).join('')}</div>`
      : `<div class="card empty sub-empty"><span class="badge teal">${icon('subs')}</span>
        <h2>创建第一条订阅</h2>
        <p>按用途把节点分成日常、备用或测试订阅。<br>节点变更后，设备刷新原链接即可。</p>
        <button data-new class="pri">${icon('plus')}新建订阅</button></div>`}
  </div>`
  for (const b of host.querySelectorAll('[data-address]')) b.onclick = () => editAddress(view)
  for (const b of host.querySelectorAll('[data-new]')) b.onclick = () => editSubscription({}, view)
  for (const b of host.querySelectorAll('[data-source-op]')) b.onclick = () =>
    sourceAction(b, sources, ctx.refresh, s=>editSubscription({name:s.name,imports_only:true,source_ids:[s.id]},view))
  const cards = [...host.querySelectorAll('.sub-card')]
  const pending = cards.map((card, i) => wireCard(card, subs[i], view))
  // Bound concurrent requests when a large set of legacy subscriptions exists.
  async function worker() {
    while (host.isConnected && pending.length) await pending.shift()()
  }
  await Promise.all(Array.from({ length: Math.min(3, pending.length) }, worker))
}
