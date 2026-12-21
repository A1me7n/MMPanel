import { formDialog, modal } from './ui.js'
import { openDelivery } from './delivery.js'
import { sourceAction, sourceHeading, hasSourcePolicy } from './sources.js'

const endpoint = '/api/subscriptions'
const mainFormats = [['clash', 'Clash / Mihomo'], ['singbox', 'sing-box'], ['v2ray', 'V2Ray']]
const formats = [['', '自动识别'], ...mainFormats, ['surge', 'Surge'], ['loon', 'Loon'], ['qx', 'Quantumult X']]
const labels = new Map(formats)
function composition(item) {
  if (item.imports_only) return 'external'
  return scopeIDs(item,'import_ids').length || scopeIDs(item,'source_ids').length ? 'mixed' : 'managed'
}
const sourceLabels = {mixed:'自建 + 外部',managed:'仅自建',external:'仅外部'}
function formatOptions(item, auto=false) {
  const available = composition(item)==='managed' ? formats : formats.slice(0,mainFormats.length+1)
  return available.slice(auto?0:1).map(([key,label])=>`<option value="${key}">${label}</option>`).join('')
}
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
    <p class="sub-combine" data-combine aria-live="polite"></p>
    <fieldset class="sub-switch" data-managed>
      <legend>自建节点发布版本</legend>
      <label><input type="radio" name="source" value="live" ${deployed ? 'checked' : ''}>已部署版</label>
      <label><input type="radio" name="source" value="draft" ${deployed ? '' : 'checked'}>当前草稿</label>
      <p data-explain></p>
    </fieldset>
    <fieldset class="sub-switch sub-scope">
      <legend>自建节点范围</legend>
      <label><input type="radio" name="scope" value="all" ${ids.length || importsOnly ? '' : 'checked'}>动态全部</label>
      <label><input type="radio" name="scope" value="fixed" ${ids.length ? 'checked' : ''}>手动选择</label>
      ${hasImports ? `<label><input type="radio" name="scope" value="none" ${importsOnly ? 'checked' : ''}>仅外部节点</label>` : ''}
      <p class="muted" data-scope></p>
    </fieldset>
    <div data-picker></div>
    ${hasImports ? `<section class="sub-imports">
      <strong>外部节点</strong>
      <p class="muted">勾选后与上方选择的自建节点合并到同一条订阅。外部节点的变化立即生效，不计入 VPS 流量。</p>
      ${sourceChoices.size ? `<div class="src-follow">
        <strong>整组跟随订阅源</strong>
        <p class="muted">自动跟随新增节点，并按来源规则分组排序。取消整组跟随后可选择单条，筛选和重命名仍生效。保存后可在预览查看结果。</p>
        ${[...sourceChoices.values()].map(s=>`<label>
          <input type="checkbox" data-follow="${s.id}" ${followed.has(s.id)?'checked':''}>
          <span>${esc(s.name)}</span><small>${s.removed?'已移除':s.enabled?s.count+' 个节点'+(hasSourcePolicy(s)?' · 有规则':''):'已停用'}</small>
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
    const mode = scope==='none' ? 'external' : followed.size || external.size ? 'mixed' : 'managed'
    form.querySelector('[data-combine]').innerHTML = `<strong>${sourceLabels[mode]}</strong>
      ${mode==='managed' && hasImports?'下方勾选订阅源或单条外部节点即可合并。':'保存后共用一条链接，按客户端自动选择格式。'}`
    form.querySelector('[data-scope]').textContent = {
      all:'自动包含全部启用的自建节点，以后新增的自建节点也会加入。',
      fixed:'仅包含勾选的自建节点，全选后也不会自动加入新节点。',
      none:'不包含自建节点。可整组跟随订阅源或手动选择外部节点。',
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
function share(item, format, qr, ctx, device=0) {
  const { base, copyText, esc, warning } = ctx
  const query = format ? '?format=' + format : ''
  const params = new URLSearchParams()
  if (device) params.set('device',String(device))
  if (format) params.set('format', format)
  if (!ctx.baseURL) params.set('origin', location.origin)
  const suffix=params.size ? '?' + params : ''
  if (qr) {
    const box = modal(item.name + ' · 订阅二维码', `<div class="stack sub-qr">
      <span>${labels.get(format)}</span>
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
      <h3>${included ? '可导出' : '已跳过'} · ${group.length}</h3>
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
      <select aria-label="预览格式">${formatOptions(item)}</select>
      <button data-copy disabled>${copyIcon}复制内容</button>
    </div>
    <p class="muted">可切换预览格式，不会改变订阅链接。配置中含节点凭据，请勿公开。</p>
    <p data-preview-count class="muted"></p>
    <pre tabindex="0" aria-live="polite"></pre>
  </div>`)
  const select = box.querySelector('select')
  const copy = box.querySelector('[data-copy]')
  const content = box.querySelector('pre')
  const count = box.querySelector('[data-preview-count]')
  select.value = format || 'clash'
  let request = 0
  async function load() {
    const current = ++request
    copy.disabled = true
    count.textContent = ''
    content.textContent = '正在读取配置…'
    try {
      const data = await api(endpoint + '/' + item.id + '/preview?format=' + select.value)
      if (current !== request || !box.open || !content.isConnected) return
      const included=(data.nodes || []).filter(n=>n.included).length
      count.textContent=`可导出 ${included} 个 · 跳过 ${(data.nodes || []).length-included} 个`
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

// Inspect a format without changing the link selected on the underlying card.
function nodeDetails(item, format, ctx, read) {
  const box = modal(item.name + ' · 节点明细', `<div class="stack sub-details">
    <div class="between">
      <select aria-label="明细格式" data-reason-format>${formatOptions(item)}</select>
      <div class="row">
        <button data-format-preview>配置预览</button>
        <button data-format-copy class="pri">${copyIcon}复制此格式链接</button>
      </div>
    </div>
    <p class="muted">这里只核对当前格式。复制此格式链接会固定输出格式，自动识别链接仍可从订阅卡片复制。</p>
    <div class="stack" data-node-list aria-live="polite"></div>
  </div>`)
  const select = box.querySelector('[data-reason-format]')
  const list = box.querySelector('[data-node-list]')
  const copy = box.querySelector('[data-format-copy]')
  const config = box.querySelector('[data-format-preview]')
  select.value = format
  let seq=0
  async function load() {
    const current=++seq
    copy.disabled = config.disabled = true
    list.textContent = '正在核对节点…'
    try {
      const data = await read(select.value)
      if (seq!==current || !box.open || !list.isConnected) return
      const nodes = data.nodes || []
      list.innerHTML = nodeList(nodes,ctx)
      copy.disabled = config.disabled = false
    } catch {
      if (seq!==current || !box.open || !list.isConnected) return
      list.innerHTML = '<button>读取失败，点击重试</button>'
      list.querySelector('button').onclick = load
    }
  }
  select.onchange = load
  copy.onclick = () => share(item,select.value,false,ctx)
  config.onclick = () => preview(item,select.value,ctx)
  load()
}

function confirmChange(item, rotate, { api, esc, toast, refresh }) {
  const action = rotate ? '轮换链接' : '删除订阅'
  const box = formDialog(action, `<p>确认${rotate ? '为' : '删除'}「${esc(item.name)}」${rotate ? '生成新链接' : ''}？</p>
    <p class="muted">${rotate ? '原主链接和二维码立即失效。独立设备链接不受影响。若曾泄露配置，还需更换节点凭据并部署。'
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
  const mode = composition(item)
  const scope = [item.imports_only ? '' : (fixed ? '自建单选' : '动态全部') + ' · ' + (item.deployed_only ? '已部署版' : '当前草稿'),
    followed ? '跟随 '+followed+' 组' : '',external ? '外部单选 '+external : ''].filter(Boolean).join(' · ')
  const expired = item.expire_at && item.expire_at * 1000 < Date.now()
  return `<article class="card sub-card" data-id="${item.id}" data-version="${item.deployed_only ? 'live' : 'draft'}" data-composition="${mode}">
    <div class="sub-heading">
      <span class="badge">${icon('subs')}</span>
      <div><div class="row"><h2>${esc(item.name)}</h2><span class="tag sub-mode">${sourceLabels[mode]}</span></div><small>${scope}</small></div>
      <button data-op="edit" class="plain">${icon('edit')}编辑</button>
    </div>
    <div class="between sd-access"><small>${item.paused?'已暂停下载':item.alerts?'访问提醒已开启':'按需配置访问提醒'}</small><button data-op="access">${icon('clock')}设备与记录</button></div>
    ${ctx.legacyLinks?.has(item.id)?'<p class="warn">此订阅使用旧版短令牌。建议轮换链接并更新设备。</p>':''}
    ${item.expire_at && !expired ? `<small>${icon('clock')} 链接到期 · ${esc(new Date(item.expire_at*1000).toLocaleString('zh-CN'))}</small>` : ''}
    <p class="warn" data-limit ${expired ? '' : 'hidden'}>链接已到期，编辑订阅可修改有效期。</p>
    <div class="sub-summary">
      <div class="sub-columns"><span>格式与明细</span><span>可导出</span><span>跳过</span></div>
      <div data-formats aria-live="polite" class="muted">正在核对节点…</div>
    </div>
    <div class="sub-share">
      <select aria-label="订阅格式">${formatOptions(item,true)}</select>
      <button data-op="copy" class="pri">${copyIcon}复制链接</button>
      <button data-op="qr" aria-label="订阅二维码" title="订阅二维码">${qrIcon}</button>
    </div>
    <small data-share-hint></small>
    <div class="sub-foot">
      <button data-op="preview">${icon('templates')}配置预览</button>
      <button data-op="rotate">${icon('refresh')}轮换链接</button>
      <button data-op="delete" class="del">删除</button>
    </div>
  </article>`
}

function wireCard(card, item, ctx) {
  const { api, icon } = ctx
  const format = card.querySelector('.sub-share select')
  const hint = card.querySelector('[data-share-hint]')
  const summary = card.querySelector('[data-formats]')
  const stats = new Map()
  const cache = new Map()
  let request = 0
  function read(type) {
    const existing = cache.get(type)
    if (existing && existing.until > Date.now()) return existing.value
    const value = api(`${endpoint}/${item.id}/preview?format=${type}&nodes_only=1`).then(result => {
      if (item.traffic_limit && result.used >= item.traffic_limit) {
        const limit = card.querySelector('[data-limit]')
        limit.hidden = false
        limit.textContent = '原有流量已用尽，请在编辑中检查限制。'
      }
      // One response provides all three totals. Detailed reasons are fetched
      // only when requested and are never read from a public bearer URL.
      for (const [key,counts] of Object.entries(result.formats || {})) stats.set(key,counts)
      const nodes = result.nodes || []
      const included = nodes.filter(n=>n.included).length
      stats.set(type, {included, skipped:nodes.length-included})
      return result
    }).catch(error => { cache.delete(type); throw error })
    cache.set(type,{value,until:Date.now()+30000})
    return value
  }
  function paint() {
    const type = format.value
    const rows = mainFormats.slice()
    if (type && !rows.some(([key])=>key===type)) rows.push([type,labels.get(type)])
    summary.innerHTML = rows.map(([key,label]) => {
      const counts=stats.get(key)
      return `<button data-op="nodes" data-format="${key}" data-selected="${key===type}"
        aria-label="${label} · ${counts ? '可导出 '+counts.included+' 个，跳过 '+counts.skipped+' 个' : '查看明细'}">
        <span>${label}</span>
        <b>${counts?.included ?? '—'}</b>
        <span class="${counts?.skipped?'sub-caution':''}">${counts?.skipped ?? '—'}</span>${icon('next')}
      </button>`
    }).join('')
    const selected=stats.get(type)
    hint.textContent = !type ? '同一链接按客户端自动选择格式，点击上方格式查看明细。'
      : selected?.included===0 ? '此格式暂无可用节点，点击上方格式查看原因。'
      : '复制和扫码将固定为 '+labels.get(type)+' 格式。'
  }
  async function update() {
    const current = ++request
    const type = format.value || 'clash'
    if (stats.size) paint()
    if (stats.has(type)) return
    try {
      await read(type)
      if (current === request && card.isConnected) paint()
    } catch {
      if (current === request) summary.innerHTML='<button data-op="retry">节点统计读取失败，点击重试</button>'
    }
  }
  format.onchange = update
  card.onclick = event => {
    const button = event.target.closest('[data-op]')
    const op = button?.dataset.op
    if (op === 'retry') return update()
    if (op === 'nodes') return nodeDetails(item,button.dataset.format,ctx,read)
    if (op === 'access') return openDelivery(item,ctx,(device,qr)=>share(item,format.value,qr,ctx,device))
    if (op === 'edit') editSubscription(item, ctx)
    if (op === 'preview') {
      const best = mainFormats.find(([key])=>stats.get(key)?.included)
      return preview(item,format.value || best?.[0] || 'clash',ctx)
    }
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
      <p>链接和二维码都能读取节点凭据。建议使用 HTTPS，为支持的自建节点在「设备与记录」中分配独立凭据。主链接泄露时请轮换主链接并更换已导出的节点凭据。设备丢失时请撤销对应设备并复核部署。</p>
    </details>
    ${subs.length
      ? `<div class="sub-grid">${subs.map(item => subscriptionCard(item, view)).join('')}</div>`
      : `<div class="card empty sub-empty"><span class="badge teal">${icon('subs')}</span>
        <h2>创建第一条订阅</h2>
        <p>自建与外部节点可以共用一条链接。<br>客户端更新订阅时自动获取对应格式。</p>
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
