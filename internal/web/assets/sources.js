import { api, esc, formDialog, icon, modal, toast } from './ui.js'

const endpoint = '/api/sources'
const intervals = new Map([[0,'仅手动刷新'],[1,'每 1 小时'],[6,'每 6 小时'],[12,'每 12 小时'],[24,'每天'],[48,'每 2 天'],[168,'每周']])
const date = at => new Date(at*1000).toLocaleString('zh-CN', {month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false})

export function sourceHeading(s, create=false) {
  const busy = s.refreshing
  const status = busy ? '刷新中' : !s.enabled ? '已停用' : s.error ? '刷新失败' : '已同步'
  return `<div class="src-heading">
    <div class="src-title">
      <div class="row"><strong>${esc(s.name)}</strong><span class="tag ${!busy && s.enabled && !s.error?'on':''}">${status}</span>
        <small>${s.count} 个节点${s.skipped ? ' · 跳过 '+s.skipped+' 条':''}</small></div>
      <p class="muted">${esc(s.host)} · ${intervals.get(s.interval_hours) || '手动'}
        ${s.last_success ? ' · 上次成功 '+date(s.last_success) : ''}${s.next_refresh && s.enabled ? ' · 下次 '+date(s.next_refresh) : ''}</p>
    </div>
    <div class="row src-actions">
      ${create && s.enabled ? '<button data-source-op="create">整组建订阅</button>' : ''}
      <button data-source-op="refresh" ${busy || !s.enabled?'disabled':''}>${icon('refresh')}刷新</button>
      <button data-source-op="edit" ${busy?'disabled':''}>编辑</button>
      <button class="del plain" data-source-op="remove" ${busy?'disabled':''}>移除</button>
    </div>
    ${s.error ? `<p class="warn">${s.last_try?date(s.last_try)+' · ':''}${esc(s.error)}。已保留上次成功的节点。</p>` : ''}
    ${!s.enabled ? '<p class="muted">已暂停刷新和发布。编辑此来源可重新启用。</p>' : ''}
  </div>`
}

function previewList(data) {
  return `<div class="between"><strong>预览 · ${esc(data.host)}</strong><span class="tag on">可导入 ${data.count} 个</span></div>
    ${data.skipped ? `<p class="warn">已跳过 ${data.skipped} 条重复、无效或不兼容的配置。若数量不符，请尝试通用 Base64 格式。</p>` : ''}
    <ul class="src-preview">${data.nodes.map(n=>`<li>
      <div><strong>${esc(n.name)}</strong><small>${esc(n.address.includes(':')?'['+n.address+']':n.address)}:${n.port}</small></div>
      <small>${esc([n.protocol,n.transport,n.security].filter(Boolean).join(' · ').toUpperCase())}</small>
    </li>`).join('')}</ul>
    <p class="muted">请在 2 分钟内确认。导入后可在「我的订阅」整组跟随或按条勾选，与自建节点共用一条自动识别客户端的链接。</p>`
}

// The URL stays in a masked input and the POST/PUT body. It is never used as
// a link, a query parameter, a saved default, or a browser storage key.
export function sourceEditor(refresh, item, initial='') {
  const edit = !!item
  const box = modal(edit?'编辑订阅源':'导入订阅源', `<form class="stack src-editor">
    <p class="muted">从其他服务商的订阅获取节点。支持通用链接列表、Base64 及部分 Clash 和 sing-box 配置。无需接入 VPS。</p>
    <label>${edit ? '更换订阅地址（留空保留原地址）' : '订阅地址'}
      <input type="password" name="url" autocomplete="new-password" spellcheck="false" autocorrect="off" autocapitalize="off"
        placeholder="${edit?'当前来源 · '+esc(item.host):'粘贴 https:// 开头的完整订阅地址'}" maxlength="4096" ${edit?'':'required'}>
    </label>
    <p class="muted">仅使用可信来源。点击预览后，主控会请求该地址。保存后仅显示主机名，完整地址将保存在主控数据库和备份中。</p>
    <div class="grid2">
      <label>来源名称<input name="name" maxlength="64" value="${esc(item?.name)}" placeholder="如 日常线路" autocomplete="off"></label>
      <label>更新频率<select name="interval">${[...intervals].map(([hours,label])=>`<option value="${hours}" ${hours===(item?.interval_hours??24)?'selected':''}>${label}</option>`).join('')}</select></label>
    </div>
    ${edit ? `<label><input name="active" type="checkbox" ${item.enabled?'checked':''}> 启用此来源，允许刷新和发布</label>
      <p class="muted">停用后保留节点并暂停发布。更换地址会替换该组节点，所有跟随此来源的订阅将同步变化。</p>` : ''}
    <div class="stack" data-preview aria-live="polite" hidden></div>
    <div class="row end"><button type="button" data-cancel>取消</button><button type="submit" class="pri"></button></div>
  </form>`)
  const form = box.querySelector('form')
  const { url, name, interval, active } = form.elements
  url.value = initial
  const submit = form.querySelector('[type=submit]')
  const result = form.querySelector('[data-preview]')
  const error = box.querySelector('.error')
  form.insertBefore(error, form.lastElementChild)
  let checksum = '', verified = '', pending = false
  const reset = () => {
    checksum = verified = ''
    result.hidden = true
    result.replaceChildren()
    error.textContent = ''
    submit.textContent = edit && !url.value.trim() ? '保存修改' : '预览节点'
  }
  url.oninput = reset
  form.querySelector('[data-cancel]').onclick = () => box.close()
  box.addEventListener('close',()=>{ url.value = verified = checksum = '' },{once:true})
  form.onsubmit = async e => {
    e.preventDefault()
    if (pending) return
    const target = url.value.trim()
    if (!edit && !target) return error.textContent = '请粘贴完整的 HTTPS 订阅地址'
    if (target && !/^https:\/\//i.test(target)) return error.textContent = '订阅源需使用 HTTPS。单个节点请在「节点管理」点「导入链接」。'
    error.textContent = ''
    const preview = target && (!checksum || verified!==target)
    pending = submit.disabled = url.readOnly = true
    const original = submit.textContent
    submit.textContent = preview ? '正在获取节点…' : '正在保存…'
    try {
      if (preview) {
        const {data} = await api(endpoint+'/preview',{method:'POST',body:{url:target}})
        if (!box.open || !form.isConnected) return
        verified = target
        checksum = data.checksum
        if (!name.value.trim()) name.value = data.host.slice(0,name.maxLength)
        result.hidden = false
        result.innerHTML = previewList(data)
        submit.textContent = edit ? '确认替换' : '确认导入'
        submit.scrollIntoView({block:'nearest'})
        return
      }
      if (!name.value.trim() || name.value.includes('://')) {
        error.textContent='请填写来源名称，不要使用链接'
        name.focus()
        return
      }
      const body = {name:name.value.trim(),interval_hours:Number(interval.value)}
      if (edit) body.enabled = active.checked
      if (target) Object.assign(body,{url:target,checksum})
      if (edit && item.enabled && !body.enabled && !confirm('停用后，此来源的所有节点将停止发布，确认停用？')) return
      const {data} = await api(endpoint+(edit?'/'+item.id:''),{method:edit?'PUT':'POST',body})
      if (!box.open || !form.isConnected) return
      url.value = verified = checksum = ''
      box.close()
      toast(edit?'订阅源已更新':`已导入 ${data.count} 个节点，请在我的订阅中选择发布范围`)
      await refresh()
    } catch (err) {
      if (target && checksum) reset()
      error.textContent = err.message
    } finally {
      pending = submit.disabled = url.readOnly = false
      if (submit.textContent.endsWith('…')) submit.textContent = original
    }
  }
  reset()
  if (edit) name.focus()
  else url.focus()
}

export async function sourceAction(button, sources, refresh, create) {
  const op = button.dataset.sourceOp
  if (op==='add') return sourceEditor(refresh)
  const item = sources.find(s => s.id===Number(button.closest('[data-src]')?.dataset.src))
  if (!item || button.disabled) return
  if (op==='edit') return sourceEditor(refresh,item)
  if (op==='create') return create?.(item)
  const path = endpoint+'/'+item.id
  if (op==='remove') {
    const box = formDialog('移除订阅源', `<p>确认移除「${esc(item.name)}」及其中的 ${item.count} 个节点？</p>
      <p class="muted">这些节点将从面板的订阅中移除，客户端已保存的凭据仍可能有效。上游服务不受影响。若只想临时停用，请编辑此来源。</p>`,
      async () => {
        await api(path,{method:'DELETE',body:{confirm:true}})
        toast('订阅源已移除')
        await refresh()
      },'确认移除')
    box.querySelector('[type=submit]').className='del'
  } else if (op==='refresh') {
    button.disabled=true
    button.textContent='刷新中…'
    try {
      const {data}=await api(path+'/refresh',{method:'POST',body:{}})
      toast(`已刷新，共 ${data.count} 个节点`)
    } catch(err) {
      toast(err.message+'，已保留上次成功的节点')
    } finally {
      if (button.isConnected && !document.querySelector('#modal')?.open) await refresh()
      else if (button.isConnected) {
        button.disabled=false
        button.textContent='刷新'
      }
    }
  }
}
