import { api, esc, formDialog, icon, modal, toast } from './ui.js'

const endpoint = '/api/sources'
const intervals = new Map([[0,'仅手动刷新'],[1,'每 1 小时'],[6,'每 6 小时'],[12,'每 12 小时'],[24,'每天'],[48,'每 2 天'],[168,'每周']])
const date = at => new Date(at*1000).toLocaleString('zh-CN', {month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false})
const fullDate = at => new Date(at*1000).toLocaleString('zh-CN',{dateStyle:'medium',timeStyle:'short',hour12:false})
const size = value => {
  const units = ['B','KiB','MiB','GiB','TiB','PiB','EiB']
  let i = 0
  while (i<units.length-1 && value>=1024) { value/=1024; i++ }
  return Number(value.toFixed(2))+' '+units[i]
}

export function sourceUsage(s) {
  const u=s.usage
  if (!u) return '<p class="muted">上游未提供用量或到期信息</p>'
  const parts=[]
  const percent=u.total>0 && u.used!=null ? u.used/u.total*100 : null
  if (u.remaining!=null) parts.push('剩余 '+size(u.remaining))
  if (u.used!=null) parts.push('已用 '+size(u.used)+(percent==null?'':'（'+Number(percent.toFixed(1))+'%）'))
  else {
    if (u.upload!=null) parts.push('上传 '+size(u.upload))
    if (u.download!=null) parts.push('下载 '+size(u.download))
  }
  if (u.total>0) parts.push('总量 '+size(u.total))
  else if (u.total===0) parts.push('未标明流量上限')
  const left=u.expire-Date.now()/1000
  if (u.expire) parts.push((left<=0?'已到期 ':'到期 ')+fullDate(u.expire))
  const warn=percent!=null && percent>=(s.alerts?.used_percent||100) || left<=(s.alerts?.expire_days||0)*86400
  return `<p class="${warn?'warn':'muted'}">上游 · ${parts.join(' · ')} <small>采集于 ${date(u.collected_at)}</small></p>`
}

export const hasSourcePolicy=s=>Object.keys(s.policy||{}).length>0
function changeText(c={}) {
  return [c.added && '新增 '+c.added,c.removed && '移除 '+c.removed,c.updated && '更新 '+c.updated,c.reordered && '顺序调整'].filter(Boolean).join(' · ') || '节点无变化'
}

export function sourceHeading(s, create=false) {
  const busy = s.refreshing
  const status = busy ? '刷新中' : !s.enabled ? '已停用' : s.error ? '刷新失败' : '已同步'
  return `<div class="src-heading">
    <div class="src-title">
      <div class="row"><strong>${esc(s.name)}</strong><span class="tag ${!busy && s.enabled && !s.error?'on':''}">${status}</span>
        <small>${s.count} 个节点${s.skipped ? ' · 跳过 '+s.skipped+' 条':''}</small>
        ${hasSourcePolicy(s)?'<span class="tag">发布规则生效中</span>':''}</div>
      <p class="muted">${esc(s.host)} · ${intervals.get(s.interval_hours) || '手动'}
        ${s.last_success ? ' · 上次成功 '+date(s.last_success) : ''}${s.next_refresh && s.enabled ? ' · 下次 '+date(s.next_refresh) : ''}</p>
      ${sourceUsage(s)}
      ${s.history?.length?`<p class="muted">${s.restored_from?'已恢复 '+date(s.restored_from)+' 版本':'上次刷新'} · ${changeText(s.changes)}</p>`:''}
    </div>
    <div class="row src-actions">
      ${create && s.enabled ? '<button data-source-op="create">整组建订阅</button>' : ''}
      <button data-source-op="refresh" ${busy || !s.enabled?'disabled':''}>${icon('refresh')}刷新</button>
      <button data-source-op="rules" ${busy?'disabled':''}>规则与提醒</button>
      <button data-source-op="history" ${busy?'disabled':''}>版本历史</button>
      <button data-source-op="edit" ${busy?'disabled':''}>编辑</button>
      <button class="del plain" data-source-op="remove" ${busy?'disabled':''}>移除</button>
    </div>
    ${s.error ? `<p class="warn">${s.last_try?date(s.last_try)+' · ':''}${esc(s.error)}。已保留上次成功的节点。</p>` : ''}
    ${!s.enabled ? '<p class="muted">已暂停刷新和发布。编辑此来源可重新启用。</p>' : ''}
  </div>`
}

function previewList(data) {
  return `<div class="between"><strong>预览 · ${esc(data.host)}</strong><span class="tag on">可导入 ${data.count} 个</span></div>
    ${sourceUsage(data)}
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
      <p class="muted">停用后保留节点并暂停发布。更换地址会替换该组节点并清除原地址的版本历史，保留发布规则和提醒设置。</p>` : ''}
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

export function sourceRuleFields(item) {
  const p=item.policy||{}
  const field=(name,title,hint,list=false)=>`<label>${title}<input name="${name}" value="${esc(list?p[name]?.join(', '):p[name])}" maxlength="${list?2100:64}" placeholder="${hint}"></label>`
  const select=(name,title,choices)=>`<label>${title}<select name="${name}">${choices.map(([value,label])=>`<option value="${value}" ${p[name]===value?'selected':''}>${label}</option>`).join('')}</select></label>`
  return `<fieldset class="stack"><legend>发布筛选</legend>
    <p class="muted">影响整组和单条订阅，保留上游原始节点。每项用逗号分隔，命中其一即可，留空不限制。</p>
    <div class="grid2">
      ${field('include','名称包含','专线, IPLC',true)}
      ${field('exclude','排除关键词','过期, 测试',true)}
      ${field('regions','保留地区','HK, JP, SG',true)}
      ${field('protocols','保留协议','vless, trojan, hy2',true)}
    </div>
    <details><summary>地区和协议选项</summary>
      <p class="muted">地区由节点名称、代码和旗帜推测。支持 HK、TW、MO、JP、KR、SG、US、GB、CA、AU、DE、FR、NL、RU、IN、MY、TH、VN、TR、BR、CN 和 ZZ（其他）。</p>
      <p class="muted">协议可填 vless、vmess、trojan、ss、hysteria、hy2、tuic、anytls、socks、wireguard。</p>
    </details>
    <div class="grid2">
      ${field('replace','查找原文','区分大小写')}
      ${field('with','替换为','留空删除原文')}
      ${field('prefix','名称前缀','如 家用-')}
      ${field('suffix','名称后缀','如 -01')}
      ${select('group','分组标记',[['','不分组'],['region','按地区'],['protocol','按协议']])}
      ${select('sort','组内排序',[['','上游顺序'],['name','名称升序'],['name_desc','名称降序'],['port','端口升序'],['protocol','协议'],['region','地区']])}
    </div>
    <label><input type="checkbox" name="dedupe_name" ${p.dedupe_name?'checked':''}> 同来源重名只发布第一条</label>
    <p class="muted">相同连接始终去重。整组跟随时按分组和排序发布，分组名加在节点名称前。</p>
  </fieldset>
  <fieldset class="stack"><legend>上游套餐提醒</legend>
    ${sourceUsage(item)}
    <div class="grid2">
      <label>提前天数<input type="number" name="expire_days" min="0" max="365" value="${esc(item.alerts?.expire_days||0)}"></label>
      <label>已用流量达到（%）<input type="number" name="used_percent" min="0" max="100" value="${esc(item.alerts?.used_percent||0)}"></label>
    </div>
    <p class="muted">0 表示关闭。仅在上游返回对应数据后检查，使用系统通知渠道。手动来源请及时刷新用量。</p>
  </fieldset>`
}

export function sourceRuleValues(values) {
  const policy={}
  for (const key of ['include','exclude','regions','protocols']) {
    policy[key]=(values[key]||'').split(/[,，]/).map(s=>s.trim()).filter(Boolean)
  }
  for (const key of ['replace','with','prefix','suffix','group','sort']) policy[key]=values[key]||''
  policy.dedupe_name=!!values.dedupe_name
  return {policy,alerts:{expire_days:Number(values.expire_days||0),used_percent:Number(values.used_percent||0)}}
}

export function sourceRulePreview({nodes,formats}) {
  return `<strong>整组发布预览</strong>
    <p class="muted">通用 ${formats.v2ray.included} · Clash ${formats.clash.included} · sing-box ${formats.singbox.included}。下方以通用格式展示。</p>
    <ul class="src-preview">${nodes.map(n=>`<li><div>${esc(n.name)}<small>${esc(n.protocol)}</small></div>
      <small>${n.included?'发布':esc(n.reason)}</small></li>`).join('')}</ul>`
}

function sourceRules(refresh,item) {
  const path=endpoint+'/'+item.id
  const box=modal('规则与提醒 · '+item.name,`<form class="stack src-editor src-rules">
    ${sourceRuleFields(item)}
    <div data-preview class="stack" aria-live="polite" hidden></div>
    <div class="row end"><button type="button" data-clear>清空发布规则</button><button type="submit" class="pri">预览并检查</button></div>
  </form>`)
  const form=box.querySelector('form'), submit=form.querySelector('[type=submit]')
  const result=form.querySelector('[data-preview]'), error=box.querySelector('.error')
  form.insertBefore(error,form.lastElementChild)
  let preview=null
  const reset=()=>{
    preview=null
    result.hidden=true
    error.textContent=''
    submit.textContent='预览并检查'
  }
  form.oninput=reset
  form.querySelector('[data-clear]').onclick=()=>{
    for (const input of form.querySelectorAll('fieldset:first-child input,fieldset:first-child select')) {
      if (input.type==='checkbox') input.checked=false
      else input.value=''
    }
    reset()
  }
  form.onsubmit=async e=>{
    e.preventDefault()
    if (submit.disabled) return
    const values=sourceRuleValues(Object.fromEntries(new FormData(form)))
    const pending=form.querySelectorAll('fieldset,button')
    for (const el of pending) el.disabled=true
    error.textContent=''
    try {
      if (!preview) {
        preview=await api(path+'/rules-preview',{method:'POST',body:values})
        if (!box.open || !form.isConnected) return
        result.innerHTML=sourceRulePreview(preview)
        result.hidden=false
        submit.textContent='保存规则与提醒'
        submit.scrollIntoView({block:'nearest'})
        return
      }
      if (item.enabled && !preview.formats.v2ray.included && !confirm('当前规则下该订阅源没有可发布的节点，仍然保存？')) return
      await api(path,{method:'PUT',body:{...values,revision:preview.revision}})
      if (form.isConnected && box.open) box.close()
      toast('发布规则和提醒已保存')
      await refresh()
    } catch(err) { reset(); error.textContent=err.message }
    finally {for (const el of pending) el.disabled=false}
  }
}

export function sourceVersions(versions) {
  if (!versions.length) return '<p class="muted">暂无历史版本。节点发生变化后会保留最近 3 个旧版本。</p>'
  return `<p class="muted">以下对比从历史版本到当前版本的变化。恢复只替换节点，保留规则、提醒和刷新计划。已删除的节点不自动恢复单条勾选。</p>
    ${versions.map((v,i)=>`<section class="src-version stack">
      <div class="between"><strong>${fullDate(v.at)} · ${v.count} 个节点</strong>
      <button data-restore="${i}">恢复此版</button></div>
      <details ${i?'':'open'}><summary>${changeText(v.changes)}</summary>
        <ul class="src-preview">${(v.details||[]).map(d=>`<li>${d.before && d.after ?
          d.before===d.after ? '连接更新 · '+esc(d.after) : esc(d.before)+' → '+esc(d.after) :
          d.before ? '移除 · '+esc(d.before) : '新增 · '+esc(d.after)}</li>`).join('')}</ul>
      </details>
    </section>`).join('')}`
}

async function sourceHistory(refresh,item) {
  const path=endpoint+'/'+item.id
  const box=modal('版本历史 · '+item.name,'<div class="stack src-history" aria-live="polite">正在读取历史…</div>')
  const content=box.querySelector('.src-history'), error=box.querySelector('.error')
  try {
    const {data,revision}=await api(path+'/history')
    if (!content.isConnected || !box.open) return
    content.innerHTML=sourceVersions(data)
    const buttons=content.querySelectorAll('[data-restore]')
    for (const btn of buttons) btn.onclick=async()=>{
      const v=data[Number(btn.dataset.restore)]
      if (!confirm('确认恢复 '+fullDate(v.at)+' 的 '+v.count+' 个节点？旧凭据可能已失效，下次刷新会重新同步上游。')) return
      for (const b of buttons) b.disabled=true
      try {
        await api(path+'/restore',{method:'POST',body:{revision,version:v.revision,confirm:true}})
        if (content.isConnected && box.open) box.close()
        toast('已恢复历史节点')
        await refresh()
      } catch(err) {error.textContent=err.message}
      finally {for (const b of buttons) b.disabled=false}
    }
  } catch(err) {content.textContent='';error.textContent=err.message}
}

export async function sourceAction(button, sources, refresh, create) {
  const op = button.dataset.sourceOp
  if (op==='add') return sourceEditor(refresh)
  const item = sources.find(s => s.id===Number(button.closest('[data-src]')?.dataset.src))
  if (!item || button.disabled) return
  if (op==='edit') return sourceEditor(refresh,item)
  if (op==='rules') return sourceRules(refresh,item)
  if (op==='history') return sourceHistory(refresh,item)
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
      toast(`已刷新，共 ${data.count} 个节点 · ${changeText(data.changes)}`)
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
