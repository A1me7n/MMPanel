import { api, copyText, esc, formDialog, icon, toast } from './ui.js'
import { sourceEditor, sourceHeading } from './sources.js'

const path = '/api/imports'
const modes = n => [n.protocol, n.transport, n.security && n.security !== 'none' ? n.security : ''].filter(Boolean).join(' · ').toUpperCase()
const address = n => n.address.includes(':') ? '[' + n.address + ']' : n.address

export function importedGroup(all, visible, source, expand) {
  const rows = `
    <div class="nd-columns"><span>节点名称</span><span>协议 / 传输</span><span>端口</span><span>地址</span><span>发布状态</span><span>操作</span></div>
    <ul>${visible.map(n => `<li class="nd-node" data-import="${n.id}">
      <div class="nd-id"><strong>${esc(n.name)}</strong></div>
      <div class="nd-protocol"><b>${esc(n.protocol.toUpperCase() || '需要更新')}</b>
        <small>${esc(modes({...n,protocol:''}))}</small></div>
      <code class="nd-port">${n.port || '—'}</code>
      <code class="nd-flow">${esc(address(n))}</code>
      <div class="nd-state"><button role="switch" data-op="switch" aria-label="${esc(n.name)} 发布状态" aria-checked="${n.enabled && (!source || source.enabled)}" ${source && !source.enabled?'disabled':''}>
        <i></i>${source && !source.enabled ? '已暂停' : n.enabled ? '启用' : '停用'}</button></div>
      <div class="nd-actions">
        <button data-op="copy">复制</button>${source?'':'<button data-op="edit">编辑</button><button data-op="remove" class="del">删除</button>'}
      </div>
    </li>`).join('')}</ul>`
  if (source) return `<article class="nd-group nd-external src-group" data-src="${source.id}">
    ${sourceHeading(source)}
    <details ${expand || visible.length<=5?'open':''}>
      <summary>订阅源 · ${visible.length===all.length?'共 '+all.length:'匹配 '+visible.length} 个外部节点</summary>
      ${rows}
    </details>
    <footer><a href="#/subs">我的订阅 ${icon('next')}</a> 整组跟随或按条勾选 · 仅 V2Ray 格式</footer>
  </article>`
  return `<article class="nd-group nd-external">
    <header class="between">
      <div class="node-head"><span class="badge teal">${icon('subs')}</span>
        <div><div class="row"><strong class="node-name">外部节点</strong><span class="tag nd-chip">仅订阅</span></div>
          <p class="muted">在「我的订阅」中手动勾选，使用 V2Ray 格式。不会下发到 VPS。</p>
        </div>
      </div>
      <a href="#/subs">我的订阅 ${icon('next')}</a>
    </header>
    ${rows}
    <footer>${all.length} 个外部节点${all.length === visible.length ? '' : '，匹配 ' + visible.length + ' 个'} · 不计入 VPS 流量</footer>
  </article>`
}

export function importEditor(refresh, item) {
  const edit = !!item
  const box = formDialog(edit ? '编辑外部节点' : '从分享链接导入', `
    <div class="nd-import stack">
      <label>${edit ? '替换分享链接（留空保留原链接）' : '节点分享链接'}
        <textarea name="link" rows="4" spellcheck="false" autocorrect="off" autocomplete="off" autocapitalize="off"
          placeholder="粘贴一条 vless://、vmess://、trojan:// 或其他节点链接" ${edit ? '' : 'required'}></textarea>
      </label>
      <p class="muted">粘贴后由主控解析，不会请求节点地址。支持 VLESS、VMess、Trojan、SS、Hysteria / Hysteria2、TUIC、AnyTLS、SOCKS 和 WireGuard。</p>
      <div data-detected aria-live="polite" hidden></div>
      <label>节点名称<input name="name" maxlength="128" autocomplete="off" value="${esc(item?.name)}" placeholder="默认使用链接中的名称"></label>
      <p class="nd-notice">${edit ? '保存后，已勾选此节点的订阅会立即更新。' : '导入后请到「我的订阅」手动勾选此节点，并选择 V2Ray 格式。'}分享链接含客户端凭据，请妥善保管。导入不会创建服务端配置或更改 VPS。</p>
    </div>`, async ({link,name}) => {
      link = link.trim()
      if ((!edit || link) && (!link || link !== verified)) throw Error('请先等待链接识别成功')
      const body = { name:name.trim() }
      if (link) body.link=link
      await api(path+(edit?'/'+item.id:''), { method:edit?'PUT':'POST', body })
      input.value=''
      toast(edit ? '外部节点已更新' : '已导入，请在我的订阅中勾选并使用 V2Ray 格式')
      await refresh()
    }, edit ? '保存修改' : '确认导入')
  const form = box.querySelector('form')
  const input = form.elements.link
  const name = form.elements.name
  const submit = form.querySelector('[type=submit]')
  const preview = form.querySelector('[data-detected]')
  let task, request = 0, verified
  if (!edit) input.onpaste = event => {
    const url = event.clipboardData?.getData('text/plain').trim()
    if (!/^https:\/\/\S+$/i.test(url)) return
    // A pasted subscription can contain a token. Switch to the masked
    // field without exposing it in the textarea or starting a fetch.
    event.preventDefault()
    clearTimeout(task)
    request++
    input.value = verified = ''
    sourceEditor(refresh,null,url)
  }
  const show = data => {
    preview.hidden=false
    preview.innerHTML=`<div class="nd-snapshot">
      <div class="row">${icon('subs')}<span>${esc(modes(data))}</span></div>
      <strong>${esc(address(data))}:${data.port}</strong>
      <small>${data.security==='reality'?'REALITY 分享链接包含客户端公钥，无法还原服务端私钥。':'将完整保留链接中的连接参数。'}</small>
      </div>`
    name.placeholder=data.name
  }
  input.oninput = () => {
    const current = ++request
    clearTimeout(task)
    const link = input.value.trim()
    verified = ''
    box.querySelector('.error').textContent=''
    submit.disabled=true
    if (!link) {
      preview.hidden=true
      name.placeholder='默认使用链接中的名称'
      if (edit) { show(item); submit.disabled=false }
      return
    }
    preview.hidden=false
    preview.textContent='正在识别协议…'
    task=setTimeout(async () => {
      if (!box.open || !form.isConnected) return
      try {
        const {data}=await api(path+'/preview', {method:'POST',body:{link}})
        if (request!==current || !form.isConnected) return
        show(data)
        verified=link
        submit.disabled=false
      } catch(e) {
        if (request===current) preview.innerHTML=`<p class="nd-notice nd-error">${esc(e.message)}</p>`
      }
    }, 240)
  }
  box.addEventListener('close', () => { clearTimeout(task); request++; input.value=''; verified='' }, {once:true})
  input.oninput()
  if (edit) name.focus()
  else input.focus()
}

export async function importAction(op, item, refresh) {
  if (!item) return
  const endpoint=path+'/'+item.id
  if (op==='edit') return importEditor(refresh,item)
  if (op==='copy') {
    try {
      const {link}=await api(endpoint+'/link',{method:'POST'})
      await copyText(link)
    } catch(e) {toast(e.message)}
    return
  }
  const remove=op==='remove'
  const action=remove?'删除':item.enabled?'停用':'启用'
  const box=formDialog(action+'外部节点',`
    <p>确认${action}「${esc(item.name)}」？</p>
    <p class="muted">${remove || item.enabled ? '所有已勾选的订阅将不再提供此链接。已导入客户端的凭据仍可能有效。' : '所有已勾选此节点的订阅将重新提供此链接。'}不会更改远端服务。</p>`,
    async () => {
      await api(endpoint,remove?{method:'DELETE'}:{method:'PUT',body:{enabled:!item.enabled}})
      toast('外部节点已'+action)
      await refresh()
    },'确认'+action)
  if (remove) box.querySelector('[type=submit]').className='del'
}
