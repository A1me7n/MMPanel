import { api, esc, formDialog, icon, toast } from './ui.js'

const asURL = value => !value || value.includes('://') ? value : 'https://'+value
const portOf = address => address?.match(/:(\d+)$/)?.[1] || ''

export function bindingTarget(host) {
  const form=host.querySelector('form[data-purpose]')
  if (!form) return
  const raw=form.elements.address.value.trim()
  try {
    const url=new URL(asURL(raw))
    if (!url.hostname || url.username || url.password || !/^https?:$/.test(url.protocol)) return
    return {domain:url.hostname, serverID:Number(form.elements.server?.value || 0), role:form.dataset.purpose}
  } catch {}
}

// Keep server-reported listeners distinct from the public address in the editor.
export function renderListener(host, state, cert, publicAddress, dirty) {
  if (!state?.address) {
    host.innerHTML = '<p class="muted">未读取到主控监听状态，请先核对访问方式。</p>'
    return
  }
  const main = state.tls ? 'HTTPS' : 'HTTP'
  const separate = state.https_address
  const port = portOf(separate || state.address)
  let external = ''
  try { external = new URL(asURL(publicAddress)).port || '443' } catch {}
  const notes = []
  if (separate) {
    notes.push(cert ? `保存证书后即时更新，主控 ${main} 保持不变。` :
      '端口监听不代表 HTTPS 可用。请在域名管理中绑定面板域名和匹配的证书。')
    if (cert && !publicAddress) notes.push('请在域名管理中确认已保存面板地址。')
    if (state.https_loopback) {
      notes.push('此入口仅本机可达，请配置反向代理或隧道。')
    } else if (state.https_cloudflare) {
      notes.push('仅接受 Cloudflare 回源。请开启代理，'+(port !== '443' ?
        `用源站规则（Origin Rules）将目标端口设为 ${port}，面板地址无需端口。` : '面板地址无需端口。'))
    } else if (external && port && port !== external) {
      notes.push(`访问端口 ${external} 与监听端口 ${port} 不同，请核对反向代理或端口转发。`)
    }
  } else if (!!cert !== state.tls) {
    if (dirty) notes.push('先保存设置，再重启面板服务以切换协议。')
    notes.push('请核对反向代理和 Agent 的访问方式，保留 SSH 备用通道。')
  } else if (!state.tls && state.loopback) {
    notes.push('当前仅本机可达。若由反向代理或隧道提供 HTTPS，请将证书留空。')
  } else if (state.tls && state.loopback) {
    notes.push('主控仅本机可达，外部访问需反向代理或隧道。')
  } else if (state.tls && external && port !== external) {
    notes.push(`访问端口 ${external} 与主控端口 ${port} 不同，请核对反向代理或端口转发。`)
  } else {
    notes.push(state.tls ? '已启用主控 HTTPS。请从外部设备验证访问。' : '使用 HTTPS 反向代理时，主控证书留空。')
  }
  host.innerHTML = `<div class="dm-runtime">
    <div class="row"><span>主控 ${state.setup_https?'临时 HTTPS':main}</span><code>${esc(state.address)}</code>${state.loopback?'<span class="tag">仅本机</span>':''}</div>
    ${state.setup_https?'<p class="muted">已提供本机 HTTP 回源。可前往「域名管理」一键接入 Tunnel，验证新域名后关闭 IP 入口。</p>':''}
    ${separate?`<div class="row"><span>独立 HTTPS</span><code>${esc(separate)}</code>
      <span class="tag ${state.https_active?'on':''}">${state.https_active?'监听中':'未监听'}</span></div>`:''}
    ${state.https_error?`<p class="error">${esc(state.https_error)}</p>`:''}
    <p class="muted">${esc(notes.join(''))}</p>
    <div data-panel-restart hidden></div>
  </div>`
  if (!dirty) mountPanelRestart(host, state, cert, publicAddress)
}

export function mountPanelRestart(host, state, cert, panelURL) {
  if (!state?.address || state.https_address || !!cert === state.tls) return
  const row = host.querySelector('[data-panel-restart]')
  const protocol = cert ? 'HTTPS' : 'HTTP'
  const change = state.tls ? 'HTTPS → HTTP' : 'HTTP → HTTPS'
  row.hidden = false
  row.className = 'dm-notice'
  row.innerHTML = `<div class="between"><strong>主控待切换 · ${change}</strong>
    <button type="button" data-restart-panel ${window.isSecureContext?'':'disabled'}>${icon('refresh')} 重启面板服务</button></div>
    <p role="status">${window.isSecureContext?'':'请通过 HTTPS 或本机回环地址访问后再重启。'}</p>`
  const button = row.querySelector('button')
  const status = row.querySelector('[role=status]')
  button.onclick = async () => {
    if (button.disabled || !window.isSecureContext) return
    button.disabled = true
    status.textContent = '正在核对已保存的设置…'
    try {
      const info = await api('/api/panel/restart')
      if (!row.isConnected) return
      if (info.disabled) throw Error(info.disabled)
      if (!info.required || info.listener?.address !== state.address || info.listener.tls !== state.tls ||
          info.tls_cert_name !== cert || (panelURL != null && info.panel_url !== panelURL)) {
        throw Error('面板设置已变化，请刷新页面后重新核对。')
      }
      status.textContent = ''
      const next = cert ? '直连时请用证书覆盖的域名和原端口访问 HTTPS。' :
        '通过 SSH 转发时，请使用 HTTP 和本地转发端口访问。'
      const guide = next + `使用反向代理时，请将回源协议改为 ${protocol}，再用原面板地址访问。`
      const box = formDialog('重启面板服务', `
        <div class="dm-runtime">
          <strong>${change} · 监听地址和端口不变</strong>
          <code>${esc(state.address)}</code>
          ${cert?`<span>主控证书 · ${esc(cert)}</span>`:''}
          ${info.panel_url?`<span>面板地址 · ${esc(info.panel_url)}</span>`:''}
        </div>
        <p>只重启面板 Web 服务，节点继续运行。请保留 SSH 备用通道，确认 Agent 下次重连可用。</p>
        <p class="dm-notice">${guide}</p>
        <label>管理员密码<input type="password" name="password" autocomplete="current-password" required></label>
        ${info.totp?'<label>两步验证码<input name="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required></label>':''}`, async creds => {
          button.disabled = true
          try {
            await api('/api/panel/restart', {method:'POST', redirect:'error',
              body:{...creds, tls_cert_name:cert, panel_url:info.panel_url}})
            const target = row.closest('[data-listener]') || row
            target.className = 'dm-notice'
            target.innerHTML = `<div role="status"><strong>正在切换到 ${protocol}，请重新打开面板。</strong><p>${guide}</p></div>`
          } finally {
            form.reset()
            button.disabled = false
          }
        }, '确认重启')
      const form = box.querySelector('form')
      box.addEventListener('close', () => form.reset(), {once:true})
    } catch (err) { status.textContent = err.message }
    finally { button.disabled = false }
  }
}

export function confirmTLS(state, cert) {
  if (state?.https_address) {
    return confirm((cert?'保存后将立即应用独立 HTTPS 证书。':'移除证书后将无法通过独立 HTTPS 入口访问面板。')+'主控端口保持不变，继续保存？')
  }
  if (state && !!cert === state.tls) return confirm(cert ? '新连接将使用所选证书，无需重启。继续保存？' : '保留当前 HTTP 监听，继续保存？')
  return confirm('保存后需重启面板服务才能切换协议。请先核对反向代理、隧道和 Agent 的访问方式，继续保存？')
}

export function tlsSaved(state, cert) {
  if (state?.https_error) return '设置已保存，请检查独立 HTTPS 入口的错误提示'
  if (state?.https_address) {
    if (!cert) return '已清除独立 HTTPS 证书，主控端口保持不变'
    return state.https_active ? '证书已保存，独立 HTTPS 端口正在监听' : '已保存，独立 HTTPS 入口未监听'
  }
  return state && !!cert === state.tls ? '主控证书设置已保存，无需重启' : '已保存，请核对连接方式后点击「重启面板服务」'
}

export function renderBindings(host,ctx) {
  const roles = [
    ['panel','面板域名','settings','https://panel.example.com'],
    ['subscription','订阅域名','subs','https://sub.example.com'],
    ['node','节点域名','inbounds','hk.example.com'],
  ]
  let active='panel', serverID=ctx.servers[0]?.id
  let tunnelBindings=[]
  const viaTunnel=role=>role!=='node' && tunnelBindings.find(b=>b.kind===(role==='panel'?'panel':'sub'))
  const server=()=>ctx.servers.find(s=>s.id===serverID)
  const address=()=>active==='node' ? server()?.node_domain || '' : active==='panel' ? ctx.panelURL || '' : ctx.baseURL || ''
  host.className='card stack binding'
  host.innerHTML=`<div class="between"><h2>域名绑定</h2><a href="#/certs">证书管理 ${icon('next')}</a></div>
    <div class="binding-tabs" role="group" aria-label="域名用途">
      ${roles.map(([key,label,img])=>`<button data-role="${key}"><span>${icon(img)} ${label}</span><small></small></button>`).join('')}
    </div><div data-editor></div>`
  const editor=host.querySelector('[data-editor]')
  const tabs=host.querySelectorAll('[data-role]')
  function tabsState(){
    for(const b of tabs) {
      const key=b.dataset.role
      b.setAttribute('aria-pressed',key===active)
      const value=key==='node'? '已设置 '+ctx.servers.filter(s=>s.node_domain).length+' / '+ctx.servers.length+' 台' :
        (key==='panel' ? ctx.panelURL : ctx.baseURL) || '跟随当前访问地址'
      const attached=viaTunnel(key)
      b.querySelector('small').textContent=attached?'Tunnel · '+attached.host:value
      b.title=attached?'https://'+attached.host:value
    }
  }
  const certOptions=(sub=false)=>`<option value="">${sub?'使用反向代理或面板默认证书':ctx.listener?.https_address?'不使用独立 HTTPS 证书':'由反向代理提供 HTTPS / 主控使用 HTTP'}</option>`+
    ctx.certs.map(c=>`<option value="${esc(c.name)}">${esc(c.name)} · ${esc(c.domain)}</option>`).join('')+
    (!sub && ctx.tlsCertName && !ctx.certs.some(c=>c.name===ctx.tlsCertName)?`<option value="${esc(ctx.tlsCertName)}">当前证书已缺失</option>`:'')
  function paint(){
    tabsState()
    const panel=active==='panel',node=active==='node'
    if(node && !server()){
      editor.innerHTML=`<div class="between"><p class="muted">先添加服务器，即可设置独立的节点访问域名。</p><a href="#/servers">添加服务器 ${icon('next')}</a></div>`
      return
    }
    const [key,label,,placeholder]=roles.find(x=>x[0]===active)
    const attached=viaTunnel(key)
    if(attached){
      editor.innerHTML=`<div class="between dm-selected">
        <div><div class="row"><span class="tag on">Tunnel</span><strong class="dm-name">https://${esc(attached.host)}</strong></div>
        <p class="muted">${panel?'新生成的 Agent 安装命令将使用此地址，已安装的 Agent 保留原地址。':'仅开放 /sub/ 路径，更新链接请前往「我的订阅」。'}如需手动修改地址，请先解除 Tunnel 绑定。</p></div>
        <button data-open-tunnel>管理 Tunnel ${icon('next')}</button>
      </div>`
      return
    }
    const note=panel?'面板地址用于新生成的 Agent 安装命令。保存地址不会修改 DNS 或已有 Agent。':
      node?'同台 VPS 的节点共用此域名，原始地址保持不变。仅发布已部署节点的订阅将在复核部署后更新。TLS 节点请同时核对证书和 SNI。':
      ctx.listener?.https_cloudflare?'使用独立回源入口时，订阅与面板域名不同需勾选专用模式。请核对证书覆盖范围和源站规则，并在客户端更新地址。':
      '修改链接后需在客户端更新地址。若使用反向代理，请保留原始 Host 并仅转发 /sub/ 路径，移除自定义路径前缀。'
    editor.innerHTML=`<form class="stack" data-purpose="${key}">
      <div class="binding-fields">
        ${node?`<label>目标服务器<select name="server">${ctx.servers.map(s=>`<option value="${s.id}">${esc(s.name)} · ${esc(s.address || '未填地址')}</option>`).join('')}</select></label>`:''}
        <label>${label}${node?'':' · HTTPS 地址'}<input autocomplete="off" name="address" value="${esc(address())}" placeholder="${placeholder}" spellcheck="false"></label>
        ${panel?`<label>${ctx.listener?.https_address?'独立 HTTPS 证书':'主控服务证书'}<select name="tls">${certOptions()}</select></label>`:''}
      </div>
      ${panel?'<div data-listener></div>':''}
      ${key==='subscription'?`<label class="row"><input type="checkbox" name="only" ${ctx.subscriptionOnly?'checked':''}>订阅专用域名，仅开放 /sub/，隐藏面板和管理接口</label>
      <div data-subcert hidden>
        <label>订阅服务证书（可选）<select name="subscription_cert">${certOptions(true)}</select></label>
        <small class="muted">需先配置面板 HTTPS 证书，订阅证书按 SNI 自动切换。由反向代理处理 HTTPS 时留空。</small>
      </div>`:''}
      <p class="muted">${note}</p>
      <div class="between"><div class="row">
        <button type="submit" class="pri">保存${label}</button>
        <button type="button" data-dns>查询 DNS</button>
        ${node?'':'<button type="button" data-open-tunnel>通过 Tunnel 接入</button>'}
        <button type="button" data-clear>恢复默认</button>
      </div>${node?`<a href="#/inbounds/${serverID}">核对节点 ${icon('next')}</a>`:panel?'':'<a href="#/subs">我的订阅 '+icon('next')+'</a>'}</div>
      <p class="error" role="alert" hidden></p>
    </form>`
    const f=editor.querySelector('form'), {address:field,tls,server:sel,only,subscription_cert:subcert}=f.elements
    const error=f.querySelector('.error')
    function fail(message){error.textContent=message; error.hidden=!message}
    const updateStatus=()=>{
      if(tls) renderListener(f.querySelector('[data-listener]'),ctx.listener,tls.value,field.value.trim(),
        tls.value!==(ctx.tlsCertName || '') || field.value.trim()!==address())
    }
    if(tls) {
      tls.value=ctx.tlsCertName || ''
      tls.onchange=updateStatus
      updateStatus()
    }
    if(only) {
      subcert.value=ctx.subCertName || ''
      only.onchange=()=>{f.querySelector('[data-subcert]').hidden=!only.checked}
      only.onchange()
    }
    if(sel) {
      sel.value=serverID
      sel.onchange=()=>{serverID=Number(sel.value); paint()}
    }
    function cleanRoute(){
      if(node || !field.value.includes('#/'))return
      const base=field.value.split('#/')[0].trim().replace(/\/$/,'')
      if(!base)return
      field.value=base
      toast('已去掉页面导航路径，请核对地址后保存')
    }
    const value=()=>{
      cleanRoute()
      const raw=field.value.trim()
      return node ? raw : asURL(raw)
    }
    field.oninput=event=>{
      if(event.inputType==='insertFromPaste')cleanRoute()
      fail('')
      updateStatus()
    }
    field.onchange=cleanRoute
    f.querySelector('[data-clear]').onclick=()=>{
      field.value=''
      if(only){only.checked=false;subcert.value='';only.onchange()}
      updateStatus()
      field.focus()
      fail('')
    }
    f.querySelector('[data-dns]').onclick=()=>{
      cleanRoute()
      const detail=bindingTarget(host)
      if(!detail)return fail('请先填写要查询的完整域名')
      fail('')
      host.dispatchEvent(new CustomEvent('pick-dns',{detail}))
    }
    f.onsubmit=async event=>{
      event.preventDefault()
      const url=value(),target=server(),newCert=tls?.value
      const changeCert=panel && newCert!==(ctx.tlsCertName||'')
      if(only && ctx.subscriptionOnly && (!only.checked || url!==ctx.baseURL) &&
        !confirm('旧订阅域名可能重新显示管理页面。请确认已移除旧解析或限制反向代理，再保存。'))return
      if(changeCert && !confirmTLS(ctx.listener,newCert))return
      if(node && target.node_domain!==url && !confirm('更新「'+target.name+'」的节点域名？当前草稿订阅会直接更新，已部署版需要复核部署。'))return
      fail('')
      const controls=host.querySelectorAll('button:enabled,input:enabled,select:enabled')
      controls.forEach(b=>b.disabled=true)
      try {
        const [path,body]=node?['servers/'+target.id+'/domain',{domain:url}]:
          panel?['domains/panel',{panel_url:url,tls_cert_name:newCert}]:
            ['subscriptions/base-url',{base_url:url,subscription_only:only.checked,subscription_tls_cert:only.checked?subcert.value:''}]
        const saved=await api('/api/'+path,{method:'PUT',body})
        if(node)target.node_domain=saved.node_domain
        else if(panel){ctx.panelURL=saved.panel_url;ctx.tlsCertName=saved.tls_cert_name;ctx.listener=saved.listener || ctx.listener}
        else {ctx.baseURL=saved.base_url;ctx.subscriptionOnly=saved.subscription_only;ctx.subCertName=saved.subscription_tls_cert}
        toast(changeCert?tlsSaved(ctx.listener,newCert):'已保存'+label+'，DNS 记录未改动')
        paint()
      }catch(e){fail(e.message)}
      finally{controls.forEach(b=>b.disabled=false)}
    }
  }
  for(const b of tabs)b.onclick=()=>{active=b.dataset.role;paint()}
  host.addEventListener('click',e=>{
    if(!e.target.closest('[data-open-tunnel]'))return
    const kind=active==='panel'?'panel':'sub'
    const field=host.querySelector('input[name=address]')
    const domain=field && field.value.trim()!==address()?bindingTarget(host)?.domain:''
    host.dispatchEvent(new CustomEvent('pick-tunnel',{detail:{kind,domain}}))
  })
  host.addEventListener('tunnel-bindings',({detail})=>{
    const prior=viaTunnel(active)
    tunnelBindings=detail
    if(prior||viaTunnel(active))paint()
    else tabsState()
  })
  host.addEventListener('pick-domain',({detail})=>{
    if(viaTunnel(active))return toast('该地址已通过 Tunnel 绑定，请前往 Tunnel 管理')
    const field=host.querySelector('input[name=address]')
    if(!field)return toast('请先添加服务器')
    let suffix=''
    if(active!=='node' && field.value.trim()) {
      try {
        const raw=asURL(field.value.trim())
        const old=new URL(raw)
        const port=old.port || portOf(raw.split('://')[1]?.split(/[/?#]/)[0])
        suffix=(port?':'+port:'')+(active==='subscription' && old.pathname!=='/'?old.pathname:'')
      } catch {}
    }
    field.value=(active==='node'?'':'https://')+detail.domain+suffix
    field.dispatchEvent(new Event('input'))
    field.focus()
    toast('已填入'+roles.find(x=>x[0]===active)[1]+'，请核对后保存')
  })
  host.addEventListener('certificates-changed',()=>{
    for(const tls of host.querySelectorAll('select[name=tls],select[name=subscription_cert]')){
      const value=tls.value
      tls.innerHTML=certOptions(tls.name==='subscription_cert')
      tls.value=value
      if(tls.name==='tls') tls.onchange()
    }
  })
  paint()
}
