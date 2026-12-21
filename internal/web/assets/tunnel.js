import { esc, icon, formDialog, modal } from './ui.js'

const endpoint = '/api/cf/tunnel'
const post = body => ({method:'POST',body,redirect:'error'})
const kinds = {panel:'面板域名', sub:'订阅域名', status:'状态页域名'}
const states = {inactive:'等待连接', healthy:'已连接', degraded:'连接不稳定', down:'已断开', unknown:'状态未知'}
const dnsActions = {create:'创建 CNAME',replace:'替换原解析',reuse:'沿用 CNAME',delete:'移除新增的 CNAME',restore:'恢复原解析',keep:'保留原解析'}
const zoneOptions = (zones,preferred) => zones.map(z =>
  `<option value="${esc(z.id)}" ${z.id===preferred?'selected':''}>${esc(z.name)}</option>`
).join('')

export function canConfigureCF() {
  return location.protocol==='https:' || ['localhost','127.0.0.1','[::1]'].includes(location.hostname)
}

export function httpsGuide() {
  const url='https://'+location.host+'/#/domains'
  return `<div class="dm-notice tn-task">
    <p>请通过 HTTPS 管理令牌和隧道。首次使用临时证书时，请核对主控打印的证书指纹。</p>
    <a href="${esc(url)}" rel="noreferrer">改用 HTTPS 配置 ${icon('arrow')}</a>
  </div>`
}

function createForm(zones, automatic) {
  return `<form class="tn-create">
    <label>所属区域<select name="zone_id" required>${zoneOptions(zones)}</select></label>
    <label>Tunnel 名称<input name="name" required value="mmpanel" maxlength="63" autocomplete="off" spellcheck="false"
      pattern="[a-zA-Z0-9][a-zA-Z0-9_\\-]{0,62}" title="首位为英文字母或数字，可包含短横线或下划线"></label>
    <button class="pri" data-create type="submit">${icon('plus')}${automatic?'一键创建并连接':'创建专用 Tunnel'}</button>
    <p class="muted">将在该区域所属账户新建专用 Tunnel${automatic?'，主控会自动安装并托管 cloudflared，无需复制连接令牌':'，创建后需手动安装 cloudflared'}。下一步再确认 DNS 变更。</p>
  </form>`
}

// Obtain the connector credential only on an explicit action. Never place
// it inline in a shell command, URL, notification or persisted page state.
async function copyConnectorToken(button,ctx) {
  if (!canConfigureCF()) return
  button.disabled=true
  try {
    const {token}=await ctx.api(endpoint+'/token',post({confirm:true}))
    if (!button.isConnected) return
    if (!token) throw Error('未读取到连接令牌，请重新检查 Tunnel 状态')
    try {
      await navigator.clipboard.writeText(token)
      ctx.toast('连接令牌已复制，请粘贴到主控机的安装提示中')
    } catch {
      if (!button.isConnected) return
      const box=modal('手动复制连接令牌',`<div class="stack">
        <p class="dm-notice">浏览器不允许直接复制。请在安全环境中查看，用完即关闭，切勿发送给他人。</p>
        <button data-reveal>显示并选中令牌</button>
        <textarea hidden rows="4" aria-label="连接令牌" readonly autocomplete="off" spellcheck="false"></textarea>
      </div>`)
      const field=box.querySelector('textarea'), reveal=box.querySelector('[data-reveal]')
      reveal.onclick=()=>{
        field.value=token
        field.hidden=false
        field.select()
        reveal.hidden=true
      }
      box.addEventListener('close',()=>{field.value='';reveal.onclick=null},{once:true})
    }
  } catch (e) {ctx.toast(e.message)}
  finally {button.disabled=false}
}

function installSteps(state) {
  if (!state.command || state.managed?.installed) return ''
  return `<details class="tn-install">
    <summary>手动安装 cloudflared（SSH 备用方式）</summary>
    <div class="stack">
      <div class="tn-task">
        <div><strong>在主控机的 SSH 终端运行安装命令</strong>
          <p class="muted">使用 Bash，创建独立服务 <code>mmpanel-cloudflared.service</code>。命令中不含令牌。</p></div>
        <button class="pri" data-command>复制安装命令</button>
      </div>
      <details><summary>查看完整命令和安装要求</summary>
        <p class="muted">需要 systemd 247+ 和 cloudflared 2025.4.0+。Debian / Ubuntu 的 amd64、arm64 主机可在缺少 cloudflared 时通过官方签名 APT 源安装。</p>
        <pre class="ops-long" tabindex="0">${esc(state.command)}</pre>
      </details>
      <div class="tn-task">
        <div><strong>终端提示时，粘贴连接令牌并回车</strong>
          <p class="muted">粘贴时终端不显示字符。连接令牌仅供主控机使用，请保密。安装后点击「检查连接」。</p></div>
        <button data-connector>复制连接令牌</button>
      </div>
    </div>
  </details>`
}

function dnsRecord(r) {
  return !r?'无记录':`<code>${esc(r.type)} · ${esc(r.content)}</code> <small>${r.proxied?'已代理':'仅 DNS'}</small>`
}

function reviewDialog(plan,request,ctx,refresh) {
  const bind=request.action==='bind', panel=request.kind==='panel'
  const replace=plan.dns_action==='replace'
  const title=kinds[request.kind]+(bind?'绑定':'解绑')
  if (!plan.revision || !Object.hasOwn(dnsActions,plan.dns_action) || plan.host!==request.host ||
      request.kind!==plan.kind || request.action!==plan.action || request.zone_id!==plan.zone_id) {
    throw Error('预览与请求不一致，请重新预览')
  }
  const after=plan.desired || (plan.dns_action==='keep'?plan.current:null)
  const note=request.kind==='status' ? '独立入口仅提供状态页和脱敏数据。请在「服务监控 → 状态页」中设置公开项目并启用。' : panel
    ? '已安装的 Agent 仍使用原地址。请保留 SSH 通道，并单独核对 2053 等源站端口规则。'
    : '订阅令牌保持不变。地址变化后，请重新复制链接或扫码更新客户端。'
  const nextURL=plan.after_url||(request.kind==='status'?'无独立入口':'跟随访问地址')
  const change=plan.before_url===plan.after_url ? nextURL+'（地址不变）' : (plan.before_url||(request.kind==='status'?'无独立入口':'跟随访问地址'))+' → '+nextURL
  const box=formDialog('复核'+title,`
    <div class="between"><strong class="dm-name">${esc(plan.host)}</strong><span class="tag">${dnsActions[plan.dns_action]}</span></div>
    <div class="stack dm-review tn-plan">
      <div><small>当前 DNS</small><div>${dnsRecord(plan.current)}</div></div>
      <div><small>变更后 DNS</small><div>${dnsRecord(after)}</div></div>
      <div><small>${bind?'新增路由':'移除路由'}</small><div>${panel?'面板与 Agent（含 /agent/ws）':request.kind==='status'?'仅状态页和公开数据':'仅 /sub/ 路径'} → <code>${esc(plan.origin)}</code></div></div>
      <div><small>${kinds[request.kind]}</small>
        <div>${esc(change)}</div>
      </div>
    </div>
    <p class="muted">${note}</p>
    ${plan.warning?`<p class="dm-notice">${esc(plan.warning)}</p>`:''}
    ${replace?'<label class="dm-notice"><input type="checkbox" required name="replace">同名解析将被替换，原服务可能中断。我已确认可以替换。</label>':''}
    <label><input type="checkbox" required name="confirm">我已核对域名、路由和 DNS 变更</label>`,
  async data=>{
    if (submitted) throw Error('请重新预览后提交')
    submitted=true
    const submit=form.querySelector('[type=submit]')
    submit.textContent='正在应用…'
    try {
      const result=await ctx.api(endpoint+'/apply',post({
        ...request,revision:plan.revision,confirm:true,...(replace && data.replace ? {replace:true}:{})
      }))
      ctx.toast(result.message || title+'成功')
    } catch (err) {
      // The provider could have applied part of a change even on timeout.
      // A retry must always read a fresh preview.
      submit.hidden=true
      form.querySelector('[type=button]').textContent='关闭并重新核对'
      throw err
    }
    await refresh()
  },'确认'+(bind?'绑定':'解绑'))
  const form=box.querySelector('form')
  let submitted=false
}

function bindDialog(kind,zones,state,ctx,fullName,refresh,domain='') {
  const panel=kind==='panel'
  const zone=zones.filter(z=>domain===z.name||domain.endsWith('.'+z.name)).sort((a,b)=>b.name.length-a.name.length)[0]
  const box=formDialog('绑定'+kinds[kind],`
    <label>托管区域<select name="zone_id" required>${zoneOptions(zones,zone?.id||state.tunnel.zone_id)}</select></label>
    <label>主机名<input name="host" value="${esc(domain)}" required placeholder="例如 ${panel?'panel-test':kind} 或完整域名" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
    <p class="muted" data-route></p>
    <p class="dm-notice">${kind==='status'?'请使用独立域名。只有选中的别名和状态可以公开。':panel?'建议先用空闲域名测试，保留 SSH 入口。绑定后面板登录页将公开。':'请使用与面板不同的域名。仅公开 /sub/ 路径，首页和管理接口不会开放。'}请勿为 ${panel?'/agent/ws':kind==='status'?'状态页':'/sub/'} 启用交互式 Access 验证。</p>
    <p class="muted">区域须与 Tunnel 属于同一账户。确认预览后才会写入 DNS 和隧道路由，原入口及证书设置会保留。</p>`,
  async ()=>{
    const req={kind,action:'bind',zone_id:zoneID.value,host:hostname()}
    const submit=form.querySelector('[type=submit]')
    try {
      host.disabled=zoneID.disabled=true
      submit.textContent='读取配置中…'
      const plan=await ctx.api(endpoint+'/preview',post(req))
      if (form.isConnected && box.open) reviewDialog(plan,req,ctx,refresh)
    } finally {
      host.disabled=zoneID.disabled=false
      submit.textContent='预览绑定'
    }
  }, '预览绑定')
  const form=box.querySelector('form'), {zone_id:zoneID,host}=form.elements
  const hostname=()=>fullName(zones.find(z=>z.id===zoneID.value).name,host.value)
  const hint=form.querySelector('[data-route]')
  function update(){
    box.querySelector('.error').textContent=''
    try {
      hint.textContent=host.value.trim()?`https://${hostname()}${kind==='sub'?'/sub/…':''} → ${state.origin}`:'填写主机名后可查看完整地址'
    } catch (err) {hint.textContent=err.message}
  }
  host.oninput=zoneID.onchange=update
  update()
  host.focus()
}

function routeCard(kind,binding,canBind,canManage) {
  const panel=kind==='panel'
  const content=binding?'https://'+binding.host:'尚未绑定'
  return `<div class="tn-route">
    <div class="row">${icon(panel?'settings':'subs')}<strong>${kinds[kind]}</strong>
      ${binding?'<span class="tag on">已绑定</span>':''}</div>
    <p class="mono">${esc(content)}</p>
    <div class="between">
      <small>${panel?'管理入口 · 含 /agent/ws':kind==='status'?'可选 · 仅公开状态':'可选 · 仅 /sub/'}</small>
      ${binding?`<button data-remove="${kind}" class="del" ${canManage?'':'disabled'}>预览解绑</button>`:
        `<button data-connect="${kind}" class="${panel?'pri':''}" ${canBind?'':'disabled'}>绑定${kinds[kind]}</button>`}
    </div>
  </div>`
}

function progress(stage,verify) {
  const steps=['连接账户','接入主控','绑定域名']
  if (verify) steps.push('验证入口')
  const done='<svg class="icon" viewBox="0 0 24 24" role="img" aria-label="已完成"><path d="M4 12l5 5L20 6" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>'
  return `<ol class="tn-steps">${steps.map((s,i)=>`<li ${i===stage?'aria-current="step"':''} class="${i<stage?'tn-done':''}"><b>${i<stage?done:i+1}</b>${s}</li>`).join('')}</ol>`
}

function panelAccess(state,panel,healthy) {
  if (!panel) return ''
  if (state.loopback_only) return `<p class="tn-access" role="status">主控端口仅供本机访问。请通过面板域名或 SSH 隧道登录。</p>`
  if (!state.public_entry) return ''
  const host=panel.host
  if (!(state.via_panel && location.protocol==='https:' && location.hostname===host)) {
    return `<div class="tn-access tn-task">
      <div><strong>验证新入口</strong><p>请在新标签页登录 ${esc(host)}。确认通过隧道访问后，再关闭 IP 直连入口。</p></div>
      <a data-verify-panel href="https://${esc(host)}/#/domains" target="_blank" rel="noopener noreferrer">打开新面板 ${icon('arrow')}</a>
    </div>`
  }
  return `<div class="tn-access tn-task">
    <div><strong>已通过新域名登录</strong><p>完成后面板仅在本机监听，域名仍可访问。请先迁移使用 IP 的 Agent 和订阅。</p></div>
    <button class="pri" data-finish ${healthy?'':'disabled'}>完成配置并关闭 IP 入口</button>
  </div>`
}

function finishDialog(host,ctx,refresh) {
  const box=formDialog('确认关闭 IP 直连入口',`
    <p>主控将自动切换到本机回环地址并重启面板 Web 服务，重启主控后也会保留设置。继续通过 <strong class="dm-name">https://${esc(host)}</strong> 登录。</p>
    <p class="dm-notice">原 IP 入口将失效。请先将使用该地址的 Agent 和订阅切换到新域名，并保留 SSH 备用通道。</p>
    <p class="muted" role="status">节点服务继续运行，已有独立 HTTPS 回源入口保持不变。</p>`,
    async ()=>{
      const submit=form.querySelector('[type=submit]')
      const status=form.querySelector('[role=status]')
      submit.textContent='正在切换…'
      let failure
      try {
        await ctx.api(endpoint+'/finish',post({confirm:true,host}))
      } catch (err) {failure=err}
      // The switch can interrupt its own response. Poll only the local
      // listener state, without repeating the POST or calling Cloudflare.
      for (let i=0;i<12;i++) {
        status.textContent='正在通过新域名确认面板状态…'
        await new Promise(r=>setTimeout(r,1500))
        let current
        try {current=await ctx.api('/api/domains',{signal:AbortSignal.timeout(5000)})}
        catch {continue}
        if (current.listener?.loopback && !current.listener.tls && current.panel_url==='https://'+host) {
          ctx.toast('已完成配置，IP 直连入口已关闭')
          await refresh()
          return
        }
        if (failure && i>=1) break
      }
      submit.hidden=true
      status.textContent='请关闭此窗口，点击「检查连接」再次确认。'
      throw failure || Error('尚未确认切换结果，请保留 SSH 通道')
    },'确认关闭')
  const form=box.querySelector('form')
}

export function tunnelPanel(root,bindings,ctx,fullName) {
  let pending, active, version=0
  let polling, waitUntil=0, busy=false, failed=''
  bindings.addEventListener('pick-tunnel',({detail})=>{
    root.scrollIntoView({block:'center'})
    if (active) active(detail)
    else pending=detail
  })

  async function refresh() {
    if (!root.isConnected) return
    await ctx.refresh()
    document.querySelector('[data-tunnel]')?.scrollIntoView({block:'center'})
  }

  async function connect(reload,automatic,newTunnel) {
    if (busy || !root.isConnected || !canConfigureCF()) return
    busy=true
    clearTimeout(polling)
    active=null
    waitUntil=0
    failed=''
    root.setAttribute('aria-busy','true')
    root.querySelectorAll('button,input,select').forEach(b=>b.disabled=true)
    const task=root.querySelector('[data-task]')
    task.hidden=false
    task.className='tn-access'
    try {
      if (newTunnel) {
        task.textContent='正在创建专用 Tunnel…'
        await ctx.api(endpoint+'/create',post({...newTunnel,confirm:true}))
      }
      if (automatic) {
        task.textContent='正在安装并启动 cloudflared，预计需要一至两分钟…'
        await ctx.api(endpoint+'/install',post({confirm:true}))
        waitUntil=Date.now()+60000
      }
    } catch (err) {
      failed=err instanceof TypeError?'请求中断，请核对下方连接状态再继续。':err.message
    } finally {
      busy=false
      // A timeout may follow a successful create. Reconcile before retrying.
      if (root.isConnected) await reload()
    }
  }

  return async function load(zones,editToken) {
    if (busy || !root.isConnected) return
    clearTimeout(polling)
    const current=++version
    active=null
    const reload=()=>load(zones,editToken)
    const usable=zones.filter(z=>z.status==='active'&&!z.paused)
    root.setAttribute('aria-busy','true')
    root.querySelectorAll('button,input,select').forEach(b=>b.disabled=true)
    const statusButton=root.querySelector('[data-status]')
    if (statusButton) statusButton.textContent='正在检查…'
    let state
    try {
      state=await ctx.api(endpoint)
    } catch (err) {
      if (current!==version||!root.isConnected) return
      root.innerHTML=`<div class="between"><h2>Cloudflare Tunnel</h2><button data-retry>重试</button></div>
        <p class="error" role="alert">${esc(err.message)}</p>`
      root.querySelector('[data-retry]').onclick=reload
      return
    } finally {
      if (current===version) root.removeAttribute('aria-busy')
    }
    if (current!==version||!root.isConnected) return
    const {tunnel,problem,configured,origin,managed={}}=state
    const bound=state.bindings || []
    const find=kind=>bound.find(b=>b.kind===kind)
    bindings.dispatchEvent(new CustomEvent('tunnel-bindings',{detail:bound}))
    const healthy=tunnel?.status==='healthy'
    const ready=configured && usable.length>0
    const safe=canConfigureCF()
    const canBind=safe && healthy && ready && !problem && !!origin
    const panel=find('panel')
    const stage=!ready?0:!healthy?1:!panel?2:state.public_entry?3:4
    const online=healthy || tunnel?.status==='degraded'
    const automatic=!!managed.supported
    if (healthy) {
      failed=''
      waitUntil=0
    } else if (managed.running && !waitUntil && !failed) waitUntil=Date.now()+60000
    const waiting=tunnel && !healthy && !problem && !managed.problem && Date.now()<waitUntil
    const canInstall=automatic && tunnel && !waiting && ready && !problem && origin &&
      (managed.installed ? !healthy || !managed.running : !online && tunnel.status!=='unknown')
    const reconnect=!ready || (problem && tunnel?.status==='unknown')
    const status=tunnel ? states[tunnel.status] || states.unknown : '未创建'
    const desc=tunnel? `${esc(tunnel.name)}${managed.installed?' · 主控托管':''}${origin?' · 回源 '+esc(origin):''}`:
      '面板和订阅可共用一条隧道。验证新域名前，原入口保持可用。'
    const hint= !configured?'只需一个 Cloudflare API 令牌。请授予区域读取、DNS 编辑和账户的 Cloudflare Tunnel 编辑权限。':
      !usable.length?'没有可用区域。请确认区域已激活、代理未暂停，并检查令牌的资源范围。':
      waiting?'正在等待 Cloudflare 确认连接，将自动刷新…':
      managed.problem && (!healthy || managed.installed)?managed.problem:
      canInstall && managed.installed?'连接尚未恢复。请检查主控出站网络，或尝试修复本机连接器。':
      canInstall?'隧道已创建，点击安装后主控会自动获取连接令牌并启动 cloudflared。':
      tunnel && !healthy?'请检查主控机上的 cloudflared 和出站网络，恢复连接后再绑定域名。':
      healthy && !panel?'绑定面板域名后可验证新入口。订阅域名可以稍后添加。':''
    root.innerHTML=`
      <div class="between">
        <div class="dm-identity">
          <span class="badge">${icon('inbounds')}</span>
          <div>
            <div class="row"><h2>Cloudflare Tunnel</h2><span class="tag ${healthy?'on':''}" role="status"><i class="dot"></i>${esc(status)}</span></div>
            <p class="muted">${desc}</p>
          </div>
        </div>
        <div class="row">
          ${tunnel||problem?`<button data-status>${icon('refresh')} 检查连接</button>`:''}
          ${safe && reconnect?`<button data-configure class="pri">${configured?'检查令牌权限':'连接 Cloudflare'}</button>`:''}
          ${safe && canInstall?`<button data-install class="pri">${managed.installed?'修复本机连接器':'一键安装并连接'}</button>`:''}
        </div>
      </div>
      ${progress(stage,state.public_entry || state.loopback_only)}
      ${problem?`<p class="error" role="alert">${esc(problem)}</p>`:''}
      <p data-task role="status" class="error" ${failed?'':'hidden'}>${esc(failed)}</p>
      ${!safe?httpsGuide():hint && !problem?`<p class="muted" role="status">${esc(hint)}</p>`:''}
      ${safe && !tunnel && ready && !problem?createForm(usable,automatic):''}
      ${safe?panelAccess(state,panel,canBind):''}
      ${healthy||bound.length?`<div class="tn-routes">${Object.keys(kinds).map(k=>routeCard(k,find(k),canBind,safe&&configured)).join('')}</div>`:''}
      ${safe && tunnel && configured && !waiting?installSteps(state):''}`
    const on=(sel,fn)=>{const button=root.querySelector(sel); if (button) button.onclick=fn}
    on('[data-configure]', editToken)
    const create=root.querySelector('.tn-create')
    if (create) create.onsubmit=e=>{
      e.preventDefault()
      if (current!==version || busy || create.querySelector('[data-create]').disabled) return
      const {zone_id,name}=create.elements
      connect(reload,automatic,{zone_id:zone_id.value,name:name.value.trim()})
    }
    on('[data-install]',()=>{
      if (managed.installed && !confirm('将重新获取连接令牌并重启本机 cloudflared，隧道可能短暂中断。继续修复？')) return
      return connect(reload,true)
    })
    on('[data-finish]',()=>finishDialog(panel.host,ctx,refresh))
    on('[data-status]',reload)
    if (waiting) polling=setTimeout(reload,3000)
    on('[data-command]',()=>ctx.copyText(state.command))
    on('[data-connector]',e=>copyConnectorToken(e.currentTarget,ctx))
    for (const b of root.querySelectorAll('[data-connect]')){
      b.onclick=()=>bindDialog(b.dataset.connect,usable,state,ctx,fullName,refresh)
    }
    for (const b of root.querySelectorAll('[data-remove]')){
      b.onclick=async()=>{
        const {kind,zone_id,host}=find(b.dataset.remove)
        const request={kind,zone_id,host,action:'unbind'}
        b.disabled=true
        b.textContent='读取配置中…'
        try {
          const plan=await ctx.api(endpoint+'/preview',post(request))
          if (b.isConnected) reviewDialog(plan,request,ctx,refresh)
        } catch (err) {ctx.toast(err.message)}
        finally {b.disabled=false;b.textContent='预览解绑'}
      }
    }
    active=({kind,domain})=>{
      if (canBind && !find(kind)) return bindDialog(kind,usable,state,ctx,fullName,refresh,domain)
      root.querySelector(`[data-remove="${kind}"],[data-create],[data-configure],[data-install],[data-status]`)?.focus({preventScroll:true})
    }
    if (pending) {
      active(pending)
      pending=null
    }
  }
}
