import { esc, icon, formDialog, modal } from './ui.js'

const endpoint = '/api/cf/tunnel'
const post = body => ({method:'POST',body})
const kinds = {panel:'面板域名', sub:'订阅域名'}
const states = {inactive:'等待连接', healthy:'已连接', degraded:'连接不稳定', down:'已断开', unknown:'状态未知'}
const dnsActions = {create:'创建 CNAME',replace:'替换原解析',reuse:'沿用 CNAME',delete:'移除新增的 CNAME',restore:'恢复原解析',keep:'保留原解析'}
const zoneOptions = (zones,preferred) => zones.map(z =>
  `<option value="${esc(z.id)}" ${z.id===preferred?'selected':''}>${esc(z.name)}</option>`
).join('')

function createDialog(zones, ctx, reload) {
  const box = formDialog('创建专用 Tunnel', `
    <label>所属区域<select name="zone_id" required>${zoneOptions(zones)}</select>
      <small>将在该区域所属的 Cloudflare 账户内创建隧道。面板和订阅域名可共用这条隧道。</small></label>
    <label>Tunnel 名称<input name="name" required value="mmpanel" maxlength="63" autocomplete="off" spellcheck="false">
      <small>1–63 个英文字母、数字、短横线或下划线，首位须为字母或数字。</small></label>
    <p class="muted">API 令牌需要该账户的 Cloudflare Tunnel 编辑权限。创建后请在主控机上安装 cloudflared，连接正常后再绑定域名。</p>
    <label><input type="checkbox" required>确认在 Cloudflare 新建专用隧道，此步不修改 DNS</label>`,
  async ({zone_id,name}) => {
    name=name.trim()
    if (!/^[a-z0-9][a-z0-9_-]{0,62}$/i.test(name)) throw Error('请核对 Tunnel 名称')
    try {
      await ctx.api(endpoint+'/create',post({zone_id,name,confirm:true}))
    } catch (err) {
      // Creation can succeed even if the initial ingress write times out.
      // Read the stored Tunnel before offering another create action.
      await reload()
      if (form.isConnected) form.querySelector('[type=submit]').hidden=true
      throw err
    }
    ctx.toast('隧道已创建，请在主控机上安装连接器')
    await reload()
  },'确认创建')
  const form=box.querySelector('form')
  form.elements.name.select()
}

// Obtain the connector credential only on an explicit action. Never place
// it inline in a shell command, URL, notification or persisted page state.
async function copyConnectorToken(button,ctx) {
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
  if (!state.command) return ''
  return `<details class="tn-install" ${state.tunnel.status==='inactive'?'open':''}>
    <summary>安装 cloudflared 到主控机</summary>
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
        <button data-connector ${window.isSecureContext?'':'disabled'}>复制连接令牌</button>
      </div>
      ${window.isSecureContext?'':'<p class="warn">请通过 HTTPS 或本机 SSH 隧道访问面板后再复制令牌。</p>'}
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
  const note=panel
    ? '已安装的 Agent 仍使用原地址。请保留 SSH 通道，并单独核对 2053 等源站端口规则。'
    : '订阅令牌保持不变。地址变化后，请重新复制链接或扫码更新客户端。'
  const nextURL=plan.after_url||'跟随访问地址'
  const change=plan.before_url===plan.after_url ? nextURL+'（地址不变）' : (plan.before_url||'跟随访问地址')+' → '+nextURL
  const box=formDialog('复核'+title,`
    <div class="between"><strong class="dm-name">${esc(plan.host)}</strong><span class="tag">${dnsActions[plan.dns_action]}</span></div>
    <div class="stack dm-review tn-plan">
      <div><small>当前 DNS</small><div>${dnsRecord(plan.current)}</div></div>
      <div><small>变更后 DNS</small><div>${dnsRecord(after)}</div></div>
      <div><small>${bind?'新增路由':'移除路由'}</small><div>${panel?'面板与 Agent（含 /agent/ws）':'仅 /sub/ 路径'} → <code>${esc(plan.origin)}</code></div></div>
      <div><small>${panel?'面板地址':'订阅地址'}</small>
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
    <label>主机名<input name="host" value="${esc(domain)}" required placeholder="例如 ${panel?'panel-test':'sub'} 或完整域名" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
    <p class="muted" data-route></p>
    <p class="dm-notice">${panel?'建议先用空闲域名测试，保留 SSH 入口。绑定后面板登录页将公开。':'请使用与面板不同的域名。仅公开 /sub/ 路径，首页和管理接口不会开放。'}请勿为 ${panel?'/agent/ws':'/sub/'} 启用交互式 Access 验证。</p>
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
      hint.textContent=host.value.trim()?`https://${hostname()}${panel?'':'/sub/…'} → ${state.origin}`:'填写主机名后可查看完整地址'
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
      <small>${panel?'管理入口 · 含 /agent/ws':'订阅专用 · 仅 /sub/'}</small>
      ${binding?`<button data-remove="${kind}" class="del" ${canManage?'':'disabled'}>预览解绑</button>`:
        `<button data-connect="${kind}" ${canBind?'':'disabled'}>绑定${kinds[kind]}</button>`}
    </div>
  </div>`
}

function progress(stage) {
  const steps=['创建专用隧道','连接主控机','绑定域名']
  const done='<svg class="icon" viewBox="0 0 24 24" role="img" aria-label="已完成"><path d="M4 12l5 5L20 6" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>'
  return `<ol class="tn-steps">${steps.map((s,i)=>`<li ${i===stage?'aria-current="step"':''} class="${i<stage?'tn-done':''}"><b>${i<stage?done:i+1}</b>${s}</li>`).join('')}</ol>`
}

export function tunnelPanel(root,bindings,ctx,fullName) {
  let pending, active, version=0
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

  return async function load(zones,editToken) {
    const current=++version
    active=null
    const reload=()=>load(zones,editToken)
    const usable=zones.filter(z=>z.status==='active'&&!z.paused)
    root.setAttribute('aria-busy','true')
    root.querySelectorAll('button').forEach(b=>b.disabled=true)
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
    const {tunnel,problem,configured,origin}=state
    const bound=state.bindings || []
    const find=kind=>bound.find(b=>b.kind===kind)
    bindings.dispatchEvent(new CustomEvent('tunnel-bindings',{detail:bound}))
    const healthy=tunnel?.status==='healthy'
    const ready=configured && usable.length>0
    const canBind=healthy && ready && !problem && !!origin
    const stage=!tunnel?0:!healthy?1:bound.length===2?3:2
    const reconnect=!ready || (problem && tunnel?.status==='unknown')
    const status=tunnel ? states[tunnel.status] || states.unknown : '未创建'
    const desc=tunnel? `${esc(tunnel.name)}${origin?' · 回源 '+esc(origin):''}`:
      '在主控机上建立出站连接，让面板和订阅共用一条隧道。无需新增公网监听端口。'
    const hint= !configured?'先连接 Cloudflare。令牌需要区域读取、DNS 编辑及账户的 Cloudflare Tunnel 编辑权限。':
      !usable.length?'没有可用区域。请确认区域已激活、代理未暂停，并检查令牌的资源范围。':
      tunnel?.status==='inactive'?'等待 cloudflared 首次连接。完成安装后，请手动检查连接。':
      ['down','degraded'].includes(tunnel?.status)?'请在主控机检查 mmpanel-cloudflared.service 和出站网络，连接恢复后再添加域名。':
      tunnel && !healthy?'暂时无法确认连接，请核对令牌权限并重新检查。':''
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
          ${tunnel?`<button data-status>${icon('refresh')} 检查连接</button>`:''}
          ${reconnect?`<button data-configure class="pri">${configured?'检查令牌权限':'连接 Cloudflare'}</button>`:''}
          ${!tunnel && ready?`<button data-create class="pri" ${problem?'disabled':''}>${icon('plus')} 创建专用 Tunnel</button>`:''}
        </div>
      </div>
      ${tunnel||ready?progress(stage):''}
      ${problem?`<p class="error" role="alert">${esc(problem)}</p>`:''}
      ${hint?`<p class="muted">${hint}</p>`:''}
      ${healthy||bound.length?`<div class="tn-routes">${Object.keys(kinds).map(k=>routeCard(k,find(k),canBind,configured)).join('')}</div>`:''}
      ${tunnel && configured?installSteps(state):''}`
    const on=(sel,fn)=>{const button=root.querySelector(sel); if (button) button.onclick=fn}
    on('[data-configure]', editToken)
    on('[data-create]',()=>createDialog(usable,ctx,reload))
    on('[data-status]',reload)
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
      root.querySelector(`[data-remove="${kind}"],[data-create],[data-configure],[data-command],[data-status]`)?.focus({preventScroll:true})
    }
    if (pending) {
      active(pending)
      pending=null
    }
  }
}
