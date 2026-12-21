import {api, esc, icon, modal, toast} from './ui.js'
import {diagnose} from './diagnostics.js'

const services = {
  active:'运行中', inactive:'未运行', failed:'启动失败', missing:'未安装',
  activating:'启动中', deactivating:'停止中',
}
const filters = {
  managed:'面板已放行', allowed:'现有规则允许', denied:'现有规则拒绝',
  default:'默认拒绝', unknown:'需手动核对',
}
const listening = {pass:'已监听',fail:'无外部监听',unknown:'监听未知'}
const label = (labels,state) => Object.hasOwn(labels,state) ? labels[state] : '未确认'
const actions = {start:'启动',stop:'停止',restart:'重启'}
const serviceName = key => key==='xray'?'Xray':'sing-box'
const adminFields = totp => `<label>当前管理员密码<input type="password" name="password" autocomplete="current-password" required></label>
  ${totp?'<label>两步验证码<input name="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" required></label>':''}`

const permissionFields = [
  ['terminal','浏览器终端','Agent 终端和手动 SSH。关闭时会断开当前终端。'],
  ['upgrade','Agent 升级','在线更新及旧版 Agent 通过 SSH 的首次升级。'],
  ['service','服务启停','启动、停止或重启 Xray 和 sing-box。关闭后仍可看日志。'],
  ['firewall','防火墙写入','放行端口或撤销面板规则。关闭后仅查看，不删除现有规则。'],
  ['files','文件管理','允许浏览 Agent 专用文件目录，写入和恢复需再次验证。默认关闭。'],
  ['components','组件变更','允许受支持的 Agent 安装、升级或回退组件。默认关闭。'],
]
const permissionsButton = `<button type="button" data-permissions>${icon('certs')} Agent 权限</button>`

export function permissionForm(data,secure) {
  const p={files:false,components:false,...data.permissions}
  if (!p?.revision || permissionFields.some(([k])=>typeof p[k]!=='boolean')) throw Error('权限信息不完整，请重新读取')
  return `<form class="stack vps-permissions" autocomplete="off">
    <div class="between"><h3>Agent 权限</h3><small>${esc(data.name)} · ${esc(data.address)}</small></div>
    <div class="vps-permission-list">${permissionFields.map(([key,name,help])=>`<label>
      <input type="checkbox" name="${key}" ${p[key]?'checked':''} ${secure?'':'disabled'}>
      <span><strong>${name}</strong><small>${help}</small></span>
    </label>`).join('')}</div>
    <p class="muted">仅限制主控发起的以上操作。勾选后仍需 Agent 在线且本机已授权。不会切换监控模式，也不改变节点部署、证书签发或独立 SSH 登录。</p>
    ${secure?`<p class="vps-note muted" data-changes role="status">当前没有改动</p>
      <div class="grid2">${adminFields(data.totp)}</div>
      <label><input type="checkbox" name="confirm" required>已核对服务器和权限变更</label>`:
      '<p class="warn">请通过 HTTPS 或本机回环地址登录面板后修改权限。</p>'}
    <div class="between"><button type="button" data-back>${icon('back')} 返回</button>
      ${secure?'<button type="submit" class="pri" disabled>保存权限</button>':''}</div>
  </form>`
}

export function terminalChoices({agent_terminal_user:user,agent_terminal_ref:ref,terminal},secure) {
  if(!secure) return '<p class="muted">请从 HTTPS 面板或本机回环地址打开终端和服务操作。</p>'
  const enabled=typeof user==='string' && user.trim() && user.trim()!=='root' && typeof ref==='string' && ref.trim()
  return `<section class="vps-connect vps-note">
    <div class="between">
      <div><h3>浏览器终端</h3>
        <small>${enabled?`Agent 已授权 · <code>${esc(user)}</code>`:'Agent 终端未启用'}</small>
      </div>
      <div class="row">
        ${enabled?`<button type="button" data-agent-terminal class="pri">${icon('agentops')} Agent 终端</button>`:''}
        ${terminal?`<button type="button" data-terminal>${icon('logs')} 手动 SSH</button>`:''}
      </div>
    </div>
    ${enabled?'':`<details class="muted"><summary>如何免输 VPS 账号和密码</summary>
      <p>升级完整管理 Agent，确保本机 SSH 服务可用。在可信的 VPS 控制台为专用普通用户授权一次，不能使用 root。</p>
      <p>将 <code>ops</code> 换成已有的普通用户名，再执行以下命令。</p>
      <p><code>sudo /usr/local/bin/mmpanel-agent terminal-setup --user ops</code></p>
      <p>按提示在 VPS 上授权公钥，重启 Agent 后刷新本页。详见项目文档 <code>docs/terminal.md</code>。</p>
    </details>`}
  </section>`
}

export function agentTerminalFields(address,user,totp) {
  return `<h3>Agent 终端</h3>
    <div class="vps-note">
      <small>将通过 Agent 连接</small>
      <p><strong>${esc(user)}</strong> @ ${esc(address)}</p>
      <p class="muted">仅需验证面板管理员身份。SSH 私钥保留在 VPS 上，无需输入 VPS 登录信息。</p>
    </div>
    ${adminFields(totp)}
    <p class="muted">关闭窗口即断开，空闲 10 分钟自动退出。面板不保存终端内容。</p>
    <label><input type="checkbox" name="confirm" required>已核对服务器和授权用户，允许 Agent 打开本次终端</label>`
}

function service(key,state,logs,control) {
  const ops = state==='active'?['restart','stop']:['inactive','failed'].includes(state)?['start']:[]
  return `<div><div class="between"><strong>${serviceName(key)}</strong>
    <span class="${state==='active'?'vps-ok':state==='failed'?'del':'muted'}">${label(services,state)}</span></div>
    ${logs ? `<div class="row" data-unit="${key}">
      <button data-operation="logs">日志</button>
      ${control?ops.map(op=>`<button data-operation="${op}" class="${op==='stop'?'del':''}">${actions[op]}</button>`).join(''):''}
    </div>`:''}</div>`
}

export function manageVPS(server,initial='status',afterSave) {
  const path = '/api/servers/'+server.id+'/vps'
  const box = modal(server.name+' · VPS 管理','<section class="vps-admin stack"></section>')
  const content = box.querySelector('.vps-admin')
  const error = box.querySelector('.error')
  const active = () => content.isConnected && box.open
  const get = selector => content.querySelector(selector)
  const button = (selector,action) => { const b=get(selector); if(b) b.onclick=action }
  const back = () => '<button type="button" data-back>'+icon('back')+' 返回列表</button>'
  let address=''
  const paint = html => {
    content.innerHTML=html
    error.textContent=''
    box.scrollTop=0
  }
  async function permissions() {
    paint('<p class="muted" role="status">正在读取此 VPS 的 Agent 权限…</p>')
    const leave=()=>initial==='permissions'?box.close():refresh()
    try {
      const data=await api(path+'/permissions')
      if(!active()) return
      const secure=data.secure && window.isSecureContext
      paint(permissionForm(data,secure))
      button('[data-back]',leave)
      if(!secure) return
      const form=get('form'), f=form.elements, submit=get('[type=submit]')
      const changes=()=>{
        const lines=permissionFields.flatMap(([key,label])=>f[key].checked===data.permissions[key]?[]:[(f[key].checked?'开启':'关闭')+label])
        get('[data-changes]').textContent=lines.length?'本次将'+lines.join('、'):'当前没有改动'
        submit.disabled=!lines.length
        f.confirm.checked=false
      }
      for(const [key] of permissionFields) f[key].onchange=changes
      form.onsubmit=async e=>{
        e.preventDefault()
        if(submit.disabled || !form.reportValidity()) return
        const body=Object.fromEntries(permissionFields.map(([key])=>[key,f[key].checked]))
        Object.assign(body,{revision:data.permissions.revision,password:f.password.value,code:f.code?.value||'',confirm:f.confirm.checked})
        f.password.value=''
        if(f.code) f.code.value=''
        f.confirm.checked=false
        for(const el of f) el.disabled=true
        submit.textContent='正在保存…'
        error.textContent=''
        try {
          const request=api(path+'/permissions',{method:'PUT',body})
          body.password=body.code=''
          const result=await request
          toast(result.message)
          if(active()) leave()
          afterSave?.()
        } catch(err) {
          if(!active() || !form.isConnected) return
          error.textContent=err.message
          for(const el of f) el.disabled=false
          submit.textContent='保存权限'
          if(!get('[data-reload]')) {
            submit.insertAdjacentHTML('beforebegin','<button type="button" data-reload>重新读取</button>')
            button('[data-reload]',permissions)
          }
        }
      }
    } catch(err) {
      if(!active()) return
      paint(' <div class="between"><button data-back>返回</button><button data-reload>重新读取权限</button></div>')
      error.textContent=err.message
      button('[data-back]',leave)
      button('[data-reload]',permissions)
    }
  }
  async function refresh(next=address) {
    paint('<p class="muted" role="status">正在读取本机服务、监听和 UFW 规则…</p>')
    try {
      const data = await api(path+(next?'?address='+encodeURIComponent(next):''))
      if (!active()) return
      const {status:s,nodes,version}=data
      address=s.address || ''
      const addresses=s.addresses || []
      const rw=s.ufw==='active' && !s.lock && !!address
      const row=(n,i)=>{
        const rule=s.rules[i], action=rule.action
        return `<article class="vps-node">
          <div><b>${esc(n.name)}</b><span class="mono">${esc(n.network.toUpperCase())} ${esc(n.port)}</span></div>
          <div><span class="${rule.listening==='fail'?'warn':''}">${label(listening,rule.listening)}</span>
            <span class="${['managed','allowed'].includes(rule.state)?'vps-ok':'muted'}">${s.ufw!=='active'?'UFW 不可用':label(filters,rule.state)}</span></div>
          ${rw && action ? `<button data-rule="${i}" class="${action==='revoke'?'del':''}">${action==='revoke'?'撤销放行':'放行端口'}</button>` : '<small>只读</small>'}
        </article>`
      }
      const secure=data.secure && window.isSecureContext
      const logs=secure && s.service_logs
      const p=data.permissions||{}
      const closed=permissionFields.filter(([key])=>p[key]===false).map(([,name])=>name)
      const needSSH=p.terminal!==false && !s.terminal && !s.agent_terminal_user
      const needService=p.service!==false && !s.service_control
      paint(`<div class="between">${permissionsButton}<small>${closed.length?'已关闭 '+closed.join('、'):'按 Agent 本机授权执行'}</small></div>
      ${p.terminal===false?'':terminalChoices(s,secure)}
      <div class="between"><h3>系统服务</h3>
        <button type="button" data-refresh>${icon('refresh')} 刷新</button></div>
      <div class="vps-services">
        ${service('xray',s.xray,logs,s.service_control)}${service('sing-box',s.singbox,logs,s.service_control)}
      </div>
      ${secure && (!logs || needSSH || needService)?`<details class="muted"><summary>部分运维功能不可用</summary>
          <p>请升级完整管理 Agent 至 0.21.0 或更高版本，确保通过 HTTPS 或回环地址接入。</p>
          ${needService?'<p>服务操作要求以 root 运行 Agent 并使用默认的 xray 和 sing-box 单元。</p>':''}
          ${needSSH?'<p>手动 SSH 需要可读取的 Ed25519 主机公钥。使用非标准端口时，请在 Agent 环境中设置 MMP_SSH_PORT。</p>':''}
        </details>`:''}
      <div class="between"><h3>IPv4 入站规则</h3><span class="muted">UFW · ${label({active:'已启用',inactive:'未启用'},s.ufw)}</span></div>
      ${addresses.length ? `<label>本机目标地址<select aria-label="本机 IPv4 地址">
          ${address?'':'<option disabled selected value="">请选择节点监听的本机地址</option>'}
          ${addresses.map(a=>`<option ${a===address?'selected':''}>${esc(a)}</option>`).join('')}
        </select></label>` : '<p class="muted">未找到可选择的本机 IPv4，请检查网卡配置。</p>'}
      ${s.ufw!=='active'?'<p class="muted">请在 VPS 核对 UFW 的安装与启用状态。面板不会自动启用或重置防火墙。</p>':''}
      ${p.firewall===false?'<p class="muted">防火墙写入已在 Agent 权限中关闭，现有规则继续生效。</p>':s.lock ? `<details class="vps-note muted"><summary>UFW 只读 · 如何允许管理</summary>
        ${s.lock==='transport'?'<p>请先将完整管理 Agent 的主控地址改为 HTTPS 或本机回环 IP。</p>':''}
        <p>确认保留 SSH 访问通道后，为以 root 运行的完整管理 Agent 配置环境变量 <code>MMP_ALLOW_UFW=1</code>，再重启该 Agent。标准安装可在 <code>/etc/mmpanel-agent.env</code> 中另起一行追加，保留原有令牌。</p>
        </details>` : ''}
      <div class="vps-rules">${nodes.length?nodes.map(row).join(''):'<p class="muted">还没有已成功部署的节点，完成部署后可在这里核对端口。</p>'}</div>
      ${data.truncated?'<p class="warn">仅显示前 64 个已部署的协议端口。</p>':''}
      <p class="muted">按最近一次成功部署列出。仅管理已核实的 Xray 和 sing-box 节点，不修改原有规则、IPv6 或云安全组。删除节点、变更端口或轮换令牌前，请先撤销面板放行的规则。</p>
      <div class="between"><a href="#/inbounds/${server.id}">管理节点 ${icon('next')}</a>
        ${nodes.length?'<button data-diagnose>一键体检</button>':''}</div>`)
      get('a').onclick=()=>box.close()
      if (get('select')) get('select').onchange=e=>refresh(e.target.value)
      button('[data-refresh]',()=>refresh())
      button('[data-permissions]',permissions)
      button('[data-agent-terminal]',()=>terminal({agentUser:s.agent_terminal_user,ref:s.agent_terminal_ref},data.totp))
      button('[data-terminal]',()=>terminal(s.terminal,data.totp))
      for(const b of content.querySelectorAll('[data-operation]')) b.onclick=()=>{
        const key=b.closest('[data-unit]').dataset.unit
        if(b.dataset.operation==='logs') showLogs(key)
        else changeService(key,b.dataset.operation,data.totp)
      }
      button('[data-diagnose]',()=>diagnose(server.id))
      for (const b of content.querySelectorAll('[data-rule]')) b.onclick=()=>{
        const i=Number(b.dataset.rule), n=nodes[i]
        preview({version,address,action:s.rules[i].action,network:n.network,inbound_id:n.inbound_id})
      }
    } catch(e) {
      if (!active()) return
      paint(`<div class="between"><p>暂时无法获取 VPS 状态</p>${permissionsButton}<button data-refresh>重新读取</button></div>`)
      button('[data-permissions]',permissions)
      error.textContent=e.message
      button('[data-refresh]',()=>refresh(''))
    }
  }
  async function showLogs(key) {
    paint(`<div class="between"><h3>${serviceName(key)} · 服务日志</h3>${back()}</div>
      <p class="muted">最近 40 条，按本地时间倒序显示。仅展示级别和事件分类，原文留在 VPS。</p>
      <div class="vps-journal" role="status">正在读取…</div>
      <div class="between"><label><input type="checkbox" data-warn>仅看警告和错误</label>
        <button type="button" data-reload>${icon('refresh')} 刷新日志</button></div>`)
    const list=get('.vps-journal'), filter=get('[data-warn]'), reload=get('[data-reload]')
    button('[data-back]',()=>refresh())
    reload.disabled=true
    reload.onclick=()=>showLogs(key)
    try {
      const result=await api(path+'/service',{method:'POST',body:{service:key,action:'logs'}})
      if (!active() || !list.isConnected) return
      const entries=(result.logs || []).reverse()
      const render=()=>{
        const rows=entries.filter(e=>!filter.checked || e.priority<=4)
        list.innerHTML=rows.map(e=>`<div>
          <time>${esc(new Date(e.at*1000).toLocaleString())}</time>
          <span class="${e.priority<=4?'warn':'muted'}">${e.priority<=3?'错误':e.priority===4?'警告':e.priority===7?'调试':'信息'}</span>
          <span>${esc(e.event)}</span></div>`).join('') || '<p class="muted">没有匹配的日志记录</p>'
      }
      filter.onchange=render
      render()
    } catch(e) {
      if(active() && list.isConnected) list.textContent=e.message
    } finally { reload.disabled=false }
  }
  function changeService(key,action,totp) {
    const name=serviceName(key), title=actions[action]+' '+name
    paint(`<form class="stack"><h3>${title}</h3>
      <div class="vps-note">${esc(server.name)} · ${key}.service
        <p>${action==='start'?'将使用 VPS 上现有的配置启动服务，已配置的端口会恢复监听。':
          action==='stop'?'停止后，此服务的所有节点将持续不可用，直到再次启动。':'重启会短暂中断此服务上所有节点的连接。'}</p>
      </div>
      ${adminFields(totp)}
      <label><input type="checkbox" required>已核对服务器和影响范围</label>
      <div class="between">${back()}<button type="submit" class="${action==='stop'?'del':'pri'}">确认${title}</button></div>
    </form>`)
    button('[data-back]',()=>refresh())
    get('form').onsubmit=async e=>{
      e.preventDefault()
      const form=e.currentTarget, submit=get('[type=submit]')
      if (submit.disabled) return
      submit.disabled=true
      get('[data-back]').disabled=true
      submit.textContent='正在核对服务状态…'
      try {
        const request=api(path+'/service',{method:'POST',body:{service:key,action,...Object.fromEntries(new FormData(form))}})
        form.reset()
        const result=await request
        if (!active()) return
        toast(title+'成功，'+result.message)
        await refresh()
      } catch(e) {
        if(!active()) return
        paint(`<div class="between"><h3>${title}未确认</h3>${back()}</div>`)
        error.textContent=e.message
        button('[data-back]',()=>refresh())
      } finally { form.reset() }
    }
  }
  function terminal({fingerprint,port,agentUser,ref},totp) {
    paint(`<form class="stack" autocomplete="off">
      ${agentUser?agentTerminalFields(server.address,agentUser,totp):`
      <h3>手动 SSH · ${esc(server.address)} · ${esc(port)}</h3>
      <div class="vps-note">
        <small>Agent 读取的 Ed25519 主机指纹</small><p class="mono">${esc(fingerprint)}</p>
        <details class="muted"><summary>如何独立核对</summary>
          在可信的 VPS 控制台运行 <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256</code>，核对 SHA256 指纹。不一致时请停止连接。
        </details>
      </div>
      <div class="grid2">
        <label>SSH 用户名<input name="username" required maxlength="64" placeholder="建议使用日常运维账户" autocapitalize="none" spellcheck="false"></label>
        <label>SSH 登录方式<select data-method><option value="password">密码</option><option value="key">私钥文件</option></select></label>
      </div>
      <label data-secret>SSH 密码<input name="ssh" type="password" autocomplete="off" maxlength="1024" required></label>
      <div class="grid2" data-key hidden>
        <label>SSH 私钥 · 最多 16 KiB<input name="key" type="file"></label>
        <label>私钥口令（可选）<input name="passphrase" type="password" autocomplete="off" maxlength="1024"></label>
      </div>
      ${adminFields(totp)}
      <p class="muted">主控会在内存中使用本次 SSH 凭据。关闭窗口即断开，空闲 10 分钟自动退出。面板不保存凭据和终端内容。</p>
      <label><input type="checkbox" required>已核对 VPS 主机指纹，授权主控连接此服务器</label>`}
      <div class="between">${back()}<button class="pri" type="submit">验证并连接</button></div>
    </form>`)
    const form=get('form'), method=get('[data-method]'), fields=form.elements
    let pending
    button('[data-back]',()=>{
      pending?.abort()
      form.reset()
      refresh()
    })
    if(method) method.onchange=()=>{
      const useKey=method.value==='key'
      get('[data-secret]').hidden=useKey
      get('[data-key]').hidden=!useKey
      fields.ssh.required=!useKey
      fields.key.required=useKey
      fields.ssh.value=fields.passphrase.value=fields.key.value=''
    }
    form.onsubmit=async e=>{
      e.preventDefault()
      const submit=get('[type=submit]')
      if(submit.disabled || !form.reportValidity()) return
      submit.disabled=true
      error.textContent=''
      submit.textContent='正在验证…'
      const endpoint=path+'/terminal'
      const body=agentUser?{mode:'agent',ref,confirm:fields.confirm.checked}:{fingerprint,port}
      body.password=fields.password.value
      body.code=fields.code?.value || ''
      const credentials={}
      const keyMode=method?.value==='key'
      let file=keyMode?fields.key.files[0]:null
      if(!agentUser) {
        credentials.username=fields.username.value.trim()
        if(keyMode) credentials.passphrase=fields.passphrase.value
        else credentials.password=fields.ssh.value
        fields.ssh.value=fields.passphrase.value=fields.key.value=''
      }
      fields.password.value=''
      if(fields.code) fields.code.value=''
      form.querySelector('[type=checkbox]').checked=false
      const locked=form.querySelectorAll('input,select')
      locked.forEach(field=>field.disabled=true)
      pending=new AbortController()
      const {signal}=pending
      const clear=()=>{
        file=null
        body.password=body.code=''
        for(const key of Object.keys(credentials)) credentials[key]=''
      }
      const cancel=()=>pending.abort()
      box.addEventListener('close',cancel,{once:true})
      signal.addEventListener('abort',clear,{once:true})
      try {
        if(keyMode && (!file || file.size>16384 || !file.size)) throw Error('请选择 16 KiB 以内的 SSH 私钥文件')
        const {openTerminal}=await import('./terminal.js')
        if(signal.aborted || !active() || !form.isConnected) return
        const request=api(endpoint,{method:'POST',body,signal})
        body.password=body.code=''
        const {ticket}=await request
        if(!ticket) throw Error('终端授权失败，请重新验证')
        // Read private key bytes only after the panel has confirmed the admin.
        if(file) credentials.privateKey=await file.text()
        if(signal.aborted || !active() || !form.isConnected) return
        form.reset()
        openTerminal(box,content,endpoint,{...credentials,ticket},()=>refresh(),agentUser)
      } catch(e) {
        if(signal.aborted || !active()) return
        if(!form.isConnected) {
          paint(`<div class="between"><h3>无法打开终端</h3>${back()}</div>`)
          button('[data-back]',()=>refresh())
        }
        error.textContent=e.message
        submit.disabled=false
        submit.textContent='验证并连接'
      } finally {
        clear()
        locked.forEach(field=>field.disabled=false)
        box.removeEventListener('close',cancel)
        signal.removeEventListener('abort',clear)
        pending=null
      }
    }
  }
  async function preview(body) {
    paint('<p class="muted" role="status">正在核对服务进程、端口归属和规则…</p>')
    try {
      const p=await api(path+'/preview',{method:'POST',body})
      if (!active()) return
      const allow=p.action==='allow', n=p.node
      paint(`<form class="stack">
        <h3>${allow?'放行节点端口':'撤销面板放行规则'}</h3>
        <div class="vps-note"><b>${esc(n.name)}</b>
          <p class="mono">任意 IPv4 来源 → ${esc(p.address)}:${esc(n.port)} / ${esc(n.network.toUpperCase())}</p>
          <p>${allow?'本机将持续允许任意 IPv4 来源访问这个端口，可能产生公网流量。':'仅删除面板标记的这条规则，可能中断用户连接。其他规则仍可能允许访问。'}</p>
        </div>
        ${adminFields(p.totp)}
        <label><input type="checkbox" required>我已核对地址、协议和端口，确认修改本机 UFW</label>
        <p class="muted">预览两分钟内有效。每次只改一条规则，提交前将再次检查。</p>
        <div class="between">${back()}<button type="submit" class="${allow?'pri':'del'}">${allow?'确认放行':'确认撤销'}</button></div>
      </form>`)
      button('[data-back]',()=>refresh())
      get('form').onsubmit=async event=>{
        event.preventDefault()
        const form=event.currentTarget
        const submit=get('[type=submit]')
        if (submit.disabled) return
        submit.disabled=true
        get('[data-back]').disabled=true
        submit.textContent='正在核验…'
        error.textContent=''
        try {
          const result=await api(path+'/apply',{method:'POST',body:{id:p.id,...Object.fromEntries(new FormData(form))}})
          toast(result.message)
          if (active()) await refresh()
        } catch(e) {
          if (!active()) return
          paint(`<div class="between"><h3>请重新核对规则</h3>${back()}</div>`)
          error.textContent=e.message
          button('[data-back]',()=>refresh())
        } finally { form.reset() }
      }
    } catch(e) {
      if (!active()) return
      paint(`<div class="between"><h3>未通过预览检查</h3>${back()}</div>`)
      error.textContent=e.message
      button('[data-back]',()=>refresh())
    }
  }
  box.addEventListener('close',()=>{
    get('form')?.reset()
    content.replaceChildren()
  },{once:true})
  return initial==='permissions'?permissions():refresh('')
}
