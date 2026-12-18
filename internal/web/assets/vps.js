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
const service = (name,state,text) => `<div><small>${name}</small>
  <strong class="${state==='active' ? 'vps-ok' : state==='failed' ? 'del' : ''}">${text || label(services,state)}</strong></div>`

export function manageVPS(server) {
  const path = '/api/servers/'+server.id+'/vps'
  const box = modal(server.name+' · 服务与防火墙','<section class="vps-admin stack"></section>')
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
      paint(`<div class="vps-services">
        ${service('Xray',s.xray)}${service('sing-box',s.singbox)}
        ${service('UFW',s.ufw,label({active:'已启用',inactive:'未启用'},s.ufw))}
      </div>
      <div class="between"><h3>IPv4 入站规则</h3><button type="button" data-refresh>${icon('refresh')} 刷新</button></div>
      ${addresses.length ? `<label>本机目标地址<select aria-label="本机 IPv4 地址">
          ${address?'':'<option disabled selected value="">请选择节点监听的本机地址</option>'}
          ${addresses.map(a=>`<option ${a===address?'selected':''}>${esc(a)}</option>`).join('')}
        </select></label>` : '<p class="muted">未找到可选择的本机 IPv4，请检查网卡配置。</p>'}
      ${s.ufw!=='active'?'<p class="muted">请在 VPS 核对 UFW 的安装与启用状态。面板不会自动启用或重置防火墙。</p>':''}
      ${s.lock ? `<details class="vps-note muted"><summary>当前只读 · 如何允许管理</summary>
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
      button('[data-diagnose]',()=>diagnose(server.id))
      for (const b of content.querySelectorAll('[data-rule]')) b.onclick=()=>{
        const i=Number(b.dataset.rule), n=nodes[i]
        preview({version,address,action:s.rules[i].action,network:n.network,inbound_id:n.inbound_id})
      }
    } catch(e) {
      if (!active()) return
      paint('<div class="between"><p>暂时无法获取 VPS 状态</p><button data-refresh>重新读取</button></div>')
      error.textContent=e.message
      button('[data-refresh]',()=>refresh(''))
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
        <label>当前管理员密码<input type="password" name="password" autocomplete="current-password" required></label>
        ${p.totp?'<label>两步验证码<input name="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9]{6}" required></label>':''}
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
  box.addEventListener('close',()=>content.replaceChildren(),{once:true})
  return refresh('')
}
