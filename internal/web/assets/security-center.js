import {api, esc, icon, toast, formDialog} from './ui.js'
import {manageVPS} from './vps.js'
import {renderAllowlist} from './allowlist.js'
import {showBackupDownload} from './backup-download.js'
import {eventLabel, eventDetail, eventGroup} from './security-events.js'

const base='/api/security'
const tabs={overview:'配置体检',devices:'登录设备',access:'访问控制',alerts:'安全通知',agents:'Agent 权限',events:'操作审计'}
const links={settings:'系统设置',domains:'域名管理',certs:'证书管理',...tabs}
const levels={risk:'优先处理',warn:'需核对',ok:'已通过',info:'提示'}
const alerts=[
  ['new_ip','新 IP 登录','该账号近 30 天首次从此 IP 成功登录。'],
  ['failures','验证失败触发封禁','同一 IP 在 10 分钟内累计验证失败 5 次，临时封禁 10 分钟。'],
  ['password','管理员密码变更','管理员在网页修改密码或在主控机执行密码重置。']
]
const permissions={terminal:'终端',upgrade:'升级',service:'服务',firewall:'防火墙',files:'文件',components:'组件'}
const stamp=at=>at?new Date(at*1000).toLocaleString('zh-CN',{hour12:false}):'未记录'
const href=key=>Object.hasOwn(tabs,key)?'#/security/'+key:'#/'+key
const go=key=>`<a href="${href(key)}">${esc(links[key])} ${icon('next')}</a>`
const glyphs={
  ok:'M5 12l4 4L19 6',risk:'M12 7v6m0 4v.1 M12 2 1 22h22z',
  warn:'M12 7v6m0 4v.1 M22 12a10 10 0 1 1-20 0a10 10 0 1 1 20 0',
  info:'M12 11v6m0-10v.1 M22 12a10 10 0 1 1-20 0a10 10 0 1 1 20 0'
}
const stateIcon=k=>`<span class="sc-state sc-${k}"><svg width="19" height="19" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2" fill="none" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${glyphs[k]}"></path></svg></span>`

export function checkSummary(list){
  const count=k=>list.filter(c=>c.state===k).length
  return {risk:count('risk'),warn:count('warn'),ok:count('ok'),info:count('info')}
}
export function checkRows(list){
  return list.map(c=>`<article class="sc-line">
      ${stateIcon(c.state)}
      <div class="sc-wide"><div class="row"><strong>${esc(c.title)}</strong><small class="sc-level sc-${c.state}">${levels[c.state]}</small></div>
      <p class="muted">${esc(c.detail)}</p></div>
      ${c.key==='secrets'?'<button type="button" data-backup>下载备份</button>':go(c.link)}
    </article>`).join('')
}

function overview(panel,data){
  const counts=checkSummary(data.checks)
  const order=Object.keys(levels)
  const rows=[...data.checks].sort((a,b)=>order.indexOf(a.state)-order.indexOf(b.state))
  panel.innerHTML=`<section class="card sc-summary">
    <div class="sc-heading"><div class="sc-shield">${icon('security')}</div>
      <div><h2>${counts.risk?counts.risk+' 项优先处理':counts.warn?counts.warn+' 项待核对':'暂无优先处理项'}</h2>
      <small>主控配置检查 · ${esc(stamp(data.at))}</small></div></div>
    <div class="sc-counts">${order.map(k=>`<span><b class="sc-${k}">${counts[k]}</b>${levels[k]}</span>`).join('')}</div>
  </section>
  <section class="card sc-rows">
    <div class="between"><h3>检查结果</h3><label class="sc-inline"><input type="checkbox" data-filter>只看需处理和核对的项目</label></div>
    <div data-checklist></div>
  </section>
  <p class="muted">仅检查本机设置和当前连接。外部防火墙、Cloudflare Access 和边缘证书请在服务商控制台核对。</p>`
  const show=()=>{
    const filter=panel.querySelector('[data-filter]').checked
    panel.querySelector('[data-checklist]').innerHTML=checkRows(filter?rows.filter(c=>['risk','warn'].includes(c.state)):rows) || '<p class="muted">当前没有需要处理的项目。</p>'
    const btn=panel.querySelector('[data-backup]')
    if(btn)btn.onclick=showBackupDownload
  }
  panel.querySelector('[data-filter]').onchange=show
  show()
}

export function sessionCards(rows,secure){
  return rows.map(s=>`<article class="sc-session">
    <div class="between">
      <div class="row"><strong>${esc(s.device || '旧版会话')}</strong>${s.current?'<span class="tag on">当前设备</span>':''}</div>
      ${!s.current?`<button type="button" data-revoke="${esc(s.id)}" ${secure?'':'disabled'}>注销</button>`:''}
    </div>
    <dl>${[['登录 IP',s.ip || '未记录'],['登录时间',stamp(s.login_at)],['最近活动',stamp(s.active_at)],['过期时间',stamp(s.expires_at)]].map(([name,v])=>`<div><dt>${name}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>
  </article>`).join('')
}
async function devices(panel){
  const {data:rows,secure}=await api(base+'/sessions')
  if(!panel.isConnected)return
  panel.innerHTML=`<section class="card stack">
    <div class="between"><h3>有效会话 · ${rows.length}</h3><button class="pri" data-revoke="others" ${secure && rows.some(s=>!s.current)?'':'disabled'}>注销其他设备</button></div>
    <p class="muted">每次登录产生一个会话，设备类型由浏览器提供，仅供参考。最近活动按分钟更新。${secure?'':'请通过 HTTPS 或本机访问后再注销。'}</p>
    ${sessionCards(rows,secure)}
    <a href="#/security/events">查看登录和注销记录 ${icon('next')}</a>
  </section>`
  for(const btn of panel.querySelectorAll('button[data-revoke]'))btn.onclick=()=>{
    const id=btn.dataset.revoke,all=id==='others'
    const s=rows.find(row=>row.id===id)
    formDialog(all?'注销其他设备':'注销登录设备',
      `<p>${all?'除当前会话外，该账号的其他登录会话都将失效。':`确认注销 ${esc(s?.device || '旧版会话')}（${esc(s?.ip || '未记录 IP')}）？`}</p><p class="muted">设备需要重新登录，关联的浏览器终端也会断开。</p>`,
      async()=>{
        const {count}=await api(base+'/sessions/revoke',{method:'POST',body:{id,confirm:true}})
        toast(`已注销 ${count} 个会话`)
        await devices(panel)
      },'确认注销')
  }
}

function notices(panel,data,reload){
  panel.innerHTML=`<section class="card stack">
    <div class="between"><h3>接收渠道</h3><a href="#/watches">配置与测试渠道 ${icon('next')}</a></div>
    <div class="row">${data.targets.map(t=>`<span class="tag on">${esc(t)}</span>`).join('')||'<span class="warn">暂未配置通知渠道。安全事件仍会记录在主控。</span>'}</div>
    <p class="muted">与服务监控共用通知渠道。Telegram 和 Webhook 在「系统设置」配置。消息包含事件、时间和来源 IP，不含密码或会话凭据。</p>
  </section><section class="card sc-rows">
    <h3>发送安全提醒</h3>
    ${alerts.map(([key,name,hint])=>`<label class="sc-line"><div class="sc-wide"><strong>${name}</strong><p class="muted">${hint}</p></div>
      <input type="checkbox" name="${key}" ${data.alerts[key]?'checked':''} ${data.secure?'':'disabled'}></label>`).join('')}
    <div class="between"><small>${data.secure?'主控每 15 秒检查新事件，短时间内的提醒会合并发送。':'请通过 HTTPS 或本机回环地址操作。'}</small>
    <button class="pri" data-save disabled>保存提醒设置</button></div>
  </section>`
  const values=()=>Object.fromEntries(alerts.map(([key])=>[key,panel.querySelector(`[name="${key}"]`).checked]))
  const button=panel.querySelector('[data-save]')
  panel.onchange=()=>{button.disabled=!data.secure||alerts.every(([k])=>values()[k]===data.alerts[k])}
  button.onclick=()=>{
    const next=values()
    formDialog('确认安全通知设置',
      `<p>${alerts.filter(([k])=>next[k]!==data.alerts[k]).map(([k,label])=>(next[k]?'开启':'关闭')+label).join('、')}</p>
        <label>当前管理员密码<input type="password" name="password" autocomplete="current-password" required></label>
        ${data.totp?'<label>两步验证码<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></label>':''}`,
      async auth=>{
        await api(base+'/alerts',{method:'PUT',body:{...auth,alerts:next}})
        toast('安全通知设置已保存')
        await reload()
      },'确认保存')
  }
}

function agents(panel,data,reload){
  panel.innerHTML=`<section class="card stack">
    <div class="between"><h3>逐台授权 · ${data.agents.length}</h3><a href="#/servers">服务器管理 ${icon('next')}</a></div>
    <p class="muted">下列开关代表主控授权。实际操作还需 Agent 在线、版本支持并通过 VPS 本机限制。仅监控模式不执行管理操作。</p>
    <input type="search" placeholder="按服务器名称筛选" aria-label="筛选服务器" data-search>
    <div data-servers></div></section>`
  const show=()=>{
    const text=panel.querySelector('[data-search]').value.trim().toLowerCase()
    const host=panel.querySelector('[data-servers]')
    host.innerHTML=data.agents.filter(a=>a.name.toLowerCase().includes(text)).map(a=>`<article class="sc-line">
      <div class="sc-wide"><div class="row"><strong>${esc(a.name)}</strong><small>${a.online?'在线':'离线'}${a.monitor_only?' · 仅监控':''}</small></div>
        <div class="row sc-pills">${a.unreadable?'<span class="warn">权限不可用，操作已受限</span>':Object.entries(permissions).map(([k,title])=>`<span class="tag ${a.permissions[k]?'on':''}">${title} · ${a.permissions[k]?'允许':'关闭'}</span>`).join('')}</div>
      </div><button data-policy="${a.id}">管理权限</button>
    </article>`).join('') || '<p class="muted">没有匹配的服务器。</p>'
    for(const el of host.querySelectorAll('[data-policy]'))el.onclick=()=>manageVPS(data.agents.find(a=>a.id===Number(el.dataset.policy)),'permissions',reload)
  }
  panel.querySelector('[data-search]').oninput=show
  show()
}

export function auditRows(items,group,text){
  const needle=text.trim().toLowerCase()
  return items.filter(e=>(!group||eventGroup(e.kind)===group) && [eventLabel(e),eventDetail(e),e.username,e.ip].some(v=>String(v||'').toLowerCase().includes(needle))).map(e=>`<div class="sc-event">
    <div><strong>${esc(eventLabel(e))}</strong> <small>${esc(eventDetail(e))}</small></div>
    <span>${esc(e.username || '—')}</span><code>${esc(e.ip==='local'?'主控本机':e.ip)}</code><small>${esc(stamp(e.at))}</small>
  </div>`).join('')
}
async function events(panel){
  const rows=(await api(base+'/events?limit=500')).data
  if(!panel.isConnected)return
  panel.innerHTML=`<section class="card stack"><div class="between"><h3>最近安全记录 · ${rows.length}</h3>
    <a href="#/logs">IP 封禁与主控日志 ${icon('next')}</a></div>
    <div class="sc-event-filter"><select aria-label="事件类型"><option value="">全部类型</option><option value="identity">登录与账号</option><option value="operations">节点与终端</option><option value="credentials">令牌与订阅</option><option value="settings">策略与设置</option></select>
    <input type="search" placeholder="搜索 IP、用户名、事件或 VPS 编号" aria-label="搜索安全记录"></div>
    <div data-audit></div><small>显示最近 500 条记录内的匹配结果。终端记录包含会话事件，不保存输入和输出。</small></section>`
  const show=()=>{panel.querySelector('[data-audit]').innerHTML=auditRows(rows,panel.querySelector('select').value,panel.querySelector('input').value)||'<p class="muted">没有匹配的记录。</p>'}
  panel.querySelector('select').onchange=panel.querySelector('input').oninput=show
  show()
}

export async function renderSecurity(host){
  const section=location.hash.split('/')[2]
  const tab=Object.hasOwn(tabs,section)?section:'overview'
  host.innerHTML=`<section class="sc-root stack"><div class="between">
    <div class="sc-nav">${Object.entries(tabs).map(([k,name])=>`<a href="${href(k)}" ${k===tab?'aria-current="page"':''}>${name}</a>`).join('')}</div>
    <button type="button" data-reload>${icon('refresh')} 刷新</button>
  </div><div data-sc-body></div></section>`
  const shell=host.querySelector('.sc-root'),body=shell.querySelector('[data-sc-body]')
  const reload=async()=>{
    if(!shell.isConnected)return
    const panel=document.createElement('div')
    panel.className='stack'
    panel.textContent='正在读取…'
    body.replaceChildren(panel)
    try{
      if(tab==='access'){
        panel.classList.add('card')
        return await renderAllowlist(panel)
      }
      if(tab==='events')return await events(panel)
      if(tab==='devices')return await devices(panel)
      const data=await api(base+'/center')
      if(!panel.isConnected)return
      panel.textContent=''
      await ({overview,alerts:notices,agents})[tab](panel,data,reload)
    }catch(e){if(panel.isConnected)panel.innerHTML=`<p class="card error" role="alert">${esc(e.message)}</p>`}
  }
  shell.querySelector('[data-reload]').onclick=reload
  await reload()
}
