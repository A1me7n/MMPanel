import { esc, icon } from './ui.js'
import { showBackupDownload } from './backup-download.js'
import { deploymentBadge, reviewDeployment } from './nodes.js'

const moment = at => new Date(at*1000).toLocaleString('zh-CN',{hour12:false})
const byDate = (a,b) => a.not_after-b.not_after

export function renderMaintenance(host,{servers,certs,deployments,sources=[],refresh}) {
  const plans = new Map(deployments.map(d=>[d.server_id,d]))
  const now = Date.now()/1000
  const near = (at,days) => at && at-now<=days*86400
  const due = certs.filter(c=>c.not_after && now >= c.warn_at).sort(byDate)
  const notices = []
  const events = []
  for (const s of servers) {
    const d=plans.get(s.id)
    const detail = '#/monitor/'+s.id, nodes = '#/inbounds/'+s.id
    if (!s.online) notices.push([s.name, s.last_seen ? '已离线 · '+moment(s.last_seen) : '尚未接入 Agent',detail,'检查接入'])
    if (near(s.expires_at,7)) notices.push([s.name, '服务器'+(s.expires_at<now?'已到期':'即将到期')+' · '+moment(s.expires_at),detail,'查看详情'])
    if (!d) continue
    if (d.warning || d.error) notices.push([s.name,d.error || d.warning,nodes,'查看节点'])
    else if (d.status==='pending' || (d.status==='unverified' && d.enabled_count))
      notices.push([s.name,d.applied_version?'有未部署的修改':'首次部署前请核对远端配置',nodes,'复核变更'])
    for (const item of d.history || []) events.push({...item,server:s})
  }
  for (const c of certs.slice().sort(byDate)) {
    const s = c.renewal
    const text = !s?.busy && (s?.problem || s?.last_error)
    if (text) notices.push([c.name, text,'#/certs','检查续期'])
    else if (due.includes(c)) notices.push([c.name, '证书'+(c.not_after<=now?'已过期':'即将到期')+' · '+moment(c.not_after),'#/certs','查看证书'])
    if (s?.review_nodes) notices.push([c.name, '上次续期有节点未能同步，请核对部署记录','#/inbounds','查看节点'])
  }
  for (const source of sources) {
    if (source.enabled && source.error) {
      notices.push([source.name,'订阅源刷新失败，已保留上次成功的节点。'+source.error,'#/subs','检查订阅源'])
    }
  }
  events.sort((a,b)=>b.at-a.at)
  const header=(name,count)=>`<div class="between"><h2>${name}</h2><span class="tag">${count}</span></div>`
  const quiet=message=>`<p class="muted">${message}</p>`
  host.innerHTML=`<section class="stack care">
    <div class="between">
      <p class="muted">检查最近的部署、服务器状态、证书和订阅源。</p>
      <div class="row"><a href="#/settings">通知设置 ${icon('next')}</a><button class="care-download" type="button" data-backup-download>${icon('down')} 下载数据库备份</button></div>
    </div>
    <div class="grid2">
      <article class="card stack">
        ${header('待处理',notices.length)}
        <div class="care-items">${notices.map(([name,text,href,label])=>`<div class="care-item">
          <div><b>${esc(name)}</b><p class="muted">${esc(text)}</p></div><a href="${href}">${label} ${icon('next')}</a>
        </div>`).join('') || quiet('当前没有离线、临期或需要复核的项目。')}</div>
      </article>
      <article class="card stack">
        ${header('服务状态',servers.length+' 台')}
        <div class="care-items">${servers.map(s=>{
          const text = !s.online?'Agent 离线':s.monitor_only?'仅监控 · Agent 在线':s.version?'Agent '+s.version:'Agent 在线'
          const d = plans.get(s.id)
          return `<div class="care-item"><div><a href="#/monitor/${s.id}">${esc(s.name)}</a>
            <p class="muted">${esc(text)}${!s.monitor_only && s.online ? ' · Xray '+(s.xray_running?'运行中':'未报告运行') : ''}</p></div>
            ${s.monitor_only ? `<span class="tag">仅监控</span>` : `<a href="#/inbounds/${s.id}">${d?.enabled_count || d?.applied_at || d?.error ? deploymentBadge(d) : '配置节点'} ${icon('next')}</a>`}
          </div>`
        }).join('') || '<a href="#/servers">接入服务器</a>'}</div>
        <a href="#/certs">${icon('certs')} 证书 ${certs.length} 张 · 临近到期或已过期 ${due.length} 张 ${icon('next')}</a>
      </article>
    </div>
    <article class="card stack">
      <div class="between"><h2>最近部署</h2><a href="#/logs">日志与安全 ${icon('next')}</a></div>
      ${!events.length ? quiet('暂无部署记录。在节点管理中确认部署后，可在此查看 Agent 返回的结果。') :
        `<div class="care-items">${events.slice(0,30).map(e=>`<div class="care-item">
          <div><b>${esc(e.server.name)}</b> <span class="tag ${e.ok?'on':'warn'}">${e.ok?'部署成功':'部署失败'}</span>
          <p class="muted">${moment(e.at)} · <span class="mono">${esc(e.version.slice(0,12))}</span> ${esc(e.error)}</p></div>
          ${e.server.monitor_only?'':`<button data-review="${e.server.id}">复核当前配置</button>`}
        </div>`).join('')}</div>`}
    </article>
  </section>`
  host.onclick=e=>{
    if(e.target.closest('[data-backup-download]')) return showBackupDownload()
    const btn=e.target.closest('[data-review]')
    if(btn) return reviewDeployment(servers.find(s=>s.id===+btn.dataset.review),refresh)
  }
}
