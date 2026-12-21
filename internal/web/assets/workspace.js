import {api,esc,icon} from './ui.js'
import {size,spark,percent} from './charts.js'

const clock=n=>n?new Date(n*1000).toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false}):'—'
const pending=d=>d.status==='pending'||(d.status==='unverified'&&d.enabled_count>0)
const link=(route,text)=>`<a href="#/${route}">${icon(route)}${text}</a>`
const section=(title,route,action)=>`<header class="between"><h2>${title}</h2><a href="#/${route}">${action} ${icon('next')}</a></header>`
const item=(route,name,label,tone='')=>`<a class="desk-item" href="#/${esc(route)}"><div><b>${esc(name)}</b><small>${esc(label)}</small></div><span class="${tone}">${icon('next')}</span></a>`

export function attention({servers,deployments,certs,sources},tasks,now){
  const rows=[]
  if(!tasks) rows.push(['tasks','任务状态暂不可用','打开任务中心重试'])
  if(tasks?.failed)rows.push(['tasks',tasks.failed+' 条通知发送失败','查看失败原因或重新发送'])
  for(const t of tasks?.tasks||[])if(t.state==='failed')rows.push([t.route,t.title,t.summary])
  for(const c of certs)if(c.not_after&&now>=c.warn_at)rows.push(['certs',c.name,(c.not_after<=now?'证书已到期':'证书即将到期')+' · '+clock(c.not_after)])
  for(const s of servers){
    if(!s.online)rows.push(['monitor/'+s.id,s.name,s.last_seen?'Agent 离线 · 最后在线 '+clock(s.last_seen):'等待 Agent 首次连接'])
    if(s.expires_at&&s.expires_at-now<=7*86400)rows.push(['costs/'+s.id,s.name,(s.expires_at<=now?'VPS 已到期':'VPS 即将到期')+' · '+clock(s.expires_at)])
  }
  for(const d of deployments)if(d.error||d.warning||pending(d)){
    rows.push(['inbounds/'+d.server_id,servers.find(s=>s.id===d.server_id)?.name||'节点部署',d.error||d.warning||'有未部署的修改'])
  }
  for(const s of sources)if(s.enabled&&s.error)rows.push(['subs',s.name,'外部订阅刷新失败'])
  return rows
}

function traffic(data){
  if(!data)return '<p class="muted">业务流量暂不可用</p>'
  const rows=data.totals||[]
  const peak=Math.max(1,...rows.map(v=>v.up+v.down))
  const up=rows.reduce((n,r)=>n+r.up,0),down=rows.reduce((n,r)=>n+r.down,0)
  return `<strong>${size(up+down)}</strong>
    <div class="row"><small>↑ 上行 ${size(up)}</small><small>↓ 下行 ${size(down)}</small></div>
    <div class="desk-graph">${rows.map(v=>{
      const hint=esc(`${v.date} · 上行 ${size(v.up)} · 下行 ${size(v.down)}`)
      return `<div tabindex="0" role="img" title="${hint}" aria-label="${hint}"><i style="height:${v.up*100/peak}%"></i><i style="height:${v.down*100/peak}%"></i></div>`
    }).join('')||'<small>还没有业务流量记录</small>'}</div>
    <small data-range>${rows.length?esc(rows[0].date)+' 至 '+esc(rows.at(-1).date)+' · 只显示有记录的日期':'接入节点并产生流量后显示最近 14 天数据'}</small>`
}

export async function renderWorkspace(host,data){
  const {servers,subs,deployments,sources}=data
  const [tasks,usage]=await Promise.all(['/api/tasks','/api/traffic/daily?days=14'].map(url=>api(url).catch(()=>null)))
  if(!host.isConnected)return
  const now=Date.now()/1000
  const todo=attention(data,tasks,now)
  const online=servers.filter(s=>s.online)
  const nodes=deployments.reduce((n,d)=>n+(d.enabled_count||0),0)
  const next=(tasks?.tasks||[]).filter(t=>t.next_at>now).sort((a,b)=>a.next_at-b.next_at)
  const recent=deployments.flatMap(d=>(d.history||[]).map(h=>({...h,id:d.server_id}))).sort((a,b)=>b.at-a.at)
  const stats=[
    ['monitor','VPS 在线',online.length+' / '+servers.length,servers.length?'离线或待接入 '+(servers.length-online.length)+' 台':'接入第一台 VPS'],
    ['inbounds','启用节点',nodes,deployments.filter(pending).length+' 台待复核部署'],
    ['subs','我的订阅',subs.length,sources.filter(s=>s.enabled).length+' 个外部来源已启用'],
    ['tasks','后台任务',tasks?tasks.tasks.filter(t=>t.state!=='disabled').length:'—',tasks?(tasks.failed?tasks.failed+' 条通知失败':'查看执行和通知记录'):'状态暂不可用']
  ]
  host.innerHTML=`<div class="desk stack">
    <div class="between"><span class="muted">最近读取 · ${clock(now)}</span><div class="row desk-links">${link('servers','接入 VPS')}${link('quality','测试线路')}${link('settings','备份设置')}</div></div>
    <div class="desk-tiles">${stats.map(([key,title,value,sub])=>`<a class="card" href="#/${key}"><span>${icon(key)} ${title}</span><strong>${value}</strong><small>${sub}</small></a>`).join('')}</div>
    <div class="desk-columns">
      <article class="card">${section('近 14 天业务流量','traffic','流量统计')}${traffic(usage)}</article>
      <article class="card">${section('待处理 · '+todo.length,'maintenance','运维中心')}
        <div class="desk-scroll">${todo.map(row=>item(...row)).join('')||
          (servers.length?'<p class="muted">当前没有需要处理的事项。</p>':item('servers','接入第一台 VPS','安装 Agent 后查看 CPU、内存和网络状态')+item('inbounds','创建或导入节点','自建节点需要确认部署，外部线路可以直接导入')+item('subs','生成订阅','选择线路和客户端策略'))}</div></article>
      <article class="card">${section('服务器状态','monitor','全部 VPS')}
        <div class="desk-scroll">${servers.map(s=>`<a href="#/monitor/${s.id}" class="desk-item">
          <div><b><i class="dot ${s.online?'live':''}"></i> ${esc(s.name)}</b><small>${esc(s.group||'未分组')} · ${s.online?'在线':s.last_seen?'离线':'未接入'}</small></div>
          ${s.online&&s.latest?`<span>${spark(s.trend)} CPU ${percent(s.latest.cpu)}</span>`:icon('next')}</a>`).join('')||'<p class="muted">暂无服务器</p>'}</div></article>
      <article class="card">${section('接下来执行','tasks','任务中心')}
        <div class="desk-scroll">${next.slice(0,5).map(t=>item(t.route,t.title,clock(t.next_at))).join('')||'<p class="muted">暂无已知执行时间的任务</p>'}</div></article>
    </div>
    <article class="card">${section('最近部署','inbounds','管理节点')}${recent.slice(0,4).map(d=>item('inbounds/'+d.id,servers.find(s=>s.id===d.id)?.name||'VPS #'+d.id,clock(d.at)+(d.ok?' · 已部署':' · 部署未成功'))).join('')||'<p class="muted">确认部署后，这里会显示最近的结果。</p>'}</article>
  </div>`
  const chart=host.querySelector('.desk-graph')
  if(chart){
    const text=host.querySelector('[data-range]'),initial=text.textContent
    chart.onfocusin=chart.onmouseover=chart.onclick=e=>{text.textContent=e.target.closest('[title]')?.title||initial}
    chart.onfocusout=chart.onmouseleave=()=>{text.textContent=initial}
  }
}
