import { api, esc, icon, toast } from './ui.js'
import { actions, editServer, serverAction, upgradeButton } from './servers.js'
import { deploymentBadge } from './nodes.js'
import { rate, size, percent, ratio, uptime, spark, chart, bindCharts } from './charts.js'
import {fleetModes} from './fleet-fields.js'
import {fleetMap} from './fleet-map.js'

const date = t => t ? new Date(t*1000).toLocaleString('zh-CN',{hour12:false}) : '从未连接'
const status = s => `<span class="tag ${s.online ? 'on' : ''}"><i class="dot"></i>${s.online ? '在线' : '离线'}</span>`
const title = s => `<a class="node-name" href="#/monitor/${s.id}">${esc(s.name)}</a>`
const mode = s => s.monitor_only ? '仅监控' : s.online ? '完整管理' : '未连接'
const latency = s => s.rtt_ms != null ? (s.rtt_ms < 1 ? '&lt;1' : Math.round(s.rtt_ms))+' ms' : '—'
const waitText = s => !s.online ? '最近在线 · '+date(s.last_seen) : s.stale ? '采样超时，等待更新' : '等待首次采样，约需 5 秒。若一直没有指标，请升级 Linux Agent。'
function expiry(s) {
  if (!s.expires_at) return ''
  const days = Math.ceil((s.expires_at - Date.now()/1000)/86400)
  return `<span class="${days<=7?'warn':'muted'}" title="${date(s.expires_at)}">${days<=0?'已到期':days===1?'24 小时内到期':days+' 天内到期'}</span>`
}

function totals(nodes,overview) {
  const online = nodes.filter(s=>s.online)
  const active = nodes.map(s=>s.latest).filter(Boolean)
  const sum = key => active.reduce((n,s)=>n+s[key],0)
  const tile = (i,label,v,color) => `<div class="card tile">
    <span class="badge ${color}">${icon(i)}</span><div><span class="muted">${label}</span><strong>${v}</strong></div>
  </div>`
  const speed = key => active.length ? rate(sum(key)).replace(' ',' <small>')+'</small>' : '—'
  if (overview) return tile('servers','服务器',overview.servers,'teal')
    + tile('monitor','在线',overview.online,'blue')
    + tile('inbounds','节点',overview.inbounds,'purple')
    + tile('subs','订阅',overview.subscriptions,'amber')
  return tile('servers','在线服务器',online.length+' <small>/ '+nodes.length+' 台</small>','teal')
    + tile('cpu','平均 CPU',active.length ? percent(sum('cpu')/active.length) : '—','blue')
    + tile('down','实时下载',speed('rx_rate'),'purple')
    + tile('up','实时上传',speed('tx_rate'),'amber')
}

function rings(m) {
  const ring=(label,p,capacity,tone) => {
    const v=Math.max(0,Math.min(p ?? 0,100))
    return `<div class="fleet-ring ${v>=90 ? 'hot' : tone}" title="${label} ${percent(p)} · ${capacity}">
      <div><svg viewBox="0 0 80 80" aria-hidden="true"><circle cx="40" cy="40" r="35"/>
        <circle cx="40" cy="40" r="35" pathLength="100" stroke-dasharray="${v} 100"/></svg>
        <strong>${p==null ? '—' : Math.round(v)+'%'}</strong></div>
      <b>${label}</b><small>${capacity}</small>
    </div>`
  }
  return `<div class="fleet-rings">
    ${ring('CPU',m.cpu,m.cores+' 核','teal')}
    ${ring('内存',ratio(m.memory_used,m.memory_total),size(m.memory_total),'blue')}
    ${ring('磁盘',ratio(m.disk_used,m.disk_total),size(m.disk_total),'purple')}
  </div>`
}

const coverage=f=>f?.quota_gib ? f.usage/(f.quota_gib*1024**3)*100 : 0
const overLimit=f=>coverage(f)>=(f?.threshold || 100)
const utcDate=t=>new Date(t*1000).toISOString().slice(0,10)
function billing(s,full=false) {
  const f=s.fleet
  if (!f || !full && !f.quota_gib && !f.tracked_from) return ''
  const fraction=coverage(f)
  const used=!f.tracked_from || f.last_at<f.start ? '暂无采样' : size(f.usage)
  const quota=f.quota_gib ? ' / '+size(f.quota_gib*1024**3) : ''
  const period=`${utcDate(f.start)} 起 · ${utcDate(f.next)} 00:00 UTC 重置`
  const brief=`<div class="fleet-usage ${overLimit(f)?'hot':'teal'}" title="${period}">
    <div class="between"><span>本期 · ${fleetModes[f.mode]}</span>
      <b>${used}${quota}${quota && f.last_at>=f.start ? ' · '+percent(fraction) : ''}</b></div>
    ${quota ? `<div class="track"><div style="width:${Math.min(100,fraction)}%"></div></div>` : ''}
  </div>`
  if (!full) return brief
  const active=f.last_at>=f.start
  const prior=f.tracked_from && f.tracked_from<f.start
  return `<section class="card stack">
    <div class="between"><h3>主机流量</h3><small>${period}</small></div>${brief}
    <div class="info">
      <div><small>本期下载</small><b>${active ? size(f.current.rx) : '—'}</b></div>
      <div><small>本期上传</small><b>${active ? size(f.current.tx) : '—'}</b></div>
      <div><small>上期用量</small><b>${prior ? size(f.previous_usage) : '—'}</b></div>
      <div><small>额度提醒</small><b>${!quota ? '未设额度' : !f.threshold ? '已关闭' : f.threshold+'%'+(f.threshold<100?'、100%':'')}</b></div>
    </div>
    <small>${f.tracked_from ? '从 '+date(f.tracked_from)+' 开始统计，最后采样 '+date(f.last_at)+'。' : '等待 Agent 上报网卡计数。'}
    按主机网卡增量估算，可能包含非节点流量。跨日缺口按时长分摊，重启或重置时可能少计。</small>
  </section>`
}

function bars(m) {
  const bar = (name,p,text,cls) => `<div class="meter ${cls}">
    <div class="between"><b>${name}</b><span class="muted">${text}</span><b>${percent(p)}</b></div>
    <div class="track"><div style="width:${Math.min(100,p || 0)}%"></div></div></div>`
  const capacity = key => size(m[key+'_used'])+' / '+size(m[key+'_total'])
  return bar('CPU',m.cpu,m.cores+' 核','teal')
    + bar('内存',ratio(m.memory_used,m.memory_total),capacity('memory'),'blue')
    + bar('磁盘',ratio(m.disk_used,m.disk_total),capacity('disk'),'purple')
}
function deployment(s,compact=false) {
  const d=s.deployment
  if (s.monitor_only) return compact ? '' : `<div class="fleet-plan between"><span class="muted">${icon('monitor')} 仅监控</span><span class="muted">不执行部署</span></div>`
  if (!d) return ''
  const empty = !d.enabled_count && !d.applied_count && d.status==='unverified'
  const hint = d.error || d.warning || (d.applied_at ? '上次成功 '+date(d.applied_at) : '')
  return `<a href="#/inbounds/${s.id}" class="fleet-plan between${compact?' minimal':''}" title="${esc(hint)}">
    <span>${icon('inbounds')} ${empty ? '添加节点' : '启用 '+d.enabled_count+' · 已部署 '+d.applied_count}</span>
    ${empty ? icon('next') : deploymentBadge(d)}
    ${compact || !hint ? '' : `<small class="${d.error || d.warning ? 'warn':''}">${esc(hint)}</small>`}
    </a>`
}
function card(s) {
  const m = s.latest
  return `<article class="card node" data-server="${s.id}">
    <div class="between">
      <div class="node-head"><span class="badge">${icon('servers')}</span>
        <div>${title(s)}<p class="muted">${s.fleet?.location ? esc(s.fleet.location)+' · ' : ''}${esc(s.address || '未填地址')}</p></div></div>
      ${status(s)}
    </div>
    ${m ? `<div class="os between"><span>${esc(m.os)} · ${esc(m.arch)}</span>
        <span title="主控与 Agent 的 WebSocket 往返延迟">${icon('monitor')} ${latency(s)}</span></div>
      ${rings(m)}
      <div class="between"><div class="speeds"><span>${icon('down')}${rate(m.rx_rate)}</span><span>${icon('up')}${rate(m.tx_rate)}</span></div>
        <span title="近期 CPU 趋势">${spark(s.trend)}</span></div>`
        : `<div class="waiting">${esc(waitText(s))}<button data-action="install">获取安装命令</button></div>`}
    ${billing(s)}
    ${deployment(s)}
    <div class="foot between">
      <span class="muted">${icon('clock')} ${m ? uptime(m.uptime) : mode(s)}</span>${expiry(s)}
      <a href="#/monitor/${s.id}">查看详情 ${icon('next')}</a>
    </div>
  </article>`
}

function grouped(nodes,closed,history) {
  const groups=new Map()
  for (const s of nodes) {
    const key=s.group || ''
    if (!groups.has(key)) groups.set(key,[])
    groups.get(key).push(s)
  }
  return [...groups].map(([group,items])=>{
    const online=items.filter(s=>s.online).length
    const folded=closed.has(group)
    const cards=history && nodes.length===1 ? `<div class="single">${card(nodes[0])}<div class="card graph">
      ${chart('network',history)}<div class="between"><span class="muted">最近 15 分钟</span><a href="#/monitor/${nodes[0].id}">更多图表 ${icon('next')}</a></div></div></div>` :
      `<div class="cards">${items.map(card).join('')}</div>`
    return `<section class="fleet-group">
      <h2><button data-fold="${esc(group)}" aria-expanded="${!folded}">${icon('next')}${esc(group || '未分组')}
        <small>${online}/${items.length} 在线</small></button></h2>
      ${folded ? '' : cards}</section>`
  }).join('')
}
function list(nodes,manage) {
  const columns = manage ? ['接入模式','Agent 版本','最近在线','到期','操作'] : ['CPU','内存','磁盘','下载 / 上传','运行时间']
  return `<div class="table-wrap"><table><thead><tr>
    <th>名称 / 地址</th><th>分组</th><th>状态</th>${columns.map(n=>`<th>${n}</th>`).join('')}<th></th></tr></thead>
    <tbody>${nodes.map(s=>{
      const m = s.latest
      return `<tr><td>${title(s)}<p class="muted mono">${esc(s.address || '—')}</p>${deployment(s,true)}</td>
        <td>${esc(s.group || '未分组')}</td><td>${status(s)}</td>
        ${manage ? `<td>${mode(s)}${s.online && !s.monitor_only ? '<p class="muted">Xray '+(s.xray_running?'运行中':'未运行')+'</p>':''}</td>
          <td data-server="${s.id}"><div>${esc(s.version || '—')}</div>${upgradeButton(s)}</td>
          <td>${date(s.last_seen)}</td><td>${expiry(s) || '—'}</td><td>${actions(s)}</td>` :
          m ? `<td>${percent(m.cpu)} ${spark(s.trend)}</td><td>${percent(ratio(m.memory_used,m.memory_total))}</td><td>${percent(ratio(m.disk_used,m.disk_total))}</td>
            <td>${rate(m.rx_rate)} / ${rate(m.tx_rate)}</td><td>${uptime(m.uptime)}</td>`
          : `<td colspan="5" class="muted">${esc(waitText(s))}</td>`}
        <td><a href="#/monitor/${s.id}">详情</a></td></tr>`
    }).join('')}</tbody></table></div>`
}
function details(s,h) {
  const m = s.latest || h.data?.at(-1)
  const metric = (name,value) => `<div><p class="muted">${name}</p><b>${esc(value)}</b></div>`
  return `<div class="stack">
    <div class="card stack">
      <div class="between"><div class="row"><h2>${esc(s.name)}</h2>${status(s)}${expiry(s)}</div>
      <span class="muted">${esc(s.group || '未分组')} · ${s.fleet?.location ? esc(s.fleet.location)+' · ' : ''}${esc(s.address || '未填地址')}</span></div>
      ${!s.latest ? `<div class="warn">${esc(waitText(s))}${m ? '，以下显示历史数据 · '+date(m.at) : ''}</div>` : ''}
      ${s.note ? `<p class="muted ops-long">${esc(s.note)}</p>` : ''}
      ${m ? `<div class="info">
        ${metric('操作系统',m.os || '—')}${metric('内核 / 架构',[m.kernel,m.arch].filter(Boolean).join(' · ') || '—')}
        ${metric('运行时间',uptime(m.uptime))}${metric('Agent',mode(s)+' · '+s.version)}
        ${metric('处理器',m.cpu_model || m.arch)}${metric('Swap',size(m.swap_used)+' / '+size(m.swap_total))}
        ${metric('累计下载',size(m.rx_bytes))}${metric('累计上传',size(m.tx_bytes))}
        </div><div class="meters wide">${bars(m)}</div>` : ''}
      ${deployment(s)}
      <div class="between">${actions(s,true)}
        <span class="muted">连接延迟 ${latency(s)} · 最后在线 ${date(s.last_seen)}</span>
      </div>
      <div class="row desk-links">${Object.entries({costs:'资产与续费',traffic:'业务流量',...s.monitor_only?{}:{inbounds:'节点管理',components:'组件管理',files:'文件管理'}}).map(([key,label])=>`<a href="#/${key}/${s.id}">${icon(key)} ${label}</a>`).join('')}</div>
    </div>
    ${billing(s,true)}
    <div class="grid2">
      <div class="card graph" style="grid-column:1/-1">${chart('rtt',h)}</div>
      ${['network','system','load','sockets'].map(k=>`<div class="card graph">${chart(k,h)}</div>`).join('')}
    </div>
  </div>`
}

export function mountFleet(page,view,id) {
  const manage = view === 'servers'
  const detail = !manage && id > 0
  let layout = manage ? 'list' : localStorage.mmLayout || 'grid'
  let region=''
  const closed=new Set()
  let nodes = [], groups = [], busy = false, pending = false
  let history = null, plans = new Map(), checked = 0
  page.innerHTML = `<div class="stack fleet">
    <div class="between heading">
      ${detail ? `<a href="#/monitor">${icon('back')} 返回总览</a>
        <select id="span" aria-label="历史区间"><option value="15m">最近 15 分钟</option><option value="1h">最近 1 小时</option><option value="24h">最近 24 小时</option><option value="7d">最近 7 天</option></select>` :
        `<h1>${manage ? '服务器管理' : 'VPS 总览'}</h1><button data-new class="pri">${icon('plus')}添加服务器</button>`}
    </div>
    <div data-error class="error" role="alert" hidden></div>
    ${detail ? '' : `<div class="tiles"></div>
      <div class="between filter">
        <div class="row">
          <label class="search">${icon('search')}<input type="search" aria-label="搜索服务器" placeholder="搜索名称、IP、位置或备注"></label>
          <select id="group" aria-label="分组"><option value="">全部分组</option></select>
          <select id="state" aria-label="状态"><option value="">全部状态</option><option value="on">在线</option><option value="off">离线</option><option value="due">即将或已经到期</option><option value="quota">流量预警</option></select>
        </div>
        <div class="row"><span class="muted count"></span>${manage ? '' : `<div class="switch">
          <button data-layout="grid" aria-label="卡片视图">${icon('grid')}<span>卡片</span></button>
          <button data-layout="list" aria-label="列表视图">${icon('list')}<span>列表</span></button>
          <button data-layout="map" aria-label="地图视图">${icon('domains')}<span>地图</span></button>
        </div>`}</div>
      </div>`}
    <div data-results><p class="muted">正在连接主控…</p></div>
  </div>`
  const get = sel => page.querySelector(sel)
  const result = get('[data-results]')
  function paint() {
    const scroll=get('[data-map-scroll]')?.scrollTop || 0
    const focused=document.activeElement
    if (detail) {
      const s = nodes.find(s=>s.id===id)
      result.innerHTML = s ? details(s,history) : '<p>该服务器不存在</p>'
    } else {
      const q = get('input').value.toLowerCase().trim()
      const group = get('#group').value
      const state = get('#state').value
      const match=s=> {
        if (state==='due') return s.expires_at && s.expires_at*1000-Date.now()<=604800000
        if (state==='quota') return overLimit(s.fleet)
        return !state || s.online===(state==='on')
      }
      const visible = nodes.filter(s=>(!q || [s.name,s.address,s.note,s.fleet?.location].join(' ').toLowerCase().includes(q))
        && (!group || s.group===group)
        && match(s))
      get('.count').textContent = visible.length+' 台'
      page.querySelectorAll('[data-layout]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.layout===layout))
      if (!nodes.length) {
        result.innerHTML = `<div class="card empty"><span class="badge teal">${icon('servers')}</span><h2>接入第一台 VPS</h2>
        <p class="muted">添加服务器后，在节点安装 Agent 即可查看资源用量和网络速率。</p>
        <button data-new class="pri">${icon('plus')}添加服务器</button></div>`
      } else if (!visible.length) result.innerHTML = '<div class="card empty">没有匹配的服务器</div>'
      else if (layout==='list') result.innerHTML = list(visible,manage)
      else if (layout==='map') result.innerHTML=fleetMap(visible,region,result.clientWidth)
      else result.innerHTML=grouped(visible,closed,history)
      if (scroll && get('[data-map-scroll]')) get('[data-map-scroll]').scrollTop=scroll
      for (const key of ['fold','region']) {
        if (focused?.dataset?.[key]!=null) [...result.querySelectorAll('[data-'+key+']')]
          .find(b=>b.dataset[key]===focused.dataset[key])?.focus({preventScroll:true})
      }
    }
    if (history) bindCharts(result,history.data)
  }
  async function refresh(force=true) {
    if (busy) { pending = true; return }
    if (!page.isConnected) return
    busy = true
    try {
      const [d,revisions] = await Promise.all([
        api('/api/monitor'),
        force || Date.now()-checked>=30000 ? api('/api/deployments') : null,
      ])
      if (revisions) {
        plans = new Map(revisions.data.map(x=>[x.server_id,x]))
        checked = Date.now()
      }
      if (!page.isConnected) return
      const target = detail ? d.data.find(s=>s.id===id) : !manage && d.data.length===1 ? d.data[0] : null
      const range = detail ? get('#span').value : '15m'
      history = target ? await api(`/api/servers/${target.id}/metrics?range=${range}`) : null
      if (!page.isConnected) return
      nodes = d.data
      nodes.forEach(s=>{
        s.deployment = plans.get(s.id)
        if (s.latest && d.now-s.latest.at > 20) { s.stale = true; s.latest = null }
      })
      if (!detail) {
        get('.tiles').innerHTML = totals(nodes,manage ? await api('/api/overview') : null)
        const updated = [...new Set(nodes.map(n=>n.group).filter(Boolean))].sort()
        if (JSON.stringify(groups)!==JSON.stringify(updated)) {
          groups = updated
          const selected = get('#group').value
          get('#group').innerHTML = '<option value="">全部分组</option>'+groups.map(g=>`<option>${esc(g)}</option>`).join('')
          if (groups.includes(selected)) get('#group').value = selected
        }
      } else groups = [...new Set(nodes.map(n=>n.group).filter(Boolean))]
      get('[data-error]').hidden = true
      paint()
    } catch (e) {
      get('[data-error]').hidden = false
      get('[data-error]').textContent = '刷新失败，数据可能已过期 · '+e.message
    } finally {
      busy = false
      if (pending) { pending = false; refresh() }
    }
  }
  if (detail) get('#span').onchange = refresh
  else {
    const filter=()=>{ region=''; paint() }
    get('input').oninput = filter
    get('#group').onchange = get('#state').onchange = filter
  }
  page.onclick = async e => {
    const b = e.target.closest('button')
    if (!b || b.disabled) return
    if (b.hasAttribute('data-new')) return editServer({},groups,refresh)
    if (b.dataset.layout) { localStorage.mmLayout = layout = b.dataset.layout; paint(); return }
    if (b.hasAttribute('data-fold')) {
      const key=b.dataset.fold
      if (closed.has(key)) closed.delete(key)
      else closed.add(key)
      paint()
      return
    }
    if (b.hasAttribute('data-region')) {
      region=region===b.dataset.region ? '' : b.dataset.region
      get('[data-map-scroll]').scrollTop=0
      paint()
      return
    }
    const s = nodes.find(n=>n.id===Number(b.closest('[data-server]')?.dataset.server))
    if (!s) return
    if (b.dataset.action==='locate') return editServer(s,groups,refresh,true)
    b.disabled = true
    try { await serverAction(b.dataset.action,s,groups,refresh) }
    catch (e) { toast(e.message) }
    finally { b.disabled=false }
  }
  return refresh
}
