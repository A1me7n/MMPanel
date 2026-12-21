import {esc, icon} from './ui.js'

export function mapClusters(servers,width) {
  const groups=[], unset=[]
  for (const s of servers) {
    const {latitude:lat,longitude:lon}=s.fleet || {}
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
      unset.push(s)
      continue
    }
    // Equirectangular projection. Cluster nearby markers in screen space so
    // colocated hosts can always be reached from the corresponding list.
    const x=(lon+180)/360, y=(90-lat)/180
    const near=groups.find(g=>Math.hypot(g.x-x,(g.y-y)/2)*width<26)
    if (near) near.nodes.push(s)
    else groups.push({x,y,key:String(s.id),nodes:[s]})
  }
  return {groups,unset}
}

export function fleetMap(servers,selection,width) {
  const {groups,unset}=mapClusters(servers,Math.max(240,width>780 ? width-333 : width-42))
  const active=groups.find(g=>g.key===selection)
  const missing=selection==='unset' && unset.length
  const list=active?.nodes || (missing ? unset : servers)
  const marker=({key,x,y,nodes})=>{
    const online=nodes.filter(s=>s.online).length
    const label=[...new Set(nodes.map(s=>s.fleet.location || s.name))].join('、')+' · '+online+'/'+nodes.length+' 在线'
    const state=!online ? 'off' : online===nodes.length ? 'all' : 'mixed'
    return `<button class="fleet-pin ${state}" data-region="${key}" style="left:${x*100}%;top:${y*100}%"
      aria-label="${esc(label)}" title="${esc(label)}" aria-pressed="${key===selection}">${nodes.length>1 ? nodes.length : ''}</button>`
  }
  const row=s=>{
    const f=s.fleet || {}, pinned=f.latitude!=null && f.longitude!=null
    const place=pinned ? f.location || f.latitude.toFixed(2)+', '+f.longitude.toFixed(2) : '未定位'
    const rtt=s.rtt_ms==null ? '' : ' · '+Math.round(s.rtt_ms)+' ms'
    return `<div class="fleet-place" data-server="${s.id}">
      <i class="dot ${s.online?'live':''}" title="${s.online?'在线':'离线'}"></i>
      <div><a href="#/monitor/${s.id}">${esc(s.name)}</a>
        <small>${esc(place)} · ${s.online?'在线'+rtt:'离线'}</small></div>
      <button class="plain" data-action="locate" aria-label="设置 ${esc(s.name)} 的位置">${pinned ? icon('edit') : '设置位置'}</button>
    </div>`
  }
  return `<div class="card fleet-map">
    <div>
      <div class="between"><h2>全球分布</h2>
        <div class="row muted"><span><i class="dot live"></i> 在线</span><span><i class="dot"></i> 离线</span><span><i class="dot mixed"></i> 部分在线</span></div>
      </div>
      <div class="fleet-world">${groups.map(marker).join('')}</div>
      <div class="between"><small>${groups.length ? '点击地图标记，查看该区域的服务器。' : '点击服务器旁的「设置位置」添加地图标记。'}</small>
        <small>Natural Earth · 离线底图</small></div>
    </div>
    <div class="fleet-locations">
      <div class="between">
        <button data-region="" aria-pressed="${!active&&!missing}">全部 ${servers.length}</button>
        ${unset.length ? `<button data-region="unset" aria-pressed="${!!missing}">未定位 ${unset.length}</button>` : ''}
        ${active ? `<small>已选 ${list.length} 台</small>` : ''}
      </div>
      <div data-map-scroll>${list.map(row).join('')}</div>
    </div>
  </div>`
}
