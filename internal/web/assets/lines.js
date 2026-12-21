import {api,esc,modal,toast,icon} from './ui.js'

const time=n=>n?new Date(n*1000).toLocaleString('zh-CN',{hour12:false}):'—'
const ms=n=>n>=0?n+' ms':'—'
const roles={'':'普通',main:'常用',backup:'备用',off:'暂停测试'}
const labels={pass:'协议通过',tcp:'TCP 可达',fail:'失败',unknown:'未确认'}
const ready=l=>!l.reason&&l.stamp&&l.role!=='off'
const latest=l=>l.history?.[0]
const latency=l=>{const v=latest(l);return v&&v.latency>=0?v.latency:v&&v.tcp>=0?v.tcp:Infinity}
const opts=(obj,chosen)=>Object.entries(obj).map(([k,v])=>`<option value="${esc(k)}" ${k===chosen?'selected':''}>${esc(v)}</option>`).join('')
const picker=(list,key)=>[...new Set(list.map(v=>v[key]).filter(Boolean))].sort().map(x=>`<option>${esc(x)}</option>`).join('')

export function lineStats(samples=[]){
  const ok=samples.filter(p=>p.result==='pass').length
  const fail=samples.filter(p=>p.result==='fail').length
  const tcp=samples.filter(p=>p.result==='tcp').length
  const count=ok+fail+tcp
  return {ok,fail,tcp,count,rate:count?Math.round(100*(ok+tcp)/count)+'%':'—'}
}
function bars(list){
  const pts=(list||[]).slice(0,36).reverse()
  return `<div class="lq-bars" aria-label="最近 ${pts.length} 次结果">${pts.map(p=>`<i title="${time(p.at)} · ${labels[p.result]||'未知'}" class="lq-${Object.hasOwn(labels,p.result)?p.result:'unknown'}"></i>`).join('')}</div>`
}
export function lineRow(l,picked,busy){
  const p=latest(l),stats=lineStats(l.history)
  return `<article class="lq-line">
    <div class="lq-id"><input type="checkbox" data-pick="${esc(l.key)}" aria-label="选择 ${esc(l.name)}" ${picked?'checked':''} ${ready(l)&&!busy?'':'disabled'}>
      <div><strong>${esc(l.name)}</strong><small>${esc(l.origin)} · ${esc(l.protocol.toUpperCase())} · ${esc(l.region||'未知地区')}</small></div></div>
    <div><b>${esc(l.reason||labels[p?.result]||'待测试')}</b><small>${p?time(p.at):l.server_id?'自建 · 协议回测':'外部 · 只测 TCP'}</small></div>
    <div><b>${ms(p?.tcp)}</b><small>TCP 延迟</small></div>
    <div><b>${ms(p?.latency)}</b><small>HTTPS 回测</small></div>
    <div><b>${stats.rate}</b><small>${l.server_id?'可达':'TCP 可达'} · ${stats.count} 次</small>${bars(l.history)}</div>
    <div class="row"><select aria-label="${esc(l.name)} 标记" data-role="${esc(l.key)}" ${busy?'disabled':''}>${opts(roles,l.role)}</select>
      <button data-data="${esc(l.key)}">明细</button></div></article>`
}
export function qualityTrend(history=[]){
  const samples=history.slice(0,100).reverse()
  if(samples.length<2)return ''
  const kind=samples.some(p=>p.latency>=0)?'latency':'tcp'
  const max=Math.max(-1,...samples.map(p=>p[kind]))
  const title=kind==='tcp'?'TCP 延迟':'HTTPS 回测耗时'
  const columns=samples.map((p,i)=>{
    const span=samples.slice(Math.max(0,i-9),i+1)
    const rate=lineStats(span).rate
    const value=p[kind]
    const text=esc(`${time(p.at)} · ${title} ${ms(value)} · 可达率 ${rate}`)
    return `<span title="${text}" aria-label="${text}" role="img"><i style="height:${value>=0?Math.max(2,value/Math.max(max,1)*100):0}%"></i><b style="height:${rate==='—'?'0%':rate}"></b></span>`
  }).join('')
  return `<section class="lq-trend"><div class="between"><small>${title} · 最高 ${ms(max)}</small><small>最近 ${samples.length} 次 · 左旧右新</small></div>
    <div class="lq-chart">${columns}</div>
    <small>绿色为最近最多 10 次测试的可达率。蓝色为空表示没有该项耗时。</small></section>`
}
function detail(l){
  const pts=l.history||[]
  modal(l.name+' · 近 24 小时',`<div class="stack">
    <p>${esc(l.origin)} · ${esc(l.protocol)} · ${l.server_id?'主控从上次成功部署的配置发起连接。HTTPS 耗时包含通过节点获取面板图标的时间。':'主控只检测服务端 TCP 建连，未发送订阅凭据。'}</p>
    <small>${esc(l.reason||'可达率包含 TCP 可达或协议通过的记录，未确认不计入分母。实际设备体验请在客户端核对。')}</small>
    ${qualityTrend(pts)}
    ${pts.slice(0,100).map(p=>`<div class="lq-record"><div class="between"><b>${labels[p.result]||'未知'} · ${ms(p.latency>=0?p.latency:p.tcp)}</b><small>${time(p.at)}</small></div><p>${esc(p.detail)}</p></div>`).join('')||'<p>暂无测试记录。</p>'}
  </div>`)
}
export async function renderQuality(host) {
  let data=await api('/api/lines')
  if(!host.isConnected)return
  const selected=new Set(data.data.filter(l=>ready(l)&&data.schedule.targets?.[l.key]===l.stamp).map(l=>l.key))
  host.innerHTML=`<div class="stack lq"><article class="card stack">
    <div class="between"><div><h2>主控线路测试</h2><small data-state></small></div>
      <div class="row"><button data-plan>定时测试</button><button class="pri" data-test>${icon('refresh')}测试所选</button></div></div>
    <p class="muted">自建节点按已部署配置验证。外部线路只测试 TCP，UDP 请在客户端验证。主控的测试结果和手机、电脑的实际体验可能不同。</p>
    <div class="lq-stats" data-stats></div><small data-foot></small>
  </article><article class="card stack">
    <div class="lq-filters"><input type="search" data-query placeholder="搜索节点或来源" aria-label="搜索线路">
      <select data-region aria-label="地区"><option value="">全部地区</option>${picker(data.data,'region')}</select>
      <select data-protocol aria-label="协议"><option value="">所有协议</option>${picker(data.data,'protocol')}</select>
      <select data-kind aria-label="来源"><option value="">全部来源</option><option value="self">自建</option><option value="external">外部</option></select>
      <select data-by aria-label="排序方式"><option value="latency">低延迟优先</option><option value="region">按地区分组</option><option value="protocol">按协议分组</option><option value="role">按标记分组</option></select>
    </div>
    <div class="between"><div class="row"><button data-all>选择本组</button><button data-none>清空选择</button><small data-count></small></div>
      <a href="#/inbounds">节点管理 ${icon('next')}</a>
    </div>
    <div data-rows></div>
    <small>选择上限为 24 条。地区来自名称和分组推断。常用与备用决定启用选路策略时的发布顺序，暂停测试不影响订阅或节点服务。</small>
  </article></div>`
  const get=k=>host.querySelector('[data-'+k+']')
  let current=[],pending=false,timer
  const setStatus=()=>{
    get('count').textContent=`已选 ${selected.size} / 24 · 筛选后 ${current.length} 条`
    get('test').disabled=!selected.size||!data.secure||data.busy||pending
    get('plan').disabled=!data.secure||data.busy||pending
  }
  function show(){
    const all=data.data,plan=data.schedule
    const n=Object.keys(plan.targets||{}).length
    const active=all.filter(l=>ready(l)&&plan.targets?.[l.key]===l.stamp).length
    get('state').textContent=data.busy?`正在测试 ${data.done} / ${data.total}`:plan.minutes?`每 ${plan.minutes} 分钟测试 · ${active} 条生效${active<n?' · 部分目标已变化，请重新确认':''}`:'定时测试未开启'
    get('foot').textContent=data.problem||(!data.secure?'请通过 HTTPS 或本机回环入口操作。':'近 24 小时统计 · 蓝色仅代表 TCP 连通，绿色代表协议通过。')
    get('stats').innerHTML=[['全部线路',all.length],['协议通过','pass'],['仅 TCP 可达','tcp'],['最近失败','fail']].map(([k,v])=>`<div><b>${typeof v==='number'?v:all.filter(l=>latest(l)?.result===v).length}</b><small>${k}</small></div>`).join('')
    const text=get('query').value.toLowerCase(),kind=get('kind').value,by=get('by').value
    current=all.filter(l=>(l.name+' '+l.origin).toLowerCase().includes(text)&&(!kind||(l.server_id?'self':'external')===kind)
       &&['region','protocol'].every(k=>!get(k).value||get(k).value===l[k]))
    const group=l=>by==='latency'?'':by==='role'?roles[l.role]||roles['']:l[by]||'未分类'
    current.sort((a,b)=>group(a).localeCompare(group(b),'zh-CN')||latency(a)-latency(b))
    let prev=''
    get('rows').innerHTML=current.map(l=>{
      const key=group(l),header=prev===key?'':`<h3>${esc(key)}</h3>`
      prev=key
      return header+lineRow(l,selected.has(l.key),!!data.busy||pending||!data.secure)
    }).join('')||'<p class="muted">暂无匹配线路。可在节点管理添加或导入。</p>'
    setStatus()
  }
  function toggle(l,on){
    if(!on)selected.delete(l.key)
    else if(selected.size<24&&ready(l))selected.add(l.key)
  }
  async function load(){
    clearTimeout(timer)
    if(!host.isConnected)return
    const previous=new Map(data.data.map(l=>[l.key,l.stamp]))
    data=await api('/api/lines')
    if(!host.isConnected)return
    for(const id of selected)if(!data.data.some(l=>ready(l)&&l.key===id&&previous.get(id)===l.stamp))selected.delete(id)
    show()
    if(data.busy)timer=setTimeout(()=>load().catch(e=>toast(e.message)),1800)
  }
  async function send(body){
    if(pending)return
    pending=true
    setStatus()
    try{
      await api('/api/lines',{method:'POST',body})
      if(body.action!=='role')toast(body.action==='run'?'已开始测试，离开页面后继续运行':'已更新定时测试计划')
    }finally{pending=false;await load()}
  }
  function confirmRun(schedule){
    const targets=Object.fromEntries(data.data.filter(l=>selected.has(l.key)&&ready(l)).map(l=>[l.key,l.stamp]))
    const box=modal(schedule?'设置定时测试':'确认测试范围',`<form class="stack"><p>本次已选 ${Object.keys(targets).length} 条，最多 24 条。单条线路每分钟最多测试一次。</p>
      ${schedule?`<label>执行间隔<select name="minutes">${opts({0:'关闭定时测试',5:'每 5 分钟',15:'每 15 分钟',30:'每 30 分钟',60:'每小时'},String(data.schedule.minutes||0))}</select></label>
        <small>保存将替换原有范围。外部来源地址变化后需重新选择。恢复备份后定时测试自动关闭。</small>`:''}
      <label><input name="confirmed" type="checkbox" required>已确认有权测试这些线路，外部提供方可能看到主控 IP。</label>
      <div class="row end"><button class="pri">${schedule?'保存计划':'开始测试'}</button></div></form>`)
    const form=box.querySelector('form')
    form.onsubmit=async e=>{
      e.preventDefault()
      const minutes=Number(form.elements.minutes?.value||0)
      const button=form.querySelector('button')
      button.disabled=true
      try{
        await send({action:schedule?'schedule':'run',targets:schedule&&!minutes?{}:targets,minutes,confirm:true})
        if(form.isConnected)box.close()
      }catch(e){if(form.isConnected)box.querySelector('[role=alert]').textContent=e.message}
      finally{button.disabled=false}
    }
  }
  get('test').onclick=()=>confirmRun(false)
  get('plan').onclick=()=>confirmRun(true)
  get('all').onclick=()=>{current.forEach(l=>toggle(l,true));show()}
  get('none').onclick=()=>{selected.clear();show()}
  for(const k of ['query','region','protocol','kind','by'])get(k).oninput=show
  get('rows').onclick=e=>{
    const key=e.target.closest('[data-data]')?.dataset.data
    if(key)detail(data.data.find(l=>l.key===key))
  }
  get('rows').onchange=e=>{
    const t=e.target
    if(t.dataset.pick){
      toggle(data.data.find(l=>l.key===t.dataset.pick),t.checked)
      if(t.checked&&!selected.has(t.dataset.pick)){t.checked=false;toast('每次最多测试 24 条')}
      setStatus()
    }
    if(t.dataset.role)send({action:'role',key:t.dataset.role,role:t.value}).catch(e=>toast(e.message))
  }
  show()
  if(data.busy)timer=setTimeout(()=>load().catch(e=>toast(e.message)),1500)
}
