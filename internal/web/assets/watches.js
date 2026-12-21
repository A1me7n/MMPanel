import { api, esc, icon, toast, formDialog } from './ui.js'

const kinds={http:'网站 / API',panel:'面板入口',entry:'订阅入口',subscription:'订阅生成',node:'节点体检',tunnel:'Cloudflare Tunnel'}
const stateNames={up:'正常',down:'异常',unknown:'待确认',paused:'已暂停'}
const help={
  http:'仅公网 80 / 443，不跟随跳转。请使用无凭据、无查询参数的健康检查路径。',
  node:'按上次成功部署的参数连接，需主控有对应客户端内核和 HTTPS 入口。不会修改节点配置。',
  subscription:'在本地检查有效期、流量限额、可发布节点以及所选格式的导出结果。',
  entry:'按已配置的订阅域名验证 HTTPS 回源。未设置时沿用面板域名，检查不发送订阅密钥。',
  panel:'向已配置的面板域名发送一次随机标记，核对 HTTPS 回源结果。',
  tunnel:'读取已绑定的 Cloudflare Tunnel 连接器状态，再验证面板域名回源。'
}
const channelNames={feishu:'飞书',wecom:'企业微信',resend:'邮件 · Resend'}
const fmt=t=>t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false}):'尚未检查'
const checked=value=>value?'checked':''
const options=(list,v)=>Object.entries(list).map(([key,label])=>`<option value="${esc(key)}" ${String(v)===key?'selected':''}>${esc(label)}</option>`).join('')
const badge=state=>`<span class="tag wh-${esc(state)}"><i class="dot"></i>${esc(stateNames[state])}</span>`
const sum=(arr,key)=>arr.reduce((s,h)=>s+h[key],0)
const percent=(a,b)=>b?(a/b*100).toFixed(1)+'%':'—'

function history(x,now,host=false){
  const ok=sum(x.hours,'good'), bad=sum(x.hours,host?'unknown':'bad')
  const ticks=x.hours.map((h,i)=>{
    const at=(Math.floor(now/3600)-23+i)*3600
    const title=host?`上报 ${h.good} 分钟 · 缺少 ${h.unknown} 分钟`:`成功 ${h.good} · 失败 ${h.bad} · 待确认 ${h.unknown}`
    const status=h.bad?'down':h.good?(h.unknown?'partial':'up'):'unknown'
    return `<i class="wh-${status}" title="${esc(fmt(at))} · ${title}"></i>`
  }).join('')
  return `<div class="wh-history"><div class="between"><small>${host?'上报覆盖率':'检查成功率'}</small><b>${percent(ok,ok+bad)}</b></div>
    <div class="wh-bars" role="img" aria-label="${ok} 次成功，${bad} 次${host?'缺报':'失败'}">${ticks}</div></div>`
}

function overview(data,hosts,incidents){
  const up=data.filter(x=>x.state==='up').length
  const down=data.filter(x=>x.state==='down').length
  const active=data.filter(x=>!x.config.paused).length
  const open=incidents.filter(x=>!x.ended).length
  return `<div class="wh-totals">${[
    ['正常服务',up,' / '+active,'wh-up'],['检测异常',down,' 项','wh-down'],
    ['主机在线',hosts.filter(h=>h.state==='up').length,' / '+hosts.length,''],['未恢复故障',open,' 起',''],
  ].map(([label,n,note,cl])=>`<div class="card"><small>${label}</small><div><b class="${cl}">${n}</b>${note}</div></div>`).join('')}</div>`
}

function list(report,host){
  const rows=host?report.hosts:report.data
  if(!rows.length)return `<div class="card wh-empty stack">
    <h2>${host?'还没有主机':'从一条检查开始'}</h2>
    <p class="muted">${host?'添加 VPS 并连接 Agent 后，这里会显示按分钟统计的上报覆盖率。':'先验证面板和订阅入口，或选一条已部署的节点定时体检。'}</p>
    <div class="row">${host?'<a href="#/servers">管理服务器</a>':['panel','entry','subscription','node','tunnel','http'].map(k=>`<button data-create="${k}">${icon('plus')}${kinds[k]}</button>`).join('')}</div></div>`
  return `<div class="card stack wh-table">
    <div class="between"><h3>最近 24 个小时</h3><div class="row wh-key">
      <small><i class="dot wh-up"></i> 正常</small>${host?'':'<small><i class="dot wh-down"></i> 有失败</small>'}
      <small><i class="dot wh-partial"></i> 记录不全</small><small><i class="dot wh-unknown"></i> 无数据</small>
    </div></div>
    <p class="muted">最右一格为当前小时。${host?'按每分钟一次计算，缺报时长不代表宕机时长。':'成功率仅统计已有明确结果的检查。连续两次失败会通知，恢复后再通知。'}</p>
    ${rows.map(x=>`<article class="wh-row">
      <div><div class="row"><strong>${esc(host?x.name:x.config.name)}</strong>${badge(x.state)}</div>
      <small>${host?'Agent · 每分钟一条记录':`${kinds[x.config.kind]} · 每 ${x.config.interval} 秒`}</small>
      ${host?'':`<p class="muted">${esc(x.detail||'等待下一轮检查')}</p>`}</div>
      ${history(x,report.now,host)}
      ${host?`<a href="#/monitor/${x.id}">查看 VPS ${icon('arrow')}</a>`:`<div><small>${fmt(x.checked)}${x.checked?' · '+x.latency+' ms':''}</small>
      <div class="row actions">
      ${x.config.paused?'':`<button data-run="${x.id}">立即检查</button>`}
      <button data-pause="${x.id}">${x.config.paused?'恢复':'暂停'}</button><button data-edit="${x.id}">编辑</button>
      <button class="plain del" data-delete="${x.id}">删除</button></div></div>`}
    </article>`).join('')}</div>`
}

function timeline(rows){
  return `<div class="card stack"><div class="between"><h3>故障记录</h3><small>最多展示 100 条，已结束的记录保留 30 天</small></div>
  ${rows.map(x=>`<div class="wh-event"><div class="row"><b>${esc(x.name)}</b>
    <span class="tag ${x.ended?'':'wh-down'}">${esc(x.resolution||'未恢复')}</span><small>${x.kind==='watch'?'服务':'主机'}</small></div>
    <p>${esc(x.detail)}</p><small>${fmt(x.started)} → ${x.ended?fmt(x.ended):'至今'}</small></div>`).join('')||'<p class="muted">暂无故障记录</p>'}</div>`
}

function configForm(item,ctx,refresh,initial){
  const c=item?.config||{kind:initial||'http'}
  const box=formDialog(item?'编辑监控':'新增监控',`
  <label>监控类型<select name="kind">${options(kinds,c.kind)}</select></label>
  <label>监控名称<input required name="name" maxlength="50" placeholder="例如 个人博客" value="${esc(c.name)}"></label>
  <div class="stack" data-fields></div>
  <div class="grid2">
    <label>间隔（秒）<input required type="number" name="interval" min="60" max="86400" value="${c.interval||300}"></label>
    <label>超时（秒）<input required type="number" name="timeout" min="3" max="45" value="${c.timeout||10}"></label>
  </div>
  <p class="muted" data-help></p>`,async v=>{
    const body={...v,interval:+v.interval,timeout:+v.timeout,paused:c.paused||false}
    if(v.target)body.target=+v.target
    if(v.method==='HEAD')delete body.contains
    await api('/api/watches'+(item?'/'+item.id:''),{method:item?'PUT':'POST',body})
    toast('监控已保存')
    await refresh()
  })
  const f=box.querySelector('form'), e=f.elements
  function update(){
    const k=e.kind.value
    const data=k==='node'?ctx.inbounds.filter(x=>x.enabled):ctx.subs
    const fields=box.querySelector('[data-fields]')
    const entries=Object.fromEntries(data.map(s=>[s.id,s.name+(k==='node'?' · '+s.protocol+' / '+s.port:'')]))
    fields.innerHTML=k==='http'?`<label>检测地址<input type="url" name="url" required value="${esc(c.url)}" placeholder="https://example.org/health"></label>
      <div class="grid2"><label>请求方式<select name="method">${options({GET:'GET',HEAD:'HEAD'},c.method)}</select></label>
      <label>期望状态码<input name="expect" required value="${esc(c.expect||'2xx')}" placeholder="2xx,301,302"></label></div>
      <label>响应包含（可选，前 64 KiB）<input name="contains" value="${esc(c.contains)}" placeholder="例如 healthy"></label>`:
      ['node','subscription'].includes(k)?`<label>${k==='node'?'已启用的自建节点':'我的订阅'}<select name="target" required>
      <option value="">${data.length?'请选择':'暂无可选项，请先创建'}</option>${options(entries,c.target)}</select></label>
      ${k==='subscription'?`<label>导出格式<select name="format">${options({v2ray:'通用链接',clash:'Clash',singbox:'sing-box'},c.format)}</select></label>`:''}`:''
    fields.hidden=!fields.innerHTML
    if(e.method){
      const toggle=()=>{e.contains.disabled=e.method.value==='HEAD'}
      e.method.onchange=toggle
      toggle()
    }
    if(e.target)e.target.onchange=()=>{if(!e.name.value)e.name.value=entries[e.target.value]||''}
    e.interval.min=k==='node'?300:60
    e.timeout.min=k==='node'?15:3
    if(k==='node'){e.interval.value=Math.max(300,+e.interval.value);if(+e.timeout.value<15)e.timeout.value=40}
    if(!item&&(!e.name.value||Object.values(kinds).includes(e.name.value)))e.name.value=['panel','entry','tunnel'].includes(k)?kinds[k]:''
    box.querySelector('[data-help]').textContent=help[k]
  }
  e.kind.onchange=update
  update()
}

function statusSettings(report){
  const cfg=report.status
  const entries=[...report.data.map(x=>['watch',x.id,x.config.name]),...report.hosts.map(x=>['server',x.id,x.name])]
  return `<form class="card stack" data-status>
    <div class="between"><h2>公开状态页</h2><span class="tag ${cfg.enabled?'on':''}">${cfg.enabled?'已启用':'未公开'}</span></div>
    <p class="muted">仅展示你填写的标题、公开别名和小时状态。请勿填写内部域名、IP、令牌或个人信息。</p>
    <label>公开标题<input name="title" required maxlength="32" value="${esc(cfg.title)}"></label>
    <div class="stack">${entries.map(([kind,id,name])=>{
      const x=cfg.items?.find(v=>v.kind===kind&&v.id===id)
      return `<div class="wh-select"><label><input type="checkbox" data-kind="${kind}" value="${id}" ${checked(x)}>${kind==='server'?'主机':'服务'} · ${esc(name)}</label>
        <input aria-label="${esc(name)} 的公开别名" placeholder="勾选后填写公开别名" maxlength="32" required ${x?'':'disabled'} value="${esc(x?.alias)}"></div>`
    }).join('')||'<p class="muted">添加监控或服务器后可选择公开项目。</p>'}</div>
    <div class="row">${report.status_url?`<a href="${esc(report.status_url)}" target="_blank" rel="noreferrer">${esc(report.status_url)} ${icon('arrow')}</a>`:'<span class="muted">未绑定独立域名</span>'}
      <a href="#/domains">前往 Cloudflare Tunnel 绑定域名</a></div>
    <label><input name="panel_path" type="checkbox" ${checked(cfg.panel_path)}>允许在面板域名的 /status 访问</label>
    <label><input name="enabled" type="checkbox" ${checked(cfg.enabled)}>启用匿名访问，允许公开已选项目</label>
    <div class="row"><button class="pri" type="submit">保存设置</button>
    <a href="/api/watches/preview" target="_blank" rel="noreferrer">预览已保存的页面 ${icon('arrow')}</a>
    ${cfg.enabled&&cfg.panel_path?'<a href="/status" target="_blank" rel="noreferrer">打开公开页</a>':''}</div>
  </form>`
}

function channelSettings(c){
  if(!c.secure || !window.isSecureContext)return '<div class="card">请使用 HTTPS、Cloudflare Tunnel 或本机回环地址登录，再配置通知渠道。</div>'
  return `<form class="card stack" data-channels>
    <div class="between"><h2>通知渠道</h2><a href="#/settings">配置 Telegram 和通用 Webhook</a></div>
    <p class="muted">渠道共用同一份消息模板。密钥留空将保留原值，保存后可发送测试消息。</p>
    <label>通知模板<textarea rows="3" name="template" placeholder="{time} · {message}">${esc(c.template)}</textarea></label>
    <small>留空使用原始消息。自定义模板需包含 {message}，也可使用 {time}、{version}。</small>
    ${Object.entries(channelNames).map(([kind,title])=>`<div class="wh-event stack">
      <div class="between"><h3>${title}</h3>${c[kind]?`<div class="row"><label><input type="checkbox" name="clear-${kind}">移除</label>
      <button type="button" data-test="${kind}">发送测试</button></div>`:'<small>未配置</small>'}</div>
      <label>${kind==='resend'?'Resend API Key':'机器人 Webhook URL'}<input autocomplete="new-password" type="password" name="${kind}" placeholder="${c[kind]?'已保存，输入可替换':'未填写'}"></label>
      ${kind==='resend'?`<div class="grid2"><label>发件邮箱<input type="email" name="from" value="${esc(c.from)}"></label>
        <label>收件邮箱<input type="email" name="to" value="${esc(c.to)}"></label></div>`:''}</div>`).join('')}
    <div><button class="pri" type="submit">保存通知设置</button></div>
  </form>`
}

export async function renderWatches(host,ctx){
  let active='checks', report, seq=0
  const tabs={checks:'服务',hosts:'主机覆盖',incidents:'故障记录',status:'状态页',channels:'通知渠道'}
  async function refresh(){
    const n=++seq
    const [result,channels]=await Promise.all([api('/api/watches'),active==='channels'?api('/api/watches/channels'):null])
    if(!host.isConnected||n!==seq)return
    report=result
    const {data,hosts,incidents}=report
    host.innerHTML=`<div class="stack wh">
      ${overview(data,hosts,incidents)}
      <div class="between"><div class="row wh-nav">${Object.entries(tabs).map(([k,v])=>`<button data-tab="${k}" aria-pressed="${active===k}">${v}</button>`).join('')}</div>
        <div class="row">${['status','channels'].includes(active)?'':`<button data-refresh>${icon('refresh')} 刷新</button>`}
          ${active==='checks'?`<button class="pri" data-create="http">${icon('plus')} 新增监控</button>`:''}</div>
      </div>
      ${active==='incidents'?timeline(incidents):active==='status'?statusSettings(report):channels?channelSettings(channels):list(report,active==='hosts')}
      </div>`
    const status=host.querySelector('[data-status]')
    if(status){
      for(const el of status.querySelectorAll('[data-kind]'))el.onchange=()=>{el.closest('.wh-select').lastElementChild.disabled=!el.checked}
      status.onsubmit=async e=>{
        e.preventDefault()
        const items=[...status.querySelectorAll('[data-kind]:checked')].map(el=>({kind:el.dataset.kind,id:+el.value,alias:el.closest('.wh-select').lastElementChild.value}))
        const f=status.elements
        await api('/api/watches/status',{method:'PUT',body:{enabled:f.enabled.checked,title:f.namedItem('title').value,panel_path:f.panel_path.checked,items}})
        toast('状态页已保存')
        await refresh()
      }
    }
    const form=host.querySelector('[data-channels]')
    if(form)form.onsubmit=async e=>{
      e.preventDefault()
      const body=Object.fromEntries(new FormData(form))
      for(const k in channelNames){
        if(body['clear-'+k])body[k]=''
        else if(!body[k])delete body[k]
        delete body['clear-'+k]
      }
      await api('/api/watches/channels',{method:'PUT',body})
      toast('通知配置已保存')
      await refresh()
    }
  }
  host.onclick=async e=>{
    const button=e.target.closest('button')
    if(!button||button.type==='submit'&&button.form)return
    const d=button.dataset
    if(d.create)return configForm(null,ctx,refresh,d.create)
    const x=report.data.find(x=>x.id===+(d.run||d.pause||d.edit||d.delete))
    if(d.edit)return configForm(x,ctx,refresh)
    if(d.delete)return formDialog('删除监控',`<p>删除「${esc(x.config.name)}」及检查统计？已结束的故障记录仍会保留。</p>`,async()=>{
      await api('/api/watches/'+x.id,{method:'DELETE'})
      await refresh()
    },'确认删除')
    if(d.tab===active)return
    button.disabled=true
    try{
      if(d.tab)active=d.tab
      if(d.test){
        await api('/api/watches/channels/test',{method:'POST',body:{kind:d.test}})
        toast('渠道已接收测试消息')
        return
      }
      if(d.run){
        button.textContent='检查中…'
        const res=await api('/api/watches/'+x.id+'/run',{method:'POST'})
        toast(res.data.detail)
      }
      if(d.pause)await api('/api/watches/'+x.id,{method:'PUT',body:{...x.config,paused:!x.config.paused}})
      await refresh()
    }finally{button.disabled=false;if(d.run)button.textContent='立即检查'}
  }
  await refresh()
  let last=Date.now()
  const auto=setInterval(()=>{
    if(!host.isConnected){clearInterval(auto);return}
    if(document.hidden||document.querySelector('#modal')?.open||!['checks','hosts','incidents'].includes(active)||host.querySelector('button:disabled')||Date.now()-last<15000)return
    last=Date.now()
    refresh().catch(e=>toast(e.message))
  },5000)
}
