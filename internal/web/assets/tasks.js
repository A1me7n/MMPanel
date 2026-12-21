import {api, esc, icon, formDialog, toast} from './ui.js'

const states={idle:'等待执行',running:'运行中',ok:'正常',disabled:'未启用',failed:'失败',sent:'已接收',sending:'补发中'}
const channels={webhook:'Webhook',telegram:'Telegram',feishu:'飞书',wecom:'企业微信',resend:'Resend 邮件'}
const when=t=>t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false}):'—'
const badge=state=>`<span class="task-state" data-state="${esc(state)}">${esc(states[state]||'未知')}</span>`
const options=items=>Object.entries(items).map(([value,title])=>`<option value="${esc(value)}">${esc(title)}</option>`).join('')
const summary=(title,n)=>`<span>${title} <strong>${n}</strong></span>`

export function taskRows(tasks) {
  return tasks.map(t=>`<article class="task-item">
    <div><div class="row"><strong>${esc(t.title)}</strong>${badge(t.state)}</div>
      <p class="muted">${esc(t.summary)}</p></div>
    <div><small>最近执行</small>${when(t.last_at)}</div>
    <div><small>下次到期</small>${when(t.next_at)}</div>
    <a href="#/${esc(t.route)}" aria-label="管理${esc(t.title)}">管理 ${icon('next')}</a>
  </article>`).join('')
}

export function filterAlerts(alerts,{state,channel,query}) {
  const key=(query||'').trim().toLowerCase()
  return alerts.filter(a=>(!state || a.state===state) && (!channel || a.channel===channel)
    && (!key || [a.title,a.detail,channels[a.channel],when(a.at)].join(' ').toLowerCase().includes(key)))
}

export function alertRows(alerts,secure) {
  if(!alerts.length) return '<p class="muted">没有符合条件的投递记录。</p>'
  return alerts.map(a=>`<article class="task-item">
    <div><div class="row"><strong>${esc(a.title)} · ${esc(channels[a.channel])}</strong>${badge(a.state)}</div>
      <p class="muted">${esc(a.detail)} · 已尝试 ${esc(a.attempts)} 次</p></div>
    <div><small>最近投递</small>${when(a.updated_at||a.at)}</div>
    <div><small>下次自动补发</small>${when(a.next_at)}</div>
    <div>${a.state==='failed'&&a.retryable&&secure?`<button data-retry-alert="${esc(a.id)}">补发</button>`:''}</div>
  </article>`).join('')
}

export async function renderTasks(host,ctx) {
  host.innerHTML=`<div class="stack task-center">
    <section class="card stack">
      <div class="between"><div class="row task-counts" data-counts></div><button data-refresh>${icon('refresh')} 刷新</button></div>
      <p class="muted">多项任务显示最近一次执行和最早到期时间，实际执行取决于检查周期。通过管理入口调整计划或手动运行。</p>
      <div data-tasks>正在读取任务状态…</div>
    </section>
    <section class="card stack">
      <div class="between"><h2>告警投递记录</h2><div class="row">
        <a href="#/settings">系统通知</a><a href="#/watches">服务监控通知</a></div></div>
      <p class="muted">按渠道记录最近 200 条投递。失败后约 1 分钟、5 分钟各重试一次。24 小时内可手动补发到原目标，超时的消息也可能已送达，请先核对。</p>
      <p class="warn" hidden data-warning role="alert"></p>
      <div class="row task-filter">
        <select aria-label="投递状态" name="state">${options({'':'全部状态',failed:'失败',sent:'已接收',sending:'补发中'})}</select>
        <select aria-label="通知渠道" name="channel">${options({'':'全部渠道',...channels})}</select>
        <input type="search" placeholder="搜索类别、日期或失败原因" aria-label="搜索投递记录" name="query">
        <small data-total></small>
      </div>
      <div data-alerts></div><div class="row"><button data-more hidden>显示更多</button></div>
    </section></div>`
  const $=s=>host.querySelector(s)
  let data,limit=20
  const list=()=>{
    if(!data) return
    const filters=Object.fromEntries([...host.querySelectorAll('.task-filter [name]')].map(el=>[el.name,el.value]))
    const rows=filterAlerts(data.alerts,filters)
    $('[data-alerts]').innerHTML=alertRows(rows.slice(0,limit),data.secure)
    $('[data-more]').hidden=rows.length<=limit
    $('[data-total]').textContent=`共 ${rows.length} 条`
  }
  const load=async()=>{
    const button=$('[data-refresh]')
    if(!host.isConnected || !button || button.disabled) return
    button.disabled=true
    try {
      const report=await api('/api/tasks')
      if(!host.isConnected) return
      data=report
      const warning=$('[data-warning]')
      warning.textContent=[data.warning,!data.secure?'请通过 HTTPS 或本机回环地址登录后补发。':''].filter(Boolean).join(' ')
      warning.hidden=!warning.textContent
      $('[data-counts]').innerHTML=summary('运行中',data.tasks.filter(t=>t.state==='running').length)
        +summary('任务异常',data.tasks.filter(t=>t.state==='failed').length)+summary('投递失败',data.failed)
      $('[data-tasks]').innerHTML=taskRows(data.tasks)
      list()
    } finally {button.disabled=false}
  }
  $('[data-refresh]').onclick=load
  $('.task-filter').oninput=()=>{limit=20;list()}
  $('[data-more]').onclick=()=>{limit+=20;list()}
  $('[data-alerts]').onclick=e=>{
    const id=e.target.closest('[data-retry-alert]')?.dataset.retryAlert
    const alert=data?.alerts.find(a=>a.id===id)
    if(!alert?.retryable) return
    formDialog('补发单条告警',`<p>${esc(alert.title)} · ${esc(channels[alert.channel])} · ${when(alert.at)}</p>
      <small>仅向该条记录原有的接收目标发送。其他渠道不会重复收到。</small>
      <label>当前管理员密码<input name="password" type="password" autocomplete="current-password" required></label>
      ${data.totp?'<label>当前两步验证码<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></label>':''}`,
      async fields=>{
        const result=await api('/api/tasks/alerts/'+encodeURIComponent(id)+'/retry',
          {method:'POST',redirect:'error',body:{...fields,attempts:alert.attempts}})
        toast(result.detail)
        await load()
      },'确认补发')
  }
  await load()
}
