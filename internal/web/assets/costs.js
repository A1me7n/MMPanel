import {esc,formDialog,icon,toast} from './ui.js'

const cycles = {1:'月付',3:'季付',12:'年付'}
const modes = {total:'双向合计',upload:'仅上行',download:'仅下行',max:'上、下行较大值'}
const pad=n=>String(n).padStart(2,'0')
const dateKey=d=>[d.getFullYear(),pad(d.getMonth()+1),pad(d.getDate())].join('-')
const expiry=x=>x.expires_at?dateKey(new Date(x.expires_at*1000)):''
const amount=value=>value.toLocaleString('zh-CN',{minimumFractionDigits:2,maximumFractionDigits:2})
const price=(code,cents)=>esc(code)+' '+amount(cents/100)
const serverTitle=x=>esc(x.name)+' <small>#'+x.server_id+'</small>'
const stamp=at=>new Date(at*1000).toLocaleString('zh-CN',{dateStyle:'medium',timeStyle:'short',hour12:false})
const monthKey=d=>dateKey(d).slice(0,7)
const monthStart=(d,offset=0)=>new Date(d.getFullYear(),d.getMonth()+offset,1)

export function cycleEnd(date,months) {
  if (!date || ![1,3,12].includes(months)) return ''
  const [y,m,d]=date.split('-').map(Number)
  const last=new Date(y,m+months,0)
  return dateKey(new Date(last.getFullYear(),last.getMonth(),Math.min(d,last.getDate())))
}

export function costCents(raw) {
  raw=raw.trim()
  if (!raw) return null
  if (!/^\d{1,8}(?:\.\d{1,2})?$/.test(raw)) throw Error('续费价最多 8 位整数、2 位小数')
  const [n,f='']=raw.split('.')
  return Number(n)*100+Number(f.padEnd(2,'0'))
}

export function costTotals(rows) {
  const totals=new Map()
  for (const x of rows) {
    if (x.annual_cents==null) continue
    const t=totals.get(x.currency)||{currency:x.currency,count:0,annual:0}
    t.annual+=x.annual_cents
    t.count++
    totals.set(x.currency,t)
  }
  return [...totals.values()].sort((a,b)=>a.currency.localeCompare(b.currency))
}

function totalsView(rows) {
  const totals=costTotals(rows)
  const unknown=rows.filter(x=>x.annual_cents==null).length
  return `<div class="between"><h3>续费预算</h3><span class="muted">已筛选 ${rows.length} 台 · 未填价格 ${unknown} 台</span></div>
    <div class="cost-totals">${totals.map(t=>`<article>
      <div><b>${esc(t.currency)}</b><small>${t.count} 台</small></div>
      <div><small>月均</small><strong>${amount(t.annual/1200)}</strong></div>
      <div><small>全年</small><strong>${amount(t.annual/100)}</strong></div>
    </article>`).join('')||'<p class="muted">暂无已记录的续费价格，可在下方编辑资产。</p>'}</div>
    <small>按筛选结果中已填价格的主机折算，包含已到期主机。各币种单独汇总，月均按年费总和除以 12 计算。</small>`
}

export function filterCosts(rows,filters,now=Date.now()/1000) {
  const q=(filters.q||'').trim().toLowerCase()
  return rows.filter(x=>{
    if (filters.id && x.server_id!==filters.id) return false
    if (q && ![x.name,x.provider,x.group,'#'+x.server_id].some(s=>s?.toLowerCase().includes(q))) return false
    if (filters.currency && x.currency!==filters.currency) return false
    if (filters.day && expiry(x)!==filters.day) return false
    const left=x.expires_at-now
    switch (filters.status) {
      case 'expired': return x.expires_at>0 && left<=0
      case '7': case '30': return left>0 && left<=Number(filters.status)*86400
      case 'unset': return !x.expires_at
      case 'missing': return x.price_cents==null
      case 'active': return !x.expires_at || left>0
    }
    return true
  })
}

export function costCalendar(rows,month,selected='') {
  const start=monthStart(month),key=monthKey(month)
  const items=rows.filter(x=>expiry(x).startsWith(key))
  const days=new Map()
  for (const x of items) {
    const day=expiry(x)
    days.set(day,(days.get(day)||0)+1)
  }
  const offset=(start.getDay()+6)%7, count=new Date(start.getFullYear(),start.getMonth()+1,0).getDate()
  const today=dateKey(new Date())
  const cells=Array.from({length:count},(_,i)=>{
    const d=key+'-'+pad(i+1),n=days.get(d)||0
    return `<button type="button" class="${d===today?'is-today':''}" ${n?'':'disabled'} aria-label="${d}，${n} 台到期" aria-pressed="${selected===d}" data-day="${d}">${i+1}${n?`<b>${n}</b>`:''}</button>`
  })
  return `<div class="cost-month">
      <div class="between"><h3>${start.getFullYear()} 年 ${start.getMonth()+1} 月</h3>
        <div class="row"><button data-shift="-1" aria-label="上个月">${icon('back')}</button>
        <button data-shift="0">本月</button><button data-shift="1" aria-label="下个月">${icon('next')}</button></div></div>
      <div class="cost-calendar">${[...'一二三四五六日'].map(w=>'<small>'+w+'</small>').join('')}${'<span></span>'.repeat(offset)}${cells.join('')}</div>
    </div>
    <div class="cost-agenda">
      <div class="between"><h3>到期日历 · ${items.length} 台</h3><small>点日期筛选下方列表</small></div>
      <ul>${items.map(x=>`<li><time>${expiry(x).slice(-5)}</time><div>${serverTitle(x)}<small>${esc(x.provider||'供应商未填')}</small></div>
        <button data-edit="${x.server_id}">${x.price_cents==null?'补充价格':price(x.currency,x.price_cents)}</button></li>`).join('')||'<li class="muted">本月暂无匹配的到期记录</li>'}</ul>
    </div>`
}

function managementLink(raw) {
  if (!raw || !/^https:\/\//i.test(raw) || /[\\\s]/.test(raw)) return ''
  try {
    const u=new URL(raw)
    if (u.protocol==='https:' && !u.username && !u.password) {
      return `<a href="${esc(u.href)}" target="_blank" rel="noopener noreferrer">供应商后台 ${icon('arrow')}</a>`
    }
  } catch {}
  return ''
}

export function costCard(x,now=Date.now()/1000) {
  const left=x.expires_at-now
  const status=!x.expires_at?'未设到期日':left<=0?'已到期':left<=86400?'24 小时内到期':Math.ceil(left/86400)+' 天内到期'
  const known=x.price_cents!=null
  const used=x.usage/2**30
  const unit=x.cost_per_gib==null?'—':esc(x.currency)+' '+(x.cost_per_gib>0 && x.cost_per_gib<0.0001?'&lt;0.0001':x.cost_per_gib.toLocaleString('zh-CN',{maximumFractionDigits:4}))+' / GiB'
  const volume=used>0 && used<0.01?'&lt;0.01':amount(used)
  return `<article class="card cost-card">
    <header class="between"><div><a href="#/monitor/${x.server_id}">${serverTitle(x)}</a>
      <small>${esc([x.provider||'供应商未填',x.group].filter(Boolean).join(' · '))}</small></div>
      <span class="${x.expires_at && left<=7*86400?'warn':'tag'}">${status}</span></header>
    <div class="cost-facts">
      <div><small>续费价</small><strong>${known?price(x.currency,x.price_cents)+' · '+cycles[x.cycle_months]:'未填写'}</strong></div>
      <div><small>到期日</small><strong>${expiry(x)||'—'}</strong></div>
      <div><small>月均 / 年费</small>${known?amount(x.annual_cents/1200)+' / '+amount(x.annual_cents/100):'—'}</div>
      <div><small>购买日期</small>${esc(x.purchased_on||'—')}</div>
      <div><small>本期主机流量</small>${x.last_at?volume+' GiB':'暂无采样'}</div>
      <div><small>单位流量成本</small>${unit}</div>
    </div>
    <small>${esc(modes[x.mode]||'双向合计')}${x.start?' · '+new Date(x.start*1000).toISOString().slice(0,10)+' UTC 起':''}
      ${x.tracked_from>x.start?' · 仅部分周期':''}${x.last_at?' · 更新于 '+stamp(x.last_at):''}</small>
    <footer class="row"><a href="#/traffic/${x.server_id}">业务流量</a>${managementLink(x.management_url)}
      <button data-edit="${x.server_id}">${icon('edit')}编辑资产</button></footer>
  </article>`
}

function editCost(x,save) {
  const end=expiry(x)
  const box=formDialog('编辑资产 · '+x.name,`
    <div class="grid2">
      <label>供应商<input name="provider" maxlength="80" value="${esc(x.provider)}"></label>
      <label>购买日期<input type="date" name="purchased_on" value="${esc(x.purchased_on)}"></label>
      <label>每期续费价<input name="amount" inputmode="decimal" placeholder="留空未记录，0 免费" value="${x.price_cents==null?'':(x.price_cents/100).toFixed(2)}"></label>
      <label>币种<input name="currency" list="cost-currencies" pattern="[A-Za-z]{3}" maxlength="3" placeholder="如 CNY" value="${esc(x.currency)}"></label>
      <datalist id="cost-currencies">${['CNY','USD','EUR','HKD','JPY','SGD','GBP','CAD','AUD'].map(c=>`<option>${c}</option>`).join('')}</datalist>
      <label>付费周期<select name="cycle">${Object.entries(cycles).map(([n,label])=>`<option value="${n}" ${+n===x.cycle_months?'selected':''}>${label}</option>`).join('')}</select></label>
      <label>到期日<input type="date" name="expires" value="${end}"></label>
    </div>
    <div class="between"><small>顺延从所填日期起算，月底自动截到当月最后一天。仅修改记录。</small>
      <button type="button" data-extend>顺延一期</button></div>
    <p class="muted">和服务器管理共用到期日，按浏览器本地当日结束时间计算。到期前 7、3、1 天通过当前系统通知渠道提醒。</p>
    <label>供应商管理网址<input name="management_url" type="url" maxlength="2048" placeholder="https://…" value="${esc(x.management_url)}"></label>
    <small>只保存 HTTPS 管理入口，请勿填写临时登录链接、令牌或密码。</small>`,
    async body=>{
      const price_cents=costCents(body.amount)
      const currency=body.currency.trim().toUpperCase()
      if (price_cents!=null && !currency) throw Error('请填写币种')
      const update={price_cents,currency,cycle_months:Number(body.cycle),provider:body.provider.trim(),purchased_on:body.purchased_on,management_url:body.management_url.trim()}
      if (body.purchased_on && body.expires && body.purchased_on>body.expires) throw Error('到期日期不能早于购买日期')
      if (body.expires!==end) {
        update.expires_at=body.expires?Date.parse(body.expires+'T23:59:59')/1000:0
        update.expected_expires_at=x.expires_at
      }
      await save(update)
    })
  const form=box.querySelector('form')
  const extend=box.querySelector('[data-extend]')
  // formDialog normally assigns the first type=button as its cancel button.
  form.querySelector('.row.end button[type=button]').onclick=()=>box.close()
  extend.onclick=()=>{
    const {expires,cycle}=form.elements
    expires.value=cycleEnd(expires.value||dateKey(new Date()),Number(cycle.value))
  }
}

export async function renderCosts(host,{api,id}) {
  let rows=(await api('/api/costs')).data
  if (!host.isConnected) return
  if (!rows.length) {
    host.innerHTML='<div class="card empty"><h2>暂无 VPS 资产</h2><p>添加服务器后，可在这里记录续费价格和到期时间。</p><a href="#/servers">服务器管理</a></div>'
    return
  }
  host.innerHTML=`<section class="stack costs">
    ${id?`<div class="between"><strong>服务器 #${esc(id)} · ${esc(rows.find(x=>x.server_id===id)?.name||'已移除')}</strong><a href="#/costs">查看全部资产</a></div>`:''}
    <div class="row cost-tools">
      <input type="search" placeholder="搜索主机、分组或供应商" aria-label="搜索资产">
      <select aria-label="资产状态" data-status><option value="">所有资产</option><option value="active">未到期或未设日期</option>
        <option value="7">7 天内到期</option><option value="30">30 天内到期</option>
        <option value="expired">已到期</option><option value="unset">未设到期日</option><option value="missing">未填价格</option></select>
      <select aria-label="按币种筛选" data-cur></select>
      <button data-reset>重置</button>
    </div>
    <section class="card stack" data-budget></section>
    <section class="card cost-schedule" data-schedule></section>
    <div class="between"><h3 data-result></h3><button data-all hidden>清除日期筛选</button></div>
    <p class="muted">单位流量成本按月均续费价除以本期主机已用 GiB 估算，随用量变化。沿用 VPS 总览的重置日和计量方向。</p>
    <div class="cost-list"></div></section>`
  const root=host.querySelector('.costs'), find=s=>root.querySelector(s)
  const query=find('input'),status=find('[data-status]'),currency=find('[data-cur]')
  const target=rows.find(x=>x.server_id===id)
  let month=monthStart(target?.expires_at?new Date(target.expires_at*1000):new Date()),selected=''
  function currencies() {
    const old=currency.value
    currency.innerHTML='<option value="">所有币种</option>'+[...new Set(rows.map(x=>x.currency).filter(Boolean))].sort().map(c=>`<option>${esc(c)}</option>`).join('')
    if (rows.some(x=>x.currency===old)) currency.value=old
  }
  function draw() {
    const items=filterCosts(rows,{id,q:query.value,status:status.value,currency:currency.value})
    const visible=selected?items.filter(x=>expiry(x)===selected):items
    find('[data-budget]').innerHTML=totalsView(visible)
    find('[data-schedule]').innerHTML=costCalendar(items,month,selected)
    find('[data-result]').textContent=(selected||'资产明细')+' · '+visible.length+' 台'
    find('[data-all]').hidden=!selected
    find('.cost-list').innerHTML=visible.map(x=>costCard(x)).join('')||'<p class="card muted">没有匹配的资产，请调整筛选条件。</p>'
  }
  const resetDay=()=>{selected='';draw()}
  query.oninput=status.onchange=currency.onchange=find('[data-all]').onclick=resetDay
  find('[data-reset]').onclick=()=>{query.value=status.value=currency.value='';month=monthStart(new Date());resetDay()}
  const edit=x=>editCost(x,async body=>{
    await api('/api/costs/'+x.server_id,{method:'PUT',body})
    toast('资产已保存')
    rows=(await api('/api/costs')).data
    currencies()
    resetDay()
  })
  root.onclick=e=>{
    const button=e.target.closest('button')
    if (!button) return
    const {edit:key,day,shift}=button.dataset
    if (key) edit(rows.find(x=>x.server_id===Number(key)))
    if (day) {selected=selected===day?'':day; draw(); find('[data-day="'+day+'"]')?.focus()}
    if (shift!==undefined) {month=shift==='0'?monthStart(new Date()):monthStart(month,Number(shift));resetDay();find('[data-shift="'+shift+'"]')?.focus()}
  }
  currencies()
  draw()
}
