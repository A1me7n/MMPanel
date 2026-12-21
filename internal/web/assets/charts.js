import {esc} from './ui.js'

export function size(value) {
  if (value == null) return '—'
  const i = Math.min(5, Math.max(0, Math.floor(Math.log2(value || 1)/10)))
  const n = value / (1024 ** i)
  return Number(n.toFixed(i === 0 ? 0 : n >= 10 ? 1 : 2)) + ' ' + ['B','KiB','MiB','GiB','TiB','PiB'][i]
}
export const rate = v => v == null ? '—' : size(v) + '/s'
export const percent = v => v == null ? '—' : v.toFixed(1)+'%'
export const ratio = (a,b) => b ? a/b*100 : null
export function uptime(seconds) {
  if (!seconds) return '—'
  const days = Math.floor(seconds/86400), hours = Math.floor(seconds/3600)%24
  return days ? `${days} 天 ${hours} 小时` : `${hours} 小时 ${Math.floor(seconds/60)%60} 分钟`
}

export function spark(values) {
  if (!values?.length) return ''
  const line = values.map((v,i) => (i ? 'L':'M') + (i*100/(values.length-1 || 1))+' '+(26-v/100*24)).join(' ')
  return `<svg class="spark" viewBox="0 0 100 28" preserveAspectRatio="none" aria-hidden="true">
    <path d="${line} V28 H0Z" fill="currentColor" opacity=".1"/>
    <path d="${line}" vector-effect="non-scaling-stroke" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>`
}

const rttValue = sample => Number.isFinite(sample.rtt_ms) && sample.rtt_ms >= 0 ? sample.rtt_ms : null
const milliseconds = v => Number(v.toFixed(v < 1 ? 3 : 1)) + ' ms'
function latencyStats(samples) {
  const values = samples.map(rttValue).filter(v => v !== null).sort((a,b) => a-b)
  const n = values.length
  if (!n) return ''
  const median = (values[Math.floor((n-1)/2)] + values[Math.floor(n/2)]) / 2
  const p95 = values[Math.ceil(n*.95)-1]
  return `<div class="row">
    <span class="muted">中位数</span><b>${milliseconds(median)}</b>
    <span class="muted">P95</span><b>${milliseconds(p95)}</b>
    <span class="muted">有效样本 ${n} 个</span>
  </div>`
}

const series = {
  network:['网络速率',rate,[['下载',s=>s.rx_rate],['上传',s=>s.tx_rate]]],
  rtt:['往返延迟 · 主控到 Agent',milliseconds,[['WebSocket RTT',rttValue]]],
  system:['资源使用率',percent,[['CPU',s=>s.cpu],['内存',s=>ratio(s.memory_used,s.memory_total)],['磁盘',s=>ratio(s.disk_used,s.disk_total)]]],
  load:['系统负载',v=>v.toFixed(2),[['1 分钟',s=>s.load1],['5 分钟',s=>s.load5],['15 分钟',s=>s.load15]]],
  sockets:['套接字数',String,[['TCP',s=>s.tcp],['UDP',s=>s.udp]]],
}
const colors = ['var(--acc)','var(--blue)','var(--gold)']
const clock = (at,days) => new Date(at*1000).toLocaleString('zh-CN',{
  ...(days ? {month:'2-digit',day:'2-digit'} : {}), hour:'2-digit',minute:'2-digit',hour12:false,
})

// These local hints never fire notifications. Discard gaps and absent
// readings before computing baselines, especially for sparse RTT samples.
export function chartHints(kind,samples,gap) {
  if (kind==='load') {
    let last=0,count=0
    for (const s of samples) {
      if (s.at-last>gap || !(s.cores>0 && s.load5>=s.cores)) count=0
      last=s.at
      if (s.cores>0 && s.load5>=s.cores && ++count>=3)
        return ['5 分钟负载连续 3 个采样点达到或超过逻辑核数，请结合 CPU 使用率和磁盘 I/O 排查。']
    }
    return []
  }
  if (!['system','network','rtt'].includes(kind)) return []
  const hints=[]
  for (const [name,read] of series[kind][2]) {
    if (kind==='system') {
      let last=0,count=0
      for (const s of samples) {
        if (s.at-last>gap || read(s)<90) count=0
        last=s.at
        if (read(s)>=90 && ++count>=3) {
          hints.push(name+' 连续 3 个采样点达到 90%')
          break
        }
      }
      continue
    }
    const values=samples.map(read).filter(Number.isFinite).sort((a,b)=>a-b)
    if (values.length<6) continue
    const median=values[Math.floor(values.length/2)]
    const peak=values.at(-1)
    const high=kind==='rtt' ? Math.max(100,median*3) : Math.max(5*1024**2,median*5)
    if (peak>high) {
      const format=series[kind][1]
      hints.push(`${name} 出现峰值 ${format(peak)}，中位数 ${format(median)}`)
    } else if (kind==='rtt' && median>200) hints.push('往返延迟中位数超过 200 ms')
  }
  return hints
}
// Points are placed by timestamp. Do not draw a line through an offline gap.
export function chart(kind,history) {
  const [title,format,lines] = series[kind]
  const { data, since, now } = history
  const head = `<div class="between"><h3>${title}</h3><div class="legends">${lines.map(([name],i)=>
    `<span style="--series:${colors[i]}">${name}</span>`).join('')}</div></div>`
  if (!data?.length) return head+'<div class="chart-empty">该时段暂无采样</div>'
  const stats = kind === 'rtt' ? latencyStats(data) : ''
  if (kind === 'rtt' && !stats) return head+'<div class="chart-empty">该时段暂无往返延迟记录</div>'
  const start = Math.max(since, Math.min(data[0].at, now-60))
  const span = Math.max(now-start,1)
  const peak = Math.max(1,...data.flatMap(s=>lines.map(([,value])=>value(s) || 0)))
  const ceiling = kind === 'system' ? 100 : kind === 'sockets' ? Math.ceil(peak/4)*4 : peak*1.12
  const x = s => 600*(s.at-start)/span
  const gap = Math.max(95, (now-since)/500*2.5)
  const hints=chartHints(kind,data,gap)
  const paths = lines.map(([,value],i) => {
    const id = kind+'-'+i
    const parts = []
    let prev = null
    for (const s of data) {
      const y = value(s)
      if (y == null) {
        prev = null
        continue
      }
      if (prev == null || s.at-prev > gap) parts.push([])
      parts.at(-1).push([x(s), 160*(1-y/ceiling)])
      prev = s.at
    }
    const line = parts.map(p=> {
      if (p.length === 1) return `<circle cx="${p[0][0]}" cy="${p[0][1]}" r="3" fill="${colors[i]}"/>`
      const d = 'M'+p.map(([a,b])=>a.toFixed(2)+' '+b.toFixed(2)).join('L')
      return `<path d="${d} V160 H${p[0][0]} Z" fill="url(#${id})"/>
        <path d="${d}" fill="none" vector-effect="non-scaling-stroke" stroke="${colors[i]}" stroke-width="2" stroke-linejoin="round"/>`
    }).join('')
    return `<linearGradient id="${id}" x2="0" y2="1"><stop stop-color="${colors[i]}" stop-opacity=".18"/><stop offset="1" stop-color="${colors[i]}" stop-opacity=".01"/></linearGradient>${line}`
  }).join('')
  const marks = [0,.25,.5,.75,1]
  return head + stats + `<div class="plot" data-plot="${kind}" data-start="${start}" data-span="${span}">
    ${marks.map(t=>`<div class="guide" style="top:${100*t}%"><span>${format(ceiling*(1-t))}</span></div>`).join('')}
    <svg viewBox="0 0 600 160" preserveAspectRatio="none">${paths}</svg>
    <div class="labels">${marks.map(t=>`<span>${clock(start+t*span,span>=86400)}</span>`).join('')}</div>
    <div class="cursor" hidden><div></div></div>
  </div>` + (hints.length ? `<div class="fleet-hint">${hints.map(h=>`<p>${esc(h)}</p>`).join('')}</div>` : '')
}

export function bindCharts(root, data) {
  root.querySelectorAll('.plot').forEach(el => {
    const tip = el.querySelector('.cursor')
    const [, format,lines] = series[el.dataset.plot]
    const start = +el.dataset.start, span = +el.dataset.span
    el.onpointermove = e => {
      const rect = el.getBoundingClientRect()
      const time = start + (e.clientX-rect.left)/rect.width * span
      const point = data.reduce((a,b) => Math.abs(a.at-time)<Math.abs(b.at-time)?a:b)
      const x = (point.at-start)/span
      tip.hidden = false
      tip.style.left = x*100+'%'
      tip.classList.toggle('reverse',x>.54)
      tip.firstElementChild.innerHTML = esc(new Date(point.at*1000).toLocaleString('zh-CN',{hour12:false}))
        + lines.map(([name,fn])=>`<div>${name}　${fn(point) == null ? '—' : format(fn(point))}</div>`).join('')
    }
    el.onpointerleave = () => { tip.hidden = true }
  })
}
