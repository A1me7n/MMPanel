import {api, esc, icon, modal, copyText} from './ui.js'

const states = {pass:'通过', warn:'需核对', fail:'异常', unknown:'未确认', skip:'跳过'}
const badge = state => `<span class="dx-badge" data-state="${esc(state)}">${states[state] || '未确认'}</span>`
const brief = row => row.checks.find(c => c.state==='fail') ||
  row.checks.find(c => c.label==='实际连接' && c.state==='pass') ||
  row.checks.find(c => c.state==='warn' || c.state==='unknown')

function report(data) {
  const rows = data.data
  if (!rows.length) return '<div class="dx-note">没有启用的草稿或已部署节点。请先在节点管理添加节点并复核部署。</div>'
  const count = key => rows.filter(n => n.state===key).length
  const focus = rows.find(n => n.state==='fail') || rows.find(n => n.state==='warn') || rows[0]
  return `<div class="dx-totals">${['pass','warn','fail'].map(k =>
    `<div data-state="${k}"><strong>${count(k)}</strong><span>${states[k]}</span></div>`).join('')}</div>
    <div class="between dx-meta">
      <div><strong>${esc(data.server)}</strong><span>${esc(data.address || '尚未部署')}</span></div>
      <span>${data.online?'Agent 在线':'Agent 离线'} ${esc(data.agent)} · ${(data.duration_ms/1000).toFixed(1)} 秒</span>
    </div>
    <div class="dx-list">${rows.map(row=>`<details ${row===focus?'open':''}>
      <summary><span>${icon('next')}</span>
        <div><strong>${esc(row.name)}</strong> <small>${esc(row.protocol.toUpperCase())} · ${row.port}</small>
          <p>${esc(brief(row)?.detail)}</p></div>${badge(row.state)}</summary>
      <div class="dx-steps">${row.checks.map(c=>`<div>
        <b>${esc(c.label)}</b>${badge(c.state)}<span>${esc(c.detail)}</span>
      </div>`).join('')}</div>
    </details>`).join('')}</div>
    <div class="dx-note">${data.applied_at?'按 '+esc(new Date(data.applied_at*1000).toLocaleString('zh-CN'))+' 的成功部署检查。':''}本机防火墙检查不含云安全组。${data.target ? '实际连接由主控经节点访问 '+esc(data.target)+'，你的设备线路可能不同。':'未设置面板 HTTPS 地址，无法进行协议回测。'}</div>`
}

export function diagnose(id, node) {
  const box = modal('节点体检', `<section class="dx stack">
    <div aria-live="polite" data-report></div>
    <div class="between"><button type="button" data-copy hidden>复制检查结果</button>
      <button type="button" class="pri" data-retry>${icon('refresh')}重新体检</button></div>
    </section>`)
  const output = box.querySelector('[data-report]')
  const retry = box.querySelector('[data-retry]')
  const copy = box.querySelector('[data-copy]')
  let controller
  box.addEventListener('close',()=>controller?.abort(),{once:true})
  async function run() {
    retry.disabled = true
    copy.hidden = true
    output.innerHTML = `<div class="dx-wait">${icon('monitor')}<strong>正在检查节点</strong>
      <span>读取本机监听和防火墙，验证域名、证书与实际连接。最多约 40 秒。</span>
      <progress aria-label="节点体检中"></progress></div>`
    controller = new AbortController()
    try {
      const d = await api('/api/servers/'+id+'/diagnose'+(node?'?inbound_id='+node:''),{method:'POST',signal:controller.signal})
      if (!output.isConnected) return
      output.innerHTML = report(d)
      copy.hidden = !d.data.length
      copy.onclick = () => copyText([d.server, ...d.data.flatMap(row=>[
        row.name+' · '+row.protocol+' · '+row.port,
        ...row.checks.map(c=>c.label+' '+states[c.state]+' '+c.detail),
      ])].join('\n'))
    } catch(e) {
      if (!controller.signal.aborted) output.innerHTML = `<div class="dx-note" role="alert">${esc(e.message)}</div>`
    } finally { retry.disabled = false }
  }
  retry.onclick = run
  run()
}

export function bindDiagnostics(root) {
  root.addEventListener('click',e=>{
    const btn = e.target.closest('[data-check-vps],[data-check-node]')
    if (btn) diagnose(btn.dataset.checkVps || btn.dataset.serverId, btn.dataset.checkNode)
  })
}
