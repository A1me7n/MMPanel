import { api, copyText, esc, formDialog, icon, modal, toast } from './ui.js'

const path = '/api/agent-ops'
const date = at => new Date(at * 1000).toLocaleString('zh-CN', {hour12:false,month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'})
const post = (url, body = {}) => api(url, {method:'POST',body})
const ms = n => n == null ? '—' : n + ' ms'
const failures = {offline:'Agent 离线', dns:'域名解析失败', blocked:'地址受限', tcp:'TCP 连接失败', https:'HTTPS 握手或响应失败', timeout:'连接超时', unconfirmed:'未收到有效回执'}
const jobs = {
  connecting:'正在核对 SSH 指纹和服务器身份', downloading:'正在准备并校验升级程序',
  uploading:'正在上传新版 Agent', restarting:'已备份，等待重启和回连', rolling_back:'正在恢复原版 Agent',
  verified:'已验证新版连接', rejected:'安装被拒绝，请检查 Agent 日志', previous:'已重新连上旧版 Agent',
  unconfirmed:'未确认结果，请核对 Agent 服务与版本',
}
const active = r => ['connecting','downloading','uploading','restarting','rolling_back'].includes(r.job?.state)
const secureHint = '请通过主控 HTTPS、托管 Tunnel 或本机回环地址登录后安装。'
const endpoint = id => `/api/servers/${id}/agent-update`
const status = p => p.status ? `HTTP ${p.status}` : failures[p.error] || '未确认'
const metric = (text, label) => `<div><strong>${esc(text)}</strong><small>${label}</small></div>`

function summary(points) {
  const good = points.filter(p => !p.error)
  const failed = points.length - good.length
  return {
    failed,
    rate:points.length ? (100*failed/points.length).toFixed(1)+'%' : '—',
    average:good.length ? Math.round(good.reduce((sum,p) => sum+p.total_ms,0)/good.length) : null,
  }
}

function trend(points) {
  if (!points.length) return '<small>等待首次采样</small>'
  const tail = points.slice(-48)
  const peak = Math.max(1,...tail.map(p => p.error?0:p.total_ms))
  return `<svg class="agent-trend" viewBox="0 0 192 38" role="img" aria-label="近 48 次 HTTPS 总耗时，红色表示失败">${tail.map((p,i) => {
    const h = p.error ? 35 : Math.max(3, Math.round(35*p.total_ms/peak))
    return `<rect class="${p.error?'failed':''}" x="${(48-tail.length+i)*4}" y="${37-h}" width="3" height="${h}" rx="1"><title>${esc(date(p.at))} · ${esc(p.error ? status(p) : ms(p.total_ms))}</title></rect>`
  }).join('')}</svg>`
}

export function qualityRow(r) {
  const points = r.quality.history || []
  const s = summary(points)
  const last = points.at(-1)
  const paused = r.watch || (r.online && r.quality.panel !== r.panel)
  return `<div class="agent-line agent-probe">
    <div><strong>${esc(r.name)}</strong><small>${esc(r.group || '未分组')} · ${esc(r.quality.panel)}</small>
      <small class="${paused || last?.error ? 'error':''}">${paused ? '探测已暂停，请核对模式和面板地址' : last ? esc(date(last.at)+' · '+status(last)) : '尚无样本'}</small></div>
    <div class="agent-metrics">
      ${metric(ms(last && !last.error ? last.tcp_ms : null),'最近 TCP')}
      ${metric(ms(s.average),'平均 HTTPS')}
      ${metric(s.rate,`失败 ${s.failed} / ${points.length}`)}
    </div>
    ${trend(points)}
    <button data-history="${r.id}" ${points.length?'':'disabled'}>明细</button>
  </div>`
}

function history(r) {
  const points = r.quality.history || []
  modal(r.name+' · 探测明细',`<div class="stack">
    <p>${esc(r.quality.panel)} · HTTPS 443</p>
    <div class="table-wrap agent-history"><table><thead><tr><th>时间</th><th>TCP</th><th>总耗时</th><th>结果</th></tr></thead>
    <tbody>${points.slice().reverse().map(p=>`<tr><td>${esc(date(p.at))}</td><td>${esc(ms(p.error && !p.tcp_ms ? null : p.tcp_ms))}</td>
      <td>${esc(ms(p.error && !p.total_ms ? null : p.total_ms))}</td><td class="${p.error?'error':''}">${esc(status(p))}</td></tr>`).join('')}</tbody></table></div>
  </div>`)
}

function reason(r) {
  if (r.upgrade_disabled) return '升级权限已关闭或无法核实，请检查「VPS 管理 → Agent 权限」'
  if (!r.online) return '等待 Agent 上线'
  if (r.watch) return '仅监控模式'
  if (!r.arch) return '暂不支持在线升级，请检查 Agent 版本和服务器地址'
  return '需要标准 Linux systemd 安装及 HTTPS 主控地址'
}

function operation(r) {
  if (!r.online || r.watch || r.upgrade_disabled) return ''
  if (r.upgrade) return 'release'
  return r.bootstrap ? 'bootstrap' : ''
}

export function agentRow(r) {
  const pending = active(r)
  const state = r.job?.state
  const mode = operation(r)
  const description = mode==='release' ? '可检查正式版' : mode ? '首次升级需要 SSH' : reason(r)
  const action = pending ? '查看进度' : mode==='bootstrap' ? 'SSH 首次升级' : '升级 Agent'
  return `<div class="agent-line agent-version">
    <div><strong>${esc(r.name)}</strong><small>${esc(r.group || '未分组')} · ${r.watch?'仅监控':r.online?'在线':'离线'}</small></div>
    <div><strong>${r.version ? 'v'+esc(r.version) : '版本未知'}</strong><small>${esc(r.arch || '—')}</small></div>
    <div>${state ? `<span class="${pending || state==='verified' ? '' : 'error'}">${esc(jobs[state] || '请核对 Agent 版本')}</span>
      ${r.job.reason?`<small>${esc(r.job.reason)}</small>`:''}
      <small>v${esc(r.job.version)} · ${esc(date(r.job.at))}</small>` : `<span class="muted">${esc(description)}</span>`}</div>
    ${mode || pending ? `<button data-check="${r.id}">${icon('updates')} ${action}</button>` : '<a href="#/servers">服务器管理</a>'}
  </div>`
}

export async function renderAgentOps(host,ctx) {
  const byId = new Map(ctx.servers.map(s => [s.id,s]))
  let rows = [], timer, serial = 0
  const find = key => rows.find(r=>r.id===Number(key))
  async function refresh() {
    clearTimeout(timer)
    const n = ++serial
    const response = await api(path)
    if (!host.isConnected || n!==serial) return
    rows = response.data.map(r => {
      const meta = byId.get(r.id)
      return {...r,name:meta?.name || 'VPS '+r.id, group:[meta?.fleet?.location,meta?.group].filter(Boolean).join(' · ')}
    })
    if (!rows.length) {
      host.innerHTML = '<article class="card empty"><h2>先接入一台服务器</h2><p>在线完整管理 Agent 可以参与多地探测和版本管理。</p><a href="#/servers">前往服务器管理</a></article>'
      return
    }
    const selected = rows.filter(r=>r.quality)
    host.innerHTML = `<section class="stack agent-ops">
      <article class="card stack">
        <div class="between"><div class="row"><h2>多地探测</h2><span class="tag">${selected.length} / 16 台</span></div>
          <div class="row"><button data-select>${icon('settings')} 选择探测机</button>
          <button data-run class="pri" ${selected.length?'':'disabled'}>${icon('monitor')} 立即探测</button></div></div>
        <p class="muted">每 5 分钟从已选 VPS 访问各自的面板域名。HTTPS 总耗时包含 DNS、TCP、TLS 和响应时间。最近 24 小时保留至多 288 次，失败率计入离线和超时。</p>
        ${selected.length ? `<div>${selected.map(qualityRow).join('')}</div><small>图中为近 48 次 HTTPS 总耗时，各行独立缩放，红色表示失败。可手动补测，每台间隔至少 1 分钟。</small>` : '<div class="agent-help">选择不同地区的服务器，比较到同一面板的延迟和失败率。仅支持通过公网 HTTPS 443 接入的完整管理 Agent。</div>'}
      </article>
      <article class="card stack">
        <div class="between"><h2>Agent 在线升级</h2><a href="https://github.com/A1me7n/MMPanel/releases" target="_blank" rel="noreferrer">发布记录 ${icon('arrow')}</a></div>
        <p class="muted">逐台确认，先备份再重启 Agent。旧版可通过 SSH 首次升级，之后直接从面板检查和安装正式版。节点服务继续运行。</p>
        ${window.isSecureContext && response.secure?'':'<p class="error">当前入口仅可检查版本。请通过主控 HTTPS、托管 Tunnel 或本机回环地址登录后安装。</p>'}
        <div>${rows.map(agentRow).join('')}</div>
        <details class="agent-help"><summary>旧版 Agent 如何接入？</summary><p>在线的完整管理 Agent 可点「SSH 首次升级」，核对 Ed25519 主机指纹并提供一次性登录凭据。需标准 Linux systemd 安装、HTTPS 主控地址和 root SSH。仅监控 Agent 继续只上报指标。</p></details>
      </article>
    </section>`
    host.querySelector('[data-select]').onclick = choose
    host.querySelector('[data-run]').onclick = e => run(e.currentTarget)
    host.querySelectorAll('[data-history]').forEach(btn => btn.onclick = ()=>history(find(btn.dataset.history)))
    host.querySelectorAll('[data-check]').forEach(btn => btn.onclick = ()=>upgradeAgent(find(btn.dataset.check),refresh))
    timer = setTimeout(()=>{ if (host.isConnected) refresh().catch(err=>toast(err.message)) },rows.some(active)?3000:60000)
  }

  function choose() {
    const box = formDialog('选择探测机',`<p class="muted">最多 16 台。取消勾选会停止该机探测并清除其历史。面板域名变更后，重新保存会从新地址开始记录。</p>
      <div class="agent-choices">${rows.map(r=>`<label><input type="checkbox" value="${r.id}" ${r.quality?'checked':''} ${!r.panel&&!r.quality?'disabled':''}>
        <span>${esc([r.name,r.group].filter(Boolean).join(' · '))}<small>${esc(r.panel || (r.quality?'已暂停，可取消选择':r.online&&!r.watch&&r.arch?'需通过公网 HTTPS 443 接入':reason(r)))}</small></span></label>`).join('')}</div>`, async()=>{
      const ids = [...box.querySelectorAll('input:checked')].map(el=>Number(el.value))
      await api(path+'/quality',{method:'PUT',body:{ids}})
      toast(ids.length?'已保存，首次自动采样将在 1 分钟内进行':'已停止探测')
      await refresh()
    },'保存选择')
  }

  async function run(btn) {
    btn.disabled = true
    btn.textContent = '正在探测…'
    try {
      const res = await post(path+'/quality/run')
      toast(res.count ? `已记录 ${res.count} 台服务器的探测结果` : '未新增样本，请检查探测状态或稍后再试')
      await refresh()
    } catch (err) { toast(err.message) }
    finally { btn.disabled = false; btn.textContent = '立即探测' }
  }

  await refresh()
}

// Accept the digest alone or the full line from ssh-keygen -lf ... -E sha256.
// There is no "use what the network returned" fallback for a first connection.
export function hostFingerprint(input) {
  const value = input.trim()
  const digest = 'SHA256:[A-Za-z0-9+/]{43}'
  return new RegExp('^('+digest+')$').exec(value)?.[1]
    || new RegExp('^256[ \\t]+('+digest+')[ \\t]+.*\\(ED25519\\)$').exec(value)?.[1]
    || ''
}

function bootstrapFields(plan) {
  const origin = plan.controller_arch
    ? `同为 Linux ${esc(plan.controller_arch)} 时使用当前主控程序，其他架构使用同版本 GitHub 正式版。`
    : '使用与主控同版本的 GitHub 正式版。'
  return `<div class="agent-help">
      <strong>${esc(plan.address)}</strong> · 本次连接 ${esc(plan.ip)}
      <p>${origin} 升级只重启 Agent，保留节点服务和防火墙。请保留备用 SSH 连接。</p>
    </div>
    <label>Ed25519 主机指纹<input name="fingerprint" autocomplete="off" required placeholder="SHA256:… 或完整指纹行" spellcheck="false" autocapitalize="none"></label>
    <details class="agent-help"><summary>如何获取主机指纹？</summary>
      <p>在可信的 VPS 控制台运行以下只读命令，将输出粘贴到上方。请确认该 IP 直连你的 VPS。</p>
      <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256</code>
      <button type="button" data-copy-fingerprint>复制只读命令</button></details>
    <div class="grid2">
      <label>SSH 端口<input name="port" type="number" required min="1" max="65535" value="22"></label>
      <label>SSH 登录方式<select name="auth"><option value="password">root 密码</option><option value="key">root 私钥文件</option></select></label>
    </div>
    <label data-secret>SSH 密码<input name="ssh" type="password" autocomplete="off" required maxlength="1024"></label>
    <div class="grid2" data-key hidden>
      <label>SSH 私钥 · 最多 16 KiB<input name="key" type="file"></label>
      <label>私钥口令（可选）<input name="passphrase" type="password" autocomplete="off" maxlength="1024"></label>
    </div>
    <small>主控仅在本次升级中使用 SSH 凭据，不保存密码或私钥。请只在受信任的主控中输入。</small>`
}

function reviewFields(plan,first) {
  const version = first ? plan.version : plan.image.version
  return `<h3>v${esc(plan.current)} → v${esc(version)}${first?'':' · Linux '+esc(plan.arch)}</h3>
    ${first ? bootstrapFields(plan) : `<div class="agent-help">GitHub SHA-256<code>${esc(plan.image.sha256)}</code></div>
      <p>仅重启 Agent。若新版未在 45 秒内完成主控握手，systemd 将尝试回退。请保留备用 SSH 连接。</p>`}`
}

function adminFields(totp,first) {
  return `<label>面板管理员密码<input name="password" type="password" required autocomplete="current-password"></label>
    ${totp?'<label>两步验证码<input name="code" required autocomplete="one-time-code" pattern="[0-9]{6}" inputmode="numeric"></label>':''}
    <label><input type="checkbox" name="confirm" required>${first?'已核对主机指纹，授权主控通过 SSH 备份并升级此 Agent':'确认备份并升级此 Agent'}</label>
    <div class="between agent-submit">
      <button type="button" data-retry>重新检查</button>
      <button class="pri" type="submit">备份并升级 Agent</button>
    </div>`
}

// One dialog drives the server list, VPS details and operations page. Refreshing
// those pages must not replace an in-progress credential form or repeat the POST.
export function upgradeAgent(server,refresh) {
  const id = server.id
  const box = modal(server.name+' · 升级 Agent','<section class="agent-upgrade stack"></section>')
  const area = box.querySelector('.agent-upgrade')
  const error = box.querySelector('.error')
  const visible = () => box.open && area.isConnected
  let timer
  const write = html => {
    area.innerHTML = html
    error.textContent = ''
    box.scrollTop = 0
    const retry = area.querySelector('[data-retry]')
    if (retry) retry.onclick = check
  }
  const retry = '<div><button type="button" data-retry>重新检查</button></div>'
  const reload = () => Promise.resolve(refresh()).catch(err=>toast(err.message))
  const data = async () => {
    const response = await api(path)
    const row = response.data.find(r=>r.id===id)
    if (!row) throw Error('找不到这台服务器，请刷新列表')
    return {row, secure:window.isSecureContext && response.secure}
  }
  box.addEventListener('close',()=>clearTimeout(timer),{once:true})

  async function progress() {
    if (!visible()) return
    try {
      const {row} = await data()
      if (!visible()) return
      const state = row.job?.state
      const pending = active(row)
      write(`<div class="agent-help"><p role="status">${esc(jobs[state] || '暂时没有升级结果，请核对 Agent 版本')}</p>
        ${row.job?.reason ? `<p>${esc(row.job.reason)}</p>` : ''}
        <p>${row.online?'在线':'等待连接'} · ${row.version?'当前 v'+esc(row.version):'版本未知'}${row.job?.version?' · 目标 v'+esc(row.job.version):''}</p></div>
        ${pending ? '<small>关闭窗口后升级仍会继续，可在「节点运维」查看进度。</small>' : state==='verified' ? '' : retry}`)
      if (pending) timer=setTimeout(progress,3000)
      else reload()
    } catch(err) {
      if (visible()) write(`<p>获取升级进度失败，任务可能仍在继续。${esc(err.message)}</p>${retry}`)
    }
  }

  async function check() {
    write('<p role="status">正在检查 Agent 版本和升级方式…</p>')
    try {
      const {row,secure} = await data()
      if (!visible()) return
      if (active(row)) return progress()
      const mode = operation(row)
      if (!mode) { write(`<p>${esc(reason(row))}</p>${retry}`); return }
      const first = mode==='bootstrap'
      if (first && !secure) { write(`<p>${secureHint}</p>`); return }
      const base = endpoint(id)+(first?'/bootstrap':'')
      const plan = await post(base+'/check')
      if (!visible()) return
      if (!first && !plan.available) {
        write(`<p>当前 Agent v${esc(row.version)} 已是最新正式版或更高版本。</p>`)
        return
      }
      if (!secure || !plan.id) { write((first?'':reviewFields(plan,false))+`<p class="error">${secureHint}</p>`); return }
      const details = reviewFields(plan,first)
      write(`<form class="stack" autocomplete="off">
        <small>${first?'通过 SSH 首次升级':'在线升级'} · 本次确认 3 分钟内有效</small>
        ${details}${adminFields(plan.totp,first)}</form>`)
      const form = area.querySelector('form'), f=form.elements
      if(first) {
        form.querySelector('[data-copy-fingerprint]').onclick=()=>copyText(form.querySelector('details code').textContent)
        f.fingerprint.oninput=()=>f.fingerprint.setCustomValidity(f.fingerprint.value&&!hostFingerprint(f.fingerprint.value)?'请粘贴 Ed25519 的 SHA256 指纹或完整指纹行':'')
      }
      if (first) f.auth.onchange=()=>{
        const key=f.auth.value==='key'
        form.querySelector('[data-secret]').hidden=key
        form.querySelector('[data-key]').hidden=!key
        f.ssh.required=!key
        f.key.required=key
        f.ssh.value=f.key.value=f.passphrase.value=''
      }
      form.onsubmit = async e => {
        e.preventDefault()
        const submit = form.querySelector('[type=submit]')
        if (submit.disabled || !visible()) return
        const body={id:plan.id,password:f.password.value,code:f.code?.value || ''}
        const keyMode=first && f.auth.value==='key'
        let file=keyMode?f.key.files[0]:null
        if (first) {
          body.confirm=f.confirm.checked
          body.port=Number(f.port.value)
          body.fingerprint=hostFingerprint(f.fingerprint.value)
          if (keyMode) body.passphrase=f.passphrase.value
          else body.ssh_password=f.ssh.value
        }
        const controls=form.querySelectorAll('input,button,select')
        controls.forEach(el=>el.disabled=true)
        for (const el of form.querySelectorAll('[type=password],[type=file],[autocomplete=one-time-code]')) el.value=''
        f.confirm.checked=false
        submit.textContent='正在提交…'
        error.textContent=''
        try {
          if (first && !body.fingerprint) throw Error('请粘贴 Ed25519 的 SHA256 指纹或完整指纹行')
          if (keyMode) {
            if (!file || !file.size || file.size>16384) throw Error('请选择 16 KiB 以内的 SSH 私钥文件')
            body.private_key=await file.text()
          }
          if (!visible() || !form.isConnected) return
          await post(base+'/apply',body)
          reload()
          if (visible()) progress()
        } catch(err) {
          if (!visible() || !form.isConnected) return
          error.textContent=err.message
          error.scrollIntoView({block:'nearest'})
          controls.forEach(el=>el.disabled=false)
          submit.textContent='备份并升级 Agent'
        } finally {
          file=null
          body.password=body.code=body.ssh_password=body.passphrase=body.private_key=''
        }
      }
    } catch(err) {
      if (visible()) write(`<p>${esc(err.message)}</p>${retry}`)
    }
  }
  return check()
}
