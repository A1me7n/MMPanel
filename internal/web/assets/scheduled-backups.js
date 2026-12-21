import {api, esc, icon, modal, toast} from './ui.js'
import {inspectBackup, validateBackupPassword} from './backup-file.js'

const path='/api/backup/schedule'
const when=unix=>new Date(unix*1000).toLocaleString('zh-CN',{hour12:false})
const targetText=s=>s.r2?`本机和 R2（${esc(s.bucket)}）`:'仅本机'
const outcome=r=>r.error?`<span class="error">${esc(r.error)}</span>`:'校验通过'

function historyRow(r) {
  const copies=[r.local?'本机':'',r.r2?'R2':''].filter(Boolean).join('、')
  return `<div class="rc-history">
    <div class="between">
      <strong>${esc(when(r.started))} · ${r.manual?'手动':'定时'}</strong>
      ${r.local?`<button type="button" data-fetch-backup="${esc(r.name)}">${icon('down')} 下载加密文件</button>`:''}
    </div>
    <p>${outcome(r)} · ${copies?'保留在'+copies:'未保留副本'}${r.size?` · ${(r.size/1048576).toFixed(2)} MiB`:''}</p>
    ${copies?`<small class="ops-long">${esc(r.name)}</small>
      <div class="rc-digest"><small>SHA-256</small><code>${esc(r.sha256)}</code></div>`:''}
  </div>`
}

export function scheduledSummary(s) {
  const busy=s.running || s.step
  const history=s.history||[]
  return `<div class="stack rc-panel">
    <div class="between">
      <strong>自动备份 · ${s.enabled?'已启用':'未启用'}</strong>
      <div class="row">
        <button type="button" data-schedule-refresh>${icon('refresh')} 刷新</button>
        ${s.enabled?`<button type="button" data-schedule-run ${busy?'disabled':''}>立即运行</button>`:''}
        <button type="button" data-schedule-edit ${busy?'disabled':''}>${s.enabled?'调整计划':'设置自动备份'}</button>
      </div>
    </div>
    ${s.enabled?`<div>
      <p class="ops-long">每天 ${esc(s.daily)}（北京时间）· ${targetText(s)} · 每处保留 ${esc(s.keep)} 份</p>
      <small>下次运行（当前设备时间）${esc(when(s.next_at))}。失败时通过已配置的通知渠道告警。</small>
    </div>`:'<p class="muted">每天在主控生成加密文件，可同步到 Cloudflare R2。备份可在下方解密并预检。</p>'}
    ${busy?`<p role="status">${esc(s.step||'正在核对上次执行状态')}…</p>`:''}
    ${history.length?`<details data-backup-history>
      <summary>执行记录（${history.length}）· 最近一次 ${esc(when(history[0].started))} · ${outcome(history[0])}</summary>
      <small>下载后在下方选择 .mmpbak 文件，输入生成时的备份密码即可预检。R2 副本也可从存储桶的 mmpanel/ 目录获取。</small>
      ${history.map(historyRow).join('')}
    </details>`:''}
  </div>`
}

export function scheduleFields(s) {
  return `<p class="muted">主控每天生成独立加密的 .mmpbak 文件。本机保留在数据目录的 mmpanel.db.backups 下。请在其他设备保存备份密码，遗失后无法恢复。</p>
    <div class="grid2">
      <label>每天（北京时间）<input name="daily" type="time" value="${esc(s.daily)}" required></label>
      <label>每处保留份数<input name="keep" type="number" value="${esc(s.keep)}" min="1" max="30" step="1" required></label>
    </div>
    <label>独立备份密码<input name="passphrase" type="password" minlength="12" maxlength="256" autocomplete="new-password"
      placeholder="${s.enabled?'留空沿用原密码':'至少 12 个字符，请勿复用登录密码'}" ${s.enabled?'':'required'}></label>
    <label>再次输入备份密码<input name="repeat" type="password" maxlength="256" autocomplete="new-password"></label>
    <small>自动运行需要把备份密码和 R2 密钥发送给主控并在本机加密保存。更改密码只影响新文件。</small>
    <label class="rc-check"><input name="r2" type="checkbox" ${s.r2?'checked':''}>同步到 Cloudflare R2，上传后回读校验</label>
    <div class="stack" data-target>
      <label>Cloudflare Account ID<input name="account" autocomplete="off" pattern="[a-fA-F0-9]{32}" maxlength="32" placeholder="${s.r2?'留空沿用原账户':'32 位十六进制账户 ID'}" ${s.r2?'':'required'}></label>
      <div class="grid2">
        <label>存储桶<input name="bucket" autocomplete="off" value="${esc(s.bucket)}" minlength="3" maxlength="63" required></label>
        <label>管辖区<select name="zone">${[['','默认'],['eu','欧盟'],['us','美国'],['fedramp','FedRAMP']].map(([v,k])=>
          `<option value="${v}" ${s.zone===v?'selected':''}>${k}</option>`).join('')}</select></label>
      </div>
      <label>Access Key ID<input type="password" autocomplete="new-password" name="accesskey" maxlength="256" ${s.r2?'':'required'}></label>
      <label>Secret Access Key<input type="password" autocomplete="new-password" name="secretkey" maxlength="256" ${s.r2?'':'required'}></label>
      <small>使用仅限该存储桶的对象读写密钥。目标不变可留空沿用。更换目标或停用 R2 后，旧桶中的文件需自行清理。</small>
    </div>`
}

async function downloadBackup(record,body,signal) {
  const r=await fetch(path+'/download',{method:'POST',headers:{'Content-Type':'application/json'},
    cache:'no-store',redirect:'error',signal,body:JSON.stringify({...body,name:record.name})})
  if(r.status===401) document.dispatchEvent(new Event('signed-out'))
  if(!r.ok) throw Error((await r.json().catch(()=>null))?.error||'下载失败，请检查主控连接')
  if(r.status!==200 || !r.headers.get('content-type')?.startsWith('application/octet-stream')) throw Error('未收到加密备份')
  const blob=await r.blob()
  if(blob.size!==record.size || !(await inspectBackup(blob)).encrypted) throw Error('未收到完整的加密备份')
  signal.throwIfAborted()
  const link=document.createElement('a')
  link.download=record.name
  link.href=URL.createObjectURL(blob)
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(()=>URL.revokeObjectURL(link.href),60000)
}

function actionDialog(s,mode,reload,record) {
  const editing=mode==='edit'
  const title=editing?(s.enabled?'调整自动备份':'启用自动备份'):record?'下载自动备份':'立即运行备份'
  const caption=record?`下载 ${esc(when(record.started))} 生成的加密文件。`:
    `按当前计划备份到${targetText(s)}。手动运行计入保留份数，下次定时运行时间不变。`
  const button=editing?'保存并启用':record?'校验并下载':'立即运行'
  const box=modal(title,`<form class="stack" autocomplete="off">
    ${editing?scheduleFields(s):`<p class="ops-long">${caption}</p>`}
    <label>当前管理员密码<input name="password" type="password" autocomplete="current-password" required></label>
    ${s.totp?'<label>当前两步验证码<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></label>':''}
    <div class="between">
      <button type="submit" class="pri">${button}</button>
      ${editing&&s.enabled?'<button type="submit" class="del" data-stop formnovalidate>停用并清除凭据</button>':''}
    </div>
  </form>`)
  const form=box.querySelector('form')
  const fields=form.elements
  if(editing) {
    const target=form.querySelector('[data-target]')
    fields.r2.onchange=()=>{
      target.hidden=!fields.r2.checked
      target.querySelectorAll('input,select').forEach(el=>el.disabled=target.hidden)
    }
    fields.r2.onchange()
  }
  const controller=new AbortController()
  const {signal}=controller
  const stop=()=>{
    form.reset()
    controller.abort()
    if(form.isConnected && box.open) box.close()
  }
  box.addEventListener('close',()=>{if(!box.open || !form.isConnected) stop()},{signal})
  window.addEventListener('hashchange',stop,{signal})
  document.addEventListener('signed-out',stop,{signal})
  window.addEventListener('pagehide',stop,{signal})
  form.onsubmit=async event=>{
    event.preventDefault()
    const error=box.querySelector('[role=alert]')
    const submit=event.submitter||form.querySelector('button')
    if(submit.disabled || signal.aborted) return
    const disable=submit.hasAttribute('data-stop')
    if(disable && !confirm('停用计划并清除主控保存的备份密码和 R2 密钥？现有文件将保留，旧桶文件需自行管理。')) return
    const text=submit.textContent
    error.textContent=''
    const body={password:fields.password.value,code:fields.code?.value||''}
    try {
      if(editing&&!disable) {
        const {repeat,...plan}=Object.fromEntries(new FormData(form))
        if(plan.passphrase!==repeat) throw Error('两次输入的备份密码不一致')
        if(plan.passphrase) validateBackupPassword(plan.passphrase)
        Object.assign(body,plan,{keep:Number(plan.keep),enabled:true,r2:fields.r2.checked})
        if(body.account) body.account=body.account.toLowerCase()
      }
      form.querySelectorAll('button').forEach(b=>b.disabled=true)
      submit.textContent=record?'正在校验并下载…':'正在提交…'
      if(record) await downloadBackup(record,body,signal)
      else {
        if(disable) body.enabled=false
        body.revision=s.revision
        await api(path+(editing?'':'/run'),{method:editing?'PUT':'POST',redirect:'error',body,signal})
      }
      if(signal.aborted||!form.isConnected) return
      stop()
      toast(record?'已发起下载':disable?'已停用并清除凭据':editing?'自动备份计划已保存':'已启动备份')
      reload()
    } catch(err) {
      if(!signal.aborted && form.isConnected) error.textContent=err.message
    } finally {
      form.querySelectorAll('button').forEach(b=>b.disabled=false)
      submit.textContent=text
      fields.password.value=''
      if(fields.code) fields.code.value=''
    }
  }
}

export function mountScheduledBackups(host) {
  let timer, generation=0
  async function load() {
    clearTimeout(timer)
    if(!host.isConnected) return
    const seq=++generation
    try {
      const s=await api(path)
      if(!host.isConnected||seq!==generation) return
      const expanded=host.querySelector('[data-backup-history]')?.open
      host.innerHTML=scheduledSummary(s)
      if(expanded&&host.querySelector('details')) host.querySelector('details').open=true
      host.querySelector('[data-schedule-refresh]').onclick=load
      host.querySelector('[data-schedule-edit]').onclick=()=>actionDialog(s,'edit',load)
      const run=host.querySelector('[data-schedule-run]')
      if(run) run.onclick=()=>actionDialog(s,'run',load)
      for(const button of host.querySelectorAll('[data-fetch-backup]')) {
        button.onclick=()=>actionDialog(s,'download',load,s.history.find(r=>r.name===button.dataset.fetchBackup))
      }
      if(s.running || s.step) timer=setTimeout(load,1800)
    } catch(e) {
      if(!host.isConnected||seq!==generation) return
      host.innerHTML=`<div class="between"><p class="error">自动备份 · ${esc(e.message)}</p><button type="button">重新查询</button></div>`
      host.querySelector('button').onclick=load
    }
  }
  load()
}
