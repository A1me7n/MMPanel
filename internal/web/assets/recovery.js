import { api, esc, icon } from './ui.js'
import { showBackupDownload } from './backup-download.js'
import { inspectBackup, restoreSnapshot } from './backup-file.js'
import { mountScheduledBackups } from './scheduled-backups.js'

const path = '/api/backup/restore'
const when = unix => new Date(unix*1000).toLocaleString('zh-CN',{hour12:false})
const resources = {servers:'服务器', inbounds:'托管节点', imported_nodes:'外部节点', subscription_sources:'上游订阅',subscriptions:'我的订阅', users:'用户', certs:'证书'}

export function recoveryCard() {
  return `<section class="card stack recovery">
    <div class="between"><h3>备份与恢复</h3>
      <button type="button" data-backup-download>${icon('down')} 下载数据库快照</button>
    </div>
    <p class="muted">备份含管理员信息、上游订阅地址、节点密钥和域名服务凭据，请加密保存。恢复后会按原计划刷新上游订阅，节点上的服务不会自动回退。</p>
    <div data-scheduled class="stack">正在查询自动备份…</div>
    <div data-recovery aria-live="polite">正在查询恢复计划…</div>
  </section>`
}

export function mountRecovery(host,totp) {
  mountScheduledBackups(host.closest('.recovery').querySelector('[data-scheduled]'))
  host.closest('.recovery').querySelector('[data-backup-download]').onclick=showBackupDownload
  async function load() {
    try { render(await api(path)) }
    catch(e) {
      host.innerHTML=`<p class="error">${esc(e.message)}</p><button>重新查询</button>`
      host.querySelector('button').onclick=load
    }
  }
  function render({plan,last}) {
    if (!host.isConnected) return
    let body
    if (!plan) {
      body=`<form class="stack" data-restore>
        <label>选择可信的 MMPanel 备份
          <input type="file" name="backup" aria-label="数据库备份" accept=".mmpbak,.db,.sqlite,.sqlite3" required>
        </label>
        <small data-backup-type>支持加密备份 .mmpbak 和普通 SQLite 快照。按文件内容识别。</small>
        <label hidden data-backup-password>备份密码
          <input type="password" autocomplete="off" maxlength="256" placeholder="下载这份备份时设置的密码" disabled>
        </label>
        <div class="between">
          <small>快照上限 200 MiB。预检不会覆盖当前数据。</small>
          <button type="submit" disabled>上传并预检</button>
        </div>
      </form>`
    } else {
      const pending=plan.state==='pending'
      body=`<div class="stack" data-plan="${esc(plan.state)}">
        <div class="between"><strong>${pending?'已确认 · 等待主控重启':'预检通过 · 等待确认'}</strong>
          <small>${esc(when(plan.created_at))} · ${(plan.size/1048576).toFixed(2)} MiB</small></div>
        <div class="rc-counts">${Object.entries(resources).map(([k,v])=>
          `<div><b>${esc(plan.counts?.[k]??'—')}</b><small>${v}</small></div>`).join('')}</div>
        <div class="rc-digest"><small>SHA256</small><code>${esc(plan.sha256)}</code></div>
        <p class="dx-note">${pending?
          '下次主控启动时会先备份原库，再应用恢复计划。重启前仍可取消。请保留 SSH 通道，在主机上重启实际运行的主控服务。标准安装可执行 sudo systemctl restart mmpanel，容器或自定义服务请使用对应的重启命令。':
          '确认后，下次主控重启时将覆盖服务器、订阅、账号、域名和证书等数据。请先下载当前快照，确认能使用备份中的账号和两步验证重新登录。如备份早于最后一次密钥轮换，旧链接可能重新生效。'}</p>
        ${pending?'':`<form data-confirm-restore class="stack">
          <label>当前管理员密码<input name="password" type="password" autocomplete="current-password" required></label>
          ${totp?'<label>当前两步验证码<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></label>':''}
          <label class="rc-check"><input type="checkbox" required>我已核对备份内容，并了解重启后会替换主控数据和注销全部会话。</label>
          <button type="submit" class="del">确认在下次重启时恢复</button>
        </form>`}
        <div class="between"><button data-cancel-restore>取消恢复计划</button><button class="plain" data-reload-restore>刷新状态</button></div>
      </div>`
    }
    host.innerHTML=`<div class="stack rc-panel">
      ${body}<p class="error" role="alert" hidden></p></div>
      ${last?`<div class="rc-history"><strong>上次恢复 · ${last.state==='applied'?'已完成':'失败'}</strong>　${esc(when(last.at))}
        <p>${esc(last.message)}</p>
        ${last.backup?`<p>原库快照位于数据目录下的 <code>${esc(last.backup)}</code></p>`:''}
      </div>`:''}`
    const error=host.querySelector('[role=alert]')
    const refresh=host.querySelector('[data-reload-restore]')
    if (refresh) refresh.onclick=load
    async function submit(button,action,label) {
      const buttons=[...host.querySelectorAll('button')]
      if (button.disabled) return
      const old=button.textContent
      buttons.forEach(b=>b.disabled=true)
      button.textContent=label
      error.hidden=true
      try {render(await action())}
      catch(e) { error.textContent=e.message;error.hidden=false }
      finally { buttons.forEach(b=>b.disabled=false);button.textContent=old }
    }
    const upload=host.querySelector('[data-restore]')
    if (upload) {
      const picker=upload.elements.backup, button=upload.querySelector('[type=submit]')
      const field=upload.querySelector('[data-backup-password]'), password=field.querySelector('input')
      const description=upload.querySelector('[data-backup-type]')
      let selected
      picker.onchange=async ()=>{
        const file=picker.files[0]
        selected=null
        button.disabled=field.hidden=password.disabled=error.hidden=true
        password.value=''
        password.required=false
        button.textContent='上传并预检'
        description.textContent=file?'正在识别文件…':'请选择加密备份或普通 SQLite 快照'
        if(!file) return
        try {
          const {encrypted,size}=await inspectBackup(file)
          if(file!==picker.files[0] || !upload.isConnected) return
          selected=file
          const mb=(size/1048576).toFixed(2)+' MiB'
          field.hidden=password.disabled=!encrypted
          password.required=encrypted
          description.textContent=encrypted?
            `加密备份 · ${mb}。本机解密成功后只上传数据库，备份密码不发送给主控。`:
            `普通 SQLite 快照 · ${mb}。上传后将在主控预检。`
          button.textContent=encrypted?'解密并预检':'上传并预检'
          button.disabled=false
        } catch(err) {
          if(file!==picker.files[0]) return
          description.textContent='请重新选择文件'
          error.textContent=err.message
          error.hidden=false
        }
      }
      upload.onsubmit=e=>{
        e.preventDefault()
        const file=selected
        if(!file || file!==picker.files[0] || button.disabled) return
        submit(button,async()=>{
          const controller=new AbortController()
          const {signal}=controller
          const stop=()=>controller.abort()
          window.addEventListener('pagehide',stop,{signal})
          window.addEventListener('hashchange',stop,{signal})
          document.addEventListener('signed-out',stop,{signal})
          picker.disabled=password.disabled=true
          try {
            const pending=restoreSnapshot(file,password.value,signal)
            password.value=''
            const body=await pending
            if(!upload.isConnected || !host.isConnected || signal.aborted) throw Error('操作已取消')
            button.textContent='正在上传并预检…'
            return await api(path,{method:'POST',body,signal})
          } finally {
            controller.abort()
            picker.disabled=false
            password.disabled=field.hidden
          }
        },field.hidden?'正在校验…':'正在本机解密…')
      }
    }
    const confirmForm=host.querySelector('[data-confirm-restore]')
    if (confirmForm) confirmForm.onsubmit=e=>{
      e.preventDefault()
      const body={id:plan.id,...Object.fromEntries(new FormData(confirmForm))}
      confirmForm.reset()
      submit(confirmForm.querySelector('button'),()=>api(path+'/confirm',{method:'POST',body}),'正在确认…')
    }
    const cancel=host.querySelector('[data-cancel-restore]')
    if (cancel) cancel.onclick=()=>{
      if (confirm('取消当前恢复计划并删除这次上传的临时文件？现有数据库将继续使用。'))
        submit(cancel,()=>api(path,{method:'DELETE',body:{id:plan.id}}),'取消中…')
    }
  }
  load()
}
