import { api, esc, icon, toast } from './ui.js'

const path = '/api/backup/restore'
const when = unix => new Date(unix*1000).toLocaleString('zh-CN',{hour12:false})
const resources = {servers:'服务器', inbounds:'托管节点', imported_nodes:'外部节点', subscription_sources:'上游订阅',subscriptions:'我的订阅', users:'用户', certs:'证书'}

export function recoveryCard() {
  return `<section class="card stack recovery">
    <div class="between"><h3>备份与恢复</h3>
      <a href="/api/backup/download" download>${icon('down')} 下载数据库快照</a>
    </div>
    <p class="muted">备份含管理员信息、上游订阅地址、节点密钥和域名服务凭据，请加密保存。恢复后会按原计划刷新上游订阅，节点上的服务不会自动回退。</p>
    <div data-recovery aria-live="polite">正在查询恢复计划…</div>
  </section>`
}

export function mountRecovery(host,totp) {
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
          <input type="file" name="backup" aria-label="数据库备份" accept=".db,.sqlite,.sqlite3" required>
        </label>
        <div class="between">
          <small>上限 200 MiB。预检不会覆盖当前数据。</small>
          <button type="submit">上传并预检</button>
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
    if (upload) upload.onsubmit=e=>{
      e.preventDefault()
      const file=upload.elements.backup.files[0]
      if (!file || !file.size || file.size>200*1024*1024) return toast('请选择非空且不超过 200 MiB 的备份')
      submit(upload.querySelector('button'),()=>api(path,{method:'POST',body:file}),'正在校验…')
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
