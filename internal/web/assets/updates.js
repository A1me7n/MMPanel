import { api, esc, formDialog, icon } from './ui.js'
import { showBackupDownload } from './backup-download.js'

const stateNames = { pending:'将于重启时安装', trying:'正在启动', failed:'新版启动或校验失败，已回退', success:'更新成功', superseded:'已使用更新的基础版本' }
const post = body => ({method:'POST', body})
const when = t => new Date(t*1000).toLocaleString('zh-CN', {hour12:false})
const size = bytes => (bytes/1048576).toFixed(1) + ' MiB'

function installHelp({disabled, panel_port, setup_https}, secure) {
  if (secure && !disabled) return ''
  const port = /^\d{1,5}$/.test(panel_port) ? panel_port : ''
  const direct = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(location.hostname)
  const temporary = setup_https && direct && location.protocol === 'http:' && port === (location.port || '80')
  return `<div class="upd-help" id="upd-help">
    <strong>当前仅可检查版本</strong>
    ${!secure?`<p>安装时需要验证管理员密码。请通过 HTTPS 或本机回环地址登录后重新检查更新。</p>
      ${temporary?`<p><a href="https://${esc(location.host)}/#/updates" rel="noreferrer">通过 HTTPS 打开更新页 ${icon('arrow')}</a>　请先核对主控的临时证书指纹。</p>`:''}
      ${port?`<details><summary>通过 SSH 在本机升级</summary>
        <p>在自己的电脑上执行下方命令，按实际情况替换 SSH 用户和主控 IP。保持终端开启。</p>
        <pre>ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18089:127.0.0.1:${port} 用户@主控IP</pre>
        <a href="http://127.0.0.1:18089/#/updates" target="_blank" rel="noopener noreferrer">打开本地更新页 ${icon('arrow')}</a>
      </details>`:''}`:''}
    ${disabled?`<p>${esc(disabled)}</p>`:''}
    ${disabled.includes('systemd')?`<details><summary>如何启用在线安装</summary>
      <p>标准安装可在主控执行 <code>sudo systemctl edit mmpanel</code>，为非 root 服务添加以下配置。</p>
      <pre>[Service]
Environment=MMPANEL_ONLINE_UPDATE=1
Restart=on-failure</pre>
      <p>确认没有待恢复的数据库后执行 <code>sudo systemctl daemon-reload &amp;&amp; sudo systemctl restart mmpanel</code>，然后刷新页面。</p>
    </details>`:''}
  </div>`
}

export async function renderUpdates(host) {
  const info = await api('/api/update')
  if (!host.isConnected) return
  const { state, version, arch, disabled } = info
  const pending = info.busy || state.pending
  const secure = window.isSecureContext
  const canInstall = secure && !disabled && !pending
  host.innerHTML = `<section class="stack upd">
    <article class="card stack">
      <div class="between">
        <div class="row"><span class="upd-mark">${icon('up')}</span>
          <div><small>当前主控</small><h2>MMPanel v${esc(version)}</h2></div>
          <span class="tag">${esc(info.os)} / ${esc(arch)}</span>
        </div>
        <a href="https://github.com/A1me7n/MMPanel/releases" target="_blank" rel="noreferrer">查看发布记录 ${icon('arrow')}</a>
      </div>
      <p class="muted">从 A1me7n/MMPanel 获取最新正式版。安装时主控会短暂重启，已运行的节点服务会继续工作。</p>
      <div class="row">
        <button class="pri" type="button" data-check ${pending?'disabled':''}>${icon('refresh')} 检查更新</button>
        <span data-message role="status" aria-live="polite"></span>
      </div>
      ${installHelp(info, secure)}
      <div data-release hidden></div>
    </article>
    <div class="grid2">
      <article class="card stack"><h3>更新记录</h3>
        ${state.result?`<p><span class="tag ${state.result==='success'?'on':''}">${stateNames[state.result]||'请核对状态'}</span>　${esc(when(state.at))}</p>`:'<p class="muted">尚未执行过在线更新。</p>'}
        ${state.backup?`<p class="muted">更新前的数据库快照位于数据目录</p><code>${esc(state.backup)}</code>`:''}
        <span><button type="button" data-backup-download>${icon('down')} 下载当前数据库备份</button></span>
      </article>
      <article class="card stack"><h3>安装前确认</h3>
        <p>安装前会检查文件摘要与 CPU 架构，自动备份数据库。新版未能启动时，主控会尝试回到旧版程序。</p>
        <p class="muted">请先结束部署和证书申请。远端 Agent 需要单独升级，数据库恢复计划须先完成或取消。</p>
      </article>
    </div>
  </section>`
  const check = host.querySelector('[data-check]')
  host.querySelector('[data-backup-download]').onclick=showBackupDownload
  const result = host.querySelector('[data-release]')
  const message = host.querySelector('[data-message]')
  const note = (text, fail=false) => {
    message.textContent = text
    message.className = fail ? 'error' : 'muted'
  }
  check.onclick = async () => {
    if (check.disabled) return
    check.disabled = true
    result.replaceChildren()
    result.hidden = true
    note('正在查询 GitHub…')
    try {
      const {latest, available, current} = await api('/api/update/check',post({}))
      if (current !== version) { location.reload(); return }
      note(available ? (canInstall ? '发现新版本' : '发现新版本，暂时无法安装') : '当前已是最新正式版或更高版本')
      result.hidden = false
      result.innerHTML = `<div class="stack upd-release">
        <div class="between">
          <div class="row"><h3>v${esc(latest.version)}</h3><span class="tag">Linux ${esc(arch)} · ${size(latest.size)}</span></div>
          ${available ? `<button type="button" class="pri" data-install ${canInstall?'':'disabled aria-describedby="upd-help"'}>复核并安装</button>`:''}
        </div>
        <p>${esc(latest.notes || '此版本未填写更新说明。')}</p>
        <small>GitHub SHA256</small><code>${esc(latest.sha256)}</code>
      </div>`
      const install = result.querySelector('[data-install]')
      if (!install || !canInstall) return
      install.onclick = () => {
        const box = formDialog('确认更新主控',`
          <h3>v${esc(current)} → v${esc(latest.version)}</h3>
          <p>保存好正在编辑的内容。安装会备份数据库并短暂重启主控，Agent 会重新连接。</p>
          <label>管理员密码<input name="password" type="password" autocomplete="current-password" required></label>
          ${info.totp?'<label>两步验证码<input name="code" autocomplete="one-time-code" pattern="[0-9]{6}" inputmode="numeric" required></label>':''}
          <span role="status" class="muted" data-progress></span>`, async creds => {
            check.disabled = install.disabled = true
            const status = box.querySelector('[data-progress]')
            const progress = '正在下载并校验程序、备份数据库，请稍候…'
            status.textContent = progress
            note(progress)
            try {
              await api('/api/update/apply',post({...creds,version:latest.version,sha256:latest.sha256}))
            } catch (error) {
              check.disabled = install.disabled = false
              status.textContent = ''
              note(error.message,true)
              throw error
            } finally { box.querySelector('form')?.reset() }
            result.replaceChildren()
            result.hidden = true
            waitForRestart()
          },'安装并重启主控')
      }
    } catch (e) { note(e.message,true) }
    finally { check.disabled=false }
  }
  async function waitForRestart(){
    note('正在更新，主控重启后将自动刷新…')
    for(let i=0;i<35 && host.isConnected;i++){
      await new Promise(r=>setTimeout(r,2000))
      if(!host.isConnected) return
      try{
        const fresh = await api('/api/update',{signal:AbortSignal.timeout(3000)})
        if (!fresh.busy && !fresh.state.pending) { location.reload(); return }
      }catch { /* Short outage while systemd restarts the controller. */ }
    }
    note('暂时无法确认更新结果。请刷新页面并检查主控服务状态。',true)
  }
  if(pending) waitForRestart()
}
