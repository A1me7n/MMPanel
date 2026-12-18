import { api, esc, formDialog, icon } from './ui.js'

const stateNames = { pending:'将于重启时安装', trying:'正在启动', failed:'新版启动或校验失败，已回退', success:'更新成功', superseded:'已使用更新的基础版本' }
const post = body => ({method:'POST', body})
const when = t => new Date(t*1000).toLocaleString('zh-CN', {hour12:false})
const size = bytes => (bytes/1048576).toFixed(1) + ' MiB'

export async function renderUpdates(host) {
  const info = await api('/api/update')
  if (!host.isConnected) return
  const { state, version, arch, configured, disabled } = info
  const pending = info.busy || state.pending
  const secure = window.isSecureContext
  host.innerHTML = `<section class="stack upd">
    <article class="card stack">
      <div class="between">
        <div class="row"><span class="upd-mark">${icon('up')}</span>
          <div><small>当前主控</small><h2>MMPanel v${esc(version)}</h2></div>
          <span class="tag">${esc(info.os)} / ${esc(arch)}</span>
        </div>
        <a href="https://github.com/A1me7n/MMPanel/releases" target="_blank" rel="noreferrer">查看发布记录 ${icon('arrow')}</a>
      </div>
      <p class="muted">只检查 A1me7n/MMPanel 的正式发布版。更新会短暂重启主控，已运行的节点服务会继续工作。</p>
      <form class="stack">
        <details ${configured?'':'open'}>
          <summary>${configured?'已配置 GitHub 访问令牌 · 本次改用其他令牌':'私有仓库访问'}</summary>
          <label>GitHub 只读令牌
            <input type="password" autocomplete="off" spellcheck="false" name="token" maxlength="1024"
              placeholder="${configured?'留空使用主控配置':'粘贴仅可读取此仓库的令牌'}" ${secure?'':'disabled'}>
          </label>
          <small><a href="https://github.com/settings/personal-access-tokens/new?name=MMPanel%20updates&amp;target_name=A1me7n&amp;contents=read" rel="noreferrer" target="_blank">创建 GitHub 令牌 ${icon('arrow')}</a>
          选择 Only select repositories，仅勾选 MMPanel，Contents 选 Read-only。令牌仅用于本次检查和下载，不写入数据库。</small>
        </details>
        <div class="row"><button class="pri" type="submit" ${pending?'disabled':''}>${icon('refresh')} 检查更新</button>
          <span data-message role="status" aria-live="polite"></span></div>
      </form>
      <div data-release hidden></div>
    </article>
    ${disabled || !secure ? `<article class="card stack">
      <h3>当前仅可检查版本</h3><p>${secure?esc(disabled):'请使用 HTTPS 或本地回环地址访问，再输入令牌和安装。'}</p>
      ${disabled.includes('systemd')?`<details><summary>如何启用在线安装</summary>
        <p>为非 root 主控服务添加以下 systemd 配置，重新加载并重启该服务。请先确认没有待恢复的数据库。</p>
        <pre>[Service]
Environment=MMPANEL_ONLINE_UPDATE=1
Restart=on-failure</pre></details>`:''}</article>`:''}
    <div class="grid2">
      <article class="card stack"><h3>更新记录</h3>
        ${state.result?`<p><span class="tag ${state.result==='success'?'on':''}">${stateNames[state.result]||'请核对状态'}</span>　${esc(when(state.at))}</p>`:'<p class="muted">尚未执行过在线更新。</p>'}
        ${state.backup?`<p class="muted">更新前的数据库快照位于数据目录</p><code>${esc(state.backup)}</code>`:''}
        <span><a href="/api/backup/download" download>${icon('down')} 下载当前数据库备份</a></span>
      </article>
      <article class="card stack"><h3>安装前确认</h3>
        <p>安装前会检查文件摘要与 CPU 架构，自动备份数据库。新版未能启动时，主控会尝试回到旧版程序。</p>
        <p class="muted">请先结束部署和证书申请。远端 Agent 需要单独升级，数据库恢复计划须先完成或取消。</p>
      </article>
    </div>
  </section>`
  const form = host.querySelector('form')
  const check = form.querySelector('button')
  const result = host.querySelector('[data-release]')
  const message = host.querySelector('[data-message]')
  const note = (text, fail=false) => {
    message.textContent = text
    message.className = fail ? 'error' : 'muted'
  }
  form.onsubmit = async e => {
    e.preventDefault()
    if (check.disabled) return
    if (secure && !configured && !form.elements.token.value.trim()) {
      form.querySelector('details').open=true
      form.elements.token.focus()
      note('访问此私有仓库需要 GitHub 只读令牌。',true)
      return
    }
    check.disabled = true
    const input = form.elements.token
    const token = input.value.trim()
    input.value = ''
    result.replaceChildren()
    result.hidden = true
    note('正在查询 GitHub…')
    try {
      const {latest, available, current} = await api('/api/update/check',post({token}))
      if (current !== version) { location.reload(); return }
      note(available ? '发现新版本' : '当前已是最新正式版或更高版本')
      result.hidden = false
      result.innerHTML = `<div class="stack upd-release">
        <div class="between"><h3>v${esc(latest.version)}</h3><span class="tag">Linux ${esc(arch)} · ${size(latest.size)}</span></div>
        <p>${esc(latest.notes || '此版本未填写更新说明。')}</p>
        <small>GitHub SHA256</small><code>${esc(latest.sha256)}</code>
        ${available && !disabled && secure ? '<div><button class="pri">复核并安装</button></div>':''}
      </div>`
      const install = result.querySelector('button')
      if (!install) return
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
              await api('/api/update/apply',post({...creds, token,version:latest.version,sha256:latest.sha256}))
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
