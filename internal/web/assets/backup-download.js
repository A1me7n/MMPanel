import {icon, modal, toast} from './ui.js'
import {canProtectBackup, encryptSnapshot, maxSnapshot, validateBackupPassword} from './backup-file.js'

const downloadURL = '/api/backup/download'
const tooLarge = '快照超过 200 MiB，无法在面板中加密和恢复。请改用离线备份。'

async function fetchSnapshot(signal) {
  const r = await fetch(downloadURL,{cache:'no-store',redirect:'error',signal})
  if(r.status===401) document.dispatchEvent(new Event('signed-out'))
  if(!r.ok) {
    const data = await r.json().catch(()=>null)
    throw Error(data?.error || '下载失败，请检查连接和登录状态')
  }
  const size = Number(r.headers.get('content-length'))
  if(size>maxSnapshot) {
    await r.body?.cancel()
    throw Error(tooLarge)
  }
  if(!r.body || r.status!==200 || !r.headers.get('content-type')?.startsWith('application/octet-stream')) {
    throw Error('未收到有效的数据库快照，请检查连接和反向代理')
  }
  const reader = r.body.getReader()
  const parts = []
  let total = 0
  try {
    for(;;) {
      const {value,done} = await reader.read()
      if(done) break
      total += value.byteLength
      if(total>maxSnapshot) {
        await reader.cancel()
        throw Error(tooLarge)
      }
      parts.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  if(size && size!==total && !r.headers.has('content-encoding')) throw Error('下载不完整，请重新备份')
  return new Blob(parts)
}

function saveFile(blob) {
  const link = document.createElement('a')
  const stamp = new Date().toISOString().slice(0,19).replace(/[-:]/g,'').replace('T','-')
  link.href = URL.createObjectURL(blob)
  link.download = `mmpanel-${stamp}Z.mmpbak`
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(()=>URL.revokeObjectURL(link.href),60000)
}

export function showBackupDownload() {
  const secure = canProtectBackup()
  const box = modal('下载数据库备份',`<div class="stack">
    ${secure?`<form data-encrypt class="stack" autocomplete="off">
      <p class="muted">推荐加密保存。备份密码只在本浏览器使用，不会发送给主控。请单独保管，遗失后无法找回。</p>
      <label>设置备份密码<input type="password" name="secret" autocomplete="new-password" minlength="12" maxlength="256" required placeholder="至少 12 个字符，请勿复用登录密码"></label>
      <label>确认备份密码<input type="password" name="repeat" autocomplete="new-password" minlength="12" maxlength="256" required></label>
      <small>本次下载生成 .mmpbak 文件。仅加密下载文件，服务器上的数据库和自动快照保持原样。</small>
      <button type="submit" class="pri">${icon('down')} 加密并下载</button>
      <small role="status" aria-live="polite"></small>
    </form>`:'<p class="warn">加密下载需要支持 Web Crypto 的浏览器。请先通过 HTTPS 或本机回环地址登录，避免敏感数据在传输时泄露。</p>'}
    <details data-plain>
      <summary>下载未加密的 SQLite 快照</summary>
      <p class="warn">文件内含节点凭据、证书私钥和两步验证密钥。仅在可信设备上使用，请妥善保管。</p>
      <a href="${downloadURL}" download>${icon('down')} 继续下载未加密的 .db 文件</a>
    </details>
  </div>`)
  const form = box.querySelector('[data-encrypt]')
  const plain = box.querySelector('[data-plain]')
  const cancel = new AbortController()
  const {signal} = cancel
  const current = ()=>box.open && plain.isConnected && !signal.aborted
  const close = ()=>{
    form?.reset()
    cancel.abort()
    if(plain.isConnected && box.open) box.close()
  }
  box.addEventListener('close',()=>{if(!box.open || !plain.isConnected) close()},{signal})
  window.addEventListener('pagehide',close,{signal})
  window.addEventListener('hashchange',close,{signal})
  document.addEventListener('signed-out',close,{signal})
  plain.querySelector('a').onclick = e=>{
    if(!confirm('确认下载包含私密凭据的未加密数据库？')) return e.preventDefault()
    close()
  }
  if(!form) return
  form.onsubmit = async e=>{
    e.preventDefault()
    const {secret,repeat} = form.elements
    const submit = form.querySelector('[type=submit]')
    const status = form.querySelector('[role=status]')
    const error = box.querySelector('[role=alert]')
    if(submit.disabled || !current()) return
    error.textContent=''
    if(secret.value!==repeat.value) {
      error.textContent='两次输入的备份密码不一致，请重新确认'
      repeat.value=''
      repeat.focus()
      return
    }
    let password = secret.value
    form.reset()
    secret.disabled = repeat.disabled = submit.disabled = plain.hidden = true
    try {
      validateBackupPassword(password)
      status.textContent='正在获取数据库快照…'
      const snapshot = await fetchSnapshot(signal)
      if(!current()) return
      status.textContent='正在本机加密，请保持窗口打开…'
      const file = await encryptSnapshot(snapshot,password,signal)
      if(!current()) return
      saveFile(file)
      close()
      toast('已发起加密备份下载，请另存备份密码')
    } catch(err) {
      if(current()) error.textContent=err.message || '无法完成加密备份'
    } finally {
      password=''
      status.textContent=''
      secret.disabled = repeat.disabled = submit.disabled = plain.hidden = false
    }
  }
}
