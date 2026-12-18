import { esc } from './ui.js'

const moment = at => new Date(at * 1000).toLocaleString('zh-CN', {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false,
})

function expiry(c, now) {
  const left = c.not_after - now
  if (!c.not_after) return '有效期未知'
  if (left <= 0) return '已过期'
  if (left < 3600) return '不足 1 小时'
  if (left < 48 * 3600) return '剩余 ' + Math.floor(left / 3600) + ' 小时'
  return '剩余 ' + Math.floor(left / 86400) + ' 天'
}

function schedule(s, now) {
  if (!s) return '到期前需上传新的证书链和私钥'
  if (s.busy) return '正在处理，可离开本页，完成后查看结果'
  if (s.problem) return esc(s.problem)
  if (s.paused) return '可手动续签，或重新开启自动续期'
  if (!s.next_at) return '请检查证书的有效期'
  if (s.next_at <= now) return '已进入续期窗口，等待下一轮检查'
  return moment(s.next_at) + (s.last_error && s.retry_at >= s.due_at ? ' 后重试' : ' 后自动申请')
}

function card(c, ctx, now) {
  const s = c.renewal
  const panel = c.name === ctx.tlsCertName
  const sub = c.name === ctx.subCertName
  const source = c.source === 'upload' ? '手动上传' : c.source === 'acme-http' ? '节点 HTTP-01' : 'DNS-01 · ' + esc(c.provider)
  const healthy = c.not_after > now && c.warn_at > now
  const disabled = s?.busy ? 'disabled' : ''
  const state = !s ? '手动更新' : s.busy ? '处理中' : s.paused ? '自动续期已暂停' :
    s.problem ? '需处理' : s.last_error ? '上次续签失败' : '自动续期已开启'
  const reviews = (s?.pending_servers || []).map(id => {
    const server = ctx.servers.find(item => item.id === id)
    return server ? `<a href="#/inbounds/${server.id}">${esc(server.name)}</a>` : ''
  }).filter(Boolean)
  return `<article class="cert-summary" data-cert-id="${c.id}">
    <div class="cert-info">
      <div class="row"><strong>${esc(c.name)}</strong>
        ${panel ? '<span class="tag">主控 HTTPS</span>' : ''}${sub ? '<span class="tag">订阅 HTTPS</span>' : ''}</div>
      <p class="mono">${esc(c.domain || '—')}</p><small>${source}</small>
    </div>
    <div>
      <span class="tag ${healthy ? '' : 'cert-attention'}">${expiry(c, now)}</span>
      <p class="muted">${c.not_after ? moment(c.not_after) + ' 到期' : '需核对原始证书'}</p>
    </div>
    <div>
      <span class="tag ${s?.busy || (s && !s.paused && !s.problem && !s.last_error) ? 'on' : s?.problem || s?.last_error ? 'cert-attention' : ''}">${state}</span>
      <p class="muted">${schedule(s,now)}</p>
      ${s?.last_success ? `<small>上次成功 · ${moment(s.last_success)}</small>` : ''}
      ${s?.last_attempt && !s.busy && s.last_error ? `<small>上次尝试 · ${moment(s.last_attempt)}</small>` : ''}
    </div>
    <div class="cert-controls">
      ${s ? `<button data-toggle ${disabled}>${s.paused ? '开启自动续期' : '暂停自动续期'}</button>
        <button data-now ${s.busy || s.problem || s.manual_after > now ? 'disabled' : ''}>${s.busy ? '处理中…' : '立即续期'}</button>` :
        '<button data-upload>替换 PEM</button>'}
      ${panel || sub ? '<a href="#/domains">切换证书</a>' : `<button class="del plain" data-delete ${disabled}>删除</button>`}
    </div>
    ${!s?.busy && s?.last_error && s.last_error !== s.problem ? `<p class="warn cert-hint">${esc(s.last_error)}</p>` : ''}
    ${!s?.busy && s?.manual_after > now ? `<small class="cert-hint">请在 ${moment(s.manual_after+59)} 后再次手动申请。</small>` : ''}
    ${s?.review_nodes ? `<p class="cert-hint warn">上次续期有节点未能同步，请核对部署回执。 ${reviews.join(' · ') || '<a href="#/inbounds">节点管理</a>'}</p>` : ''}
  </article>`
}

// Redraw only the library. A long ACME order must not erase a PEM upload or
// DNS token the administrator is typing into the independent issue form.
export function mountRenewals(root, ctx) {
  const box = root.querySelector('[data-renewals]')
  const { certs, api, toast } = ctx
  let timer, generation = 0
  function draw() {
    clearTimeout(timer)
    const now = Date.now() / 1000
    const busy = certs.some(c => c.renewal?.busy)
    root.querySelector('[data-cert-count]').textContent = certs.length + ' 张'
    box.innerHTML = certs.slice().sort((a,b) => a.not_after-b.not_after).map(c => card(c,ctx,now)).join('') ||
      '<p class="muted">暂无证书。可上传已有的 PEM 文件，或在下方申请新证书。</p>'
    const next = Math.min(...certs.map(c => c.renewal?.manual_after).filter(at => at > now))
    if (busy || Number.isFinite(next)) timer = setTimeout(reload, busy ? 3000 : Math.min(86400000, (next-now)*1000 + 1000))
  }
  async function reload() {
    if (!box.isConnected) return
    const version = ++generation
    try {
      const data = await api('/api/certs')
      if (!box.isConnected || version !== generation) return
      certs.splice(0,certs.length,...data.data)
      ctx.tlsCertName = data.tls_cert_name
      ctx.subCertName = data.subscription_tls_cert
      draw()
    } catch {
      if (box.isConnected) toast('读取续期结果失败，请刷新查看')
    }
  }
  box.onclick = async e => {
    const btn = e.target.closest('button')
    if (!btn || btn.disabled) return
    const c = certs.find(item => item.id === +btn.closest('article').dataset.certId)
    if (!c) return
    if (btn.hasAttribute('data-upload')) {
      const form = root.querySelector('form[data-cert="upload"]')
      if (Array.from(new FormData(form).values()).some(Boolean) && !confirm('替换前需要清空当前上传表单，继续吗？')) return
      const method = root.querySelector('[data-method]')
      method.value = 'upload'
      method.dispatchEvent(new Event('change'))
      form.reset()
      form.elements.name.value = c.name
      form.elements.domain.value = c.domain
      form.elements.cert_pem.focus()
      return
    }
    let path = '/api/certs/' + c.id
    let method, body, message
    if (btn.hasAttribute('data-delete')) {
      if (!confirm(`确定从证书库删除「${c.name}」？已签发的证书不会因此被吊销。`)) return
      method = 'DELETE'
      message = '证书已删除'
    } else if (btn.hasAttribute('data-toggle')) {
      const enabled = c.renewal.paused
      if (!confirm(enabled ? `为「${c.name}」开启自动续期？进入续期窗口后会自动验证并尝试同步节点。` :
        `暂停「${c.name}」的自动续期？请在 ${moment(c.not_after)} 前手动更新或重新开启。`)) return
      path += '/renewal'
      method = 'PUT'
      body = { enabled, not_after: c.not_after }
      message = enabled ? '已开启自动续期' : '已暂停自动续期，仍可手动申请'
    } else {
      const challenge = c.source === 'acme-http' ? '验证节点需要临时监听 TCP 80。' : '将使用已保存的凭据临时写入 DNS 验证记录。'
      if (!confirm(`立即为「${c.name}」申请新证书？\n${challenge}成功后将替换同名证书，尝试同步已部署的节点，可能重启相关节点服务。\n\n频繁申请可能触发签发限制。${c.renewal.paused ? '本次续签不会开启自动续期。' : ''}`)) return
      path += '/renew'
      method = 'POST'
      body = { confirm: true, not_after: c.not_after }
      message = '续期任务已提交，完成后将在此显示结果'
    }
    clearTimeout(timer)
    generation++
    btn.disabled = true
    try {
      await api(path, { method, body })
      if (box.isConnected) toast(message)
    } catch (error) {
      if (box.isConnected) toast(error.message)
    } finally {
      btn.disabled = false
      await reload()
    }
  }
  draw()
}
