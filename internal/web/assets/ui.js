const icons = {
  home:'M3 10 12 3l9 7v11h-6v-7H9v7H3z',
  tasks:'M7 5H4v16h16V5h-3M8 3h8v4H8zM8 14l3 3 5-6',
  costs:'M3 6h18v14H3zM3 6l14-3v3m4 5h-6v4h6',
  quality:'M4 19v-2m5 2v-6m5 6V9m5 10V5',
  components:'M12 2 3 7v10l9 5 9-5V7zM3 7l9 5 9-5m-9 5v10M8 5l9 5',
  files:'M2 5h7l2 3h11v12H2z',
  watches:'M2 12h5l3-8 4 16 3-8h5',
  agentops:'M3 4h18v16H3zM7 9l3 3-3 3m6 0h4',
  domains:'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0M2 12h20M12 2a16 16 0 0 0 0 20 16 16 0 0 0 0-20z',
  monitor:'M3 12h4l3-7 4 14 3-7h4 M3 3h18v18H3z',
  servers:'M3 4h18v6H3zM3 14h18v6H3zM6 7h.2M6 17h.2',
  inbounds:'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4',
  maintenance:'M14 6a6 6 0 0 0-7 8l-4 4a2 2 0 0 0 3 3l4-4a6 6 0 0 0 8-7l-4 4-4-4z',
  users:'M15 21v-2a5 5 0 0 0-5-5H7a5 5 0 0 0-5 5v2M12 7a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0M16 4a3.5 3.5 0 0 1 0 7m2 4q4 1 4 6',
  subs:'M9 15l6-6M11 6l2-2a5 5 0 0 1 7 7l-3 3M7 10l-3 3a5 5 0 0 0 7 7l3-3',
  templates:'M5 3h10l4 4v14H5zM14 3v5h5M9 12h6M9 16h4',
  traffic:'M4 20h16M6 16v-5m6 5V4m6 12V8',
  logs:'M3 4h18v16H3zM6 9l3 3-3 3m6 0h5',
  certs:'M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM8 11l3 3 5-5',
  security:'M12 2l8 3v6q0 7-8 11-8-4-8-11V5z M9 11a3 3 0 1 1 6 0a3 3 0 1 1-6 0 M12 14v3',
  updates:'M12 16V3m-5 5 5-5 5 5M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4',
  settings:'M4 6h9m4 0h3M4 12h3m4 0h9M4 18h9m4 0h3M13 4v4m-2 2v4m2 2v4',
  logout:'M10 4H4v16h6m-1-8h12m-4-4 4 4-4 4',
  moon:'M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z',
  sun:'M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
  refresh:'M20 11a8 8 0 1 0-2 7M20 5v6h-6',
  menu:'M3 6h18M3 12h18M3 18h18', plus:'M5 12h14m-7-7v14',
  cpu:'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3',
  down:'M12 3v16m-6-6 6 6 6-6', up:'M12 21V5m-6 6 6-6 6 6',
  close:'M6 6l12 12M6 18 18 6', next:'M9 6l6 6-6 6', back:'M20 12H4l7-7m-7 7 7 7',
  search:'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6',
  grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  list:'M4 5h16M4 12h16M4 19h16', edit:'M4 16 17 3l4 4L8 20l-5 1zM14 6l4 4',
  arrow:'M6 18 18 6M6 6h12v12', clock:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 2',
}
export const icon = name => `<svg class="icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[name]||icons.monitor}"/></svg>`
export const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))
export const $ = selector => document.querySelector(selector)
let toastTimer
export function toast(message) {
  const t = $('#toast')
  t.hidden = false
  t.textContent = message
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => { t.hidden = true }, 4300)
}
export async function copyText(text) {
  try { await navigator.clipboard.writeText(text) }
  catch {
    const field = document.createElement('textarea')
    field.value = text
    ;($('#modal').open ? $('#modal') : document.body).append(field)
    field.select()
    const ok = document.execCommand('copy')
    field.remove()
    if (!ok) throw Error('无法访问剪贴板，请手动复制')
  }
  toast('已复制到剪贴板')
}

export async function api(path, {body, headers, ...rest} = {}) {
  const binary = body instanceof Blob
  const r = await fetch(path, {
    ...rest, cache:'no-store',
    headers: { 'Content-Type': binary ? 'application/octet-stream' : 'application/json', ...headers },
    body: binary ? body : JSON.stringify(body),
  })
  if (r.status === 401 && path !== '/api/login') document.dispatchEvent(new Event('signed-out'))
  const d = await r.json().catch(() => { throw Error('服务响应异常，请检查主控连接') })
  if (!r.ok || (d.ok === false && !d.need_2fa)) throw Error(d.error || d.msg || '操作失败')
  return d
}

export function modal(title, html) {
  const box = $('#modal')
  // A shared dialog can be reopened before the queued close event runs.
  if (!box.dataset.clearsSecrets) {
    box.dataset.clearsSecrets='1'
    box.addEventListener('close',()=>{
      if (box.open) return
      if(box.querySelector('.file-editor,.file-tail')){
        box.replaceChildren()
        return
      }
      for (const field of box.querySelectorAll('input[type=password],input[type=file],input[autocomplete=one-time-code]')) {
        field.value=''
        if (field.type!=='file') field.removeAttribute('value')
      }
    })
  }
  box.innerHTML = `<header class="between"><h2 id="modal-title">${esc(title)}</h2><button aria-label="关闭" class="plain" type="button">${icon('close')}</button></header>${html}<p class="error" role="alert"></p>`
  box.querySelector('header button').onclick = () => box.close()
  if (!box.open) box.showModal()
  return box
}
export function formDialog(title, fields, action, submit = '保存') {
  const box = modal(title, `<form class="stack">${fields}<div class="row end"><button type="button">取消</button><button type="submit" class="pri">${submit}</button></div></form>`)
  box.querySelector('form button[type=button]').onclick = () => box.close()
  box.querySelector('form').onsubmit = async event => {
    event.preventDefault()
    const form = event.target
    const button = form.querySelector('[type=submit]')
    if (button.disabled) return
    button.disabled = true
    try {
      await action(Object.fromEntries(new FormData(form)))
      if (form.isConnected) box.close()
    } catch (e) { if (form.isConnected) box.querySelector('.error').textContent = e.message }
    finally { button.disabled = false }
  }
  return box
}
