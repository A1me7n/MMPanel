import {api,esc,toast} from './ui.js'

const path='/api/security/allowlist'

export function parseAllowlistEntries(raw) {
  return [...new Set(raw.split(/[\s,，;；]+/u).filter(Boolean))]
}

export function allowlistPanel(data) {
  const {enabled,entries,current_ip:ip,source,secure,totp}=data
  return `<div class="stack">
    <div class="between">
      <h3>管理 IP 白名单</h3>
      <span class="tag ${enabled?'on':''}">${enabled?'已启用 · '+entries.length+' 条':'未启用'}</span>
    </div>
    <div class="stack">
      <div class="between">
        <span class="ops-long">当前 IP　<code>${esc(ip || '无法确认')}</code></span>
        <small>${esc(source)}</small>
      </div>
      <p class="muted">启用后，仅允许名单内的地址打开管理页、使用管理接口、MCP 和终端。Agent、订阅和公开状态页不受影响。</p>
    </div>
    ${enabled?`<details><summary>查看已生效的地址</summary><pre class="ops-long">${esc(entries.join('\n'))}</pre></details>`:''}
    ${!ip || !secure?`<p class="dx-note">${!ip?'请改用直连、面板已验证的 Cloudflare 回源或 Tunnel。不能把共享代理的地址用作访客 IP。':'需要通过 HTTPS 或本机回环地址打开面板后才能修改。'}</p>`:
      `<details data-edit>
        <summary>${enabled?'编辑或关闭白名单':'设置白名单'}</summary>
        <form class="stack" autocomplete="off">
          <label><input type="checkbox" name="enabled" ${enabled?'checked':''}>启用管理 IP 白名单</label>
          <label>允许的 IPv4、IPv6 或 CIDR 网段
            <textarea name="entries" class="mono" spellcheck="false" autocapitalize="none" rows="4" maxlength="4096"
              placeholder="192.0.2.10&#10;2001:db8:1::/64">${esc(entries.join('\n'))}</textarea>
          </label>
          <div class="between"><small>每行一条，最多 64 条。启用时必须包含当前 IP。</small>
            <button type="button" data-add>加入当前 IP</button></div>
          <p class="dx-note" data-warning></p>
          <div class="${totp?'grid2':'stack'}">
            <label>当前管理员密码<input name="password" type="password" autocomplete="current-password" required></label>
            ${totp?'<label>两步验证码<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></label>':''}
          </div>
          <label><input type="checkbox" name="ack" required><span data-ack></span></label>
          <p class="error" role="alert" hidden></p>
          <div class="between"><button type="button" data-cancel>取消</button>
            <button type="submit" class="pri">保存白名单</button></div>
        </form>
      </details>`}
    <details>
      <summary>更换网络后无法访问？</summary>
      <p class="muted">在主控机用数据库所属账号执行。此命令立即关闭并清空白名单，不会关闭密码和两步验证。</p>
      <pre class="ops-long">sudo -u mmpanel /usr/local/bin/mmpanel --disable-allowlist</pre>
      <small>标准安装示例。若入口程序仍是旧版，请按 docs/allowlist.md 使用当前主控程序。自定义数据目录请追加 --data 参数。</small>
    </details>
  </div>`
}

export async function renderAllowlist(root,onChanged) {
  root.innerHTML='<p class="muted">正在读取管理 IP 白名单…</p>'
  function render(data) {
    if (!root.isConnected) return
    root.innerHTML=allowlistPanel(data)
    const form=root.querySelector('form')
    if (!form) return
    const fields=form.elements, error=form.querySelector('[role="alert"]')
    const enabled=fields.namedItem('enabled'), list=fields.namedItem('entries')
    const ack=fields.namedItem('ack'), button=form.querySelector('[type="submit"]')
    const password=fields.namedItem('password'), code=fields.namedItem('code')
    function clearSecrets() {
      password.value=''
      if (code) code.value=''
      ack.checked=false
    }
    root.querySelector('[data-edit]').ontoggle=e=>{
      if (!e.currentTarget.open) clearSecrets()
    }
    function syncWarning() {
      ack.checked=false
      form.querySelector('[data-warning]').textContent=enabled.checked?
        '保存后立即生效。请保留独立的 SSH 或主机控制台入口。网络出口变化时，新地址可能无法访问面板。':
        '关闭时保留已填写的地址。任何能连接面板的网络都可访问登录页，登录仍需验证。'
      form.querySelector('[data-ack]').textContent=enabled.checked?
        '我已核对允许的地址，并保留主控机的备用登录方式':'我确认不限制管理访问来源'
      button.textContent=enabled.checked?'保存并启用':data.enabled?'关闭白名单':'仅保存地址'
      button.className=!enabled.checked && data.enabled?'del':'pri'
    }
    syncWarning()
    function addCurrent() {
      const values=new Set(parseAllowlistEntries(list.value))
      values.add(data.current_ip)
      list.value=[...values].join('\n')
      ack.checked=false
    }
    form.querySelector('[data-add]').onclick=addCurrent
    enabled.onchange=()=>{
      if (enabled.checked && !list.value.trim()) addCurrent()
      syncWarning()
    }
    list.oninput=()=>{ack.checked=false}
    form.querySelector('[data-cancel]').onclick=()=>render(data)
    form.onsubmit=async event=>{
      event.preventDefault()
      if (button.disabled || !form.reportValidity()) return
      error.hidden=true
      const entries=parseAllowlistEntries(list.value)
      if (entries.length>64 || (enabled.checked && !entries.length)) {
        clearSecrets()
        error.textContent='请检查白名单地址数量，启用时必须包含当前 IP，最多 64 条'
        error.hidden=false
        return
      }
      const body={enabled:enabled.checked,entries,revision:data.revision,password:password.value,code:code?.value||''}
      clearSecrets()
      const controls=form.querySelectorAll('input,button,textarea')
      controls.forEach(el=>el.disabled=true)
      button.textContent='正在验证…'
      let saved
      try {
        const request=api(path,{method:'PUT',body})
        body.password=body.code=''
        saved=await request
      } catch (e) {
        error.textContent=e.message
        error.hidden=false
        controls.forEach(el=>el.disabled=false)
        syncWarning()
        return
      }
      if (!form.isConnected) return
      render(saved)
      toast(saved.enabled?'白名单已生效':data.enabled?'白名单已关闭':'地址已保存，白名单未开启')
      onChanged?.()
    }
  }
  try {render(await api(path))}
  catch(e) {
    if (!root.isConnected) return
    root.innerHTML=`<div class="between"><p class="error">${esc(e.message)}</p><button>重新读取白名单</button></div>`
    root.querySelector('button').onclick=()=>renderAllowlist(root,onChanged)
  }
}
