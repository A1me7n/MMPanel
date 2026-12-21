import {api,esc,modal,toast} from './ui.js'

const when=t=>new Date(t*1000).toLocaleString('zh-CN',{hour12:false})
const deviceName=(id,devices)=>id?devices.find(d=>d.id===id)?.name||'设备 #'+id:'主链接'

export function deliveryPanel(data,tab) {
  const {devices,rows,servers,secure}=data
  if(tab==='settings')return `<form class="stack" data-access>
    <label><input name="paused" type="checkbox" ${data.paused?'checked':''}>暂停主链接和所有设备链接下载</label>
    <p class="muted">暂停后已下载的线路仍可能可用。若要停止某台设备使用自建节点，请撤销设备后复核部署。</p>
    <label><input type="checkbox" name="alerts" ${data.alerts?'checked':''}>异常访问提醒</label>
    <p class="muted">同一链接一小时内从至少三个不同网段成功拉取时写入审计并通知，每天最多一次。移动网络切换也可能触发。</p>
    <label>客户端选路<select name="strategy">
      ${[['','保留默认配置'],['auto','自动选择低延迟线路'],['fallback','按顺序故障切换']].map(([value,text])=>`<option value="${value}" ${data.strategy===value?'selected':''}>${text}</option>`).join('')}
    </select></label>
    <small>Clash 使用内置策略组，模板需包含策略组占位符。sing-box 在自动与故障切换模式均使用 URLTest。客户端定期测试，V2Ray 链接不变。</small>
    <button class="pri" ${secure?'':'disabled'}>复核设置</button>
  </form>`
  if(tab==='devices')return `<div class="stack">
    <p>可分配 ${data.eligible} 条自建线路。每台设备有独立凭据，创建及撤销后需到相关 VPS 复核部署。</p>
    <small>支持 VLESS、VMess、Trojan、Hysteria2、AnyTLS、TUIC。设备链接只下发已确认的独立凭据，不包含外部节点、主链接凭据或未部署草稿。</small>
    ${servers.length?`<section class="sd-status">${servers.map(s=>`<div class="between"><div><strong>${esc(s.name)}</strong><p>已部署 ${s.ready} · 待授权 ${s.pending} · 待移除 ${s.remove}</p></div>
      <a href="#/inbounds/${s.id}">${s.pending||s.remove?'复核部署':'查看节点'}</a></div>`).join('')}</section>`:''}
    ${data.eligible?`<form data-new-device class="row"><input aria-label="设备名称" placeholder="例如 我的手机" name="name" maxlength="40" required><button class="pri" ${secure?'':'disabled'}>添加设备</button></form>`:''}
    ${devices.map(d=>`<article class="sd-device"><div class="between"><strong>${esc(d.name)}</strong><small>${d.revoked?'已撤销 · '+when(d.revoked):'添加于 '+when(d.created)}</small></div>
      ${d.revoked?'':`<div class="row"><button data-copy="${d.id}" ${secure?'':'disabled'}>复制链接</button><button data-qr="${d.id}" ${secure?'':'disabled'}>二维码</button><button data-remove="${d.id}" class="del" ${secure?'':'disabled'}>撤销</button></div>`}</article>`).join('')||'<p class="muted">还没有独立设备。请为每台设备使用不同的名称。</p>'}
  </div>`
  const main=rows.find(row=>!row.device_id)
  return `<div class="stack">
    <p class="muted">最近 100 次成功下发。设备类型由客户端上报，网络地址只保留网段。收到请求无法证明设备已经应用配置或成功联网。</p>
    ${main&&data.current?`<strong>${data.current===main.version?'主链接最近下发的配置与当前一致':'当前配置已变化，请在客户端刷新主链接'}</strong>`:''}
    ${rows.map(r=>`<article class="sd-device"><div class="between"><b>${esc(deviceName(r.device_id,devices))} · ${esc(r.client)}</b><small>${when(r.at)}</small></div>
     <div class="row"><span class="tag on">${esc(r.format)}</span>${r.nodes} 条线路 <code>${esc(r.version)}</code></div>
     <small>${esc(r.network||'未知网络')}${r.alerted?' · 已触发提醒':''}</small></article>`).join('')||'<p>暂无记录。复制、预览和生成二维码不会计入下发次数。</p>'}
  </div>`
}

export async function openDelivery(item,ctx,share) {
  const path='/api/subscriptions/'+item.id+'/activity'
  const box=modal(item.name+' · 设备与记录',`<div class="stack sd-panel"><div class="row">
    <button data-section="devices">独立设备</button><button data-section="history">下发记录</button><button data-section="settings">访问与选路</button>
  </div><div data-body>正在读取…</div></div>`)
  const panel=box.querySelector('[data-body]')
  const showError=e=>{if(panel.isConnected)box.querySelector('[role=alert]').textContent=e.message}
  let data
  const display=tab=>{
    if(!panel.isConnected||!box.open)return
    box.querySelector('[role=alert]').textContent=''
    for(const b of box.querySelectorAll('[data-section]')){
      b.classList.toggle('pri',b.dataset.section===tab)
      b.onclick=()=>display(b.dataset.section)
    }
    panel.innerHTML=(data.secure?'':'<p class="warn">请通过 HTTPS 或本机回环地址管理设备。</p>')+deliveryPanel(data,tab)
    const add=panel.querySelector('[data-new-device]')
    if(add)add.onsubmit=e=>{
      e.preventDefault()
      const name=add.elements.name.value.trim()
      if(name)confirmChange({action:'add',name},'添加设备「'+name+'」后，复核部署才能使用。')
    }
    const access=panel.querySelector('[data-access]')
    if(access)access.onsubmit=e=>{
      e.preventDefault()
      const {paused,alerts,strategy}=access.elements
      confirmChange({action:'settings',paused:paused.checked,alerts:alerts.checked,strategy:strategy.value},
       [paused.checked?'暂停全部链接下载':'允许链接下载',alerts.checked?'开启提醒':'关闭提醒',strategy.selectedOptions[0].text].join(' · '))
    }
    for(const b of panel.querySelectorAll('[data-copy],[data-qr]'))b.onclick=()=>share(Number(b.dataset.copy||b.dataset.qr),!!b.dataset.qr)
    for(const b of panel.querySelectorAll('[data-remove]'))b.onclick=()=>confirmChange({action:'revoke',device:Number(b.dataset.remove)},
      '立即撤销「'+deviceName(Number(b.dataset.remove),data.devices)+'」的链接。必须重新部署相关 VPS 才能让已下载的设备凭据失效。')
    function confirmChange(change,summary){
      panel.innerHTML=`<form data-verify class="stack"><p>${esc(summary)}</p>
        <label>当前管理员密码<input type="password" name="password" autocomplete="current-password" required></label>
        ${data.totp?'<label>两步验证码<input name="code" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" required></label>':''}
        <div class="row end"><button type="button">取消</button><button type="submit" class="pri">确认保存</button></div></form>`
      const form=panel.querySelector('form')
      form.querySelector('[type=button]').onclick=()=>display(tab)
      form.onsubmit=async e=>{
        e.preventDefault()
        if(form.querySelector('[type=submit]').disabled)return
        const body={...change,...Object.fromEntries(new FormData(form)),confirm:true}
        form.reset()
        for(const b of box.querySelectorAll('button:not([aria-label])'))b.disabled=true
        try{
          await api(path,{method:'POST',body})
          if(change.action==='settings'){
            toast('已保存访问与选路设置')
            if(panel.isConnected&&box.open){box.close();await ctx.refresh()}
          }else{
            toast(change.action==='revoke'?'链接已失效，请复核部署':'设备已添加，请复核部署')
            data=await api(path)
            display('devices')
          }
        }catch(err){showError(err)}
        finally{
          if(panel.isConnected){
            for(const b of box.querySelectorAll('[data-section],[data-verify] button'))b.disabled=false
          }
        }
      }
    }
  }
  try{data=await api(path);display('devices')}catch(e){panel.textContent='';showError(e)}
}
