import {api, esc, formDialog, modal, toast, copyText, icon} from './ui.js'
import {reviewDeployment} from './nodes.js'
import {diagnose} from './diagnostics.js'
import {manageVPS} from './vps.js'
import {upgradeAgent} from './agent-ops.js'
import {fleetFields, readFleetFields, bindFleetFields} from './fleet-fields.js'

const endpoint = id => '/api/servers/'+id
const post = {method:'POST'}
const dateField = value => {
  if (!value) return ''
  const d = new Date(value*1000)
  return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,10)
}
export function editServer(s,groups,refresh,openMap=false) {
  let id = s.id
  const box=formDialog(id ? '编辑服务器' : '添加服务器', `
    <div class="grid2">
      <label>名称<input name="name" required maxlength="80" placeholder="例如 Tokyo-01" value="${esc(s.name)}"></label>
      <label>公网 IP 或域名<input name="address" maxlength="255" placeholder="仅监控时可留空" value="${esc(s.address)}"></label>
      <label>分组<input name="group" list="known-groups" maxlength="40" placeholder="可选已有分组或新建" value="${esc(s.group)}"></label>
      <datalist id="known-groups">${groups.map(g=>`<option value="${esc(g)}"></option>`).join('')}</datalist>
      <label>到期日<input type="date" name="expires" value="${dateField(s.expires_at)}"></label>
    </div>
    <small>到期前 7、3、1 天通过已配置的通知渠道提醒。到期日按浏览器当地时间当天结束计算。</small>
    ${fleetFields(s.fleet,openMap)}
    <label>备注<textarea name="note" rows="2" maxlength="500" placeholder="例如供应商、机房或续费周期">${esc(s.note)}</textarea></label>`,
    async ({name,address,group,note,expires,...fields}) => {
      if (!name.trim()) throw Error('请输入服务器名称')
      const fleet=readFleetFields(fields)
      const body = {name:name.trim(), address:address.trim()}
      if (id) await api(endpoint(id),{method:'PUT',body})
      else id = (await api('/api/servers',{method:'POST',body})).data.id
      await api(endpoint(id)+'/meta',{method:'PUT',body:{
        group,note,fleet,expires_at:expires ? new Date(expires+'T23:59:59').getTime()/1000 : 0,
      }})
      await refresh()
      if (!s.id) await install({id, name})
      else toast('服务器已更新')
    }, id ? '保存' : '添加并获取安装命令')
  bindFleetFields(box)
}

async function install(s) {
  const info = await api(endpoint(s.id)+'/install')
  const box = modal(s.name+' · 接入 Agent', `<div class="stack">
    <label>接入方式<select><option value="monitor_command">仅监控 · 不管理节点配置</option><option value="command">完整管理 · 监控与配置下发</option></select></label>
    <p class="muted" data-description></p>
    <div data-components-option hidden>
      <label><input type="checkbox" data-allow-components>允许安装和更新组件（Alpine）</label>
      <p class="muted">勾选后命令仅适用于 Alpine（OpenRC）。本机授权后，还需在「管理 Agent 权限」开启「组件变更」。安装、更新或回退 Xray 和 sing-box 均需管理员确认。未勾选时，新装默认关闭，重装保留本机设置。</p>
    </div>
    <p class="muted">主控和节点需同为 Linux，且 CPU 架构一致（amd64 或 arm64）。可直接在 Alpine 的 root 终端执行。</p>
    <p class="muted">请确认节点能通过 HTTPS 访问主控。命令含专属令牌，请勿分享。切换模式前请先停用原服务，同一令牌只能连接一个 Agent。</p>
    <div class="between"><button class="del" data-rotate>轮换令牌</button><button class="pri" data-copy>复制命令</button></div>
    <details><summary>查看完整安装命令（含令牌）</summary><pre class="ops-long" tabindex="0"></pre></details>
  </div>`)
  const select = box.querySelector('select')
  const option = box.querySelector('[data-components-option]')
  const components = box.querySelector('[data-allow-components]')
  const command = box.querySelector('pre')
  const copy = box.querySelector('[data-copy]')
  function update() {
    const managed = select.value === 'command'
    option.hidden = !managed || !info.alpine_components_command
    if (option.hidden) components.checked = false
    command.textContent = components.checked ? info.alpine_components_command : info[select.value]
    copy.textContent = '复制命令'
    const description = box.querySelector('[data-description]')
    description.textContent = managed
      ? '将以 root 运行 mmpanel-agent，请先备份原配置。Alpine 安装命令不会安装代理内核，也不改防火墙和 IP 转发。'
      : '以低权限服务 mmpanel-monitor 采集系统指标，不安装代理内核。'
    if (managed && !components.checked) description.textContent += 'systemd 下会尝试安装 Xray、sing-box、WireGuard 工具并开启 IP 转发。'
  }
  select.onchange = update
  components.onchange = update
  update()
  copy.onclick = async () => {
    const text = command.textContent
    await copyText(text)
    if (command.textContent === text) copy.textContent = '已复制'
  }
  box.querySelector('[data-rotate]').onclick = async () => {
    if (!confirm('旧令牌将立即失效，节点需要更新令牌后重新接入。确认轮换？')) return
    await api(endpoint(s.id)+'/token',post)
    await install(s)
  }
}

export async function serverAction(action,s,groups,refresh) {
  if (action === 'edit') return editServer(s,groups,refresh)
  if (action === 'install') return install(s)
  const path = endpoint(s.id)
  if (action === 'delete') {
    if (!confirm(`删除「${s.name}」及其节点、部署和监控记录？已下发的配置仍可能在远端运行。此操作不可撤销。`)) return
    await api(path,{method:'DELETE'})
    toast('已删除服务器')
    if (location.hash.includes('/monitor/')) location.hash='#/monitor'
    else await refresh()
    return
  }
  if (action === 'diagnose') return diagnose(s.id)
  if (action === 'manage-vps') return manageVPS(s,'status',refresh)
  if (action === 'agent-upgrade') return upgradeAgent(s,refresh)
  if (action === 'deploy') return reviewDeployment(s,refresh)
  if (action !== 'traffic') return
  const d = await api(path+'/'+action,post)
  toast(d.message || '已拉取业务流量')
  await refresh()
}

export function upgradeButton(s) {
  if (!s.online || s.monitor_only || s.upgrade_disabled) return ''
  return `<button data-action="agent-upgrade" class="agent-shortcut">${icon('updates')} 升级 Agent</button>`
}

export function actions(s,full = false) {
  const button = (op,label,cls='') => `<button data-action="${op}" class="${cls}">${label}</button>`
  return `<div class="row actions" data-server="${s.id}">
    ${button('edit','编辑')}${button('install','安装')}
    ${full ? upgradeButton(s) : ''}
    ${!s.monitor_only ? button('manage-vps','VPS 管理') : ''}
    ${full && !s.monitor_only ? button('diagnose','一键体检') : ''}
    ${full && s.online && !s.monitor_only ? button('traffic','拉取流量') : ''}
    ${!s.monitor_only ? button('deploy','复核部署') : ''}
    ${button('delete','删除','del')}
  </div>`
}
