import { $, api, esc, toast, copyText, icon, formDialog } from './ui.js'
import { mountFleet } from './fleet.js'
import { renderOperations } from './operations.js'
import { renderResources } from './resources.js'
import { renderNodes } from './nodes.js'
import { renderSubscriptions } from './subscriptions.js'
import { renderMaintenance } from './maintenance.js'
import { renderDomains } from './domains.js'
import { renderUpdates } from './updates.js'
import { renderWatches } from './watches.js'
import { renderAgentOps } from './agent-ops.js'
import { renderSecurity } from './security-center.js'
import { renderWorkspace } from './workspace.js'
import { renderTasks } from './tasks.js'
import { renderQuality } from './lines.js'
import { renderCosts } from './costs.js'
import { renderComponents } from './components.js'
import { renderFiles } from './files.js'
import { bindDiagnostics } from './diagnostics.js'

bindDiagnostics(document)

const groups = [
  ['概览', {home:'工作台', tasks:'任务中心', maintenance:'运维中心'}],
  ['节点与订阅', {inbounds:'节点管理', quality:'线路质量', subs:'我的订阅', templates:'订阅模板', traffic:'流量统计'}],
  ['VPS 管理', {monitor:'VPS 总览', servers:'服务器管理', agentops:'节点运维', components:'组件管理', files:'文件管理', costs:'资产与续费'}],
  ['网络与监控', {watches:'服务监控', domains:'域名管理', certs:'证书管理'}],
  ['系统', {security:'安全中心', logs:'日志与安全', settings:'系统设置',updates:'在线更新', users:'用户管理'}],
]
const names = Object.assign({}, ...groups.map(([,items]) => items))
const ctx = { api, esc, toast, copyText, icon, refresh: () => render() }
const session = { signedIn:false, watch:null, auto:localStorage.mmRefresh !== 'off' }

$('nav').innerHTML = groups.map(([label, entries]) => {
  const links = Object.entries(entries).map(([key,value]) =>
    `<a href="#/${key}" data-key="${key}">${icon(key)}${value}</a>`).join('')
  const key=Object.keys(entries)[0]
  return `<details data-group="${key}" ${localStorage['mmGroup-'+key]==='closed'?'':'open'}><summary>${label}</summary>${links}</details>`
}).join('')
const navSearch=$('#nav-search')
function filterNav(){
  const term=navSearch.value.trim().toLowerCase()
  const hints={settings:'备份 恢复 R2 通知',servers:'防火墙 终端 SSH',subs:'设备 外部订阅',domains:'Cloudflare Tunnel',agentops:'Agent 升级',tasks:'任务 告警'}
  let results=0
  for(const g of document.querySelectorAll('nav details')){
    let hits=0
    for(const a of g.querySelectorAll('a')){
      a.hidden=!(a.textContent+' '+g.querySelector('summary').textContent+' '+a.dataset.key+' '+(hints[a.dataset.key]||'')).toLowerCase().includes(term)
      if(!a.hidden)hits++
    }
    g.hidden=!hits
    results+=hits
    g.open=!!term||!!g.querySelector('.active')||localStorage['mmGroup-'+g.dataset.group]!=='closed'
  }
  $('#nav-empty').hidden=!!results
}
for(const g of document.querySelectorAll('nav details')){
  g.querySelector('summary').onclick=()=>{if(!navSearch.value)localStorage['mmGroup-'+g.dataset.group]=g.open?'closed':'open'}
}
navSearch.oninput=filterNav
navSearch.onkeydown=e=>{
  if(e.key==='Escape'){navSearch.value='';filterNav()}
  if(e.key==='Enter')$('nav a:not([hidden])')?.click()
}
document.addEventListener('keydown',e=>{
  if(session.signedIn&&!$('#modal').open&&(e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){
    e.preventDefault()
    if($('#menu').offsetWidth)$('#shell').classList.add('open')
    navSearch.select()
  }
})
$('#menu').innerHTML = icon('menu')
$('#menu').onclick = () => $('#shell').classList.toggle('open')
$('.shade').onclick = () => $('#shell').classList.remove('open')
$('.rail').onclick = e => { if (e.target.closest('a')) { $('.shade').onclick();navSearch.value='';filterNav() } }
$('#password').innerHTML = `<span class="avatar">A</span><span>管理员<small>修改密码</small></span>`
$('#password').onclick = () => formDialog('修改密码', `
  <label>当前密码<input type="password" name="old" autocomplete="current-password" required></label>
  <label>新密码<input type="password" name="new" autocomplete="new-password" minlength="6" required></label>`,
  async body => {
    await api('/api/password', {method:'POST',body})
    showLogin()
    toast('密码已修改，请重新登录')
  })
$('#logout').innerHTML = icon('logout')
$('#logout').onclick = async () => { await api('/api/logout',{method:'POST'}); showLogin() }
$('#reload').innerHTML = icon('refresh')
$('#reload').onclick = () => session.watch ? session.watch() : render()
function theme(t) {
  document.documentElement.dataset.theme = t
  $('#theme').innerHTML = icon(t === 'dark' ? 'sun' : 'moon')
}
theme(localStorage.mmTheme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'))
$('#theme').onclick = () => theme(localStorage.mmTheme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark')
function refreshButton() {
  $('#auto').innerHTML = `<i class="dot ${session.auto ? 'live' : ''}"></i>${session.auto ? '每 5 秒刷新' : '已暂停'}`
  $('#auto').setAttribute('aria-pressed', session.auto)
}
refreshButton()
$('#auto').onclick = () => {
  session.auto = !session.auto
  localStorage.mmRefresh = session.auto ? 'on' : 'off'
  refreshButton()
  if (session.auto) session.watch?.()
}

function showLogin() {
  session.signedIn = false
  session.watch = null
  $('#shell').hidden = true
  $('#modal').close()
  $('#content').replaceChildren()
  $('#login').hidden = false
  $('#login-form').reset()
  $('#verify').hidden = true
  $('#verify input').required = false
  $('#login-error').textContent = ''
  $('#login input').focus()
}
function enter() {
  session.signedIn = true
  $('#login').hidden = true
  $('#login-form').reset()
  $('#shell').hidden = false
  render()
}
$('#login-form').onsubmit = async e => {
  e.preventDefault()
  const btn = e.target.querySelector('button')
  btn.disabled = true
  try {
    const result = await api('/api/login',{ method:'POST',body:Object.fromEntries(new FormData(e.target)) })
    $('#login-error').textContent = ''
    if (result.need_2fa) {
      $('#verify').hidden = false
      $('#verify input').required = true
      $('#verify input').focus()
    } else enter()
  } catch (err) { $('#login-error').textContent = err.message }
  finally { btn.disabled = false }
}

async function render() {
  if (!session.signedIn) return
  const [route, id] = location.hash.slice(2).split('/')
  const view = Object.hasOwn(names, route) ? route : 'home'
  const fleet = view === 'monitor' || view === 'servers'
  session.watch = null
  $('#auto').hidden = !fleet
  $('#modal').close()
  document.title = names[view] + ' · MMPanel'
  if(navSearch.value){navSearch.value='';filterNav()}
  document.querySelectorAll('nav a').forEach(a => {
    a.classList.toggle('active', a.dataset.key === view)
    if (a.dataset.key === view) {
      a.setAttribute('aria-current','page')
      a.closest('details').open=true
      a.scrollIntoView({block:'nearest'})
    }
    else a.removeAttribute('aria-current')
  })
  const group = groups.find(([,entries]) => Object.hasOwn(entries,view))[0]
  $('#crumb').innerHTML = `<span>${group}</span> ${icon("next")} ${names[view]}`
  const page = document.createElement('div')
  $('#content').replaceChildren(page)
  window.scrollTo(0,0)
  if (fleet) {
    session.watch = mountFleet(page,view,Number(id))
    await session.watch()
    return
  }
  page.innerHTML = `<h1>${names[view]}</h1><div id="resource">正在读取…</div>`
  const host = page.querySelector('#resource')
  const needs = {
    home:['servers','deployments','certs','sources','subs'], files:['servers'], components:['servers'],
    agentops:['servers'], watches:['inbounds','subs'],
    inbounds:['servers','certs','inbounds','deployments','imports','sources'], users:['servers','inbounds','users'],
    subs:['servers','inbounds','subs','deployments','templates','imports','sources'],
    maintenance:['servers','certs','deployments','sources'],
    domains:['servers','certs','domains'],
    certs:['servers','certs','domains'], settings:['certs'],
  }
  const data = {...ctx,id:Number(id)||0}
  try {
    await Promise.all((needs[view] || []).map(async key => {
      const path = {servers:'monitor',subs:'subscriptions'}[key] || key
      const summary = key==='subs' || key==='inbounds' && view!=='inbounds'
      const response = await api('/api/'+path+(summary?'?summary=1':''))
      data[key] = response.data || []
      if (key==='subs'||key==='domains') data.baseURL = response.base_url
      if (key==='subs') data.legacyLinks = new Set(response.legacy_ids || [])
      if (key==='domains') {
        data.panelURL = response.panel_url
        data.subscriptionOnly = !!response.subscription_only
        data.listener = response.listener
      }
      if (key==='domains'||key==='certs') data.subCertName = response.subscription_tls_cert || ''
      if (key==='certs') data.tlsCertName = response.tls_cert_name || ''
    }))
    if (!page.isConnected) return
    const renderPage = {
      home:renderWorkspace, quality:renderQuality, costs:renderCosts, tasks:renderTasks, files:renderFiles, components:renderComponents,
      security:renderSecurity, watches:renderWatches, agentops:renderAgentOps, updates:renderUpdates, inbounds:renderNodes,
      subs:renderSubscriptions, maintenance:renderMaintenance, domains:renderDomains,
    }[view]
    if (renderPage) await renderPage(host,data)
    else if (['settings','certs','templates','logs'].includes(view)) await renderOperations(view,host,data)
    else await renderResources(view,host,data)
  } catch (err) {
    if (!page.isConnected) return
    host.innerHTML = `<div class="card empty"><h2>暂时无法加载</h2><p class="error">${esc(err.message)}</p><button>重新加载</button></div>`
    host.querySelector('button').onclick = render
  }
}

function tick() {
  if (session.auto && !document.hidden && !$('#modal').open) session.watch?.(false)
}
setInterval(tick,5000)
document.addEventListener('visibilitychange', tick)
document.addEventListener('signed-out', showLogin)
window.addEventListener('hashchange',render)
window.addEventListener('unhandledrejection', e => {
  e.preventDefault()
  const msg = e.reason?.message || '操作失败'
  if ($('#modal').open) $('#modal .error').textContent = msg
  else if (session.signedIn) toast(msg)
})
api('/api/me').then(enter, () => showLogin())
