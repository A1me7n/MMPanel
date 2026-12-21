import {Terminal} from './vendor/xterm-xterm-6.0.0/xterm.js'
import {FitAddon} from './vendor/xterm-addon-fit-0.11.0/addon-fit.js'
import {esc,icon} from './ui.js'

// Keep credentials in the initial frame only. Never place secrets in URLs,
// HTML, console output, browser storage or WebSocket subprotocol headers.
export function openTerminal(box,content,path,login,back,agentUser) {
  content.innerHTML=`<div class="between"><h3>${agentUser?`Agent 终端 · ${esc(agentUser)}`:'手动 SSH'}</h3>
    <span role="status" class="muted">正在建立安全连接…</span>
    <button type="button" data-disconnect class="del">断开并返回</button></div>
    <div class="vps-terminal"></div>
    <div class="between"><small>每台 VPS 限 1 个终端 · 最长 60 分钟</small>
      <div class="row"><button type="button" data-key="esc">Esc</button>
        <button type="button" data-key="tab">Tab</button>
        <button type="button" data-key="interrupt">Ctrl+C</button></div>
    </div>`
  box.scrollTop=0
  const target=content.querySelector('.vps-terminal')
  const status=content.querySelector('[role=status]')
  const button=content.querySelector('[data-disconnect]')
  const term=new Terminal({
    cursorBlink:true, scrollback:1500, fontSize:14, fontFamily:'"Cascadia Mono",Consolas,monospace',
    theme:{background:'#101b2a',foreground:'#e2eaf1',cursor:'#50d9b5',selectionBackground:'#336b78'},
    linkHandler:{activate:()=>{}}, logLevel:'off',
  })
  const fit=new FitAddon()
  term.loadAddon(fit)
  term.open(target)
  term.parser.registerOscHandler(52,()=>true)
  fit.fit()
  const url=new URL(path,location.origin)
  url.protocol=location.protocol==='https:'?'wss:':'ws:'
  const ws=new WebSocket(url)
  ws.binaryType='arraybuffer'
  let ready=false, disposed=false, pending=0
  const events=new AbortController()
  const options={signal:events.signal}
  const resize=new ResizeObserver(()=>{if(target.isConnected && !disposed) fit.fit()})
  resize.observe(target)
  const replaced=new MutationObserver(()=>{if(!target.isConnected) shutdown()})
  replaced.observe(box,{childList:true})
  replaced.observe(content,{childList:true})
  function shutdown() {
    if(disposed) return
    disposed=true
    ready=false
    login=null
    events.abort()
    replaced.disconnect()
    resize.disconnect()
    ws.close()
    term.dispose()
  }
  function leave() {
    shutdown()
    if(content.isConnected && box.open) back()
  }
  function ended(message) {
    if(disposed) return
    shutdown()
    target.replaceChildren()
    target.remove()
    content.querySelectorAll('[data-key]').forEach(b=>b.remove())
    status.textContent=message
    status.className='muted'
    button.className=''
    button.innerHTML=icon('back')+' 返回列表'
  }
  button.onclick=leave
  box.addEventListener('close',shutdown,options)
  box.addEventListener('cancel',e=>e.preventDefault(),options)
  document.addEventListener('signed-out',shutdown,options)
  window.addEventListener('pagehide',shutdown,options)
  window.addEventListener('hashchange',()=>box.close(),options)
  target.addEventListener('paste',e=>{
    const text=e.clipboardData?.getData('text') || ''
    if(text.length>16384 || (/[\r\n]/.test(text) && !confirm('粘贴内容包含换行，可能立即执行命令。确认粘贴？'))) {
      e.preventDefault()
      e.stopImmediatePropagation()
      if(text.length>16384) status.textContent='请分段粘贴，每次最多 16384 字符'
    }
  },{...options,capture:true})
  function send(bytes) {
    if(!ready || ws.readyState!==WebSocket.OPEN) return
    if(ws.bufferedAmount>262144) {
      ended('输入积压过多，已断开连接')
      return
    }
    for(let i=0;i<bytes.length;i+=16384) ws.send(bytes.subarray(i,i+16384))
  }
  const encode=new TextEncoder()
  term.onData(data=>send(encode.encode(data)))
  term.onBinary(data=>send(Uint8Array.from(data,c=>c.charCodeAt(0))))
  term.onResize(({cols,rows})=>{
    if(ready && ws.readyState===WebSocket.OPEN) ws.send(JSON.stringify({cols,rows}))
  })
  const shortcuts={esc:'\x1b',tab:'\t',interrupt:'\x03'}
  for(const key of content.querySelectorAll('[data-key]')) key.onclick=()=>{
    send(encode.encode(shortcuts[key.dataset.key]))
    term.focus()
  }
  ws.onopen=()=>{
    if(disposed || !box.open || !target.isConnected) return shutdown()
    const auth=agentUser?{ticket:login.ticket}:login
    ws.send(JSON.stringify({...auth,cols:term.cols,rows:term.rows}))
    login=null
    status.textContent=agentUser?'正在通过 Agent 打开终端…':'正在核对主机指纹并登录…'
  }
  ws.onmessage=({data})=>{
    if(disposed) return
    if(data instanceof ArrayBuffer) {
      pending+=data.byteLength
      if(pending>4*1024*1024) return ended('终端输出过快，已断开连接')
      term.write(new Uint8Array(data),()=>{pending-=data.byteLength})
      return
    }
    let msg
    try { msg=JSON.parse(data) } catch { return ended('终端连接异常') }
    if(msg?.closed) return ended(msg.closed)
    if(msg?.ready!==true) return ended('终端连接异常')
    ready=true
    status.textContent='已连接'
    status.className='vps-ok'
    ws.send(JSON.stringify({cols:term.cols,rows:term.rows}))
    term.focus()
  }
  ws.onclose=()=>ended(ready?'连接已中断':'无法打开终端，请检查 WebSocket 转发、会话上限或重新授权')
}
