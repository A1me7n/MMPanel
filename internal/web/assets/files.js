import { api, esc, icon, modal, toast } from './ui.js'
import { manageVPS } from './vps.js'
import { size } from './charts.js'

const limit=1<<20
const bytes=v=>Uint8Array.from(atob(v||''),c=>c.charCodeAt(0))
export function encodeFile(data){
  if(data.length>limit)throw Error('文件大小不能超过 1 MiB')
  let raw=''
  for(let i=0;i<data.length;i+=16384)raw+=String.fromCharCode(...data.subarray(i,i+16384))
  return btoa(raw)
}
const date=t=>new Date(t*1000).toLocaleString('zh-CN',{hour12:false})
const locationOf=(dir,name)=>dir?dir+'/'+name:name

export function fileRows(items){
  return items.map((f,i)=>`<div class="file-row">
    <div><b>${f.directory?icon('files'):icon('templates')} ${esc(f.name)}</b>
    <small>${f.directory?'文件夹':size(f.size)} · ${esc(f.mode)} · ${date(f.modified)}</small></div>
    <div class="row">${f.directory?`<button data-open="${i}">打开</button>`:`<button data-tail="${i}">看末尾</button>
      <button data-read="${i}" ${f.size>limit?'disabled':''}>查看 / 编辑</button>
      <button data-save="${i}" ${f.size>limit?'disabled':''}>下载</button>`}</div>
    </div>`).join('')||'<p class="muted">此目录为空，或没有符合权限要求的文件。</p>'
}

export async function renderFiles(host,{servers,id,refresh}){
  const s=id?servers.find(x=>x.id===id):servers.find(x=>x.online&&!x.monitor_only)||servers[0]
  if(!s){
    host.innerHTML='<article class="card stack"><p>请先选择已接入的服务器。</p><a href="#/servers">服务器管理</a><a href="#/monitor">VPS 总览</a></article>'
    return
  }
  const path='/api/servers/'+s.id+'/files'
  const state=await api(path)
  if(!host.isConnected)return
  const why=!state.secure?'请通过 HTTPS 或主控本机地址访问。':!state.allowed?'文件管理尚未授权，请在 Agent 权限中单独开启。':!state.online?'Agent 离线，请先检查连接。':!state.available?'需要通过 WSS 或本机回环接入支持文件管理的 Linux 完整版 Agent，并确保未在主机禁用文件管理。':''
  host.innerHTML=`<article class="card stack file-page">
    <div class="between"><select aria-label="选择 VPS">${servers.map(x=>`<option value="${x.id}" ${x.id===s.id?'selected':''}>${esc(x.name)} · ${x.online?'在线':'离线'}</option>`).join('')}</select>
      <div class="row"><a href="#/monitor/${s.id}">返回详情</a><button data-grant>${icon('certs')} Agent 权限</button></div></div>
    <h2>工作目录</h2><code>/var/lib/mmpanel/files</code>
    <small>仅允许处理此目录下的私有普通文件。单个文件最多 1 MiB，可查看大文件末尾 32 KiB。每次覆盖前保留上一版。</small>
    <div data-list class="stack">${why?`<p class="warn">${why}</p><a href="#/agentops">检查 Agent</a>`:'正在读取目录…'}</div></article>`
  host.querySelector('select').onchange=e=>location.hash='#/files/'+e.target.value
  host.querySelector('[data-grant]').onclick=()=>manageVPS(s,'permissions',refresh)
  if(why)return
  const post=async(file,auth={})=>(await api(path,{method:'POST',body:{file,policy:state.revision,...auth}})).data
  const list=host.querySelector('[data-list]')
  let seq=0
  function edit(dir,action,name='',f={}){
    const create=!name,upload=action==='upload',mkdir=action==='mkdir'
    const title=mkdir?'新建目录':upload?'上传文件':create?'新建文本':f.text?'编辑文本':'文件信息'
    const box=modal(title,`<form class="stack file-editor" autocomplete="off">
      <p>${esc(s.name)} · /${esc(locationOf(dir,name))}</p>
      ${create?'<label>名称<input name="filename" maxlength="140" required placeholder="只填写名称，不含路径或开头的点"></label>':''}
      ${upload?'<label>本地文件<input type="file" name="binary" required></label>':!mkdir&&(create||f.text)?'<label>内容 · UTF-8<textarea spellcheck="false" name="text" rows="11"></textarea></label>':''}
      ${!create&&!f.text?'<small>二进制文件只支持下载和恢复。</small>':''}
      ${!create&&!f.text&&!f.previous?'':`<label>管理员密码<input name="password" type="password" required autocomplete="current-password"></label>
      ${state.totp?'<label>动态码<input name="code" autocomplete="one-time-code" required pattern="[0-9]{6}" inputmode="numeric"></label>':''}
      <label><input type="checkbox" required>确认在这台服务器上操作${f.previous?'，恢复会替换当前文件，并将当前内容保留为上一版':''}</label>
      <div class="row end">${create||f.text?'<button value="save" class="pri">保存</button>':''}
        ${f.previous?'<button type="submit" value="restore">恢复上一版</button>':''}</div>`}
    </form>`)
    const form=box.querySelector('form'),fields=form.elements
    const before=new TextDecoder('utf-8',{ignoreBOM:true}).decode(bytes(f.data))
    if(fields.text)fields.text.value=before
    if(upload)fields.binary.onchange=()=>{fields.filename.value=fields.binary.files[0]?.name||''}
    form.onsubmit=async e=>{
      e.preventDefault()
      const key=e.submitter?.value
      if(!key||form.dataset.busy)return
      if(key==='restore'&&!window.confirm('确认用上一版替换当前文件？'))return
      const filename=name||fields.filename.value.trim()
      const password=fields.password.value,code=fields.code?.value||''
      fields.password.value=''
      if(fields.code)fields.code.value=''
      box.querySelector('.error').textContent=''
      form.dataset.busy='1'
      try{
        if(!filename||/^[.]|[/\\:]/.test(filename))throw Error('请填写有效名称')
        const q={action:mkdir?'mkdir':key,path:locationOf(dir,filename)}
        if(!mkdir)q.revision=f.revision||'new'
        if(q.action==='save'){
          if(upload&&fields.binary.files[0].size>limit)throw Error('文件过大')
          const text=fields.text?.value||''
          const content=before.includes('\r\n')?text.replace(/\n/g,'\r\n'):text
          q.data=encodeFile(upload?new Uint8Array(await fields.binary.files[0].arrayBuffer()):new TextEncoder().encode(content))
        }
        if(!form.isConnected||!box.open||!host.isConnected)return
        await post(q,{password,code,confirm:true})
        if(form.isConnected)box.close()
        if(host.isConnected){toast(key==='restore'?'已恢复上一版':'已保存');await load(dir)}
      }catch(err){if(form.isConnected)box.querySelector('.error').textContent=err.message}
      finally{delete form.dataset.busy}
    }
  }
  async function load(dir){
    const request=++seq
    const {items=[],truncated}=await post({action:'list',path:dir})
    if(!host.isConnected||seq!==request)return
    list.innerHTML=`<div class="between"><div class="row">${dir?'<button data-back>上一级</button>':''}<code>/${esc(dir)}</code></div>
      <div class="row"><button data-refresh>刷新</button><button data-create="mkdir">新建目录</button><button data-create="save">新建文本</button><button data-create="upload">上传</button></div></div>
      ${truncated?'<p class="warn">该目录只展示前 500 项，请在 VPS 上整理后再创建文件。</p>':''}
      <div>${fileRows(items)}</div>`
    if(truncated||items.length>=500)list.querySelectorAll('[data-create]').forEach(b=>b.disabled=true)
    list.onclick=async e=>{
      const btn=e.target.closest('button')
      if(!btn||btn.disabled)return
      const [key,v]=Object.entries(btn.dataset)[0]
      if(key==='back')return load(dir.split('/').slice(0,-1).join('/'))
      if(key==='refresh')return load(dir)
      if(key==='create')return edit(dir,v)
      const name=items[Number(v)].name,path=locationOf(dir,name)
      if(key==='open')return load(path)
      btn.disabled=true
      try{
        const f=await post({action:key==='tail'?'tail':'read',path})
        if(!btn.isConnected||request!==seq||document.querySelector('#modal').open)return
        if(key==='save'){
          const a=document.createElement('a')
          a.href=URL.createObjectURL(new Blob([bytes(f.data)],{type:'application/octet-stream'}))
          a.download=name
          a.click()
          setTimeout(()=>URL.revokeObjectURL(a.href),10000)
        }else if(key==='tail'){
          const box=modal(name+' · 文件末尾','<div class="stack"><pre class="file-tail"></pre><button data-more>刷新末尾</button></div>')
          const pre=box.querySelector('pre')
          const display=v=>pre.textContent=new TextDecoder().decode(bytes(v.data))
          display(f)
          box.querySelector('[data-more]').onclick=async()=>display(await post({action:'tail',path}))
        }else edit(dir,key,name,f)
      }finally{btn.disabled=false}
    }
  }
  await load('')
}
