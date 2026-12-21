// Optional Cloudflare Worker for detecting outages when the controller cannot send alerts.
// Configure a Cron Trigger and a STATE KV namespace. No HTTP route or panel token is needed.
function https(value,originOnly=false){
  const u=new URL(value)
  if(u.protocol!=='https:'||u.username||u.password||u.hash||u.port||
    (originOnly&&(u.pathname!=='/'||u.search)))throw Error('Invalid HTTPS configuration')
  return u
}

export async function check(env,request=fetch){
  const panel=https(env.PANEL_ORIGIN,true)
  const webhook=https(env.WEBHOOK_URL)
  const key='panel:'+panel.host
  const previous=await env.STATE.get(key,'json')||{failures:0,down:false}
  const nonce=crypto.randomUUID().replaceAll('-','').slice(0,16)
  let healthy=false
  try{
    const res=await request(new URL('/api/health',panel),{
      redirect:'manual',signal:AbortSignal.timeout(8000),
      headers:{'X-MMPanel-Check':nonce,'Cache-Control':'no-cache'}
    })
    healthy=res.status===204&&res.headers.get('X-MMPanel-Check')===nonce
    await res.body?.cancel()
  }catch{ /* Treat an unreachable origin like an invalid response. */ }
  const failures=healthy?0:Math.min(2,previous.failures+1)
  const down=failures>=2
  if(down!==previous.down){
    const text=down?'MMPanel 入口连续两次无有效响应':'MMPanel 入口已恢复'
    try{
      const res=await request(webhook,{method:'POST',redirect:'manual',signal:AbortSignal.timeout(8000),
        headers:{'Content-Type':'application/json'},body:JSON.stringify({text})})
      await res.body?.cancel()
      if(!res.ok)throw Error()
    }catch{throw Error('Notification delivery failed')}
  }
  if(down!==previous.down||failures!==previous.failures){
    await env.STATE.put(key,JSON.stringify({down,failures}))
  }
}

export default {
  async scheduled(_event,env){await check(env)}
}
