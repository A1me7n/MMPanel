import {test} from 'node:test'
import assert from 'node:assert/strict'
import {check} from '../scripts/availability-worker.mjs'

test('external check requires the origin nonce, alerts once and sends recovery',async()=>{
  let state
  const env={PANEL_ORIGIN:'https://panel.example.com',WEBHOOK_URL:'https://notify.example.com/private',
    STATE:{get:async()=>state,put:async(_,s)=>{state=JSON.parse(s)}}}
  const notifications=[]
  let outcome='offline'
  const stub=async(url,req)=>{
    assert.equal(req.redirect,'manual')
    if(url.host==='notify.example.com'){
      notifications.push(JSON.parse(req.body).text)
      return new Response('ok')
    }
    assert.equal(url.href,'https://panel.example.com/api/health')
    if(outcome==='offline')throw Error('mock')
    return new Response(null,{status:204,headers:{'X-MMPanel-Check':outcome==='ok'?req.headers['X-MMPanel-Check']:'cached'}})
  }
  await check(env,stub)
  assert.equal(notifications.length,0)
  outcome='cached'
  await check(env,stub)
  await check(env,stub)
  assert.equal(notifications.length,1)
  outcome='ok'
  await check(env,stub)
  await check(env,stub)
  assert.equal(notifications.length,2)
  assert.match(notifications[1],/恢复/)
  await assert.rejects(check({...env,PANEL_ORIGIN:'http://example.com'},stub))
})
