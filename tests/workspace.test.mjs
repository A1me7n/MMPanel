import test from 'node:test'
import assert from 'node:assert/strict'
import { attention } from '../internal/web/assets/workspace.js'
import { lineStats, lineRow, qualityTrend } from '../internal/web/assets/lines.js'
import { encodeFile, fileRows } from '../internal/web/assets/files.js'
import { deliveryPanel } from '../internal/web/assets/delivery.js'

test('workbench distinguishes pending deployments and unavailable tasks',()=>{
  const d={servers:[{id:2,name:'example',online:true}],certs:[],sources:[],deployments:[{server_id:2,status:'unverified',enabled_count:1}]}
  const tasks={failed:0,tasks:[]}
  assert.equal(attention(d,tasks,100)[0][0],'inbounds/2')
  d.deployments[0].enabled_count=0
  assert.equal(attention(d,tasks,100).length,0)
  assert.equal(attention(d,null,100)[0][0],'tasks')
  d.servers[0].expires_at=150
  assert.equal(attention(d,tasks,100)[0][0],'costs/2')
})

test('quality separates TCP from protocol success and omits unknown outcomes',()=>{
  const history=['pass','fail','tcp','unknown'].map((result,i)=>({result,at:100-i,latency:i?-1:20,tcp:i===2?4:-1}))
  assert.deepEqual(lineStats(history),{ok:1,fail:1,tcp:1,count:3,rate:'67%'})
  assert.equal(lineStats([history[3]]).rate,'—')
  assert.match(qualityTrend(history),/最高 20 ms/)
  assert.doesNotMatch(qualityTrend(history.slice(1)),/NaN|Infinity|HTTPS/)
  const html=lineRow({key:'e4',name:'<test>',role:'off',origin:'<script>',protocol:'vless',stamp:'stamp',history:history.slice(2)},false,false)
  assert.doesNotMatch(html,/<script>|<test>|协议通过/)
  assert.match(html,/TCP 可达/)
  assert.match(html,/type="checkbox"[^>]*disabled/)
})

test('agent file list is escaped and transfer size is bounded',()=>{
  const raw=new Uint8Array(1<<20).fill(255)
  assert.deepEqual(new Uint8Array(Buffer.from(encodeFile(raw),'base64')),raw)
  assert.throws(()=>encodeFile(new Uint8Array(raw.length+1)),/1 MiB/)
  const html=fileRows([{name:'<img onerror=bad>',mode:'0600',modified:1,size:raw.length+1}])
  assert.doesNotMatch(html,/<img/)
  assert.match(html,/data-tail="0"/)
  assert.match(html,/data-read="0" disabled/)
})

test('device, delivery and access panels avoid credentials and retain paused state',()=>{
  const data={secure:false,eligible:1,devices:[{id:1,name:'<tablet>',token:'secret',uuid:'secret'}],servers:[],paused:true,strategy:'fallback',rows:[{device_id:1,client:'<Mihomo>',nodes:1,at:123,version:'ver',format:'clash',network:'192.0.2.0/24'}]}
  const devices=deliveryPanel(data,'devices')
  assert.doesNotMatch(devices,/secret|<tablet>/)
  assert.match(devices,/data-remove="1"[^>]*disabled/)
  const history=deliveryPanel(data,'history')
  assert.doesNotMatch(history,/secret|<Mihomo>/)
  assert.match(history,/192\.0\.2\.0\/24/)
  const form=deliveryPanel(data,'settings')
  assert.match(form,/name="paused" type="checkbox" checked/)
  assert.match(form,/value="fallback" selected/)
})
