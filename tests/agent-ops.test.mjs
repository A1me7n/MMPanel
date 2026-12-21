import assert from 'node:assert/strict'
import test from 'node:test'
import { qualityRow, agentRow, hostFingerprint } from '../internal/web/assets/agent-ops.js'
import { upgradeButton, actions } from '../internal/web/assets/servers.js'

test('server shortcuts and operations expose only one valid action and report background progress',()=>{
  const online={id:4,name:'Edge',online:true,bootstrap:true,version:'0.18.1'}
  assert.match(upgradeButton(online),/升级 Agent/)
  assert.equal((actions(online,true).match(/升级 Agent/g)||[]).length,1)
  assert.equal(upgradeButton({...online,monitor_only:true}),'')
  assert.equal(upgradeButton({...online,online:false}),'')
  assert.match(agentRow(online),/SSH 首次升级/)
  assert.doesNotMatch(agentRow({...online,watch:true}),/data-check/)
  assert.doesNotMatch(agentRow({...online,online:false}),/data-check/)
  assert.match(agentRow({...online,bootstrap:false,upgrade:true}),/升级 Agent/)
  for (const state of ['connecting','uploading','downloading','restarting','rolling_back']) {
    const row = agentRow({...online,online:false,job:{version:'0.21.0',state,at:100}})
    assert.match(row,/查看进度/)
    assert.doesNotMatch(row,/SSH 首次升级/)
  }
  const failed=agentRow({...online,job:{version:'0.21.0',state:'rejected',reason:'<script>test</script>',at:100}})
  assert.match(failed,/&lt;script&gt;test/)
  assert.doesNotMatch(failed,/<script>/)
})

test('SSH fingerprint requires an explicit SHA256 digest or one Ed25519 fingerprint line',()=>{
  const digest='SHA256:'+'Ab+/'.repeat(10)+'AAA'
  assert.equal(hostFingerprint('  '+digest+'  '),digest)
  assert.equal(hostFingerprint('256 '+digest+' root@example.org (ED25519)\n'),digest)
  for (const x of ['',digest+'A',digest.slice(1),'256 '+digest+' (RSA)',digest+'\n'+digest,'ssh-ed25519 AAAA test']) {
    assert.equal(hostFingerprint(x),'')
  }
})

test('probe history averages successful HTTPS requests, counts failures and escapes labels', () => {
  const history = [
    {at:1,tcp_ms:4,total_ms:18,status:200},
    {at:2,tcp_ms:3,total_ms:12,status:302},
    {at:3,error:'timeout',total_ms:7000},
    {at:4,error:'offline'},
  ]
  const row = qualityRow({id:5, name:'<img src=x>', group:'<b>', online:true, panel:'new.example.com',
    quality:{panel:'old.example.com',history}})
  assert.match(row,/15 ms/)
  assert.match(row,/50\.0%/)
  assert.match(row,/失败 2 \/ 4/)
  assert.match(row,/探测已暂停/)
  assert.doesNotMatch(row,/<img|<b>|NaN/)
})

test('probe history has a real empty state and limits its inline plot to the last 48 samples', () => {
  const row = {id:1,quality:{panel:'example.com'}}
  const empty = qualityRow(row)
  assert.match(empty,/等待首次采样/)
  assert.doesNotMatch(empty,/NaN|0\.0%/)
  row.quality.history = Array.from({length:288},(_,at) => ({at,error:'offline'}))
  const full = qualityRow(row)
  assert.equal(full.match(/<rect /g).length,48)
  assert.match(full,/100\.0%/)
  assert.match(full,/288 \/ 288/)
})
