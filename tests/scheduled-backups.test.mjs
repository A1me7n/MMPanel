import assert from 'node:assert/strict'
import test from 'node:test'
import {recoveryCard} from '../internal/web/assets/recovery.js'
import {scheduledSummary, scheduleFields} from '../internal/web/assets/scheduled-backups.js'

const plan={enabled:true,daily:'03:45',keep:30,r2:true,bucket:'b-01',zone:'eu',
  account:'hidden-account',accesskey:'hidden-access',secretkey:'hidden-secret',passphrase:'hidden-password'}

test('scheduled backups are opt-in and never fill credentials from settings',()=>{
  assert.match(recoveryCard(),/data-scheduled/)
  const off=scheduledSummary({enabled:false})
  assert.match(off,/设置自动备份/)
  assert.doesNotMatch(off,/立即运行/)
  const fields=scheduleFields(plan)
  assert.match(fields,/name="keep"[^>]*min="1" max="30"/)
  assert.match(fields,/value="eu" selected/)
  assert.match(fields,/name="r2"[^>]*checked/)
  assert.match(fields,/主控并在本机加密保存/)
  assert.doesNotMatch(fields+scheduledSummary(plan),/hidden-(account|access|secret|password)/)
})

test('history offers downloads only for verified local copies and escapes content',()=>{
  const data={...plan,step:'正在上传',history:[
    {name:'one.mmpbak',started:1,local:true,r2:false,sha256:'ok',error:'<script>fail</script>'},
    {name:'two.mmpbak',started:2,local:false,r2:true,sha256:'ok'},
  ]}
  const html=scheduledSummary(data)
  assert.match(html,/data-fetch-backup="one.mmpbak"/)
  assert.doesNotMatch(html,/data-fetch-backup="two.mmpbak"/)
  assert.match(html,/data-schedule-run disabled/)
  assert.match(html,/正在上传/)
  assert.match(html,/&lt;script&gt;/)
  assert.doesNotMatch(html,/<script>/)
  assert.match(html,/03:45/)
  assert.match(html,/每处保留 30 份/)
})
