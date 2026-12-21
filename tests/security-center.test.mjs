import assert from 'node:assert/strict'
import test from 'node:test'
import {checkRows,checkSummary,sessionCards,auditRows} from '../internal/web/assets/security-center.js'
import {eventLabel,eventGroup,eventDetail} from '../internal/web/assets/security-events.js'

test('security checks link to real settings and show backup action',()=>{
  const checks=[
    {key:'access',title:'<IP>',detail:'source & address',state:'ok',link:'access'},
    {key:'totp',title:'TOTP',detail:'',state:'risk',link:'settings'},
    {key:'secrets',title:'备份',detail:'',state:'info',link:'settings'},
  ]
  const html=checkRows(checks)
  assert.deepEqual(checkSummary(checks),{ok:1,warn:0,info:1,risk:1})
  assert.match(html,/&lt;IP&gt;/)
  assert.match(html,/source &amp; address/)
  assert.match(html,/href="#\/security\/access"/)
  assert.match(html,/href="#\/settings"/)
  assert.match(html,/data-backup/)
})

test('only other devices can be revoked and only display ids reach the action',()=>{
  const rows=[
    {id:'mine',current:true,device:'Chrome',ip:'127.0.0.1',token:'hidden'},
    {id:'second',current:false,device:'<script>',ip:'::1'},
    {id:'third',current:false}
  ]
  const html=sessionCards(rows,true)
  assert.doesNotMatch(html,/mine|hidden|<script>|disabled/)
  assert.match(html,/当前设备/)
  assert.match(html,/旧版会话/)
  assert.match(html,/&lt;script&gt;/)
  assert.match(html,/data-revoke="second"/)
  assert.match(sessionCards(rows,false),/data-revoke="third" disabled/)
})

test('audit labels, scope and filtering escape submitted names and hide unknown details',()=>{
  const items=[
    {kind:'agent_token_rotated',detail:'VPS 27',ip:'192.0.2.20',username:'admin'},
    {kind:'deploy_failed',detail:'VPS 28',ip:'local',username:'<img>'},
    {kind:'login_fail',detail:'tests_totp',ip:'192.0.2.21',username:'<script>'}
  ]
  const op=auditRows(items,'operations','vps 28')
  assert.match(op,/节点部署未完成/)
  assert.match(op,/&lt;img&gt;/)
  assert.doesNotMatch(op,/VPS 27|<img>/)
  assert.equal(auditRows(items,'credentials','VPS 28'),'')
  assert.match(auditRows(items,'identity','192.0.2.21'),/两步验证码无效/)
  assert.equal(eventDetail({kind:'unknown',detail:'hidden'}),'')
  assert.equal(eventGroup('allowlist_disabled_local'),'settings')
  assert.equal(eventGroup('session_revoked'),'identity')
  assert.equal(eventGroup('terminal_opened'),'operations')
  assert.match(eventLabel({kind:'agent_permissions_changed'}),/Agent 权限/)
})
