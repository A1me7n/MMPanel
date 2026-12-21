import assert from 'node:assert/strict'
import test from 'node:test'
import {taskRows,alertRows,filterAlerts} from '../internal/web/assets/tasks.js'

const records=[
  {id:'one',at:100,channel:'webhook',state:'failed',attempts:2,retryable:true,title:'自动备份',detail:'HTTP 503'},
  {id:'two',at:200,channel:'telegram',state:'sent',attempts:1,retryable:false,title:'自动备份',detail:'渠道已确认接收'},
  {id:'three',at:300,channel:'webhook',state:'failed',attempts:3,retryable:false,title:'证书提醒',detail:'目标已更改'},
]

test('task alerts combine delivery state, channel and free text filters',()=>{
  assert.deepEqual(filterAlerts(records,{state:'failed',channel:'webhook',query:'HTTP 503'}),[records[0]])
  assert.deepEqual(filterAlerts(records,{state:'sent',query:'备份'}),[records[1]])
  assert.deepEqual(filterAlerts(records,{query:'tELeGram'}),[records[1]])
  assert.equal(filterAlerts(records,{state:'failed',channel:'telegram'}).length,0)
})

test('only failed, retryable notifications have an action on secure sessions',()=>{
  assert.doesNotMatch(alertRows(records,false),/data-retry-alert/)
  const html=alertRows(records,true)
  assert.match(html,/data-retry-alert="one"/)
  assert.doesNotMatch(html,/data-retry-alert="(two|three)"/)
  assert.match(alertRows([],true),/没有符合条件/)
})

test('task rows link to existing controls without embedding private message fields',()=>{
  const html=taskRows([{title:'线路测试',summary:'<unsafe>',route:'agentops',state:'running',next_at:123}])
  assert.match(html,/href="#\/agentops"/)
  assert.match(html,/运行中/)
  assert.match(html,/&lt;unsafe&gt;/)
  assert.doesNotMatch(alertRows([{...records[0],text:'private body',target:'private url'}],true),/private/)
})
