import assert from 'node:assert/strict'
import test from 'node:test'
import {sourceHeading,sourceUsage,sourceRuleFields,sourceRuleValues,sourceRulePreview,sourceVersions} from '../internal/web/assets/sources.js'

test('usage preserves unknown counters, zero remaining and optional expiry',()=>{
  assert.match(sourceUsage({}),/上游未提供/)
  const usage={upload:0,download:1024,total:1024,used:1024,remaining:0,collected_at:1234,expire:3000}
  const html=sourceUsage({usage})
  assert.match(html,/剩余 0 B/)
  assert.match(html,/已用 1 KiB（100%）/)
  assert.match(html,/已到期/)
  assert.match(html,/采集于/)
  assert.match(html,/class="warn"/)
  const partial=sourceUsage({usage:{download:2048,total:0,collected_at:1234}})
  assert.match(partial,/下载 2 KiB/)
  assert.doesNotMatch(partial,/剩余|已用|NaN|已到期/)
})

test('source controls and previews never display provider credentials',()=>{
  const item={name:'<script>',enabled:true,count:1,url:'https://private-token',policy:{include:['<script>'],prefix:'" onfocus="alert(1)'},changes:{added:2,removed:1},history:[{}]}
  const heading=sourceHeading(item,true)
  for (const action of ['rules','history','refresh','create']) assert.match(heading,new RegExp('data-source-op="'+action+'"'))
  assert.match(heading,/新增 2 · 移除 1/)
  assert.match(heading,/发布规则生效中/)
  assert.match(sourceRuleFields(item),/&quot; onfocus=&quot;/)
  const counts={included:1}
  const preview=sourceRulePreview({nodes:[{name:'<img>',reason:'<script>',uri:'private-key'}],formats:{clash:counts,v2ray:counts,singbox:counts}})
  assert.match(preview,/Clash 1/)
  const history=sourceVersions([{at:1234,count:2,revision:'private-key',changes:{updated:1},details:[{before:'<img>',after:'<script>'},{before:'A',after:'A'}]}])
  assert.match(history,/连接更新 · A/)
  assert.match(history,/data-restore="0"/)
  for (const s of [heading,sourceRuleFields(item),history,preview]) {
    assert.doesNotMatch(s,/<script>|<img>|private-token|private-key|" onfocus="/)
    assert.match(s,/&lt;script&gt;/)
  }
  assert.match(sourceVersions([]),/暂无历史版本/)
})

test('source rules accept comma-separated lists and preserve replacement whitespace',()=>{
  const {policy,alerts}=sourceRuleValues({include:' 测试, ,IPLC，专线',regions:'HK，TW',protocols:'trojan, ss',dedupe_name:'on',prefix:'My ',with:' ',group:'region',sort:'name',expire_days:'7',used_percent:'80'})
  assert.deepEqual(policy.include,['测试','IPLC','专线'])
  assert.deepEqual(policy.regions,['HK','TW'])
  assert.deepEqual(policy.protocols,['trojan','ss'])
  assert.deepEqual(policy.exclude,[])
  assert.equal(policy.prefix,'My ')
  assert.equal(policy.with,' ')
  assert.equal(policy.dedupe_name,true)
  assert.equal(policy.group,'region')
  assert.equal(policy.sort,'name')
  assert.deepEqual(alerts,{expire_days:7,used_percent:80})
  assert.equal(sourceRuleValues({}).policy.dedupe_name,false)
})
