import test from 'node:test'
import assert from 'node:assert/strict'
import { checkDeployment, preflightSummary, versionList, pendingTask } from '../internal/web/assets/deployment-review.js'
import { prepareReview, preflightGroup } from '../internal/web/assets/node-batch.js'

test('preflight binds the reviewed version and only sends an opaque draft revision', async () => {
  const report = await checkDeployment(9, 'v1', async (path,req) => {
    assert.equal(path, '/api/servers/9/deployment-check')
    assert.deepEqual(req, {method:'POST',body:{version:'v1'}})
    return {data:{version:'v1',blocked:false,checks:[{state:'fail',label:'<x>',detail:'<unsafe>'}]}}
  })
  assert.equal(report.blocked,true)
  assert.match(preflightSummary(report), /阻止部署/)
  assert.doesNotMatch(preflightSummary(report), /<x>|<unsafe>/)
  await assert.rejects(checkDeployment(9,'v2',async () => ({data:report})), /预检结果/)
})

test('an unresolved task or a failed read-only check cannot be selected in a batch', async () => {
  const server = {id:1,online:true,address:'example.test'}
  const group = {server,ids:[10],rows:[{name:'n'}]}
  const plan = {server_id:1,draft_version:'v1',changes:[{id:10,kind:'added',name:'n'}]}
  prepareReview(group,[server],[{...plan,task:{id:'deploy-1'}}])
  assert.match(group.blocked,/核对/)
  assert.equal(group.selected,false)
  for (const state of ['unknown','warn','fail','pass']) {
    prepareReview(group,[server],[plan])
    await preflightGroup(group,async () => ({data:{version:'v1',blocked:false,checks:[{state}]}}))
    assert.equal(group.selected,state==='pass')
    assert.equal(Boolean(group.blocked), state==='fail')
  }
  prepareReview(group,[server],[plan])
  await preflightGroup(group,async () => { throw Error('offline') })
  assert.equal(group.blocked,'offline')
  assert.equal(group.selected,false)
})

test('version history can only open a preview and is hidden during pending tasks', () => {
  const plan = {versions:[{version:'<v1>',applied_at:1,count:1}]}
  assert.match(versionList(plan,String),/预览还原/)
  assert.equal(versionList({...plan,task:{}},String),'')
  assert.doesNotMatch(versionList(plan,String),/<v1>|data-apply/)
  assert.doesNotMatch(pendingTask({id:'<x>',version:'<v>'}), /<x>|<v>|data-deploy/)
})
