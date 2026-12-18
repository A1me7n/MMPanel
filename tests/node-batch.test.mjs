import test from 'node:test'
import assert from 'node:assert/strict'
import { prepareBatch, rowProblem, saveGroup, prepareReview, deployGroup } from '../internal/web/assets/node-batch.js'

const servers = [
  { id:1, name:'Alpha', address:'192.0.2.1', node_domain:'a.example.test', online:true },
  { id:2, name:'Beta', address:'192.0.2.2', online:false },
  { id:3, name:'Monitor', address:'192.0.2.3', online:true, monitor_only:true },
]
const certs = [{ name:'site', domain:'*.example.test', not_after:4_000_000_000 }]
const ctx = {
  servers, certs,
  deployments:servers.map(s => ({server_id:s.id, draft_version:'initial', changes:[]})),
  inbounds:[{id:1, server_id:1, name:'existing', protocol:'vless', port:24443, enabled:true}],
}
const batch = () => prepareBatch(ctx, [1,2,3], ['vision','xhttp','ws','hy2'])
const plan = (g, changes = []) => ({
  server_id:g.server.id, draft_version:'updated', changes:[
    ...g.rows.map((row, i) => ({id:g.ids[i], name:row.name, kind:'added'})), ...changes,
  ],
})

test('each VPS reserves its own ports; monitor-only agents are excluded', () => {
  const groups = batch()
  assert.equal(groups.length, 2)
  const [a,b] = groups
  assert.deepEqual(a.rows.map(r => r.port), [24444,24445,8443,24446])
  assert.deepEqual(b.rows.map(r => r.port), [24443,24444,8443,24446])
  assert.equal(a.rows[2].cert, 'site')
  assert.match(rowProblem(b, b.rows[2], certs), /证书/)
  a.rows[1].port = '24444'
  assert.match(rowProblem(a, a.rows[0], certs), /已被占用/)
  a.rows[1].port = 24443
  assert.match(rowProblem(a, a.rows[1], certs), /已被占用/)
  a.rows[1].port = 24446
  assert.equal(rowProblem(a, a.rows[1], certs), '')
  a.rows[1].name = 'existing'
  assert.match(rowProblem(a, a.rows[1], certs), /名称/)
  a.rows[1].port = 65536
  assert.match(rowProblem(a, a.rows[1], certs), /端口/)
})

test('draft requests are versioned, cannot deploy and only retry unsaved servers', async () => {
  const [a,b] = batch()
  b.rows[2].cert = b.rows[3].cert = '@local'
  const calls = []
  const post = async (path, {body}) => {
    calls.push(path)
    assert.equal(body.version, 'initial')
    assert.equal(body.items.length, 4)
    assert.equal(body.items[0].profile, 'vision')
    assert.equal(body.items[0].cert_name, undefined)
    if (path.includes('/2/')) {
      assert.equal(body.items[2].default_cert, true)
      if (calls.length === 2) throw Error('interrupted')
    } else assert.equal(body.items[2].cert_name, 'site')
    return {ids:[10,11,12,13]}
  }
  await Promise.all([saveGroup(a, post), saveGroup(a, post)])
  await saveGroup(b, post)
  assert.equal(b.saveError, 'interrupted')
  await saveGroup(a, post)
  await saveGroup(b, post)
  assert.deepEqual(calls, [1,2,2].map(id => '/api/servers/' + id + '/batch-inbounds'))
  assert.equal(b.saveError, '')
  assert.deepEqual(b.ids, [10,11,12,13])
})

test('review requires a live writable VPS, a complete plan and an explicit opt-in for other drafts', () => {
  const [g] = batch()
  g.ids = [10,11,12,13]
  const base = plan(g)
  for (const [live, draft] of [
    [[], base], [[{...servers[0], online:false}], base], [[{...servers[0], monitor_only:true}], base],
    [[{...servers[0], node_domain:'new.example.test'}], base],
    [servers, {...base, blocked:true}], [servers, {...base, status:'deploying'}],
    [servers, {...base, draft_version:''}], [servers, {...base, changes:base.changes.slice(1)}],
  ]) {
    prepareReview(g, live, [draft])
    assert.ok(g.blocked)
    assert.equal(g.selected, false)
  }
  prepareReview(g, servers, [plan(g, [{id:9,kind:'removed',name:'legacy'}])])
  assert.equal(g.blocked, '')
  assert.equal(g.selected, false)
  g.excluded = true
  prepareReview(g, servers, [base])
  assert.equal(g.selected, false, 'a retry must not reselect a manually excluded server')
})

test('deployment consumes a reviewed version once, and failure needs fresh review', async () => {
  const [g] = batch()
  g.ids = [10,11,12,13]
  const paths = []
  const deploy = async path => {
    paths.push(path)
    if (paths.length === 1) throw Error('version changed')
    return { version:'rechecked' }
  }
  prepareReview(g, servers, [plan(g)])
  await Promise.all([deployGroup(g,deploy), deployGroup(g,deploy)])
  assert.equal(g.deployError, 'version changed')
  await deployGroup(g,deploy)
  assert.equal(paths.length, 1)
  prepareReview(g, servers, [{...plan(g), draft_version:'rechecked'}])
  await deployGroup(g,deploy)
  assert.equal(g.done, 'rechecked')
  await deployGroup(g,deploy)
  assert.deepEqual(paths, ['updated','rechecked'].map(v => '/api/servers/1/deploy?version=' + v))
})

test('a lost response followed by a matching deployment receipt avoids a second restart', async () => {
  const [g] = batch()
  g.ids = [10,11,12,13]
  prepareReview(g,servers,[plan(g)])
  await deployGroup(g,async () => { throw Error('response lost') })
  prepareReview(g,servers,[{...plan(g),status:'synced',applied_version:'updated',changes:[]}])
  assert.equal(g.done,'updated')
  assert.equal(g.selected,false)
})
