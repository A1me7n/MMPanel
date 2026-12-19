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
const custom = (id, overrides = {}) => ({
  id:'custom-' + id, protocol:'vless', transport:'xhttp', security:'reality',
  port:'', path:'', host:'', cert:'', sni:'', ...overrides,
})
async function savedItems(group) {
  let body
  await saveGroup(group, async (_, request) => {
    body = request.body
    return {ids:body.items.map((_, i) => i + 1)}
  })
  assert.equal(group.saveError, '')
  return body.items
}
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

test('custom lines can repeat a protocol alongside a preset on each managed VPS', async () => {
  const customs = [custom(1, {path:'/one', host:'cdn.example.test'}), custom(2)]
  const groups = prepareBatch(ctx, [1,2,3], ['xhttp'], [], customs)
  assert.equal(groups.length, 2)
  for (const g of groups) {
    assert.equal(g.rows.length, 3)
    assert.equal(new Set(g.rows.map(r => Number(r.port))).size, 3)
    for (const row of g.rows) assert.equal(rowProblem(g, row, certs), '')
    const items = await savedItems(g)
    assert.deepEqual(items.map(item => item.profile), ['xhttp','custom','custom'])
    assert.deepEqual(items[1], {
      profile:'custom', protocol:'vless', transport:'xhttp', security:'reality',
      name:g.rows[1].name, port:Number(g.rows[1].port), path:'/one', host:'cdn.example.test',
    })
    assert.equal(items[2].path, undefined)
    assert.equal(items[2].host, undefined)
  }
})

test('going back retains per-VPS overrides by custom line ID even after removing a sibling', async () => {
  const tls = custom(2, {protocol:'vmess', transport:'ws', security:'tls', port:'28443', path:'/initial'})
  const groups = prepareBatch(ctx, [1,2], [], [], [custom(1), tls])
  Object.assign(groups[0].rows[1], {name:'alpha-ws', port:'28444', path:'/alpha', host:'a.example.test', cert:'site', sni:'a.example.test'})
  groups[1].rows[1].cert = '@local'
  const [a,b] = prepareBatch(ctx, [1,2], [], groups, [{...tls}])
  assert.deepEqual(await savedItems(a), [{
    profile:'custom', name:'alpha-ws', protocol:'vmess', transport:'ws', security:'tls',
    port:28444, path:'/alpha', host:'a.example.test', cert_name:'site', sni:'a.example.test',
  }])
  assert.deepEqual(await savedItems(b), [{
    profile:'custom', name:b.rows[0].name, protocol:'vmess', transport:'ws', security:'tls',
    port:28443, path:'/initial', default_cert:true,
  }])
})

test('fixed ports win against suggestions when adding templates, while manual edits survive', () => {
  const before = prepareBatch(ctx, [2], ['vision'], [], [custom(1)])
  const [preset,first] = before[0].rows
  first.port = '31000'
  const [after] = prepareBatch(ctx, [2], ['vision'], before, [
    custom(1), custom(2, {port:String(preset.port)}),
  ])
  assert.equal(after.rows[2].port, preset.port)
  assert.notEqual(after.rows[0].port, preset.port)
  assert.equal(after.rows[1].port, '31000')
  for (const row of after.rows) assert.equal(rowProblem(after, row, certs), '')
})

test('editing shared options updates only the fields that changed', () => {
  const p = custom(1, {path:'/first', host:'first.example.test'})
  const before = prepareBatch(ctx, [1,2], [], [], [p])
  before[0].rows[0].host = 'override.example.test'
  const [a,b] = prepareBatch(ctx, [1,2], [], before, [{...p, path:'/second'}])
  assert.equal(a.rows[0].host, 'override.example.test')
  assert.equal(b.rows[0].host, 'first.example.test')
  for (const group of [a,b]) assert.equal(group.rows[0].path, '/second')
  for (const host of ['[::1]', 'bad://host', '999.1.2.3', 'name:8080', 'hello world']) {
    a.rows[0].host = host
    assert.match(rowProblem(a, a.rows[0], certs), /Host/)
  }
})

test('explicit custom ports flag conflicts on the affected VPS only, and invalid paths block preview', () => {
  const [a,b] = prepareBatch(ctx, [1,2], [], [], [custom(1, {port:'24443'})])
  assert.equal(Number(a.rows[0].port), 24443)
  assert.match(rowProblem(a, a.rows[0], certs), /占用|冲突/)
  const row = b.rows[0]
  assert.equal(rowProblem(b, row, certs), '')
  for (const path of ['not-absolute','/bad path','/bad#fragment','/bad%zz']) {
    row.path = path
    assert.ok(rowProblem(b, row, certs), path)
  }
  row.path = '/valid%20path'
  assert.equal(rowProblem(b, row, certs), '')
})

test('ShadowTLS reserves the next TCP port and omits hidden path and certificate fields', async () => {
  const [g] = prepareBatch(ctx, [1], ['vision'], [], [
    custom(1, {protocol:'shadowtls', transport:'tcp', security:'tls', port:'65534'}),
  ])
  const [direct, shadow] = g.rows
  assert.equal(rowProblem(g, shadow, certs), '')
  shadow.port = '65535'
  assert.ok(rowProblem(g, shadow, certs))
  shadow.port = '65534'
  direct.port = '65535'
  assert.ok(rowProblem(g, direct, certs))
  assert.ok(rowProblem(g, shadow, certs))
  direct.port = '65533'
  Object.assign(shadow, {cert:'site', sni:'a.example.test', path:'/unused', host:'ignored.example.test'})
  const items = await savedItems(g)
  assert.deepEqual(items[1], {
    profile:'custom', name:shadow.name, protocol:'shadowtls', transport:'tcp', security:'tls', port:65534,
  })
})

test('WireGuard default subnet may be used once per VPS, including existing enabled drafts', () => {
  const wg = id => custom(id, {protocol:'wireguard', transport:'tcp', security:'none'})
  const [g] = prepareBatch(ctx, [1], [], [], [wg(1), wg(2)])
  for (const row of g.rows) assert.match(rowProblem(g, row, certs), /WireGuard/i)
  const existing = {id:2, server_id:1, protocol:'wireguard', name:'wg1', port:51820, enabled:true}
  const [a,b] = prepareBatch({...ctx, inbounds:[existing]}, [1,2], [], [], [wg(1)])
  assert.match(rowProblem(a, a.rows[0], certs), /WireGuard/i)
  assert.equal(rowProblem(b, b.rows[0], certs), '')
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
