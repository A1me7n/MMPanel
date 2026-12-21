import test from 'node:test'
import assert from 'node:assert/strict'
import { componentCard, componentPermissions, componentPreview } from '../internal/web/assets/components.js'

const server = {id:1,name:'<lab>'}
const status = {
  data:{name:'xray',arch:'amd64',version:'1.2.3',previous:'1.1.0',digest:'a'.repeat(64),previous_digest:'b'.repeat(64),service:'active',config:'valid'},
  allowed:true,agent_write:true,totp:true,available:true,id:'private-confirmation',
  image:{version:'2.0.0',sha256:'c'.repeat(64)},
}

test('read-only components display version and service state, without rollback or submit', () => {
  for (const limited of [{allowed:false},{agent_write:false},{data:{...status.data,reason:'service'}}]) {
    const result = {...status,...limited}
    const card = componentCard(1,result)
    assert.match(card,/1\.2\.3/)
    assert.match(card,/运行中/)
    assert.doesNotMatch(card,/data-rollback/)
    assert.match(card,/data-check/)
    const preview = componentPreview(server,result,false)
    assert.doesNotMatch(preview,/name="password"|type="submit"/)
  }
})

test('install and rollback previews show distinct verified sources, explicit confirmation and TOTP', () => {
  const preview = componentPreview(server,status,false)
  assert.match(preview,/XTLS\/Xray-core/)
  assert.match(preview,/2\.0\.0/)
  assert.match(preview,/name="code"/)
  assert.match(preview,/type="checkbox" required/)
  assert.match(preview,/确认升级/)
  assert.doesNotMatch(preview,/private-confirmation|<lab>/)
  assert.doesNotMatch(componentPreview(server,{...status,id:''},false),/type="submit"/)
  const rollback = componentPreview(server,status,true)
  assert.match(rollback,/确认回退/)
  assert.match(rollback,/1\.1\.0/)
  assert.match(rollback,/b{64}/)
  assert.doesNotMatch(rollback,/2\.0\.0|c{64}/)
  const install = componentPreview(server,{...status,data:{...status.data,name:'sing-box',version:'',service:'missing'}},false)
  assert.match(install,/确认安装/)
  assert.match(install,/SagerNet\/sing-box/)
  assert.match(install,/不会自动启动/)
  assert.doesNotMatch(install,/OpenRC|init\.d/)
})

test('OpenRC shows the missing authorization and keeps checks read-only', () => {
  const alpine = {...status,data:{...status.data,openrc:true}}
  const local = componentPermissions({...alpine,agent_write:false})
  assert.match(local,/允许安装和更新组件（Alpine）/)
  assert.match(local,/root.*WSS/)
  assert.match(local,/MMP_ALLOW_COMPONENTS=1/)
  assert.doesNotMatch(local,/data-permissions/)
  assert.doesNotMatch(componentPermissions({...status,agent_write:false}),/Alpine/)
  assert.match(componentPermissions({...alpine,allowed:false}),/data-permissions/)
  assert.equal(componentPermissions(alpine),'')
  for (const limited of [{allowed:false},{agent_write:false},{data:{...alpine.data,reason:'custom'}}]) {
    const result = {...alpine,...limited}
    const card = componentCard(1,result)
    assert.match(card,/OpenRC/)
    assert.match(card,/data-check/)
    assert.doesNotMatch(card,/data-rollback/)
    if (result.data.reason) assert.match(card,/apk.*自定义服务/)
    assert.doesNotMatch(componentPreview(server,result,false),/name="password"|type="submit"/)
  }
})

test('OpenRC installation identifies fixed paths and keeps deployment separate', () => {
  for (const name of ['xray','sing-box']) {
    const data = {name,arch:'arm64',openrc:true,musl:name==='sing-box',service:'missing',config:'missing'}
    assert.match(componentCard(7,{...status,data}),/检查稳定版.*确认安装/)
    assert.doesNotMatch(componentCard(7,{...status,data,allowed:false}),/确认安装/)
    const install = componentPreview(server,{...status,data},false)
    assert.equal(install.includes('musl'),name==='sing-box')
    assert.ok(install.includes('/usr/local/bin/'+name))
    assert.ok(install.includes('/etc/init.d/'+name))
    assert.ok(install.includes('/etc/'+name+'/config.json'))
    assert.match(install,/不会创建或替换配置、启动服务、设置开机自启/)
    assert.match(install,/name="password".*required/)
    assert.match(install,/name="code".*required/)
    assert.match(install,/确认安装/)
    const card = componentCard(7,{...status,data:{...data,version:'2.0.0',service:'inactive'}})
    assert.match(card,/#\/inbounds\/7.*复核部署/)
  }
  const active = {...status,data:{...status.data,openrc:true}}
  assert.match(componentPreview(server,active,false),/将重启该服务/)
  assert.match(componentPreview(server,active,true),/确认回退/)
})
