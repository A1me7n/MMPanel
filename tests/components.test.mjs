import test from 'node:test'
import assert from 'node:assert/strict'
import { componentCard, componentPreview } from '../internal/web/assets/components.js'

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
    const preview = componentPreview(server,{...result,id:''},false)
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
  const rollback = componentPreview(server,status,true)
  assert.match(rollback,/确认回退/)
  assert.match(rollback,/1\.1\.0/)
  assert.match(rollback,/b{64}/)
  assert.doesNotMatch(rollback,/2\.0\.0|c{64}/)
  const install = componentPreview(server,{...status,data:{...status.data,name:'sing-box',version:'',service:'missing'}},false)
  assert.match(install,/确认安装/)
  assert.match(install,/SagerNet\/sing-box/)
  assert.match(install,/不会自动启动/)
})
