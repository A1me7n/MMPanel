import test from 'node:test'
import assert from 'node:assert/strict'
import { permissionForm } from '../internal/web/assets/vps.js'
import { upgradeButton, actions } from '../internal/web/assets/servers.js'
import { agentRow } from '../internal/web/assets/agent-ops.js'

const permissions = { terminal:false, upgrade:true, service:false, firewall:true, files:false, components:false, revision:'private-revision' }
const data = { name:'<img src=a>', address:'<svg></svg>', permissions, totp:true }

test('permission editor confirms six specific controls and escapes the current target',()=>{
  const html = permissionForm(data,true)
  assert.match(html,/&lt;img src=a&gt;/)
  assert.match(html,/&lt;svg&gt;/)
  assert.doesNotMatch(html,/<img|private-revision/)
  for(const name of ['terminal','upgrade','service','firewall','files','components']) {
    const [input] = html.match(new RegExp('<input [^>]*name="'+name+'"[^>]*>'))
    assert.equal(input.includes('checked'),permissions[name])
    assert.doesNotMatch(input,/disabled/)
  }
  assert.match(html,/name="confirm" required/)
  assert.match(html,/name="password"[^>]*required/)
  assert.match(html,/name="code"[^>]*required/)
  assert.doesNotMatch(permissionForm({...data,totp:false},true),/name="code"/)
  assert.match(html,/type="submit"[^>]*disabled/)
  for(const invalid of [null, {...permissions,revision:''}, {...permissions,service:'false'}]) {
    assert.throws(()=>permissionForm({...data,permissions:invalid},true),/重新读取/)
  }
})

test('insecure permission view cannot ask for credentials or submit changes',()=>{
  const html=permissionForm(data,false)
  assert.equal((html.match(/<input [^>]*disabled/g)||[]).length,6)
  assert.match(html,/HTTPS/)
  assert.doesNotMatch(html,/name="password"|name="code"|type="submit"/)
})

test('disabled upgrades hide SSH and direct upgrade while keeping offline policy access',()=>{
  for(const operation of [{upgrade:true},{bootstrap:true}]) {
    const row = {id:1,online:true,upgrade_disabled:true,...operation}
    assert.equal(upgradeButton(row),'')
    assert.doesNotMatch(actions(row,true),/data-action="agent-upgrade"/)
    assert.match(actions({...row,online:false},true),/data-action="manage-vps"/)
    assert.doesNotMatch(agentRow(row),/data-check/)
    assert.match(agentRow(row),/Agent 权限/)
  }
})
