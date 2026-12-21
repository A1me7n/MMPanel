import assert from 'node:assert/strict'
import test from 'node:test'
import {allowlistPanel,parseAllowlistEntries} from '../internal/web/assets/allowlist.js'

test('allowlist accepts pasted IPs and prefixes as distinct entries',()=>{
  assert.deepEqual(parseAllowlistEntries(' 192.0.2.4，2001:db8::/32\n192.0.2.4, 198.51.100.0/24；::1 '),['192.0.2.4','2001:db8::/32','198.51.100.0/24','::1'])
  assert.deepEqual(parseAllowlistEntries(' ,\n'),[])
})
test('allowlist forms only allow secure editing with a known source',()=>{
  const state={current_ip:'192.0.2.4',enabled:true,entries:['192.0.2.0/24'],source:'直连',secure:true,totp:true}
  const page=allowlistPanel(state)
  assert.match(page,/已启用 · 1 条/)
  assert.match(page,/192\.0\.2\.4/)
  assert.match(page,/192\.0\.2\.0\/24/)
  assert.match(page,/name="password"[^>]*required/)
  assert.match(page,/name="code"[^>]*required/)
  assert.match(page,/name="ack"[^>]*required/)
  assert.match(page,/--disable-allowlist/)
  assert.doesNotMatch(allowlistPanel({...state,totp:false}),/name="code"/)
  for(const config of [{current_ip:''},{secure:false}]){
    const restricted=allowlistPanel({...state,...config})
    assert.doesNotMatch(restricted,/<form|data-add|name="password"/)
    assert.match(restricted,/--disable-allowlist/)
  }
  assert.doesNotMatch(allowlistPanel({...state,entries:['</textarea><script>'],current_ip:'<img>',source:'<b>'}),/<script>|<img>|<b>/)
})
