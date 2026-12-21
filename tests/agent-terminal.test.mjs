import assert from 'node:assert/strict'
import test from 'node:test'
import {agentTerminalFields, terminalChoices} from '../internal/web/assets/vps.js'

test('Agent terminal takes priority and is independent of the manual SSH endpoint',()=>{
  const agent={agent_terminal_user:'panel-ops',agent_terminal_ref:'test-private-ref'}
  const both=terminalChoices({...agent,terminal:{port:22}},true)
  assert.match(both,/data-agent-terminal class="pri"[\s\S]*data-terminal/)
  assert.match(both,/panel-ops/)
  assert.doesNotMatch(both,/terminal-setup|test-private-ref/)
  const agentOnly=terminalChoices(agent,true)
  assert.match(agentOnly,/data-agent-terminal/)
  assert.doesNotMatch(agentOnly,/data-terminal/)
  const insecure=terminalChoices({...agent,terminal:{port:22}},false)
  assert.match(insecure,/HTTPS/)
  assert.doesNotMatch(insecure,/button|panel-ops/)
})

test('unconfigured and legacy agents offer local setup instructions and manual SSH when available',()=>{
  for(const agent_terminal_user of [undefined,'',' ','root']) {
    const help=terminalChoices({agent_terminal_user,agent_terminal_ref:'stale',terminal:{port:22}},true)
    assert.doesNotMatch(help,/data-agent-terminal/)
    assert.match(help,/data-terminal/)
    assert.match(help,/docs\/terminal\.md/)
    assert.match(help,/terminal-setup --user ops/)
  }
  for(const agent_terminal_ref of [undefined,'',' ']) {
    assert.doesNotMatch(terminalChoices({agent_terminal_user:'ops',agent_terminal_ref},true),/data-agent-terminal/)
  }
  assert.doesNotMatch(terminalChoices({},true),/button/)
})

test('Agent authorization asks for admin verification and consent only',()=>{
  const fields=agentTerminalFields('host<img>', 'ops<script>',true)
  assert.match(fields,/ops&lt;script&gt;[\s\S]+host&lt;img&gt;/)
  assert.doesNotMatch(fields,/<img>|<script>|type="file"|<select|fingerprint|passphrase/)
  assert.deepEqual([...fields.matchAll(/<input [^>]*name="([^"]+)"[^>]* required>/g)].map(m=>m[1]),['password','code','confirm'])
  assert.equal(fields.match(/<input/g).length,3)
  assert.match(fields,/type="checkbox" name="confirm"/)
  assert.doesNotMatch(agentTerminalFields('host','ops',false),/name="code"/)
})
