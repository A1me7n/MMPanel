import assert from 'node:assert/strict'
import test from 'node:test'
import {serverAction} from '../internal/web/assets/servers.js'

test('only an explicit Alpine opt-in changes the previewed and copied Agent command', async t => {
  const info = {
    monitor_command:'monitor.sh',
    command:'agent.sh',
    alpine_components_command:'agent.sh --allow-components',
  }
  const select = {value:'monitor_command'}, pre = {}, option = {}, checkbox = {}, copy = {}
  const controls = {
    select, pre, '[data-components-option]':option, '[data-allow-components]':checkbox,
    '[data-copy]':copy, '[data-description]':{}, '[data-rotate]':{}, 'header button':{},
  }
  const box = {dataset:{}, open:true, addEventListener(){}, querySelector:key => controls[key]}
  let copied
  const clipboard = {writeText:async text => { copied = text }}
  const document = {querySelector:key => key === '#modal' ? box : {}}
  for (const [key,value] of Object.entries({document, navigator:{clipboard}})) {
    const previous = Object.getOwnPropertyDescriptor(globalThis,key)
    Object.defineProperty(globalThis,key,{value,configurable:true})
    t.after(() => previous ? Object.defineProperty(globalThis,key,previous) : delete globalThis[key])
  }
  t.mock.method(globalThis,'setTimeout',()=>0) // Skip the toast timer.
  t.mock.method(globalThis,'fetch',async path => {
    assert.equal(path,'/api/servers/3/install')
    return Response.json(info)
  })
  async function check(command, hidden, checked) {
    assert.equal(option.hidden,hidden)
    assert.equal(checkbox.checked,checked)
    assert.equal(pre.textContent,command)
    assert.equal(copy.textContent,'复制命令')
    await copy.onclick()
    assert.equal(copied,command)
    assert.equal(copy.textContent,'已复制')
  }

  await serverAction('install',{id:3,name:'edge'})
  assert.match(box.innerHTML,/允许安装和更新组件（Alpine）/)
  assert.match(box.innerHTML,/管理员确认/)
  await check(info.monitor_command,true,false)
  select.value='command'
  select.onchange()
  await check(info.command,false,false)
  checkbox.checked=true
  checkbox.onchange()
  await check(info.alpine_components_command,false,true)
  assert.doesNotMatch(controls['[data-description]'].textContent,/systemd/)
  checkbox.checked=false
  checkbox.onchange()
  await check(info.command,false,false)
  checkbox.checked=true
  checkbox.onchange()
  select.value='monitor_command'
  select.onchange()
  await check(info.monitor_command,true,false)
  select.value='command'
  select.onchange()
  await check(info.command,false,false)
})
