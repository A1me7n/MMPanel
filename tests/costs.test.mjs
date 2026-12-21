import assert from 'node:assert/strict'
import test from 'node:test'
import {costCents,costTotals,costCalendar,costCard,cycleEnd,filterCosts} from '../internal/web/assets/costs.js'

test('fixed-point entry and annual budgets stay separate by currency',()=>{
  assert.equal(costCents('0.01'),1)
  assert.equal(costCents(' 5.1 '),510)
  assert.equal(costCents('7.29'),729)
  assert.equal(costCents('0'),0)
  assert.equal(costCents(' '),null)
  for (const raw of ['1e2','-1','1.333','NaN','100000000']) assert.throws(()=>costCents(raw))
  assert.deepEqual(costTotals([
    {currency:'USD',annual_cents:301},
    {currency:'EUR',annual_cents:100},
    {currency:'USD',annual_cents:1199},
    {currency:'EUR',annual_cents:0},
    {currency:'CNY',annual_cents:null}
  ]),[{currency:'EUR',annual:100,count:2},{currency:'USD',annual:1500,count:2}])
})

test('cycle extensions clamp short months and leap dates',()=>{
  assert.equal(cycleEnd('2024-01-31',1),'2024-02-29')
  assert.equal(cycleEnd('2024-02-29',12),'2025-02-28')
  assert.equal(cycleEnd('2025-11-30',3),'2026-02-28')
  assert.equal(cycleEnd('2025-12-31',1),'2026-01-31')
})

test('filter by server, provider, currency, status and exact calendar date',()=>{
  const now=new Date(2025,1,1,12).getTime()/1000
  const rows=[
    {server_id:1,provider:'east',expires_at:now+86400,currency:'USD',price_cents:100},
    {server_id:11,provider:'east',expires_at:now+25*86400,currency:'EUR',price_cents:0},
    {server_id:12,expires_at:now-1,currency:'USD'},
    {server_id:13,expires_at:0}
  ]
  const ids=filters=>filterCosts(rows,filters,now).map(x=>x.server_id)
  assert.deepEqual(ids({q:'East',currency:'USD'}),[1])
  assert.deepEqual(ids({id:1}),[1])
  assert.deepEqual(ids({status:'expired'}),[12])
  assert.deepEqual(ids({status:'7'}),[1])
  assert.deepEqual(ids({status:'30'}),[1,11])
  assert.deepEqual(ids({status:'unset'}),[13])
  assert.deepEqual(ids({status:'missing'}),[12,13])
  assert.deepEqual(ids({day:'2025-02-02'}),[1])
  const calendar=costCalendar(rows,new Date(2025,1,1),'2025-02-02')
  assert.match(calendar,/到期日历 · 3 台/)
  assert.match(calendar,/aria-pressed="true" data-day="2025-02-02"/)
  assert.doesNotMatch(calendar,/data-day="2025-02-29"/)
})

test('cards show real usage and validated management shortcuts only',()=>{
  const base={server_id:2,name:'<script>',provider:'<img>',currency:'CNY',cycle_months:3,price_cents:3000,annual_cents:12000,last_at:100,usage:2**31,cost_per_gib:5}
  for (const management_url of ['javascript:alert(1)','https://login:password@example.org','http://example.org']) {
    const html=costCard({...base,management_url})
    assert.doesNotMatch(html,/供应商后台|<script>|<img>|javascript:|password/)
  }
  const html=costCard({...base,management_url:'https://example.org/a?x=1&y=2'})
  assert.match(html,/https:\/\/example.org\/a\?x=1&amp;y=2/)
  assert.match(html,/noopener noreferrer/)
  assert.match(html,/2.00 GiB/)
  assert.match(html,/CNY 5 \/ GiB/)
  assert.match(html,/#\/traffic\/2/)
})
