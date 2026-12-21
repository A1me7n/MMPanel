import assert from 'node:assert/strict'
import test from 'node:test'
import {mapClusters,fleetMap} from '../internal/web/assets/fleet-map.js'
import {readFleetFields,fleetFields} from '../internal/web/assets/fleet-fields.js'
import {chartHints} from '../internal/web/assets/charts.js'

test('map keeps zero coordinates and colocated machines; unknown sites are editable',()=>{
  const host=(id,lat,lon)=>({id,name:'<b>'+id,online:id===1,fleet:{latitude:lat,longitude:lon,location:'" onfocus="x'}})
  const nodes=[host(1,0,0),host(2,0.1,0.2),host(3,90,-180),host(4,null,null)]
  const {groups,unset}=mapClusters(nodes,600)
  assert.deepEqual(groups.map(g=>[g.x,g.y,g.nodes.length]),[[.5,.5,2],[0,0,1]])
  assert.equal(unset.length,1)
  const html=fleetMap(nodes,'1',920)
  assert.match(html,/fleet-pin mixed/)
  assert.match(html,/href="#\/monitor\/2"/)
  assert.doesNotMatch(html,/href="#\/monitor\/3"/)
  assert.doesNotMatch(html,/<b>|" onfocus=/)
  assert.match(fleetMap(nodes,'unset',320),/设置位置/)
})

test('fleet editor preserves null, zero, disabled alerts and user-supplied text',()=>{
  const fields={location:' test ',latitude:'0',longitude:'0',quota:'5',mode:'upload',reset:'31',threshold:'0'}
  const cfg=readFleetFields(fields)
  assert.deepEqual(cfg,{location:'test',latitude:0,longitude:0,quota_gib:5,mode:'upload',reset_day:31,threshold:0})
  const html=fleetFields({...cfg,location:'"><script>'})
  assert.doesNotMatch(html,/<script>/)
  assert.match(html,/threshold".+?value="0"/)
  assert.equal(readFleetFields({...fields,latitude:'',longitude:''}).latitude,null)
  assert.throws(()=>readFleetFields({...fields,latitude:''}),/经度/)
})

test('chart hints require repeated high usage, contiguous samples and baseline data',()=>{
  const busy=[10,20,30].map(at=>({at,load5:2.6,cores:2}))
  assert.match(chartHints('load',busy,95)[0],/逻辑核数/)
  assert.deepEqual(chartHints('load',busy.map(s=>({...s,cores:4})),95),[])
  assert.deepEqual(chartHints('load',busy.map(s=>({...s,at:s.at*20})),95),[])
  const high=[1,60,170].map(at=>({at,cpu:95}))
  assert.deepEqual(chartHints('system',high,95),[])
  high.push({at:210,cpu:97},{at:270,cpu:98})
  assert.match(chartHints('system',high,95)[0],/CPU/)
  const rtt=[1,2,3,4,5,null,null].map(rtt_ms=>({rtt_ms,tx_rate:100}))
  assert.deepEqual(chartHints('rtt',rtt,95),[])
  rtt.push({rtt_ms:1000,tx_rate:10000000})
  assert.match(chartHints('rtt',rtt,95)[0],/RTT/)
  assert.match(chartHints('network',rtt,95)[0],/上传/)
})
