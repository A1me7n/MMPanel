import {api, esc, icon} from './ui.js'

const cities = {
  北京:[39.904,116.407], 上海:[31.23,121.474], 广州:[23.129,113.264], 深圳:[22.543,114.058],
  香港:[22.32,114.17], 台北:[25.033,121.565], 东京:[35.68,139.76], 大阪:[34.694,135.502],
  首尔:[37.567,126.978], 新加坡:[1.29,103.85], 孟买:[19.076,72.878], 悉尼:[-33.869,151.209],
  西雅图:[47.606,-122.332], 圣何塞:[37.339,-121.895], 洛杉矶:[34.052,-118.244], 达拉斯:[32.777,-96.797],
  纽约:[40.713,-74.006], 阿什本:[39.043,-77.487], 芝加哥:[41.878,-87.63], 多伦多:[43.653,-79.383],
  伦敦:[51.507,-.128], 巴黎:[48.857,2.352], 阿姆斯特丹:[52.37,4.895], 法兰克福:[50.11,8.682],
  赫尔辛基:[60.17,24.94], 斯德哥尔摩:[59.33,18.069], 华沙:[52.23,21.012], 莫斯科:[55.756,37.617],
  迪拜:[25.205,55.271], 伊斯坦布尔:[41.008,28.978], 圣保罗:[-23.55,-46.633], 约翰内斯堡:[-26.204,28.047],
}
export const fleetModes = {total:'上传 + 下载',upload:'仅上传',download:'仅下载',max:'双向取较大值'}

export function fleetFields(f={},openMap=false) {
  return `<details class="fleet-fields" ${openMap ? 'open' : ''}>
    <summary>地图位置 · ${esc(f.location || (f.latitude!=null ? '已设置坐标' : '未设置'))}</summary>
    <div class="stack">
      <div class="fleet-city">
        <label>城市或机房<input name="location" list="fleet-cities" maxlength="80" placeholder="选城市自动填入坐标" value="${esc(f.location)}"></label>
        <datalist id="fleet-cities">${Object.keys(cities).map(name=>`<option value="${name}"></option>`).join('')}</datalist>
        <span data-locate></span>
      </div>
      <div class="grid2">
        <label>纬度<input type="number" step="any" name="latitude" min="-90" max="90" placeholder="−90 至 90" value="${esc(f.latitude)}"></label>
        <label>经度<input type="number" step="any" name="longitude" min="-180" max="180" placeholder="−180 至 180" value="${esc(f.longitude)}"></label>
      </div>
      <small data-geo-help role="status">城市列表在本地匹配。仅在确认 IP 定位时，将此公网 IP 发送到 ipwho.is。清空经纬度可从地图移除。</small>
    </div>
  </details>
  <details class="fleet-fields">
    <summary>主机流量 · ${f.quota_gib ? esc(f.quota_gib)+' GiB / 月' : '未设额度'}</summary>
    <div class="grid2">
      <label>月额度（GiB）<input name="quota" type="number" min="0" max="1000000" placeholder="留空不限额" value="${esc(f.quota_gib || '')}"></label>
      <label>计量方式<select name="mode">${Object.entries(fleetModes).map(([k,name])=>`<option value="${k}" ${f.mode===k ? 'selected' : ''}>${name}</option>`).join('')}</select></label>
      <label>每月重置日<input name="reset" required type="number" min="1" max="31" value="${esc(f.reset_day ?? 1)}"></label>
      <label>提醒阈值（%）<input name="threshold" required type="number" min="0" max="100" value="${esc(f.threshold ?? 80)}"></label>
    </div>
    <small>UTC 00:00 重置，短月按月末。达到阈值和 100% 时通知，填 0 关闭提醒。只统计主机流量，不自动停机。</small>
  </details>`
}

export function readFleetFields(fields) {
  const {location,latitude,longitude,quota,mode,reset,threshold} = fields
  if (!!latitude!==!!longitude) throw Error('请同时填写纬度和经度，或同时留空')
  return {location:location.trim(),latitude:latitude ? Number(latitude) : null,longitude:longitude ? Number(longitude) : null,
    quota_gib:Number(quota),mode,reset_day:Number(reset),threshold:Number(threshold)}
}

export function bindFleetFields(box) {
  const form=box.querySelector('form')
  const {location,latitude,longitude,address}=form.elements
  const help=form.querySelector('[data-geo-help]')
  const submit=form.querySelector('[type=submit]')
  const setPoint=(lat,lon) => {
    latitude.value=lat
    longitude.value=lon
  }
  location.oninput=()=>{
    if (Object.hasOwn(cities,location.value)) setPoint(...cities[location.value])
    else if (!location.value) setPoint('','')
  }
  // Add after formDialog binds its cancel button.
  form.querySelector('[data-locate]').innerHTML=`<button type="button">${icon('domains')}IP 定位</button>`
  const locate=form.querySelector('[data-locate] button')
  locate.onclick=async()=>{
    const ip=address.value.trim()
    if (!ip || !/^[0-9a-f.:]+$/i.test(ip)) {
      help.textContent='请先在上方填写公网 IPv4 或 IPv6。使用域名时可手动选择城市。'
      return
    }
    if (!confirm(`允许主控将 ${ip} 发送到 ipwho.is 查询一次大致位置？查询结果会填入表单，保存后生效。`)) return
    submit.disabled=locate.disabled=true
    help.textContent='正在查询大致位置…'
    try {
      const {data}=await api('/api/monitor/locate',{method:'POST',body:{ip,consent:true}})
      if (ip!==address.value.trim()) {
        help.textContent='地址已更改，请重新定位。'
        return
      }
      location.value=data.location
      setPoint(data.latitude,data.longitude)
      help.textContent='已填入 IP 估算位置，可手动调整后保存。'
    } catch(e) {help.textContent=e.message}
    finally {submit.disabled=locate.disabled=false}
  }
}
