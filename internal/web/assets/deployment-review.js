import { api, esc } from './ui.js'

const checks = new Map([['pass','通过'],['warn','注意'],['unknown','未确认'],['fail','阻止部署']])
const changeLabels = new Map([['added','启用'],['removed','停用'],['changed','修改']])

export async function checkDeployment(id, version, request = api) {
  const result = await request(`/api/servers/${id}/deployment-check`, {method:'POST', body:{version}})
  const data = result.data
  if (!version || data?.version !== version || !Array.isArray(data.checks) || !data.checks.length ||
      typeof data.blocked !== 'boolean' || !data.checks.every(c => checks.has(c?.state))) {
    throw Error('未取得对应草稿的预检结果，请重新复核')
  }
  return {...data, blocked:data.blocked || data.checks.some(c => c.state === 'fail')}
}

export function preflightSummary(report) {
  if (!report) return ''
  const attention = report.checks.some(c => c.state !== 'pass')
  const label = report.blocked ? '暂不可部署' : attention ? '请核对提示' : '全部通过'
  return `<details class="nd-history" ${attention ? 'open' : ''}>
    <summary>部署前只读检查 · ${label}</summary>
    ${report.checks.map(c => `<div class="nd-record">
      <span class="tag nd-chip ${c.state === 'fail' ? 'failed' : c.state === 'pass' ? 'synced' : 'pending'}">${checks.get(c.state)}</span>
      <b>${esc(c.label)}</b><span>${esc(c.detail)}</span>
    </div>`).join('')}
    <small>端口检查仅反映节点本机监听情况，无法确认外部连通性。正式下发前会再次检查。</small>
  </details>`
}

export function versionList(plan, date) {
  if (!plan.versions?.length || plan.task || plan.status === 'deploying') return ''
  return `<details class="nd-history"><summary>还原成功版本到草稿 · ${plan.versions.length}</summary>
    ${plan.versions.map(v => `<div class="nd-record"><code>${esc(v.version)}</code>
      <span>${esc(v.count)} 个节点</span><small>${date(v.applied_at)}</small>
      <button data-version="${esc(v.version)}">预览还原</button>
    </div>`).join('')}
    <section class="stack" data-restore></section>
  </details>`
}

export function bindVersionRestore(view, base, plan, reload, refresh, error) {
  const preview = view.querySelector('[data-restore]')
  if (!preview) return
  const buttons = view.querySelectorAll('[data-version]')
  const lock = value => {
    for (const button of buttons) button.disabled = value
    for (const button of view.querySelectorAll('[data-deploy],[data-reload]')) button.disabled = value || button.hasAttribute('data-deploy')
    const check = view.querySelector('[data-confirm]')
    if (check) { check.checked = false; check.disabled = value }
  }
  const restore = body => api(base + '/deployment-restore', {method:'POST',body})
  for (const button of buttons) button.onclick = async () => {
    const body = {version:button.dataset.version, draft_version:plan.draft_version}
    lock(true)
    error.textContent = ''
    preview.textContent = '正在核对启用和停用的节点…'
    try {
      const data = await restore(body)
      if (!preview.isConnected) return
      if (!data.changes?.length) {
        preview.textContent = '该版本的可还原字段与当前草稿相同。'
        lock(false)
        return
      }
      preview.innerHTML = `<p class="nd-notice">将按 ${esc(body.version)} 修改启用状态、名称、端口、传输和安全层。保留当前地址、节点参数、密钥、证书及用户和设备授权。未限制为已部署节点的订阅可能立即变化。</p>
        <div>${data.changes.map(c => `<div class="nd-record"><b>${changeLabels.get(c.kind)} · ${esc(c.name)}</b>
          <span>${esc(c.details?.join(' · '))}</span></div>`).join('')}</div>
        <div class="row end"><button data-cancel>取消</button><button class="pri" data-apply>仅还原草稿并重新复核</button></div>`
      preview.querySelector('[data-cancel]').onclick = () => { preview.replaceChildren(); lock(false) }
      preview.querySelector('[data-apply]').onclick = async () => {
        for (const b of preview.querySelectorAll('button')) b.disabled = true
        try {
          await restore({...body, confirm:true, revision:data.revision})
          const reopen = preview.isConnected
          await refresh()
          if (reopen) await reload()
        } catch (e) {
          preview.textContent = e.message
          lock(false)
        }
      }
    } catch (e) {
      preview.textContent = e.message
      lock(false)
    }
  }
}

export function pendingTask(task) {
  if (!task) return ''
  return `<section class="nd-notice stack" data-task>
    <b>结果待核对 · ${esc(task.id)}</b>
    <span>Agent 可能仍在执行版本 ${esc(task.version)}。收到回执后才会更新已部署版本。请勿重复部署。</span>
    <div><button data-query>查询任务结果</button></div>
    <div data-outcome role="status"></div>
  </section>`
}

export function bindTask(view, base, task, reload, refresh) {
  const section = view.querySelector('[data-task]')
  if (!section) return
  const query = section.querySelector('[data-query]')
  const outcome = section.querySelector('[data-outcome]')
  const run = async (dismiss = false) => {
    query.disabled = true
    outcome.textContent = '正在查询…'
    try {
      const result = await api(base + '/deployment-task', {method:'POST',body:{task_id:task.id,dismiss,confirm:dismiss}})
      if (!section.isConnected) return
      if (result.receipt?.task_id === task.id) {
        await refresh()
        await reload()
        return
      }
      outcome.innerHTML = `<p>尚无有效回执。等待 Agent 完成并回连后再查。若 Agent 已重启或版本过旧，请在节点核对实际配置和服务运行状态。</p>
        <label class="nd-confirm"><input type="checkbox">我已在节点确认任务不再执行并核对了实际配置。</label>
        <button class="del" data-dismiss disabled>关闭待确认任务，保留上次成功版本</button>`
      const checkbox = outcome.querySelector('input')
      const close = outcome.querySelector('button')
      checkbox.onchange = () => { close.disabled = !checkbox.checked }
      close.onclick = () => { if (checkbox.checked) run(true) }
    } catch (e) {
      outcome.textContent = e.message
    } finally {
      query.disabled = false
    }
  }
  query.onclick = () => run()
}
