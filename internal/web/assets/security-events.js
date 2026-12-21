const labels = new Map([
  ['component_requested','已请求组件变更'],['component_verified','组件版本已核验'],['component_unconfirmed','组件变更结果待核对'],
  ['component_stale','组件状态已变化'],['component_package','组件安装包校验失败'],['component_config','组件配置校验失败'],
  ['component_write','组件文件准备失败'],['component_restored','组件变更失败，已恢复'],['component_recovery','组件恢复待核对'],
  ['alert_retry','重试投递通知'],['file_read','读取 VPS 文件'],['file_change','变更 VPS 文件'],['file_pending','请求写入 VPS 文件'],['file_failed','VPS 文件操作未确认'],
  ['deploy_unconfirmed','部署结果待核对'],['deploy_task_closed','手工关闭待确认任务'],['deploy_draft_restored','历史版本已还原到草稿'],
  ['backup_schedule','调整自动备份'],['backup_run','发起加密备份'],['backup_success','加密备份完成'],['backup_failed','加密备份失败'],['backup_fetch','获取加密备份'],
  ['subscription_access','修改订阅设置'],['device_added','创建设备订阅'],['device_revoked','撤销设备订阅'],['subscription_activity','订阅访问异常'],
  ['quality_config','调整线路测试'],['quality_run','批量测试线路'],
  ['login_ok','登录成功'],['login_fail','验证失败'],['login_blocked','验证失败 · 临时封禁'],
  ['password_reset_local','主控本机重置管理员密码'],['password_changed','管理员修改密码'],
  ['session_revoked','注销其他会话'],['totp_enabled','开启两步验证'],['totp_disabled','停用两步验证'],
  ['security_alerts_changed','调整安全通知'],['notification_channels','修改通知渠道'],['ip_unbanned','解除 IP 封禁'],
  ['backup_download','已请求下载数据库快照'],['restore_pending','已安排数据库恢复'],
  ['allowlist_enabled','启用或更新 IP 白名单'],['allowlist_disabled','停用管理 IP 白名单'],['allowlist_disabled_local','主控本机停用 IP 白名单'],
  ['agent_permissions_changed','调整 Agent 权限'],['agent_token_rotated','轮换 Agent 令牌'],['subscription_rotated','轮换订阅链接'],
  ['cf_token_saved','保存 Cloudflare 令牌'],['cf_token_removed','移除 Cloudflare 令牌'],
  ['server_deleted','删除服务器'],['deploy_requested','已请求节点部署'],['deploy_verified','节点部署成功'],['deploy_failed','节点部署未完成'],
  ['firewall_requested','已请求防火墙变更'],['firewall_verified','防火墙变更已核验'],['firewall_unconfirmed','防火墙变更未确认'],
  ['vps_service_requested','已请求服务操作'],['vps_service_verified','服务状态已核验'],['vps_service_unconfirmed','服务操作未确认'],
  ['terminal_requested','已申请 SSH 终端'],['terminal_opened','SSH 终端已连接'],['terminal_failed','SSH 终端连接失败'],['terminal_closed','SSH 终端已断开'],
  ['agent_update_requested','已申请升级 Agent'],['agent_update_verified','Agent 升级已验证'],['agent_update_previous','Agent 已回到旧版'],
  ['agent_update_rejected','Agent 升级已中止'],['agent_update_unconfirmed','Agent 升级结果待确认'],
  ['panel_restart','重启主控 Web 服务'],['tunnel_loopback','主控切换至回环'],['update_pending','主控更新已就绪'],['update_failed','主控更新失败']
])
export const eventLabel = e => labels.get(e.kind) || e.kind
export function eventDetail(e) {
  if (e.kind==='login_fail') return e.detail?.endsWith('totp')?'两步验证码无效':'身份核验失败'
  if (e.kind==='login_ok') return e.detail==='new_ip'?'近 30 天首次使用该 IP':''
  return labels.has(e.kind) ? e.detail || '' : ''
}
export function eventGroup(kind) {
  if (/^(login_|totp_|session_|password_)/.test(kind)) return 'identity'
  if (/^(terminal_|firewall_|deploy_|vps_service_|agent_update_|server_deleted|file_|component_|quality_)/.test(kind)) return 'operations'
  if (/token|^subscription_|^device_/.test(kind)) return 'credentials'
  return 'settings'
}
