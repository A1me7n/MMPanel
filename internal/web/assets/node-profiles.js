// The single-node editor and the batch wizard offer the same protocol options.
export const protocols = new Map([
  ['vless', 'VLESS'], ['vmess', 'VMess'], ['trojan', 'Trojan'], ['shadowsocks', 'Shadowsocks'],
  ['socks', 'SOCKS5'], ['hysteria2', 'Hysteria2'], ['anytls', 'AnyTLS'], ['tuic', 'TUIC'],
  ['wireguard', 'WireGuard'], ['snell', 'Snell v4'], ['snell5', 'Snell v5'], ['shadowtls', 'Snell + ShadowTLS'],
])
export function core(p) {
  if (['anytls', 'tuic', 'hysteria2'].includes(p)) return 'sing-box'
  if (p === 'wireguard') return 'wg-quick'
  if (['snell', 'snell5', 'shadowtls'].includes(p)) return 'Snell'
  return 'Xray'
}
export const transportName = (p, t) => !t || t === 'tcp' ? portProtocol(p) : t.toUpperCase()
export const securityName = s => s === 'none' ? '无' : s.toUpperCase()
export const transportsFor = p => core(p) === 'Xray' ? ['tcp', 'ws', 'xhttp'] : ['tcp']
export const modesFor = p => ({
  vless:['reality', 'tls', 'none'], vmess:['tls', 'none'], shadowsocks:['none','tls'], socks:['none','tls'],
  snell:['none'], snell5:['none'], wireguard:['none'],
})[p] || ['tls']
export const maxPort = p => p === 'shadowtls' ? 65534 : 65535

// Presets only set the fields understood by the existing node editor.
// Keys, UUIDs and XHTTP paths are generated on the controller at save time.
export const profiles = [
  {
    id:'vision', title:'日常直连', caption:'VLESS · TCP · REALITY', icon:'servers',
    protocol:'vless', transport:'tcp', security:'reality', port:24443,
    detail:'适合 v2rayN / v2rayNG 的 Xray 内核。自动使用 Vision，无需自备域名和证书。节点地址应直连 VPS。'
  },
  {
    id:'xhttp', title:'XHTTP 直连', caption:'VLESS · XHTTP · REALITY', icon:'traffic',
    protocol:'vless', transport:'xhttp', security:'reality', port:24444,
    detail:'适合新版 Xray。路径留空会自动生成，使用 V2Ray 格式订阅。sing-box 格式会排除此节点，不能用普通 Cloudflare 橙云转发。'
  },
  {
    id:'ws', title:'域名接入', caption:'VLESS · WebSocket · TLS', icon:'domains',
    protocol:'vless', transport:'ws', security:'tls', port:8443,
    detail:'适合已有 HTTPS 域名的设备。需匹配证书，反向代理须支持 WebSocket 并保留路径。若启用 Cloudflare 代理，请核对 HTTPS 端口。'
  },
  {
    id:'trojan', title:'标准 TLS', caption:'Trojan · TCP · TLS', icon:'certs',
    protocol:'trojan', transport:'tcp', security:'tls', port:24445,
    detail:'适合支持 Trojan 的客户端。证书须覆盖 SNI，直连节点的域名请选择「仅 DNS」。'
  },
  {
    id:'hy2', title:'UDP 线路', caption:'Hysteria2 · QUIC · TLS', icon:'monitor',
    protocol:'hysteria2', transport:'tcp', security:'tls', port:24446,
    detail:'适合两端均支持 UDP 的网络。需要匹配证书和 Hysteria2 客户端，例如 sing-box。只用 Xray 内核请选 TCP 方案。'
  },
]

export function portProtocol(protocol) {
  if (['socks','shadowsocks'].includes(protocol)) return 'TCP + UDP'
  return ['hysteria2','tuic','wireguard'].includes(protocol) ? 'UDP' : 'TCP'
}

export function conflict(nodes, serverID, protocol, port, exceptID) {
  const network=portProtocol(protocol)
  const start=Number(port)
  const end=protocol==='shadowtls' ? start+1 : start
  return nodes.some(n=>n.id!==exceptID && n.server_id===serverID && n.enabled
    && n.port<=end && start<=n.port+(n.protocol==='shadowtls'?1:0)
    && (network==='TCP + UDP' || portProtocol(n.protocol).includes(network)))
}

export function proposedPort(profile, nodes, serverID) {
  const options=profile.id==='ws' ? [8443,2083,2087,2096,443,2053] : []
  // Avoid ports already claimed in the panel. Other software, security groups
  // and NAT mappings are not inventoried by the controller.
  for(const n of options) if(!conflict(nodes,serverID,profile.protocol,n))return n
  for(let n=profile.id==='ws'?24447:profile.port;n<=maxPort(profile.protocol);n++){
    if(!conflict(nodes,serverID,profile.protocol,n))return n
  }
  return ''
}

export function suggestedCert(certs, address, now=Date.now()) {
  const host=address.toLowerCase().replace(/^\[|\]$/g,'').replace(/\.$/,'')
  if(!host)return ''
  const valid=certs.filter(c=>c.not_after*1000>now && c.domain)
  const exact=valid.filter(c=>c.domain.toLowerCase()===host)
  const matches=exact.length ? exact : valid.filter(c=>c.domain.startsWith('*.') && host.includes('.') &&
    host.slice(host.indexOf('.')+1)===c.domain.slice(2).toLowerCase())
  return matches.length===1 ? matches[0].name : ''
}
