import assert from 'node:assert/strict'
import test from 'node:test'
import {
  profiles, portProtocol, conflict, proposedPort, suggestedCert,
} from '../internal/web/assets/node-profiles.js'

const byID = new Map(profiles.map(p => [p.id, p]))
const inbound = (port, protocol = 'vless', overrides = {}) =>
  ({ id: port, server_id: 1, protocol, port, enabled: true, ...overrides })

test('recommended profiles use the expected editor fields and explain each choice', () => {
  assert.equal(byID.size, profiles.length)
  const expected = {
    vision: ['vless', 'tcp', 'reality', 'TCP'],
    xhttp: ['vless', 'xhttp', 'reality', 'TCP'],
    ws: ['vless', 'ws', 'tls', 'TCP'],
    trojan: ['trojan', 'tcp', 'tls', 'TCP'],
    // The editor sends tcp as a placeholder. sing-box selects QUIC by protocol.
    hy2: ['hysteria2', 'tcp', 'tls', 'UDP'],
  }
  for (const [id, fields] of Object.entries(expected)) {
    const p = byID.get(id)
    assert.ok(p?.title.trim() && p.caption.trim() && p.detail.trim(), id)
    assert.deepEqual([p.protocol, p.transport, p.security, portProtocol(p.protocol)], fields, id)
    assert.ok(Number.isInteger(p.port) && p.port > 0 && p.port <= 65535)
    assert.equal(proposedPort(p, [], 1), p.port)
  }
})

test('conflicts involve enabled listeners on the chosen VPS, excluding the edited node', () => {
  const nodes = [inbound(443), inbound(444, 'vless', { enabled: false })]
  assert.equal(conflict(nodes, 1, 'trojan', '443'), true)
  assert.equal(conflict(nodes, 1, 'vless', '443', 443), false)
  assert.equal(conflict(nodes, 2, 'vless', '443'), false)
  assert.equal(conflict(nodes, 1, 'trojan', 444), false)
  for (const protocol of ['hysteria2', 'tuic', 'wireguard']) {
    assert.equal(conflict(nodes, 1, protocol, 443), false)
    assert.equal(conflict([inbound(443, protocol)], 1, 'hysteria2', 443), true)
  }
})

test('SOCKS and Shadowsocks reserve TCP and UDP regardless of creation order', () => {
  const hy2 = byID.get('hy2')
  for (const both of ['socks', 'shadowsocks']) {
    assert.equal(portProtocol(both), 'TCP + UDP')
    for (const other of ['trojan', 'hysteria2', 'shadowsocks']) {
      assert.equal(conflict([inbound(443, both)], 1, other, 443), true)
      assert.equal(conflict([inbound(443, other)], 1, both, 443), true)
    }
    assert.equal(proposedPort(hy2, [inbound(hy2.port, both)], 1), hy2.port + 1)
  }
})

test('ShadowTLS reserves its local backend port in both directions', () => {
  assert.equal(conflict([inbound(443, 'shadowtls')], 1, 'trojan', 444), true)
  assert.equal(conflict([inbound(444)], 1, 'shadowtls', 443), true)
  assert.equal(conflict([inbound(443, 'shadowtls')], 1, 'hysteria2', 444), false)
})

test('WebSocket tries the supported HTTPS ports including 2053 before a direct port', () => {
  const ws = byID.get('ws')
  const occupied = []
  for (const port of [8443, 2083, 2087, 2096, 443, 2053]) {
    assert.equal(proposedPort(ws, occupied, 1), port)
    occupied.push(inbound(port))
  }
  assert.equal(proposedPort(ws, [...occupied, inbound(24447)], 1), 24448)
})

test('port suggestions skip occupied ports without exceeding 65535', () => {
  const p = { ...byID.get('vision'), port: 65534 }
  const nodes = [inbound(65534), inbound(65535, 'hysteria2')]
  assert.equal(proposedPort(p, nodes, 1), 65535)
  assert.equal(proposedPort(p, [...nodes, inbound(65535, 'trojan')], 1), '')
})

const now = 1_800_000_000_000
const cert = (name, domain, not_after = now / 1000 + 1) => ({ name, domain, not_after })
const exact = cert('exact', 'node.example.com')
const wildcard = cert('wildcard', '*.EXAMPLE.com')

test('certificate suggestions prefer a unique unexpired exact match and normalize addresses', () => {
  assert.equal(suggestedCert([wildcard, exact], 'NODE.example.com.', now), 'exact')
  assert.equal(suggestedCert([cert('ipv6', '2001:db8::1')], '[2001:DB8::1]', now), 'ipv6')
  assert.equal(suggestedCert([exact, wildcard], exact.domain, now + 1000), '')
  const expired = cert('expired', exact.domain, now / 1000 - 1)
  assert.equal(suggestedCert([expired, wildcard], exact.domain, now), 'wildcard')
  assert.equal(suggestedCert([cert('unknown', exact.domain, 0)], exact.domain, now), '')
})

test('wildcards cover one label only and ambiguous matches require manual selection', () => {
  for (const host of ['', 'example.com', 'a.b.example.com', 'notexample.com', 'other.test']) {
    assert.equal(suggestedCert([wildcard], host, now), '', host)
  }
  const another = cert('other', exact.domain)
  assert.equal(suggestedCert([wildcard, exact, another], exact.domain, now), '')
  assert.equal(suggestedCert([wildcard, cert('other', wildcard.domain)], exact.domain, now), '')
})
