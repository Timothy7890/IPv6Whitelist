import Foundation

let host = "edge.example.com"
precondition(canonicalTarget(" EDGE.example.COM. ") == host)
for text in ["localhost", "https://edge.example.com", "edge.example.com:123", "a..com", "-a.com",
             "example.org/path", "1.2.3.999", "host.com&name=x", "host.com\0"] {
    precondition(canonicalTarget(text) == nil, text)
}
let old = Data(#"{"id":"00000000-0000-0000-0000-000000000001","address":"2001:db8::2","name":"old","enabled":true,"sources":[]}"#.utf8)
let literal = try JSONDecoder().decode(WhitelistEntry.self, from: old)
precondition(DNSQuery(literal) == nil)
let legacy = Data(#"{"id":"00000000-0000-0000-0000-000000000002","address":"edge.example.com","name":"vpn","enabled":true,"sources":[],"useAliDNS":true}"#.utf8)
let entry = try JSONDecoder().decode(WhitelistEntry.self, from: legacy)
let provider = DNSQuery(entry)!
let vpn = """
utun13: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280 index 42
    inet 198.18.0.1 --> 198.18.0.1 netmask 0xffffff00
    agent domain:NetworkExtension type:VPN flags:0x3 desc:"VPN: Shadowrocket"
"""
let resolvers = """
DNS configuration
resolver #1
  nameserver[0] : 198.18.0.2
  if_index : 42 (utun13)
resolver #2
  nameserver[0] : 198.18.0.2
  if_index : 42 (utun13)
DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 192.0.2.1
  if_index : 7 (en0)
"""
var ready = ShadowDNS.inspect(ifconfig: vpn, dns: resolvers)
precondition(!ready.ready && ready.scoped == ["192.0.2.1"])
ready.responds = true
precondition(ready.ready && ready.endpoint?.interface == "utun13")
let extra = resolvers.replacingOccurrences(of: "resolver #2", with: "resolver #3\n nameserver[0] : 2001:db8::53\nresolver #2")
var conflict = ShadowDNS.inspect(ifconfig: vpn, dns: extra)
conflict.responds = true
precondition(!conflict.ready && conflict.conflicts == ["2001:db8::53"])
for invalid in ["", resolvers.replacingOccurrences(of:"42 (utun13)", with:"41 (utun13)"),
                resolvers.replacingOccurrences(of:"198.18.0.2", with:"9.9.9.9"),
                resolvers.replacingOccurrences(of:"utun13", with:"utun9")] {
    precondition(ShadowDNS.inspect(ifconfig: vpn, dns: invalid).endpoint == nil)
}
precondition(ShadowDNS.inspect(ifconfig: vpn + "\n" + vpn.replacingOccurrences(of:"utun13",with:"utun12"), dns: resolvers).endpoint == nil)
let policy = PublicIPv6Policy.vpn(mode: "vpn:Shadowrocket", protect: true)
precondition(checkedPolicy(.reject, active: .system, protectDNS:true, inspection: conflict) == .system)
precondition(checkedPolicy(policy, active: .reject, protectDNS:true, inspection: nil) == .reject)
precondition(checkedPolicy(.system, active: policy, protectDNS:true, inspection: conflict) == .system)
precondition(checkedPolicy(policy, active: .system, protectDNS:true, inspection: ready) == policy)
precondition(checkedPolicy(.reject, active: .system, protectDNS:false, inspection: nil) == .reject)
precondition(provider.resolve(inspect: { .init() }, ask: { _,_ in fatalError("unexpected DNS fallback") }).addresses.isEmpty)
let answer = provider.resolve(inspect: { ready }, ask: { endpoint, name in
    precondition(endpoint == ready.endpoint && name == host)
    return ["1.1.1.1", "1.1.1.1", "8.8.8.8", "192.168.1.1", "127.0.0.1"]
}).addresses
precondition(answer == ["1.1.1.1","8.8.8.8"])
var sequence = [ready, ShadowDNS.Inspection()]
precondition(provider.resolve(inspect: { sequence.removeFirst() }, ask: { _,_ in ["1.1.1.1"] }).addresses.isEmpty)
precondition(provider.resolve(inspect: { ready }, ask: { _,_ in ["198.19.0.1","1.1.1.1"] }).addresses.isEmpty)
let q = DNSPacket.question(host, id: 65535)
var reply = q
reply[2] = 0x81
reply[3] = 0x80
reply[7] = 2
reply += [192,12,0,5,0,1,0,0,0,30,0,7,4,114,101,97,108,192,17]
reply += [192,UInt8(q.count+12),0,1,0,1,0,0,0,30,0,4,1,1,1,1]
precondition(DNSPacket.addresses(reply, question:q) == ["1.1.1.1"])
for n in reply.indices { precondition(DNSPacket.addresses(Array(reply.prefix(n)), question:q).isEmpty) }
for i in [0,1,3,13] {
    var altered = reply
    altered[i] ^= 1
    precondition(DNSPacket.addresses(altered, question:q).isEmpty)
}
var cyclic = reply
cyclic[q.count+1] = UInt8(q.count)
precondition(DNSPacket.addresses(cyclic, question:q).isEmpty)
var value = DNSResult()
let now = Date()
value.update(answer, now: now)
let other = WhitelistEntry(address: "8.8.8.8", name: "static")
precondition(expandedHosts([entry, literal, other], cache: [provider:value]) == ["1.1.1.1", "2001:db8::2", "8.8.8.8"])
value.update(["9.9.9.9"], now: now)
precondition(expandedHosts([entry, literal], cache: [provider:value]) == ["2001:db8::2","9.9.9.9"])
value.update([], now: now.addingTimeInterval(60))
precondition(value.failed && value.addresses == ["9.9.9.9"])
value.update([], now: now.addingTimeInterval(300))
precondition(value.addresses.isEmpty)
value.update(answer, now: now)
precondition(!value.failed)
let many = (1...255).map { WhitelistEntry(address:"2001:db8::" + String($0,radix:16),name:"fixed") }
precondition(expandedHosts(many + [entry], cache: [provider:value]).count == 256)
print("PASS DDNS input, legacy data, Shadowrocket preflight, conflicts, no fallback, packet parsing, CNAME, fake IP filtering, rotation, expiry, recovery and limit")
