import Foundation

let host = "edge.example.com"
precondition(canonicalTarget(" EDGE.example.COM. ") == host)
for text in ["localhost", "https://edge.example.com", "edge.example.com:123", "a..com", "-a.com",
             "example.org/path", "1.2.3.999", "host.com&name=x", "host.com\0"] {
    precondition(canonicalTarget(text) == nil, text)
}
let old = Data(#"{"id":"00000000-0000-0000-0000-000000000001","address":"2001:db8::2","name":"old","enabled":true,"sources":[]}"#.utf8)
let literal = try JSONDecoder().decode(WhitelistEntry.self, from: old)
precondition(literal.useAliDNS == nil && DNSQuery(literal) == nil)
let entry = WhitelistEntry(address: host, name: "vpn", useAliDNS: true)
let provider = DNSQuery(entry)!
let system = DNSQuery(WhitelistEntry(address: host, name: "vpn"))!
let json = """
{"Status":0,"TC":false,"Answer":[
{"name":"edge.example.com.","type":5,"data":"real.example.com."},
{"name":"real.example.com.","type":1,"data":"1.1.1.1"},
{"name":"real.example.com.","type":1,"data":"8.8.8.8"},
{"name":"real.example.com.","type":1,"data":"198.18.1.1"},
{"name":"unrelated.example.com.","type":1,"data":"9.9.9.9"}]}
"""
let answer = provider.parse(json)
precondition(answer == ["1.1.1.1","8.8.8.8"])
precondition(provider.parse(json.replacingOccurrences(of: "real.", with: "edge.")).isEmpty)
precondition(provider.parse(json.replacingOccurrences(of: "false", with: "true")).isEmpty)
precondition(system.parse("ip_address: 198.18.1.2\nip_address: 10.1.2.3\nip_address: 192.168.1.1").isEmpty)
precondition(system.parse("name: x\nip_address: 1.1.1.1\nip_address: 1.1.1.1\n") == ["1.1.1.1"])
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
print("PASS DDNS input, legacy data, CNAME, system DNS, fake IP filtering, rotation, expiry, recovery and limit")
