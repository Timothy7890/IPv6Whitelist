import Foundation
import Darwin

/// A single routable IPv6 host only; no interface zone, subnet, DNS name or IPv4 tunnel literal.
func canonicalIPv6(_ input: String) -> String? {
    var value = input.trimmingCharacters(in: .whitespacesAndNewlines)
    if value.hasSuffix("/128") { value.removeLast(4) }
    if value.hasPrefix("[") && value.hasSuffix("]") {
        value.removeFirst()
        value.removeLast()
    }
    guard !value.isEmpty, !value.contains("%"), !value.contains("/"),
          !value.contains("\0") else { return nil }
    var parsed = in6_addr()
    guard value.withCString({ inet_pton(AF_INET6, $0, &parsed) }) == 1 else { return nil }
    let bytes = withUnsafeBytes(of: parsed) { Array($0) }
    // ::/96 includes unspecified, loopback and legacy IPv4-compatible addresses.
    guard !bytes.prefix(12).allSatisfy({ $0 == 0 }),
          !(bytes.prefix(10).allSatisfy({ $0 == 0 }) && bytes[10] == 255 && bytes[11] == 255),
          bytes[0] != 255,
          // Link-local hosts require a zone and already have on-link routes; do not install gateway routes for them.
          !(bytes[0] == 254 && (bytes[1] & 0xc0) == 0x80) else { return nil }
    var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    guard inet_ntop(AF_INET6, &parsed, &output, socklen_t(output.count)) != nil else { return nil }
    return String(cString: output)
}

let ipv6ValidationExplanation = "请输入单个 IPv6 地址（可带方括号或 /128）。不接受域名、其他网段、带 % 接口的地址、链路本地地址、未指定地址、回环、多播或 IPv4 映射/兼容地址。"

/// Accept only a dotted-quad unicast host. Never pass user text to route(8).
func canonicalIPv4(_ input: String) -> String? {
    var host = input.trimmingCharacters(in: .whitespacesAndNewlines)
    if host.hasSuffix("/32") { host.removeLast(3) }
    guard !host.contains("\0"), host.utf8.count <= 15 else { return nil }
    var parsed = in_addr()
    guard inet_pton(AF_INET, host, &parsed) == 1 else { return nil }
    let value = UInt32(bigEndian: parsed.s_addr)
    let first = value >> 24
    guard first > 0, first != 127, first < 224, value >> 16 != 0xa9fe else { return nil }
    return host
}

func canonicalHost(_ input: String) -> String? {
    input.contains(":") ? canonicalIPv6(input) : canonicalIPv4(input)
}

func directRule(_ address: String) -> String {
    "IP-CIDR,\(address)/\(address.contains(":") ? 128 : 32),DIRECT,no-resolve"
}
