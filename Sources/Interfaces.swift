import Foundation
import Darwin

// Which physical network interface the whitelist routes leave through.
// Shared by the app (picker, read-only status) and the root helper.

/// A usable global/ULA IPv6 address of an interface and its on-link prefix.
struct IPv6Prefix: Codable, Equatable {
    var address: String
    var prefixLength: Int
}

/// A physical en* interface as seen by `ifconfig` plus its hardware-port name.
struct NetInterface: Codable, Equatable, Identifiable {
    var name: String          // en0, en9 …
    var label: String         // "Wi-Fi", "AX88179B", "USB 10/100/1000 LAN" …
    var isWiFi: Bool
    var active: Bool          // link up (status: active)
    var prefixes: [IPv6Prefix] = []
    var gateway: String? = nil // IPv6 default router on this interface (helper only)
    var id: String { name }
    var hasIPv6: Bool { active && !prefixes.isEmpty }
}

/// "auto" picks a wired interface with IPv6 first, then Wi-Fi.
let automaticInterfaceMode = "auto"

/// Only physical Ethernet/Wi-Fi style names are ever accepted: en0 … en999.
func isPhysicalInterfaceName(_ value: String) -> Bool {
    guard value.hasPrefix("en"), value.count >= 3, value.count <= 5 else { return false }
    return value.dropFirst(2).allSatisfy { $0.isASCII && $0.isNumber }
}

func isValidInterfaceMode(_ value: String) -> Bool {
    value == automaticInterfaceMode || isPhysicalInterfaceName(value)
}

private func addressBytes(_ value: String) -> [UInt8]? {
    var parsed = in6_addr()
    guard value.withCString({ inet_pton(AF_INET6, $0, &parsed) }) == 1 else { return nil }
    return withUnsafeBytes(of: parsed) { Array($0) }
}

/// Splits `ifconfig` output (all interfaces) into one text block per interface.
func parseIfconfigBlocks(_ text: String) -> [String: String] {
    var blocks: [String: String] = [:]
    var current: String?
    var lines: [String] = []
    func flush() { if let current { blocks[current] = lines.joined(separator: "\n") + "\n" } }
    for line in text.components(separatedBy: "\n") {
        if let first = line.first, first != "\t", first != " ", let colon = line.firstIndex(of: ":") {
            flush()
            current = String(line[..<colon])
            lines = [line]
        } else if current != nil {
            lines.append(line)
        }
    }
    flush()
    return blocks
}

func interfaceIsActive(_ block: String) -> Bool {
    block.components(separatedBy: "\n").first?.contains("<UP,") == true &&
        block.split(whereSeparator: \.isNewline).contains { $0.trimmingCharacters(in: .whitespaces) == "status: active" }
}

/// Global or ULA addresses that are usable now (not tentative/duplicated/deprecated/detached).
func usableIPv6Prefixes(_ block: String) -> [IPv6Prefix] {
    var out: [IPv6Prefix] = []
    for line in block.split(whereSeparator: \.isNewline) {
        let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
        guard fields.count > 1, fields[0] == "inet6",
              !fields.contains("tentative"), !fields.contains("duplicated"),
              !fields.contains("deprecated"), !fields.contains("detached"),
              let address = canonicalIPv6(fields[1]), let bytes = addressBytes(address),
              (bytes[0] & 0xe0) == 0x20 || (bytes[0] & 0xfe) == 0xfc else { continue }
        var length = 64
        if let i = fields.firstIndex(of: "prefixlen"), i + 1 < fields.count, let n = Int(fields[i + 1]), (1...128).contains(n) {
            length = n
        }
        if !out.contains(where: { $0.address == address }) { out.append(IPv6Prefix(address: address, prefixLength: length)) }
    }
    return out
}

/// `networksetup -listallhardwareports` → device name to hardware-port name.
func parseHardwarePorts(_ text: String) -> [String: String] {
    var out: [String: String] = [:]
    var port: String?
    for raw in text.components(separatedBy: "\n") {
        let line = raw.trimmingCharacters(in: .whitespaces)
        if line.hasPrefix("Hardware Port:") {
            port = line.dropFirst("Hardware Port:".count).trimmingCharacters(in: .whitespaces)
        } else if line.hasPrefix("Device:"), let port {
            let device = line.dropFirst("Device:".count).trimmingCharacters(in: .whitespaces)
            if isPhysicalInterfaceName(device) { out[device] = port }
        }
    }
    return out
}

/// Whether address lies inside one of the interface's on-link prefixes, i.e.
/// the host is on the same LAN and needs no router (and no host route).
func isOnLink(_ address: String, prefixes: [IPv6Prefix]) -> Bool {
    guard let target = addressBytes(address) else { return false }
    for prefix in prefixes {
        guard prefix.prefixLength < 128, let local = addressBytes(prefix.address) else { continue }
        let full = prefix.prefixLength / 8, rest = prefix.prefixLength % 8
        if target[..<full] != local[..<full] { continue }
        if rest > 0 {
            let mask = UInt8(0xff) << (8 - rest)
            if target[full] & mask != local[full] & mask { continue }
        }
        return true
    }
    return false
}

/// Physical interfaces in a stable order: Wi-Fi last, the rest by number.
func discoverInterfaces(ifconfig: String, hardwarePorts: String) -> [NetInterface] {
    let blocks = parseIfconfigBlocks(ifconfig)
    let ports = parseHardwarePorts(hardwarePorts)
    var out: [NetInterface] = []
    for (name, block) in blocks where isPhysicalInterfaceName(name) {
        // Interfaces without a hardware port (Apple-internal en* like AWDL
        // helpers or Thunderbolt bridge members) are never offered.
        guard let label = ports[name] else { continue }
        let wifi = label.localizedCaseInsensitiveContains("Wi-Fi") || label.localizedCaseInsensitiveContains("AirPort")
        out.append(NetInterface(name: name, label: label, isWiFi: wifi, active: interfaceIsActive(block),
                                prefixes: usableIPv6Prefixes(block)))
    }
    func number(_ n: String) -> Int { Int(n.dropFirst(2)) ?? 9999 }
    return out.sorted { a, b in a.isWiFi != b.isWiFi ? !a.isWiFi : number(a.name) < number(b.name) }
}

/// The interface routes should use. Only interfaces that have IPv6 and a
/// default router (gateway) qualify; "auto" prefers wired over Wi-Fi.
func pickInterface(mode: String, candidates: [NetInterface]) -> NetInterface? {
    let usable = candidates.filter { $0.hasIPv6 && $0.gateway != nil }
    if mode == automaticInterfaceMode {
        return usable.first { !$0.isWiFi } ?? usable.first { $0.isWiFi }
    }
    return usable.first { $0.name == mode }
}
