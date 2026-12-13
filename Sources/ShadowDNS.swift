import Foundation
import Darwin

// Match the current named network extension to its own synthetic DNS endpoint.
// Neither the interface number nor a resolver address is saved across reconnects.
struct ShadowDNS: Equatable, Sendable {
    let interface: String
    let index: UInt32
    let server: String

    struct Inspection: Equatable, Sendable {
        var endpoint: ShadowDNS?
        var conflicts: [String] = []
        var scoped: [String] = []
        var responds = false
        var ready: Bool { endpoint != nil && conflicts.isEmpty && responds }

        var message: String {
            guard let endpoint else { return "未确认 Shadowrocket 虚拟 DNS，请连接小火箭并检查 DNS 设置" }
            let path = endpoint.server + " · " + endpoint.interface
            if !conflicts.isEmpty {
                return "系统另有 DNS " + conflicts.joined(separator: "、") + "，请检查 VPN 或网络设置 · 小火箭 " + path
            }
            let note = scoped.isEmpty ? "" : " · 另有接口限定 DNS"
            return responds ? "默认 DNS 仅见 Shadowrocket · " + path + " · 已响应" + note :
                "Shadowrocket DNS 检查未通过 · " + path + "，请检查连接"
        }
        var detail: String {
            message + (scoped.isEmpty ? "" : "\n其他接口限定 DNS：" + scoped.joined(separator: "、")) +
                "\n只检查系统解析配置和小火箭的本地响应。无法核实代理上游或约束其他应用的独立解析。"
        }
    }

    static func inspect(ifconfig: String, dns: String) -> Inspection {
        let vpns = discoverVPNs(parseIfconfigBlocks(ifconfig))
        guard let vpn = selectedVPN("vpn:Shadowrocket", ipv4: true, candidates: vpns),
              let index = UInt32(exactly: vpn.index) else { return Inspection() }
        var mine = Set<String>(), other = Set<String>(), scoped = Set<String>()
        var limited = false, servers: [String] = [], owner = ""
        func finish() {
            for server in servers {
                if owner == "\(index) (\(vpn.name))", canonicalIPv4(server) == server,
                   server.hasPrefix("198.18.") || server.hasPrefix("198.19.") {
                    if !limited { mine.insert(server) }
                } else if limited { scoped.insert(server) }
                else { other.insert(server) }
            }
            servers = []
            owner = ""
        }
        for raw in dns.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("DNS configuration") {
                finish()
                limited = line != "DNS configuration"
            } else if line.hasPrefix("resolver #") { finish() }
            else if let delimiter = line.firstIndex(of: ":") {
                let value = line[line.index(after: delimiter)...].trimmingCharacters(in: .whitespaces)
                if line.hasPrefix("nameserver[") { servers.append(value) }
                if line.hasPrefix("if_index ") { owner = value }
            }
        }
        finish()
        let endpoint = mine.count == 1 ? mine.first.map { ShadowDNS(interface: vpn.name, index: index, server: $0) } : nil
        return Inspection(endpoint: endpoint, conflicts: other.sorted(), scoped: scoped.sorted())
    }

    static func current() -> Inspection {
        func read(_ tool: String, _ args: [String]) -> String {
            let result = BoundedCommandRunner.run(tool, args, timeout: 1.5, outputLimit: 524288)
            return result.code == 0 ? result.output : ""
        }
        return inspect(ifconfig: read("/sbin/ifconfig", ["-v"]), dns: read("/usr/sbin/scutil", ["--dns"]))
    }

    // A connected socket accepts replies only from this peer. Bind to the VPN
    // index before sending, even when a physical default route is present.
    func query(_ host: String) -> [String] {
        guard canonicalDomain(host) == host, if_nametoindex(interface) == index else { return [] }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return [] }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var bound = index
        guard setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &bound, socklen_t(MemoryLayout.size(ofValue: bound))) == 0 else { return [] }
        var peer = sockaddr_in()
        peer.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        peer.sin_family = sa_family_t(AF_INET)
        peer.sin_port = UInt16(53).bigEndian
        guard inet_pton(AF_INET, server, &peer.sin_addr) == 1 else { return [] }
        let connected = withUnsafePointer(to: &peer) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard connected == 0, if_nametoindex(interface) == index else { return [] }
        let packet = DNSPacket.question(host, id: UInt16.random(in: .min ... .max))
        guard packet.withUnsafeBytes({ send(fd, $0.baseAddress, $0.count, 0) }) == packet.count else { return [] }
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&event, 1, 1500) == 1 else { return [] }
        var bytes = [UInt8](repeating: 0, count: 4097)
        let n = bytes.withUnsafeMutableBytes { recv(fd, $0.baseAddress, $0.count, MSG_DONTWAIT) }
        guard n > 0, n < bytes.count, if_nametoindex(interface) == index else { return [] }
        return DNSPacket.addresses(Array(bytes.prefix(n)), question: packet)
    }
}

// One A question, no search domains, retransmission to another server or TCP fallback.
enum DNSPacket {
    static func question(_ name: String, id: UInt16) -> [UInt8] {
        var data: [UInt8] = [UInt8(id >> 8), UInt8(id & 255), 1,0, 0,1, 0,0, 0,0, 0,0]
        for label in name.split(separator: ".") {
            data.append(UInt8(label.utf8.count))
            data += label.utf8
        }
        return data + [0, 0,1, 0,1]
    }

    static func addresses(_ data: [UInt8], question: [UInt8]) -> [String] {
        func word(_ i: Int) -> Int { Int(data[i]) * 256 + Int(data[i+1]) }
        guard question.count > 16, data.count >= question.count,
              data.prefix(2) == question.prefix(2), word(2) & 0xfa0f == 0x8000,
              word(4) == 1, word(6) <= 128, data[12..<question.count] == question[12...] else { return [] }
        func name(_ cursor: inout Int) -> String? {
            var i = cursor, end: Int?, labels: [String] = []
            for _ in 0..<128 {
                guard i < data.count else { return nil }
                let count = Int(data[i])
                if count == 0 {
                    cursor = end ?? (i + 1)
                    return labels.joined(separator: ".").lowercased()
                }
                if count >= 192 {
                    guard i + 1 < data.count else { return nil }
                    let pointer = word(i) & 0x3fff
                    guard pointer >= 12, pointer < i else { return nil }
                    if end == nil { end = i + 2 }
                    i = pointer
                } else {
                    guard count <= 63, i + count < data.count else { return nil }
                    let bytes = data[(i+1)...(i+count)]
                    guard !bytes.contains(46), let label = String(bytes: bytes, encoding: .ascii) else { return nil }
                    labels.append(label)
                    i += count + 1
                }
            }
            return nil
        }
        var cursor = 12
        guard var host = name(&cursor) else { return [] }
        cursor += 4
        var records: [String: [String]] = [:], aliases: [String: String] = [:]
        for _ in 0..<word(6) {
            guard let owner = name(&cursor), cursor + 10 <= data.count else { return [] }
            let type = word(cursor), cls = word(cursor+2), length = word(cursor+8)
            cursor += 10
            let end = cursor + length
            guard end <= data.count else { return [] }
            if cls == 1 && type == 1 && length == 4 {
                records[owner, default: []].append(data[cursor..<end].map(String.init).joined(separator: "."))
            } else if cls == 1 && type == 5 {
                guard let next = name(&cursor), cursor == end, aliases[owner] == nil else { return [] }
                aliases[owner] = next
            }
            cursor = end
        }
        for _ in 0..<12 {
            guard let next = aliases[host] else { return records[host] ?? [] }
            host = next
        }
        return []
    }
}

// Serializes checks away from the GUI. The privileged helper never resolves
// names. Refresh configuration every poll, and probe on changes or on demand.
actor ShadowDNSMonitor {
    private var previous: ShadowDNS.Inspection?
    private var deadline: TimeInterval = 0

    func check(force: Bool = false) -> ShadowDNS.Inspection {
        var current = ShadowDNS.current()
        let now = ProcessInfo.processInfo.systemUptime
        if let previous, !force, now < deadline, previous.endpoint == current.endpoint,
           previous.conflicts == current.conflicts, previous.scoped == current.scoped { return previous }
        if let endpoint = current.endpoint {
            current.responds = !endpoint.query("example.com").isEmpty
        }
        previous = current
        deadline = now + (current.responds ? 60 : 15)
        return current
    }
}

func checkedPolicy(_ requested: PublicIPv6Policy, active: PublicIPv6Policy,
                   protectDNS: Bool, inspection: ShadowDNS.Inspection?) -> PublicIPv6Policy {
    // Never silently remove existing guards on a transient failure. Explicit
    // "system", pause and stop must always be possible, even with no DNS.
    if requested == .system || !protectDNS || inspection?.ready == true { return requested }
    return active
}
