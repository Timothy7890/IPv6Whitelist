import Foundation

/// Only the GUI resolves explicitly entered hostnames. The helper accepts literals only.
func canonicalDomain(_ input: String) -> String? {
    var text = input.trimmingCharacters(in: .whitespacesAndNewlines)
    if text.hasSuffix(".") { text.removeLast() }
    guard text.utf8.count <= 253, text.utf8.allSatisfy({ $0 < 128 }) else { return nil }
    let labels = text.split(separator: ".", omittingEmptySubsequences: false)
    guard labels.count > 1, let suffix = labels.last, suffix.contains(where: \.isLetter),
          labels.allSatisfy({ part in
              (1...63).contains(part.count) && part.first != "-" && part.last != "-" &&
                  part.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
          }) else { return nil }
    return text.lowercased()
}

func canonicalTarget(_ value: String) -> String? {
    canonicalHost(value) ?? canonicalDomain(value)
}

struct DNSQuery: Hashable, Sendable {
    let host: String
    init?(_ entry: WhitelistEntry) {
        guard let host = canonicalDomain(entry.address) else { return nil }
        self.host = host
    }

    struct Reply: Sendable {
        var addresses: [String] = []
        var issue: String?
    }

    func resolve(inspect: () -> ShadowDNS.Inspection = ShadowDNS.current,
                 ask: (ShadowDNS, String) -> [String] = { $0.query($1) }) -> Reply {
        guard let endpoint = inspect().endpoint else { return Reply(issue: "等待小火箭") }
        let answers = ask(endpoint, host)
        guard inspect().endpoint == endpoint else { return Reply(issue: "隧道已变化") }
        if answers.contains(where: { $0.hasPrefix("198.18.") || $0.hasPrefix("198.19.") }) {
            return Reply(issue: "虚拟 IP，改填 IPv4")
        }
        let usable = Set(answers.filter(isPublicDDNSAddress)).sorted()
        return Reply(addresses: usable, issue: usable.isEmpty ? "无公网 IPv4" : nil)
    }
}

func isPublicDDNSAddress(_ value: String) -> Bool {
    guard canonicalIPv4(value) == value else { return false }
    let bytes = value.split(separator: ".").compactMap { Int($0) }
    guard bytes.count == 4 else { return false }
    switch (bytes[0], bytes[1], bytes[2]) {
    case (10, _, _), (100, 64...127, _), (172, 16...31, _), (192, 168, _),
         (192, 0, 0), (192, 0, 2), (192, 88, 99), (198, 18...19, _),
         (198, 51, 100), (203, 0, 113): return false
    default: return true
    }
}

struct DNSResult: Equatable {
    var addresses: [String] = []
    var lastSuccess: Date?
    var nextCheck = Date.distantPast
    var failed = false
    var issue: String?

    mutating func update(_ answers: [String], now: Date, issue: String? = nil) {
        self.issue = issue
        failed = answers.isEmpty
        if !failed {
            addresses = answers
            lastSuccess = now
        } else if now.timeIntervalSince(lastSuccess ?? .distantPast) >= 300 {
            addresses = []
        }
        nextCheck = now.addingTimeInterval(failed ? 20 : 60)
    }
}

/// Prefer literals and one address per hostname before extra A records. Never
/// send a name, a duplicate, or more than 256 addresses to the route service.
func expandedHosts(_ entries: [WhitelistEntry], cache: [DNSQuery: DNSResult]) -> [String] {
    var targets = Set(entries.compactMap { canonicalHost($0.address) })
    let groups = entries.compactMap { DNSQuery($0) }.compactMap { cache[$0]?.addresses }
    for index in 0..<(groups.map(\.count).max() ?? 0) {
        for group in groups where index < group.count && targets.count < 256 {
            targets.insert(group[index])
        }
    }
    return targets.sorted()
}
