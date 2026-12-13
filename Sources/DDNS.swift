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
    let aliDNS: Bool

    init?(_ entry: WhitelistEntry) {
        guard let host = canonicalDomain(entry.address) else { return nil }
        self.host = host
        self.aliDNS = entry.useAliDNS == true
    }

    private struct Reply: Decodable {
        struct Record: Decodable { let name: String; let type: Int; let data: String }
        let Status: Int
        let TC: Bool?
        let Answer: [Record]?
    }

    func parse(_ text: String) -> [String] {
        var answers: [String] = []
        if aliDNS {
            guard let reply = try? JSONDecoder().decode(Reply.self, from: Data(text.utf8)),
                  reply.Status == 0, reply.TC != true, let records = reply.Answer else { return [] }
            var current = host
            var visited = Set<String>()
            for _ in 0..<12 {
                guard visited.insert(current).inserted else { return [] }
                let matching = records.filter { canonicalDomain($0.name) == current }
                let aliases = matching.filter { $0.type == 5 }
                if aliases.isEmpty {
                    answers = matching.filter { $0.type == 1 }.map(\.data)
                    break
                }
                guard aliases.count == 1, let next = canonicalDomain(aliases[0].data) else { return [] }
                current = next
            }
        } else {
            for line in text.split(whereSeparator: \.isNewline) {
                let fields = line.split(whereSeparator: \.isWhitespace)
                if fields.first == "ip_address:" { answers += fields.dropFirst().map(String.init) }
            }
        }
        return Set(answers.filter(isPublicDDNSAddress)).sorted()
    }

    func resolve() -> [String] {
        let result: ExecutedCommand
        if aliDNS {
            // No redirects or curl configuration. No credentials or DDNS updates.
            result = BoundedCommandRunner.run("/usr/bin/curl",
                ["-q", "--fail", "--silent", "--max-time", "6",
                 "https://dns.alidns.com/resolve?name=\(host)&type=A"], timeout: 8, outputLimit: 65536)
        } else {
            result = BoundedCommandRunner.run("/usr/bin/dscacheutil",
                ["-q", "host", "-a", "name", host], timeout: 8, outputLimit: 65536)
        }
        return result.code == 0 ? parse(result.output) : []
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

    mutating func update(_ answers: [String], now: Date) {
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
