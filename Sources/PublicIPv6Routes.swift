import Foundation

// Only these six fixed prefixes may be managed. Reject routes split 2000::/3
// into /4s. VPN /5s override those and a WireGuard /3, but never host /128s.
// No CIDR, gateway, or utun number is accepted from the client.
private struct PublicRule: Equatable {
    let base: String
    let vpn: VPNInterface?
    var length: String { vpn == nil ? "4" : "5" }
    var prefix: String { base + "/" + length }
    static let guards = ["2000::", "3000::"].map { PublicRule(base: $0, vpn: nil) }
    static func forwarding(_ vpn: VPNInterface) -> [PublicRule] {
        ["2000::", "2800::", "3000::", "3800::"].map { PublicRule(base: $0, vpn: vpn) }
    }

    func arguments(add: Bool) -> [String] {
        var args = ["-n", add ? "add" : "delete", "-inet6", "-net", base, "-prefixlen", length]
        if let vpn { args += ["-interface", vpn.name] }
        else { args += ["::1", "-reject"] }
        // RTF_PROTO1 is an additional marker, never sufficient proof of ownership.
        if add { args += ["-static", "-proto1"] }
        return args
    }

    func matches(_ route: RouteRecord) -> Bool {
        let flags = route.flags
        guard route.destination == prefix, flags.contains("U"), flags.contains("S"), flags.contains("1"),
              !flags.contains("I"), !flags.contains("H"), !flags.contains("B") else { return false }
        if let vpn {
            return route.interface == vpn.name && (route.gateway == vpn.link || route.gateway == vpn.name)
                && !flags.contains("G") && !flags.contains("R")
        }
        return route.interface == "lo0" && route.gateway == "::1" && flags.contains("R")
    }

    func existing(in routes: [RouteRecord]) -> [RouteRecord] {
        routes.filter { $0.destination == prefix && !$0.flags.contains("I") }
    }
}

private struct PolicyFailure: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

final class PublicIPv6Routes {
    private let run: (String, [String]) -> CommandResult
    private var owned: [String: PublicRule] = [:]
    var isEmpty: Bool { owned.isEmpty }
    init(run: @escaping (String, [String]) -> CommandResult) { self.run = run }

    // Do not delete a replacement route, even if it occupies the same prefix.
    private func remove(_ rule: PublicRule, read: () throws -> [RouteRecord]) throws {
        let exact = rule.existing(in: try read())
        guard exact.count == 1, rule.matches(exact[0]) else {
            owned[rule.prefix] = nil
            if !exact.isEmpty { throw PolicyFailure("保留已被其他程序更改的路由 " + rule.prefix) }
            return
        }
        let result = run("/sbin/route", rule.arguments(add: false))
        if rule.existing(in: try read()).contains(where: rule.matches) {
            throw PolicyFailure((result.timedOut ? "撤销超时 " : "未能撤销 ") + rule.prefix)
        }
        owned[rule.prefix] = nil
    }

    private func retire(except desired: [PublicRule], forwarding: Bool,
                        read: () throws -> [RouteRecord]) -> [String] {
        var failures: [String] = []
        for rule in Array(owned.values) where (rule.vpn != nil) == forwarding && !desired.contains(rule) {
            do { try remove(rule, read: read) }
            catch { failures.append(error.localizedDescription) }
        }
        return failures
    }

    // Preflight a whole group. A conflict or partial installation rolls back
    // this group only, so losing a VPN cannot tear down its reject routes.
    private func apply(_ desired: [PublicRule], forwarding: Bool,
                       read: () throws -> [RouteRecord]) -> [String] {
        var failures = retire(except: desired, forwarding: forwarding, read: read)
        guard failures.isEmpty, !desired.isEmpty else { return failures }
        let current: [RouteRecord]
        do { current = try read() }
        catch { return [error.localizedDescription] }  // Keep the last known group on transient read failures.
        do {
            for rule in desired {
                let exact = rule.existing(in: current)
                if exact.isEmpty { owned[rule.prefix] = nil; continue }
                guard exact.count == 1, owned[rule.prefix] == rule, rule.matches(exact[0]) else {
                    owned[rule.prefix] = nil
                    throw PolicyFailure("路由冲突，保留已有的 " + rule.prefix)
                }
            }
            for rule in desired where owned[rule.prefix] == nil {
                if let vpn = rule.vpn {
                    let live = run("/sbin/ifconfig", ["-v"])
                    guard live.status == 0, !live.timedOut,
                          selectedVPN(vpn.mode, ipv4: false,
                                      candidates: discoverVPNs(parseIfconfigBlocks(live.output))) == vpn else {
                        throw PolicyFailure("VPN 已变化，等待重新识别")
                    }
                }
                guard rule.existing(in: try read()).isEmpty else {
                    throw PolicyFailure("安装前路由已变化 " + rule.prefix)
                }
                let result = run("/sbin/route", rule.arguments(add: true))
                guard result.status == 0 && !result.timedOut else {
                    throw PolicyFailure("添加路由失败 " + rule.prefix)
                }
                owned[rule.prefix] = rule
                let exact = rule.existing(in: try read())
                guard exact.count == 1, rule.matches(exact[0]) else {
                    throw PolicyFailure("未能验证路由 " + rule.prefix)
                }
            }
        } catch {
            failures.append(error.localizedDescription)
            failures += retire(except: [], forwarding: forwarding, read: read)
        }
        return failures
    }

    func reconcile(_ policy: PublicIPv6Policy, vpns: [VPNInterface], whitelist: Set<String>,
                   read: () throws -> [RouteRecord]) -> PublicIPv6Status {
        var status = PublicIPv6Status(policy: policy)
        if policy == .system && isEmpty { return status }
        var tunnel: VPNInterface?
        var protect = false
        switch policy {
        case .system: break
        case .reject: protect = true
        case .vpn(let mode, let strict):
            protect = strict
            tunnel = selectedVPN(mode, ipv4: false, candidates: vpns)
        }
        var failures: [String] = []
        // Add guards before redirection; remove them last on shutdown.
        if protect { failures += apply(PublicRule.guards, forwarding: false, read: read) }
        failures += apply(tunnel.map(PublicRule.forwarding) ?? [], forwarding: true, read: read)
        if !protect { failures += apply([], forwarding: false, read: read) }

        do {
            let routes = try read()
            for rule in owned.values {
                let exact = rule.existing(in: routes)
                guard exact.count == 1, rule.matches(exact[0]) else {
                    failures.append("路由发生变化 " + rule.prefix)
                    continue
                }
                if rule.vpn == nil { status.rejected += 1 }
                else { status.forwarded += 1 }
            }
            if status.forwarded == 4 { status.interface = tunnel?.name }
            if policy != .system {
                let length = status.forwarded == 4 ? 5 : 4
                status.exceptions = routes.filter { row in
                    guard let first = row.destination.first, first == "2" || first == "3",
                          !row.flags.contains("I"), !row.flags.contains("W"),
                          !row.flags.contains("L") || row.flags.contains("S"),
                          owned[row.destination] == nil else { return false }
                    let parts = row.destination.split(separator: "/")
                    if parts.count == 2, let bits = Int(parts[1]), bits <= length { return false }
                    if let host = canonicalIPv6(row.destination), whitelist.contains(host) { return false }
                    return true
                }.count
            }
        } catch { failures.append(error.localizedDescription) }
        if !failures.isEmpty {
            status.warning = failures[0] + " · VPN 路由 \(status.forwarded)/4，拒绝路由 \(status.rejected)/2"
        }
        return status
    }
}
