import Foundation
import Darwin

// This executable is a short-lived, explicitly authorized route controller. It
// never accepts shell commands, file paths or CIDR ranges; the only interface
// input is "auto", an en* name or a VPN label resolved from the live system.
private let maximumRequestBytes = 65_536
private let maximumAddresses = 256
private let subprocessTimeout: TimeInterval = 3
private let clientDeadline: TimeInterval = 3
private let heartbeatTimeout: TimeInterval = 90
private var helperExitRequested: sig_atomic_t = 0

struct CommandResult {
    var status: Int32
    var output: String
    var timedOut: Bool
}

private func monotonicNow() -> TimeInterval { ProcessInfo.processInfo.systemUptime }

// Read output while the child runs so neither a full pipe nor a stuck command
// can indefinitely block cleanup or the heartbeat watchdog.
private func systemRun(_ executable: String, _ arguments: [String]) -> CommandResult {
    let result = BoundedCommandRunner.run(executable, arguments, timeout: subprocessTimeout, outputLimit: 2_097_152)
    return CommandResult(status: result.code, output: result.output, timedOut: result.code == -2)
}

private func ipv6Bytes(_ value: String) -> [UInt8]? {
    var address = in6_addr()
    guard value.withCString({ inet_pton(AF_INET6, $0, &address) }) == 1 else { return nil }
    return withUnsafeBytes(of: &address) { Array($0) }
}

private func rawCanonicalIPv6(_ value: String) -> String? {
    guard !value.contains("%"), !value.contains("/"), !value.isEmpty, value.count < 46 else { return nil }
    var address = in6_addr()
    guard value.withCString({ inet_pton(AF_INET6, $0, &address) }) == 1 else { return nil }
    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    guard inet_ntop(AF_INET6, &address, &buffer, socklen_t(buffer.count)) != nil else { return nil }
    return String(cString: buffer)
}

// Scoped link-local router addresses must retain their zone. A zone identifies
// the gateway; it does not make the host route itself IFSCOPE.
private func canonicalGateway(_ input: String, interface: String = "en0") -> String? {
    guard isPhysicalInterfaceName(interface) else { return nil }
    let pieces = input.split(separator: "%", omittingEmptySubsequences: false)
    guard pieces.count == 1 || (pieces.count == 2 && String(pieces[1]) == interface),
          let address = rawCanonicalIPv6(String(pieces[0])), let bytes = ipv6Bytes(address) else { return nil }
    let linkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80
    let unicast = (bytes[0] & 0xe0) == 0x20 || (bytes[0] & 0xfe) == 0xfc
    guard linkLocal || unicast else { return nil }
    return linkLocal ? address + "%" + interface : address
}

// The interface a zoned gateway ("fe80::1%en9") belongs to.
private func gatewayZone(_ gateway: String) -> String? {
    let pieces = gateway.split(separator: "%")
    return pieces.count == 2 && isPhysicalInterfaceName(String(pieces[1])) ? String(pieces[1]) : nil
}

private func routeAddress(_ destination: String) -> String? {
    canonicalHost(destination)
}

private func parseRoutes(_ text: String) -> [RouteRecord] {
    text.split(whereSeparator: \.isNewline).compactMap { line in
        let parts = line.split(whereSeparator: \.isWhitespace).map(String.init)
        guard parts.count >= 4, parts[2].contains("U"),
              parts[0] == "default" || parts[0].contains(":") || canonicalIPv4(parts[0]) != nil else { return nil }
        return RouteRecord(destination: parts[0], gateway: parts[1], flags: parts[2], interface: parts[3])
    }
}

// A router commonly reuses fe80::1 on entirely different networks. Track the
// usable local addresses as well as the router, so a network/prefix change
// recreates routes that may retain an old interface-address association.
private func usableWiFiIPv6Fingerprint(_ text: String) -> String? {
    guard text.split(whereSeparator: \.isNewline).contains(where: { $0.trimmingCharacters(in: .whitespaces) == "status: active" }),
          text.first(where: { $0 == "\n" }) != nil,
          text.components(separatedBy: "\n").first?.contains("<UP,") == true else { return nil }
    let addresses: [String] = text.split(whereSeparator: \.isNewline).compactMap { line in
        let fields = line.split(whereSeparator: \.isWhitespace)
        guard fields.count > 1, fields[0] == "inet6",
              !fields.contains("tentative"), !fields.contains("duplicated"),
              !fields.contains("deprecated"), !fields.contains("detached"),
              let address = rawCanonicalIPv6(String(fields[1])), let bytes = ipv6Bytes(address),
              (bytes[0] & 0xe0) == 0x20 || (bytes[0] & 0xfe) == 0xfc else { return nil }
        return address
    }
    guard !addresses.isEmpty else { return nil }
    return Set(addresses).sorted().joined(separator: ",")
}

private func hasUsableWiFiIPv6(_ text: String) -> Bool {
    usableWiFiIPv6Fingerprint(text) != nil
}

private func routeNetworkChanged(oldGateway: String, oldFingerprint: String?,
                                 gateway: String?, fingerprint: String?) -> Bool {
    gateway != oldGateway || fingerprint == nil || fingerprint != oldFingerprint
}

private func currentWiFiGateway(routes: [RouteRecord], ifconfig: String, scopedRoute: String,
                                interface: String = "en0") -> String? {
    guard hasUsableWiFiIPv6(ifconfig) else { return nil }
    let candidates = routes.filter {
        $0.destination == "default" && $0.interface == interface && $0.flags.contains("I") &&
        $0.flags.contains("G") && !$0.flags.contains("R") && !$0.flags.contains("B")
    }.compactMap { canonicalGateway($0.gateway, interface: interface) }
    guard !candidates.isEmpty else { return nil }
    let lines = scopedRoute.components(separatedBy: "\n")
    func value(_ key: String) -> String? {
        lines.first(where: { $0.trimmingCharacters(in: .whitespaces).hasPrefix(key + ":") })?
            .components(separatedBy: ":").dropFirst().joined(separator: ":").trimmingCharacters(in: .whitespaces)
    }
    guard value("interface") == interface, value("flags")?.contains("IFSCOPE") == true,
          let router = value("gateway").flatMap({ canonicalGateway($0, interface: interface) }),
          candidates.contains(router) else { return nil }
    return router
}

private func isOwnedMatch(_ route: RouteRecord, address: String, gateway: String, interface: String = "en0") -> Bool {
    if isTunnelName(interface) {
        return routeAddress(route.destination) == address && route.interface == interface &&
            route.gateway == gateway && (gateway.hasPrefix("link#") || gateway == interface) &&
            route.flags.contains("H") && route.flags.contains("S") &&
            route.flags.allSatisfy { !"GIRB".contains($0) }
    }
    let router = address.contains(":") ? canonicalGateway(route.gateway, interface: interface) : canonicalIPv4(route.gateway)
    return isPhysicalInterfaceName(interface) && routeAddress(route.destination) == address &&
    route.interface == interface && router == gateway && route.flags.contains("S") &&
    route.flags.contains("H") && route.flags.contains("G") && !route.flags.contains("I") &&
    !route.flags.contains("R") && !route.flags.contains("B")
}

// A scoped physical-interface link-local gateway attached to a utun interface
// is an unusable leftover after a network switch. Recovery is restricted to
// desired single-host rules and only when that old gateway is absent from the
// defaults of its own interface.
private func isStrandedWiFiRoute(_ route: RouteRecord, address: String,
                                currentGateway: String, routes: [RouteRecord]) -> Bool {
    guard routeAddress(route.destination) == address, route.interface.hasPrefix("utun"),
          let zone = gatewayZone(route.gateway), let old = canonicalGateway(route.gateway, interface: zone),
          old != currentGateway, let raw = old.split(separator: "%").first,
          let bytes = ipv6Bytes(String(raw)), bytes[0] == 0xfe, bytes[1] & 0xc0 == 0x80,
          route.flags.contains("S"), route.flags.contains("H"), route.flags.contains("G"),
          !route.flags.contains("I"), !route.flags.contains("R"), !route.flags.contains("B") else { return false }
    return !routes.contains { $0.destination == "default" && $0.interface == zone && canonicalGateway($0.gateway, interface: zone) == old }
}

private func exactUnscopedRoutes(_ routes: [RouteRecord], address: String) -> [RouteRecord] {
    routes.filter { routeAddress($0.destination) == address && !$0.flags.contains("I") }
}

private func broadDefaults(_ routes: [RouteRecord]) -> [RouteRecord] {
    routes.filter { $0.destination == "default" && $0.interface == "en0" && !$0.flags.contains("I") }
}

private final class RouteController {
    private let run: (String, [String]) -> CommandResult
    init(run: @escaping (String, [String]) -> CommandResult = systemRun) { self.run = run }

    private lazy var publicRoutes = PublicIPv6Routes(run: run)
    private var policy: PublicIPv6Policy = .system
    var enabled = false
    private(set) var ipv4Mode = automaticInterfaceMode
    private(set) var interfaceMode = automaticInterfaceMode
    private var desired: Set<String> = []
    private var owned: [String: String] = [:]
    // Interface each owned route was added on (its gateway may be unzoned).
    private var ownedInterfaces: [String: String] = [:]
    private var hardwarePorts = ""
    private var hardwarePortsAt: TimeInterval = -1_000
    // Keep the fingerprint with each owned route. If deletion fails, retaining
    // its old fingerprint makes the next poll retry instead of accepting it.
    private var ownedFingerprints: [String: String] = [:]
    private var duplicates: [String] = []
    private(set) var status = HelperStatus()

    private func snapshot(ipv4: Bool = false) throws -> [RouteRecord] {
        let result = run("/usr/sbin/netstat", ["-rn", "-f", ipv4 ? "inet" : "inet6"])
        guard result.status == 0 && !result.timedOut else { throw helperError(ipv4 ? "无法读取 IPv4 路由表" : "无法读取 IPv6 路由表") }
        return parseRoutes(result.output)
    }

    func setAddresses(_ values: [String]) throws {
        guard values.count <= maximumAddresses else { throw helperError("白名单最多支持 256 个地址") }
        var unique = Set<String>()
        var repeats = Set<String>()
        for value in values {
            guard let address = canonicalHost(value), !value.contains("%"), !value.contains("/") else {
                throw helperError("无效 IP 主机地址：\(value.prefix(100))")
            }
            if !unique.insert(address).inserted { repeats.insert(address) }
        }
        desired = unique
        duplicates = repeats.sorted().map { "重复地址已合并：\($0)" }
    }

    func configure(_ addresses: [String], ipv6: String?, ipv4: String?,
                   publicIPv6: PublicIPv6Policy = .system) throws {
        guard publicIPv6.valid else { throw helperError("无效的白名单外 IPv6 出口") }
        let value = ipv6 ?? interfaceMode
        let mode4 = ipv4 ?? ipv4Mode
        guard isValidInterfaceMode(value), isValidInterfaceMode(mode4) else { throw helperError("无效的网卡选择") }
        try setAddresses(addresses)
        policy = publicIPv6
        interfaceMode = value
        ipv4Mode = mode4
    }

    private func forget(_ address: String) {
        owned.removeValue(forKey: address)
        ownedFingerprints.removeValue(forKey: address)
        ownedInterfaces.removeValue(forKey: address)
    }

    // Hardware-port names change only when adapters are plugged in; refresh
    // them at most once a minute (networksetup is comparatively slow).
    private func currentHardwarePorts() -> String {
        if monotonicNow() - hardwarePortsAt > 60 {
            let result = run("/usr/sbin/networksetup", ["-listallhardwareports"])
            if result.status == 0 && !result.timedOut { hardwarePorts = result.output }
            hardwarePortsAt = monotonicNow()
        }
        return hardwarePorts
    }

    // Route ownership is retained only while the exact static, unscoped host
    // route we installed is still present. Existing routes are never adopted.
    private func hostCommand(_ action: String, address: String, interface: String, gateway: String) -> [String] {
        var args = ["-n", action, address.contains(":") ? "-inet6" : "-inet", "-host", address]
        if isTunnelName(interface) { args += ["-interface", interface] }
        else { args.append(gateway) }
        if action == "add" { args.append("-static") }
        return args
    }

    private func deleteOwned(_ address: String, gateway: String) throws {
        let interface = ownedInterfaces[address] ?? gatewayZone(gateway) ?? "en0"
        let ipv4 = !address.contains(":")
        let fresh = try snapshot(ipv4: ipv4)
        let exact = exactUnscopedRoutes(fresh, address: address)
        guard exact.count == 1, isOwnedMatch(exact[0], address: address, gateway: gateway, interface: interface) else {
            forget(address)
            if !exact.isEmpty { throw helperError("路由已被其他程序修改，已停止管理：\(address)") }
            return
        }
        let result = run("/sbin/route", hostCommand("delete", address: address, interface: interface, gateway: gateway))
        let remaining = try snapshot(ipv4: ipv4)
        if !remaining.contains(where: { isOwnedMatch($0, address: address, gateway: gateway, interface: interface) }) {
            forget(address)
        } else {
            throw helperError(result.timedOut ? "删除路由超时：\(address)" : "无法删除本应用路由：\(address)")
        }
    }

    private func maintain(ipv4: Bool, initialRoutes: [RouteRecord], interface: String?,
                          gateway: String?, fingerprint: String?, onLink: Set<String>,
                          mutations: inout Int, errors: inout [String], conflicts: inout [String]) throws {
        var routes = initialRoutes
        // Always retire stale owned routes, including after the interface loses its gateway.
        for (address, oldGateway) in owned.sorted(by: { $0.key < $1.key }) where (!address.contains(":")) == ipv4 {
            let oldInterface = ownedInterfaces[address] ?? gatewayZone(oldGateway) ?? "en0"
            let exact = exactUnscopedRoutes(routes, address: address)
            if exact.count != 1 || !isOwnedMatch(exact[0], address: address, gateway: oldGateway, interface: oldInterface) {
                forget(address)
                if !exact.isEmpty { conflicts.append("已有路由由其他程序管理：\(address)") }
                continue
            }
            // A tunnel's fingerprint already includes the link index. Its route
            // may display the device name instead of that index in netstat.
            let changed = isTunnelName(oldInterface)
                ? fingerprint == nil || fingerprint != ownedFingerprints[address]
                : routeNetworkChanged(oldGateway: oldGateway, oldFingerprint: ownedFingerprints[address],
                                      gateway: gateway, fingerprint: fingerprint)
            if !enabled || !desired.contains(address) || onLink.contains(address) || changed {
                do { try deleteOwned(address, gateway: oldGateway) }
                catch { errors.append(error.localizedDescription) }
            }
        }
        let pending = desired.filter { !$0.contains(":") == ipv4 && owned[$0] == nil && !onLink.contains($0) }
        if enabled, !pending.isEmpty, let gateway, let fingerprint, let interface {
            routes = try snapshot(ipv4: ipv4)
            for address in pending.sorted() {
                var exact = exactUnscopedRoutes(routes, address: address)
                if !exact.isEmpty {
                    if !ipv4 && !isTunnelName(interface) && exact.count == 1 && isStrandedWiFiRoute(exact[0], address: address, currentGateway: gateway, routes: routes) {
                        if mutations >= 16 { continue }
                        // Recheck before deleting, never delete an ambiguous or changed rule.
                        routes = try snapshot(ipv4: ipv4)
                        exact = exactUnscopedRoutes(routes, address: address)
                        if exact.count == 1 && isStrandedWiFiRoute(exact[0], address: address, currentGateway: gateway, routes: routes) {
                            let removed = run("/sbin/route", ["-n", "delete", "-inet6", "-host", address, exact[0].gateway])
                            mutations += 1
                            routes = try snapshot(ipv4: ipv4)
                            if removed.status != 0 || !exactUnscopedRoutes(routes, address: address).isEmpty {
                                errors.append("失效 Wi-Fi 路由清理失败：\(address)")
                                continue
                            }
                        } else {
                            conflicts.append("路由在恢复前已变化，保留：\(address)")
                            continue
                        }
                    } else {
                        // Existing conflicts need no per-address subprocess.
                        conflicts.append("保留已有主机路由，未覆盖：\(address)")
                        continue
                    }
                }
                if mutations >= 16 { continue }
                routes = try snapshot(ipv4: ipv4)
                if !exactUnscopedRoutes(routes, address: address).isEmpty {
                    conflicts.append("保留已有主机路由，未覆盖：\(address)")
                    continue
                }
                // Never use a stale utun number after reconnection or renumbering.
                if isTunnelName(interface) {
                    let live = run("/sbin/ifconfig", ["-v", interface])
                    guard live.status == 0, !live.timedOut,
                          let current = selectedVPN(ipv4 ? ipv4Mode : interfaceMode, ipv4: ipv4,
                                                    candidates: discoverVPNs(parseIfconfigBlocks(live.output))),
                          current.name == interface, current.link == gateway else {
                        errors.append("隧道已变化，等待重新识别")
                        break
                    }
                }
                mutations += 1
                let result = run("/sbin/route", hostCommand("add", address: address, interface: interface, gateway: gateway))
                guard result.status == 0 && !result.timedOut else {
                    errors.append("添加路由失败：\(address)")
                    continue
                }
                owned[address] = gateway
                ownedFingerprints[address] = fingerprint
                ownedInterfaces[address] = interface
                routes = try snapshot(ipv4: ipv4)
                // Darwin may display a direct link by device name or by link index.
                if isTunnelName(interface), routes.contains(where: {
                    isOwnedMatch($0, address: address, gateway: interface, interface: interface)
                }) { owned[address] = interface }
                if !routes.contains(where: { isOwnedMatch($0, address: address, gateway: owned[address] ?? gateway, interface: interface) }) {
                    forget(address)
                    errors.append("未能确认路由生效：\(address)")
                }
            }
        }
    }

    func reconcile() {
        var errors: [String] = []
        var conflicts = duplicates
        do {
            // An unavailable IPv6 table must not prevent IPv4-only management.
            var routes: [RouteRecord] = []
            var haveIPv6Table = false
            do {
                routes = try snapshot()
                haveIPv6Table = true
            } catch { errors.append(error.localizedDescription) }
            // Find every physical interface, the router of each one that has
            // IPv6, then the one to use ("auto": wired before Wi-Fi).
            let allInterfaces = run("/sbin/ifconfig", ["-v"])
            let blocks = allInterfaces.status == 0 && !allInterfaces.timedOut ? parseIfconfigBlocks(allInterfaces.output) : [:]
            var physical = discoverInterfaces(ifconfig: allInterfaces.status == 0 ? allInterfaces.output : "",
                                                hardwarePorts: currentHardwarePorts())
            for index in physical.indices where physical[index].hasIPv6 {
                let name = physical[index].name
                let scoped = run("/sbin/route", ["-n", "get", "-inet6", "-ifscope", name, "default"])
                if scoped.status == 0 && !scoped.timedOut, let block = blocks[name] {
                    physical[index].gateway = currentWiFiGateway(routes: routes, ifconfig: block,
                                                                  scopedRoute: scoped.output, interface: name)
                }
            }
            let chosen = pickInterface(mode: interfaceMode, candidates: physical)
            let vpns = discoverVPNs(blocks)
            let vpn6 = selectedVPN(interfaceMode, ipv4: false, candidates: vpns)
            let interface = vpn6?.name ?? chosen?.name
            let gateway = vpn6?.link ?? chosen?.gateway
            // No gateway/disconnected means no current fingerprint. Successful
            // stale-route removal below also forgets that route's fingerprint.
            // The interface name is part of it, so switching interfaces
            // recreates every route.
            let fingerprint = vpn6.map { $0.mode + "|" + $0.name + "|" + $0.link } ?? chosen.flatMap { c in blocks[c.name].flatMap(usableWiFiIPv6Fingerprint).map { c.name + "|" + $0 } }
            // Hosts on the chosen interface's own LAN are reached directly
            // through its on-link prefix route; a host route would only send
            // them through the router.
            let onLink = Set(desired.filter { isOnLink($0, prefixes: chosen?.prefixes ?? []) })

            var mutations = 0
            let vpn4 = selectedVPN(ipv4Mode, ipv4: true, candidates: vpns)
            var chosen4: NetInterface?
            var local4 = Set<String>()
            // Retire old /32 routes even after the last IPv4 entry is removed.
            if desired.contains(where: { !$0.contains(":") }) || owned.keys.contains(where: { !$0.contains(":") }) {
                do {
                    let routes4 = try snapshot(ipv4: true)
                    for i in physical.indices where physical[i].hasIPv4 {
                        let nic = physical[i]
                        let lookup = run("/sbin/route", ["-n", "get", "-inet", "-ifscope", nic.name, "default"])
                        if lookup.status == 0 && !lookup.timedOut {
                            physical[i].ipv4Gateway = physicalIPv4Gateway(nic, routes: routes4, lookup: lookup.output)
                        }
                    }
                    chosen4 = pickIPv4Interface(mode: ipv4Mode, candidates: physical)
                    let prefixes = chosen4?.ipv4Prefixes ?? []
                    local4 = Set(desired.filter { host in
                        !host.contains(":") && prefixes.contains { $0.contains(host) }
                    })
                    let signature = vpn4.map { $0.mode + "|" + $0.name + "|" + $0.link } ?? chosen4.map { nic in
                        nic.name + "|" + prefixes.map { "\($0.address)/\($0.mask)" }.sorted().joined(separator: ",")
                    }
                    try maintain(ipv4: true, initialRoutes: routes4, interface: vpn4?.name ?? chosen4?.name,
                                 gateway: vpn4?.link ?? chosen4?.ipv4Gateway, fingerprint: signature, onLink: local4,
                                 mutations: &mutations, errors: &errors, conflicts: &conflicts)
                } catch { errors.append(error.localizedDescription) }
            }
            let targetPolicy = enabled ? policy : .system
            var policyStatus = PublicIPv6Status(policy: targetPolicy)
            if targetPolicy == .system && !publicRoutes.isEmpty {
                policyStatus = publicRoutes.reconcile(.system, vpns: [], whitelist: []) { try snapshot() }
                if let warning = policyStatus.warning { errors.append(warning) }
            }
            if haveIPv6Table {
                try maintain(ipv4: false, initialRoutes: routes, interface: interface, gateway: gateway,
                             fingerprint: fingerprint, onLink: onLink, mutations: &mutations,
                             errors: &errors, conflicts: &conflicts)
                if targetPolicy != .system {
                    policyStatus = publicRoutes.reconcile(targetPolicy, vpns: vpns, whitelist: desired) { try snapshot() }
                }
                routes = try snapshot()
            } else {
                policyStatus.warning = "无法核对 IPv6 路由表，请检查实际出口"
            }
            // Never mistake one of our /128 exceptions for the ordinary public
            // route. No packets are sent by this route-table query.
            let candidates = ["2606:4700:4700::1111", "2001:4860:4860::8888"] +
                (1...257).map { "2606:4700:4700::100:" + String($0, radix: 16) }
            let probe = candidates.first { !desired.contains($0) && owned[$0] == nil }!
            let publicRoute = run("/sbin/route", ["-n", "get", "-inet6", probe])
            let primary = publicRoute.status == 0 && !publicRoute.timedOut
                ? publicRoute.output.split(whereSeparator: \.isNewline)
                    .first(where: { $0.trimmingCharacters(in: .whitespaces).hasPrefix("interface:") })?
                    .split(separator: ":", maxSplits: 1).last?.trimmingCharacters(in: .whitespaces) : nil
            status = HelperStatus(enabled: enabled, wifiGateway: gateway,
                activeRoutes: owned.sorted(by: { $0.key < $1.key }).map {
                    ManagedRoute(address: $0.key, gateway: $0.value, interface: ownedInterfaces[$0.key])
                },
                conflicts: Array(Set(conflicts)).sorted(), error: errors.isEmpty ? nil : errors.joined(separator: "\n"),
                broadDefaults: broadDefaults(routes), defaultIPv6Interface: primary,
                updatedAt: Date().timeIntervalSince1970,
                protocolVersion: helperProtocolVersion, interfaceMode: interfaceMode, interface: interface,
                interfaces: physical, vpns: vpns, ipv4Gateway: vpn4?.link ?? chosen4?.ipv4Gateway,
                ipv4Interface: vpn4?.name ?? chosen4?.name,
                onLink: onLink.union(local4).sorted(), publicIPv6: policyStatus)
        } catch {
            status.enabled = enabled
            status.protocolVersion = helperProtocolVersion
            status.interfaceMode = interfaceMode
            status.publicIPv6 = PublicIPv6Status(policy: enabled ? policy : .system, warning: "路由状态未能更新")
            status.error = error.localizedDescription
            status.updatedAt = Date().timeIntervalSince1970
        }
    }

    func cleanup() {
        enabled = false
        // On ordinary failures retry once, never use a broad deletion fallback.
        for _ in 0..<2 {
            _ = publicRoutes.reconcile(.system, vpns: [], whitelist: []) { try snapshot() }
            for (address, gateway) in owned.sorted(by: { $0.key < $1.key }) {
                try? deleteOwned(address, gateway: gateway)
            }
            if owned.isEmpty && publicRoutes.isEmpty { break }
        }
    }

    func removeBroadDefault(gateway requested: String) throws {
        guard let gateway = canonicalGateway(requested) else { throw helperError("无效 Wi-Fi 网关") }
        let routes = try snapshot()
        // Refuse ambiguous multipath tables altogether: route(8)'s deletion
        // lookup must have exactly one non-scoped default it could select.
        let candidates = routes.filter { $0.destination == "default" && !$0.flags.contains("I") }
        guard candidates.count == 1, let candidate = candidates.first,
              candidate.interface == "en0", canonicalGateway(candidate.gateway) == gateway,
              candidate.flags.contains("S"), candidate.flags.contains("G"),
              !candidate.flags.contains("R"), !candidate.flags.contains("B") else {
            throw helperError("未找到唯一匹配的 en0 静态非 scoped 默认路由；未做修改")
        }
        let result = run("/sbin/route", ["-n", "delete", "-inet6", "default", gateway])
        guard result.status == 0 && !result.timedOut else { throw helperError("删除默认直连路由失败") }
        let after = try snapshot()
        guard !after.contains(where: { $0 == candidate }) else { throw helperError("默认直连路由仍然存在") }
    }
}

private func helperError(_ text: String) -> NSError {
    NSError(domain: "WiFiIPv6.Helper", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
}

private func isSecureRootDirectory(_ path: String) -> Bool {
    var info = stat()
    return lstat(path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFDIR &&
        info.st_uid == 0 && (info.st_mode & 0o022) == 0
}

private func isTrustedSystemRunDirectory(_ info: stat, daemonGID: gid_t) -> Bool {
    // macOS normally ships /private/var/run as root:daemon 0775. Its
    // privileged daemon group is trusted here only; app-specific directories
    // must still satisfy the stricter no-group-write check above.
    (info.st_mode & S_IFMT) == S_IFDIR && info.st_uid == 0 &&
        (info.st_mode & 0o002) == 0 &&
        ((info.st_mode & 0o020) == 0 || (daemonGID == 1 && info.st_gid == daemonGID))
}

private func hasTrustedRuntimeAncestors() -> Bool {
    guard ["/", "/private", "/private/var"].allSatisfy(isSecureRootDirectory),
          let daemon = getgrnam("daemon"), daemon.pointee.gr_gid == 1 else { return false }
    var info = stat()
    return lstat("/private/var/run", &info) == 0 &&
        isTrustedSystemRunDirectory(info, daemonGID: daemon.pointee.gr_gid)
}

private final class ControlSocket {
    let fd: Int32
    private let lockFD: Int32
    private let path: String

    init(uid: UInt32) throws {
        // /var is a macOS symlink. Use its canonical target for privileged
        // filesystem operations; clients reach the same socket through /var.
        path = "/private" + helperSocketPath(uid: uid)
        let directory = (path as NSString).deletingLastPathComponent
        guard hasTrustedRuntimeAncestors() else { throw helperError("系统运行目录权限不安全") }
        if mkdir(directory, 0o711) != 0 && errno != EEXIST { throw helperError("无法创建控制目录") }
        guard isSecureRootDirectory(directory) else { throw helperError("控制目录权限不安全") }
        guard chmod(directory, 0o711) == 0 else { throw helperError("无法设置控制目录权限") }

        let lockPath = directory + "/helper.lock"
        let locked = open(lockPath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard locked >= 0 else { throw helperError("无法创建控制锁") }
        var info = stat()
        guard fstat(locked, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              info.st_uid == 0, info.st_nlink == 1, (info.st_mode & 0o077) == 0 else {
            close(locked); throw helperError("控制锁权限不安全")
        }
        guard flock(locked, LOCK_EX | LOCK_NB) == 0 else { close(locked); throw helperError("已有控制服务在运行") }
        lockFD = locked

        let socketFD = socket(AF_UNIX, SOCK_STREAM, 0)
        guard socketFD >= 0 else { close(locked); throw helperError("无法创建控制 socket") }
        _ = fcntl(socketFD, F_SETFD, FD_CLOEXEC)
        var existing = stat()
        if lstat(path, &existing) == 0 {
            guard (existing.st_mode & S_IFMT) == S_IFSOCK else {
                close(socketFD); close(locked); throw helperError("控制 socket 路径被其他文件占用")
            }
            guard unlink(path) == 0 else { close(socketFD); close(locked); throw helperError("无法清理旧 socket") }
        }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(path.utf8CString)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard utf8.count <= capacity else { close(socketFD); close(locked); throw helperError("Socket 路径过长") }
        withUnsafeMutableBytes(of: &address.sun_path) { bytes in
            for (index, byte) in utf8.enumerated() { bytes[index] = UInt8(bitPattern: byte) }
        }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bindResult = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(socketFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0, chown(path, uid, 0) == 0, chmod(path, 0o600) == 0, listen(socketFD, 8) == 0 else {
            close(socketFD); unlink(path); close(locked); throw helperError("无法准备安全控制 socket")
        }
        fd = socketFD
    }

    deinit { close(fd); unlink(path); flock(lockFD, LOCK_UN); close(lockFD) }
}

private func readRequest(_ fd: Int32) throws -> HelperRequest {
    let deadline = monotonicNow() + clientDeadline
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 4_096)
    while monotonicNow() < deadline {
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let timeout = Int32(max(1, (deadline - monotonicNow()) * 1_000))
        let ready = poll(&event, 1, timeout)
        if ready < 0 && errno == EINTR { continue }
        guard ready > 0 else { throw helperError("请求超时") }
        let count = recv(fd, &buffer, buffer.count, 0)
        guard count > 0 else { throw helperError("请求提前结束") }
        guard data.count + count <= maximumRequestBytes else { throw helperError("请求过大") }
        data.append(contentsOf: buffer.prefix(count))
        if let newline = data.firstIndex(of: 10) {
            guard newline == data.index(before: data.endIndex) else { throw helperError("每个连接只接受一个请求") }
            return try JSONDecoder().decode(HelperRequest.self, from: data[..<newline])
        }
    }
    throw helperError("请求超时")
}

private func sendResponse(_ response: HelperResponse, fd: Int32) {
    guard var data = try? JSONEncoder().encode(response), data.count <= 262_144 else { return }
    data.append(10)
    let deadline = monotonicNow() + clientDeadline
    data.withUnsafeBytes { bytes in
        guard let base = bytes.baseAddress else { return }
        var offset = 0
        while offset < bytes.count && monotonicNow() < deadline {
            var event = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&event, 1, 100) >= 0 else { return }
            let count = send(fd, base.advanced(by: offset), bytes.count - offset, MSG_DONTWAIT)
            if count > 0 { offset += count }
            else if errno != EAGAIN && errno != EINTR { return }
        }
    }
}

private func selfTest() throws {
    func check(_ condition: @autoclosure () -> Bool, _ message: String) throws {
        if !condition() { throw helperError("Self-test failed: " + message) }
    }
    var systemDirectory = stat()
    systemDirectory.st_mode = mode_t(S_IFDIR | 0o775)
    systemDirectory.st_uid = 0
    systemDirectory.st_gid = 1
    try check(isTrustedSystemRunDirectory(systemDirectory, daemonGID: 1), "allow standard root:daemon 0775 runtime parent")
    systemDirectory.st_gid = 20
    try check(!isTrustedSystemRunDirectory(systemDirectory, daemonGID: 1), "reject untrusted writable parent group")
    systemDirectory.st_gid = 1; systemDirectory.st_mode = mode_t(S_IFDIR | 0o777)
    try check(!isTrustedSystemRunDirectory(systemDirectory, daemonGID: 1), "reject world-writable runtime parent")
    systemDirectory.st_mode = mode_t(S_IFLNK | 0o775)
    try check(!isTrustedSystemRunDirectory(systemDirectory, daemonGID: 1), "reject symlink runtime parent")
    systemDirectory.st_mode = mode_t(S_IFDIR | 0o775); systemDirectory.st_uid = 501
    try check(!isTrustedSystemRunDirectory(systemDirectory, daemonGID: 1), "reject non-root runtime parent")
    try check(hasTrustedRuntimeAncestors(), "validate actual macOS runtime ancestors without changing permissions")
    let active = "en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tinet6 2001:db8::10 prefixlen 64\n\tstatus: active\n"
    let scoped = "gateway: fe80::1%en0\ninterface: en0\nflags: <UP,GATEWAY,IFSCOPE,GLOBAL>\n"
    let sample = "Internet6:\nDestination Gateway Flags Netif Expire\ndefault fe80::dead%en0 UGScg en0\ndefault fe80::1%en0 UGcIg en0\n2001:db8::2 fe80::1%en0 UGHS en0\ndefault fe80::%utun8 UGcIg utun8\n"
    let routes = parseRoutes(sample)
    try check(routes.count == 4, "parse route table")
    try check(currentWiFiGateway(routes: routes, ifconfig: active, scopedRoute: scoped) == "fe80::1%en0", "use scoped router, not stale broad default")
    try check(currentWiFiGateway(routes: routes.filter { !$0.flags.contains("I") }, ifconfig: active, scopedRoute: scoped) == nil, "reject unscoped fallback")
    try check(currentWiFiGateway(routes: routes, ifconfig: active.replacingOccurrences(of: "active", with: "inactive"), scopedRoute: scoped) == nil, "disconnect")
    try check(!hasUsableWiFiIPv6(active.replacingOccurrences(of: "2001:db8::10", with: "fe80::10%en0")), "reject link-local-only Wi-Fi")
    try check(!hasUsableWiFiIPv6(active.replacingOccurrences(of: "prefixlen", with: "tentative prefixlen")), "reject tentative address")
    try check(!hasUsableWiFiIPv6(active.replacingOccurrences(of: "prefixlen", with: "deprecated prefixlen")), "reject deprecated address")
    let oldFingerprint = usableWiFiIPv6Fingerprint(active)
    let newFingerprint = usableWiFiIPv6Fingerprint(active.replacingOccurrences(of: "2001:db8::10", with: "2001:db8:2::10"))
    try check(routeNetworkChanged(oldGateway: "fe80::1%en0", oldFingerprint: oldFingerprint,
                                 gateway: "fe80::1%en0", fingerprint: newFingerprint), "same router with new local prefix refreshes route")
    try check(!routeNetworkChanged(oldGateway: "fe80::1%en0", oldFingerprint: oldFingerprint,
                                  gateway: "fe80::1%en0", fingerprint: oldFingerprint), "unchanged local network preserves route")
    try check(routeNetworkChanged(oldGateway: "fe80::1%en0", oldFingerprint: oldFingerprint,
                                 gateway: nil, fingerprint: nil), "disconnect retires route fingerprint")
    let withTemporary = active.replacingOccurrences(of: "\tstatus:", with: "\tinet6 2001:db8::20 prefixlen 64 temporary\n\tstatus:")
    let reordered = "en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tinet6 2001:0db8::20 prefixlen 64 temporary\n\tinet6 2001:db8::10 prefixlen 64\n\tstatus: active\n"
    try check(usableWiFiIPv6Fingerprint(withTemporary) == usableWiFiIPv6Fingerprint(reordered), "fingerprint ignores address order and IPv6 spelling")
    try check(canonicalGateway("fe80::1%en1") == nil && canonicalGateway("::1") == nil, "reject foreign gateway/interface")
    try check(canonicalGateway("fe80::1%en9", interface: "en9") == "fe80::1%en9", "accept the chosen wired interface")
    try check(canonicalGateway("fe80::1", interface: "utun3") == nil, "never accept a VPN interface")
    try check(isValidInterfaceMode("auto") && isValidInterfaceMode("en12") && !isValidInterfaceMode("utun9") &&
              !isValidInterfaceMode("en") && !isValidInterfaceMode("en0;x") && !isValidInterfaceMode("bridge0"), "interface mode limits")
    let ifAll = "lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 16384\n\tinet6 ::1 prefixlen 128\n" +
        "en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tinet6 2001:db8::18 prefixlen 64 autoconf\n\tstatus: active\n" +
        "en9: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tinet6 fe80::1%en9 prefixlen 64 scopeid 0x28\n\tinet6 2001:db8:1:5:7b::76 prefixlen 64 autoconf secured\n\tstatus: active\n" +
        "en4: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tstatus: inactive\n" +
        "utun9: flags=8051<UP,POINTOPOINT,RUNNING> mtu 4064\n\tinet6 fd00:1234:ffff::10 prefixlen 64\n"
    let ports = "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: x\n\nHardware Port: AX88179B\nDevice: en9\n\nHardware Port: Ethernet Adapter (en4)\nDevice: en4\n"
    var found = discoverInterfaces(ifconfig: ifAll, hardwarePorts: ports)
    try check(found.map(\.name) == ["en4", "en9", "en0"] && found[2].isWiFi && !found[0].active, "discover physical interfaces, Wi-Fi last")
    try check(found[1].prefixes == [IPv6Prefix(address: "2001:db8:1:5:7b::76", prefixLength: 64)], "global prefixes only")
    try check(pickInterface(mode: "auto", candidates: found) == nil, "no gateway, no interface")
    found[1].gateway = "fe80::9%en9"; found[2].gateway = "fe80::1%en0"
    try check(pickInterface(mode: "auto", candidates: found)?.name == "en9", "auto prefers wired")
    try check(pickInterface(mode: "en0", candidates: found)?.name == "en0", "manual choice wins")
    try check(pickInterface(mode: "en4", candidates: found) == nil, "manual choice without IPv6 waits")
    found[1].gateway = nil
    try check(pickInterface(mode: "auto", candidates: found)?.name == "en0", "auto falls back to Wi-Fi")
    try check(isOnLink("2001:db8:1:5::2", prefixes: found[1].prefixes), "same /64 is on-link")
    try check(!isOnLink("2001:db8:1:6::1", prefixes: found[1].prefixes), "other /64 is not")
    try check(isOnLink("2001:db8:0:1f::1", prefixes: [IPv6Prefix(address: "2001:db8:0:10::1", prefixLength: 60)]) &&
              !isOnLink("2001:db8:0:20::1", prefixes: [IPv6Prefix(address: "2001:db8:0:10::1", prefixLength: 60)]), "odd prefix lengths")
    let wiredRoute = RouteRecord(destination: "2001:db8::5", gateway: "fe80::9%en9", flags: "UGHS", interface: "en9")
    try check(isOwnedMatch(wiredRoute, address: "2001:db8::5", gateway: "fe80::9%en9", interface: "en9") &&
              !isOwnedMatch(wiredRoute, address: "2001:db8::5", gateway: "fe80::9%en9"), "ownership is per interface")
    let strandedWired = RouteRecord(destination: "2001:db8::2", gateway: "fe80::9%en9", flags: "UGHS", interface: "utun5")
    try check(isStrandedWiFiRoute(strandedWired, address: "2001:db8::2", currentGateway: "fe80::1%en0", routes: routes), "recover stranded wired host")
    try check(canonicalGateway("fe80::1") == "fe80::1%en0", "link-local scope")
    try check(broadDefaults(routes).count == 1, "distinguish broad default")
    try check(isOwnedMatch(routes[2], address: "2001:db8::2", gateway: "fe80::1%en0"), "recognize owned host route")
    var modified = routes[2]
    modified.flags = "UGH"
    try check(!isOwnedMatch(modified, address: "2001:db8::2", gateway: "fe80::1%en0"), "never own dynamic route")
    modified = routes[2]; modified.interface = "utun8"
    try check(!isOwnedMatch(modified, address: "2001:db8::2", gateway: "fe80::1%en0"), "never own VPN route")
    modified = routes[2]; modified.flags += "I"
    try check(!isOwnedMatch(modified, address: "2001:db8::2", gateway: "fe80::1%en0"), "never own scoped route")
    let stranded = RouteRecord(destination: "2001:db8::2", gateway: "fe80::9%en0", flags: "UGHS", interface: "utun5")
    try check(isStrandedWiFiRoute(stranded, address: "2001:db8::2", currentGateway: "fe80::1%en0", routes: routes), "recover stranded Wi-Fi host after network change")
    try check(!isStrandedWiFiRoute(stranded, address: "2001:db8::3", currentGateway: "fe80::1%en0", routes: routes), "never recover an unrelated destination")
    try check(!isStrandedWiFiRoute(stranded, address: "2001:db8::2", currentGateway: "fe80::9%en0", routes: routes), "do not replace current gateway")
    var vpn = stranded; vpn.gateway = "fe80::9%utun5"
    try check(!isStrandedWiFiRoute(vpn, address: "2001:db8::2", currentGateway: "fe80::1%en0", routes: routes), "preserve real VPN route")
    vpn = stranded; vpn.interface = "en0"
    try check(!isStrandedWiFiRoute(vpn, address: "2001:db8::2", currentGateway: "fe80::1%en0", routes: routes), "preserve existing Wi-Fi route")
    vpn = stranded; vpn.flags += "I"
    try check(!isStrandedWiFiRoute(vpn, address: "2001:db8::2", currentGateway: "fe80::1%en0", routes: routes), "preserve scoped route")
    let oldDefault = RouteRecord(destination: "default", gateway: "fe80::9%en0", flags: "UGcIg", interface: "en0")
    try check(!isStrandedWiFiRoute(stranded, address: "2001:db8::2", currentGateway: "fe80::1%en0", routes: routes + [oldDefault]), "preserve still available gateway")
    // Exercise both families through the production reconciler. This closure
    // owns an in-memory routing table and never delegates commands to the OS.
    let target4 = "203.0.113.8", target6 = "2001:db8:99::8"
    try check(canonicalHost(target4 + "/32") == target4 && canonicalHost(target6 + "/128") == target6,
              "host masks accepted by the editor")
    for invalid in ["0.0.0.0", "127.2.3.4", "169.254.1.2", "224.0.0.1", "255.255.255.255",
                    "1.2.3", "1.2.3.256", "1.2.3.4:80", "1.2.3.4/24", "1.2.3.4\0x", "example.org"] {
        try check(canonicalHost(invalid) == nil, "reject invalid host " + invalid)
    }
    try check(directRule(target4) == "IP-CIDR,203.0.113.8/32,DIRECT,no-resolve" &&
              directRule(target6).contains("/128,"), "per-family copy rules")

    var failNetwork: String?
    var tunnelText = ""
    var router4 = "192.0.2.1", flags4 = "UGScg", linkUp = true, has6 = false
    var installed: [String: String] = [:], changes: [[String]] = []
    let fake = RouteController { tool, args in
        func ok(_ output: String) -> CommandResult { CommandResult(status: 0, output: output, timedOut: false) }
        switch tool {
        case "/usr/sbin/networksetup": return ok(ports)
        case "/sbin/ifconfig":
            return ok("en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n" +
                      "\tinet 192.0.2.7 netmask 0xffffff00 broadcast 192.0.2.255\n" +
                      (has6 ? "\tinet6 2001:db8::7 prefixlen 64\n" : "") +
                      "\tstatus: " + (linkUp ? "active" : "inactive") + "\n" + tunnelText)
        case "/usr/sbin/netstat":
            let v4 = args.last == "inet"
            let defaults = v4 ? "default link#9 UCSg utun3\ndefault \(router4) \(flags4) en0\n" :
                "default fe80::1%en0 UGcIg en0\n"
            return ok(defaults + installed.filter { $0.key.contains(":") != v4 }.values.joined(separator: "\n"))
        case "/sbin/route" where args.contains("get"):
            if !args.contains("-ifscope") { return ok("interface: utun3\n") }
            return ok(args.contains("-inet") ? "gateway: \(router4)\ninterface: en0\n" : scoped)
        case "/sbin/route" where args.contains("-net"):
            changes.append(args)
            let prefix = args[4] + "/" + args[6]
            if args[1] == "delete" { installed[prefix] = nil; return ok("") }
            guard args.suffix(2) == ["-static", "-proto1"], prefix != failNetwork,
                  installed[prefix] == nil else { return CommandResult(status: 1, output: "", timedOut: false) }
            if args[7] == "-interface", let index = Int(args[8].dropFirst(4)) {
                installed[prefix] = "\(prefix) link#\(20 + index) UCS1 \(args[8])"
            } else if args[7] == "::1", args[8] == "-reject" {
                installed[prefix] = "\(prefix) ::1 UGRS1 lo0"
            }
            return ok("")
        case "/sbin/route" where args.contains("-host"):
            changes.append(args)
            let dst = args[4], gw = args[5]
            if args[1] == "add", gw == "-interface", let i = Int(args[6].dropFirst(4)) {
                installed[dst] = "\(dst) link#\(20 + i) UHS \(args[6])"
            } else if args[1] == "add" { installed[dst] = "\(dst) \(gw) UGHS en0" }
            else if args[1] == "delete" { installed.removeValue(forKey: dst) }
            return ok("")
        default: return CommandResult(status: 1, output: "", timedOut: false)
        }
    }
    try fake.configure([target4, target6, "192.0.2.20"], ipv6: "auto", ipv4: "en0")
    fake.enabled = true
    fake.reconcile()
    try check(changes == [["-n", "add", "-inet", "-host", target4, router4, "-static"]] &&
              fake.status.ipv4Interface == "en0" && fake.status.wifiGateway == nil &&
              fake.status.onLink == ["192.0.2.20"], "IPv4-only network with VPN and LAN host")
    flags4 = "UGScIg"
    fake.reconcile()
    try check(changes.count == 1, "scoped default preserves host route")
    has6 = true
    fake.reconcile()
    try check(fake.status.activeRoutes.count == 2 && changes.last?[2] == "-inet6", "add IPv6 independently")
    router4 = "192.0.2.254"
    fake.reconcile()
    try check(changes.count == 4 && changes[2][1] == "delete" && changes[3][5] == router4 &&
              fake.status.activeRoutes.count == 2, "rebuild only IPv4 on router change")
    for invalid in ["0.0.0.0/0", target4 + "/32", "192.0.2.1;echo"] {
        do { try fake.setAddresses([invalid]); throw helperError("invalid input accepted") }
        catch { try check(error.localizedDescription.contains("无效"), "strict helper address input") }
    }
    do { try fake.configure([], ipv6: "auto", ipv4: "utun3"); throw helperError("invalid mode accepted") }
    catch { try check(error.localizedDescription.contains("无效"), "reject virtual interface") }
    fake.reconcile()
    try check(changes.count == 4, "invalid request leaves both families unchanged")
    try fake.setAddresses([target6])
    fake.reconcile()
    try check(installed[target4] == nil && installed[target6] != nil, "remove final IPv4 selection")
    try fake.setAddresses([target4, target6])
    fake.reconcile()
    linkUp = false
    fake.reconcile()
    try check(installed.isEmpty, "disconnect cleans up both families")
    linkUp = true
    fake.reconcile()
    try check(installed.count == 2, "reconnect recreates both routes")
    installed[target4] = "\(target4) 198.51.100.1 UGHS utun3"
    fake.reconcile()
    try check(!fake.status.conflicts.isEmpty, "foreign route shown as conflict")
    fake.enabled = false
    fake.reconcile()
    try check(installed.count == 1 && installed[target4]?.hasSuffix("utun3") == true,
              "shutdown preserves foreign host route")
    try check(changes.allSatisfy { $0[3] == "-host" && $0[4] == ($0[2] == "-inet" ? target4 : target6) },
              "never edit a default route or LAN address")

    func vpnBlock(_ number: Int, _ label: String = "Sample") -> String {
        "utun\(number): flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280 index \(20 + number)\n" +
        "\tinet6 fd00::2 prefixlen 128\n\tinet 10.20.30.1 --> 10.20.30.1 netmask 0xffffffff\n" +
        "\tagent domain:NetworkExtension type:VPN flags:0x3 desc:\"VPN: \(label)\"\n"
    }
    let tunnelMode = "vpn:Sample"
    try check(!isValidInterfaceMode("vpn:") && !isValidInterfaceMode("vpn:x\n") &&
              !isTunnelName("utun1;ls") && !isTunnelName("utun") && isTunnelName("utun10"), "constrain tunnel identifiers")
    let twins = discoverVPNs(parseIfconfigBlocks(vpnBlock(8) + vpnBlock(11)))
    try check(twins.count == 2 && selectedVPN(tunnelMode, ipv4: false, candidates: twins) == nil,
              "ambiguous names must not choose an arbitrary tunnel")
    installed.removeAll()
    changes.removeAll()
    tunnelText = vpnBlock(8)
    try fake.configure([target4,target6], ipv6: tunnelMode, ipv4: "en0")
    fake.enabled = true
    fake.reconcile()
    try check(fake.status.error == nil && fake.status.interface == "utun8" &&
              fake.status.ipv4Interface == "en0" && fake.status.activeRoutes.count == 2 &&
              changes.last == ["-n","add","-inet6","-host",target6,"-interface","utun8","-static"],
              "IPv4 stays on its physical router while IPv6 follows a named VPN")
    fake.reconcile()
    try check(changes.count == 2, "stable tunnel does not churn")
    tunnelText = ""
    fake.reconcile()
    try check(installed[target6] == nil && installed[target4] != nil && fake.status.interface == nil &&
              changes.last == ["-n","delete","-inet6","-host",target6,"-interface","utun8"],
              "loss of VPN never creates physical fallback")
    tunnelText = vpnBlock(8,"Other") + vpnBlock(10)
    fake.reconcile()
    try check(fake.status.interface == "utun10" && installed[target6]?.hasSuffix("utun10") == true,
              "reconnect by name, not reused utun number")
    try fake.configure([target4,target6], ipv6: tunnelMode, ipv4: tunnelMode)
    fake.reconcile()
    try check(fake.status.ipv4Interface == "utun10" && installed[target4]?.hasSuffix("utun10") == true,
              "IPv4 can also select a named tunnel")
    installed[target6] = "\(target6) link#99 UHS utun10"
    fake.enabled = false
    fake.reconcile()
    try check(installed.count == 1 && installed[target6] != nil, "foreign link index not removed")
    do { try fake.setAddresses(["vpn.example.com"]); throw helperError("helper received DNS") }
    catch { try check(error.localizedDescription.contains("无效"), "no names accepted by helper") }

    // Simulate the two-tunnel topology and an existing broader WireGuard route.
    installed = ["2000::/3": "2000::/3 link#28 UCS utun8"]
    changes.removeAll()
    tunnelText = vpnBlock(8) + vpnBlock(12, "Forwarder")
    let guarded = PublicIPv6Policy.vpn(mode: "vpn:Forwarder", protect: true)
    let unguarded = PublicIPv6Policy.vpn(mode: "vpn:Forwarder", protect: false)
    let encoded = try JSONEncoder().encode(HelperRequest(command: "enable", addresses: [target6], publicIPv6: guarded))
    let roundTrip = try JSONDecoder().decode(HelperRequest.self, from: encoded)
    try check(roundTrip.publicIPv6 == guarded, "policy IPC encoding")
    func select(_ policy: PublicIPv6Policy) throws {
        try fake.configure([target4, target6], ipv6: tunnelMode, ipv4: "en0", publicIPv6: policy)
        fake.enabled = true
        fake.reconcile()
    }
    try select(.system)
    try check(changes.allSatisfy { $0[3] == "-host" }, "default configuration never modifies network routes")
    try select(guarded)
    try check(fake.status.publicIPv6?.forwarded == 4 && fake.status.publicIPv6?.rejected == 2 &&
              fake.status.publicIPv6?.interface == "utun12" && fake.status.publicIPv6?.exceptions == 0,
              "separate protected public VPN with existing /3")
    try check(installed[target6]?.hasSuffix("utun8") == true && installed[target4]?.hasSuffix("en0") == true,
              "exceptions retain their original paths")
    let fixedPrefixes: Set<String> = ["2000::/4", "3000::/4", "2000::/5", "2800::/5", "3000::/5", "3800::/5"]
    try check(Set(installed.keys) == fixedPrefixes.union([target6, target4, "2000::/3"]),
              "only the six built-in networks")
    let stableCount = changes.count
    fake.reconcile()
    try check(changes.count == stableCount, "no policy churn")
    tunnelText = vpnBlock(8)
    fake.reconcile()
    try check(fake.status.publicIPv6?.forwarded == 0 && fake.status.publicIPv6?.rejected == 2 &&
              installed.count == 5, "on disconnect retain only guards and original routes")
    tunnelText += vpnBlock(15, "Forwarder")
    fake.reconcile()
    try check(fake.status.publicIPv6?.interface == "utun15" && installed["2800::/5"]?.hasSuffix("utun15") == true,
              "follow renumbered tunnel")
    tunnelText += vpnBlock(16, "Forwarder")
    fake.reconcile()
    try check(fake.status.publicIPv6?.interface == nil && fake.status.publicIPv6?.rejected == 2,
              "ambiguous target retains guards")
    try select(unguarded)
    try check(installed.count == 3, "unguarded mode restores system routing while offline")
    tunnelText = vpnBlock(8) + vpnBlock(15, "Forwarder")
    fake.reconcile()
    try check(installed.count == 7 && fake.status.publicIPv6?.forwarded == 4, "unguarded VPN")
    try select(.reject)
    try check(installed.count == 5 && installed["2000::/4"]?.contains("UGRS1") == true, "reject only")
    try select(.system)
    try check(installed.count == 3, "return to system preserves hosts")
    installed["2000::/4"] = "2000::/4 ::1 UGRS1 lo0"
    try select(.reject)
    try check(fake.status.publicIPv6?.warning != nil && installed["3000::/4"] == nil,
              "do not adopt preexisting matching routes")
    try select(.system)
    try check(installed.removeValue(forKey: "2000::/4") != nil, "preexisting route retained")
    failNetwork = "3000::/5"
    try select(guarded)
    try check(installed.count == 5 && fake.status.publicIPv6?.warning != nil, "rollback partial VPN installation")
    failNetwork = nil
    fake.reconcile()
    try check(fake.status.publicIPv6?.forwarded == 4, "retry after failed add")
    installed["3000::/5"] = "3000::/5 link#35 UCS utun15"
    fake.reconcile()
    try check(installed["3000::/5"] != nil && installed.count == 6 && fake.status.publicIPv6?.warning != nil,
              "never delete a replacement missing our marker")
    installed["2001:db8:55::/48"] = "2001:db8:55::/48 link#1 UCS en1"
    installed["3000::/5"] = nil
    fake.reconcile()
    try check(fake.status.publicIPv6?.exceptions == 1, "show unrelated more-specific prefixes")
    do {
        try fake.configure([], ipv6: "auto", ipv4: "auto", publicIPv6: .vpn(mode: "utun8", protect: false))
        throw helperError("invalid label accepted")
    } catch { try check(error.localizedDescription.contains("无效"), "reject raw tunnel selector") }
    fake.cleanup()
    try check(installed.count == 2 && installed["2000::/3"] != nil && installed["2001:db8:55::/48"] != nil,
              "shutdown preserves exact prior routes")
    try check(changes.filter { $0[3] == "-net" }.allSatisfy {
        $0[2] == "-inet6" && $0[5] == "-prefixlen" && fixedPrefixes.contains($0[4] + "/" + $0[6])
    }, "no default, arbitrary network or IPv4 policy changes")

    let controller = RouteController()
    try controller.setAddresses(["2001:db8::1", "2001:0db8::1"])
    do { try controller.setAddresses(["::/0"]); throw helperError("range unexpectedly accepted") }
    catch { try check(error.localizedDescription.contains("无效"), "reject ranges") }
    do { try controller.setAddresses(Array(repeating: "2001:db8::1", count: 257)); throw helperError("limit unexpectedly accepted") }
    catch { try check(error.localizedDescription.contains("256"), "enforce count limit") }
    var pair: [Int32] = [-1, -1]
    try check(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0, "create transport test sockets")
    defer { close(pair[0]); close(pair[1]) }
    let requestData = Data("{\"command\":\"status\"}\n".utf8)
    requestData.withUnsafeBytes { bytes in _ = send(pair[0], bytes.baseAddress, bytes.count, 0) }
    let request = try readRequest(pair[1])
    try check(request.command == "status" && request.addresses == nil, "decode newline-framed request")
    let multiple = Data("{\"command\":\"status\"}\n{}\n".utf8)
    multiple.withUnsafeBytes { bytes in _ = send(pair[0], bytes.baseAddress, bytes.count, 0) }
    do { _ = try readRequest(pair[1]); throw helperError("extra request unexpectedly accepted") }
    catch { try check(error.localizedDescription.contains("一个请求"), "reject multiple requests per connection") }
    print("Helper self-tests passed (public IPv6 policy, rollback, VPN renumbering, dual-stack lifecycle, routing parser, ownership, input limits and socket framing; no routes changed).")
}

@main
private enum HelperMain {
    static func main() {
        if CommandLine.arguments == [CommandLine.arguments[0], "--self-test"] {
            do { try selfTest(); exit(0) }
            catch { fputs(error.localizedDescription + "\n", stderr); exit(1) }
        }
        guard CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--uid",
              let uid = UInt32(CommandLine.arguments[2]), uid > 0, getpwuid(uid) != nil, geteuid() == 0 else {
            fputs("Usage: WiFiIPv6Helper --uid <non-root uid> (root required), or --self-test\n", stderr)
            exit(64)
        }
        signal(SIGPIPE, SIG_IGN)
        signal(SIGTERM) { _ in helperExitRequested = 1 }
        signal(SIGINT) { _ in helperExitRequested = 1 }
        signal(SIGHUP) { _ in helperExitRequested = 1 }
        do {
            let socket = try ControlSocket(uid: uid)
            let controller = RouteController()
            defer { controller.cleanup(); _ = socket }
            var lastAuthorizedRequest = monotonicNow()
            var lastPoll: TimeInterval = 0
            while helperExitRequested == 0 && monotonicNow() - lastAuthorizedRequest < heartbeatTimeout {
                if monotonicNow() - lastPoll >= 3 {
                    controller.reconcile()
                    lastPoll = monotonicNow()
                }
                var event = pollfd(fd: socket.fd, events: Int16(POLLIN), revents: 0)
                guard poll(&event, 1, 250) > 0, event.revents & Int16(POLLIN) != 0 else { continue }
                let client = accept(socket.fd, nil, nil)
                guard client >= 0 else { continue }
                _ = fcntl(client, F_SETFD, FD_CLOEXEC)
                var peerUID: uid_t = UInt32.max
                var peerGID: gid_t = UInt32.max
                guard getpeereid(client, &peerUID, &peerGID) == 0, peerUID == uid || peerUID == 0 else {
                    close(client); continue
                }
                var shouldStop = false
                do {
                    let request = try readRequest(client)
                    switch request.command {
                    case "status":
                        guard request.addresses == nil && request.gateway == nil && request.interface == nil && request.ipv4Mode == nil && request.publicIPv6 == nil else { throw helperError("status 不接受参数") }
                    case "enable", "update":
                        guard let addresses = request.addresses, request.gateway == nil else { throw helperError("缺少白名单地址") }
                        try controller.configure(addresses, ipv6: request.interface, ipv4: request.ipv4Mode,
                                                 publicIPv6: request.publicIPv6 ?? .system)
                        if request.command == "enable" { controller.enabled = true }
                        controller.reconcile()
                    case "disable", "stop":
                        guard request.addresses == nil && request.gateway == nil && request.interface == nil && request.ipv4Mode == nil && request.publicIPv6 == nil else { throw helperError("不接受额外参数") }
                        controller.enabled = false
                        controller.reconcile()
                        shouldStop = request.command == "stop"
                    case "removeBroadDefault":
                        guard let gateway = request.gateway, request.addresses == nil, request.interface == nil && request.ipv4Mode == nil && request.publicIPv6 == nil else { throw helperError("缺少待删除的网关") }
                        try controller.removeBroadDefault(gateway: gateway)
                        controller.reconcile()
                    default: throw helperError("不支持的命令")
                    }
                    lastAuthorizedRequest = monotonicNow()
                    sendResponse(HelperResponse(ok: controller.status.error == nil,
                        message: controller.status.error ?? "OK", status: controller.status), fd: client)
                } catch {
                    sendResponse(HelperResponse(ok: false, message: error.localizedDescription, status: controller.status), fd: client)
                }
                close(client)
                if shouldStop { break }
            }
        } catch { fputs(error.localizedDescription + "\n", stderr); exit(1) }
    }
}
