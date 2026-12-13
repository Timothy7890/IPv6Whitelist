import Foundation

struct WhitelistEntry: Codable, Identifiable, Equatable {
    var id: UUID = UUID()
    var address: String
    var name: String
    var enabled: Bool = true
    var sources: [String] = []
    var automaticSource: String?
    var firstSeen: Date?
    var lastSeen: Date?
    var useAliDNS: Bool? = nil

    var isIPv4: Bool { !address.contains(":") }
    var isWeChatAutomatic: Bool { automaticSource == "wechat" }
}

struct RouteRecord: Codable, Equatable {
    var destination: String
    var gateway: String
    var flags: String
    var interface: String
}

struct ManagedRoute: Codable, Equatable {
    var address: String
    var gateway: String
    var interface: String? = nil
}

struct HelperStatus: Codable {
    var enabled: Bool = false
    var wifiGateway: String? = nil
    var activeRoutes: [ManagedRoute] = []
    var conflicts: [String] = []
    var error: String? = nil
    var broadDefaults: [RouteRecord] = []
    var defaultIPv6Interface: String? = nil
    var updatedAt: Double = Date().timeIntervalSince1970
    // Protocol 2: chosen egress interface. wifiGateway then holds that
    // interface's router (the name is kept for compatibility).
    var protocolVersion: Int? = nil
    var interfaceMode: String? = nil      // "auto", en* or vpn:label
    var interface: String? = nil          // interface in use, nil while none qualifies
    var interfaces: [NetInterface]? = nil // physical candidates
    var vpns: [VPNInterface]? = nil
    var ipv4Gateway: String? = nil
    var ipv4Interface: String? = nil
    var onLink: [String]? = nil           // whitelisted hosts on the same LAN: no route needed
    var publicIPv6: PublicIPv6Status? = nil
}

struct HelperRequest: Codable {
    var command: String
    var addresses: [String]? = nil
    var gateway: String? = nil
    var ipv4Mode: String? = nil
    var interface: String? = nil // "auto", en* or vpn:label; enable/update only
    var publicIPv6: PublicIPv6Policy? = nil
}

struct HelperResponse: Codable {
    var ok: Bool
    var message: String
    var status: HelperStatus? = nil
}

let helperProtocolVersion = 5
func helperSocketPath(uid: UInt32) -> String { "/var/run/wifi-ipv6-\(uid)/control.sock" }

/// Only a named VPN can be selected. Prefixes and route operands are never IPC inputs.
enum PublicIPv6Policy: Codable, Equatable {
    case system
    case reject
    case vpn(mode: String, protect: Bool)

    var title: String {
        switch self {
        case .system: return "跟随系统"
        case .reject: return "禁止直连"
        case .vpn(let mode, _): return vpnLabel(mode) ?? "无效 VPN"
        }
    }

    var valid: Bool {
        if case .vpn(let mode, _) = self { return vpnLabel(mode) != nil }
        return true
    }
}

struct PublicIPv6Status: Codable, Equatable {
    var policy: PublicIPv6Policy
    var interface: String?
    var forwarded = 0
    var rejected = 0
    var warning: String?
    var exceptions = 0

    var summary: String {
        if let warning { return warning }
        let suffix = exceptions > 0 ? " · 另有 \(exceptions) 条更具体的路由需核对" : ""
        switch policy {
        case .system: return "按系统路由选择出口"
        case .reject: return "已安装 \(rejected)/2 条公网 IPv6 拒绝路由" + suffix
        case .vpn(_, let protect):
            if let interface {
                return "已指向 \(interface) · \(forwarded)/4 条路由" +
                    (protect ? " · 拒绝路由 \(rejected)/2" : "") + suffix
            }
            return "等待唯一可用的 IPv6 隧道 · " +
                (rejected == 2 ? "已安装拒绝路由" : "当前跟随系统") + suffix
        }
    }
}
