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
}

struct HelperRequest: Codable {
    var command: String
    var addresses: [String]? = nil
    var gateway: String? = nil
    var ipv4Mode: String? = nil
    var interface: String? = nil // "auto", en* or vpn:label; enable/update only
}

struct HelperResponse: Codable {
    var ok: Bool
    var message: String
    var status: HelperStatus? = nil
}

let helperProtocolVersion = 4
func helperSocketPath(uid: UInt32) -> String { "/var/run/wifi-ipv6-\(uid)/control.sock" }
