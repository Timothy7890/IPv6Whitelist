import Foundation

private struct TestStore: SSHSyncTokenStore {
    func read() -> String? { "local-test" }
    func save(_ token: String) throws { fatalError("unexpected token write") }
    func delete() { fatalError("unexpected token removal") }
}

@main
struct RefreshTests {
    @MainActor static func main() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let paths = SSHSyncPaths(config: folder.appendingPathComponent("config"), dynamic: folder.appendingPathComponent("dynamic"))
        let settings = folder.appendingPathComponent("settings.json")
        try "Host sample\n HostName 192.0.2.1\n".write(to: paths.config, atomically: true, encoding: .utf8)
        let tunnel = NetbridgeTunnel(keyID: "device", clientLabel: "测试设备", clientAddress: "",
                                     localAddress: "localhost:22", publicAddress: "example.com:22", createdAt: "",
                                     deviceAddressInfo: [NetbridgeAddress(ip: "192.0.2.5", kind: "lan-ipv4", label: "LAN", primary: true)])
        var changed = tunnel
        changed.deviceAddressInfo?[0].ip = "192.0.2.9"
        var extra = tunnel
        extra.keyID = "another"
        extra.clientLabel = "新增设备"
        var calls = 0
        let model = SSHSyncModel(paths: paths, tokenStore: TestStore(), settingsURL: settings,
            readTunnels: { _, _, _ in
                calls += 1
                try await Task.sleep(for: .milliseconds(40))
                switch calls {
                case 1: return [tunnel]
                case 2: return [extra, changed]
                case 3: throw SSHSyncError.message("测试失败")
                case 4: return [extra]
                default: return []
                }
            }, log: { _ in }, syncWhitelist: { _ in fatalError("unexpected whitelist change") })
        await model.refresh()
        precondition(model.devices.count == 1 && model.hosts.map(\.alias) == ["sample"])
        let replacement = "Host other\n HostName 192.0.2.2\n"
        try replacement.write(to: paths.config, atomically: true, encoding: .utf8)
        async let first: Void = model.refresh(reloadHosts: false)
        async let second: Void = model.refresh(reloadHosts: false)
        _ = await (first, second)
        precondition(calls == 2 && !model.isBusy)
        precondition(model.devices.count == 2 && model.hosts.map(\.alias) == ["sample"])
        precondition(model.devices.first { $0.keyID == "device" }?.addresses.first?.ip == "192.0.2.9")
        let previous = model.devices, time = model.lastFetched
        await model.refresh(reloadHosts: false)
        precondition(model.errorText != nil && model.devices == previous && model.lastFetched == time && !model.isBusy)
        await model.refresh(reloadHosts: false)
        precondition(model.errorText == nil && model.devices.map(\.keyID) == ["another"])
        await model.refresh(reloadHosts: false)
        precondition(model.devices.isEmpty && model.hosts.map(\.alias) == ["sample"])
        let final = try String(contentsOf: paths.config, encoding: .utf8)
        precondition(final == replacement && !FileManager.default.fileExists(atPath: paths.dynamic.path))
        precondition(!FileManager.default.fileExists(atPath: settings.path))
        await model.refresh()
        precondition(model.hosts.map(\.alias) == ["other"])
        print("PASS add, address change, duplicate refresh, failure retention, offline removal, empty list and read-only refresh")
    }
}
