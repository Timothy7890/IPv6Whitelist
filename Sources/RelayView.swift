import SwiftUI

@MainActor
final class RelayModel: ObservableObject {
    static let shared = RelayModel()
    private let key = "localRelay.configuration"
    private let autoKey = "localRelay.startWithApp"
    @Published var local = "18388"
    @Published var address = ""
    @Published var port = "8388"
    @Published var mode = ""
    @Published var automatic = false {
        didSet { UserDefaults.standard.set(automatic, forKey: autoKey) }
    }
    @Published private(set) var stats = RelayStats()
    @Published private(set) var running = false
    private var session: RelaySession?
    private var generation = UUID()

    private init() {
        if let data = UserDefaults.standard.data(forKey: key),
           let saved = try? JSONDecoder().decode(RelayConfig.self, from: data), saved.valid {
            local = String(saved.localPort)
            address = saved.address
            port = String(saved.remotePort)
            mode = saved.mode
            automatic = UserDefaults.standard.bool(forKey: autoKey)
            if automatic { start() }
        }
    }

    var config: RelayConfig? {
        guard let l = UInt16(local), let r = UInt16(port), let a = canonicalIPv6(address) else { return nil }
        let result = RelayConfig(localPort: l, address: a, remotePort: r, mode: mode)
        return result.valid ? result : nil
    }

    var badge: String { running ? (stats.listening ? "监听中" : "等待中") : "已停止" }

    func start() {
        guard let config, !running, let data = try? JSONEncoder().encode(config) else { return }
        UserDefaults.standard.set(data, forKey: key)
        address = config.address
        running = true
        stats = RelayStats(status: "正在检查 VPN")
        let id = UUID()
        generation = id
        session = RelaySession(config) { [weak self] value in
            DispatchQueue.main.async {
                guard let self, self.generation == id else { return }
                if value.status != self.stats.status { AppModel.shared.log("本地中转 · " + value.status) }
                self.stats = value
            }
        }
        session?.start()
    }

    func stop() {
        guard running else { return }
        generation = UUID()
        session?.stop()
        session = nil
        running = false
        stats.status = "已停止"
        stats.listening = false
        stats.tcp = 0
        stats.connecting = 0
        stats.udp = 0
        AppModel.shared.log("本地中转已停止")
    }
}

struct RelayBadge: View {
    @ObservedObject private var relay = RelayModel.shared
    var body: some View { Text(relay.badge) }
}

struct RelayView: View {
    @ObservedObject var model: AppModel
    @ObservedObject var relay: RelayModel
    private var stats: RelayStats { relay.stats }
    private var choices: [VPNInterface] {
        model.vpns.filter { selectedVPN($0.mode, ipv4: false, candidates: model.vpns) == $0 }
    }
    private var matches: [WhitelistEntry] {
        model.entries.filter { canonicalIPv6($0.address) != nil }
    }
    private var hint: String {
        if relay.running && !stats.listening { return "约每 3 秒重试。停止中转后可修改设置。" }
        if UInt16(relay.local) ?? 0 < 1024 { return "本机端口范围为 1024 至 65535。" }
        if UInt16(relay.port) ?? 0 == 0 { return "目标端口范围为 1 至 65535。" }
        if vpnLabel(relay.mode) == nil { return "请先连接带 IPv6 地址的 VPN，然后选择唯一的隧道名称。" }
        guard let config = relay.config else { return "请填写单个公网或唯一本地 IPv6 地址，端口单独填写。" }
        if !matches.contains(where: { $0.enabled && canonicalIPv6($0.address) == config.address }) {
            return "目标尚未勾选。使用「禁止直连」时，请先将目标加入 IPv6 白名单并勾选。"
        }
        return "请确认白名单中的目标路由已生效，并与这里的 VPN 一致。"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                VStack(alignment: .leading, spacing: 6) {
                    Text("本地中转").font(.system(size: 27, weight: .bold))
                    Text("将本机的 TCP 和 UDP 流量经指定 VPN 传给一个固定的 IPv6 节点。")
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button(relay.running ? "停止中转" : "保存并启动") {
                    if relay.running { relay.stop() } else { relay.start() }
                }
                .buttonStyle(.borderedProminent).controlSize(.large)
                .tint(relay.running ? Color.primary : UITheme.accent)
                .disabled(!relay.running && relay.config == nil)
            }
            HStack(spacing: 12) {
                Circle().fill(stats.listening ? UITheme.accent : (relay.running ? Color.orange : Color.secondary))
                    .frame(width: 9, height: 9)
                VStack(alignment: .leading, spacing: 5) {
                    Text(stats.status).font(.headline).lineLimit(2)
                    Text(hint).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
            }
            .padding(16).background(UITheme.accent.opacity(0.07), in: RoundedRectangle(cornerRadius: 12))
            settings
            traffic
            VStack(alignment: .leading, spacing: 6) {
                Label("连接 Shadowrocket", systemImage: "info.circle").font(.headline)
                Text("复制原节点，只将服务器改为 127.0.0.1，端口改为上方的本机端口。保留原加密方式、密码和 UDP 设置。")
                Text("中转独立于路由管理。关闭窗口后继续运行，退出应用即停止。切换隧道时已有连接需要重建。")
            }.font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(24)
        .onAppear {
            if relay.mode.isEmpty && vpnLabel(model.interfaceMode) != nil { relay.mode = model.interfaceMode }
        }
    }

    private var settings: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("转发设置", systemImage: "arrow.left.arrow.right").font(.headline)
            Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 12) {
                GridRow {
                    Text("本机监听").foregroundStyle(.secondary)
                    HStack {
                        Text("127.0.0.1").monospaced()
                        Spacer()
                        Text("本机端口").foregroundStyle(.secondary)
                        TextField("18388", text: $relay.local).frame(width: 78)
                    }
                }
                GridRow {
                    Text("目标 IPv6").foregroundStyle(.secondary)
                    HStack {
                        TextField("输入 IPv6 地址", text: $relay.address)
                        Menu("从白名单选取") {
                            ForEach(matches) { entry in
                                Button(entry.name + " · " + entry.address) { relay.address = entry.address }
                            }
                        }.fixedSize().disabled(matches.isEmpty)
                        Text("目标端口").foregroundStyle(.secondary)
                        TextField("8388", text: $relay.port).frame(width: 78)
                    }
                }
                GridRow {
                    Text("出口隧道").foregroundStyle(.secondary)
                    Picker("出口隧道", selection: $relay.mode) {
                        Text("选择 IPv6 VPN").tag("")
                        if let title = vpnLabel(relay.mode), !choices.contains(where: { $0.mode == relay.mode }) {
                            Text(title + " · 暂不可用").tag(relay.mode)
                        }
                        ForEach(choices) { vpn in Text(vpn.label + " · " + vpn.name).tag(vpn.mode) }
                    }.labelsHidden().frame(maxWidth: 320)
                }
            }.disabled(relay.running).textFieldStyle(.roundedBorder)
            Divider()
            Toggle("打开应用时启动中转，使用上次保存的设置", isOn: $relay.automatic)
                .toggleStyle(.checkbox)
        }
        .padding(18).background(UITheme.panel, in: RoundedRectangle(cornerRadius: 14))
    }

    private func bytes(_ n: Int64) -> String {
        n == 0 ? "0 B" : ByteCountFormatter.string(fromByteCount: n, countStyle: .file)
    }
    private var traffic: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("本次中转", systemImage: "chart.bar").font(.headline)
                Spacer()
                Text("累计错误 \(stats.errors)").foregroundStyle(.secondary)
            }
            Divider()
            Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 10) {
                GridRow {
                    Text("协议")
                    Text("当前连接 / 会话")
                    Text("发往目标").frame(maxWidth: .infinity, alignment: .leading)
                    Text("返回本机").frame(maxWidth: .infinity, alignment: .leading)
                }.foregroundStyle(.secondary)
                GridRow {
                    Text("TCP").bold()
                    Text("\(stats.tcp) 已连接 · \(stats.connecting) 连接中")
                    Text(bytes(stats.tcpUp))
                    Text(bytes(stats.tcpDown))
                }
                GridRow {
                    Text("UDP").bold()
                    Text("\(stats.udp) 个会话")
                    Text("\(stats.udpSent) 包 · " + bytes(stats.udpUp))
                    Text("\(stats.udpReceived) 包 · " + bytes(stats.udpDown))
                }
            }.monospacedDigit()
            if stats.udpSent > 0 && stats.udpReceived == 0 {
                Text("已发送 UDP，尚未收到回包。请检查目标服务和上游代理的 UDP 支持。").foregroundStyle(.orange)
            }
            if !stats.lastError.isEmpty {
                Text("最近错误 · " + stats.lastError).lineLimit(1).help(stats.lastError).foregroundStyle(.secondary)
            }
        }
        .padding(18).background(UITheme.panel, in: RoundedRectangle(cornerRadius: 14))
    }
}
