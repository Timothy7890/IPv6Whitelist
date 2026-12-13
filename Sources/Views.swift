import SwiftUI
import AppKit

enum UITheme {
    static let accent = Color(red: 0.08, green: 0.59, blue: 0.49)
    static let line = Color.primary.opacity(0.08)
    static let muted = Color.secondary.opacity(0.07)
    static let panel = Color(nsColor: .controlBackgroundColor)
}

private enum Workspace {
    case whitelist
    case relay
    case sshConfig
}

struct MainView: View {
    @ObservedObject var model: AppModel
    @ObservedObject var sshSync: SSHSyncModel
    @State private var workspace = Workspace.whitelist
    @State private var search = ""
    @State private var selectedID: UUID?
    @State private var editingEntry: WhitelistEntry?
    @State private var showEditor = false
    @State private var showLogs = false
    @State private var showHelp = false
    @State private var pendingDelete: WhitelistEntry?

    @State private var family = 0

    private var filteredEntries: [WhitelistEntry] {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return model.entries.filter { entry in
            guard family == 0 || family == (entry.isIPv4 ? 4 : 6) else { return false }
            return query.isEmpty || ([entry.name, entry.address] + entry.sources).contains {
                $0.localizedCaseInsensitiveContains(query)
            }
        }
    }

    var body: some View {
        HStack(spacing: 0) {
            sidebar
            Rectangle().fill(UITheme.line).frame(width: 1)
            switch workspace {
            case .whitelist: mainContent
            case .relay: RelayView(model: model, relay: .shared)
            case .sshConfig: SSHSyncView(sync: sshSync)
            }
        }
        .frame(minWidth: 990, minHeight: 760)
        .background(Color(nsColor: .windowBackgroundColor))
        .tint(UITheme.accent)
        .sheet(isPresented: $showEditor) {
            EntryEditorView(entry: editingEntry) { address, name in
                if var entry = editingEntry {
                    if model.entries.contains(where: { $0.id != entry.id && sameHost($0.address, address) }) {
                        return "这个地址已经在白名单中了。"
                    }
                    entry.address = address
                    entry.name = name
                    model.updateEntry(entry)
                    if family != 0 { family = entry.isIPv4 ? 4 : 6 }
                    return nil
                }
                let result = model.addEntry(address: address, name: name)
                if result == nil {
                    search = ""
                    if family != 0 { family = address.contains(":") ? 6 : 4 }
                }
                return result
            }
        }
        .sheet(isPresented: $showLogs) { logsSheet }
        .sheet(isPresented: $showHelp) { helpSheet }
        .alert("移除白名单地址？", isPresented: Binding(
            get: { pendingDelete != nil },
            set: { if !$0 { pendingDelete = nil } }
        )) {
            Button("取消", role: .cancel) { pendingDelete = nil }
            Button("移除", role: .destructive) {
                if let entry = pendingDelete { model.deleteEntry(entry) }
                pendingDelete = nil
            }
        } message: {
            Text("移除后将停止维护这条路由。对 IPv6 地址也会暂停自动发现，可在“恢复忽略地址”中重新允许发现。")
        }
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 26) {
            HStack(spacing: 11) {
                Image(systemName: "wifi")
                    .font(.system(size: 22, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 44, height: 44)
                    .background(UITheme.accent.gradient, in: RoundedRectangle(cornerRadius: 13))
                VStack(alignment: .leading, spacing: 4) {
                    Text("Wi-Fi 出口管理").font(.system(size: 15, weight: .semibold))
                    Text("IPv4 + IPv6 · 本地路由")
                        .font(.system(size: 10, weight: .medium)).foregroundStyle(.secondary)
                }
            }
            .padding(.top, 8)

            VStack(alignment: .leading, spacing: 8) {
                Text("工作空间").font(.system(size: 10, weight: .semibold)).foregroundStyle(.tertiary)
                    .padding(.horizontal, 10)
                workspaceButton(.whitelist, title: "IP 白名单", systemImage: "checklist", count: model.entries.count)
                workspaceButton(.relay, title: "本地中转", systemImage: "arrow.left.arrow.right")
                workspaceButton(.sshConfig, title: "SSH Config 更新", systemImage: "terminal", count: sshSync.settings.mappings.count)
                Button { showLogs = true } label: {
                    Label("运行记录", systemImage: "clock.arrow.circlepath")
                        .font(.system(size: 13)).frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 12).padding(.vertical, 10)
                }
                .buttonStyle(.plain).foregroundStyle(.secondary)
            }

            VStack(alignment: .leading, spacing: 12) {
                Label("自动适配网络", systemImage: "arrow.triangle.2.circlepath")
                    .font(.system(size: 12, weight: .semibold))
                Text("开启管理后，插拔网线或切换 Wi-Fi 时会自动选择出口并更新白名单路由。")
                    .font(.system(size: 11)).foregroundStyle(.secondary)
                    .lineSpacing(5).fixedSize(horizontal: false, vertical: true)
                Rectangle().fill(UITheme.line).frame(height: 1)
                HStack {
                    Text("IPv4 / IPv6").foregroundStyle(.secondary)
                    Spacer()
                    Text((model.pauseIPv4 ? "停" : model.activeIPv4Interface ?? "–") + " / " +
                         (model.pauseIPv6 ? "停" : model.activeInterface ?? "–"))
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                }.font(.system(size: 11))
            }
            .padding(14)
            .background(UITheme.muted, in: RoundedRectangle(cornerRadius: 12))

            Spacer(minLength: 12)

            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 7) {
                    Image(systemName: "cursorarrow.click").font(.system(size: 11))
                    Text("手动启动 · 未启用登录自启").font(.system(size: 10))
                }.foregroundStyle(.tertiary)
                Button { model.copyDirectRules() } label: {
                    Label("复制 Shadowrocket 直连规则", systemImage: "doc.on.doc")
                        .font(.system(size: 10)).foregroundStyle(.secondary)
                }.buttonStyle(.plain)
                Button { model.openDataFolder() } label: {
                    Label("白名单数据文件夹", systemImage: "folder")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }.buttonStyle(.plain)
                Button { showHelp = true } label: {
                    Label("使用说明与隐私", systemImage: "questionmark.circle")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }.buttonStyle(.plain)
            }
        }
        .padding(18)
        .frame(width: 214)
        .frame(maxHeight: .infinity)
        .background(.ultraThinMaterial)
    }

    private func workspaceButton(_ target: Workspace, title: String, systemImage: String, count: Int? = nil) -> some View {
        let selected = workspace == target
        return Button { workspace = target } label: {
            HStack(spacing: 10) {
                Image(systemName: systemImage).font(.system(size: 15))
                Text(title).font(.system(size: 13, weight: selected ? .semibold : .regular)).lineLimit(1)
                Spacer()
                Group {
                    if let count { Text("\(count)") } else { RelayBadge() }
                }.font(.system(size: 11, weight: .medium, design: .rounded))
            }
            .foregroundStyle(selected ? UITheme.accent : Color.secondary)
            .padding(.horizontal, 12).padding(.vertical, 11)
            .background(selected ? UITheme.accent.opacity(0.10) : Color.clear, in: RoundedRectangle(cornerRadius: 9))
            .contentShape(RoundedRectangle(cornerRadius: 9))
        }
        .buttonStyle(.plain)
    }

    private var mainContent: some View {
        VStack(alignment: .leading, spacing: 13) {
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 7) {
                    Text("IP 白名单").font(.system(size: 27, weight: .bold))
                    Text("为指定地址选择物理网卡或 VPN 隧道")
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                }
                Spacer()
                Button { model.importSSH() } label: {
                    Label("导入 SSH", systemImage: "square.and.arrow.down")
                }
                .controlSize(.large).disabled(model.isBusy)
                Button {
                    editingEntry = nil
                    showEditor = true
                } label: { Label("添加地址", systemImage: "plus") }
                .buttonStyle(.borderedProminent).controlSize(.large).disabled(model.isBusy)
                .keyboardShortcut("n", modifiers: .command)
            }

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 13) {
                    HStack {
                        Label("路由管理", systemImage: "point.3.connected.trianglepath.dotted")
                            .font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary)
                        Spacer()
                        Circle().fill(model.isEnabled ? UITheme.accent : Color.secondary.opacity(0.5))
                            .frame(width: 7, height: 7)
                    }
                    HStack(alignment: .center) {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(model.isEnabled ? "已开启" : "未开启")
                                .font(.system(size: 22, weight: .semibold))
                            Text(model.helperReady ? "管理服务已就绪" : "开启管理需要管理员授权")
                                .font(.system(size: 10)).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if model.isBusy {
                            ProgressView().controlSize(.small).frame(width: 75)
                        } else {
                            Button(model.isEnabled ? "停止管理" : "开启管理") {
                                if model.isEnabled { model.deactivate() } else { model.activate() }
                            }
                            .buttonStyle(.borderedProminent).controlSize(.regular)
                            .tint(model.isEnabled ? Color.secondary : UITheme.accent)
                        }
                    }
                }
                .padding(17).frame(maxWidth: .infinity, alignment: .leading)
                .background(UITheme.panel, in: RoundedRectangle(cornerRadius: 13))
                .overlay(RoundedRectangle(cornerRadius: 13).strokeBorder(UITheme.line))

                VStack(alignment: .leading, spacing: 9) {
                    Label("出口网卡与网关", systemImage: "network")
                        .font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary)
                    egressRow(ipv4: true)
                    egressRow(ipv4: false)
                }
                .padding(17).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
                .background(UITheme.panel, in: RoundedRectangle(cornerRadius: 13))
                .overlay(RoundedRectangle(cornerRadius: 13).strokeBorder(UITheme.line))
            }
            .fixedSize(horizontal: false, vertical: true)

            if model.broadDefaultGateway != nil { broadDefaultWarning }
            if let error = model.lastError, !error.isEmpty {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.circle.fill").foregroundStyle(.red)
                    Text(error).font(.system(size: 11)).textSelection(.enabled)
                    Spacer(minLength: 0)
                    Button { model.lastError = nil } label: { Image(systemName: "xmark") }
                        .buttonStyle(.plain).foregroundStyle(.secondary).help("关闭错误提示")
                }
                .padding(11)
                .background(Color.red.opacity(0.07), in: RoundedRectangle(cornerRadius: 9))
            }

            publicIPv6Panel

            weChatPanel

            entriesPanel

            HStack(spacing: 8) {
                Circle().fill(model.isEnabled ? UITheme.accent : Color.secondary.opacity(0.5))
                    .frame(width: 5, height: 5)
                Text(model.statusText).lineLimit(1)
                Spacer()
                if !model.lastUpdatedText.isEmpty { Text(model.lastUpdatedText).foregroundStyle(.tertiary) }
                Button { model.refresh(forceDNS: true) } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(.plain).help("刷新状态").disabled(model.isBusy)
            }
            .font(.system(size: 10)).foregroundStyle(.secondary)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private var publicIPv6Panel: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 12) {
                Label("白名单外 IPv6", systemImage: "shield.lefthalf.filled")
                    .font(.system(size: 12, weight: .semibold))
                Spacer()
                if case .vpn(let mode, let protect) = model.publicPolicy {
                    Toggle("断线时拒绝", isOn: Binding(get: { protect }, set: {
                        model.setPublicPolicy(.vpn(mode: mode, protect: $0))
                    })).toggleStyle(.checkbox).font(.system(size: 11))
                    .help("选中时预先安装拒绝路由。取消后，断线时流量可能转到其他网卡。")
                }
                Menu {
                    Button { model.setPublicPolicy(.system) } label: {
                        pickerRow("跟随系统", selected: model.publicPolicy == .system)
                    }
                    Divider()
                    Text("指定 VPN")
                    if model.vpns.isEmpty { Text("没有已命名的 VPN") }
                    ForEach(model.vpns) { vpn in
                        let available = selectedVPN(vpn.mode, ipv4: false, candidates: model.vpns) != nil
                        let selected = model.publicPolicy == .vpn(mode: vpn.mode, protect: true) ||
                            model.publicPolicy == .vpn(mode: vpn.mode, protect: false)
                        Button {
                            if !selected { model.setPublicPolicy(.vpn(mode: vpn.mode, protect: true)) }
                        } label: {
                            pickerRow(vpn.name + " · " + vpn.label + (available ? "" : "（不可用或重名）"),
                                      selected: selected)
                        }.disabled(!available)
                    }
                    Divider()
                    Button { model.setPublicPolicy(.reject) } label: {
                        pickerRow("禁止直连（拒绝其余公网 IPv6）", selected: model.publicPolicy == .reject)
                    }
                } label: {
                    Text(String(model.publicPolicy.title.prefix(25))).lineLimit(1)
                }
                .fixedSize().controlSize(.small).accessibilityLabel("白名单外 IPv6 出口")
                .help("只管理 2000::/3。指定 VPN 后默认开启断线时拒绝。白名单主机路由优先。")
            }.disabled(model.isBusy || model.pauseIPv6)
            Text(model.policyNotice)
                .font(.system(size: 11)).foregroundStyle(model.policyAttention ? Color.orange : Color.secondary)
                .lineLimit(2).help(model.policyNotice).textSelection(.enabled)
            HStack(spacing: 10) {
                Toggle("DNS 自动保护", isOn: Binding(get: { model.protectDNS }, set: model.setDNSProtection))
                    .toggleStyle(.checkbox).disabled(model.isBusy)
                    .help("新策略生效前检查小火箭。关闭检查不会恢复系统或阿里 DNS 查询。")
                Text(model.dnsNotice)
                    .foregroundStyle(model.dnsWarning ? Color.orange : Color.secondary)
                    .lineLimit(2).help(model.dnsInspection?.detail ?? model.dnsNotice)
                    .textSelection(.enabled)
                Spacer(minLength: 0)
                if model.dnsWarning && model.requestedPolicy != .system {
                    Button("跟随系统") { model.setPublicPolicy(.system) }
                        .help("撤销公网 IPv6 策略，保留白名单。系统可能改用其他出口。")
                        .disabled(model.isBusy)
                }
                Button("重新检查") { model.refresh(forceDNS: true) }.disabled(model.isBusy || !model.protectDNS)
            }
            .font(.system(size: 11)).controlSize(.small)
        }
        .padding(.horizontal, 13).padding(.vertical, 10)
        .background(UITheme.muted, in: RoundedRectangle(cornerRadius: 10))
    }

    private var weChatPanel: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 12) {
                Toggle("自动维护微信 IPv6", isOn: Binding(
                    get: { model.weChatEnabled }, set: { model.setWeChatEnabled($0) }
                )).toggleStyle(.switch).font(.system(size: 12, weight: .semibold))
                Text("自动缓存 \(model.automaticWeChatCount) / 128")
                    .font(.system(size: 10)).foregroundStyle(.secondary)
                Spacer()
                if model.ignoredWeChatCount > 0 {
                    Button("恢复忽略地址（\(model.ignoredWeChatCount)）") { model.resetWeChatExclusions() }
                        .controlSize(.small)
                }
                Button("立即检查") { model.scanWeChatNow() }
                    .controlSize(.small).disabled(!model.weChatEnabled || !model.isEnabled)
            }
            HStack {
                Text(model.weChatStatus)
                Spacer()
                if !model.weChatLastScan.isEmpty { Text("最近检查 \(model.weChatLastScan)") }
            }.font(.system(size: 10)).foregroundStyle(.secondary)
            if let error = model.weChatError {
                Text(error).font(.system(size: 10)).foregroundStyle(.red).textSelection(.enabled)
            }
            Text("发现微信进程访问的公网 IPv6 后自动直连，7 天未出现且无连接时清理。首次连接可能需重试；不自动添加 IPv4。")
                .font(.system(size: 10)).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .background(UITheme.accent.opacity(0.055), in: RoundedRectangle(cornerRadius: 10))
    }

    private func egressRow(ipv4: Bool) -> some View {
        let label = ipv4 ? "IPv4" : "IPv6"
        let paused = ipv4 ? model.pauseIPv4 : model.pauseIPv6
        let mode = ipv4 ? model.ipv4Mode : model.interfaceMode
        let nic = ipv4 ? model.activeIPv4Interface : model.activeInterface
        let vpn = vpnLabel(mode)
        let live = selectedVPN(mode, ipv4: ipv4, candidates: model.vpns)
        let display = vpn == nil ? (nic.map { $0 + " · " } ?? "") + (ipv4 ? model.gateway4Text : model.gatewayText)
            : (live?.name ?? "等待唯一可用隧道")
        return HStack(spacing: 8) {
            Text(label).font(.system(size: 11, weight: .semibold))
            Text(paused ? "保留勾选，不维护路由" : display)
                .font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
                .lineLimit(1).minimumScaleFactor(0.75).textSelection(.enabled)
            Spacer(minLength: 0)
            Menu {
                Button { model.setInterfaceMode(automaticInterfaceMode, ipv4: ipv4) } label: {
                    pickerRow("自动（优先有线）", selected: !paused && mode == automaticInterfaceMode)
                }
                Divider()
                Text("物理网卡")
                ForEach(model.interfaces) { item in
                    let available = ipv4 ? item.hasIPv4 : item.hasIPv6
                    Button { model.setInterfaceMode(item.name, ipv4: ipv4) } label: {
                        pickerRow("\(item.name) · \(item.label)" + (available ? "" : "（不可用）"),
                                  selected: !paused && mode == item.name)
                    }.disabled(!available && mode != item.name)
                }
                Divider()
                Text("VPN 隧道")
                if model.vpns.isEmpty { Text("暂无已命名的 VPN") }
                ForEach(model.vpns) { item in
                    let available = selectedVPN(item.mode, ipv4: ipv4, candidates: model.vpns) != nil
                    Button { model.setInterfaceMode(item.mode, ipv4: ipv4) } label: {
                        pickerRow(item.name + " · " + item.label + (available ? "" : "（不可用或重名）"),
                                  selected: !paused && mode == item.mode)
                    }.disabled(!available)
                }
                Divider()
                Button { model.setInterfaceMode("paused", ipv4: ipv4) } label: {
                    pickerRow("暂停 " + label, selected: paused)
                }
            } label: {
                Text(paused ? "已暂停" : mode == automaticInterfaceMode ? "自动" : String((vpn ?? mode).prefix(18)))
                    .font(.system(size: 11, weight: .medium))
            }
            .menuStyle(.borderlessButton).fixedSize().disabled(model.isBusy)
            .accessibilityLabel(label + " 出口网卡").help("选择或暂停 " + label + " 的直连出口")
        }
    }

    @ViewBuilder private func pickerRow(_ title: String, selected: Bool) -> some View {
        if selected { Label(title, systemImage: "checkmark") } else { Text(title) }
    }

    private var broadDefaultWarning: some View {
        HStack(alignment: .center, spacing: 11) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 18)).foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 4) {
                Text("发现 IPv6 默认直连路由").font(.system(size: 12, weight: .semibold))
                Text("其他 IPv6 可能绕过代理。移除默认直连不会自动启用代理，未正确配置时可能无法联网。")
                    .font(.system(size: 10)).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 4)
            Button("移除默认直连") { model.removeBroadDefault() }
                .controlSize(.small).disabled(model.isBusy)
        }
        .padding(13)
        .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 11))
        .overlay(RoundedRectangle(cornerRadius: 11).strokeBorder(Color.orange.opacity(0.22)))
    }

    private var entriesPanel: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Text("直连地址").font(.system(size: 13, weight: .semibold))
                Text("\(model.entries.filter(\.enabled).count) / \(model.entries.count) 已选")
                    .font(.system(size: 10)).foregroundStyle(.secondary)
                Spacer()
                Picker("地址类型", selection: $family) {
                    Text("全部").tag(0)
                    Text("IPv4").tag(4)
                    Text("IPv6").tag(6)
                }.labelsHidden().pickerStyle(.segmented).frame(width: 165)
                HStack(spacing: 7) {
                    Image(systemName: "magnifyingglass").foregroundStyle(.tertiary)
                    TextField("搜索名称、IP 或域名", text: $search)
                        .textFieldStyle(.plain)
                    if !search.isEmpty {
                        Button { search = "" } label: { Image(systemName: "xmark.circle.fill") }
                            .buttonStyle(.plain).foregroundStyle(.tertiary)
                    }
                }
                .font(.system(size: 11)).padding(.horizontal, 9).padding(.vertical, 7)
                .frame(width: 220)
                .background(UITheme.muted, in: RoundedRectangle(cornerRadius: 7))
            }
            .padding(.horizontal, 16).padding(.vertical, 13)
            Rectangle().fill(UITheme.line).frame(height: 1)
            if filteredEntries.isEmpty {
                VStack(spacing: 11) {
                    Image(systemName: search.isEmpty ? "network" : "magnifyingglass")
                        .font(.system(size: 30, weight: .light)).foregroundStyle(.tertiary)
                    Text(search.isEmpty ? "当前列表还没有地址" : "没有找到匹配地址")
                        .font(.system(size: 13, weight: .medium))
                    Text(search.isEmpty ? "从 SSH 配置导入，或手动添加需要直连的服务器。" : "试试其他名称、地址或来源关键词。")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(30)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(filteredEntries) { entry in
                            entryRow(entry)
                            if entry.id != filteredEntries.last?.id {
                                Rectangle().fill(UITheme.line).frame(height: 1).padding(.leading, 52)
                            }
                        }
                    }
                }
                .frame(maxHeight: .infinity)
            }
            Rectangle().fill(UITheme.line).frame(height: 1)
            HStack {
                Text("IPv4 /32 · IPv6 /128 · DDNS 每分钟检查公网 IPv4")
                Spacer()
                Text("双击条目编辑")
            }
            .font(.system(size: 10)).foregroundStyle(.tertiary)
            .padding(.horizontal, 16).padding(.vertical, 10)
        }
        .frame(maxWidth: .infinity, minHeight: 200, maxHeight: .infinity)
        .background(UITheme.panel, in: RoundedRectangle(cornerRadius: 13))
        .clipShape(RoundedRectangle(cornerRadius: 13))
        .overlay(RoundedRectangle(cornerRadius: 13).strokeBorder(UITheme.line))
    }

    private func entryRow(_ entry: WhitelistEntry) -> some View {
        let state = !entry.enabled ? "已停用" : (model.routeStatus[entry.address] ?? (model.isEnabled ? "等待应用" : "待开启"))
        return HStack(spacing: 13) {
            Toggle("启用 \(entry.name.isEmpty ? entry.address : entry.name)", isOn: Binding(
                get: { entry.enabled },
                set: { enabled in
                    var updated = entry
                    updated.enabled = enabled
                    model.updateEntry(updated)
                }
            ))
            .toggleStyle(.checkbox).labelsHidden().disabled(model.isBusy)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(entry.name.isEmpty ? "未命名服务器" : entry.name)
                        .font(.system(size: 12, weight: .semibold)).lineLimit(1)
                    if !entry.sources.isEmpty {
                        Text(DNSQuery(entry) != nil ? "DDNS" : entry.isWeChatAutomatic ? "微信自动" : entry.automaticSource == sshDynamicAutomaticSource ? "SSH 动态" : (entry.sources.contains(where: { $0.lowercased().contains("ssh") }) ? "SSH" : "手动"))
                            .font(.system(size: 8, weight: .semibold))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 5).padding(.vertical, 2)
                            .background(UITheme.muted, in: RoundedRectangle(cornerRadius: 3))
                            .help(entry.sources.joined(separator: "\n"))
                    }
                }
                Text(entry.address + (model.dnsSummary(entry).map { " → " + $0 } ?? ""))
                    .help(entry.address + (model.dnsSummary(entry).map { " · " + $0 } ?? ""))
                    .font(.system(size: 11, weight: .regular, design: .monospaced))
                    .foregroundStyle(.secondary).lineLimit(1).textSelection(.enabled)
            }
            Spacer(minLength: 8)
            HStack(spacing: 5) {
                Circle().fill(routeColor(state, enabled: entry.enabled)).frame(width: 5, height: 5)
                Text(state).font(.system(size: 10)).lineLimit(1)
            }
            .foregroundStyle(routeColor(state, enabled: entry.enabled))
            .padding(.horizontal, 8).padding(.vertical, 5)
            .background(routeColor(state, enabled: entry.enabled).opacity(0.07), in: Capsule())
            .frame(maxWidth: 140, alignment: .trailing)
            Menu {
                Button("编辑地址", systemImage: "pencil") { edit(entry) }
                Button("复制地址", systemImage: "doc.on.doc") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(entry.address, forType: .string)
                }
                if entry.isWeChatAutomatic {
                    Button("固定为手动条目", systemImage: "pin") { model.pinWeChatEntry(entry) }
                }
                Divider()
                Button("移出白名单", systemImage: "trash", role: .destructive) { pendingDelete = entry }
            } label: { Image(systemName: "ellipsis").frame(width: 18, height: 22) }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            .disabled(model.isBusy)
        }
        .padding(.horizontal, 16).padding(.vertical, 13)
        .background(selectedID == entry.id ? UITheme.accent.opacity(0.055) : Color.clear)
        .contentShape(Rectangle())
        .onTapGesture(count: 2) { if !model.isBusy { edit(entry) } }
        .onTapGesture { selectedID = entry.id }
        .contextMenu {
            Button("编辑地址") { edit(entry) }
            Button("移出白名单", role: .destructive) { pendingDelete = entry }
        }
    }

    private func routeColor(_ status: String, enabled: Bool) -> Color {
        if !enabled { return .secondary }
        if status.contains("失败") || status.contains("错误") { return .red }
        if status.contains("虚拟 IP") || ["隧道已变化", "使用缓存", "无公网 IPv4", "超出地址上限"].contains(status) || status.contains("冲突") || status.contains("等待") || status.contains("无网关") { return .orange }
        if model.isEnabled && (status == "已生效" || status.contains("Wi-Fi") || status.contains("直连")) { return UITheme.accent }
        return .secondary
    }

    private func edit(_ entry: WhitelistEntry) {
        editingEntry = entry
        showEditor = true
    }

    private var logsSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                VStack(alignment: .leading, spacing: 5) {
                    Text("运行记录").font(.title2.weight(.bold))
                    Text("查看本次运行的路由更新与状态变化。")
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                }
                Spacer()
                Button("完成") { showLogs = false }.keyboardShortcut(.defaultAction)
            }
            ScrollView {
                Text(model.logLines.isEmpty ? "暂无运行记录。" : model.logLines.joined(separator: "\n\n"))
                    .font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .topLeading).padding(16)
            }
            .background(UITheme.muted, in: RoundedRectangle(cornerRadius: 10))
        }
        .padding(24).frame(width: 640, height: 420)
    }

    private var helpSheet: some View {
        VStack(alignment: .leading, spacing: 22) {
            HStack {
                Text("使用说明与隐私").font(.title2.weight(.bold))
                Spacer()
                Button("完成") { showHelp = false }.keyboardShortcut(.defaultAction)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
            helpItem("bubble.left.and.bubble.right", "微信 IPv6 自动维护", "每 3 秒读取微信及辅助进程的连接目标；微信未运行时每 15 秒检查。最多缓存 128 个动态地址，总白名单上限 256。关闭自动维护会撤销动态路由但保留缓存；手动条目保留。动态地址 7 天未出现且无连接时清理，停用条目不会自动恢复。")
            helpItem("network", "自动发现的范围", "可能包括微信内打开的网站。规则按目标 IP 对整台 Mac 生效。无法识别本地代理背后的目标，也不保证捕获极短连接或所有 UDP 目标。不会强制 IPv6；首次连接可能需要重试。只读取进程路径、连接地址和状态，不读取聊天内容。")
            helpItem("shield.lefthalf.filled", "白名单外 IPv6", "跟随系统不增加公网路由。指定 VPN 会将 2000::/3 导向所选隧道，默认勾选断线时拒绝。禁止直连会拒绝此范围的普通流量。白名单 /128 和其他更具体路由仍可优先。请先为代理节点保留必要的白名单。暂停 IPv6、停止管理或退出后撤销这些策略，系统重新选路。此功能不提供防火墙级隔离。")
            helpItem("arrow.left.arrow.right", "本地中转", "仅在 127.0.0.1 监听，本机其他程序也能连接。中转经唯一的指定 VPN 向固定 IPv6 目标转发 TCP 和 UDP，不解析域名，不保存代理密码。停止路由管理不会停止监听。隧道失效后等待重连，退出应用即停止。UDP 收发计数用于判断回包，监听成功不代表上游可用。")
            helpItem("shield", "DNS 自动保护", "新策略启用前检查系统默认解析器，并经小火箭虚拟 DNS 查询 example.com。发现其他解析器会暂缓切换，原策略继续生效。请移除其他 VPN 的 DNS 配置后重连，再点击重新检查。此项不修改系统 DNS，不保证小火箭的上游或其他应用的解析路径。")
            helpItem("link", "VPN 与 DDNS", "手动输入 DDNS 域名后，管理期间每分钟查询公网 IPv4。只使用小火箭虚拟 DNS，不回退。若返回虚拟 IP，请手动添加公网 IPv4。VPN 按名称跟踪，仅在同名隧道唯一且支持该协议时维护路由。隧道不可用时移除本应用的对应路由，其他流量由系统选路。")
            helpItem("wifi", "插网线或切换 Wi-Fi 无需修改地址", "出口网卡可选“自动（优先有线）”或固定某块网卡（如 en0、en9）。IPv4 和 IPv6 可分别选择或暂停。管理时自动读取所选网卡的网关。同网段的目标走局域网，无需主机路由。")
            helpItem("lock.shield", "白名单地址会看到你的真实出口", "通过物理网卡直连时，目标服务器可以看到该网络的出口 IP。移除默认直连路由不会自动启用代理；Shadowrocket 未配置好时，白名单外 IPv6 可能不可用。")
            helpItem("doc.on.doc", "系统 HTTP 代理需要额外规则", "使用系统 HTTP/HTTPS 代理的应用会先将请求交给 Shadowrocket，单靠主机路由不能强制这些请求直连。点击“复制 Shadowrocket 直连规则”，将 DIRECT 规则加入其配置，并放在其他可能先匹配的规则之前。")
            helpItem("arrow.down.doc", "SSH 导入可以重复执行", "导入 SSH 配置中的 IPv6 字面地址。重复地址会合并；域名不自动解析。导入仅更新本应用的白名单，不修改 SSH 配置。")
            helpItem("terminal", "SSH Config 更新（默认关闭）", "只有设置令牌并启用后才会工作：只在你点击时读取 netbridge Controller，令牌保存在钥匙串。启用时备份 ~/.ssh/config 并在顶部加一行 Include，之后只改 ~/.ssh/config.d/netbridge-dynamic。不读取密钥，也不发起 SSH 连接。")
            helpItem("power", "关闭窗口后仍可在菜单栏管理", "停止管理或退出应用时会清理本应用创建的路由。当前为手动启动，没有启用登录自启。")
            helpItem("person.badge.key", "为什么需要管理员授权", "修改系统路由需要管理员权限。管理服务未运行时，开启管理会通过 macOS 授权安装并启动服务；退出应用后服务也会停止。白名单保存在你的电脑上。")
                }
            }
        }
        .padding(26).frame(width: 620, height: 650)
    }

    private func helpItem(_ icon: String, _ title: String, _ detail: String) -> some View {
        HStack(alignment: .top, spacing: 13) {
            Image(systemName: icon).font(.system(size: 17)).foregroundStyle(UITheme.accent).frame(width: 25)
            VStack(alignment: .leading, spacing: 6) {
                Text(title).font(.system(size: 13, weight: .semibold))
                Text(detail).font(.system(size: 12)).foregroundStyle(.secondary)
                    .lineSpacing(4).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

private struct EntryEditorView: View {
    let entry: WhitelistEntry?
    let save: (String, String) -> String?
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var address = ""
    @State private var error: String?
    @FocusState private var addressFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            HStack(spacing: 12) {
                Image(systemName: entry == nil ? "plus.circle.fill" : "pencil.circle.fill")
                    .font(.system(size: 32)).foregroundStyle(UITheme.accent)
                VStack(alignment: .leading, spacing: 5) {
                    Text(entry == nil ? "添加直连地址" : "编辑直连地址")
                        .font(.system(size: 21, weight: .bold))
                    Text("通过所选网卡或 VPN 隧道维护主机路由。")
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                }
            }
            VStack(alignment: .leading, spacing: 8) {
                Text("名称").font(.system(size: 12, weight: .medium))
                TextField("例如：工作服务器", text: $name).textFieldStyle(.roundedBorder).controlSize(.large)
            }
            VStack(alignment: .leading, spacing: 8) {
                Text("IP 地址或 DDNS 域名").font(.system(size: 12, weight: .medium))
                TextField("203.0.113.8、2001:db8::1 或 vpn.example.com", text: $address)
                    .font(.system(size: 13, design: .monospaced))
                    .textFieldStyle(.roundedBorder).controlSize(.large).focused($addressFocused)
                Text("单个 IP 可带 /32 或 /128。域名只解析公网 IPv4，请省略端口。")
                    .font(.system(size: 10)).foregroundStyle(.secondary)
                if canonicalDomain(address) != nil {
                    Text("仅通过 Shadowrocket 虚拟 DNS 查询。遇到虚拟 IP 时，请改填真实公网 IPv4。")
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }
            }
            if let error {
                Label(error, systemImage: "exclamationmark.circle.fill")
                    .font(.system(size: 11)).foregroundStyle(.red)
            }
            HStack(alignment: .top, spacing: 7) {
                Image(systemName: "info.circle")
                Text("直连目标可看到当前网络的出口 IP。主机路由对所有应用和端口生效。")
                    .fixedSize(horizontal: false, vertical: true)
            }
            .font(.system(size: 11)).foregroundStyle(.secondary)
            .padding(12).background(UITheme.muted, in: RoundedRectangle(cornerRadius: 9))
            HStack {
                Spacer()
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(entry == nil ? "加入白名单" : "保存修改") { commit() }
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }
        .padding(26).frame(width: 480)
        .tint(UITheme.accent)
        .onAppear {
            name = entry?.name ?? ""
            address = entry?.address ?? ""
            addressFocused = true
        }
    }

    private func commit() {
        let value = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let normalized = canonicalTarget(value) else {
            error = "请输入单个 IPv4、IPv6 或完整域名，不含端口或网址前缀。"
            return
        }
        error = save(normalized, name.trimmingCharacters(in: .whitespacesAndNewlines))
        if error == nil { dismiss() }
    }
}

private func sameHost(_ lhs: String, _ rhs: String) -> Bool {
    if let left = canonicalTarget(lhs), let right = canonicalTarget(rhs) { return left == right }
    return lhs == rhs
}

struct StatusMenuView: View {
    @ObservedObject private var relay = RelayModel.shared
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text("Wi-Fi 出口管理")
        Label(model.isEnabled ? "IP 白名单管理已开启" : "IP 白名单管理未开启", systemImage: model.isEnabled ? "checkmark.circle" : "pause.circle")
        Text("\(model.entries.filter(\.enabled).count) 个地址已勾选")
        Text("白名单外 IPv6 · " + (model.pauseIPv6 ? "已暂停" : model.publicPolicy.title))
        Text("本地中转 · " + relay.badge)
        if model.dnsWarning { Text(model.dnsNotice) }
        if model.policyAttention { Label("请核对白名单外 IPv6 出口", systemImage: "exclamationmark.triangle") }
        if model.broadDefaultGateway != nil { Label("存在默认 IPv6 直连路由", systemImage: "exclamationmark.triangle") }
        Divider()
        Button(model.isEnabled ? "停止管理" : "开启管理") {
            if model.isEnabled { model.deactivate() } else { model.activate() }
        }.disabled(model.isBusy)
        Button("打开白名单窗口") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }.keyboardShortcut("o", modifiers: .command)
        Button("刷新状态") { model.refresh(forceDNS: true) }.disabled(model.isBusy)
        Divider()
        Button("退出 Wi-Fi 出口管理") { NSApp.terminate(nil) }.keyboardShortcut("q", modifiers: .command)
    }
}
