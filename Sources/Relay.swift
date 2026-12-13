import Foundation
import Darwin

/// Fixed-endpoint, unprivileged relay. The local peer supplies bytes only.
/// No route mutations, proxy credentials or remote address negotiation.
struct RelayConfig: Codable, Equatable {
    let localPort: UInt16
    let address: String
    let remotePort: UInt16
    let mode: String

    var valid: Bool {
        guard localPort >= 1024, remotePort > 0, canonicalIPv6(address) == address,
              vpnLabel(mode) != nil, let first = address.split(separator: ":").first,
              let prefix = UInt16(first, radix: 16) else { return false }
        return prefix & 0xe000 == 0x2000 || prefix & 0xfe00 == 0xfc00
    }
}

struct RelayLink: Equatable {
    let vpn: VPNInterface
    let source: String

    static func find(_ mode: String, _ text: String) -> RelayLink? {
        let blocks = parseIfconfigBlocks(text)
        guard let vpn = selectedVPN(mode, ipv4: false, candidates: discoverVPNs(blocks)),
              let block = blocks[vpn.name], let source = usableIPv6Prefixes(block).first?.address else { return nil }
        return RelayLink(vpn: vpn, source: source)
    }
}

struct RelayStats: Equatable {
    var status = "未启动"
    var listening = false
    var tcp = 0, udp = 0, connecting = 0
    var tcpUp: Int64 = 0, tcpDown: Int64 = 0, udpUp: Int64 = 0, udpDown: Int64 = 0
    var udpSent = 0, udpReceived = 0
    var errors = 0
    var lastError = ""
}

private func now() -> TimeInterval { ProcessInfo.processInfo.systemUptime }
private let rd = Int16(POLLIN), wr = Int16(POLLOUT)
private let bad = Int16(POLLERR | POLLNVAL), hup = Int16(POLLHUP)

private struct RelayError: LocalizedError {
    let errorDescription: String?
    init(_ action: String, _ code: Int32 = errno) {
        errorDescription = action + " · " + (code == EADDRINUSE ? "端口已占用，请先停止旧中转" : String(cString: strerror(code)))
    }
}

private func withAddress<T, R>(_ addr: inout T, _ body: (UnsafePointer<sockaddr>, socklen_t) -> R) -> R {
    withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<T>.size)) }
    }
}
private func ipv6(_ literal: String, _ port: UInt16) throws -> sockaddr_in6 {
    var addr = sockaddr_in6()
    addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
    addr.sin6_family = sa_family_t(AF_INET6)
    addr.sin6_port = port.bigEndian
    guard inet_pton(AF_INET6, literal, &addr.sin6_addr) == 1 else { throw RelayError("IPv6 地址无效", EINVAL) }
    return addr
}

private func prepare(_ fd: Int32) throws {
    var one: Int32 = 1
    guard fd >= 0, fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
          fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
          setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, 4) == 0 else {
        throw RelayError("套接字初始化失败")
    }
}

private func listener(_ type: Int32, _ port: UInt16) throws -> Int32 {
    let fd = socket(AF_INET, type, 0)
    do {
        try prepare(fd)
        var local = sockaddr_in()
        local.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        local.sin_family = sa_family_t(AF_INET)
        local.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian
        local.sin_port = port.bigEndian
        if type == SOCK_STREAM {
            var one: Int32 = 1
            guard setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, 4) == 0 else { throw RelayError("TCP 初始化失败") }
        }
        guard withAddress(&local, { Darwin.bind(fd, $0, $1) }) == 0 else {
            throw RelayError(type == SOCK_STREAM ? "TCP 监听失败" : "UDP 监听失败")
        }
        if type == SOCK_STREAM && listen(fd, 128) != 0 { throw RelayError("TCP 监听失败") }
        return fd
    } catch { if fd >= 0 { close(fd) }; throw error }
}

// Each direction has at most one outstanding buffer. An EOF is propagated
// only after that buffer drains, preserving half-closed request/response flows.
private final class Direction {
    let src: Int32, dst: Int32
    private var data = Data()
    private var offset = 0
    private(set) var eof = false
    var reading: Int16 { !eof && data.isEmpty ? rd : 0 }
    var writing: Int16 { data.isEmpty ? 0 : wr }
    init(_ src: Int32, _ dst: Int32) { self.src = src; self.dst = dst }

    func move(_ input: Int16, _ output: Int16) throws -> Int {
        guard input != 0 || output != 0 else { return 0 }
        if reading != 0 && input & (rd | hup) != 0 {
            var chunk = Data(count: 32768)
            let n = chunk.withUnsafeMutableBytes { recv(src, $0.baseAddress, $0.count, 0) }
            if n == 0 { eof = true; _ = shutdown(dst, SHUT_WR); return 0 }
            if n < 0 {
                if errno == EAGAIN || errno == EINTR { return 0 }
                throw RelayError("TCP 接收")
            }
            chunk.count = n
            data = chunk
        }
        guard !data.isEmpty else { return 0 }
        let n = data.withUnsafeBytes { send(dst, $0.baseAddress!.advanced(by: offset), $0.count - offset, 0) }
        guard n > 0 else {
            if n < 0 && (errno == EAGAIN || errno == EINTR) && output & hup == 0 { return 0 }
            throw RelayError("TCP 发送")
        }
        offset += n
        if offset == data.count { data = Data(); offset = 0 }
        return n
    }
}

private final class StreamPair {
    let up: Direction, down: Direction
    var connecting: Bool
    var last = now()
    init(_ local: Int32, _ remote: Int32, _ pending: Bool) {
        up = Direction(local, remote)
        down = Direction(remote, local)
        connecting = pending
    }
    func closeBoth() { close(up.src); close(down.src) }
}

private struct DatagramPeer {
    let fd: Int32
    var client: sockaddr_in
    var last = now()
}

/// All descriptors are owned by a single serial worker, including shutdown.
final class RelayEngine {
    let config: RelayConfig
    private(set) var stats = RelayStats()
    private var link: RelayLink?
    private var tcp: Int32 = -1, udp: Int32 = -1
    private var streams = [Int32: StreamPair]()
    // All clients have exactly the same 127.0.0.1 address. Their UDP source
    // ports are distinct and each gets its own connected IPv6 socket.
    private var peers = [UInt16: DatagramPeer]()
    private var scratch = [UInt8](repeating: 0, count: 65536)
    private let udpTTL: TimeInterval

    init(_ config: RelayConfig, udpTTL: TimeInterval = 90) {
        self.config = config
        self.udpTTL = udpTTL
    }
    deinit { stop() }

    func stop() {
        if tcp >= 0 { close(tcp); tcp = -1 }
        if udp >= 0 { close(udp); udp = -1 }
        for pair in streams.values { pair.closeBoth() }
        for item in peers.values { close(item.fd) }
        streams.removeAll()
        peers.removeAll()
        link = nil
        stats.listening = false
        stats.tcp = 0; stats.udp = 0; stats.connecting = 0
        stats.status = "已停止"
    }

    func apply(_ next: RelayLink?) {
        if link != nil && link == next { return }
        stop()
        guard config.valid else { stats.status = "请检查端口、IPv6 和 VPN 名称"; return }
        guard let next, next.vpn.mode == config.mode, next.vpn.supports6,
              UInt32(exactly: next.vpn.index) == if_nametoindex(next.vpn.name),
              next.vpn.index > 0 else {
            stats.status = "等待唯一可用的 IPv6 VPN · " + config.title
            return
        }
        do {
            tcp = try listener(SOCK_STREAM, config.localPort)
            udp = try listener(SOCK_DGRAM, config.localPort)
            link = next
            stats.status = "监听中 · " + config.title + " · " + next.vpn.name
            stats.listening = true
        } catch { stop(); stats.status = error.localizedDescription }
    }

    private func dial(_ type: Int32) throws -> (Int32, Bool) {
        guard let link, var idx = UInt32(exactly: link.vpn.index), idx > 0,
              if_nametoindex(link.vpn.name) == idx else { throw RelayError("隧道已改变", ENETDOWN) }
        let fd = socket(AF_INET6, type, 0)
        do {
            try prepare(fd)
            var source = try ipv6(link.source, 0)
            #if RELAY_LOOPBACK_TEST
            precondition(link.vpn.name == "lo0" && link.source == "::1")
            var remote = try ipv6("::1", config.remotePort)
            #else
            var remote = try ipv6(config.address, config.remotePort)
            #endif
            guard setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, 4) == 0,
                  withAddress(&source, { Darwin.bind(fd, $0, $1) }) == 0 else { throw RelayError("绑定隧道") }
            let rc = withAddress(&remote) { Darwin.connect(fd, $0, $1) }
            guard rc == 0 || (type == SOCK_STREAM && errno == EINPROGRESS) else { throw RelayError("连接目标") }
            return (fd, rc != 0)
        } catch { if fd >= 0 { close(fd) }; throw error }
    }

    private func failed(_ error: Error) {
        stats.errors += 1
        stats.lastError = error.localizedDescription
    }

    private func acceptClient() {
        var addr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let fd = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(tcp, $0, &len) }
        }
        guard fd >= 0 else {
            if errno != EAGAIN && errno != EINTR {
                failed(RelayError("接受连接")); usleep(20_000)
            }
            return
        }
        do {
            guard addr.sin_addr.s_addr == UInt32(INADDR_LOOPBACK).bigEndian else { close(fd); return }
            guard streams.count < 192 else { throw RelayError("TCP 连接已达上限", ENOBUFS) }
            try prepare(fd)
            let (target, pending) = try dial(SOCK_STREAM)
            streams[fd] = StreamPair(fd, target, pending)
        } catch { close(fd); failed(error) }
    }

    private func datagram() {
        var addr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let n = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { client in
                scratch.withUnsafeMutableBytes { recvfrom(udp, $0.baseAddress, $0.count, 0, client, &len) }
            }
        }
        guard n >= 0, addr.sin_addr.s_addr == UInt32(INADDR_LOOPBACK).bigEndian, addr.sin_port != 0 else { return }
        let key = addr.sin_port
        do {
            if peers[key] == nil {
                guard peers.count < 128 else { throw RelayError("UDP 会话已达上限", ENOBUFS) }
                let (fd, _) = try dial(SOCK_DGRAM)
                peers[key] = DatagramPeer(fd: fd, client: addr)
            }
            guard let fd = peers[key]?.fd else { return }
            guard scratch.withUnsafeBytes({ send(fd, $0.baseAddress, n, 0) }) == n else { throw RelayError("UDP 发往目标") }
            peers[key]?.last = now()
            stats.udpUp += Int64(n); stats.udpSent += 1
        } catch {
            if let peer = peers.removeValue(forKey: key) { close(peer.fd) }
            failed(error)
        }
    }

    private func reply(_ peer: DatagramPeer) throws {
        let n = scratch.withUnsafeMutableBytes { recv(peer.fd, $0.baseAddress, $0.count, 0) }
        if n < 0 && (errno == EAGAIN || errno == EINTR) { return }
        guard n >= 0 else { throw RelayError("UDP 接收回包") }
        var addr = peer.client
        let result = withAddress(&addr) { target, len in
            scratch.withUnsafeBytes { sendto(udp, $0.baseAddress, n, 0, target, len) }
        }
        guard result == n else { throw RelayError("UDP 返回本机") }
        peers[addr.sin_port]?.last = now()
        stats.udpDown += Int64(n); stats.udpReceived += 1
    }

    private func transfer(_ pair: StreamPair, _ a: Int16, _ b: Int16, _ time: TimeInterval) throws -> Bool {
        if pair.connecting {
            guard time - pair.last < 8 else { throw RelayError("TCP 连接超时", ETIMEDOUT) }
            guard b != 0 else { return true }
            var code: Int32 = 0
            var size = socklen_t(4)
            guard getsockopt(pair.down.src, SOL_SOCKET, SO_ERROR, &code, &size) == 0 else { throw RelayError("TCP 连接") }
            if code != 0 { throw RelayError("TCP 连接", code) }
            pair.connecting = false
            pair.last = time
        }
        if (a | b) & bad != 0 { throw RelayError("TCP 连接异常", ECONNRESET) }
        let sent = try pair.up.move(a, b)
        stats.tcpUp += Int64(sent)
        let received = try pair.down.move(b, a)
        stats.tcpDown += Int64(received)
        if sent + received > 0 { pair.last = time }
        if pair.up.eof && pair.down.eof { return false }
        return time - pair.last < (pair.up.eof || pair.down.eof ? 60 : 3600)
    }

    func tick(timeout: Int32 = 100) {
        guard let link else { usleep(useconds_t(max(0, timeout)) * 1000); return }
        guard if_nametoindex(link.vpn.name) == UInt32(link.vpn.index) else { apply(nil); return }
        let pairs = Array(streams.values)
        let sources = Array(peers.keys)
        var fds = [pollfd(fd: tcp, events: rd, revents: 0), pollfd(fd: udp, events: rd, revents: 0)]
        func add(_ fd: Int32, _ events: Int16) {
            fds.append(pollfd(fd: events == 0 ? -1 : fd, events: events, revents: 0))
        }
        for pair in pairs {
            add(pair.up.src, pair.connecting ? 0 : pair.up.reading | pair.down.writing)
            add(pair.down.src, pair.connecting ? wr : pair.down.reading | pair.up.writing)
        }
        for key in sources { add(peers[key]!.fd, rd) }
        let count = nfds_t(fds.count)
        let result = poll(&fds, count, timeout)
        if result < 0 && errno == EINTR { return }
        if result < 0 || (fds[0].revents | fds[1].revents) & (bad | hup) != 0 {
            stop()
            stats.status = "监听异常，等待重试"
            return
        }
        let time = now()
        var i = 2
        for pair in pairs {
            defer { i += 2 }
            do {
                if try transfer(pair, fds[i].revents, fds[i+1].revents, time) { continue }
            } catch { failed(error) }
            streams.removeValue(forKey: pair.up.src)
            pair.closeBoth()
        }
        for key in sources {
            defer { i += 1 }
            guard let peer = peers[key] else { continue }
            do {
                if fds[i].revents & (bad | hup) != 0 { throw RelayError("UDP 会话异常", EIO) }
                if fds[i].revents & rd != 0 { try reply(peer); continue }
                if time - peer.last < udpTTL { continue }
            } catch { failed(error) }
            close(peer.fd)
            peers.removeValue(forKey: key)
        }
        if fds[0].revents & rd != 0 { acceptClient() }
        if fds[1].revents & rd != 0 { datagram() }
        stats.connecting = streams.values.filter { $0.connecting }.count
        stats.tcp = streams.count - stats.connecting
        stats.udp = peers.count
    }
}

extension RelayConfig {
    var title: String { vpnLabel(mode) ?? "VPN" }
}

// Discover the named VPN on a different queue so ifconfig never pauses traffic.
final class RelaySession {
    private let queue = DispatchQueue(label: "relay.io", qos: .userInitiated)
    private let scan = DispatchQueue(label: "relay.network", qos: .utility)
    private let engine: RelayEngine
    private let output: (RelayStats) -> Void
    private var stopped = false
    private var nextOutput = 0.0
    private var deadline = 0.0
    private var previous: RelayStats?

    init(_ config: RelayConfig, output: @escaping (RelayStats) -> Void) {
        engine = RelayEngine(config)
        self.output = output
    }
    func start() {
        // Allow room for both ends of each stream plus application files.
        var limits = rlimit()
        if getrlimit(RLIMIT_NOFILE, &limits) == 0, limits.rlim_cur < 1024 {
            limits.rlim_cur = min(limits.rlim_max, 1024)
            _ = setrlimit(RLIMIT_NOFILE, &limits)
        }
        let mode = engine.config.mode
        discover(mode)
        queue.async { [weak self] in self?.loop() }
    }
    private func discover(_ mode: String) {
        scan.async { [weak self] in
            guard let self else { return }
            let r = BoundedCommandRunner.run("/sbin/ifconfig", ["-v"], timeout: 2, outputLimit: 524288)
            let next = r.code == 0 ? RelayLink.find(mode, r.output) : nil
            self.queue.async { [weak self] in
                guard let self, !self.stopped else { return }
                self.deadline = now() + 8
                self.engine.apply(next)
                self.queue.asyncAfter(deadline: .now() + 3) { [weak self] in self?.discover(mode) }
            }
        }
    }
    private func loop() {
        guard !stopped else { return }
        if now() > deadline && engine.stats.listening { engine.apply(nil) }
        autoreleasepool { engine.tick() }
        if deadline > 0 && (now() >= nextOutput || engine.stats.status != previous?.status) {
            nextOutput = now() + 1
            if previous != engine.stats {
                previous = engine.stats
                output(engine.stats)
            }
        }
        queue.async { [weak self] in self?.loop() }
    }
    func stop() {
        queue.sync { stopped = true; engine.stop() }
    }
}
