import Foundation
import Darwin

#if !RELAY_LOOPBACK_TEST
#error("Build this target with -D RELAY_LOOPBACK_TEST")
#endif

let args = CommandLine.arguments
let local = UInt16(args[1])!, remote = UInt16(args[2])!
func config(_ address: String = "2001:db8::123", _ mode: String = "vpn:Example") -> RelayConfig {
    RelayConfig(localPort: local, address: address, remotePort: remote, mode: mode)
}
precondition(config().valid && config("fd00::12").valid)
for address in ["", "::1", "::", "fe80::1", "ff02::1", "example.org", "192.0.2.1", "2::1"] {
    precondition(!config(address).valid)
}
precondition(!config("2001:db8::2", "auto").valid)
let example = """
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280 index 10
    inet6 fd00::8 prefixlen 128
    agent domain:NetworkExtension type:VPN desc:"VPN: Example"
"""
let changed = example.replacingOccurrences(of: "utun4", with: "utun6").replacingOccurrences(of: "index 10", with: "index 12")
precondition(RelayLink.find(config().mode, example)?.vpn.name == "utun4")
precondition(RelayLink.find(config().mode, changed)?.vpn.index == 12)
precondition(RelayLink.find(config().mode, example + "\n" + changed) == nil)
let index = Int(if_nametoindex("lo0"))
func loopback(_ idx: Int) -> RelayLink {
    RelayLink(vpn: VPNInterface(name: "lo0", label: "Example", index: idx, supports4: false, supports6: true), source: "::1")
}
let engine = RelayEngine(config(), udpTTL: 1.0)
let queue = DispatchQueue(label: "test.relay")
func tick() {
    engine.tick(timeout: 10)
    queue.async { tick() }
}
queue.async { tick() }
while let command = readLine() {
    queue.sync {
        switch command {
        case "connect": engine.apply(loopback(index))
        case "stale": engine.apply(loopback(index+1))
        case "disconnect": engine.apply(nil)
        case "stats": break
        case "stop": engine.stop()
        default: fatalError("invalid command")
        }
        let s = engine.stats
        print(s.listening ? 1 : 0, s.tcp, s.udp, s.tcpUp, s.tcpDown, s.udpSent, s.udpReceived,
              s.udpUp, s.udpDown, s.errors, s.status.contains("占用") ? 1 : 0)
        fflush(stdout)
    }
    if command == "stop" { break }
}
