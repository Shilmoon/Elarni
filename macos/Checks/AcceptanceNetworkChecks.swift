import Foundation
import Network

// Loopback-only checks of the network test oracle, runnable without a VPN.
@main
struct AcceptanceNetworkChecks {
  static func main() async throws {
    let args = CommandLine.arguments
    guard args.count == 4, let tcp = UInt16(args[2]), let udp = UInt16(args[3]),
          ["127.0.0.1", "::1"].contains(args[1]) else { throw ProbeFailure.fixture }
    let host = args[1]
    for datagram in [false, true] {
      let stream = try AcceptanceSocket(host: host, port: datagram ? udp : tcp, datagram: datagram)
      defer { stream.close() }
      try await stream.open()
      let first = try await stream.exchange(egress: [host])
      _ = try await stream.exchange(egress: [host], connectionID: datagram ? nil : first.connection)
      do {
        _ = try await stream.exchange(egress: ["192.0.2.99"])
        throw ProbeFailure.response
      } catch ProbeFailure.wrongEgress { }
      if !datagram {
        do {
          _ = try await stream.exchange(egress: [host], connectionID: UUID().uuidString)
          throw ProbeFailure.response
        } catch ProbeFailure.streamReplaced { }
      }
      stream.close()
      do {
        _ = try await stream.exchange(egress: [host])
        throw ProbeFailure.response
      } catch ProbeFailure.transport { }
    }
    // A one-way datagram is reported by the receiver, and an unsent nonce is not.
    let datagram = try AcceptanceSocket(host: host, port: udp, datagram: true)
    defer { datagram.close() }
    try await datagram.open()
    let sent = UUID().uuidString
    try await datagram.send(sent)
    let query = try AcceptanceSocket(host: host, port: tcp)
    defer { query.close() }
    try await query.open()
    var peers: [String] = []
    for _ in 0..<40 where peers.isEmpty {
      peers = try await query.arrivals(of: sent)
      if peers.isEmpty { try await Task.sleep(for: .milliseconds(50)) }
    }
    guard peers == [host], try await query.arrivals(of: UUID().uuidString).isEmpty else { throw ProbeFailure.response }
    // A stream the responder closes without an answer is a transport failure, not a malformed answer.
    let closed = try AcceptanceSocket(host: host, port: tcp)
    defer { closed.close() }
    try await closed.open()
    do {
      _ = try await closed.arrivals(of: "no nonce")
      throw ProbeFailure.response
    } catch ProbeFailure.transport { }
    if host == "127.0.0.1" {
      // The listener probe: the responder's port accepts; a port whose only socket was just closed refuses.
      let held = Darwin.socket(AF_INET, SOCK_STREAM, 0)
      var address = sockaddr_in()
      var length = socklen_t(MemoryLayout<sockaddr_in>.size)
      address.sin_family = sa_family_t(AF_INET)
      address.sin_addr.s_addr = inet_addr("127.0.0.1")
      let bound = withUnsafeMutablePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          Darwin.bind(held, $0, length) == 0 && getsockname(held, $0, &length) == 0
        }
      }
      Darwin.close(held)
      guard bound, try AcceptanceSocket.listening(tcp),
            try !AcceptanceSocket.listening(UInt16(bigEndian: address.sin_port)) else { throw ProbeFailure.response }
    }
    guard await AcceptanceSocket.resolves("localhost", family: AF_INET) else { throw ProbeFailure.response }
    print("Swift network oracle: TCP/UDP round trips, retained stream, wrong egress, replaced stream, closed socket, " +
          "one-way arrival, unanswered stream, listener probe, resolver passed")
  }
}
