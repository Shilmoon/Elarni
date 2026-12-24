import Darwin
import Foundation
import Network

/// Shared Darwin TCP, datagram ICMP, and ephemeral port probes used by both macOS and iOS.
/// Interface policy (`prohibitedInterfaceTypes`, `fallbackInterface`) and return floor (`minimumMilliseconds`) stay explicit at call sites.
enum DarwinNetworkProbe {
  enum Failure: Error, Equatable { case invalidPort, unavailable, timedOut, socketFailed, noRoute }

  struct ProbeAddress: Sendable {
    let family: Int32
    let storage: sockaddr_storage
    let length: socklen_t

    init?(_ info: addrinfo) {
      guard info.ai_family == AF_INET || info.ai_family == AF_INET6 else { return nil }
      var copy = sockaddr_storage()
      let len = Int(info.ai_addrlen)
      if len > 0, let addr = info.ai_addr, len <= MemoryLayout<sockaddr_storage>.size {
        withUnsafeMutableBytes(of: &copy) { $0.copyMemory(from: UnsafeRawBufferPointer(start: addr, count: len)) }
      }
      self.family = info.ai_family; self.storage = copy; self.length = info.ai_addrlen
    }
  }

  static func freePort() throws -> Int {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw Failure.socketFailed }
    defer { Darwin.close(fd) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    var length = socklen_t(address.sin_len)
    let bound = withUnsafeMutablePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        Darwin.bind(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0
      }
    }
    let port = Int(UInt16(bigEndian: address.sin_port))
    guard bound, (1...65_535).contains(port) else { throw Failure.socketFailed }
    return port
  }

  /// `fallbackInterface`: tried when the routes give the connection none it may use, as beside a VPN. Not first: a local
  /// server may be behind another interface.
  static func tcp(host: String, port: UInt16, timeout: Int, preference: String,
                  prohibitedInterfaceTypes: [NWInterface.InterfaceType] = [], fallbackInterface: NWInterface? = nil,
                  minimumMilliseconds: Int = 0) async throws -> Int {
    guard port > 0, let endpointPort = NWEndpoint.Port(rawValue: port) else { throw Failure.invalidPort }
    let parameters = NWParameters.tcp
    parameters.prohibitedInterfaceTypes = prohibitedInterfaceTypes
    if let ip = parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options {
      if preference == "ipv4" { ip.version = .v4 }
      if preference == "ipv6" { ip.version = .v6 }
    }
    func run(endsWithoutRoute: Bool) async throws -> Int {
      try await runTCP(connection: NWConnection(host: .init(host), port: endpointPort, using: parameters), timeout: .seconds(timeout),
                       minimumMilliseconds: minimumMilliseconds, endsWithoutRoute: endsWithoutRoute)
    }
    guard let fallbackInterface else { return try await run(endsWithoutRoute: false) }
    do { return try await run(endsWithoutRoute: true) } catch Failure.noRoute {
      parameters.requiredInterface = fallbackInterface
      return try await run(endsWithoutRoute: false)
    }
  }

  static func runTCP(connection: NWConnection, timeout: DispatchTimeInterval, minimumMilliseconds: Int = 0,
                     endsWithoutRoute: Bool = false) async throws -> Int {
    let result = ProbeReply()
    let queue = DispatchQueue(label: "elarni.darwin.tcp-probe")
    let start = ProcessInfo.processInfo.systemUptime
    let timeoutWork = DispatchWorkItem { [weak connection] in
      result.finish(.failure(Failure.timedOut)); connection?.cancel()
    }
    defer { timeoutWork.cancel(); connection.stateUpdateHandler = nil; connection.cancel() }
    return try await withTaskCancellationHandler {
      try Task.checkCancellation()
      return try await withCheckedThrowingContinuation { continuation in
        guard result.install(continuation) else { return }
        connection.stateUpdateHandler = { state in
          switch state {
          case .ready:
            timeoutWork.cancel()
            let elapsed = Int(max(0, (ProcessInfo.processInfo.systemUptime - start) * 1000))
            result.finish(.success(max(minimumMilliseconds, elapsed)))
          case .waiting(let error):
            // Refused loopback/target ports stay in .waiting(ECONNREFUSED) on Darwin; other waiting states can recover until timeout.
            if case .posix(.ECONNREFUSED) = error {
              timeoutWork.cancel(); result.finish(.failure(Failure.unavailable))
            } else if endsWithoutRoute, connection.currentPath?.status == .unsatisfied {
              timeoutWork.cancel(); result.finish(.failure(Failure.noRoute))
            }
          case .failed(let error):
            timeoutWork.cancel()
            if case .posix(.ETIMEDOUT) = error { result.finish(.failure(Failure.timedOut)) }
            else { result.finish(.failure(Failure.unavailable)) }
          case .cancelled:
            timeoutWork.cancel(); result.finish(.failure(CancellationError()))
          default: break
          }
        }
        queue.asyncAfter(deadline: .now() + timeout, execute: timeoutWork)
        connection.start(queue: queue)
      }
    } onCancel: {
      timeoutWork.cancel(); result.finish(.failure(CancellationError())); connection.cancel()
    }
  }

  static func icmp(host: String, timeout: Int, preference: String, minimumMilliseconds: Int = 0) async throws -> Int {
    try await runICMPAsync { job in
      try runICMP(host: host, timeout: timeout, preference: preference, minimumMilliseconds: minimumMilliseconds, job: job)
    }
  }

  static func icmp(addresses: [addrinfo], timeout: Int, minimumMilliseconds: Int = 0) async throws -> Int {
    let candidates = addresses.compactMap(ProbeAddress.init)
    return try await runICMPAsync { job in
      let deadline = ProcessInfo.processInfo.systemUptime + Double(max(1, timeout))
      return try runICMP(candidates: candidates, deadline: deadline, minimumMilliseconds: minimumMilliseconds, job: job)
    }
  }

  /// Internal seam exercising the live non-blocking `poll`/`recv`/cancellation/deadline loop on a caller-supplied socket.
  static func waitICMP(
    socket fd: Int32,
    family: Int32,
    identifier: UInt16,
    sequence: UInt16,
    payload: [UInt8],
    timeout: TimeInterval,
    minimumMilliseconds: Int = 0,
    onWaiting: (@Sendable () -> Void)? = nil
  ) async throws -> Int {
    try await runICMPAsync { job in
      let flags = fcntl(fd, F_GETFL, 0)
      guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { throw Failure.socketFailed }
      let started = ProcessInfo.processInfo.systemUptime
      let deadline = started + max(0.01, timeout)
      if let elapsed = try receiveEchoReply(
        fd: fd, family: family, identifier: identifier, sequence: sequence, payload: payload,
        started: started, deadline: deadline, minimumMilliseconds: minimumMilliseconds, job: job, onWaiting: onWaiting
      ) {
        return elapsed
      }
      throw Failure.timedOut
    }
  }

  private static func runICMPAsync(_ body: @escaping @Sendable (ProbeReply) throws -> Int) async throws -> Int {
    let job = ProbeReply()
    return try await withTaskCancellationHandler {
      try Task.checkCancellation()
      return try await withCheckedThrowingContinuation { continuation in
        guard job.install(continuation) else { return }
        DispatchQueue.global(qos: .userInitiated).async { job.finish(Result { try body(job) }) }
      }
    } onCancel: { job.cancel() }
  }

  private static func runICMP(host: String, timeout: Int, preference: String, minimumMilliseconds: Int, job: ProbeReply) throws -> Int {
    if job.cancelled { throw CancellationError() }
    let deadline = ProcessInfo.processInfo.systemUptime + Double(max(1, timeout))
    var hints = addrinfo()
    hints.ai_family = preference == "ipv4" ? AF_INET : preference == "ipv6" ? AF_INET6 : AF_UNSPEC
    hints.ai_socktype = SOCK_DGRAM
    var addresses: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, nil, &hints, &addresses) == 0, let first = addresses else { throw Failure.unavailable }
    var candidates: [ProbeAddress] = []
    var current: UnsafeMutablePointer<addrinfo>? = first
    while let item = current {
      if let candidate = ProbeAddress(item.pointee) { candidates.append(candidate) }
      current = item.pointee.ai_next
    }
    freeaddrinfo(first)
    if job.cancelled { throw CancellationError() }
    guard !candidates.isEmpty else { throw Failure.unavailable }
    return try runICMP(candidates: candidates, deadline: deadline, minimumMilliseconds: minimumMilliseconds, job: job)
  }

  private static func runICMP(candidates: [ProbeAddress], deadline: Double, minimumMilliseconds: Int, job: ProbeReply) throws -> Int {
    for (index, candidate) in candidates.enumerated() {
      if job.cancelled { throw CancellationError() }
      let remaining = deadline - ProcessInfo.processInfo.systemUptime
      guard remaining > 0 else { break }
      let end = ProcessInfo.processInfo.systemUptime + remaining / Double(candidates.count - index)
      if let result = try ping(candidate, deadline: end, minimumMilliseconds: minimumMilliseconds, job: job) { return result }
    }
    throw Failure.timedOut
  }

  private static func ping(_ address: ProbeAddress, deadline: Double, minimumMilliseconds: Int, job: ProbeReply) throws -> Int? {
    let fd = socket(address.family, SOCK_DGRAM, address.family == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6)
    guard fd >= 0 else { return nil }
    defer { Darwin.close(fd) }
    let flags = fcntl(fd, F_GETFL, 0)
    guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return nil }
    var storage = address.storage
    let connected = withUnsafePointer(to: &storage) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, address.length) == 0 }
    }
    guard connected else { return nil }
    let identifier = UInt16.random(in: 1...UInt16.max)
    let sequence = UInt16.random(in: 0...UInt16.max)
    let payload = (0..<16).map { _ in UInt8.random(in: 0...255) }
    var packet: [UInt8] = [
      address.family == AF_INET ? 8 : 128, 0, 0, 0,
      UInt8(identifier >> 8), UInt8(identifier & 255), UInt8(sequence >> 8), UInt8(sequence & 255),
    ] + payload
    if address.family == AF_INET { let sum = checksum(packet); packet[2] = UInt8(sum >> 8); packet[3] = UInt8(sum & 255) }
    if job.cancelled { throw CancellationError() }
    let started = ProcessInfo.processInfo.systemUptime
    guard Darwin.send(fd, packet, packet.count, 0) == packet.count else { return nil }
    return try receiveEchoReply(
      fd: fd, family: address.family, identifier: identifier, sequence: sequence, payload: payload,
      started: started, deadline: deadline, minimumMilliseconds: minimumMilliseconds, job: job
    )
  }

  private static func receiveEchoReply(
    fd: Int32,
    family: Int32,
    identifier: UInt16,
    sequence: UInt16,
    payload: [UInt8],
    started: Double,
    deadline: Double,
    minimumMilliseconds: Int,
    job: ProbeReply,
    onWaiting: (@Sendable () -> Void)? = nil
  ) throws -> Int? {
    var notified = false
    var buffer = [UInt8](repeating: 0, count: 4096)
    while ProcessInfo.processInfo.systemUptime < deadline {
      if job.cancelled { throw CancellationError() }
      if !notified { notified = true; onWaiting?() }
      let slice = Int32(max(1, min(50, Int((deadline - ProcessInfo.processInfo.systemUptime) * 1000))))
      var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
      let result = poll(&descriptor, 1, slice)
      if result < 0 { if errno == EINTR { continue }; return nil }
      if result == 0 { continue }
      let count = Darwin.recv(fd, &buffer, buffer.count, 0)
      if count < 0 { if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR { continue }; return nil }
      if count == 0 { return nil }
      if matches(Array(buffer.prefix(count)), family: family, identifier: identifier, sequence: sequence, payload: payload) {
        return max(minimumMilliseconds, Int(max(0, (ProcessInfo.processInfo.systemUptime - started) * 1000)))
      }
    }
    return nil
  }

  static func checksum(_ bytes: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    for index in stride(from: 0, to: bytes.count, by: 2) {
      sum += UInt32(bytes[index]) << 8
      if index + 1 < bytes.count { sum += UInt32(bytes[index + 1]) }
    }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
    return ~UInt16(sum)
  }

  static func matches(_ bytes: [UInt8], family: Int32, identifier: UInt16, sequence: UInt16, payload: [UInt8]) -> Bool {
    let offset: Int
    if family == AF_INET {
      guard bytes.count >= 20, bytes[0] >> 4 == 4, bytes[9] == UInt8(IPPROTO_ICMP) else { return false }
      offset = Int(bytes[0] & 15) * 4
      guard offset >= 20, offset <= bytes.count, checksum(Array(bytes.dropFirst(offset))) == 0 else { return false }
    } else if family == AF_INET6 { offset = 0 }
    else { return false }
    guard bytes.count == offset + 8 + payload.count else { return false }
    return bytes[offset] == (family == AF_INET ? 0 : 129) && bytes[offset + 1] == 0 &&
      UInt16(bytes[offset + 4]) << 8 | UInt16(bytes[offset + 5]) == identifier &&
      UInt16(bytes[offset + 6]) << 8 | UInt16(bytes[offset + 7]) == sequence &&
      Array(bytes.dropFirst(offset + 8)) == payload
  }
}

private final class ProbeReply: @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<Int, Error>?
  private var result: Result<Int, Error>?
  private var isCancelled = false

  var cancelled: Bool { lock.withLock { isCancelled } }

  @discardableResult
  func install(_ pending: CheckedContinuation<Int, Error>) -> Bool {
    lock.lock()
    if let result { lock.unlock(); pending.resume(with: result); return false }
    continuation = pending; lock.unlock(); return true
  }

  func finish(_ value: Result<Int, Error>) {
    lock.lock(); guard result == nil else { lock.unlock(); return }
    result = value; let pending = continuation; continuation = nil; lock.unlock()
    pending?.resume(with: value)
  }

  func cancel() { lock.withLock { isCancelled = true }; finish(.failure(CancellationError())) }
}
