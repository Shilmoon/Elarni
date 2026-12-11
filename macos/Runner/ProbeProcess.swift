import Darwin
import Foundation

// One-shot elarni-core invocations keep Xray and Go runtime state out of the Runner GUI process.
enum ProbeProcess {
  enum Failure: Error { case invalidRequest, failed }

  private static let maxMessageBytes = 16 * 1024 * 1024
  private static let executableLock = NSLock()
  private static var executableOverride: (() -> URL?)?
  private static var launches = 0

  /// Helper processes started so far; checks count them to show an operation starts one, not one per server.
  static var launchCount: Int { executableLock.withLock { launches } }

  /// Test harnesses inject `.build/libxray-macos-arm64/elarni-core`; production builds always
  /// resolve the signed helper from `Bundle.main` without reading untrusted environment variables.
  static func setExecutableResolver(_ resolver: (() -> URL?)?) {
    executableLock.lock()
    executableOverride = resolver
    executableLock.unlock()
  }

  static func executableURL() -> URL? {
    executableLock.lock()
    let resolver = executableOverride
    executableLock.unlock()
    if let url = resolver?() { return url }
    return Bundle.main.url(forAuxiliaryExecutable: "elarni-core")
  }

  /// Non-blocking concurrency cap matching libXray's in-process probe/fetch admission bounds.
  final class SlotGate: @unchecked Sendable {
    private let lock = NSLock()
    private var active = 0
    private let limit: Int

    init(limit: Int) { self.limit = limit }

    func acquire() -> Bool {
      lock.lock()
      defer { lock.unlock() }
      guard active < limit else { return false }
      active += 1
      return true
    }

    func release() {
      lock.lock()
      defer { lock.unlock() }
      active = max(0, active - 1)
    }
  }

  private final class Lifetime: @unchecked Sendable {
    let process = Process()
    private let lock = NSLock()
    private var cancelled = false
    private var exited = false

    func start() throws {
      lock.lock()
      defer { lock.unlock() }
      if cancelled { throw CancellationError() }
      try process.run()
    }

    func markExited() {
      lock.lock()
      exited = true
      lock.unlock()
    }

    func cancel() {
      lock.lock()
      defer { lock.unlock() }
      cancelled = true
      if !exited && process.isRunning { kill(process.processIdentifier, SIGKILL) }
    }
  }

  static func run(_ payload: [String: Any], executable: URL? = nil) async throws -> Data {
    guard let timeout = payload["timeout"] as? Int, (1...15).contains(timeout) else {
      throw Failure.invalidRequest
    }
    let transfer = payload["transfer"] as? Bool == true
    let samples = payload["samples"] as? Int ?? 0
    guard (0...5).contains(samples), !(transfer && samples != 0) else {
      throw Failure.invalidRequest
    }
    let deadlineMs: Int
    if transfer {
      // Matches Vendor/libXray/invoke.go transferStartMargin (2 s) + grace to flush diagnostics.
      deadlineMs = (timeout + 2) * 1000 + 500
    } else if samples > 0 {
      // Matches Vendor/libXray/nodep/measure.go ProbeLimit + grace to flush diagnostics.
      deadlineMs = timeout * (samples + 1) * 1000 + 500
    } else if payload["mode"] as? String == "double" {
      // Matches Vendor/libXray/nodep/measure.go doubleModeGap (500 ms) + grace.
      deadlineMs = timeout * 1000 + 750
    } else {
      // Allow Go's internal timeout to flush structured diagnostics before SIGKILL fallback.
      deadlineMs = timeout * 1000 + 250
    }
    return try await run(method: "ping", payload: payload, timeoutMilliseconds: deadlineMs,
      executable: executable)
  }

  static func validate(config: String, executable: URL? = nil) async throws {
    let data = try await run(method: "validateConfig", payload: ["configJSON": config],
      timeout: 15, executable: executable)
    guard let reply = try JSONSerialization.jsonObject(with: data) as? [String: Any],
          reply["success"] as? Bool == true,
          (reply["data"] as? [String: Any])?["valid"] as? Bool == true else {
      throw Failure.invalidRequest
    }
  }

  static func run(
    method: String,
    payload: [String: Any],
    timeout: Int = 30,
    environment: [String: String]? = nil,
    executable: URL? = nil
  ) async throws -> Data {
    try await run(method: method, payload: payload, timeoutMilliseconds: max(1, timeout) * 1000,
      environment: environment, executable: executable)
  }

  static func invokeEnvelope(
    method: String,
    payload: [String: Any],
    timeout: Int = 30,
    environment: [String: String]? = nil,
    executable: URL? = nil
  ) async throws -> [String: Any] {
    let data = try await run(method: method, payload: payload, timeout: timeout,
      environment: environment, executable: executable)
    guard let envelope = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw Failure.failed
    }
    return envelope
  }

  static func runSync(
    method: String,
    payload: [String: Any],
    timeout: Int = 30,
    environment: [String: String]? = nil,
    executable: URL? = nil
  ) throws -> Data {
    guard let resolved = executable ?? executableURL() else { throw Failure.failed }
    let input = try encodeRequest(method: method, payload: payload)
    let lifetime = Lifetime()
    return try execute(input: input, timeoutMilliseconds: max(1, timeout) * 1000,
      environment: environment, executable: resolved, lifetime: lifetime)
  }

  static func invokeEnvelopeSync(
    method: String,
    payload: [String: Any],
    timeout: Int = 30,
    environment: [String: String]? = nil,
    executable: URL? = nil
  ) throws -> [String: Any] {
    let data = try runSync(method: method, payload: payload, timeout: timeout,
      environment: environment, executable: executable)
    guard let envelope = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw Failure.failed
    }
    return envelope
  }

  private static func encodeRequest(method: String, payload: [String: Any]) throws -> Data {
    var request = try JSONSerialization.data(withJSONObject: [
      "apiVersion": 1, "method": method, "payload": payload,
    ])
    guard request.count <= maxMessageBytes else { throw Failure.invalidRequest }
    request.append(10)
    return request
  }

  private static func run(
    method: String,
    payload: [String: Any],
    timeoutMilliseconds: Int,
    environment: [String: String]? = nil,
    executable: URL? = nil
  ) async throws -> Data {
    guard let resolved = executable ?? executableURL() else { throw Failure.failed }
    let input = try encodeRequest(method: method, payload: payload)
    let lifetime = Lifetime()
    let response: Data
    do {
      response = try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { continuation in
          // Blocking pipe I/O must not occupy Swift's cooperative executor.
          DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(with: Result {
              try execute(input: input, timeoutMilliseconds: timeoutMilliseconds,
                environment: environment, executable: resolved, lifetime: lifetime)
            })
          }
        }
      } onCancel: { lifetime.cancel() }
    } catch {
      try Task.checkCancellation()
      throw error
    }
    try Task.checkCancellation()
    return response
  }

  private static func execute(
    input: Data,
    timeoutMilliseconds: Int,
    environment extraEnvironment: [String: String]?,
    executable: URL,
    lifetime: Lifetime
  ) throws -> Data {
    let process = lifetime.process
    let stdin = Pipe(), stdout = Pipe()
    // Avoid SIGPIPE if the child exits before reading the full request.
    _ = fcntl(stdin.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
    process.executableURL = executable
    var mergedEnvironment = extraEnvironment.map { extra in
      ProcessInfo.processInfo.environment.merging(extra) { _, new in new }
    }
#if DEBUG && ELARNI_DIAGNOSTICS
    if mergedEnvironment?["ELARNI_DIAGNOSTICS_DIR"] == nil,
       let directory = DiagnosticLog.directory {
      var environment = mergedEnvironment ?? ProcessInfo.processInfo.environment
      environment["ELARNI_DIAGNOSTICS_DIR"] = directory.path
      mergedEnvironment = environment
    }
#endif
    if let mergedEnvironment { process.environment = mergedEnvironment }
    process.standardInput = stdin
    process.standardOutput = stdout
    process.standardError = FileHandle.nullDevice
    try lifetime.start()
    executableLock.withLock { launches += 1 }
    // An unresponsive core must not retain listeners beyond this operation.
    let deadline = DispatchWorkItem { lifetime.cancel() }
    DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(timeoutMilliseconds), execute: deadline)
    defer {
      deadline.cancel()
      try? stdin.fileHandleForWriting.close()
      try? stdout.fileHandleForReading.close()
      lifetime.cancel()
      process.waitUntilExit()
      lifetime.markExited()
    }
    try stdin.fileHandleForWriting.write(contentsOf: input)
    // Keep stdin open: EOF is the helper's parent-death signal.
    var response = Data()
    while let chunk = try stdout.fileHandleForReading.read(upToCount: 65536), !chunk.isEmpty {
      response.append(chunk)
      guard response.count <= maxMessageBytes else { throw Failure.failed }
    }
    process.waitUntilExit()
    lifetime.markExited()
    guard process.terminationStatus == 0 else { throw Failure.failed }
    return response
  }
}
