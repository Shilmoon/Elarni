import Darwin
import Foundation

// Host-side diagnostic recorder for the macOS Runner process (without linking libXray.a).
// Only this recorder's directory is shared and exported, never the catalog.
enum DiagnosticLog {
  enum Failure: Error { case unavailable, empty }
#if DEBUG && ELARNI_DIAGNOSTICS
  // The diagnostic build records from launch, whatever the setting says.
  static let always = true
#else
  static let always = false
#endif

  static let fileBytes: Int64 = 8 << 20
  static let retainedBytes: Int64 = 256 << 20
  static let retentionSeconds: TimeInterval = 72 * 3600
  static let allowedKinds: Set<String> = [
    "app_state", "network_path", "path_restart", "path_restart_done",
    "provider_boundary", "provider_start", "provider_stop", "sleep",
    "wake", "runtime_metrics", "settings", "subscription_refresh",
  ]

  private static let lock = NSLock()
  private static let ioQueue = DispatchQueue(label: "com.elarni.mac.diagnostic-log", qos: .utility)
  private static var collecting = false
  private static var recordingBuildEnabled: Bool?
  private static var session: HostRecorder?

  // Events are dropped here while idle, so a release build pays no I/O or helper launch for them.
  static var isCollecting: Bool { lock.lock(); defer { lock.unlock() }; return collecting }

  static var directory: URL? {
    FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.elarni.mac")?
      .appendingPathComponent("Diagnostics", isDirectory: true)
  }

  private static func coreRecordingAvailable() -> Bool {
    if let cached = lock.withLock({ recordingBuildEnabled }) { return cached }
    let status = (try? ProbeProcess.invokeEnvelopeSync(
      method: "diagnostics",
      payload: ["action": "status"],
      timeout: 5
    ))?["data"] as? [String: Any]
    // A helper that did not answer says nothing about this build: the next start asks again.
    guard let available = status?["enabled"] as? Bool else { return false }
    lock.withLock { recordingBuildEnabled = available }
    return available
  }

  @discardableResult
  static func start(role: String) -> Bool {
    guard role == "host" || role == "provider" || role == "helper",
          let directory,
          coreRecordingAvailable() else { return false }
    try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    var target = directory
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try? target.setResourceValues(values)
    let started: Bool = ioQueue.sync {
      if let existing = session, existing.directory == directory, existing.role == role {
        return true
      }
      session?.close()
      let recorder = HostRecorder(directory: directory, role: role)
      session = recorder
      recorder.writeStartEvent()
      return !recorder.writeFailed
    }
    lock.withLock { collecting = started }
    if started, let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
       let build = Int64(version) {
      record("app_state", ["build": build])
    }
    return started
  }

  static func stop() {
    let wasCollecting = lock.withLock {
      let current = collecting
      collecting = false
      return current
    }
    guard wasCollecting else { return }
    ioQueue.sync {
      session?.close()
      session = nil
    }
  }

  static func acceptsEvent(_ kind: String, values: [String: Int64]) -> Bool {
    allowedKinds.contains(kind) && values.count <= 32 && values.keys.allSatisfy(validToken)
  }

  static func record(_ kind: String, _ values: [String: Int64] = [:]) {
    guard isCollecting, acceptsEvent(kind, values: values) else { return }
    let timestamp = Date()
    ioQueue.async {
      session?.write(name: kind, values: values, at: timestamp)
    }
  }

  /// `mark` and `export` delegate to `elarni-core`, which reads both the extension's and the host's
  /// JSONL segments from the shared App Group Diagnostics directory.
  static func perform(_ action: String, destination: URL? = nil) async throws {
    guard action == "mark" || action == "export" else { throw Failure.unavailable }
    guard let directory else { throw Failure.unavailable }
    // Drain any queued host events so an export sees everything recorded up to this point.
    await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
      ioQueue.async { continuation.resume() }
    }
    var payload: [String: Any] = ["action": action]
    if let destination {
      payload["destination"] = destination.path
    }
    let envelope: [String: Any]
    do {
      envelope = try await ProbeProcess.invokeEnvelope(
        method: "diagnostics",
        payload: payload,
        timeout: action == "export" ? 60 : 15,
        environment: ["ELARNI_DIAGNOSTICS_DIR": directory.path]
      )
    } catch is CancellationError {
      throw CancellationError()
    } catch {
      throw Failure.unavailable
    }
    if envelope["error"] as? String == "recording_empty" { throw Failure.empty }
    guard envelope["success"] as? Bool == true else { throw Failure.unavailable }
  }

  static func validToken(_ value: String) -> Bool {
    guard !value.isEmpty, value.utf8.count <= 64 else { return false }
    return value.utf8.allSatisfy { b in
      b == UInt8(ascii: "_") || (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "z")) ||
        (b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9"))
    }
  }

  final class HostRecorder {
    let directory: URL
    let role: String
    let fileBytes: Int64
    let retainedBytes: Int64
    let retentionSeconds: TimeInterval
    private let prefix: String
    private let startUptime = DispatchTime.now().uptimeNanoseconds
    private let formatter: ISO8601DateFormatter
    private var fd: Int32 = -1
    private(set) var currentFile = ""
    private var currentSize: Int64 = 0
    private var sequence = 0
    var writeFailed = false

    init(
      directory: URL,
      role: String,
      fileBytes: Int64 = DiagnosticLog.fileBytes,
      retainedBytes: Int64 = DiagnosticLog.retainedBytes,
      retentionSeconds: TimeInterval = DiagnosticLog.retentionSeconds,
      prefix: String? = nil
    ) {
      self.directory = directory
      self.role = role
      self.fileBytes = fileBytes
      self.retainedBytes = retainedBytes
      self.retentionSeconds = retentionSeconds
      let nanos = clock_gettime_nsec_np(CLOCK_REALTIME)
      self.prefix = prefix ?? "rvdiag-\(role)-\(getpid())-\(nanos)"
      let formatter = ISO8601DateFormatter()
      formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
      self.formatter = formatter
    }

    deinit { close() }

    func close() {
      if fd >= 0 {
        Darwin.close(fd)
        fd = -1
      }
    }

    func writeStartEvent(at date: Date = Date()) {
      write(name: "collector_started", values: [
        "schema": 2,
        "retention_hours": Int64(retentionSeconds / 3600),
        "retained_bytes": retainedBytes,
      ], at: date)
    }

    func write(name: String, values: [String: Int64], at date: Date = Date()) {
      if fd < 0 || currentSize >= fileBytes {
        rotate()
      }
      guard fd >= 0 else {
        writeFailed = true
        return
      }
      let elapsedMs = Int64((DispatchTime.now().uptimeNanoseconds - startUptime) / 1_000_000)
      var entry: [String: Any] = [
        "event": name,
        "time": formatter.string(from: date),
        "monotonicMs": elapsedMs,
        "pid": Int(getpid()),
        "role": role,
      ]
      if !values.isEmpty { entry["values"] = values }
      guard var line = try? JSONSerialization.data(withJSONObject: entry, options: [.sortedKeys]) else {
        writeFailed = true
        return
      }
      line.append(10)
      let written = line.withUnsafeBytes { bytes -> Int in
        guard let base = bytes.baseAddress else { return -1 }
        return Darwin.write(fd, base, bytes.count)
      }
      if written == line.count {
        currentSize += Int64(written)
        writeFailed = false
      } else {
        writeFailed = true
        close()
      }
    }

    private func rotate() {
      close()
      sequence += 1
      currentFile = String(format: "%@-%06d.jsonl", prefix, sequence)
      currentSize = 0
      prune()
      let path = directory.appendingPathComponent(currentFile).path
      fd = open(path, O_CREAT | O_EXCL | O_APPEND | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR)
    }

    func prune(now: Date = Date()) {
      let keys: Set<URLResourceKey> = [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey, .contentModificationDateKey]
      guard let urls = try? FileManager.default.contentsOfDirectory(
        at: directory, includingPropertiesForKeys: Array(keys), options: [.skipsHiddenFiles]
      ) else { return }
      var segments: [(url: URL, size: Int64, modified: Date)] = []
      for url in urls {
        let name = url.lastPathComponent
        guard name.hasPrefix("rvdiag-"), name.hasSuffix(".jsonl"), name != currentFile,
              let values = try? url.resourceValues(forKeys: keys),
              values.isSymbolicLink != true, values.isRegularFile == true else { continue }
        segments.append((url, Int64(values.fileSize ?? 0), values.contentModificationDate ?? .distantPast))
      }
      segments.sort {
        $0.modified != $1.modified ? $0.modified < $1.modified : $0.url.lastPathComponent < $1.url.lastPathComponent
      }
      var total = segments.reduce(Int64(0)) { $0 + $1.size }
      let cutoff = now.addingTimeInterval(-retentionSeconds)
      for segment in segments {
        if total <= retainedBytes - fileBytes && segment.modified >= cutoff { continue }
        if (try? FileManager.default.removeItem(at: segment.url)) != nil {
          total -= segment.size
        }
      }
    }
  }
}
