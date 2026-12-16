import Darwin
import Foundation
import Network

@main
struct ProbeChecks {
  struct Failure: Error { var message = "invalid fixture state" }

  // Access is confined to the fixture's serial queue, including teardown.
  final class Connections: @unchecked Sendable {
    var all: [NWConnection] = []
    var waiting: [NWConnection] = []
    var onStall: (() -> Void)?
  }

  static func freePort() throws -> Int {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw Failure() }
    defer { close(fd) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    var length = socklen_t(address.sin_len)
    let port = withUnsafeMutablePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { pointer -> Int in
        guard bind(fd, pointer, length) == 0, getsockname(fd, pointer, &length) == 0 else { return 0 }
        return 1
      }
    }
    guard port != 0 else { throw Failure() }
    return Int(UInt16(bigEndian: address.sin_port))
  }

  static func main() async throws {
    setbuf(stdout, nil)
    let executable = URL(fileURLWithPath: CommandLine.arguments[1])
    let parameters = NWParameters.tcp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    let server = try NWListener(using: parameters)
    let queue = DispatchQueue(label: "probe-fixture")
    let connections = Connections()
    server.newConnectionHandler = { connection in
      connections.all.append(connection)
      connection.start(queue: queue)
      connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
        guard let data else { return }
        if String(decoding: data, as: UTF8.self).contains("/stall") {
          connections.onStall?()
          return
        }
        // Cloudflare's trace format, answered at once, for Check exit.
        if String(decoding: data, as: UTF8.self).contains("/cdn-cgi/trace") {
          let body = "fl=29f\nip=203.0.113.7\nloc=DE\n"
          connection.send(content: Data("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)".utf8),
            completion: .contentProcessed { _ in connection.cancel() })
          return
        }
        connections.waiting.append(connection)
        // No probe can finish until all 26 actually reach the responder.
        if connections.waiting.count == 26 {
          for peer in connections.waiting {
            peer.send(content: Data("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".utf8),
              completion: .contentProcessed { _ in peer.cancel() })
          }
        }
      }
    }
    let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
      server.stateUpdateHandler = { state in
        switch state {
        case .ready: continuation.resume(returning: server.port!.rawValue)
        case .failed(let error): continuation.resume(throwing: error)
        default: break
        }
      }
      server.start(queue: queue)
    }
    defer { queue.sync { connections.all.forEach { $0.cancel() }; server.cancel() } }
    func payload(_ path: String, _ socks: Int) throws -> [String: Any] {
      let config: [String: Any] = [
        "log": ["loglevel": "none"],
        "dns": ["hosts": ["probe.test": "127.0.0.1"]],
        "inbounds": [["listen": "127.0.0.1", "port": socks, "protocol": "socks", "settings": ["auth": "noauth"]]],
        "outbounds": [["protocol": "freedom", "settings": ["domainStrategy": "UseIPv4"]]],
      ]
      return ["configJSON": String(decoding: try JSONSerialization.data(withJSONObject: config), as: UTF8.self),
        "proxy": "socks5://127.0.0.1:\(socks)", "url": "http://probe.test:\(port)/\(path)",
        "timeout": 5, "method": "GET", "mode": "default", "expectedStatus": 204, "expectedBody": ""]
    }
    // Validation must tolerate a listener owned by the running connection and
    // confine Xray's environment changes to its disposable child process.
    let validationPayload = try payload("ok", Int(port))
    var validationConfig = try JSONSerialization.jsonObject(with: Data((validationPayload["configJSON"] as! String).utf8)) as! [String: Any]
    validationConfig["env"] = ["ELARNI_PREFLIGHT_FIXTURE": "child"]
    setenv("ELARNI_PREFLIGHT_FIXTURE", "parent", 1)
    defer { unsetenv("ELARNI_PREFLIGHT_FIXTURE") }
    try await ProbeProcess.validate(config: String(decoding: JSONSerialization.data(withJSONObject: validationConfig), as: UTF8.self), executable: executable)
    guard String(cString: getenv("ELARNI_PREFLIGHT_FIXTURE")) == "parent" else {
      throw Failure(message: "validation changed the parent environment")
    }
    do { try await ProbeProcess.validate(config: "{", executable: executable); throw Failure(message: "invalid candidate passed validation") }
    catch ProbeProcess.Failure.invalidRequest { }
    print("PASS candidate preflight rejects invalid configuration without binding the occupied port or changing parent environment")
    let started = ProcessInfo.processInfo.systemUptime
    try await withThrowingTaskGroup(of: Void.self) { group in
      for _ in 0..<26 {
        let request = try payload("ok", freePort())
        group.addTask {
          let data = try await ProbeProcess.run(request, executable: executable)
          let response = try JSONSerialization.jsonObject(with: data) as? [String: Any]
          guard response?["success"] as? Bool == true else {
            throw Failure(message: "synthetic probe reply: \(String(decoding: data, as: UTF8.self))")
          }
        }
      }
      try await group.waitForAll()
    }
    guard ProcessInfo.processInfo.systemUptime - started < 5 else { throw Failure(message: "parallel probes exceeded deadline") }
    print("PASS 26 simultaneous full-profile probes with isolated DNS in \(String(format: "%.3f", ProcessInfo.processInfo.systemUptime - started))s")
    let (arrivals, arrival) = AsyncStream<Void>.makeStream()
    queue.sync { connections.onStall = { arrival.yield(()) } }
    let request = try payload("stall-cancel", freePort())
    let cancelled = Task { try await ProbeProcess.run(request, executable: executable) }
    for await _ in arrivals { break }
    arrival.finish()
    queue.sync { connections.onStall = nil }
    let interrupted = ProcessInfo.processInfo.systemUptime
    cancelled.cancel()
    do { _ = try await cancelled.value; throw Failure(message: "cancelled helper succeeded") }
    catch is CancellationError {}
    guard ProcessInfo.processInfo.systemUptime - interrupted < 2 else {
      throw Failure(message: "cancellation waited for the probe deadline")
    }
    print("PASS cancelled helper exits and joins cleanup immediately")
    let stalled = ProcessInfo.processInfo.systemUptime
    do {
      let data = try await ProbeProcess.run(payload("stall", freePort()), executable: executable)
      let response = try JSONSerialization.jsonObject(with: data) as? [String: Any]
      guard response?["success"] as? Bool == false else { throw Failure(message: "stalled probe succeeded") }
    } catch is ProbeProcess.Failure {}
    let duration = ProcessInfo.processInfo.systemUptime - stalled
    guard duration >= 4.9, duration < 6 else { throw Failure(message: "timeout duration: \(duration)") }
    print("PASS stalled helper terminates at its deadline (\(String(format: "%.2f", duration))s)")
    var trace = try payload("cdn-cgi/trace", freePort())
    trace["expectedStatus"] = 200
    trace["trace"] = true
    let traced = try JSONSerialization.jsonObject(with: try await ProbeProcess.run(trace, executable: executable)) as? [String: Any]
    let exit = (traced?["data"] as? [String: Any])?["exit"] as? [String: Any]
    guard exit?["ip"] as? String == "203.0.113.7", exit?["country"] as? String == "DE" else {
      throw Failure(message: "trace probe reply: \(String(describing: traced))")
    }
    print("PASS a trace probe through the helper names the exit address and country")
    try await checkRPCContract(executable: executable)
  }

  static func checkRPCContract(executable: URL) async throws {
    let fixtureURL = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent("Vendor/libXray/cmd/elarni-core/testdata/rpc_contract.json")
    guard let fixture = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as? [String: Any],
          fixture["apiVersion"] as? Int == 1,
          let maxBytes = fixture["maxMessageBytes"] as? Int, maxBytes == 16 * 1024 * 1024,
          let cases = fixture["cases"] as? [[String: Any]], !cases.isEmpty,
          let boundaries = fixture["boundaries"] as? [String: Any],
          let invalidStdout = boundaries["invalidStdout"] as? [String],
          let exitCode = boundaries["nonZeroExitCode"] as? Int else {
      throw Failure(message: "invalid rpc_contract.json fixture")
    }
    for item in cases {
      guard let name = item["name"] as? String,
            let req = item["request"] as? [String: Any],
            let want = item["response"] as? [String: Any] else { throw Failure(message: "bad case") }
      guard req["apiVersion"] as? Int == 1,
            let method = req["method"] as? String,
            let payload = req["payload"] as? [String: Any] else { continue }
      let got = try await ProbeProcess.invokeEnvelope(method: method, payload: payload, timeout: 10, executable: executable)
      guard Set(got.keys) == Set(want.keys),
            got["success"] as? Bool == want["success"] as? Bool else {
        throw Failure(message: "\(name): envelope keys/success mismatch: \(got)")
      }
      if want["error"] != nil {
        guard let wantError = want["error"] as? String, got["error"] as? String == wantError else {
          throw Failure(message: "\(name): error mismatch: \(got)")
        }
      }
      if want["success"] as? Bool == false { continue }
      let dynamic = Set(item["dynamicDataKeys"] as? [String] ?? [])
      guard let gotData = got["data"] as? [String: Any], let wantData = want["data"] as? [String: Any],
            Set(gotData.keys) == Set(wantData.keys) else {
        throw Failure(message: "\(name): data keys mismatch")
      }
      for key in dynamic {
        guard let text = gotData[key] as? String, !text.isEmpty else { throw Failure(message: "\(name): empty \(key)") }
      }
      for (key, value) in wantData where !dynamic.contains(key) {
        guard let gotValue = gotData[key], NSDictionary(dictionary: [key: gotValue]).isEqual(to: [key: value]) else {
          throw Failure(message: "\(name): data[\(key)] mismatch")
        }
      }
    }
    let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-rpc-contract-\(UUID())")
    try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmp) }
    func script(_ name: String, _ body: String) throws -> URL {
      let url = tmp.appendingPathComponent(name)
      try Data("#!/bin/sh\n\(body)\n".utf8).write(to: url)
      guard chmod(url.path, 0o755) == 0 else { throw Failure(message: "chmod \(name)") }
      return url
    }
    let capture = tmp.appendingPathComponent("req.bin")
    let captureHelper = try script("capture.sh", "head -n 1 > \"$CAPTURE\"\nprintf '{\"success\":true,\"data\":{\"ok\":true}}\\n'")
    let baseCount = try JSONSerialization.data(withJSONObject: ["apiVersion": 1, "method": "xrayVersion", "payload": ["pad": ""]]).count
    let exactReply = try await ProbeProcess.invokeEnvelope(
      method: "xrayVersion", payload: ["pad": String(repeating: "a", count: maxBytes - baseCount)],
      timeout: 10, environment: ["CAPTURE": capture.path], executable: captureHelper)
    let rawSent = try Data(contentsOf: capture)
    guard (exactReply["data"] as? [String: Any])?["ok"] as? Bool == true, rawSent.count == maxBytes + 1, rawSent.last == 10,
          let decoded = try JSONSerialization.jsonObject(with: rawSent.dropLast()) as? [String: Any],
          decoded["apiVersion"] as? Int == 1, decoded["method"] as? String == "xrayVersion" else {
      throw Failure(message: "exact 16 MiB request framing mismatch (bytes=\(rawSent.count))")
    }
    let launchesBefore = ProbeProcess.launchCount
    do {
      _ = try await ProbeProcess.invokeEnvelope(method: "xrayVersion", payload: ["pad": String(repeating: "a", count: maxBytes - baseCount + 1)], timeout: 10, environment: ["CAPTURE": capture.path], executable: captureHelper)
      throw Failure(message: "oversized request succeeded")
    } catch ProbeProcess.Failure.invalidRequest {}
    guard ProbeProcess.launchCount == launchesBefore else { throw Failure(message: "oversized request launched helper") }
    let oversizedReply = try script("oversized.sh", "head -n 1 >/dev/null\ndd if=/dev/zero bs=65536 count=256 2>/dev/null | tr '\\0' 'a'; printf 'a'")
    do { _ = try await ProbeProcess.run(method: "xrayVersion", payload: [:], timeout: 10, executable: oversizedReply); throw Failure(message: "oversized response succeeded") }
    catch ProbeProcess.Failure.failed {}
    let emitFile = try script("emit.sh", "head -n 1 >/dev/null\ncat \"$OUT_FILE\"")
    let outFile = tmp.appendingPathComponent("out.bin")
    for rawOut in invalidStdout {
      try Data(rawOut.utf8).write(to: outFile)
      var rejected = false
      do { _ = try await ProbeProcess.invokeEnvelope(method: "xrayVersion", payload: [:], timeout: 5, environment: ["OUT_FILE": outFile.path], executable: emitFile) }
      catch ProbeProcess.Failure.failed where rawOut == "[]\n" { rejected = true }
      catch where rawOut != "[]\n" { rejected = true }
      guard rejected else { throw Failure(message: "invalid stdout accepted: \(rawOut.debugDescription)") }
    }
    let exitHelper = try script("exit.sh", "head -n 1 >/dev/null\n[ -n \"${REPLY:-}\" ] && printf '%s\\n' \"$REPLY\"\nexit \"$EXIT_CODE\"")
    for reply in ["", "{\"success\":true,\"data\":{}}"] {
      do { _ = try await ProbeProcess.invokeEnvelope(method: "xrayVersion", payload: [:], timeout: 5, environment: ["REPLY": reply, "EXIT_CODE": "\(exitCode)"], executable: exitHelper); throw Failure(message: "non-zero exit succeeded") }
      catch ProbeProcess.Failure.failed {}
    }
    let pidFile = tmp.appendingPathComponent("helper.pid")
    let stallHelper = try script("stall.sh", "head -n 1 >/dev/null\nprintf '%s\\n' \"$$\" > \"$PID_FILE.tmp\" && mv \"$PID_FILE.tmp\" \"$PID_FILE\"\nexec sleep 30")
    let task = Task { try await ProbeProcess.invokeEnvelope(method: "xrayVersion", payload: [:], timeout: 30, environment: ["PID_FILE": pidFile.path], executable: stallHelper) }
    var childPid: pid_t = 0
    for _ in 0..<200 {
      if let text = try? String(contentsOf: pidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
         let parsed = pid_t(text), parsed > 0 { childPid = parsed; break }
      try await Task.sleep(nanoseconds: 10_000_000)
    }
    guard childPid > 0 else { throw Failure(message: "stalled helper did not record pid") }
    let cancelStart = ProcessInfo.processInfo.systemUptime
    task.cancel()
    do { _ = try await task.value; throw Failure(message: "cancelled helper succeeded") }
    catch is CancellationError {}
    guard ProcessInfo.processInfo.systemUptime - cancelStart < 2, kill(childPid, 0) != 0 && errno == ESRCH else {
      throw Failure(message: "cancelled helper lingered or leaked pid \(childPid)")
    }
    print("PASS helper RPC contract fixtures, 16 MiB guards, bad stdout, exit and cancellation")
  }
}
