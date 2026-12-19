import CryptoKit
import Foundation
import NetworkExtension
import Observation
import WidgetKit

@MainActor @Observable
final class IOSVPNController {
  private(set) var status: NEVPNStatus = .disconnected
  private(set) var provider: [String: Any] = [:] {
    didSet { invalidateGroupChecks(after: oldValue) }
  }
  private func invalidateGroupChecks(after oldProvider: [String: Any]) {
    let previous = oldProvider["failover"] as? [String: Any]
    let current = provider["failover"] as? [String: Any]
    if previous?["reserveGroup"] as? Bool == true || current?["reserveGroup"] as? Bool == true {
      let old = previous?["active"] as? String, active = current?["active"] as? String
      if old != active || previous?["instance"] as? String != current?["instance"] as? String ||
          previous?["switches"] as? Int != current?["switches"] as? Int {
        if let ref = old ?? active { onGroupMove?(ref, active ?? ref) }
      }
    }
  }
  private(set) var connectedAt: Date?
  /// When the connected server started failing the extension's traffic check.
  private(set) var noTrafficSince: Date?
  // Settable so unit tests can install a fixture tunnel; the simulator has no VPN.
  var manager: NETunnelProviderManager?
  /// Latched when `load()` finds duplicate app-owned profiles so `persist()` refuses to save a
  /// third profile until `removePlan()` (repair) clears the duplicates.
  private(set) var duplicateManagers = false
  /// True when an automatic bridge restart stopped the provider and failed to bring it back.
  var bridgeRestartFailed = false
#if targetEnvironment(simulator)
  /// Test-only opt-in to exercise full connect/restart flows against an injected fixture manager.
  var allowSimulatorConnect = false
#endif
  @ObservationIgnored private var observer: NSObjectProtocol?
  /// Whether Connect on untrusted Wi-Fi may install its rules now; the app model decides.
  @ObservationIgnored var untrustedWiFiArmed: () -> Bool = { false }
  /// Called when VPN status changes so the app model can flush or clear pending live updates.
  @ObservationIgnored var onGroupMove: ((String, String) -> Void)?
  @ObservationIgnored var onStatusChange: (() -> Void)?
  /// Called after `refreshProvider()` updates `provider` so the model can reconcile active-vs-pending revision banners.
  @ObservationIgnored var onProviderRefreshed: (() -> Void)?
  /// Invoked after `persist()` saves a plan so the model can stop treating its digest as rolled back.
  @ObservationIgnored var onPersistedPlan: ((Data) -> Void)?
  /// Invoked when `replacePlan` begins (used by tests to verify rollback passes `running:`).
  @ObservationIgnored var onReplacePlan: ((Data, Data?) -> Void)?
  @ObservationIgnored private var publishedWidget: ConnectionWidgetStatus.State?
  /// Injectable preference loader so tests can exercise duplicate-manager load and repair without OS VPN preferences.
  @ObservationIgnored var loadPreferences: (() async throws -> [NETunnelProviderManager])?
  private static func isActive(_ status: NEVPNStatus) -> Bool {
    [.connected, .connecting, .reasserting, .disconnecting].contains(status)
  }
  var active: Bool { Self.isActive(status) }
  var connected: Bool { [.connected, .reasserting].contains(status) }
  var providerReady: Bool {
    status == .connected && provider["state"] as? String == "connected"
      && provider["bridgeLost"] as? Bool != true
      && provider["resourceRecoveryRequired"] as? Bool != true
  }
  var noTraffic: Bool { providerReady && provider["liveness"] as? String == "noTraffic" }
  /// Small probes pass, but two transfer checks in a row stalled: the server's network cuts transfers off.
  var stalled: Bool { providerReady && provider["liveness"] as? String == "stalled" }
  /// The provider holds routes but carries no traffic until it is restarted, or a bridge restart left it down, or a
  /// provider's reserve group has no server that answers.
  var failed: Bool {
    (active && CoreRestartBudget.coreFailed(provider))
      || (!active && bridgeRestartFailed) || groupExhausted
  }
  /// A provider's reserve group whose core found no server that answers: a failed connection, while its core runs on
  /// and keeps looking. Recovery is the core's alone (the app's own is off for a group), and clears this once it has one.
  var groupExhausted: Bool {
    guard providerReady, let failover = provider["failover"] as? [String: Any] else { return false }
    return failover["reserveGroup"] as? Bool == true && failover["exhausted"] as? Bool == true
  }
  /// What the widget and Control Center show (ConnectionWidgetStatus).
  var widgetState: ConnectionWidgetStatus.State { ConnectionWidgetStatus.state([status], groupExhausted: groupExhausted) }
  /// The provider's packet bridge stopped on its own; only a full provider restart recovers it.
  var bridgeLost: Bool { active && CoreRestartBudget.bridgeLost(provider) }
  /// Whether stopping and starting the provider automatically is safe: under failure protection (Include all
  /// networks, the kill switch, or protectOnFailure in settings, or Include all networks on the installed profile)
  /// stopping the failed provider would drop its routes and leak traffic, so the failed tunnel stays blocking until
  /// the user explicitly disconnects or reconnects.
  func allowsAutomaticProviderRestart(settings: IOSTunnelSettings) -> Bool {
    AppleProtectionPolicy.allowsAutomaticProviderRestart(
      includeAllNetworks: settings.includeAllNetworks,
      protectOnFailure: settings.protectOnFailure,
      installedIncludeAllNetworks: (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks == true
    )
  }
  var extensionID: String { (Bundle.main.bundleIdentifier ?? "com.elarni.ios.Elarni") + ".ElarniPacketTunnel" }
  var savedPlan: Data? { (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data }
  var stateLabel: String {
    if failed { return String(localized: "Connection needs attention") }
    switch status {
    case .connected:
      guard providerReady else { return String(localized: "Checking VPN status") }
      if noTraffic { return String(localized: "Connected · no traffic") }
      return stalled ? String(localized: "Connected · transfers cut off") : String(localized: "Connected")
    case .connecting: return String(localized: "Connecting")
    case .disconnecting: return String(localized: "Disconnecting")
    case .reasserting: return String(localized: "Reconnecting")
    case .invalid, .disconnected: return String(localized: "Disconnected")
    @unknown default: return String(localized: "Status unavailable")
    }
  }

  init() {
    observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] note in
      Task { @MainActor in
        guard let self, let connection = note.object as? NEVPNConnection,
              connection === self.manager?.connection else { return }
        self.updateStatus()
      }
    }
  }

  func ownedManagers() async throws -> [NETunnelProviderManager] {
    let managers: [NETunnelProviderManager]
    if let loadPreferences {
      managers = try await loadPreferences()
    } else {
#if targetEnvironment(simulator)
      managers = manager.map { [$0] } ?? []
#else
      managers = try await NETunnelProviderManager.loadAllFromPreferences()
#endif
    }
    return managers.filter {
      ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == extensionID
    }
  }

  func load() async throws {
    if loadPreferences == nil {
#if targetEnvironment(simulator)
      status = .disconnected
      ConnectionWidgetStatus.publish(state: .disconnected)
      return
#endif
    }
    let matches = try await ownedManagers()
    guard matches.count <= 1 else {
      duplicateManagers = true
      // Keep the previously loaded manager (or adopt an active duplicate if none is active) so
      // status never misreports a connected tunnel as Disconnected while repair is pending.
      if let activeMatch = matches.first(where: { Self.isActive($0.connection.status) }),
         manager.map({ !Self.isActive($0.connection.status) }) ?? true {
        manager = activeMatch
      }
      updateStatus()
      throw IOSAppError.providerUnavailable
    }
    duplicateManagers = false
    manager = matches.first
    // Covers a configuration saved before this note existed, and On Demand changed in iOS Settings.
    IOSOnDemandRestart.setArmed(manager?.isOnDemandEnabled == true)
    updateStatus()
  }

  func updateStatus() {
    let wasActive = active, wasStatus = status
    status = manager?.connection.status ?? .disconnected
    connectedAt = manager?.connection.connectedDate
    if status == .connected { bridgeRestartFailed = false }
    if !active { provider = [:]; stateReceived = stateRequest }
    let wasWidget = publishedWidget ?? ConnectionWidgetStatus.state([wasStatus]), widgetState = self.widgetState
    publishedWidget = widgetState
    ConnectionWidgetStatus.publish(state: widgetState)
    // Control Center shows the toggle's last value until the app reloads it.
    if active != wasActive { ControlCenter.shared.reloadControls(ofKind: ConnectionControlIntent.kind) }
    // The widget also tells connecting from connected.
    if widgetState != wasWidget {
      WidgetCenter.shared.reloadTimelines(ofKind: ConnectionWidgetStatus.kind)
    }
    if status != wasStatus { onStatusChange?() }
  }

  func persist(_ data: Data, settings: IOSTunnelSettings, allowOnDemand: Bool) async throws {
    try Task.checkCancellation()
    guard data.count <= TunnelPlanEnvelope.maxPayloadBytes else {
      throw TunnelPlanError.invalidBounds
    }
    let digest = Data(SHA256.hash(data: data))
    if let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
       obj["schemaVersion"] != nil || obj["policy"] != nil || obj["secretRef"] != nil {
      _ = try TunnelPlanEnvelope(payload: data, digest: digest).validatedPlan()
    }
    if duplicateManagers {
      let matches = try await ownedManagers()
      guard matches.count <= 1 else { throw IOSAppError.providerUnavailable }
      duplicateManagers = false
      if manager == nil { manager = matches.first }
    }
    let selected = manager ?? NETunnelProviderManager()
    let previous = (configuration: selected.protocolConfiguration, rules: selected.onDemandRules,
                    onDemand: selected.isOnDemandEnabled, enabled: selected.isEnabled)
    let tunnel = NETunnelProviderProtocol()
    tunnel.providerBundleIdentifier = extensionID
    tunnel.serverAddress = "Elarni"
    tunnel.providerConfiguration = ["planPayload": data, "planDigest": digest]
    let protection = settings.protectionSettings
    protection.apply(to: tunnel)
    selected.protocolConfiguration = tunnel
    selected.localizedDescription = "Elarni"
    selected.isEnabled = true
    // As on macOS, failure protection keeps On Demand so iOS replaces a dead provider.
    let rules = AppleProtectionPolicy.onDemandRules(
      allowOnDemand: allowOnDemand,
      settings: protection,
      untrustedWiFiArmed: untrustedWiFiArmed()
    )
    selected.onDemandRules = rules.isEmpty ? nil : rules
    selected.isOnDemandEnabled = !rules.isEmpty
    do { try await selected.saveToPreferences() }
    catch {
      // The system kept what it had, and so does this copy of it: `savedPlan` is what a start by the system
      // reads, and a plan held for saved here would not be saved again.
      selected.protocolConfiguration = previous.configuration
      selected.onDemandRules = previous.rules; selected.isOnDemandEnabled = previous.onDemand
      selected.isEnabled = previous.enabled
      throw error
    }
    IOSOnDemandRestart.setArmed(selected.isOnDemandEnabled)
    onPersistedPlan?(data)
    manager = selected
    try await selected.loadFromPreferences()
    try Task.checkCancellation()
    updateStatus()
  }

  func connect(_ data: Data, settings: IOSTunnelSettings, preserveOnDemandOnFailure: Bool = false) async throws {
#if targetEnvironment(simulator)
    guard allowSimulatorConnect, manager != nil else { throw IOSAppError.unavailableSimulator }
#endif
    do {
    try await persist(data, settings: settings, allowOnDemand: true)
    guard let session = manager?.connection as? NETunnelProviderSession else { throw IOSAppError.providerUnavailable }
    try Task.checkCancellation()
    try session.startTunnel()
    updateStatus()
    // A provider's reserve group connects once its core has a verdict (TunnelPlan.startSeconds).
    let deadline = Date().addingTimeInterval(max(30, AutomationPolicy.startSeconds(plan: data) + 5))
    var started = active
    while true {
      try Task.checkCancellation()
      updateStatus()
      if connected {
        try await refreshProvider()
        guard providerReady else { throw IOSAppError.providerUnavailable }
        return
      }
      if active { started = true }
      if status == .invalid || started && status == .disconnected { throw IOSAppError.providerUnavailable }
      // Judge the deadline after a fresh status: an app resumed from suspension
      // must not time out, and so stop, a tunnel that connected meanwhile.
      guard Date() < deadline else { throw IOSAppError.operationTimedOut }
      try await Task.sleep(for: .milliseconds(150))
    }
    } catch {
      let failure = error
      // On a failed automatic recovery connect under failure protection (Include all networks or
      // protectOnFailure), keep On Demand armed instead of calling disconnect() so protection is not dropped
      // between retries or after the retry limit. Explicit Stop (CancellationError) still cleans up.
      if preserveOnDemandOnFailure && settings.retainsProtection && !(failure is CancellationError) {
        updateStatus()
        throw failure
      }
      // Join cleanup even when Connect was cancelled. The serialized Stop
      // command must never inherit a late start or enabled on-demand rule.
      do { try await Task { @MainActor in try await self.disconnect() }.value }
      catch { throw IOSAppError.cleanupFailed }
      throw failure
    }
  }

  func disconnect() async throws {
    guard let manager else { return }
    // Disable on-demand before stopping so an explicit Stop stays stopped.
    if manager.isOnDemandEnabled || !(manager.onDemandRules ?? []).isEmpty {
      manager.isOnDemandEnabled = false; manager.onDemandRules = nil
      do {
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
      } catch {
        manager.connection.stopVPNTunnel()
        updateStatus()
        throw error
      }
    }
    // The extension reports a restart only after a stop that left On Demand armed.
    IOSOnDemandRestart.setArmed(false)
    manager.connection.stopVPNTunnel()
    let deadline = Date().addingTimeInterval(20)
    while true {
      updateStatus()
      // The extension notes every stop of the user's; this one was the app's, not iOS's VPN switch.
      if !active { IOSConnectionAlerts.forgetUserStop(); return }
      guard Date() < deadline else { throw IOSAppError.operationTimedOut }
      try await Task.sleep(for: .milliseconds(150))
    }
  }

  func removePlan() async throws {
    guard !active else { throw IOSAppError.busy }
    var targets = try await ownedManagers()
    // On simulator without an injected loader, a fixture manager may omit providerBundleIdentifier;
    // on device (or with loadPreferences), loadAllFromPreferences() returns fresh instances so
    // never append the cached `manager` copy alongside them.
    if loadPreferences == nil, targets.isEmpty, let current = manager {
      targets = [current]
    }
    var firstError: Error?
    for item in targets {
      try Task.checkCancellation()
      if item.isOnDemandEnabled || !(item.onDemandRules ?? []).isEmpty {
        item.isOnDemandEnabled = false
        item.onDemandRules = nil
        do {
          try await item.saveToPreferences()
          try await item.loadFromPreferences()
        } catch is CancellationError {
          throw CancellationError()
        } catch {
          // Best-effort On-Demand disarm before stopping and removing the profile.
        }
      }
      if Self.isActive(item.connection.status) {
        item.connection.stopVPNTunnel()
        let deadline = Date().addingTimeInterval(20)
        while Self.isActive(item.connection.status) {
          try Task.checkCancellation()
          if Date() >= deadline {
            if firstError == nil { firstError = IOSAppError.operationTimedOut }
            break
          }
          try await Task.sleep(for: .milliseconds(150))
        }
      }
      do {
        try await item.removeFromPreferences()
      } catch is CancellationError {
        throw CancellationError()
      } catch {
        if firstError == nil { firstError = error }
      }
    }
    IOSOnDemandRestart.setArmed(false)
    self.manager = nil
    updateStatus()
    let remaining = try await ownedManagers()
    duplicateManagers = remaining.count > 1
    guard remaining.isEmpty else { throw firstError ?? IOSAppError.providerUnavailable }
  }

  func clearSavedPlan() async throws {
    guard let manager else { return }
    guard !active else { throw IOSAppError.busy }
    if let tunnel = manager.protocolConfiguration as? NETunnelProviderProtocol {
      tunnel.providerConfiguration = [:]
      manager.protocolConfiguration = tunnel
    }
    manager.isOnDemandEnabled = false; manager.onDemandRules = nil
    try await manager.saveToPreferences()
    IOSOnDemandRestart.setArmed(false)
    try await manager.loadFromPreferences()
  }

  @ObservationIgnored private var stateRequest = 0
  @ObservationIgnored private var stateReceived = 0

  func refreshProvider() async throws {
    updateStatus()
    guard connected else { noTrafficSince = nil; return }
    stateRequest += 1
    let request = stateRequest
    let reply: [String: Any]
    do { reply = try await message(Data("state".utf8), timeout: 5) }
    catch {
      if request > stateReceived && !groupExhausted { provider = [:]; noTrafficSince = nil }
      throw error
    }
    guard request > stateReceived, connected else { return }
    stateReceived = request
    let wasExhausted = groupExhausted
    provider = reply
    noTrafficSince = noTraffic ? noTrafficSince ?? Date() : nil
    if groupExhausted != wasExhausted { updateStatus() }
    onProviderRefreshed?()
  }

  /// The running extension's log after a line number; it also applies the level the app last chose.
  func logs(after: Int64) async throws -> [String: Any] {
    try await message(try JSONSerialization.data(withJSONObject: ["operation": "logs", "after": after]), timeout: 5)
  }

  /// Recent routing decisions with dispatch-time policy revision and slot indices.
  func connections(epoch: Int64, after: UInt64) async throws -> [String: Any] {
    try await message(try JSONSerialization.data(withJSONObject: [
      "operation": "connections", "epoch": epoch, "after": after,
    ]), timeout: 5)
  }

  /// Live policy capability vector supported by the running extension core.
  func policyCapabilities() async throws -> [String: Any] {
    try await message(try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1, "operation": "policyCapabilities",
    ]), timeout: 5)
  }

  /// Live runtime status of installed policy groups for the active provider session.
  func readPolicyGroups() async throws -> [String: Any] {
    try await message(try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1, "operation": "readPolicyGroups",
    ]), timeout: 5)
  }

  /// Switches a `select` policy group's active member in place without restarting Xray, bridge, or settings.
  func selectPolicyMember(
    session: String,
    revision: UInt64,
    expectedGroupGeneration: UInt64,
    requestID: String,
    groupSlot: Int,
    memberSlot: Int
  ) async throws -> [String: Any] {
    try await message(try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1,
      "operation": "selectPolicyMember",
      "session": session,
      "revision": revision,
      "expectedGroupGeneration": expectedGroupGeneration,
      "requestId": requestID,
      "group": groupSlot,
      "member": memberSlot,
    ]), timeout: 10)
  }

  /// Requests an on-demand check of an automatic policy group (`fallback`/`url-test`). Strictly sends
  /// closed session/revision/generation/group fields (never `url` or `target`).
  func checkPolicyGroup(
    session: String,
    revision: UInt64,
    expectedGroupGeneration: UInt64,
    groupSlot: Int
  ) async throws -> [String: Any] {
    try await message(try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1,
      "operation": "checkPolicyGroup",
      "session": session,
      "revision": revision,
      "expectedGroupGeneration": expectedGroupGeneration,
      "group": groupSlot,
    ]), timeout: 15)
  }

  /// Marks or flushes the running provider's recording; false when it records nothing.
  func recording(mark: Bool) async -> Bool {
    guard connected, let reply = try? await message(Data((mark ? "diagnostics_mark" : "diagnostics_flush").utf8), timeout: 5) else { return false }
    return reply["recorded"] as? Bool == true
  }

  static func canSwitchLive(from old: Data?, to next: Data) -> Bool {
    guard let old,
          let previous = try? TunnelPlanEnvelope(payload: old, digest: Data(SHA256.hash(data: old))).validatedPlan(),
          let candidate = try? TunnelPlanEnvelope(payload: next, digest: Data(SHA256.hash(data: next))).validatedPlan() else { return false }
    return previous.effectiveBackend == .nativeTun2Proxy && candidate.effectiveBackend == .nativeTun2Proxy &&
      previous.runtimeSettings.matchesForLiveSwitch(candidate.runtimeSettings) && previous.socksPort == candidate.socksPort && previous.mtu == candidate.mtu
  }

  func replacePlan(_ data: Data, settings: IOSTunnelSettings, running: Data? = nil,
                   automatic: Bool = false,
                   allowBridgeRestart: () -> Bool = { true },
                   onMutated: () -> Void = {}) async throws {
    onReplacePlan?(data, running)
    if connected && !bridgeLost && Self.canSwitchLive(from: running ?? savedPlan, to: data) {
      onMutated()
      do {
        try await switchPlan(data, running: running)
        return
      } catch IOSAppError.bridgeLost {
        // The packet bridge died before or during the live switch; fall through to a full restart
        // only when automatic teardown is allowed (never under kill switch).
        guard (!automatic || allowsAutomaticProviderRestart(settings: settings)) && allowBridgeRestart() else {
          throw IOSAppError.bridgeLost
        }
      }
    } else {
      let previouslyLost = bridgeLost
      var refreshFailed = false
      if connected {
        do { try await refreshProvider() }
        catch is CancellationError { throw CancellationError() }
        catch { refreshFailed = true }
      }
      if automatic && active {
        if !allowsAutomaticProviderRestart(settings: settings) {
          // Never tear down a kill-switch-protected tunnel automatically for a non-live switch.
          throw (previouslyLost || bridgeLost) ? IOSAppError.bridgeLost : AutomationFailure.unsupportedPolicy
        }
        if refreshFailed {
          // Provider state could not be verified; abort automatic teardown before consuming a restart slot.
          throw previouslyLost ? IOSAppError.bridgeLost : AutomationFailure.indeterminate
        }
      }
      if previouslyLost || bridgeLost {
        guard (!automatic || allowsAutomaticProviderRestart(settings: settings)) && allowBridgeRestart() else {
          throw IOSAppError.bridgeLost
        }
      }
    }
    if automatic && active && !allowsAutomaticProviderRestart(settings: settings) {
      throw bridgeLost ? IOSAppError.bridgeLost : AutomationFailure.unsupportedPolicy
    }
    onMutated()
    if active { try await disconnect() }
    try Task.checkCancellation()
    try await connect(data, settings: settings, preserveOnDemandOnFailure: automatic && settings.retainsProtection)
  }

  func switchPlan(_ data: Data, running: Data? = nil) async throws {
    let digest = Data(SHA256.hash(data: data))
    _ = try TunnelPlanEnvelope(payload: data, digest: digest).validatedPlan()
    let id = UUID().uuidString
    let request = try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "operation": "switch", "operationID": id,
      "envelope": ["payload": data.base64EncodedString(), "digest": digest.base64EncodedString()]])
    let response: [String: Any]
    // The provider bounds a switch (TunnelPlan.switchSeconds) and then says whether the old core still runs.
    do { response = try await message(request, timeout: AutomationPolicy.switchSeconds(plan: data, retained: running ?? savedPlan) + 5) }
    catch {
      if let session = manager?.connection as? NETunnelProviderSession,
         let cancel = try? JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "operation": "cancelSwitch", "operationID": id]) {
        try? session.sendProviderMessage(cancel) { _ in }
      }
      throw error
    }
    guard ["switched", "unchanged"].contains(response["code"] as? String ?? ""), response["digest"] as? String == digest.base64EncodedString() else {
      switch response["code"] as? String {
      case "quarantined":
        try? await refreshProvider()
        if bridgeLost { throw IOSAppError.bridgeLost }
        throw AutomationFailure.quarantine
      case "missing_credentials": throw AutomationFailure.missingCredentials
      case "invalid_configuration": throw AutomationFailure.invalidConfiguration
      // As on Android, a server name that does not resolve is a connection failure, not an unknown one.
      case "resolution_failed": throw IOSAppError.serverUnresolvable
      case "restored", "rejected": throw IOSAppError.switchFailed
      default: throw IOSAppError.switchRestoreFailed
      }
    }
    try Task.checkCancellation()
    try await refreshProvider()
  }

  /// Asks the running extension to take `data` for its plan without starting its core again: the plan of the server
  /// its core already moved to (the provider's "adopt"). False when it refuses, which changes nothing. With no
  /// answer, the plan the extension says it runs decides; one that cannot say leaves the error.
  func adoptPlan(_ data: Data, previousDigest: String? = nil) async throws -> Bool {
    let digest = Data(SHA256.hash(data: data)).base64EncodedString()
    let request = try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "operation": "adopt",
      "envelope": ["payload": data.base64EncodedString(), "digest": digest]])
    do {
      let response = try await message(request, timeout: 10)
      return response["code"] as? String == "adopted" && response["digest"] as? String == digest
    } catch {
      let saved = savedPlan.map { Data(SHA256.hash(data: $0)).base64EncodedString() }
      provider = try await message(Data("state".utf8), timeout: 5)
      let running = provider["configurationDigest"] as? String
      if running == digest { return true }
      if let running, running == saved || (previousDigest != nil && running == previousDigest) { return false }
      throw error
    }
  }

  /// The provider refused the candidate in these switch failures and still runs the previous plan.
  static func keptPreviousPlan(_ error: Error) -> Bool {
    if case IOSAppError.switchFailed = error { return true }
    if case IOSAppError.serverUnresolvable = error { return true }
    guard let failure = error as? AutomationFailure else { return false }
    return [.missingCredentials, .invalidConfiguration, .indeterminate, .unsupportedPolicy].contains(failure)
  }

  private func message(_ data: Data, timeout: Double) async throws -> [String: Any] {
    guard let session = manager?.connection as? NETunnelProviderSession else { throw IOSAppError.providerUnavailable }
    let reply = MessageReply()
    let output: Data = try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        reply.install(continuation)
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { reply.finish(.failure(IOSAppError.operationTimedOut)) }
        do { try session.sendProviderMessage(data) { response in
          reply.finish(response.map { .success($0) } ?? .failure(IOSAppError.providerUnavailable))
        } } catch { reply.finish(.failure(error)) }
      }
    } onCancel: { reply.finish(.failure(CancellationError())) }
    guard let result = try JSONSerialization.jsonObject(with: output) as? [String: Any] else { throw IOSAppError.providerUnavailable }
    return result
  }
}

/// Cancellation may precede callback registration, and the system may reply after timeout.
private final class MessageReply: @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<Data, Error>?
  private var result: Result<Data, Error>?
  func install(_ value: CheckedContinuation<Data, Error>) {
    lock.lock()
    if let result { lock.unlock(); value.resume(with: result); return }
    continuation = value; lock.unlock()
  }
  func finish(_ value: Result<Data, Error>) {
    lock.lock()
    guard result == nil else { lock.unlock(); return }
    result = value; let pending = continuation; continuation = nil; lock.unlock()
    pending?.resume(with: value)
  }
}
