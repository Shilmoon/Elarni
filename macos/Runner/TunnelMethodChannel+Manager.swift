import CryptoKit
import AppKit
import Darwin
import FlutterMacOS
import Foundation
import Network
import NetworkExtension
import ServiceManagement

// NetworkExtension manager: connection lifecycle, saved plans and provider messages.
extension TunnelMethodChannel {
  @MainActor
  func prepareSelectedConnection() async throws {
    invalidateManagerCache()
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared {
      let store = try subscriptionStore()
      guard let nodeID = store.selectedNodeID() else { throw RunnerTunnelError.notPrepared }
      try await store.routing.prepareAssets(subscriptionID: try store.subscriptionID(nodeID: nodeID))
      try await synchronizeSelectedPlan(store)
      return
    }
    guard selected.connection.status == .disconnected,
          let provider = selected.protocolConfiguration as? NETunnelProviderProtocol,
          let payload = provider.providerConfiguration?["planPayload"] as? Data,
          let plan = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
          ["xrayOutbound", "xrayProfile"].contains(plan["outboundFormat"] as? String ?? "") else { return }
    let store = try subscriptionStore()
    guard let nodeID = store.selectedNodeID() else { throw RunnerTunnelError.notPrepared }
    try await store.routing.prepareAssets(subscriptionID: try store.subscriptionID(nodeID: nodeID))
    // A cancelled switch may have saved its candidate without committing selection.
    try await synchronizeSelectedPlan(store)
  }
  /// `automatic` says the app, not the user, asked for this start: under failure protection it never stops a failed
  /// provider that On Demand started meanwhile, so the provider keeps its routes and its Connect rule.
  @MainActor
  func connect(options: [String: NSObject]? = nil, automatic: Bool) async throws {
    try Task.checkCancellation()
    guard commands.intent == .connected else { throw RunnerTunnelError.connectionIntentRequired }
    try settingsStore.current.validateRoutePolicy()
    try settingsStore.current.validate()
    invalidateManagerCache()
    let selected = try await loadManager()
#if DEBUG
    if options != nil, selected.connection.status != .disconnected { throw RunnerTunnelError.invalidState }
#endif
    // A core that stopped by itself leaves the provider reasserting behind its routes; Connect
    // starts it again, live where it can, else by stopping and starting the provider.
    if selected.connection.status == .reasserting,
       let metrics = try? await runtimeMetrics(),
       CoreRestartBudget.coreFailed(metrics) {
      let needsFullRestart: Bool
      if CoreRestartBudget.bridgeLost(metrics) { needsFullRestart = true }
      else { needsFullRestart = try await !restartFailedCore(selected) }
      if needsFullRestart {
        // The state Connect cannot start from: the caller retries later or leaves it to the user, as for a
        // tunnel still stopping.
        guard !automatic || allowsAutomaticProviderRestart(selected) else { throw RunnerTunnelError.invalidState }
        try await stopForRestart(selected)
      }
    }
    if [.connected, .connecting, .reasserting].contains(selected.connection.status) {
      try await setOnDemand(selected,
        enabled: settingsStore.current.onDemandEnabled && !automationConfiguration.enabled,
        retainingProtection: settingsStore.current.retainsProtection, untrustedWiFi: untrustedWiFiArmed)
      bridgeRestartFailed = false
      return
    }
    guard selected.connection.status == .disconnected else {
      throw RunnerTunnelError.invalidState
    }
    try settingsStore.current.checkListenerPorts()
    var deferOnDemand = false
#if DEBUG
    deferOnDemand = options != nil
#endif
    do {
      // Fault options must reach explicit start before On Demand can start without them.
      try await setOnDemand(selected,
        enabled: !deferOnDemand && settingsStore.current.onDemandEnabled && !automationConfiguration.enabled,
        retainingProtection: !deferOnDemand && settingsStore.current.retainsProtection,
        untrustedWiFi: !deferOnDemand && untrustedWiFiArmed)
      try Task.checkCancellation()
      try await reload(selected)
      try Task.checkCancellation()
      guard !settingsStore.current.includeAllNetworks ||
            (selected.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks == true else {
        manager = nil
        throw RunnerTunnelError.invalidState
      }
#if DEBUG
      if let options {
        try selected.connection.startVPNTunnel(options: options)
        try await setOnDemand(selected,
          enabled: settingsStore.current.onDemandEnabled && !automationConfiguration.enabled,
          retainingProtection: settingsStore.current.retainsProtection, untrustedWiFi: untrustedWiFiArmed)
      } else { try selected.connection.startVPNTunnel() }
#else
      try selected.connection.startVPNTunnel()
#endif
    } catch {
#if DEBUG
      if deferOnDemand && !Task.isCancelled && commands.intent == .connected {
        // Restore only a still-confirmed full-tunnel plan. Explicit Stop owns cancellation.
        guard !settingsStore.current.includeAllNetworks ||
              (selected.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks == true else { throw error }
        try await setOnDemand(selected,
          enabled: settingsStore.current.onDemandEnabled && !automationConfiguration.enabled,
          retainingProtection: settingsStore.current.retainsProtection, untrustedWiFi: untrustedWiFiArmed)
      }
#endif
      throw error
    }
    manager = selected
    // startVPNTunnel returns before the system enters its protected connecting state.
    for _ in 0..<100 {
      try Task.checkCancellation()
      switch selected.connection.status {
      case .connecting, .connected, .reasserting:
        bridgeRestartFailed = false
        return
      case .disconnected: try await automationSleep(0.05)
      default: throw RunnerTunnelError.invalidState
      }
    }
    throw RunnerTunnelError.invalidState
  }
  @MainActor
  func disconnect() async throws {
    bridgeRestartFailed = false
    let stopRequestedAt = Date()
#if DEBUG
    debugStopCompletedAtMs = nil
    debugOSDisconnectedAtMs = nil
    debugStopIdentity = nil
    defer { debugStopIdentity = nil }
    if let metrics = try? await runtimeMetrics(),
       let text = metrics["instanceID"] as? String, let instance = UUID(uuidString: text),
       let generation = metrics["generation"] as? UInt64, generation > 0 {
      debugStopIdentity = (instance, generation)
    }
#endif
    invalidateManagerCache()
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared {
      // A fresh catalog or completed repair has nothing left to stop.
      // Keep explicit Stop durable so relaunch cannot re-arm recovery.
#if DEBUG
      let completedAt = Int64((Date().timeIntervalSince1970 * 1000).rounded(.up))
      debugStopCompletedAtMs = completedAt
      debugOSDisconnectedAtMs = completedAt
#endif
      try commands.requireReadableIntent()
      rolledBackPlanDigests.removeAll()
      perAppUnresolvedNotified = nil
      clearLivePolicySessionState()
      return
    }
    try await prepareProviderStop(selected)
    var suspensionFailed = false
    do { try await setOnDemand(selected, enabled: false) }
    catch is CancellationError { throw CancellationError() }
    catch { suspensionFailed = true }
    try await disconnectAndWait(selected, since: stopRequestedAt)
    rolledBackPlanDigests.removeAll()
    perAppUnresolvedNotified = nil
    clearLivePolicySessionState()
    if suspensionFailed { throw RunnerTunnelError.onDemandSuspensionFailed }
    try commands.requireReadableIntent()
    try? subscriptions?.reclaimRetiredSecrets()
    await reclaimRoutingFiles()
  }
  @MainActor
  func repairTunnel() async throws {
    guard commands.intent == .disconnected else { throw RunnerTunnelError.invalidState }
    invalidateManagerCache()
    bridgeRestartFailed = false
    let stopRequestedAt = Date()
    let matching = try await loadAllOwnedManagers()
    var firstError: Error?
    for selected in matching {
      try Task.checkCancellation()
      if selected.connection.status != .invalid {
        try await prepareProviderStop(selected)
        do { try await setOnDemand(selected, enabled: false) }
        catch is CancellationError { throw CancellationError() }
        catch {
          // Best-effort On-Demand disarm before stopping and removing the profile.
        }
        do { try await disconnectAndWait(selected, since: stopRequestedAt) }
        catch is CancellationError { throw CancellationError() }
        catch { if firstError == nil { firstError = error } }
      }
      do {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
          selected.removeFromPreferences { error in
            if let error { continuation.resume(throwing: error) }
            else { continuation.resume(returning: ()) }
          }
        }
      } catch is CancellationError {
        throw CancellationError()
      } catch {
        if firstError == nil { firstError = error }
      }
    }
    manager = nil
    coreFailover = nil
    observedProviderStatus = .disconnected
    rolledBackPlanDigests.removeAll()
    perAppUnresolvedNotified = nil
    clearLivePolicySessionState()
    let generation = currentManagerCacheGeneration()
    let remaining = try await loadAllOwnedManagers()
    guard remaining.isEmpty else { throw firstError ?? RunnerTunnelError.invalidState }
    if currentManagerCacheGeneration() == generation { managerMissing = true }
    try commands.requireReadableIntent()
    try? subscriptions?.reclaimRetiredSecrets()
    await reclaimRoutingFiles()
  }
  @MainActor
  func stopForCatalogChange() async throws {
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared { return }
    if selected.connection.status != .invalid { try await disconnect() }
  }
  @MainActor
  func removeSavedPlan() async throws {
    guard commands.intent == .disconnected else { throw RunnerTunnelError.invalidState }
    invalidateManagerCache()
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared { return }
    guard selected.connection.status == .invalid ||
      (selected.connection.status == .disconnected && !selected.isOnDemandEnabled) else {
      throw RunnerTunnelError.invalidState
    }
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
      selected.removeFromPreferences { error in
        if let error { continuation.resume(throwing: error) }
        else { continuation.resume(returning: ()) }
      }
    }
    manager = nil
  }
  @MainActor
  private func prepareProviderStop(_ selected: NETunnelProviderManager) async throws {
    guard [.connected, .connecting, .reasserting].contains(selected.connection.status) else { return }
    struct Reply: Decodable {
      let instanceID: String
      let generation: UInt64
      let code: String?
    }
    do {
      guard let session = selected.connection as? NETunnelProviderSession,
            let state = try await sendProviderMessage(Data("state".utf8), session: session, timeout: 2.5),
            let identity = try? JSONDecoder().decode(Reply.self, from: state),
            !identity.instanceID.isEmpty, identity.instanceID.count <= 64 else {
        try Task.checkCancellation()
        return
      }
      let request = try JSONSerialization.data(withJSONObject: [
        "schemaVersion": 1, "operation": "prepareStop",
        "instanceID": identity.instanceID, "generation": identity.generation,
      ])
      // Best-effort orderly drain while routes are up; a wedged, restarting, or rejected
      // provider must never block explicit Disconnect or Repair from disabling On Demand and stopping.
      _ = try await sendProviderMessage(request, session: session, timeout: 3)
    } catch is CancellationError {
      throw CancellationError()
    } catch {
      try Task.checkCancellation()
    }
    try Task.checkCancellation()
  }
  @MainActor
  func reconcileDisconnectedIntent() async throws {
    let armed = commands.intent != .connected && untrustedWiFiArmed
    guard commands.intent == .disconnected || armed else { return }
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared { return }
    if armed {
      // On Demand connected an untrusted Wi-Fi network; that connection is the app's from now on.
      if [.connected, .connecting, .reasserting].contains(selected.connection.status) {
        // The rule is saved before the intent, as it reads once the app wants to be connected (recovery then
        // replaces the Wi-Fi rule): a save that fails leaves the connection to be taken over again.
        try await setOnDemand(selected,
          enabled: settingsStore.current.onDemandEnabled && !automationConfiguration.enabled,
          retainingProtection: settingsStore.current.retainsProtection,
          untrustedWiFi: AppleProtectionPolicy.isUntrustedWiFiArmed(
            connectOnUntrustedWiFi: settingsStore.current.connectOnUntrustedWiFi,
            coordinatorArmed: commands.untrustedWiFiArmed,
            intentConnected: true,
            recoveryEnabled: automationConfiguration.enabled
          ))
        // Reads overlap: the cached manager shows a rule another read is still saving. That read, or the next
        // one, takes the connection over once the system has confirmed the rule.
        guard onDemandWrites == 0 else { return }
        try commands.persist(.connected)
      } else {
        try await setOnDemand(selected, enabled: false, untrustedWiFi: true)
      }
      return
    }
    if selected.isOnDemandEnabled || !(selected.onDemandRules ?? []).isEmpty ||
        selected.connection.status != .disconnected {
      try await disconnect()
    }
  }
  /// Recovery restarts the tunnel itself while connected, so the Wi-Fi rule then waits as On Demand does.
  var untrustedWiFiArmed: Bool {
    AppleProtectionPolicy.isUntrustedWiFiArmed(
      connectOnUntrustedWiFi: settingsStore.current.connectOnUntrustedWiFi,
      coordinatorArmed: commands.untrustedWiFiArmed,
      intentConnected: commands.intent == .connected,
      recoveryEnabled: automationConfiguration.enabled
    )
  }
  @MainActor
  func setOnDemand(_ selected: NETunnelProviderManager, enabled: Bool,
                           retainingProtection: Bool = false,
                           configurationChanged: Bool = false,
                           untrustedWiFi: Bool = false) async throws {
    // Retained protection must let the OS replace a dead provider before app retries run.
    let rules = AppleProtectionPolicy.onDemandRules(
      allowOnDemand: true,
      onDemandEnabled: enabled,
      retainsProtection: retainingProtection,
      connectOnUntrustedWiFi: settingsStore.current.connectOnUntrustedWiFi,
      untrustedWiFiArmed: untrustedWiFi,
      trustedWiFiNetworks: settingsStore.current.trustedWiFiNetworks
    )
    func policyMatches() -> Bool {
      selected.isOnDemandEnabled == !rules.isEmpty &&
        TunnelCommandCoordinator.sameRules(selected.onDemandRules ?? [], rules)
    }
    do {
      try Task.checkCancellation()
      if !configurationChanged && policyMatches() { return }
      selected.onDemandRules = rules.isEmpty ? nil : rules
      selected.isOnDemandEnabled = !rules.isEmpty
      onDemandWrites += 1
      defer { onDemandWrites -= 1 }
      try await save(selected)
      try await reload(selected)
      try Task.checkCancellation()
      guard policyMatches() else {
        throw RunnerTunnelError.onDemandSuspensionFailed
      }
    } catch {
      // A failed write/reload leaves the mutated cached object unconfirmed.
      manager = nil
      throw error
    }
  }
  @MainActor
  func selectNode(id: String) async throws -> [String: Any] {
    let store = try subscriptionStore()
    let requestedRef = try store.outboundRef(nodeID: id)
    let requestedSubscriptionID = try store.subscriptionID(nodeID: id)
    let status: NEVPNStatus
    do { status = try await loadManager().connection.status }
    catch RunnerTunnelError.notPrepared { status = .disconnected }
    switch status {
    case .disconnected:
      try await store.routing.prepareAssets(subscriptionID: requestedSubscriptionID)
      try store.beginSelectionPublication()
      do {
        try await installPlan(
          secretRef: requestedRef,
          routingSubscriptionID: requestedSubscriptionID
        )
        try Task.checkCancellation()
        try store.finishSelectionPublication(nodeID: id)
      } catch {
        try store.rollbackPublication(recoveringAfterInterruption: true)
        throw error
      }
      return ["state": "prepared", "subscriptions": store.snapshot()]
    case .connected, .reasserting:
      guard commands.intent == .connected else { throw RunnerTunnelError.connectionIntentRequired }
      // Any other manual choice switches directly; the caller then makes it the primary. So does one
      // of a server the app cannot check (routing rules): the checked switch would refuse the user.
      if automationConfiguration.enabled, automationConfiguration.policy != .fixed,
         automationConfiguration.nodeIDs.contains(id),
         (try? probePolicyHolds(subscriptionID: requestedSubscriptionID)) == true {
        try await replaceAutomatically(automationContext(nodeID: id), automatic: false)
        automation.switched(now: automationNow())
        automation.healthy(now: automationNow(), jitter: automationJitter())
        return ["state": "connected", "subscriptions": store.snapshot()]
      }
      let selected = try await loadManager()
      guard let configuration = selected.protocolConfiguration as? NETunnelProviderProtocol,
            let previousPlan = configuration.providerConfiguration?["planPayload"] as? Data else {
        throw RunnerTunnelError.invalidState
      }
      try await store.routing.prepareAssets(subscriptionID: requestedSubscriptionID)
      let revision = try store.routing.runtimeRevision(subscriptionID: requestedSubscriptionID)
      // For recovery as the caller leaves it, so that the tunnel is not switched a second time for it.
      let candidate = try makePlan(secretRef: requestedRef, routingRevision: revision,
        automation: automationConfiguration.afterManualChoice(nodeID: id, subscriptionID: requestedSubscriptionID))
      try store.beginSelectionPublication()
      var activated = false
      var restartedProvider = false
      do {
        do {
          try await switchProvider(plan: candidate, selected: selected)
        } catch RunnerTunnelError.bridgeLost {
          restartedProvider = true
          try await fullRestartProvider(selected, plan: candidate)
        }
        activated = true
        try Task.checkCancellation()
        try await persistPlan(candidate)
        try Task.checkCancellation()
        try store.finishSelectionPublication(nodeID: id)
        return ["state": "connected", "subscriptions": store.snapshot()]
      } catch {
        // Even cancellation must retain a durable obligation to reconcile the
        // provider/OS plan. Stop owns the next transition after cancellation.
        activeRollbackDepth += 1
        defer { activeRollbackDepth -= 1 }
        noteRolledBackPlan(candidate, restored: previousPlan)
        try store.rollbackPublication(recoveringAfterInterruption: true)
        // The mark is this switch's own until the previous plan is back or the way back fails.
        beginPublicationRestoration()
        defer { endPublicationRestoration() }
        try Task.checkCancellation()
        guard activated || restartedProvider else {
          // The previous plan is still running and saved, so nothing is left to reconcile.
          if Self.keptPreviousPlan(error) { try store.finishRuntimeReconciliation() }
          throw error
        }
        do {
          let current = try await loadManager()
          if current.connection.status == .disconnected {
            try await persistPlan(previousPlan)
            try await connect(automatic: false)
            try await waitForConnected()
          } else {
            do { try await switchProvider(plan: previousPlan, selected: current, running: candidate) }
            catch RunnerTunnelError.bridgeLost { try await fullRestartProvider(current, plan: previousPlan) }
          }
          try Task.checkCancellation()
          try await persistPlan(previousPlan)
          try store.finishRuntimeReconciliation()
        } catch {
          try Task.checkCancellation()
          throw RunnerTunnelError.nodeSwitchRestoreFailed
        }
        throw RunnerTunnelError.nodeSwitchFailedRestored
      }
    default:
      throw RunnerTunnelError.invalidState
    }
  }
  @MainActor
  func synchronizeSelectedPlan(_ store: SubscriptionStore) async throws {
    try Task.checkCancellation()
    guard let nodeID = store.selectedNodeID() else { return }
    try await installPlan(
      secretRef: store.outboundRef(nodeID: nodeID),
      routingSubscriptionID: try store.subscriptionID(nodeID: nodeID)
    )
  }
  @MainActor
  private func installPlan(
    secretRef: String,
    routingSubscriptionID: String? = nil
  ) async throws {
    try Task.checkCancellation()
    let revision = try subscriptionStore().routing.runtimeRevision(subscriptionID: routingSubscriptionID)
    let plan = try makePlan(secretRef: secretRef, routingRevision: revision)
    try await persistPlan(plan)
  }
  /// `running`: the plan the provider runs when the system has not saved it.
  @MainActor
  func switchProvider(plan: Data, selected: NETunnelProviderManager, refreshOnly: Bool = false,
                      debugFault: Data? = nil, automatic: Bool = false, rollback: Bool = false, running: Data? = nil,
                      onMutated: () -> Void = {}) async throws {
    try Task.checkCancellation()
    let candidate = try JSONSerialization.jsonObject(with: plan) as? [String: Any]
    let saved = (selected.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    let savedObj = saved.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
    let isXrayTun = candidate?["backend"] as? String == "xrayTun"
    let canAttemptXrayTunAtomicReload = isXrayTun && !refreshOnly && debugFault == nil &&
      (savedObj?["schemaVersion"] as? NSNumber)?.intValue == 2 &&
      (candidate?["schemaVersion"] as? NSNumber)?.intValue == 2 &&
      Self.canSwitchLive(from: saved, to: candidate)
    if canAttemptXrayTunAtomicReload, let session = selected.connection as? NETunnelProviderSession {
      let digest = Data(SHA256.hash(data: plan)).base64EncodedString()
      let previousDigest = (runningPolicyPlanData ?? saved).map { Data(SHA256.hash(data: $0)).base64EncodedString() }
      let operationID = UUID().uuidString
      let req = try JSONSerialization.data(withJSONObject: [
        "schemaVersion": 1, "operation": "switch", "operationID": operationID,
        "envelope": ["payload": plan.base64EncodedString(), "digest": digest],
      ])
      let cancellation = try JSONSerialization.data(withJSONObject: [
        "schemaVersion": 1, "operation": "cancelSwitch", "operationID": operationID,
      ])
      var replyData: Data?
      var sendError: Error?
      do {
        replyData = try await withTaskCancellationHandler {
          try await sendProviderMessage(req, session: session, timeout: 20)
        } onCancel: {
          Task { @MainActor in try? session.sendProviderMessage(cancellation) { _ in } }
        }
      } catch {
        try? session.sendProviderMessage(cancellation) { _ in }
        sendError = error
      }
      var handledExplicitOutcome = false
      if sendError == nil, let data = replyData,
         let response = try? JSONSerialization.jsonObject(with: data) as? [String: String],
         let code = response["code"] {
        switch code {
        case "switched" where response["digest"] == digest:
          onMutated()
          runningPolicyPlanData = plan
          return
        case "rejected", "restored", "unchanged", "missing_credentials", "invalid_configuration", "resolution_failed":
          // Provider explicitly confirmed the old plan is still running untouched;
          // safe to fall through to protected reconnect below.
          handledExplicitOutcome = true
        case "quarantined":
          onMutated()
          if let metrics = try? await runtimeMetrics(), CoreRestartBudget.bridgeLost(metrics) {
            throw RunnerTunnelError.bridgeLost
          }
          throw AutomationFailure.quarantine
        case "restore_failed", "cancelled":
          // Provider may have mutated native routing or could not restore the previous plan.
          onMutated()
          throw RunnerTunnelError.nodeSwitchRestoreFailed
        default:
          handledExplicitOutcome = false
        }
      }
      if !handledExplicitOutcome {
        // Reply was lost, timed out, cancelled, or unreadable after the switch message was sent.
        // Never treat a lost reply as a harmless refusal (`protectedRestartForbidden`): reconcile
        // against actual provider state first, and fail closed as ambiguous mutation if unconfirmed.
        if sendError is CancellationError || Task.isCancelled {
          onMutated()
          throw CancellationError()
        }
        if let metrics = try? await runtimeMetrics(),
           let runningDigest = metrics["configurationDigest"] as? String, !runningDigest.isEmpty,
           metrics["state"] as? String == "connected" {
          if runningDigest == digest {
            // Reconciled: provider already committed the candidate atomic switch.
            onMutated()
            runningPolicyPlanData = plan
            return
          }
          if let previousDigest, runningDigest == previousDigest {
            // Reconciled: provider is confirmed still healthy on the previous plan;
            // safe to fall through to protected reconnect / refusal below.
          } else {
            onMutated()
            throw RunnerTunnelError.nodeSwitchRestoreFailed
          }
        } else {
          // Cannot confirm provider state after an in-flight switch: mark mutated and fail closed
          // so callers never treat the old plan as confirmed restored (`keptPreviousPlan` == false).
          onMutated()
          throw RunnerTunnelError.nodeSwitchRestoreFailed
        }
      }
      // Provider explicitly declined atomic reload (or confirmed still healthy on previous plan);
      // fall through to protected reconnect below.
    }
    if isXrayTun ||
       (!refreshOnly && debugFault == nil && !Self.canSwitchLive(from: saved, to: candidate)) {
      guard debugFault == nil, !refreshOnly, let previous = saved else {
        throw RunnerTunnelError.invalidState
      }
      if automatic {
        // Never drop kill-switch protection automatically, and enforce the bridge-loss policy
        // before a non-live switch calls disconnect().
        let metrics = try? await runtimeMetrics()
        let lost = metrics.map(CoreRestartBudget.bridgeLost) == true
        guard allowsAutomaticProviderRestart(selected) else {
          throw lost ? RunnerTunnelError.bridgeLost : RunnerTunnelError.protectedRestartForbidden
        }
        if lost, !rollback {
          guard takeAutoBridgeRestart() else { throw RunnerTunnelError.bridgeLost }
        }
      }
      onMutated()
      providerRestartDepth += 1
      defer { providerRestartDepth -= 1 }
      // Xray owns the TUN device; the provider's live switch supports native tun2proxy only.
      do {
        try await TunnelCommandCoordinator.reconnect(from: previous, to: plan, stop: {
          try await self.disconnect()
        }, start: {
          try await self.persistPlan(plan)
          try await self.connect(automatic: automatic)
          try await self.waitForConnected()
        }, restore: {
          try await self.persistPlan(previous)
          try await self.connect(automatic: automatic)
          try await self.waitForConnected()
        })
      } catch TunnelCommandCoordinator.ReconnectFailure.restored {
        throw RunnerTunnelError.nodeSwitchFailedRestored
      } catch TunnelCommandCoordinator.ReconnectFailure.restoreFailed {
        throw RunnerTunnelError.nodeSwitchRestoreFailed
      }
      return
    }
    guard let session = selected.connection as? NETunnelProviderSession else {
      throw RunnerTunnelError.invalidState
    }
    let digest = Data(SHA256.hash(data: plan)).base64EncodedString()
    var operationID = UUID().uuidString
#if DEBUG
    if let debugFault {
      operationID = try JSONDecoder().decode(ProviderDebugFaults.Request.self, from: debugFault).id.uuidString
    }
#endif
    var object: [String: Any] = [
      "schemaVersion": 1, "operation": refreshOnly ? "refreshPath" : "switch",
      "operationID": operationID,
      "envelope": ["payload": plan.base64EncodedString(), "digest": digest],
    ]
#if DEBUG
    if let debugFault { object["debugFault"] = try JSONSerialization.jsonObject(with: debugFault) }
#endif
    let request = try JSONSerialization.data(withJSONObject: object)
    let cancellation = try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1, "operation": "cancelSwitch", "operationID": operationID,
    ])
    let responseData: Data?
    // Mark mutation before sending the live switch request so cancellation or restore_failed
    // leaves durable reconciliation pending unless a confirmed refusal or restore clears it.
    onMutated()
    do {
      responseData = try await withTaskCancellationHandler {
        // The provider bounds a switch with the plan that runs (TunnelPlan.switchSeconds) and then says whether the
        // old core still runs.
        try await sendProviderMessage(request, session: session,
          timeout: AutomationPolicy.switchSeconds(plan: plan, retained: running ?? corePlanUnsaved ?? saved) + 5)
      } onCancel: {
        Task { @MainActor in try? session.sendProviderMessage(cancellation) { _ in } }
      }
    } catch {
      try? session.sendProviderMessage(cancellation) { _ in }
      throw error
    }
    guard let data = responseData,
          let response = try JSONSerialization.jsonObject(with: data) as? [String: String] else {
      throw RunnerTunnelError.nodeSwitchRestoreFailed
    }
    try Task.checkCancellation()
    switch response["code"] {
    case "switched" where response["digest"] == digest: return
    case "unchanged" where refreshOnly && response["digest"] == digest: return
    case "quarantined":
      if let metrics = try? await runtimeMetrics(), CoreRestartBudget.bridgeLost(metrics) {
        throw RunnerTunnelError.bridgeLost
      }
      throw AutomationFailure.quarantine
    case "missing_credentials": throw AutomationFailure.missingCredentials
    case "invalid_configuration": throw AutomationFailure.invalidConfiguration
    case "resolution_failed": throw AutomationFailure.indeterminate
    case "restored", "rejected": throw RunnerTunnelError.nodeSwitchFailedRestored
    default: throw RunnerTunnelError.nodeSwitchRestoreFailed
    }
  }
  /// The plan a provider runs, when a new core can start behind its routes; Xray's own TUN cannot.
  static func liveRestartPlan(_ selected: NETunnelProviderManager) -> Data? {
    guard let plan = (selected.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data,
          let object = try? JSONSerialization.jsonObject(with: plan) as? [String: Any],
          object["backend"] as? String != "xrayTun" else { return nil }
    return plan
  }

  /// Starts a new core behind the routes a provider kept when its core stopped by itself: a live
  /// switch to the plan it runs, as recovery restarts a dead session. Returns whether a core runs.
  @MainActor
  func restartFailedCore(_ selected: NETunnelProviderManager) async throws -> Bool {
    guard let plan = Self.liveRestartPlan(selected) else { return false }
    do { try await switchProvider(plan: plan, selected: selected) }
    catch is CancellationError { throw CancellationError() }
    catch {
      // "restored" means the retained core, of the same plan, started again; the provider says which.
    }
    try Task.checkCancellation()
    return (try? await runtimeMetrics())?["state"] as? String == "connected"
  }

  /// As on iOS, the provider switches live only between plans with the same backend and runtime;
  /// a key the saved plan lacks is left to the provider to judge.
  static func canSwitchLive(from saved: Data?, to candidate: [String: Any]?) -> Bool {
    guard let saved, let previous = try? JSONSerialization.jsonObject(with: saved) as? [String: Any],
          let candidate else { return true }
    return ["backend", "settings", "socksPort", "mtu"].allSatisfy { key in
      previous[key].map { ($0 as AnyObject).isEqual(candidate[key]) } ?? true
    }
  }
  /// The provider refused the candidate in these switch failures and still runs the previous plan.
  static func keptPreviousPlan(_ error: Error) -> Bool {
    if case RunnerTunnelError.nodeSwitchFailedRestored = error { return true }
    if case RunnerTunnelError.protectedRestartForbidden = error { return true }
    guard let failure = error as? AutomationFailure else { return false }
    return [.missingCredentials, .invalidConfiguration, .indeterminate, .unsupportedPolicy].contains(failure)
  }
#if DEBUG
  func debugFault(_ arguments: [String: Any]) async throws -> [String: Any] {
    guard !automationConfiguration.enabled, commands.intent == .connected,
          let text = arguments["id"] as? String, let id = UUID(uuidString: text),
          (try? ProviderDebugFaults.read(id: id)) == nil,
          let actionText = arguments["action"] as? String,
          let action = ProviderDebugFaults.Action(rawValue: actionText), action != .startupFailure,
          let instance = arguments["instanceID"] as? String, UUID(uuidString: instance) != nil,
          let generation = arguments["generation"] as? UInt64, generation > 0 else {
      throw RunnerTunnelError.invalidSettings
    }
    let selected = try await loadManager()
    guard selected.connection.status == .connected,
          let session = selected.connection as? NETunnelProviderSession else {
      throw RunnerTunnelError.invalidState
    }
    let fault = ProviderDebugFaults.Request(id: id, action: action,
      expiresAt: ProcessInfo.processInfo.systemUptime + 30, instanceID: instance, generation: generation)
    let data = try JSONEncoder().encode(fault)
    if action == .candidateFailure || action == .restoreFailure {
      guard let nodeID = arguments["nodeId"] as? String else { throw RunnerTunnelError.invalidSettings }
      let store = try subscriptionStore()
      let revision = try store.routing.runtimeRevision(subscriptionID: store.subscriptionID(nodeID: nodeID))
      let plan = try makePlan(secretRef: store.outboundRef(nodeID: nodeID), routingRevision: revision)
      try await switchProvider(plan: plan, selected: selected, debugFault: data)
      throw RunnerTunnelError.invalidState // A successful switch did not exercise the requested failure.
    }
    let message = try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1, "operation": "debugCoreExit",
      "fault": try JSONSerialization.jsonObject(with: data),
    ])
    guard let response = try await sendProviderMessage(message, session: session),
          let value = try JSONSerialization.jsonObject(with: response) as? [String: String],
          value["code"] == "injected" else { throw RunnerTunnelError.invalidState }
    return ["code": "injected", "id": id.uuidString]
  }
#endif
  @MainActor
  func persistPlan(_ plan: Data) async throws {
    try Task.checkCancellation()
    invalidateManagerCache()
    let planDigest = Data(SHA256.hash(data: plan))
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared { selected = NETunnelProviderManager() }
    try Task.checkCancellation()
    let tunnelProtocol = NETunnelProviderProtocol()
    settingsStore.current.apply(to: tunnelProtocol)
    tunnelProtocol.providerBundleIdentifier = "com.elarni.mac.packet-tunnel"
    tunnelProtocol.serverAddress = "Elarni"
    tunnelProtocol.providerConfiguration = [
      "planPayload": plan,
      "planDigest": planDigest,
    ]
    var configurationChanged = true
    if let installed = selected.protocolConfiguration as? NETunnelProviderProtocol,
       installed.providerBundleIdentifier == tunnelProtocol.providerBundleIdentifier,
       installed.serverAddress == tunnelProtocol.serverAddress,
       (installed.providerConfiguration as NSDictionary?)?.isEqual(to: tunnelProtocol.providerConfiguration ?? [:]) == true,
       settingsStore.current.protectionSettings.matches(installed),
       installed.excludeLocalNetworks == tunnelProtocol.excludeLocalNetworks,
       selected.isEnabled && selected.localizedDescription == "Elarni" {
      configurationChanged = false
    }
    if configurationChanged {
      selected.protocolConfiguration = tunnelProtocol
      selected.localizedDescription = "Elarni"
      selected.isEnabled = true
    }
    try await setOnDemand(selected,
      enabled: commands.intent == .connected && settingsStore.current.onDemandEnabled && !automationConfiguration.enabled,
      retainingProtection: commands.intent == .connected && settingsStore.current.retainsProtection,
      configurationChanged: configurationChanged, untrustedWiFi: untrustedWiFiArmed)
    manager = selected
    rolledBackPlanDigests.remove(Self.planDigest(plan))
    if let obj = try? JSONSerialization.jsonObject(with: plan) as? [String: Any],
       (obj["schemaVersion"] as? NSNumber)?.intValue == 2 {
      runningPolicyPlanData = plan
    } else {
      runningPolicyPlanData = nil
    }
  }
  @MainActor
  func disconnectAndWait(since stopRequestedAt: Date = Date()) async throws {
    try await disconnectAndWait(try await loadManager(), since: stopRequestedAt)
  }
  @MainActor
  func disconnectAndWait(_ selected: NETunnelProviderManager, since stopRequestedAt: Date = Date()) async throws {
#if DEBUG
    // Disabling On Demand can itself initiate the orderly provider stop.
    let stopStartedAt = Int64(stopRequestedAt.timeIntervalSince1970 * 1000)
#endif
    if selected.connection.status != .disconnected {
      selected.connection.stopVPNTunnel()
    }
    for _ in 0..<100 {
      try Task.checkCancellation()
      if selected.connection.status == .disconnected {
#if DEBUG
        let osDisconnectedAt = Int64((Date().timeIntervalSince1970 * 1000).rounded(.up))
        debugOSDisconnectedAtMs = osDisconnectedAt
        debugStopCompletedAtMs = osDisconnectedAt
        // OS status delivery can lag route release. Only a fresh, confirmed
        // provider cleanup may establish an earlier orderly-stop boundary.
        if let identity = debugStopIdentity, let receipt = debugReadStop(),
           let completedAt = receipt.confirmedTime(instance: identity.0, generation: identity.1,
             after: stopStartedAt, osDisconnected: osDisconnectedAt) {
          debugStopCompletedAtMs = completedAt
        }
#endif
        return
      }
      try await automationSleep(0.05)
    }
    throw RunnerTunnelError.disconnectTimedOut
  }
  /// Stops the provider for the caller to start again. The system restarts a tunnel stopped under a
  /// Connect rule at once, on the plan it has, so the rule goes first; connect() installs it again.
  @MainActor
  func stopForRestart(_ selected: NETunnelProviderManager) async throws {
    try await setOnDemand(selected, enabled: false)
    try await disconnectAndWait()
  }
  /// Whether stopping and starting the provider automatically is safe: under failure protection (Include all
  /// networks, the kill switch, or protectOnFailure in settings, or Include all networks on the installed profile)
  /// stopping the failed provider would drop its routes and leak traffic, so the failed tunnel stays blocking until
  /// the user explicitly disconnects or reconnects.
  @MainActor
  func allowsAutomaticProviderRestart(_ selected: NETunnelProviderManager) -> Bool {
    AppleProtectionPolicy.allowsAutomaticProviderRestart(
      includeAllNetworks: settingsStore.current.includeAllNetworks,
      protectOnFailure: settingsStore.current.protectOnFailure,
      installedIncludeAllNetworks: (selected.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks == true
    )
  }
  @MainActor
  func canAutoRestartBridge() -> Bool {
    bridgeRestarts.allows(now: bridgeRestartNow())
  }
  @MainActor
  func takeAutoBridgeRestart() -> Bool {
    let now = bridgeRestartNow()
    guard bridgeRestarts.take(now: now) else { return false }
    bridgeRestarts.save(to: automationDefaults, now: now)
    return true
  }
  @MainActor
  func resetBridgeRestarts() {
    bridgeRestarts = CoreRestartBudget()
    automationDefaults.removeObject(forKey: CoreRestartBudget.bridgeRestartsKey)
  }
  /// Stops and starts the provider again (with `plan`, if given, else its saved plan) so a new
  /// generation creates a fresh packet bridge.
  @MainActor
  func fullRestartProvider(_ selected: NETunnelProviderManager, plan: Data? = nil) async throws {
    try settingsStore.current.validateRoutePolicy()
    try settingsStore.current.validate()
    providerRestartDepth += 1
    defer { providerRestartDepth -= 1 }
    try await stopForRestart(selected)
    if let plan { try await persistPlan(plan) }
    // Every caller decided on this restart; the provider is stopped and its Connect rule removed.
    try await connect(automatic: false)
    try await waitForConnected()
  }
  @MainActor
  func waitForConnected() async throws {
    let selected = try await loadManager()
    // A provider's reserve group connects once its core has a verdict: as long as the provider gives its start.
    let plan = (selected.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    for attempt in 0..<Int(AutomationPolicy.startSeconds(plan: plan) / 0.05) {
      try Task.checkCancellation()
      if selected.connection.status == .connected { return }
      if attempt > 10 && [.disconnected, .invalid].contains(selected.connection.status) {
        throw RunnerTunnelError.invalidState
      }
      try await automationSleep(0.05)
    }
    throw RunnerTunnelError.invalidState
  }
  @MainActor
  func loadAllOwnedManagers() async throws -> [NETunnelProviderManager] {
    try Task.checkCancellation()
    let managers = try await loadPreferences()
    try Task.checkCancellation()
    return managers.filter {
      ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier ==
        "com.elarni.mac.packet-tunnel"
    }
  }
  @MainActor
  func loadManager() async throws -> NETunnelProviderManager {
    try Task.checkCancellation()
    if let cached = manager {
      if cached.connection.status != .invalid { return cached }
      manager = nil
    }
    if managerMissing { throw RunnerTunnelError.notPrepared }
    let generation = currentManagerCacheGeneration()
    let matching = try await loadAllOwnedManagers()
    guard matching.count <= 1 else { throw RunnerTunnelError.invalidState }
    guard let selected = matching.first else {
      if currentManagerCacheGeneration() == generation { managerMissing = true }
      throw RunnerTunnelError.notPrepared
    }
    manager = selected
    invalidateManagerCache()
    return selected
  }
  private func save(_ manager: NETunnelProviderManager) async throws {
    try Task.checkCancellation()
    invalidateManagerCache()
    try await withCheckedThrowingContinuation {
      (continuation: CheckedContinuation<Void, Error>) in
      manager.saveToPreferences { error in
        if let error { continuation.resume(throwing: error) }
        else { continuation.resume(returning: ()) }
      }
    }
  }
  private func reload(_ manager: NETunnelProviderManager) async throws {
    try Task.checkCancellation()
    try await withCheckedThrowingContinuation {
      (continuation: CheckedContinuation<Void, Error>) in
      manager.loadFromPreferences { error in
        if let error { continuation.resume(throwing: error) }
        else { continuation.resume(returning: ()) }
      }
    }
  }
  func sendProviderMessage(
    _ message: Data,
    session: NETunnelProviderSession,
    timeout: Double = 15
  ) async throws -> Data? {
    let reply = ProviderMessageReply()
    let deadline = Task {
      do { try await automationSleep(timeout) }
      catch { return }
      reply.finish(.failure(AutomationFailure.deadline))
    }
    defer { deadline.cancel() }
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        reply.install(continuation)
        do {
          try Task.checkCancellation()
          try session.sendProviderMessage(message) { response in
            reply.finish(.success(response))
          }
        } catch {
          reply.finish(.failure(error))
        }
      }
    } onCancel: {
      reply.finish(.failure(CancellationError()))
    }
  }
  /// The plan, or nil when nothing runs and only a per-app target's server is gone or chained:
  /// Connect reports that, and the saved plan keeps what it had until then.
  func planUnlessTargetMissing(secretRef: String, routingRevision: RuntimeRoutingRevision?, active: Bool,
                               automation: AutomationConfiguration? = nil) throws -> Data? {
    do { return try makePlan(secretRef: secretRef, routingRevision: routingRevision, automation: automation) }
    catch RunnerTunnelError.perAppTargetMissing where !active { return nil }
    catch RunnerTunnelError.perAppTargetChained where !active { return nil }
  }
  /// The servers the tunnel's core moves to by itself when `nodeID`'s fails, without the restart a
  /// change of server is otherwise (the plan's "failover"): the other servers recovery may use, in the
  /// user's order, each with the rules it runs under ("members": its subscription's routing profile and
  /// its IP preference), and the pages recovery checks by. The core holds a server under other rules as a
  /// tunnel of its own and changes rules with the server; which of them it can hold the compiler says
  /// (native/elarni-domain/src/rule_sets.rs), and one it leaves out is not moved to. None for a pinned
  /// server, and none where the tunnel's settings admit no recovery (recoverySettingsHold). Routing rules
  /// do not matter here as they do to the app's own checks: the core's probes go through the server they
  /// check. A provider's reserve group (`reserve`) is the core's alone, with nothing the app checks or moves
  /// by, so the kill switch level and the tunnel's routes do not matter to it either: it needs only the
  /// backend whose core holds several servers.
  /// `edited`: for recovery as the user is changing it, whose order is taken as given.
  func coreFailover(nodeID: String, routingRevision: RuntimeRoutingRevision?, store: SubscriptionStore,
                    automation: AutomationConfiguration, edited: Bool, reserve: [String] = [],
                    settings overrideSettings: AppTunnelSettings? = nil) -> [String: Any]? {
    let effectiveSettings = overrideSettings ?? settingsStore.current
    guard automation.enabled, automation.policy != .fixed, automation.nodeIDs.contains(nodeID), !automation.targets.isEmpty,
          let subscription = try? store.subscriptionID(nodeID: nodeID),
          reserve.isEmpty ? recoverySettingsHold(for: effectiveSettings) : !effectiveSettings.xrayTunEnabled else { return nil }
    // A subscription's servers share its rules; a profile that cannot be read gives its servers no tunnel.
    var rules: [String: [String: Any]?] = [:]
    func ruled(_ source: String) -> [String: Any]? {
      if let known = rules[source] { return known }
      var member: [String: Any]? = ["sameGeofiles": store.routing.sameLists(subscriptionID: source, as: subscription)]
      do {
        if let revision = try store.routing.runtimeRevision(subscriptionID: source) {
          member?["routingRevision"] = revision.name
          member?["routingDigest"] = revision.digest
          member?["assetRevision"] = revision.assetRevision
        }
      } catch { member = nil }
      rules[source] = member
      return member
    }
    let inherited = effectiveSettings.profilePreferredIP
    var members: [String: [String: Any]] = [:]
    let eligible = store.backups(for: nodeID, among: automation.nodeIDs).filter { server in
      guard var member = ruled(server.subscriptionID) else { return false }
      member["preferredIP"] = server.ipPreference ?? inherited
      members[server.ref] = member
      return true
    }.map(\.ref)
    // With more than a core takes, the servers of the saved plan stay when it is this tunnel's
    // (AutomationPolicy.standIns); the plan is read once the VPN profile was. Not for the user's own
    // change of recovery: the server put first is one the core moves to.
    var kept: Set<String> = []
    if !edited, eligible.count > AutomationPolicy.coreServerLimit,
       let saved = (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data,
       let plan = try? JSONSerialization.jsonObject(with: saved) as? [String: Any], let own = plan["secretRef"] as? String {
      let named = Set(((plan["failover"] as? [String: Any])?["servers"] as? [String] ?? []) + [own])
      if let reference = try? store.outboundRef(nodeID: nodeID), named.contains(reference) { kept = named }
    }
    let servers = AutomationPolicy.standIns(eligible, kept: kept, limit: AutomationPolicy.coreServerLimit)
    guard !servers.isEmpty else { return nil }
    var failover: [String: Any] = ["servers": servers, "targets": automation.targets.map(\.url), "members": servers.map { members[$0] ?? [:] }]
    // A provider's reserve group names its metered servers, only while the core holds the whole group.
    let group = automation.nodeIDs.filter { $0 != nodeID }.compactMap { try? store.outboundRef(nodeID: $0) }
    if !reserve.isEmpty, group.count == automation.nodeIDs.count - 1, Set(group).isSubset(of: servers) {
      failover["reserve"] = reserve.compactMap { try? store.outboundRef(nodeID: $0) }
    }
    return failover
  }

  /// `automation`: recovery's configuration the plan is for, when it is not the current one yet.
  func makePlan(
    secretRef: String,
    routingRevision: RuntimeRoutingRevision? = nil,
    automation: AutomationConfiguration? = nil,
    settings overrideSettings: AppTunnelSettings? = nil
  ) throws -> Data {
    let store = try subscriptionStore()
    let nodeID = try store.nodeID(secretRef: secretRef)
    let source = try store.subscriptionID(nodeID: nodeID)
    let baseSettings = overrideSettings ?? settingsStore.current
    let settings = baseSettings.applyingIPPreference(try store.ipPreference(nodeID: nodeID))
    let format = try store.outboundFormat(secretRef: secretRef)
    // A provider's reserve group runs the core's selector on its automatic entry while the user's recovery is off.
    let core = AutomationConfiguration.core(automation ?? automationConfiguration,
                                            group: store.providerGroup(nodeID: nodeID))
    let failover = format == "xrayProfile" ? coreFailover(nodeID: nodeID, routingRevision: routingRevision, store: store,
      automation: core.configuration,
      edited: automation.map { $0.nodeIDs != automationConfiguration.nodeIDs } ?? false, reserve: core.reserve,
      settings: baseSettings) : nil
    let primaryPolicy = store.routing.assignedProfilePolicy(subscriptionID: source)
    let failoverServers = failover?["servers"] as? [String] ?? []
    let failoverHasPolicy = failoverServers.contains { backupRef in
      guard let bid = try? store.nodeID(secretRef: backupRef),
            let bsub = try? store.subscriptionID(nodeID: bid) else { return false }
      return store.routing.assignedProfilePolicy(subscriptionID: bsub) != nil
    }
    if primaryPolicy != nil || failoverHasPolicy {
      return try makePolicyPlanV2(
        nodeID: nodeID, sourceSubscriptionID: source, secretRef: secretRef, format: format,
        routingRevision: routingRevision, failover: failover, baseSettings: baseSettings,
        settings: settings, store: store
      )
    }
    let routesIPv6 = settings.routesIPv6
    var plan: [String: Any] = [
      "schemaVersion": 1,
      "secretRef": secretRef,
      "socksPort": baseSettings.socksPort,
      "mtu": 1_500,
      "dnsServers": routesIPv6 ? ["198.18.0.1", "2001:2::1"] : ["198.18.0.1"],
      "controlledRoutes": [],
      "staticHosts": [:],
      "settings": try connectionPlanSettings(settings, store: store),
    ]
    plan["outboundFormat"] = format
    if format == "xrayOutbound" { plan["fallbackAction"] = "proxy" }
    if let routingRevision {
      plan["routingRevision"] = routingRevision.name
      plan["routingDigest"] = routingRevision.digest
      if let assetRevision = routingRevision.assetRevision {
        plan["assetRevision"] = assetRevision
      }
    }
    if baseSettings.xrayTunEnabled {
      plan["backend"] = "xrayTun"
    }
    if let failover {
      plan["failover"] = failover
    }
    let data = try JSONSerialization.data(withJSONObject: plan, options: [.sortedKeys])
    guard data.count <= AppTunnelSettings.maxPlanPayloadBytes else {
      throw RunnerTunnelError.invalidSettings
    }
    return data
  }

  struct PolicyV2CompileInputs {
    let primaryV2Name: String
    let primaryV2Digest: String
    let primaryV2Data: Data
    let primaryV2Object: [String: Any]
    let planServers: [[String: Any]]
    let runtimeServers: [[String: Any]]
    let planGroups: [[String: Any]]
    let runtimeGroups: [[String: Any]]
    let updatedFailover: [String: Any]?
    let failoverCandidates: [[String: Any]]
    let inputBytes: Int
    let revisionMapping: PolicyRevisionMapping
  }

  /// Builds v2 policy routing inputs (`routesV2`, `policyRouting` servers/groups, failover candidates,
  /// and immutable `PolicyRevisionMapping`) for both `makePolicyPlanV2` and v2 `directSourcesRequest`.
  func buildPolicyV2CompileInputs(
    nodeID: String,
    sourceSubscriptionID: String,
    secretRef: String,
    failover: [String: Any]?,
    store: SubscriptionStore,
    writeRevisionFiles: Bool
  ) throws -> PolicyV2CompileInputs {
    let maxBytes = 8 * 1024 * 1024
    let revisionsDir: URL? = writeRevisionFiles ? store.routing.revisionsDirectory : nil
    let primaryOutbound = try store.outbound(nodeID: nodeID)
    let primaryBytes = try JSONSerialization.data(withJSONObject: primaryOutbound, options: [.sortedKeys]).count
    let groupsByID = Dictionary(uniqueKeysWithValues: store.routing.policyGroupsSnapshot().map { ($0.id, $0) })
    let routingSnap = store.routing.snapshot()
    let assignments = routingSnap["assignments"] as? [String: String] ?? [:]
    let enabledIDs = Set((routingSnap["profiles"] as? [[String: Any]] ?? [])
      .filter { $0["enabled"] as? Bool == true }.compactMap { $0["id"] as? String })

    var serverSlotByRef: [PolicyServerRef: UInt32] = [:]
    var planServers: [[String: Any]] = []
    var runtimeServers: [[String: Any]] = []
    var serverMappings: [Int: PolicyRevisionMapping.ServerMapping] = [:]
    var groupSlotByID: [String: UInt32] = [:]
    var planGroups: [[String: Any]] = []
    var runtimeGroups: [[String: Any]] = []
    var groupMappings: [Int: PolicyRevisionMapping.GroupMapping] = [:]
    var chargedSecrets: Set<String> = [secretRef]
    var inputBytes = primaryBytes

    func registerServer(_ sRef: PolicyServerRef) throws -> UInt32 {
      if let slot = serverSlotByRef[sRef] { return slot }
      guard (try? store.subscriptionID(nodeID: sRef.nodeId)) == sRef.subscriptionId else {
        throw RunnerTunnelError.invalidSettings
      }
      let keyRef = try store.outboundRef(nodeID: sRef.nodeId)
      let outbound = try store.outbound(nodeID: sRef.nodeId)
      let first = (outbound["outbounds"] as? [[String: Any]])?.first ?? outbound
      let chainedProxy = ((first["proxySettings"] as? [String: Any])?["tag"] as? String)?.isEmpty == false
      guard !SubscriptionStore.outboundDialsThrough(outbound), !chainedProxy else {
        throw RunnerTunnelError.invalidSettings
      }
      let canonical = try JSONSerialization.data(withJSONObject: outbound, options: [.sortedKeys])
      let digest = SHA256.hash(data: canonical).map { String(format: "%02x", $0) }.joined()
      let ownPref = try store.ipPreference(nodeID: sRef.nodeId)
      let slot = UInt32(planServers.count)
      serverSlotByRef[sRef] = slot
      if chargedSecrets.insert(keyRef).inserted { inputBytes += canonical.count }
      var planItem: [String: Any] = ["slot": slot, "secretRef": keyRef, "configDigest": digest]
      let rtItem: [String: Any] = ["slot": slot, "server": outbound, "preferredIp": ownPref ?? "automatic"]
      if let ownPref {
        planItem["preferredIP"] = ownPref
      }
      planServers.append(planItem)
      runtimeServers.append(rtItem)
      let label = store.nodeDisplayName(subscriptionID: sRef.subscriptionId, nodeID: sRef.nodeId) ?? sRef.nodeId
      serverMappings[Int(slot)] = PolicyRevisionMapping.ServerMapping(
        slot: Int(slot),
        subscriptionID: sRef.subscriptionId,
        nodeID: sRef.nodeId,
        label: label
      )
      return slot
    }

    func registerGroup(_ gid: String) throws -> UInt32 {
      if let slot = groupSlotByID[gid] { return slot }
      guard let group = groupsByID[gid], !group.members.isEmpty else { throw RunnerTunnelError.invalidSettings }
      var members: [UInt32] = [], seen = Set<UInt32>()
      var memberMappings: [Int: PolicyRevisionMapping.MemberMapping] = [:]
      for (mIdx, member) in group.members.enumerated() {
        let sSlot = try registerServer(member.server)
        guard seen.insert(sSlot).inserted else { throw RunnerTunnelError.invalidSettings }
        members.append(sSlot)
        let label = store.nodeDisplayName(subscriptionID: member.server.subscriptionId, nodeID: member.server.nodeId)
          ?? member.server.nodeId
        memberMappings[mIdx] = PolicyRevisionMapping.MemberMapping(
          slot: mIdx,
          memberID: member.id,
          subscriptionID: member.server.subscriptionId,
          nodeID: member.server.nodeId,
          serverLabel: label
        )
      }
      var selected: UInt32?
      if group.strategy == .select, let sid = group.selectedMemberId {
        guard let pos = group.members.firstIndex(where: { $0.id == sid }) else { throw RunnerTunnelError.invalidSettings }
        selected = UInt32(pos)
      }
      let slot = UInt32(planGroups.count)
      groupSlotByID[gid] = slot
      var item: [String: Any] = ["slot": slot, "strategy": group.strategy.rawValue, "members": members]
      if let selected { item["selected"] = selected }
      planGroups.append(item)
      runtimeGroups.append(item)
      groupMappings[Int(slot)] = PolicyRevisionMapping.GroupMapping(
        slot: Int(slot),
        groupID: group.id,
        name: group.name,
        strategy: group.strategy.rawValue,
        membersBySlot: memberMappings
      )
      return slot
    }

    func encodeTarget(_ target: PolicyTarget) throws -> [String: Any] {
      switch target {
      case .block: return ["kind": "block"]
      case .direct: return ["kind": "direct"]
      case .proxy: return ["kind": "proxy"]
      case .server(let sRef): return ["kind": "server", "slot": try registerServer(sRef)]
      case .group(let gid): return ["kind": "group", "slot": try registerGroup(gid)]
      case .unavailable(let reason): return ["kind": "unavailable", "reason": reason.rawValue]
      }
    }

    func materializeV2(subID: String) throws -> (name: String, digest: String, data: Data, object: [String: Any]) {
      let legacy = try store.routing.previewRoutes(subscriptionID: subID)
      var rules: [[String: Any]] = []
      var fallback = (legacy?["fallbackAction"] as? String) ?? "proxy"
      var strategy = (legacy?["domainStrategy"] as? String) ?? "IPIfNonMatch"
      if let policy = store.routing.assignedProfilePolicy(subscriptionID: subID),
         let pid = assignments[subID], enabledIDs.contains(pid) {
        let working = (try? JSONSerialization.jsonObject(with: Data(try store.routing.profileWorkingJSON(id: pid).utf8)) as? [String: Any]) ?? [:]
        let managed = try store.routing.managedListStates(profileID: pid)
        let builtinReply = try RoutingDomainDecoder.request("mergeManagedRouting", payload: ["profile": working, "lists": [String: [String]]()])
        let builtinModel = builtinReply["routeModel"] as? [String: Any] ?? legacy
        var byAction: [String: ([String], [String])] = [:]
        for row in builtinModel?["rules"] as? [[String: Any]] ?? [] {
          if let action = row["action"] as? String {
            byAction[action] = (row["domains"] as? [String] ?? [], row["ips"] as? [String] ?? [])
          }
        }
        fallback = (legacy?["fallbackAction"] as? String) ?? ((working["GlobalProxy"] as? String) == "false" ? "direct" : "proxy")
        strategy = (legacy?["domainStrategy"] as? String) ?? (working["DomainStrategy"] as? String) ?? "IPIfNonMatch"
        for (idx, rule) in policy.rules.enumerated() {
          switch rule {
          case .builtin(let action):
            if let (d, i) = byAction[action], !d.isEmpty || !i.isEmpty {
              rules.append(["id": "builtin:\(action)", "target": ["kind": action], "domains": d, "ips": i,
                            "origin": ["kind": "builtin", "action": action, "index": idx]])
            }
          case .custom(let id, let d, let i, let target) where !d.isEmpty || !i.isEmpty:
            rules.append(["id": id, "target": try encodeTarget(target), "domains": d, "ips": i,
                          "origin": ["kind": "custom", "index": idx]])
          case .managed(let sid, let target):
            if let st = managed[sid], st["state"] as? String == "ready",
               let d = st["domains"] as? [String], !d.isEmpty {
              rules.append(["id": "managed:\(sid)", "target": try encodeTarget(target), "domains": d, "ips": [String](),
                            "origin": ["kind": "managed", "sourceId": sid, "index": idx]])
            }
          default: break
          }
        }
      } else {
        for (idx, row) in (legacy?["rules"] as? [[String: Any]] ?? []).enumerated() {
          guard let action = row["action"] as? String else { continue }
          let d = row["domains"] as? [String] ?? [], i = row["ips"] as? [String] ?? []
          guard !d.isEmpty || !i.isEmpty else { continue }
          rules.append(["id": "builtin:\(action)", "target": ["kind": action], "domains": d, "ips": i,
                        "origin": ["kind": "builtin", "action": action, "index": idx]])
        }
      }
      var model: [String: Any] = ["version": 2, "rules": rules, "fallbackAction": fallback, "domainStrategy": strategy]
      if let dns = legacy?["dnsServers"] as? [Any], !dns.isEmpty { model["dnsServers"] = dns }
      else if legacy == nil { model["dnsServers"] = ["1.1.1.1"] }
      if let hosts = legacy?["staticHosts"] as? [String: Any], !hosts.isEmpty { model["staticHosts"] = hosts }
      if legacy?["fakeDns"] as? Bool == true { model["fakeDns"] = true }
      if let dp = legacy?["dnsPolicy"], !(dp is NSNull) { model["dnsPolicy"] = dp }
      let data = try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys, .withoutEscapingSlashes])
      guard data.count <= maxBytes else { throw RoutingStoreError.routeModelTooLarge }
      let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
      let name = "route-model-\(digest).json"
      if let revisionsDir {
        let fileURL = revisionsDir.appendingPathComponent(name, isDirectory: false)
        if !FileManager.default.fileExists(atPath: fileURL.path) { try data.write(to: fileURL, options: [.atomic]) }
      }
      return (name, digest, data, model)
    }

    let primaryV2 = try materializeV2(subID: sourceSubscriptionID)
    let ruleMappings = PolicyRevisionMapping.groupRuleMappings(
      fromRouteModelV2Rules: primaryV2.object["rules"] as? [[String: Any]] ?? []
    )
    inputBytes += primaryV2.data.count
    var updatedFailover = failover
    var failoverCandidates: [[String: Any]] = []
    var v2BySub: [String: (name: String, digest: String, data: Data, object: [String: Any])] = [sourceSubscriptionID: primaryV2]
    if var fo = failover, let servers = fo["servers"] as? [String], var members = fo["members"] as? [[String: Any]] {
      for (idx, bRef) in servers.enumerated() where idx < members.count {
        guard let bNode = try? store.nodeID(secretRef: bRef),
              let bSub = try? store.subscriptionID(nodeID: bNode),
              let bOutbound = try? store.outbound(nodeID: bNode) else { continue }
        var cand: [String: Any] = ["server": bOutbound, "sameGeofiles": members[idx]["sameGeofiles"] as? Bool ?? false]
        if let pref = members[idx]["preferredIP"] as? String { cand["preferredIp"] = pref }
        if bSub == sourceSubscriptionID {
          members[idx]["routingRevision"] = primaryV2.name
          members[idx]["routingDigest"] = primaryV2.digest
          members[idx]["routingVersion"] = 2
          cand["sameRoutes"] = true
          cand["sameGeofiles"] = true
        } else if store.routing.assignedProfilePolicy(subscriptionID: bSub) != nil {
          let bv2 = try v2BySub[bSub] ?? materializeV2(subID: bSub)
          v2BySub[bSub] = bv2
          members[idx]["routingRevision"] = bv2.name
          members[idx]["routingDigest"] = bv2.digest
          members[idx]["routingVersion"] = 2
          cand["routesV2"] = bv2.object
        } else if let legacyBackup = try? store.routing.previewRoutes(subscriptionID: bSub) {
          cand["routes"] = legacyBackup
        } else {
          cand["routes"] = ["rules": [[String: Any]](), "dnsServers": ["1.1.1.1"], "staticHosts": [String: [String]](), "fallbackAction": "proxy"]
        }
        failoverCandidates.append(cand)
      }
      fo["members"] = members
      updatedFailover = fo
    }

    let mapping = PolicyRevisionMapping(
      policyRevision: store.coordinatedRevision,
      groupsBySlot: groupMappings,
      serversBySlot: serverMappings,
      rulesBySlot: ruleMappings
    )
    return PolicyV2CompileInputs(
      primaryV2Name: primaryV2.name,
      primaryV2Digest: primaryV2.digest,
      primaryV2Data: primaryV2.data,
      primaryV2Object: primaryV2.object,
      planServers: planServers,
      runtimeServers: runtimeServers,
      planGroups: planGroups,
      runtimeGroups: runtimeGroups,
      updatedFailover: updatedFailover,
      failoverCandidates: failoverCandidates,
      inputBytes: inputBytes,
      revisionMapping: mapping
    )
  }

  /// Builds a TunnelPlan v2 (`schemaVersion == 2`) with immutable digest-verified `RouteModelV2`
  /// files, Keychain-only `secretRef`s, per-server `ipPreference`, and desktop resource bounds.
  private func makePolicyPlanV2(
    nodeID: String,
    sourceSubscriptionID: String,
    secretRef: String,
    format: String,
    routingRevision: RuntimeRoutingRevision?,
    failover: [String: Any]?,
    baseSettings: AppTunnelSettings,
    settings: AppTunnelSettings,
    store: SubscriptionStore
  ) throws -> Data {
    let maxBytes = 8 * 1024 * 1024
    let primaryOutbound = try store.outbound(nodeID: nodeID)
    let built = try buildPolicyV2CompileInputs(
      nodeID: nodeID,
      sourceSubscriptionID: sourceSubscriptionID,
      secretRef: secretRef,
      failover: failover,
      store: store,
      writeRevisionFiles: true
    )
    let primaryV2 = (name: built.primaryV2Name, digest: built.primaryV2Digest, data: built.primaryV2Data, object: built.primaryV2Object)
    let planServers = built.planServers
    let runtimeServers = built.runtimeServers
    let planGroups = built.planGroups
    let runtimeGroups = built.runtimeGroups
    let updatedFailover = built.updatedFailover
    let inputBytes = built.inputBytes

    // Desktop topology and pre-allocation bounds matching Rust `policy_budget.rs` & Plan §2.2
    // (64 servers / 24 groups / 16 members / 256 additional physical endpoints / 1024 outbounds / 8 MiB).
    let uniqueExtra = Set(planServers.compactMap { $0["secretRef"] as? String }.filter { $0 != secretRef }).count
    guard uniqueExtra <= 64, planGroups.count <= 24,
          planGroups.allSatisfy({ ($0["members"] as? [UInt32] ?? []).count <= 16 }),
          inputBytes <= maxBytes else {
      throw RunnerTunnelError.invalidSettings
    }

    // Validate full v2 compilation via Rust before publishing the plan.
    var runtime = settings.compilerRuntime
    if settings.inboundAuthEnabled, let ref = settings.inboundCredentialRef {
      runtime["inboundAuth"] = try store.inboundCredentials(ref: ref)
    }
    if !baseSettings.xrayTunEnabled { runtime["udpSocketFlows"] = true }
    runtime["policyRouting"] = [
      "version": 1, "revision": store.coordinatedRevision, "budgetClass": "desktop",
      "servers": runtimeServers, "groups": runtimeGroups,
    ]
    let isProfile = format == "xrayProfile"
    var compilePayload: [String: Any] = [
      "policyVersion": 1,
      isProfile ? "profile" : "outbound": primaryOutbound,
      "routesV2": primaryV2.object,
      "socksPort": baseSettings.socksPort,
      "packetBackend": baseSettings.xrayTunEnabled ? "xrayTun" : "nativeTun2Proxy",
      "tunMtu": 1500,
      "runtime": runtime,
    ]
    if isProfile, let pref = settings.profilePreferredIP { compilePayload["preferredIp"] = pref }
    let compiledReply = try RoutingDomainDecoder.request(isProfile ? "compileProfile" : "compileOutbound", payload: compilePayload)
    guard let compiled = compiledReply["configUtf8"] as? String,
          let compiledObj = try JSONSerialization.jsonObject(with: Data(compiled.utf8)) as? [String: Any],
          let manifestObj = compiledReply["policyManifest"] as? [String: Any] else {
      throw RunnerTunnelError.invalidSettings
    }
    let outboundsCount = (compiledObj["outbounds"] as? [Any])?.count ?? 0
    guard compiled.utf8.count <= maxBytes, outboundsCount <= 1_024 else {
      throw RunnerTunnelError.invalidSettings
    }
    let epReply = try RoutingDomainDecoder.request("profileEndpoints", payload: [
      "configUtf8": compiled,
      "policyManifest": manifestObj,
    ])
    let additionalPhysical = (epReply["endpoints"] as? [[String: Any]] ?? []).filter { ep in
      ep["physical"] as? Bool == true && (
        ["policyFixed", "policyGroup"].contains(ep["ownerKind"] as? String ?? "")
          || (ep["outboundTag"] as? String ?? "").hasPrefix("elarni-policy-")
      )
    }.count
    guard additionalPhysical <= 256 else { throw RunnerTunnelError.invalidSettings }

    // Capture immutable slot-to-label revision mapping for historical readConnections and live control.
    policyRevisionHistory.record(built.revisionMapping)

    // Canonical catalogDigest matching `TunnelPolicyRouting.canonicalCatalogDigest(...)` in TunnelPlan.swift.
    let failoverServers = updatedFailover?["servers"] as? [String] ?? []
    let failoverMembers = updatedFailover?["members"] as? [[String: Any]] ?? []
    let failoverEntries: [[String: Any]] = failoverServers.enumerated().map { idx, ref in
      let member = idx < failoverMembers.count ? failoverMembers[idx] : nil
      return [
        "secretRef": ref,
        "routingDigest": member?["routingDigest"] as? String ?? "",
        "routingVersion": (member?["routingVersion"] as? NSNumber)?.intValue ?? 0,
        "preferredIP": member?["preferredIP"] as? String ?? "",
      ]
    }
    let serverEntries: [[String: Any]] = planServers.map { srv in
      [
        "slot": srv["slot"] as Any,
        "secretRef": srv["secretRef"] as? String ?? "",
        "preferredIP": srv["preferredIP"] as? String ?? "",
        "configDigest": srv["configDigest"] as? String ?? "",
        "dnsHosts": srv["dnsHosts"] as? [String: [String]] ?? [:],
      ]
    }
    let groupEntries: [[String: Any]] = planGroups.map { grp in
      [
        "slot": grp["slot"] as Any,
        "strategy": grp["strategy"] as? String ?? "",
        "members": grp["members"] as? [UInt32] ?? [],
        "selected": grp["selected"] ?? NSNull(),
      ]
    }
    let depPayload: [String: Any] = [
      "v": 1,
      "revision": store.coordinatedRevision,
      "primarySecretRef": secretRef,
      "primaryRoutingDigest": primaryV2.digest,
      "failover": failoverEntries,
      "servers": serverEntries,
      "groups": groupEntries,
    ]
    let catalogDigest = SHA256.hash(data: try JSONSerialization.data(
      withJSONObject: depPayload,
      options: [.sortedKeys, .withoutEscapingSlashes]
    )).map { String(format: "%02x", $0) }.joined()

    // Strip host-only manager settings so macOS v2 plans match `TunnelRuntimeSettings` cleanly.
    var planSettings = try connectionPlanSettings(settings, store: store)
    for hostOnly in ["disconnectOnSleep", "enforceRoutes", "includeAllNetworks", "onDemandEnabled", "socksPort"] {
      planSettings.removeValue(forKey: hostOnly)
    }

    var plan: [String: Any] = [
      "schemaVersion": 2,
      "secretRef": secretRef,
      "socksPort": baseSettings.socksPort,
      "mtu": 1_500,
      "dnsServers": settings.routesIPv6 ? ["198.18.0.1", "2001:2::1"] : ["198.18.0.1"],
      "controlledRoutes": [],
      "staticHosts": [:],
      "outboundFormat": format,
      "routingRevision": primaryV2.name,
      "routingDigest": primaryV2.digest,
      "settings": planSettings,
      "policy": [
        "version": 1,
        "revision": store.coordinatedRevision,
        "catalogDigest": catalogDigest,
        "servers": planServers,
        "groups": planGroups,
      ],
    ]
    if format == "xrayOutbound" { plan["fallbackAction"] = "proxy" }
    if let assetRevision = routingRevision?.assetRevision { plan["assetRevision"] = assetRevision }
    if baseSettings.xrayTunEnabled { plan["backend"] = "xrayTun" }
    if let updatedFailover { plan["failover"] = updatedFailover }
    let data = try JSONSerialization.data(withJSONObject: plan, options: [.sortedKeys])
    guard data.count <= AppTunnelSettings.maxPlanPayloadBytes else {
      throw RunnerTunnelError.invalidSettings
    }
    return data
  }
}

// App command ownership is separate from the provider's resource generation.
private final class ProviderMessageReply: @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<Data?, Error>?
  private var result: Result<Data?, Error>?

  func install(_ continuation: CheckedContinuation<Data?, Error>) {
    lock.lock()
    let result = self.result
    if result == nil { self.continuation = continuation }
    lock.unlock()
    if let result { continuation.resume(with: result) }
  }

  func finish(_ result: Result<Data?, Error>) {
    lock.lock()
    guard self.result == nil else { lock.unlock(); return }
    self.result = result
    let continuation = self.continuation
    self.continuation = nil
    lock.unlock()
    continuation?.resume(with: result)
  }
}
