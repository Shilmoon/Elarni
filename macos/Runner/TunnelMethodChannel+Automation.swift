import CryptoKit
import AppKit
import Darwin
import FlutterMacOS
import Foundation
import Network
import NetworkExtension
import ServiceManagement

// Automatic recovery, health checks and server selection.
extension TunnelMethodChannel {
  static let automationKey = "ElarniAutomationV1"
  private static let episodeKey = "ElarniRecoveryEpisodeV1"
  static let automationMutationMethods: Set<String> = [
    "selectNode", "refreshSubscription", "deleteSubscription", "deleteNode", "importClientProfiles", "selectProfileGroup", "setNodeIPPreference",
    "updateTunnelSettings", "updateInboundCredentials", "updateRoutingProfile",
    "assignRoutingProfile", "setRoutingProfileEnabled", "resetRoutingProfile", "deleteRoutingProfile",
    "refreshRoutingGeofiles", "importRouting", "configureAutomation", "updateNodeConfig", "turnTrojanMuxOff", "refreshManagedLists",
  ]

  @MainActor
  func automationSnapshot() -> [String: Any] {
    // Recovery may be set up where the tunnel's settings admit it (`policySupported`). The app's own
    // traffic checks need more: no routing rules to take them elsewhere (`checksSupported`).
    var checksSupported = true
    if let id = try? subscriptionStore().selectedNodeID(),
       let subscriptionID = try? subscriptionStore().subscriptionID(nodeID: id) {
      checksSupported = (try? requireProbePolicy(subscriptionID: subscriptionID)) != nil
    }
    var snapshot = automationSnapshotBase(policySupported: checksSupported || recoverySettingsHold)
    snapshot["checksSupported"] = checksSupported
    if let core = coreSnapshot() { snapshot["core"] = core }
    return snapshot
  }

  /// The core's own selector by server ID, as the desktop apps report it (DesktopAutomation.coreStatus).
  @MainActor
  private func coreSnapshot() -> [String: Any]? {
    guard let status = coreFailover, let store = try? subscriptionStore(),
          let active = (status["active"] as? String).flatMap({ try? store.nodeID(secretRef: $0) }) else { return nil }
    return ["activeNodeID": active, "switches": status["switches"] as? Int ?? 0,
      "instance": status["instance"] as? String ?? "",
      "exhausted": status["exhausted"] as? Bool == true,
      "members": (status["members"] as? [[String: Any]] ?? []).compactMap { member -> [String: Any]? in
        guard let node = (member["server"] as? String).flatMap({ try? store.nodeID(secretRef: $0) }) else { return nil }
        var entry: [String: Any] = ["nodeID": node, "state": member["state"] as? String ?? ""]
        if let reason = member["reason"] as? String { entry["reason"] = reason }
        return entry
      }]
  }

  /// The Trojan server with Mux on that the connection uses. A tunnel kept from before a change of its server names a
  /// secret that no server has any more, so what the app stores now is not blamed for it.
  @MainActor
  func trojanMux() -> TrojanMuxServer? {
    guard !policyRepairStatus.usingPreviousConfig, let store = subscriptions,
          let saved = (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data,
          let plan = try? JSONSerialization.jsonObject(with: saved) as? [String: Any],
          let running = coreFailover?["active"] as? String ?? plan["secretRef"] as? String,
          let node = try? store.nodeID(secretRef: running) else { return nil }
    return store.trojanMux(nodeID: node)
  }

  @MainActor
  private func automationSnapshotBase(policySupported: Bool) -> [String: Any] {
    return ["schemaVersion": 1, "enabled": automationConfiguration.enabled,
     "policy": automationConfiguration.policy.rawValue, "status": automationStatus,
     "policySupported": policySupported,
     "healthNodeID": verifiedHealth?.epoch == automation.epoch ? verifiedHealth!.node as Any : NSNull(),
     "healthAgeSeconds": verifiedHealth?.epoch == automation.epoch ? max(0, automationNow() - verifiedHealth!.at) as Any : NSNull(),
     "configuration": ["schemaVersion": 1, "enabled": automationConfiguration.enabled,
       "policy": automationConfiguration.policy.rawValue,
       "subscriptionID": automationConfiguration.subscriptionID, "nodeIDs": automationConfiguration.nodeIDs,
       "russianEntryNodeIDs": automationConfiguration.russianEntryNodeIDs ?? [],
       "targets": automationConfiguration.targets.map {
         ["id": $0.id, "url": $0.url, "expectedStatus": $0.expectedStatus, "expectedBody": $0.expectedBody] as [String: Any]
       }],
     "attempts": automation.episode.attempts, "exhausted": automation.episode.exhausted,
     "pendingRetry": automation.retryAt != nil, "pathAvailable": automation.online,
     "sleeping": automation.sleeping, "targetIDs": automationConfiguration.targets.map(\.id),
     "physicalPaths": physicalPaths.sorted { $0.key < $1.key }.map {
       ["monitor": $0.key, "available": $0.value.available, "status": $0.value.status,
        "unsatisfiedReason": $0.value.unsatisfiedReason] as [String: Any]
     },
     "candidateFailures": automationCandidateFailures, "whitelistMode": automation.whitelist,
     "diagnostics": healthDiagnostics.suffix(2).map(\.channelMap)]
  }

  @MainActor
  func saveEpisode() {
    if !automationUnreadable, let data = try? JSONEncoder().encode(automation.episode) {
      automationDefaults.set(data, forKey: Self.episodeKey)
    }
  }

  @MainActor
  func configureAutomation(_ arguments: [String: Any]) async throws -> [String: Any] {
    try Task.checkCancellation()
    guard !automationUnreadable else { throw AutomationFailure.invalidConfiguration }
    let data = try JSONSerialization.data(withJSONObject: arguments)
    let configuration = try JSONDecoder().decode(AutomationConfiguration.self, from: data)
    try configuration.validate()
    if configuration.enabled {
      let store = try subscriptionStore()
      // Allowed servers may come from any subscription. Under routing rules the app checks and moves to
      // none of them (requireProbePolicy, where it would); the tunnel's core still moves between those
      // that share the rules (coreFailover), so only the tunnel's own settings decide here.
      _ = try configuration.nodeIDs.map(store.subscriptionID(nodeID:))
      guard let current = store.selectedNodeID(), configuration.nodeIDs.contains(current) else {
        throw AutomationFailure.invalidConfiguration
      }
      if configuration.policy != .fixed, !recoverySettingsHold { throw AutomationFailure.unsupportedPolicy }
    }
    // The tunnel's plan first: recovery that is off, or that may use other servers, must not leave the core
    // the ones it had. A tunnel that does not take the plan keeps recovery as it was.
    try await reconcileCorePlan(for: configuration)
    if configuration != automationConfiguration {
      invalidateAutomation(configuration: true)
      automationConfiguration = configuration
      automationPaused = false
      automationDefaults.set(try JSONEncoder().encode(configuration), forKey: Self.automationKey)
      automation.rearm(now: self.automationNow())
      saveEpisode()
    }
    automationStatus = configuration.enabled ? "waitingForPath" : "disabled"
    do {
      let selected = try await loadManager()
      try await setOnDemand(selected,
        enabled: commands.intent == .connected && settingsStore.current.onDemandEnabled && !configuration.enabled,
        retainingProtection: commands.intent == .connected && settingsStore.current.retainsProtection,
        untrustedWiFi: untrustedWiFiArmed)
      automationPaused = false
    } catch RunnerTunnelError.notPrepared {
      // Recovery may be configured before the first connection. With no saved
      // VPN profile there is no OS On Demand rule to suspend.
      automationPaused = false
    } catch is CancellationError {
      throw CancellationError()
    } catch {
      automationPaused = true
      automationStatus = "onDemandSuspensionFailed"
      throw RunnerTunnelError.onDemandSuspensionFailed
    }
    return automationSnapshot()
  }

  /// The servers a tunnel's core moves between by itself are in its plan ("failover"), and what recovery
  /// may use decides them. When they change (recovery's configuration, a server deleted or shown
  /// again) the tunnel takes its new plan before the change is reported done: a connected one by a live
  /// switch, as a change of server is, and the saved plan of one that does not run is replaced, which a
  /// start by the system reads. `configuration`: recovery's, when it is not the current one yet. An
  /// error leaves the plan that was, and is the caller's to report.
  @MainActor
  func reconcileCorePlan(for configuration: AutomationConfiguration? = nil, automatic: Bool = false,
                         requirePerAppTargetSync: Bool = false) async throws {
    do { try await takeCorePlan(for: configuration, automatic: automatic, requirePerAppTargetSync: requirePerAppTargetSync) }
    catch {
      // What the catalog or recovery says and what the tunnel has may differ now: a recovery round takes
      // the plan up again (runAutomationCycle), as the next call here does.
      corePlanStale = true
      throw error
    }
    corePlanStale = false
  }

  /// A change of the servers that is saved already (one deleted, or shown again) is not undone by a tunnel
  /// that does not take its plan now: the change stands, and the plan is offered again by the recovery
  /// rounds until the tunnel has it.
  @MainActor
  func reconcileCorePlanLater() async {
    do { try await reconcileCorePlan() }
    catch { if automationWork == nil { scheduleAutomation() } }
  }

  @MainActor
  private func takeCorePlan(for configuration: AutomationConfiguration?, automatic: Bool,
                            requirePerAppTargetSync: Bool = false) async throws {
    func failover(_ plan: [String: Any]?) -> NSDictionary? { plan?["failover"] as? NSDictionary }
    func perAppTargets(_ plan: [String: Any]?) -> NSDictionary? {
      (plan?["settings"] as? [String: Any])?["perAppTargets"] as? NSDictionary
    }
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared { return }
    let status = selected.connection.status, runningTunnel = ![.disconnected, .invalid].contains(status)
    let store = try subscriptionStore()
    // A saved plan of another server than the selected one is a change of server's to replace.
    guard let saved = (selected.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data,
          let running = try? JSONSerialization.jsonObject(with: saved) as? [String: Any],
          let node = store.selectedNodeID(), let reference = try? store.outboundRef(nodeID: node),
          running["secretRef"] as? String == reference else {
      if requirePerAppTargetSync && runningTunnel { throw RunnerTunnelError.invalidState }; return
    }
    let active = commands.intent == .connected && [.connected, .reasserting].contains(status)
    if active && policyRepairStatus.usingPreviousConfig && !requirePerAppTargetSync {
      // Never replace a protected running tunnel configuration during background reconciliation
      // while policy repair divergence remains active.
      return
    }
    if requirePerAppTargetSync && runningTunnel && !active {
      throw [.connected, .reasserting].contains(status) ? RunnerTunnelError.connectionIntentRequired : RunnerTunnelError.busy
    }
    let revision = try store.routing.runtimeRevision(subscriptionID: store.subscriptionID(nodeID: node))
    guard let plan = try planUnlessTargetMissing(secretRef: reference, routingRevision: revision, active: active,
                                                automation: configuration),
          let next = try JSONSerialization.jsonObject(with: plan) as? [String: Any] else {
      if requirePerAppTargetSync && runningTunnel { throw RunnerTunnelError.invalidState }; return
    }
    // A plan the provider took and the system did not save (below) is the one that runs.
    let runs = corePlanUnsaved.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? running
    guard failover(next) != failover(runs) || failover(next) != failover(running)
       || perAppTargets(next) != perAppTargets(runs) || perAppTargets(next) != perAppTargets(running) else { return }
    // A tunnel on its way up or down has read the saved plan, or is about to.
    guard active || [.disconnected, .invalid].contains(status) else { throw RunnerTunnelError.busy }
    guard active else {
      try await persistPlan(plan)
      corePlanUnsaved = nil
      return
    }
    // In a task of its own, which a cancelled command does not cut short, and with no stop between the two
    // steps: a provider that took the plan must not be left with it while the system keeps the old one and
    // the caller, told of a failure, keeps recovery as it was. When the system does not save the plan the
    // provider goes back to the saved one.
    try await Task { @MainActor in
      try await self.switchProvider(plan: plan, selected: selected, automatic: automatic)
      do { try await self.persistPlan(plan) }
      catch {
        do {
          try await self.switchProvider(plan: saved, selected: selected, automatic: automatic, rollback: true, running: plan)
          self.corePlanUnsaved = nil
        } catch { self.corePlanUnsaved = plan }
        throw error
      }
      self.corePlanUnsaved = nil
    }.value
  }

  /// A read of the provider that shows the core on another server than the selected one makes the next
  /// recovery round due now, which follows it (followCore); once for each such move. A round that runs
  /// may have begun before the move: the first read after it asks.
  @MainActor
  func coreRead(selected node: String, session: String, store: SubscriptionStore) {
    guard let active = coreFailover?["active"] as? String, active != (try? store.outboundRef(nodeID: node)) else {
      coreMoveSeen = nil
      return
    }
    let move = "\(session) \(active)"
    guard coreMoveSeen != move, automationWork == nil else { return }
    coreMoveSeen = move
    // Due in the policy, not only in this call's timer: the channel call this read is part of asks for the
    // next round as it ends, at the policy's time, and that replaced a round asked for here.
    automation.coreMoved(now: automationNow())
    scheduleAutomation()
  }

  /// The selection follows the core: the server it moved new connections to becomes the selected one,
  /// as after a failover by restart, so that the next start begins from a server that works. Nothing
  /// restarts: the provider takes that server's plan for the core it runs (its "adopt"). True when the
  /// selection changed; a provider that refuses keeps the selection and the plan as they were.
  @MainActor
  func followCore() async throws -> Bool {
    guard automationConfiguration.enabled, automationConfiguration.policy != .fixed, commands.intent == .connected,
          let store = try? subscriptionStore(), let current = store.selectedNodeID(),
          let selected = try? await loadManager(), selected.connection.status == .connected,
          let session = selected.connection as? NETunnelProviderSession else { return false }
    let state = try await runtimeMetrics()
    guard state["state"] as? String == "connected",
          let active = (state["failover"] as? [String: Any])?["active"] as? String,
          active != (try? store.outboundRef(nodeID: current)),
          let node = try? store.nodeID(secretRef: active), automationConfiguration.nodeIDs.contains(node) else { return false }
    let candidate = try automationContext(nodeID: node)
    let digest = Data(SHA256.hash(data: candidate.plan)).base64EncodedString()
    let request = try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "operation": "adopt",
      "envelope": ["payload": candidate.plan.base64EncodedString(), "digest": digest]])
    let saved = (selected.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    try store.beginSelectionPublication()
    // In a task of its own, which a cancelled round does not cut short: a provider that took the plan
    // must not be left with a selection and a saved plan that did not follow. Each step has its limit.
    let settled: Result<Bool, Error> = await Task { @MainActor in
      // Whether the provider runs the candidate's plan (true) or the one it had (false); nil while unknown.
      var adopted: Bool?
      var failure: Error = RunnerTunnelError.invalidState
      do {
        let reply = try await self.sendProviderMessage(request, session: session)
        let response = try reply.flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: String] }
        if let code = response?["code"] {
          if code != "adopted" { adopted = false } else if response?["digest"] == digest { adopted = true }
        }
      } catch { failure = error }
      // No answer is no refusal: the plan the provider runs tells.
      if adopted == nil, let runs = (try? await self.runtimeMetrics())?["configurationDigest"] as? String {
        if runs == digest { adopted = true }
        else if runs == saved.map({ Data(SHA256.hash(data: $0)).base64EncodedString() })
             || runs == self.runningPolicyPlanData.map(Self.planDigest) { adopted = false }
      }
      do {
        switch adopted {
        case true?:
          try await self.persistPlan(candidate.plan)
          try store.finishSelectionPublication(nodeID: node)
          return .success(true)
        case false?:
          // The core runs on under the plan it has, which is the saved one: nothing is left to reconcile.
          try store.rollbackPublication(recoveringAfterInterruption: true)
          try store.finishRuntimeReconciliation()
          return .success(false)
        case nil:
          throw failure
        }
      } catch {
        // Which plan runs, or is saved, is not known: the next command reconciles.
        try? store.rollbackPublication(recoveringAfterInterruption: true)
        return .failure(error)
      }
    }.value
    try Task.checkCancellation()
    guard try settled.get() else { return false }
    // The retries that waited were the old server's (AutomationPolicy.followed).
    _ = automation.followed(now: automationNow(), intent: commands.intent == .connected)
    saveEpisode()
    automationStatus = "selected"
    channel.invokeMethod("subscriptionsChanged", arguments: nil)
    return true
  }

  @MainActor
  func invalidateAutomation(configuration: Bool = false) {
    automationTimer?.cancel()
    automationTimer = nil
    automationWork?.cancel()
    commands.invalidateAutomatic()
    automation.invalidate(configuration: configuration)
    healthDiagnostics = []
    automationFailover = false
    if configuration { automationCandidateFailures.removeAll() }
  }

  @MainActor
  func automationCommandReceived(_ method: String) {
    if ["disconnect", "restoreCatalogBackup", "repairTunnel", "resetStorage"].contains(method) {
      connectListDownload?.cancel()
      invalidateAutomation()
      automation.stop()
      automationStatus = "stopped"
      saveEpisode()
    } else if method == "connect" {
      invalidateAutomation()
      automation.rearm(now: self.automationNow())
      automationPaused = false
      saveEpisode()
    } else if Self.automationMutationMethods.contains(method) {
      invalidateAutomation()
    }
  }

  @MainActor
  func automationRevision() -> Data? {
    guard automationConfiguration.enabled, let store = try? subscriptionStore() else { return nil }
    var references: [String: String] = [:]
    for id in automationConfiguration.nodeIDs { references[id] = (try? store.outboundRef(nodeID: id)) ?? "" }
    let plan = store.selectedNodeID().flatMap { try? automationContext(nodeID: $0).plan }
    return try? JSONSerialization.data(withJSONObject: [
      "references": references, "selected": store.selectedNodeID() ?? "", "plan": plan?.base64EncodedString() ?? "",
    ], options: [.sortedKeys])
  }

  @MainActor
  func startAutomationObservation() {
    if let object = automationDefaults.object(forKey: Self.automationKey) {
      if let data = object as? Data,
         let saved = try? JSONDecoder().decode(AutomationConfiguration.self, from: data),
         (try? saved.validate()) != nil {
        automationConfiguration = saved
      } else { automationUnreadable = true }
    }
    if let object = automationDefaults.object(forKey: Self.episodeKey) {
      if let data = object as? Data,
         let saved = try? JSONDecoder().decode(AutomationPolicy.Episode.self, from: data),
         saved.schemaVersion == 1, (0...6).contains(saved.attempts) {
        automation = AutomationPolicy(savedEpisode: saved)
      } else { automationUnreadable = true }
    }
    automationStatus = automationUnreadable ? "unreadableConfiguration" :
      (automationConfiguration.enabled ? "waitingForPath" : "disabled")
    for (index, monitor) in pathMonitors.enumerated() {
      monitor.pathUpdateHandler = { [weak self] path in
      // Interface identity, capability and gateways distinguish meaningful handoffs.
      let signature = "\(path.status):\(path.supportsIPv4):\(path.supportsIPv6):" +
        path.availableInterfaces.map { "\($0.index):\($0.type)" }.sorted().joined(separator: ",") +
        path.gateways.map { String(describing: $0) }.sorted().joined(separator: ",")
      let available: Bool
      if path.status == .satisfied {
        available = true
      } else if #available(macOS 14.0, *), path.unsatisfiedReason == .vpnInactive {
        available = true
      } else {
        available = false
      }
      DiagnosticLog.record("network_path", ["monitor": Int64(index), "available": available ? 1 : 0, "ipv4": path.supportsIPv4 ? 1 : 0, "ipv6": path.supportsIPv6 ? 1 : 0, "expensive": path.isExpensive ? 1 : 0, "constrained": path.isConstrained ? 1 : 0])
      Task { @MainActor in
        guard let self else { return }
        self.physicalPaths[index] = (signature, available,
          String(describing: path.status),
          path.status == .unsatisfied ? String(describing: path.unsatisfiedReason) : "")
        guard self.physicalPaths.count == self.pathMonitors.count else { return }
        let paths = self.physicalPaths.sorted { $0.key < $1.key }
        let available = paths.filter { $0.value.available }
        let combined = available.map { "\($0.key):\($0.value.signature)" }.joined(separator: "|")
        guard self.automation.pathChanged(combined, available: !available.isEmpty,
                                          now: self.automationNow()) else { return }
        self.suspendMaintenance()
        self.scheduleMaintenance()
        self.automationTimer?.cancel()
        self.automationWork?.cancel()
        self.commands.invalidateAutomatic()
        self.automationRefreshPath = true
        self.automationFailover = false
        self.saveEpisode()
        self.scheduleAutomation()
      }
      }
      monitor.start(queue: DispatchQueue(label: "com.elarni.automation.path.\(index)"))
    }
    for (name, sleeping) in [(NSWorkspace.willSleepNotification, true), (NSWorkspace.didWakeNotification, false)] {
      automationObservers.append(NSWorkspace.shared.notificationCenter.addObserver(
        forName: name, object: nil, queue: .main
      ) { [weak self] _ in
        Task { @MainActor in
          guard let self, self.automation.sleepChanged(sleeping, now: self.automationNow()) else { return }
          self.suspendMaintenance()
          self.scheduleMaintenance()
          self.automationTimer?.cancel()
          self.automationWork?.cancel()
          self.commands.invalidateAutomatic()
          if !sleeping { self.automationRefreshPath = true }
          self.automationFailover = false
          self.saveEpisode()
          self.scheduleAutomation()
        }
      })
    }
    automationObservers.append(NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange, object: nil, queue: .main
    ) { [weak self] notification in
      Task { @MainActor in
        guard let self, let connection = notification.object as? NEVPNConnection else { return }
        self.handleProviderStatusChange(connection)
      }
    })
    automationObservers.append(NotificationCenter.default.addObserver(
      forName: .NSSystemClockDidChange, object: nil, queue: .main
    ) { [weak self] _ in
      Task { @MainActor in
        self?.handleSystemClockChange()
      }
    })
    scheduleAutomation()
  }

  @MainActor
  func handleSystemClockChange() {
    scheduleMaintenance(force: true)
  }

  @MainActor
  func handleConfigurationChange() {
    invalidateManagerCache()
    if manager?.connection.status == .invalid {
      manager = nil
    }
  }

  @MainActor
  func handleProviderStatusChange(_ connection: NEVPNConnection) {
    guard connection === self.manager?.connection else { return }
    guard self.observedProviderStatus != connection.status else { return }
    self.observedProviderStatus = connection.status
    channel.invokeMethod("stateChanged", arguments: nil)
    if connection.status == .connected {
      self.bridgeRestartFailed = false
      self.invalidateNegotiatedExtensionCapabilities()
      Task { @MainActor [weak self] in
        _ = try? await self?.readPolicyCapabilities()
      }
    }
    // A stopped provider's core failover state is never valid for the next core; keep skipping
    // automation invalidation only while an intentional restart owns the lifecycle transition.
    if [.disconnected, .invalid].contains(connection.status) {
      self.coreFailover = nil
      self.invalidateNegotiatedExtensionCapabilities()
      if self.providerRestartDepth == 0 {
        self.clearLivePolicySessionState()
        self.invalidateAutomation()
      }
    }
    if connection.status == .invalid {
      self.manager = nil
      self.invalidateManagerCache()
    }
    // A core or bridge that stops by itself leaves the provider reasserting behind its routes.
    if connection.status == .reasserting, let selected = self.manager {
      self.restartStoppedCore(selected)
      self.restartLostBridge(selected)
    }
    if self.providerRestartDepth == 0, self.automationWork == nil {
      self.scheduleAutomation(immediate: true)
    }
  }

  @MainActor
  private func canRestartProviderWithoutPath() -> Bool {
    // A protected app path can remain unavailable until its provider restarts.
    commands.intent == .connected && settingsStore.current.includeAllNetworks &&
      manager?.connection.status == .disconnected
  }

  /// Whether a check may be scheduled; when not, the status says why.
  @MainActor
  private func automationMayRun() -> Bool {
    guard let store = try? subscriptionStore(), !store.runtimeReconciliationRequired else { return false }
    if automationUnreadable { automationStatus = "unreadableConfiguration"; return false }
    if !automationConfiguration.enabled { automationStatus = "disabled"; return false }
    guard commands.intent == .connected else {
      automationStatus = commands.intent == .disconnected ? "stopped" : "intentRequired"
      return false
    }
    if automation.sleeping { automationStatus = "sleeping"; return false }
    if !automation.online && !canRestartProviderWithoutPath() { automationStatus = "offline"; return false }
    if automation.episode.exhausted {
      // A spent episode starts over by itself after a wait, as on the other platforms.
      guard !automationPaused, automationWork == nil,
            automation.rearmUnattended(now: automationNow(), intent: true) else {
        automationStatus = "exhausted"
        return false
      }
      automationFailover = false
      saveEpisode()
    }
    return !automationPaused && automationWork == nil
  }

  /// Nothing else asks again while an exhausted episode waits, so a timer ends the wait.
  @MainActor
  private func scheduleUnattendedRearm() {
    guard automationStatus == "exhausted", let at = automation.unattendedRearmAt, at > automationNow() else {
      automationRearmTimer?.cancel()
      automationRearmTimer = nil
      return
    }
    if let timer = automationRearmTimer, !timer.isCancelled, automationRearmDue == at { return }
    automationRearmTimer?.cancel()
    automationRearmDue = at
    automationRearmTimer = Task { @MainActor [weak self] in
      do { try await self?.automationSleep(max(0, at - (self?.automationNow() ?? at))) }
      catch { return }
      guard let self, !Task.isCancelled else { return }
      self.automationRearmTimer = nil
      self.scheduleAutomation()
    }
  }

  @MainActor
  func scheduleAutomation(immediate: Bool = false) {
    guard observesSystem else { return }
    guard automationMayRun() else {
      automationTimer?.cancel()
      automationTimer = nil
      scheduleUnattendedRearm()
      return
    }
    automationRearmTimer?.cancel()
    automationRearmTimer = nil
    let now = self.automationNow()
    let due = automation.retryAt ?? (immediate ? now : automation.healthAt ?? now)
    let epoch = automation.epoch
    if let timer = automationTimer, !timer.isCancelled, let pending = automationTimerDue,
       pending.at == due, pending.epoch == epoch { return }
    automationTimer?.cancel()
    automationTimerDue = (due, epoch)
    automationTimer = Task { @MainActor [weak self] in
      do { try await self?.automationSleep(max(0, due - (self?.automationNow() ?? due))) }
      catch { return }
      guard let self, self.automation.epoch == epoch else { return }
      self.automationTimer = nil
      self.automationWork = Task { @MainActor [weak self] in
        guard let self else { return }
        defer {
          self.automationWork = nil
          self.saveEpisode()
          self.scheduleAutomation()
        }
        do {
          try await self.commands.perform(automatic: true) {
            guard self.automation.epoch == epoch, self.commands.intent == .connected,
                  self.automation.online || self.canRestartProviderWithoutPath(),
                  !self.automation.sleeping else { throw CancellationError() }
            try await self.runAutomationCycle()
          }
        } catch is CancellationError {
          // Stop/path changes own the next schedule; cancelled work cannot re-arm it.
        } catch {
          self.automationStatus = (error as? AutomationFailure)?.rawValue ?? "correctionRequired"
          if let failure = error as? AutomationFailure,
             [.endpointFailure, .providerFailure, .exhaustedCandidates, .restorationFailed,
              .replacementRestored, .deadline, .unavailableProbePath].contains(failure) {
            _ = self.automation.scheduleRetry(now: self.automationNow(), jitter: self.automationJitter(),
              allowOffline: self.canRestartProviderWithoutPath())
          } else {
            if let failure = error as? AutomationFailure {
              if [.invalidConfiguration, .missingCredentials, .unsupportedPolicy, .quarantine].contains(failure) {
                self.automationPaused = true
              }
            } else { self.automationPaused = true }
            self.automation.scheduleHealth(now: self.automationNow(), jitter: self.automationJitter())
          }
        }
      }
    }
  }

  /// With recovery off nothing else restarts a core that stopped by itself, so the app does, at
  /// most twice in ten minutes (CoreRestartBudget); recovery, when on, restarts it within its own
  /// budget. Only live, behind the routes the provider kept: a restart that fails leaves the
  /// connection failed, never open. A lost packet bridge is routed to a bounded full provider
  /// restart instead (see `restartLostBridge`).
  @MainActor
  func restartStoppedCore(_ selected: NETunnelProviderManager) {
    guard coreRestartWork == nil, commands.intent == .connected, !automationConfiguration.enabled,
          (try? subscriptionStore().runtimeReconciliationRequired) != true,
          Self.liveRestartPlan(selected) != nil, coreRestarts.allows(now: automationNow()) else { return }
    coreRestartWork = Task { @MainActor [weak self] in
      guard let self else { return }
      defer { self.coreRestartWork = nil }
      try? await self.commands.perform(automatic: true) {
        let selected = try await self.loadManager()
        guard self.commands.intent == .connected, !self.automationConfiguration.enabled,
              (try? self.subscriptionStore().runtimeReconciliationRequired) != true,
              selected.connection.status == .reasserting else { return }
        // The provider refuses a switch out of quarantine or after a packet bridge failure.
        let metrics = try await self.runtimeMetrics()
        guard metrics["state"] as? String == "protectedFailure",
              metrics["bridgeLost"] as? Bool != true,
              metrics["resourceRecoveryRequired"] as? Bool != true,
              Self.liveRestartPlan(selected) != nil, self.coreRestarts.take(now: self.automationNow()) else { return }
        let restarted = try await self.restartFailedCore(selected)
        DiagnosticLog.record("app_state", ["core_restarted": restarted ? 1 : 0])
      }
    }
  }

  /// Restarts the provider in full after its packet bridge stopped on its own, at most twice in ten
  /// minutes (CoreRestartBudget, persisted across relaunches), with recovery on or off. Skipped when
  /// Include all networks (kill switch) is enabled so the failed tunnel keeps blocking traffic.
  @MainActor
  func restartLostBridge(_ selected: NETunnelProviderManager) {
    guard bridgeRestartWork == nil, commands.intent == .connected,
          allowsAutomaticProviderRestart(selected),
          (try? subscriptionStore().runtimeReconciliationRequired) != true,
          canAutoRestartBridge() else { return }
    bridgeRestartWork = Task { @MainActor [weak self] in
      guard let self else { return }
      defer { self.bridgeRestartWork = nil }
      try? await self.commands.perform(automatic: true) {
        let selected = try await self.loadManager()
        let recoveringFailedRestart = self.bridgeRestartFailed && selected.connection.status == .disconnected
        guard self.commands.intent == .connected,
              self.allowsAutomaticProviderRestart(selected),
              [.connected, .reasserting].contains(selected.connection.status) || recoveringFailedRestart,
              (try? self.subscriptionStore().runtimeReconciliationRequired) != true else { return }
        if !recoveringFailedRestart {
          let metrics = try await self.runtimeMetrics()
          guard CoreRestartBudget.bridgeLost(metrics) else { return }
        }
        guard self.takeAutoBridgeRestart() else { return }
        var restarted = false
        var restartError: Error?
        do {
          try await self.fullRestartProvider(selected)
          restarted = (try? await self.runtimeMetrics())?["state"] as? String == "connected"
          if !restarted { restartError = RunnerTunnelError.invalidState }
        } catch is CancellationError { throw CancellationError() }
        catch { restartError = error }
        DiagnosticLog.record("app_state", ["bridge_restarted": restarted ? 1 : 0])
        if restarted {
          self.bridgeRestartFailed = false
          if self.automationConfiguration.enabled {
            self.automationPaused = false
            self.scheduleAutomation()
          }
          return
        }
        // fullRestartProvider may have stopped the provider and disabled On Demand before
        // failing. Restore On Demand and retry connecting the saved plan; if still down, record
        // the failure so `state` reports "failed" and subsequent polls/automation ticks retry.
        guard self.commands.intent == .connected else {
          if let restartError { throw restartError }
          return
        }
        if let current = try? await self.loadManager(), current.connection.status == .disconnected {
          try? await self.setOnDemand(
            current,
            enabled: self.settingsStore.current.onDemandEnabled && !self.automationConfiguration.enabled,
            retainingProtection: self.settingsStore.current.retainsProtection,
            untrustedWiFi: self.untrustedWiFiArmed
          )
          if current.connection.status == .disconnected {
            try? await self.connect(automatic: true)
            try? await self.waitForConnected()
          }
        }
        if let current = try? await self.loadManager(), current.connection.status == .connected,
           (try? await self.runtimeMetrics())?["state"] as? String == "connected" {
          self.bridgeRestartFailed = false
          if self.automationConfiguration.enabled {
            self.automationPaused = false
            self.scheduleAutomation()
          }
          return
        }
        self.bridgeRestartFailed = true
        if self.automationConfiguration.enabled {
          self.invalidateAutomation()
          self.automationStatus = "providerFailure"
          self.automationPaused = false
          self.scheduleAutomation(immediate: true)
        }
        if let restartError { throw restartError }
      }
    }
  }

  /// The server a restart for a stall counts for: the node and its configuration revision.
  @MainActor
  func stallServer(_ node: String) -> String {
    "\(node):\((try? subscriptionStore().configurationRevision(nodeID: node)) ?? "")"
  }

  @MainActor
  func automationContext(nodeID: String) throws -> AutomationContext {
    let store = try subscriptionStore()
    guard automationConfiguration.nodeIDs.contains(nodeID) else {
      throw AutomationFailure.invalidConfiguration
    }
    let reference = try store.outboundRef(nodeID: nodeID)
    let revision = try store.routing.runtimeRevision(subscriptionID: store.subscriptionID(nodeID: nodeID))
    return AutomationContext(epoch: automation.epoch, intentRevision: commands.revision,
      nodeID: nodeID, reference: reference,
      plan: try makePlan(secretRef: reference, routingRevision: revision))
  }

  @MainActor
  private func requireAutomationContext(_ context: AutomationContext, allowOffline: Bool = false, switchCountInEvent: Int = 0) throws {
    try Task.checkCancellation()
    let verdict = automation.acceptCompletion(
      epoch: context.epoch,
      now: self.automationNow(),
      intent: commands.intent == .connected,
      switchCountInEvent: switchCountInEvent
    )
    guard verdict.accepted, (switchCountInEvent == 0 || verdict.allowSwitch),
          automation.online || (allowOffline && settingsStore.current.includeAllNetworks), !automation.sleeping,
          try automationContext(nodeID: context.nodeID) == context else {
      throw AutomationFailure.staleContext
    }
    if let deadline = automation.remainingEpisodeTime, self.automationNow() >= deadline {
      throw AutomationFailure.deadline
    }
  }

  @MainActor
  func requireProbePolicy(subscriptionID: String) throws {
    guard try probePolicyHolds(subscriptionID: subscriptionID) else { throw AutomationFailure.unsupportedPolicy }
  }

  /// The tunnel's own part of the probe policy: it carries all traffic over the backend whose core
  /// holds the servers to move to. Recovery other than a pinned server needs it.
  func recoverySettingsHold(for settings: AppTunnelSettings) -> Bool {
    settings.includeAllNetworks && !settings.xrayTunEnabled && settings.excludedRoutes.isEmpty &&
      Set(settings.includedRoutes) == Set(["0.0.0.0/0", "::/0"])
  }

  var recoverySettingsHold: Bool {
    recoverySettingsHold(for: settingsStore.current)
  }

  /// Whether the app itself may check a server of `subscriptionID`, and so move to one. Routing rules
  /// would take its check elsewhere; the core's own probes go through the server they check, which is
  /// why its moves need only `recoverySettingsHold`.
  func probePolicyHolds(subscriptionID: String) throws -> Bool {
    // D06: nested probes use covered app traffic. No endpoint exclusions or
    // route overrides are added to make a candidate reachable.
    guard recoverySettingsHold else { return false }
    return try subscriptionStore().routing.runtimeProbeProxiesAll(subscriptionID: subscriptionID) != false
  }

  typealias NativeProbeResult = (delay: Double, delays: [Double], diagnostics: [String: Any])
  private nonisolated static let probeSlotGate = ProbeProcess.SlotGate(limit: 32)

  nonisolated static func automaticNativeProbe(_ payload: [String: Any]) async throws -> NativeProbeResult {
    guard probeSlotGate.acquire() else { throw RunnerTunnelError.pingFailure }
    defer { probeSlotGate.release() }
    var request = payload
    request.removeValue(forKey: "operationId")
    request["timeout"] = 5
    try Task.checkCancellation()
    let response: [String: Any]
    do {
      response = try await invokeCore(method: "ping", payload: request)
    } catch let failure as RunnerProbeFailure {
      if ["pending", "failed"].contains(failure.details["cleanupState"] as? String ?? "") {
        throw AutomationFailure.quarantine
      }
      throw failure
    }
    try Task.checkCancellation()
    guard let delay = response["delay"] as? NSNumber, delay.doubleValue >= 0,
          delay.doubleValue < 5000 else { throw AutomationFailure.endpointFailure }
    let delays = (response["delays"] as? [NSNumber] ?? []).map(\.doubleValue)
    return (delay.doubleValue, delays, sanitizedProbeDiagnostics(response["diagnostics"]) ?? [:])
  }

  /// One transfer request on the probe path; one that got no probe slot (all of them busy) did not run either.
  nonisolated static func automaticNativeTransfer(_ payload: [String: Any]) async throws -> [String: Any] {
    guard probeSlotGate.acquire() else { return ["verdict": "inconclusive"] }
    defer { probeSlotGate.release() }
    var request = payload
    request.removeValue(forKey: "operationId")
    try Task.checkCancellation()
    return try await invokeCore(method: "ping", payload: request)
  }

  /// One transfer check over `AutomationConfiguration.transferTargets` on the probe path `payload` names
  /// (the tunnel's packet path or a probe core): "ok", "stalled" or "inconclusive".
  @MainActor
  func automaticTransfer(_ nodeID: String, payload: [String: Any], keys: Set<String>? = nil,
                         context: AutomationContext? = nil) async throws -> String {
    var verdicts: [String] = []
    for url in AutomationConfiguration.transferTargets where !verdicts.contains("ok") {
      try await spaceProbe(nodeID, keys: keys, context: context)
      var request = payload
      request["url"] = url
      request["method"] = "GET"
      request["timeout"] = 8
      request["transfer"] = true
      if let idle = AutomationConfiguration.transferIdleMs { request["transferIdleMs"] = idle }
      do {
        let response = try await automationTransferProbe(request)
        verdicts.append(response["verdict"] as? String ?? "inconclusive")
      } catch let failure as RunnerProbeFailure {
        if ["pending", "failed"].contains(failure.details["cleanupState"] as? String ?? "") {
          throw AutomationFailure.quarantine
        }
        // A check that could not run says nothing about a freeze.
        verdicts.append("inconclusive")
      } catch is CancellationError { throw CancellationError() }
      catch { verdicts.append("inconclusive") }
      try Task.checkCancellation()
    }
    return AutomationConfiguration.transferVerdict(verdicts)
  }

  /// Resolves hashed pacing lanes with zero extra Keychain reads for persisted profiles,
  /// falling back to the outbound for legacy profiles saved before `probeKeys` existed.
  @MainActor
  func pacingKeys(for nodeID: String, outbound: [String: Any]? = nil, in store: SubscriptionStore) -> Set<String> {
    if let persisted = store.persistedPacingKeys(nodeID: nodeID) { return persisted }
    if let outbound { return probeKeys(outbound: outbound) }
    return (try? store.outbound(nodeID: nodeID)).map { probeKeys(outbound: $0) } ?? store.pacingKeys(nodeID: nodeID)
  }

  /// Spaces starts sharing any server or SNI lane by at least 500 ms across all probe paths.
  @MainActor
  func spaceProbe(_ nodeID: String, keys: Set<String>? = nil, outbound: [String: Any]? = nil,
                  context: AutomationContext? = nil, deadline: Double? = nil, budget: Double = 0) async throws {
    let store = try subscriptionStore()
    let keys = keys ?? pacingKeys(for: nodeID, outbound: outbound, in: store)
    while true {
      let now = automationNow(), start = max(now, probeStarts.earliestStart(keys))
      if let deadline, start + budget > deadline { throw AutomationFailure.deadline }
      if start <= now {
        try Task.checkCancellation()
        if let context { try requireAutomationContext(context) }
        probeStarts.started(keys, at: now); return
      }
      try await automationSleep(max(0, start - now))
      try Task.checkCancellation()
      if let context { try requireAutomationContext(context) }
      let after = automationNow()
      if after <= now {
        if let deadline, after + budget > deadline { throw AutomationFailure.deadline }
        probeStarts.started(keys, at: max(after, start)); return
      }
    }
  }

  @MainActor
  func activeHealth(_ context: AutomationContext) async throws -> Double {
    healthDiagnostics = []
    let entered = automationNow()
    var readiness = ProbeDiagnostic(targetOrdinal: 1, revision: context.intentRevision,
      deadline: min(entered + 5, automation.remainingEpisodeTime ?? (entered + 5)), started: entered)
    readiness.outcomes[.localPath] = physicalPaths.isEmpty ? .unknown :
      (physicalPaths.values.contains(where: { $0.available }) ? .passed : .unreachable)
    defer {
      if healthDiagnostics.isEmpty {
        readiness.duration = max(0, automationNow() - entered)
        if Task.isCancelled { readiness.outcomes[.providerBridge] = .cancelled }
        healthDiagnostics = [readiness]
      }
    }
    try requireProbePolicy(subscriptionID: subscriptionStore().subscriptionID(nodeID: context.nodeID))
    try requireAutomationContext(context)
    readiness.outcomes[.providerBridge] = .unknown
    let before = try await runtimeMetrics()
    try requireAutomationContext(context)
    try requireProbePolicy(subscriptionID: subscriptionStore().subscriptionID(nodeID: context.nodeID))
    readiness.generation = before["generation"] as? UInt64
    readiness.outcomes[.providerBridge] = .failed
    guard before["state"] as? String != "quarantinedFailClosed" else { throw AutomationFailure.quarantine }
    if CoreRestartBudget.bridgeLost(before) { throw AutomationFailure.providerFailure }
    guard before["resourceRecoveryRequired"] as? Bool != true else { throw AutomationFailure.quarantine }
    guard before["state"] as? String == "connected",
          providerMatchesPlan(before["configurationDigest"] as? String, plan: context.plan),
          let generation = before["generation"] as? UInt64,
          let instance = before["instanceID"] as? String, !instance.isEmpty else { throw AutomationFailure.providerFailure }
    // A core that moved to another server, which was not followed (yet), carries the probes through that
    // one: their answers say nothing of this server.
    let reference = try subscriptionStore().outboundRef(nodeID: context.nodeID)
    guard AutomationPolicy.coreOn(before["failover"] as? [String: Any], server: reference) else { throw AutomationFailure.staleContext }
    var qualifyingFailures = 0, verifiedFailures = 0
    var invalidTarget = false
    healthFailureUnverified = false
    healthFailureStalled = false
    // A server whose transfers stalled twice in a row fails the check whatever its small probes do.
    if before["transferStalled"] as? Bool == true {
      healthFailureStalled = true
      readiness.outcomes[.providerBridge] = .passed
      automation.observe(node: context.nodeID, passed: false, russianEntry: russianEntry(context.nodeID))
      automation.reject(node: context.nodeID, transient: true, now: automationNow())
      throw AutomationFailure.endpointFailure
    }
    let passedBefore = verifiedHealth?.node == context.nodeID && verifiedHealth?.epoch == automation.epoch
    // A server to move to, not only a policy that allows moving: with none allowed now (a list of
    // one, the others cooling down) such a failure stays indeterminate and the connection is kept.
    // An episode out of attempts moves nowhere either. Computed once per round, at the first failed check.
    lazy var canLeave = !automation.episode.exhausted && !automation.recoveryCandidates(policy: automationConfiguration.policy,
      order: (try? recoveryOrder(current: context.nodeID)) ?? [], current: context.nodeID, now: automationNow()).isEmpty
    for (ordinal, target) in automationConfiguration.targets.prefix(2).enumerated() {
      let started = automationNow()
      var diagnostic = ProbeDiagnostic(targetOrdinal: ordinal + 1, revision: context.intentRevision,
        deadline: min(started + 5, automation.remainingEpisodeTime ?? (started + 5)), started: started,
        generation: generation)
      diagnostic.outcomes[.localPath] = physicalPaths.isEmpty ? .unknown :
        (physicalPaths.values.contains(where: { $0.available }) ? .passed : .unreachable)
      diagnostic.outcomes[.providerBridge] = .passed
      defer {
        diagnostic.duration = max(0, automationNow() - started)
        healthDiagnostics.append(diagnostic)
      }
      do {
        try requireAutomationContext(context)
        try requireProbePolicy(subscriptionID: subscriptionStore().subscriptionID(nodeID: context.nodeID))
        try await spaceProbe(context.nodeID, context: context)
        try requireProbePolicy(subscriptionID: subscriptionStore().subscriptionID(nodeID: context.nodeID))
        let response: Result<NativeProbeResult, Error>
        do {
          response = .success(try await automationProbe([
            "packetPath": true, "url": target.url, "method": "GET", "mode": "default",
            "expectedStatus": target.expectedStatus, "expectedBody": target.expectedBody,
          ]))
        } catch { response = .failure(error) }
        try requireAutomationContext(context)
        diagnostic.outcomes[.providerBridge] = .unknown
        let after = try await runtimeMetrics()
        try requireAutomationContext(context)
        try requireProbePolicy(subscriptionID: subscriptionStore().subscriptionID(nodeID: context.nodeID))
        guard after["instanceID"] as? String == instance,
              after["generation"] as? UInt64 == generation,
              after["state"] as? String == "connected",
              after["bridgeLost"] as? Bool != true,
              after["resourceRecoveryRequired"] as? Bool != true,
              after["configurationDigest"] as? String == before["configurationDigest"] as? String,
              AutomationPolicy.coreOn(after["failover"] as? [String: Any], server: reference) else {
          throw AutomationFailure.staleContext
        }
        diagnostic.outcomes[.providerBridge] = .passed
        let result = try response.get()
        diagnostic.recordNative(result.diagnostics, outcome: .passed)
        verifiedHealth = (context.nodeID, automationNow(), automation.epoch)
        automation.observe(node: context.nodeID, passed: true, russianEntry: russianEntry(context.nodeID))
        return result.delay
      } catch is CancellationError {
        diagnostic.recordNative([:], outcome: .cancelled)
        throw CancellationError()
      }
      catch let failure as AutomationFailure where [.staleContext, .deadline, .quarantine, .unsupportedPolicy].contains(failure) { throw failure }
      catch let failure as RunnerProbeFailure {
        diagnostic.recordNative(failure.details, outcome: ProbeDiagnostic.outcome(code: failure.details["code"] as? String))
        if ["pending", "failed"].contains(failure.details["cleanupState"] as? String ?? "") {
          throw AutomationFailure.quarantine
        }
        if ["target_dns_failed"].contains(failure.details["code"] as? String ?? "") ||
            (failure.details["httpStatus"] as? Int ?? 0) != 0 {
          invalidTarget = true
        }
        // EOF/generic handshake errors may be authentication failures, so on a server that never
        // passed they qualify only for moving to another server; timeouts always qualify. Every
        // target (both, when there are two) must qualify for cycling.
        let code = failure.details["code"] as? String, stage = failure.details["stage"] as? String
        if AutomationConfiguration.countsAgainstServer(code: code, stage: stage, passedBefore: passedBefore,
            canLeave: canLeave) { qualifyingFailures += 1 }
        if AutomationConfiguration.countsAgainstServer(code: code, stage: stage, passedBefore: passedBefore) {
          verifiedFailures += 1
        }
      } catch { /* Unclassified failures remain indeterminate. */ }
    }
    if invalidTarget { throw AutomationFailure.invalidTarget }
    guard qualifyingFailures >= automationConfiguration.endpointFailureTimeouts else { throw AutomationFailure.indeterminate }
    healthFailureUnverified = verifiedFailures < automationConfiguration.endpointFailureTimeouts
    automation.observe(node: context.nodeID, passed: false, russianEntry: russianEntry(context.nodeID))
    throw AutomationFailure.endpointFailure
  }

  @MainActor
  private func russianEntry(_ nodeID: String) -> Bool {
    automationConfiguration.russianEntryNodeIDs?.contains(nodeID) == true
  }

  @MainActor
  private func recoveryOrder(current: String) throws -> [String] {
    let store = try subscriptionStore()
    let order = automationConfiguration.nodeIDs
    return automation.recoveryOrder(order, current: current,
      tcp443: Set(order.filter { (try? store.outbound(nodeID: $0)).map(AutomationPolicy.tcp443) == true }),
      russianEntry: Set(automationConfiguration.russianEntryNodeIDs ?? []))
  }

  @MainActor
  func runAutomationCycle() async throws {
    // A plan the tunnel did not take when the servers changed is offered again first.
    if corePlanStale {
      do { try await reconcileCorePlan(automatic: true) }
      catch is CancellationError { throw CancellationError() }
      catch { /* The next round offers it again. */ }
    }
    // First the server the core moved to by itself, if any: the round is that server's then.
    do { _ = try await followCore() }
    catch is CancellationError { throw CancellationError() }
    catch { /* The selection stays; the next round follows. */ }
    let store = try subscriptionStore()
    guard let current = store.selectedNodeID() else { throw AutomationFailure.exhaustedCandidates }
    let probeSupported = (try? requireProbePolicy(subscriptionID: store.subscriptionID(nodeID: current))) != nil
    // Under routing rules the round checks nothing (below); the core selects among the plan's servers.
    if !probeSupported && automationConfiguration.policy != .fixed && !recoverySettingsHold {
      throw AutomationFailure.unsupportedPolicy
    }
    let context = try automationContext(nodeID: current)
    let selected = try await loadManager()
    let restartingOffline = !automation.online && canRestartProviderWithoutPath()
    let retry = automation.beginRetry(now: self.automationNow(), allowOffline: restartingOffline)
    if retry { saveEpisode() }
    let epoch = automation.epoch
    let deadlineTask = automation.remainingEpisodeTime.map { deadline in
      Task { @MainActor [weak self] in
        guard let self else { return }
        do { try await self.automationSleep(max(0, deadline - self.automationNow())) }
        catch { return }
        guard self.automation.epoch == epoch else { return }
        self.automation.expireEpisode()
        self.automationStatus = "exhausted"
        self.commands.invalidateAutomatic()
      }
    }
    defer { deadlineTask?.cancel() }
    try await setOnDemand(selected, enabled: false,
      retainingProtection: commands.intent == .connected && settingsStore.current.retainsProtection)
    guard ![.connecting, .disconnecting].contains(selected.connection.status) else {
      automation.scheduleHealth(now: self.automationNow(), jitter: 0)
      return
    }
    if selected.connection.status == .disconnected {
      guard retry else { throw AutomationFailure.providerFailure }
      try requireAutomationContext(context, allowOffline: restartingOffline)
      do {
        try await prepareSelectedConnection()
        try requireAutomationContext(context, allowOffline: restartingOffline)
        try await connect(automatic: true)
        try await waitForConnected()
        try requireAutomationContext(context, allowOffline: restartingOffline)
      } catch RunnerTunnelError.invalidState {
        guard automation.online, probeSupported, automationConfiguration.policy != .fixed else {
          throw AutomationFailure.providerFailure
        }
        try await selectAutomatically(current: context, healthy: false)
        return
      }
    } else if [.connected, .reasserting].contains(selected.connection.status),
              let metrics = try? await runtimeMetrics(),
              CoreRestartBudget.bridgeLost(metrics) {
      // A lost packet bridge needs a bounded full provider restart unless kill switch is enabled
      // (in which case the failed tunnel keeps blocking traffic until the user acts).
      try requireAutomationContext(context, allowOffline: restartingOffline)
      guard allowsAutomaticProviderRestart(selected), takeAutoBridgeRestart() else {
        automationStatus = "providerFailure"
        automation.scheduleHealth(now: automationNow(), jitter: automationJitter())
        return
      }
      do {
        try await fullRestartProvider(selected, plan: context.plan)
      } catch is CancellationError { throw CancellationError() }
      catch { throw AutomationFailure.providerFailure }
      try requireAutomationContext(context, allowOffline: restartingOffline)
    }
    if !automation.online {
      // Connection status is not verified health and cannot replenish the budget.
      automationStatus = "waitingForPath"
      return
    }
    if !probeSupported {
      // Custom routing can still reconnect the same disconnected provider.
      // Liveness must never be presented as verified internet access.
      let metrics = try await runtimeMetrics()
      try requireAutomationContext(context)
      guard metrics["state"] as? String == "connected",
            metrics["resourceRecoveryRequired"] as? Bool != true else {
        automationPaused = true
        throw AutomationFailure.unsupportedPolicy
      }
      automation.healthy(now: automationNow(), jitter: automationJitter())
      automationStatus = "connectedUnchecked"
      return
    }
    var healthy = false
    do {
      _ = try await activeHealth(context)
      if automationRefreshPath {
        do {
          try await switchProvider(plan: context.plan, selected: selected, refreshOnly: true)
        } catch RunnerTunnelError.bridgeLost {
          guard allowsAutomaticProviderRestart(selected), takeAutoBridgeRestart() else {
            throw AutomationFailure.providerFailure
          }
          do { try await fullRestartProvider(selected, plan: context.plan) }
          catch is CancellationError { throw CancellationError() }
          catch { throw AutomationFailure.providerFailure }
        }
        _ = try await activeHealth(context)
        try requireAutomationContext(context)
        automationRefreshPath = false
      }
      healthy = true
      automation.healthy(now: self.automationNow(), jitter: self.automationJitter())
      automationFailover = false
      automationStatus = "healthy"
    } catch let failure as AutomationFailure {
      if failure == .indeterminate || failure == .invalidTarget || failure == .quarantine ||
          failure == .unsupportedPolicy || failure == .staleContext {
        _ = automation.failedHealth(failure)
        throw failure
      }
      // Read now: checking a backup below sets it for that backup.
      let unverified = failure == .endpointFailure && healthFailureUnverified
      let stalled = failure == .endpointFailure && healthFailureStalled
      let failover = automation.failedHealth(failure, stalled: stalled)
      // The core leaves a failed server by itself while it has one to move to (the check read the
      // provider just now): this round only reports, and restarts nothing. Not a third in a row
      // (AutomationPolicy.leftToCore), which is recovery's as without such a core.
      if AutomationPolicy.leftToCore(failure, confirmed: failover, failover: coreFailover) {
        automationStatus = "healthFailure"
        automation.scheduleHealth(now: self.automationNow(), jitter: self.automationJitter())
        return
      }
      if failover { automationFailover = true }
      if retry {
        if automationFailover && automationConfiguration.policy != .fixed {
          do {
            try await selectAutomatically(current: context, healthy: false)
            automationFailover = false
            return
          } catch let unavailable as AutomationFailure where
              unavailable == .unavailableProbePath || unavailable == .exhaustedCandidates {
            // Retry the current node when no allowed alternate is available.
          }
        }
        // Restarting a server that never passed its check changes nothing; the retry budget still runs.
        if unverified { throw failure }
        // One restart per stall episode (AutomationPolicy.restartForStall): after it the server keeps
        // running, still stalled, while the retries go on.
        if stalled, !automation.restartForStall(server: stallServer(context.nodeID)) { throw failure }
        try await replaceAutomatically(context, previousHealthy: false)
        automation.healthy(now: self.automationNow(), jitter: self.automationJitter())
        automationFailover = false
        automationStatus = "recovered"
        return
      }
      if failure == .providerFailure { throw failure }
      if !failover {
        automationStatus = "healthFailure"
        automation.scheduleHealth(now: self.automationNow(), jitter: self.automationJitter())
        return
      }
    }
    if automationConfiguration.policy == .fixed {
      if !healthy { throw AutomationFailure.endpointFailure }
      return
    }
    if healthy && !automation.beginOptimization(now: self.automationNow()) { return }
    if !healthy { automation.reject(node: current, transient: true, now: self.automationNow()) }
    try await selectAutomatically(current: context, healthy: healthy)
  }

  @MainActor
  func selectAutomatically(current: AutomationContext, healthy: Bool) async throws {
    let store = try subscriptionStore()
    if !healthy {
      // Try the explicitly permitted candidate through the managed provider.
      // No physical-path probe or route exclusion is introduced during outage.
      let candidates = automation.recoveryCandidates(policy: automationConfiguration.policy,
        order: try recoveryOrder(current: current.nodeID), current: current.nodeID, now: automationNow())
      let deadline = min(automationNow() + 60, automation.remainingEpisodeTime ?? .infinity)
      let epoch = automation.epoch
      let expiry = Task { @MainActor [weak self] in
        guard let self else { return }
        do { try await automationSleep(max(0, deadline - automationNow())) }
        catch { return }
        guard automation.epoch == epoch else { return }
        automationStatus = "selectionDeadline"
        _ = automation.scheduleRetry(now: automationNow(), jitter: automationJitter())
        saveEpisode()
        commands.invalidateAutomatic()
      }
      defer { expiry.cancel() }
      var switchesInEvent = 0
      for node in candidates {
        try requireAutomationContext(current, switchCountInEvent: switchesInEvent)
        guard automationNow() + 10 <= deadline else { throw AutomationFailure.deadline }
        do {
          try await spaceProbe(node, context: current, deadline: deadline, budget: 10)
          try await replaceAutomatically(automationContext(nodeID: node), previousHealthy: false, checkTransfer: true)
          _ = automation.switched(now: automationNow(), intent: commands.intent == .connected, switchCountInEvent: switchesInEvent)
          switchesInEvent += 1
          verifiedHealth = (node, automationNow(), automation.epoch)
          automation.healthy(now: automationNow(), jitter: automationJitter())
          automationStatus = "selected"
          channel.invokeMethod("subscriptionsChanged", arguments: nil)
          return
        } catch AutomationFailure.replacementRestored {
          automationCandidateFailures[node] = "checkFailed"
          // Restoration of the old plan was confirmed; another allowed backup
          // may now be tried within the same bounded recovery round.
        } catch let failure as AutomationFailure where failure == .missingCredentials || failure == .invalidConfiguration {
          automation.reject(node: node, transient: false, now: automationNow())
          automationCandidateFailures[node] = failure.rawValue
        }
      }
      throw AutomationFailure.exhaustedCandidates
    }
    let nodes = automation.round(nodes: automationConfiguration.nodeIDs, current: current.nodeID, now: self.automationNow())
    guard !nodes.isEmpty else { throw AutomationFailure.exhaustedCandidates }
    let deadline = self.automationNow() + 60
    let roundEpoch = automation.epoch
    let roundDeadline = Task { @MainActor [weak self] in
      guard let self else { return }
      do { try await self.automationSleep(max(0, deadline - self.automationNow())) }
      catch { return }
      guard self.automation.epoch == roundEpoch else { return }
      self.automationStatus = "selectionDeadline"
      _ = self.automation.scheduleRetry(now: self.automationNow(), jitter: self.automationJitter())
      self.saveEpisode()
      self.commands.invalidateAutomatic()
    }
    defer { roundDeadline.cancel() }
    // A probe core's configuration for `node`, and its full hashed pacing lanes (reusing the
    // already-loaded outbound for legacy records saved before `probeKeys` existed).
    func probeConfig(_ node: String) throws -> (config: String, keys: Set<String>) {
      let snapshot = try store.routing.runtimeProbeConfiguration(subscriptionID: store.subscriptionID(nodeID: node))
      let outbound = try store.outbound(nodeID: node)
      let keys = store.pacingKeys(nodeID: node, outbound: outbound)
      let settings = settingsStore.current.applyingIPPreference(try store.ipPreference(nodeID: node))
      var runtime = settings.compilerRuntime
      runtime["httpInboundEnabled"] = false
      runtime["allowLan"] = false
      let config = try Self.compilePingConfig(outbound: outbound, socksPort: Self.freePort(),
        routes: snapshot.routes, runtime: runtime, assetDirectory: snapshot.assetDirectory,
        profilePreferredIP: settings.profilePreferredIP)
      return (config, keys)
    }
    func socksPort(_ config: String) throws -> Int {
      guard let object = try JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any],
            let inbounds = object["inbounds"] as? [[String: Any]], inbounds.count == 1,
            inbounds[0]["listen"] as? String == "127.0.0.1",
            let port = inbounds[0]["port"] as? Int else { throw AutomationFailure.unsupportedPolicy }
      return port
    }
    var scores: [String: Double] = [:]
    var warmupOnlyPassed = false
    // The first server the deadline left unmeasured opens the next round.
    var unmeasured: String?
    for node in nodes {
      try requireAutomationContext(current)
      guard self.automationNow() + 5 <= deadline else { unmeasured = unmeasured ?? node; break }
      let candidate: AutomationContext
      do { candidate = try automationContext(nodeID: node) }
      catch { automation.reject(node: node, transient: false, now: self.automationNow()); continue }
      if let score = automation.score(node: node, reference: candidate.reference, now: self.automationNow()) {
        scores[node] = score
        continue
      }
      // The probe's warm-up and samples keep their timeout each; one that cannot end by the deadline does not start.
      let budget = AutomationPolicy.probeSeconds(timeout: 5, samples: AutomationPolicy.roundSamples)
      guard self.automationNow() + budget <= deadline else { unmeasured = unmeasured ?? node; continue }
      // This branch optimizes a verified healthy path. Outage recovery above
      // verifies permitted candidates through managed provider replacement.
      let prepared: (config: String, keys: Set<String>)
      do { prepared = try probeConfig(node) } catch {
        automation.reject(node: node, transient: false, now: self.automationNow())
        if case SubscriptionError.keychainFailure = error {
          automationCandidateFailures[node] = AutomationFailure.missingCredentials.rawValue
        } else { automationCandidateFailures[node] = AutomationFailure.invalidConfiguration.rawValue }
        continue
      }
      let config = prepared.config
      let port = try socksPort(config)
      do {
        try requireAutomationContext(candidate)
        try await spaceProbe(node, keys: prepared.keys, context: current, deadline: deadline, budget: budget)
        try requireAutomationContext(candidate)
        let target = automationConfiguration.targets[0]
        let result = try await automationProbe([
          "configJSON": config, "proxy": "socks5://127.0.0.1:\(port)",
          "url": target.url, "method": "GET", "mode": "default", "samples": AutomationPolicy.roundSamples,
          "expectedStatus": target.expectedStatus, "expectedBody": target.expectedBody,
        ])
        try requireAutomationContext(candidate)
        automation.observe(node: node, passed: true, russianEntry: russianEntry(node))
        // Warm-up-only replies omit `delays` (they include handshakes) and are not comparable to
        // post-warm-up request samples, so do not feed them into persistent-connection scores.
        if !result.delays.isEmpty {
          automation.record(node: node, reference: candidate.reference, samples: result.delays, now: self.automationNow())
          scores[node] = automation.score(node: node, reference: candidate.reference, now: self.automationNow())
        } else {
          warmupOnlyPassed = true
        }
      } catch is CancellationError { throw CancellationError() }
      catch AutomationFailure.quarantine { throw AutomationFailure.quarantine }
      // Waiting its turn took the time it needed: it is not a failure.
      catch AutomationFailure.deadline { unmeasured = unmeasured ?? node }
      catch {
        try requireAutomationContext(candidate)
        automation.observe(node: node, passed: false, russianEntry: russianEntry(node))
        automation.reject(node: node, transient: true, now: self.automationNow())
        automationCandidateFailures[node] = (error as? AutomationFailure)?.rawValue ?? "probeFailed"
      }
    }
    if let unmeasured { automation.roundStopped(unmeasured) }
    try requireAutomationContext(current)
    guard self.automationNow() < deadline else { throw AutomationFailure.deadline }
    guard var chosen = automation.choose(policy: automationConfiguration.policy,
      order: automationConfiguration.nodeIDs, current: current.nodeID, scores: scores,
      healthy: healthy, now: self.automationNow()) else {
      if healthy && scores.isEmpty && warmupOnlyPassed { return }
      if !nodes.isEmpty && nodes.allSatisfy({ automationCandidateFailures[$0] == AutomationFailure.missingCredentials.rawValue }) {
        throw AutomationFailure.missingCredentials
      }
      throw healthy ? AutomationFailure.exhaustedCandidates : AutomationFailure.unavailableProbePath
    }
    // The round's winner must pass transfers too before the switch; one that stalls is skipped like a
    // failed measurement. The next winner, unchecked after the deadline, does not replace a working server.
    var skipped = false
    while chosen != current.nodeID, !AutomationConfiguration.transferTargets.isEmpty {
      if skipped && automationNow() >= deadline { return }
      guard let prepared = try? probeConfig(chosen) else { break }
      let port = try socksPort(prepared.config)
      let verdict = try await automaticTransfer(chosen,
        payload: ["configJSON": prepared.config, "proxy": "socks5://127.0.0.1:\(port)"],
        keys: prepared.keys, context: current)
      try requireAutomationContext(current)
      guard verdict == "stalled" else { break }
      automation.observe(node: chosen, passed: false, russianEntry: russianEntry(chosen))
      automation.reject(node: chosen, transient: true, now: automationNow())
      automationCandidateFailures[chosen] = "stalled"
      scores.removeValue(forKey: chosen)
      skipped = true
      guard let next = automation.choose(policy: automationConfiguration.policy, order: automationConfiguration.nodeIDs,
        current: current.nodeID, scores: scores, healthy: healthy, now: automationNow()) else { return }
      chosen = next
    }
    if chosen != current.nodeID || !healthy {
      var switchesInEvent = 0
      try requireAutomationContext(current, switchCountInEvent: switchesInEvent)
      try await replaceAutomatically(automationContext(nodeID: chosen))
      _ = automation.switched(now: self.automationNow(), intent: commands.intent == .connected, switchCountInEvent: switchesInEvent)
      switchesInEvent += 1
      verifiedHealth = (chosen, automationNow(), automation.epoch)
      automation.healthy(now: self.automationNow(), jitter: self.automationJitter())
      automationStatus = "selected"
      channel.invokeMethod("subscriptionsChanged", arguments: nil)
    }
  }

  /// `checkTransfer`: the candidate must pass a transfer check too, as the server a failover round keeps.
  @MainActor
  func replaceAutomatically(_ candidate: AutomationContext, previousHealthy: Bool = true, checkTransfer: Bool = false,
                            automatic: Bool = true) async throws {
    try requireProbePolicy(subscriptionID: subscriptionStore().subscriptionID(nodeID: candidate.nodeID))
    let store = try subscriptionStore()
    guard let oldID = store.selectedNodeID() else { throw AutomationFailure.exhaustedCandidates }
    let previous = try automationContext(nodeID: oldID)
    let selected = try await loadManager()
    let startingDisconnected = selected.connection.status == .disconnected
    try requireAutomationContext(candidate)
    automationStatus = "replacing"
    try store.beginSelectionPublication()
    var activated = false
    var restartedProvider = false
    do {
      if startingDisconnected {
        // The old provider is already stopped. Install/start the permitted plan
        // with the same protection settings; never relax routes to pre-probe it.
        try await persistPlan(candidate.plan)
        try requireAutomationContext(candidate)
        try await connect(automatic: automatic)
        try await waitForConnected()
      } else {
        do {
          try await switchProvider(plan: candidate.plan, selected: selected, automatic: automatic)
        } catch RunnerTunnelError.bridgeLost {
          // The packet bridge died before or during the live switch; stop and start the provider
          // with the intended plan unless automatic restart is disallowed (kill switch or budget).
          guard !automatic || (allowsAutomaticProviderRestart(selected) && takeAutoBridgeRestart()) else {
            throw RunnerTunnelError.bridgeLost
          }
          restartedProvider = true
          try await fullRestartProvider(selected, plan: candidate.plan)
          try requireAutomationContext(candidate)
        }
      }
      activated = true
      _ = try await activeHealth(candidate)
      try requireAutomationContext(candidate)
      // A candidate whose transfers stall is skipped with the 60 s cooldown, as one that failed its check.
      if checkTransfer, !AutomationConfiguration.transferTargets.isEmpty {
        let verdict = try await automaticTransfer(candidate.nodeID, payload: ["packetPath": true], context: candidate)
        try requireAutomationContext(candidate)
        if verdict == "stalled" {
          automation.observe(node: candidate.nodeID, passed: false, russianEntry: russianEntry(candidate.nodeID))
          throw AutomationFailure.endpointFailure
        }
      }
      try await persistPlan(candidate.plan)
      try requireAutomationContext(candidate)
      try store.finishSelectionPublication(nodeID: candidate.nodeID)
    } catch {
      activeRollbackDepth += 1
      defer { activeRollbackDepth -= 1 }
      noteRolledBackPlan(candidate.plan, restored: previous.plan)
      try store.rollbackPublication(recoveringAfterInterruption: true)
      // The mark is this switch's own until the previous plan is back or the way back fails.
      beginPublicationRestoration()
      defer { endPublicationRestoration() }
      try Task.checkCancellation()
      try requireAutomationContext(previous)
      if candidate.nodeID != previous.nodeID {
        let permanent = (error as? AutomationFailure).map {
          [AutomationFailure.invalidConfiguration, .missingCredentials, .unsupportedPolicy].contains($0)
        } ?? false
        automation.reject(node: candidate.nodeID, transient: !permanent, now: automationNow())
      }
      if !restartedProvider, !activated, case RunnerTunnelError.bridgeLost = error {
        // Bridge restart was disallowed (kill switch or spent budget) before persistPlan ran;
        // the saved plan is still `previous` and the failed tunnel keeps blocking traffic.
        try store.finishRuntimeReconciliation()
        throw AutomationFailure.providerFailure
      }
      if !restartedProvider, !activated, case RunnerTunnelError.protectedRestartForbidden = error {
        // Kill switch disallowed a non-live automatic restart before mutating the tunnel.
        try store.finishRuntimeReconciliation()
        throw AutomationFailure.unsupportedPolicy
      }
      // A provider-level failed switch may already have restored its retained core.
      if !startingDisconnected, !activated, !restartedProvider, !(error is RunnerTunnelError) {
        // The previous plan is still running and saved, so nothing is left to reconcile.
        if Self.keptPreviousPlan(error) { try store.finishRuntimeReconciliation() }
        throw error
      }
      var keptBlockingKillSwitch = false
      do {
        let currentManager = try await loadManager()
        if startingDisconnected && currentManager.connection.status == .disconnected {
          try await persistPlan(previous.plan)
        } else if currentManager.connection.status == .disconnected {
          try await persistPlan(previous.plan)
          try await connect(automatic: automatic)
          try await waitForConnected()
        } else {
          do {
            try await switchProvider(plan: previous.plan, selected: currentManager, automatic: automatic, rollback: true, running: candidate.plan)
          } catch RunnerTunnelError.bridgeLost {
            if !automatic || allowsAutomaticProviderRestart(currentManager) {
              // Rollback restores previously committed safe state even when the automatic budget is full.
              try await fullRestartProvider(currentManager, plan: previous.plan)
            } else {
              // Kill switch is enabled: keep the failed tunnel blocking traffic, ensure the saved
              // OS plan matches `previous`, and finish reconciliation without stopping the provider.
              keptBlockingKillSwitch = true
            }
          }
        }
        // An outage already established that the previous path is unhealthy.
        // Restore its protected configuration without requiring working traffic.
        if !keptBlockingKillSwitch, previousHealthy { _ = try await activeHealth(previous) }
        try requireAutomationContext(previous)
        try await persistPlan(previous.plan)
        try store.finishRuntimeReconciliation()
      } catch {
        try Task.checkCancellation()
        throw AutomationFailure.restorationFailed
      }
      if keptBlockingKillSwitch { throw AutomationFailure.providerFailure }
      throw AutomationFailure.replacementRestored
    }
  }
}
