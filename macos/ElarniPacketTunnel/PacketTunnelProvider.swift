import CryptoKit
import Foundation
import Network
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
  private let secretStore: KeychainSecretStore = SystemKeychainSecretStore()
  private let xray: XrayCore = NativeXrayCore()
  private let bridge: PacketBridge = NativePacketBridge()
  private let lifecycle: ProviderLifecycleCoordinator
  private let runtime = ProviderLifecycleRuntime()
  private let switchCancellation = ProviderSwitchCancellation()
  private let endpointRetry = EndpointRetryCoordinator()
  private var retryEngine: ProviderEndpointRetryEngine!
  private var livePolicy: ProviderLivePolicyController!
  private var adoptionCoordinator: ProviderAdoptionCoordinator!
  private let backendLock = NSLock()
  private var activeBackend: TunnelBackend?
  private var utunDiagnostic: (state: ProviderLifecycleState, count: Int)?
  private var activeConfiguration: (TunnelPlan, PreparedXray)?
  // Monotonic epoch incremented on every activeConfiguration commit (start, switch, atomic reload, retry, adopt)
  // so stale adoptions or retries never commit across non-stop configuration changes.
  private var activeConfigurationEpoch: UInt64 = 0
  // Random login used when the user leaves inbound login off, so other local apps cannot ride the VPN's listener.
  private var sessionCredentials: InboundCredentials?
  private var activePlanDigest: Data?
  private let instanceID = UUID().uuidString
  private var sleeping = false
  private var sleepClock = ProviderSleepClock()
  // The monitor's latest liveness verdict and its transfer checks (whether they stalled twice in a row, and whether
  // the last one that answered passed), for the generation it watched and what each spoke for.
  private var checkEvidence = ProviderCheckEvidence()
#if os(iOS)
  private let alerts: ProviderAlertPublisher
#endif
  // Outbound connections stay on a path that is gone after a handoff, and the app may not be
  // running to notice; the extension tells the core (see ProviderPathCheck).
  private let pathMonitor = NWPathMonitor()
  private var pathMonitorStarted = false
  private var pathTracker = ProviderPathTracker()
  // The core failed its liveness checks; the next path check restarts it on the same path.
  private var coreStalled = false
  // Stall restarts since a check last passed; each one doubles the failed checks the next needs.
  private var stallRestarts = 0
  private var pathSettle: Task<Void, Never>?
  // The path restart in flight, tracked by a distinct monotonic ID per restart.
  private var pathRestart = ProviderPathRestartState()
  // The switch past its point of no return: the old core's monitor is paused and the core stops next.
  private var switchCommitted: ProviderLifecycleGeneration?
  // Counts the switches that stopped the core. A path restart keeps the plan, its digest and the lifecycle
  // generation, so only this tells a core from the one that ran before it (adopt).
  private var coreStops: UInt64 = 0
#if os(macOS)
  // Tracks every in-flight post-start / post-switch moveOpenedConnections task so stop/switch
  // can cancel and quiesce all of them before the next tunnel starts.
  private var moveOpenedTasks: [UUID: Task<Void, Never>] = [:]
#endif
#if DEBUG
  private let debugFaults = ProviderDebugFaults(save: ProviderDebugFaults.save)
  private var debugSaveStop: (ProviderDebugFaults.StopReceipt) throws -> Void = ProviderDebugFaults.saveStop
#endif
  // In the host's version+build form: the Mac app warns when the system runs another copy's extension.
  private static let version: String = {
    let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
    return build.isEmpty ? short : "\(short)+\(build)"
  }()

  override init() {
    let lifecycle = ProviderLifecycleCoordinator()
    self.lifecycle = lifecycle
#if os(iOS)
    self.alerts = ProviderAlertPublisher(
      lifecycle: lifecycle,
      refreshSeconds: IOSConnectionAlerts.refreshSeconds,
      actions: .init(
        connected: { IOSConnectionAlerts.connected() },
        arm: { IOSConnectionAlerts.arm() },
        disarm: { IOSConnectionAlerts.disarm() },
        failed: { IOSConnectionAlerts.failed() },
        stopped: { IOSConnectionAlerts.stopped($0) }
      )
    )
#endif
    super.init()
    // System DNS asks the network's resolver for the names a route model lists for it. The kill switch
    // (includeAllNetworks) holds every lookup in the tunnel, so the compile leaves the step out there.
    (xray as? NativeXrayCore)?.systemDNSUnavailable = { [weak self] in
      (self?.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks ?? true
    }
    self.retryEngine = ProviderEndpointRetryEngine(
      lifecycle: lifecycle,
      runtime: runtime,
      endpointRetry: endpointRetry,
      xray: xray,
      hooks: .init(
        snapshot: { [weak self] in
          guard let self else { return nil }
          return self.backendLock.withLock {
            guard let active = self.activeConfiguration else { return nil }
            return ProviderEndpointRetryEngine.Snapshot(
              plan: active.0,
              oldCore: active.1,
              digest: self.activePlanDigest?.base64EncodedString() ?? "",
              session: self.coreStops,
              pathToken: self.pathTracker.token(),
              sleeping: self.sleeping,
              satisfied: self.pathTracker.satisfied
            )
          }
        },
        currentContext: { [weak self] generation in
          guard let self else {
            return EndpointRetryCoordinator.Context(generation: generation.rawValue, session: 0, planDigest: "", pathToken: 0)
          }
          return self.backendLock.withLock {
            EndpointRetryCoordinator.Context(
              generation: generation.rawValue,
              session: self.coreStops,
              planDigest: self.activePlanDigest?.base64EncodedString() ?? "",
              pathToken: self.pathTracker.token().version
            )
          }
        },
        isCurrent: { [weak self] generation, expectedContext, preparedPath in
          guard let self else { return false }
          return self.backendLock.withLock {
            !self.lifecycle.bridgeLost(generation) &&
              self.activePlanDigest?.base64EncodedString() ?? "" == expectedContext.planDigest &&
              self.coreStops == expectedContext.session &&
              self.pathTracker.token() == preparedPath &&
              self.pathTracker.satisfied
          }
        },
        isPathCurrent: { [weak self] generation, expectedPath in
          guard let self else { return false }
          return self.backendLock.withLock {
            !self.lifecycle.bridgeLost(generation) &&
              self.pathTracker.token() == expectedPath &&
              self.pathTracker.satisfied
          }
        },
        pathMoved: { [weak self] in
          guard let self else { return false }
          return self.backendLock.withLock { self.pathTracker.moved }
        },
        beginCoreStop: { [weak self] generation in
          guard let self else { return }
          self.backendLock.withLock {
            self.switchCommitted = generation
            self.coreStops &+= 1
          }
        },
        markSwitchCommitted: { [weak self] generation in
          guard let self else { return }
          self.backendLock.withLock {
            self.switchCommitted = generation
          }
        },
        clearSwitchCommitted: { [weak self] generation in
          guard let self else { return }
          self.backendLock.withLock {
            if self.switchCommitted == generation { self.switchCommitted = nil }
          }
        },
        commitCandidate: { [weak self] generation, plan, candidate, expectedPath in
          guard let self else { return false }
          return self.backendLock.withLock {
            guard self.lifecycle.isActive(generation),
                  !Task.isCancelled,
                  !self.lifecycle.bridgeLost(generation),
                  self.pathTracker.token() == expectedPath,
                  self.pathTracker.satisfied else {
              return false
            }
            self.pathTracker.noteCore(expectedPath)
            self.sleepClock.reset()
            self.coreStalled = false
            self.activeConfiguration = (plan, candidate)
            self.activeConfigurationEpoch &+= 1
            if self.switchCommitted == generation { self.switchCommitted = nil }
            return true
          }
        },
        noteCorePath: { [weak self] token in
          self?.noteCorePath(token)
        },
        schedulePathCheck: { [weak self] delay in
          guard let self else { return }
          self.backendLock.withLock { self.schedulePathCheck(after: delay) }
        },
        includeAllNetworks: { [weak self] in
          self?.protocolConfiguration.includeAllNetworks ?? false
        },
        enforceRoutes: { [weak self] in
          self?.protocolConfiguration.enforceRoutes ?? false
        },
        setReasserting: { [weak self] value in
          self?.reasserting = value
        },
        applySettings: { [weak self] box in
          guard let self else { throw ProviderError.startCancelled }
          try await self.apply(box.value)
        },
        launchMonitor: { [weak self] generation, attempt in
          guard let self else { return }
          _ = self.runtime.launchMonitor(generation: generation) { [weak self] in
            await self?.runMonitor(generation: generation, attempt: attempt)
          }
        },
        resolveInputs: { [weak self] plan, attempt in
          guard let self else { throw ProviderError.startCancelled }
          return try await self.resolveInputs(plan, attempt: attempt)
        },
        resolveInboundCredentials: { [weak self] plan, attempt in
          guard let self else { return nil }
          if plan.runtimeSettings.inboundAuthEnabled == true {
            guard let reference = plan.runtimeSettings.inboundCredentialRef else { return nil }
            var secret = try await ProviderLifecycleRuntime.runBlocking {
              try self.secretStore.resolve(secretRef: reference, attempt: attempt)
            }
            defer { secret.clear() }
            return try InboundCredentials(data: secret.bytes)
          }
          return self.backendLock.withLock { self.sessionCredentials }
        }
      )
    )
    self.livePolicy = ProviderLivePolicyController(
      xray: xray,
      isRunning: { [weak self] in
        guard let self else { return false }
        if case .running = self.lifecycle.state { return true }
        return false
      },
      onSelected: { [weak self] groupSlot, memberSlot in
        guard let self else { return }
        self.backendLock.withLock {
          guard let (currentPlan, prepared) = self.activeConfiguration else { return }
          var plan = currentPlan
          guard plan.applyLiveSelection(groupSlot: groupSlot, memberSlot: memberSlot) else { return }
          self.activeConfiguration = (plan, prepared)
        }
      }
    )
    self.adoptionCoordinator = ProviderAdoptionCoordinator(
      xray: xray,
      hooks: .init(
        capture: { [weak self] in
          guard let self else { return nil }
          return self.backendLock.withLock {
            guard case .running(let generation) = self.lifecycle.state,
                  let (plan, core) = self.activeConfiguration else { return nil }
            return ProviderAdoptionCoordinator.Snapshot(
              generation: generation,
              plan: plan,
              core: core,
              digest: self.activePlanDigest,
              coreStops: self.coreStops,
              configEpoch: self.activeConfigurationEpoch,
              pathToken: self.pathTracker.token(),
              pathMoved: self.pathTracker.moved
            )
          }
        },
        commit: { [weak self] captured, plan, updatedCore, digest in
          guard let self else { return false }
          return self.backendLock.withLock {
            guard self.lifecycle.state == .running(captured.generation),
                  self.activePlanDigest == captured.digest,
                  self.coreStops == captured.coreStops,
                  self.activeConfigurationEpoch == captured.configEpoch,
                  self.pathTracker.token() == captured.pathToken,
                  !self.pathTracker.moved else { return false }
            var adoptedPlan = plan
            adoptedPlan.preservingLiveSelections(from: self.activeConfiguration?.0.policy)
            self.activeConfiguration = (adoptedPlan, updatedCore)
            self.activePlanDigest = digest
            self.activeConfigurationEpoch &+= 1
            return true
          }
        }
      )
    )
  }

  override func startTunnel(
    options: [String: NSObject]?,
    completionHandler: @escaping (Error?) -> Void
  ) {
    // Peek at the switch before any boundary marker, so a failed start is recorded whole.
    if DiagnosticLog.always || (try? savedPlan())?.plan.runtimeSettings.recordDiagnostics == true {
      DiagnosticLog.start(role: "provider")
    }
    DiagnosticLog.record("provider_start")
    CoreLog.applyLevel()
    guard let generation = lifecycle.beginStart(reserving: { runtime.reserve($0) }) else {
      completionHandler(ProviderError.invalidState)
      return
    }
#if os(iOS)
    ConnectionWidgetStatus.publish(state: .connecting)
#endif
    startPathMonitor()
    let attempt = ProviderBoundaryEvidence.reset()
    guard runtime.setAttempt(attempt, generation: generation) else {
      ProviderBoundaryEvidence.finish(attempt)
      completionHandler(ProviderError.startCancelled)
      return
    }
    ProviderBoundaryEvidence.begin(.providerLifecycle, attempt: attempt)

    let launched = runtime.launchStartup(generation: generation) { [weak self] in
      guard let self else {
        completionHandler(ProviderError.startCancelled)
        return
      }
      await self.runStartup(
        generation: generation,
        attempt: attempt,
        options: options,
        completionHandler: completionHandler
      )
    }
    if !launched { completionHandler(ProviderError.startCancelled) }
  }

  override func stopTunnel(
    with reason: NEProviderStopReason,
    completionHandler: @escaping () -> Void
  ) {
    DiagnosticLog.record("provider_stop", ["reason": Int64(reason.rawValue)])
    CoreLog.persist()
#if os(iOS)
    ConnectionWidgetStatus.publish(state: .disconnected)
    if reason == .userInitiated { IOSOnDemandRestart.userStopped(); IOSConnectionAlerts.userStopped() }
    // Alert after cleanup has joined the monitor, so a late refresh cannot re-arm it.
    let cause = Self.unexpectedStopCause(reason)
    let stoppedGeneration = lifecycle.state.generation.map(ProviderLifecycleGeneration.init(rawValue:))
    let completion = {
      self.alerts.stopped(stoppedGeneration, cause: cause)
      DiagnosticLog.stop()
      // iOS may end this process next: the alert, or its removal after the user's own stop, has to be out by then.
      IOSNotifications.afterAnswers { completionHandler() }
    }
#else
    let completion = {
      DiagnosticLog.stop()
      completionHandler()
    }
#endif
    let action = lifecycle.beginStop(completion: completion)
    guard case let .cleanup(generation) = action else { return }
#if DEBUG
    debugFaults.finish("cancelled", generation: generation.rawValue)
#endif
    let detached = runtime.detach(generation)
    if let attempt = detached.attempt {
      ProviderBoundaryEvidence.begin(.providerLifecycle, attempt: attempt)
    }
    beginCleanup(generation: generation, detached: detached, startupError: nil)
  }

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    if messageData == Data("diagnostics_mark".utf8) || messageData == Data("diagnostics_flush".utf8) {
      Task {
        let recorded = (try? await DiagnosticLog.perform(messageData == Data("diagnostics_mark".utf8) ? "mark" : "flush")) != nil
        completionHandler?(try? JSONSerialization.data(withJSONObject: ["recorded": recorded]))
      }
      return
    }
#if DEBUG
    if messageData.count <= 4096,
       let object = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
       object["operation"] as? String == "debugCoreExit" {
      var armedFault: (UUID, UInt64)?
      do {
        guard object["schemaVersion"] as? Int == 1,
              let payload = object["fault"],
              case let .running(generation) = lifecycle.state,
              let core = xray as? NativeXrayCore else { throw ProviderDebugFaults.Failure.rejected }
        let request = try JSONDecoder().decode(ProviderDebugFaults.Request.self,
          from: JSONSerialization.data(withJSONObject: payload))
        guard request.action == .coreExit else { throw ProviderDebugFaults.Failure.rejected }
        try debugFaults.arm(request, instanceID: instanceID, generation: generation.rawValue,
                            now: ProcessInfo.processInfo.systemUptime)
        armedFault = (request.id, generation.rawValue)
        guard try debugFaults.consume(.coreExit, generation: generation.rawValue,
                                      now: ProcessInfo.processInfo.systemUptime) else {
          throw ProviderDebugFaults.Failure.rejected
        }
        core.injectExit()
        completionHandler?(Self.switchResponse("injected"))
      } catch {
        if let (id, generation) = armedFault { debugFaults.finish("cancelled", generation: generation, requestID: id) }
        completionHandler?(Self.switchResponse("rejected"))
      }
      return
    }
#endif
    if messageData != Data("state".utf8) {
      if messageData.count <= 256,
         let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
         request["operation"] as? String == "logs" {
        // The app may have chosen another level since this tunnel started.
        CoreLog.applyLevel()
        let lines = try? CoreLog.read(after: (request["after"] as? NSNumber)?.int64Value ?? 0)
        completionHandler?(try? JSONSerialization.data(withJSONObject: lines ?? [:]))
        return
      }
      if ProviderLivePolicyController.request(messageData) != nil {
        let controller = self.livePolicy!
        Task {
          completionHandler?(await controller.reply(to: messageData) ?? Data("{}".utf8))
        }
        return
      }
      if messageData.count <= 1024,
         let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
         request["operation"] as? String == "prepareStop" {
        prepareStop(messageData, completionHandler: completionHandler)
        return
      }
      if messageData.count <= 1024,
         let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
         request["schemaVersion"] as? Int == 1, request["operation"] as? String == "cancelSwitch",
         let text = request["operationID"] as? String, let id = UUID(uuidString: text) {
        if switchCancellation.cancel(id), case .switching(let generation) = lifecycle.state {
#if DEBUG
          debugFaults.finish("cancelled", generation: generation.rawValue, requestID: id)
#endif
          runtime.cancelStartup(generation)
        }
        completionHandler?(Self.switchResponse("cancelled"))
        return
      }
      guard messageData.count <= 96 * 1024,
            let request = try? JSONDecoder().decode(ProviderSwitchRequest.self, from: messageData),
            request.schemaVersion == 1, ["switch", "refreshPath", "adopt"].contains(request.operation),
            let plan = try? request.envelope.validatedPlan() else {
        completionHandler?(Self.switchResponse("rejected"))
        return
      }
      if request.operation == "adopt" {
        adopt(plan, digest: request.envelope.digest, completionHandler: completionHandler)
        return
      }
      let id = request.operationID ?? UUID()
      // A lost packet bridge is not replaced in place: only a new start of the tunnel recovers it.
      guard !lifecycle.currentBridgeLost else {
        completionHandler?(Self.switchResponse("quarantined"))
        return
      }
      guard switchCancellation.admit(id) else {
        completionHandler?(Self.switchResponse(switchCancellation.saturated ? "quarantined" : "rejected"))
        return
      }
      var debugGeneration: UInt64?
#if DEBUG
      if let fault = request.debugFault {
        do {
          guard [.candidateFailure, .restoreFailure].contains(fault.action), fault.id == id, request.operation == "switch",
                case let .running(generation) = lifecycle.state else { throw ProviderDebugFaults.Failure.rejected }
          try debugFaults.arm(fault, instanceID: instanceID, generation: generation.rawValue,
                              now: ProcessInfo.processInfo.systemUptime)
          debugGeneration = generation.rawValue
        } catch {
          switchCancellation.finish(id)
          completionHandler?(Self.switchResponse("rejected"))
          return
        }
      }
#endif
      let admission = lifecycle.beginSwitch(requiringRunning: debugGeneration != nil)
      guard case let .admitted(generation) = admission else {
#if DEBUG
        if let debugGeneration { debugFaults.finish("cancelled", generation: debugGeneration, requestID: id) }
#endif
        if admission == .bridgeLost || admission == .quarantined {
          switchCancellation.finish(id)
          completionHandler?(Self.switchResponse("quarantined"))
          return
        }
        // A path restart in flight gives way, or, past its commit, finishes first: this switch
        // restarts the core on the new path too.
        if debugGeneration == nil, let pending = backendLock.withLock({ () -> (restart: ProviderLifecycleGeneration, committed: Bool)? in
          guard let restart = pathRestart.yield() else { return nil }
          return (restart, switchCommitted == restart)
        }) {
          switchCancellation.release(id)
          if !pending.committed { runtime.cancelStartup(pending.restart) }
          Task { [weak self] in
            // A committed restart only has the new core to start; 5 s covers that, the 15 s bound does not.
            for _ in 0..<50 where self?.lifecycle.state == .switching(pending.restart) { try? await Task.sleep(for: .milliseconds(100)) }
            self?.handleAppMessage(messageData, completionHandler: completionHandler)
          }
          return
        }
        switchCancellation.finish(id)
        completionHandler?(Self.switchResponse("rejected"))
        return
      }
      let launched = runtime.launchStartup(generation: generation) { [weak self] in
        guard let self else {
          completionHandler?(Self.switchResponse("rejected"))
          return
        }
        let refreshOnly = request.operation == "refreshPath" &&
          self.backendLock.withLock { self.activePlanDigest == request.envelope.digest }
        let hasDebugFault: Bool
#if DEBUG
        hasDebugFault = request.debugFault != nil
#else
        hasDebugFault = false
#endif
        let code = await self.boundedSwitch(plan: plan, digest: request.envelope.digest, generation: generation, refreshOnly: refreshOnly, operationID: id,
          hasDebugFault: hasDebugFault,
          onDeadline: { self.switchCancellation.cancel(id) }, cancelled: { self.switchCancellation.isCancelled(id) })
#if os(iOS)
        let current = self.lifecycle.state
        if current == .protectedFailure(generation) || current == .quarantinedFailClosed(generation) {
          ConnectionWidgetStatus.publish(state: .connecting)
          self.alerts.failed(generation)
        } else if code == "switched" {
          ConnectionWidgetStatus.publish(state: self.runningWidgetState())
          self.alerts.connected(generation, now: ProcessInfo.processInfo.systemUptime)
        }
#endif
#if DEBUG
        if request.debugFault != nil { self.debugFaults.finish(code, generation: generation.rawValue, requestID: id) }
#endif
        self.runtime.startupFinished(generation)
        self.switchCancellation.finish(id)
        self.backendLock.withLock {
          if self.pathTracker.moved || self.coreStalled { self.schedulePathCheck() }
        }
        completionHandler?(Self.switchResponse(code, digest: request.envelope.digest))
      }
      if !launched {
#if DEBUG
        if request.debugFault != nil { debugFaults.finish("cancelled", generation: generation.rawValue, requestID: id) }
#endif
        lifecycle.finishSwitch(generation, restored: true)
        switchCancellation.finish(id)
        backendLock.withLock {
          if pathTracker.moved || coreStalled { schedulePathCheck() }
        }
        completionHandler?(Self.switchResponse("rejected"))
      }
      return
    }
    Task {
      let stops = backendLock.withLock { coreStops }
      let lifecycleState = lifecycle.state
      let utunCount = backendLock.withLock {
        if let cached = utunDiagnostic, cached.state == lifecycleState { return cached.count }
        let count = UtunDescriptorResolver.candidates().count
        utunDiagnostic = (lifecycleState, count)
        return count
      }
      let backend = currentBackend
      let counters = backend == .xrayTun ? await xray.metrics() : bridge.counters
      // What the checks found, read with the plan it is reported for after the last wait (ProviderCheckEvidence.report).
      let (shown, failover, (configurationDigest, core, group)) = await ProviderCheckEvidence.report(
        before: { self.backendLock.withLock { self.checkIdentity() } },
        failover: { await self.xray.failover() },
        snapshot: {
          self.backendLock.withLock {
            let current = self.checkIdentity()
            return (self.checkEvidence.shown(generation: lifecycleState.generation, current: current),
                    current,
                    (self.activePlanDigest?.base64EncodedString() ?? "", self.activeConfiguration?.1,
                     self.activeConfiguration.map { $0.1.runsProviderGroup(of: $0.0) } ?? false))
          }
        })
      guard lifecycle.state == lifecycleState, backendLock.withLock({ coreStops == stops }),
            !(group && lifecycleState.label == "connected" && failover == nil) else {
        completionHandler?(nil)
        return
      }
      // A provider group whose selector found no server that answers passes no traffic, unless transfers were cut off.
      let exhausted = failover?.exhausted == true && group
      let liveness = shown.transferStalled && shown.liveness != "noTraffic" ? shown.liveness : (exhausted ? "noTraffic" : shown.liveness)
      let bridgeLost = lifecycleState.generation.map {
        lifecycle.bridgeLost(ProviderLifecycleGeneration(rawValue: $0))
      } ?? false
      var response: [String: Any] = [
        "schemaVersion": 1,
        "state": lifecycleState.label,
        "instanceID": instanceID,
        "sleeping": backendLock.withLock { sleeping },
        "bridgeLost": bridgeLost,
        "resourceRecoveryRequired": bridgeLost,
        "configurationDigest": configurationDigest,
        "generation": lifecycleState.generation ?? 0,
        "counters": counters,
        "liveness": liveness.map { $0 as Any } ?? NSNull(),
        // Recovery counts it as a failed health check whatever the liveness shows.
        "transferStalled": shown.transferStalled,
        // Ends the hold on restarting a server for its stall (AutomationPolicy.transferRead).
        "transferPassed": shown.transferPassed,
        "perAppTargetUnresolved": core?.perAppTargetUnresolved ?? false,
        "endpoint": "[REDACTED]",
        "sharedKeychainResolved": runtime.sharedKeychainResolved,
        "backend": backend?.rawValue ?? "none",
        "utunCandidateCount": utunCount,
        "utunDescriptorReady": utunCount == 1,
        "extensionMemoryBytes": Self.memoryFootprint(),
        "extensionVersion": Self.version,
      ]
      // Where the core stands among its servers; the app follows it (TunnelMethodChannel.followCore).
      // A group's spent selector is a failed connection to the apps (IOSVPNController.groupExhausted).
      if case .running = lifecycleState, let failover {
        var status = failover.map
        if group { status["reserveGroup"] = true }
        status["instance"] = "\(instanceID):\(lifecycleState.generation ?? 0):\(stops)"
        response["failover"] = status
      }
      if case .running = lifecycleState, let use = core?.serverUse { response["serverUse"] = use }
      if let core, core.policyManifest != nil {
        response["hasRetryableOptionalEndpoints"] = core.hasRetryableOptionalEndpoints
        if case .running = lifecycleState, let policySnap = try? await xray.readPolicyGroups() {
          response["policySession"] = policySnap.session
          response["policyRevision"] = policySnap.revision
          response["policySequence"] = policySnap.policySequence
          response["policyGroupCount"] = policySnap.groups.count
        }
      }
      completionHandler?(try? JSONSerialization.data(withJSONObject: response))
    }
  }

  override func sleep(completionHandler: @escaping () -> Void) {
    DiagnosticLog.record("sleep")
    backendLock.withLock {
      sleeping = true
      sleepClock.sleep(at: .now)
    }
#if os(iOS)
    // A sleeping extension cannot push the pending alert back; the monitor re-arms after wake. The alert has to be
    // gone before iOS suspends this process, or it would show for a tunnel that only sleeps.
    alerts.sleep()
    IOSNotifications.afterAnswers { completionHandler() }
#else
    completionHandler()
#endif
  }
  override func wake() {
#if os(macOS)
    let mac = true
#else
    let mac = false
#endif
    let (asleep, wakePathVersion): (Duration?, UInt64) = backendLock.withLock {
      sleeping = false
      let asleep = sleepClock.wake(at: .now)
      // Pooled connections may be gone on the same path (ProviderPathCheck.movedOnWake).
      if ProviderPathCheck.movedOnWake(mac: mac, asleep: asleep) { pathTracker.markMoved() }
      // Give Wi-Fi time to reconnect after wake before acting on the pre-sleep path signature.
      schedulePathCheck(after: ProviderPathCheck.wakeSettle)
      return (asleep, pathTracker.token().version)
    }
    ProviderMonitorWake.shared.signal()
#if os(iOS)
    alerts.wake()
    if case .running = lifecycle.state {
      Task { ConnectionWidgetStatus.heartbeat(state: self.runningWidgetState(groupExhausted: await self.providerGroupExhausted())) }
    }
#endif
    DiagnosticLog.record("wake", ["asleep_s": asleep.map { $0.components.seconds } ?? -1])
    endpointRetry.triggerNow(newPathToken: wakePathVersion)
  }

  private func startPathMonitor() {
    let start = backendLock.withLock {
      defer { pathMonitorStarted = true }
      return !pathMonitorStarted
    }
    guard start else { return }
    pathMonitor.pathUpdateHandler = { [weak self] path in self?.pathChanged(path) }
    pathMonitor.start(queue: DispatchQueue(label: "elarni.provider.path"))
  }

  private func pathChanged(_ path: Network.NWPath) {
    // New connections take the preferred physical interface (the tunnel's utun is
    // `.other`). Cellular coming and going behind Wi-Fi leaves the core's connections
    // alone; any departure of the primary path, even one that returns, may not.
    let interfaces = path.availableInterfaces.filter { $0.type != .other && $0.type != .loopback }
    let satisfied = path.status == .satisfied
    // IPv4 gateways and the interface's IPv4 address tell apart two Wi-Fi networks on one
    // interface; IPv6 router advertisements and the list order change without a handoff.
    let gateways = path.gateways.compactMap { endpoint -> String? in
      if case .hostPort(.ipv4(let address), _) = endpoint { return "\(address)" }
      return nil
    }.sorted()
    let primary = interfaces.first.map { ["\($0.type):\($0.index)"] + Self.ipv4Addresses(of: $0.name) } ?? []
    let signature = satisfied ? (primary + gateways).joined(separator: ",") : ""
    DiagnosticLog.record("network_path", ["available": satisfied ? 1 : 0, "interfaces": Int64(interfaces.count),
      "ipv4": path.supportsIPv4 ? 1 : 0, "ipv6": path.supportsIPv6 ? 1 : 0, "expensive": path.isExpensive ? 1 : 0])
    let pathVersion: UInt64 = backendLock.withLock {
      pathTracker.pathChanged(signature: signature, satisfied: satisfied, running: activeConfiguration != nil)
      schedulePathCheck()
      return pathTracker.token().version
    }
    if satisfied {
      endpointRetry.triggerNow(newPathToken: pathVersion)
    }
  }

  private static func ipv4Addresses(of name: String) -> [String] {
    var list: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&list) == 0, let first = list else { return [] }
    defer { freeifaddrs(list) }
    var addresses: [String] = []
    for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
      guard let address = entry.pointee.ifa_addr, address.pointee.sa_family == sa_family_t(AF_INET),
            String(cString: entry.pointee.ifa_name) == name else { continue }
      var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
      if getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
        addresses.append(String(cString: host))
      }
    }
    return addresses.sorted()
  }

  /// Call with backendLock held.
  private func schedulePathCheck(after delay: Duration = ProviderPathCheck.settle) {
    pathSettle?.cancel()
    pathSettle = Task { [weak self] in
      do { try await Task.sleep(for: delay) } catch { return }
      self?.restartIfPathMoved()
    }
  }

  /// Call with backendLock held. Waits 12, 24, 48, then 60 s.
  private func retryPathCheck() {
    schedulePathCheck(after: pathTracker.nextRetryDelay())
  }

  private func restartIfPathMoved() {
    // A lost packet bridge ends path restarts: a switch cannot replace it, and each retry would
    // report the same failure again. The app restarts the whole tunnel instead.
    guard !lifecycle.currentBridgeLost else { return }
    let work: (plan: TunnelPlan, refreshOnly: Bool)? = backendLock.withLock {
      let plan = activeConfiguration?.0
      let check = ProviderPathCheck(sleeping: sleeping, moved: pathTracker.moved, stalled: coreStalled,
                                    satisfied: pathTracker.satisfied, running: plan != nil)
      guard let plan, check.action != .none else { return nil }
      return (plan, check.action == .tell)
    }
    guard let work else { return }
    // runSwitch restarts only the native tun2proxy backend in place; Xray's own TUN can only be told.
    guard work.plan.effectiveBackend == .nativeTun2Proxy else {
      let token = backendLock.withLock { pathTracker.token() }
      Task { [weak self] in
        if await self?.xray.socketPathChanged() == true { self?.noteCorePath(token, clearStalled: false) }
      }
      return
    }
    let plan = work.plan
    let admission = lifecycle.beginSwitch()
    guard case let .admitted(generation) = admission else {
      // A switch or refresh is running; wait for it to finish instead of counting a retry.
      // A lost bridge or quarantine cannot be recovered by a path restart.
      if admission == .rejected {
        let state = lifecycle.state
        backendLock.withLock {
          if let delay = pathTracker.delayWhenBusy(state: state) { schedulePathCheck(after: delay) }
        }
      }
      return
    }
    let restartID = backendLock.withLock { pathRestart.begin(generation) }
    DiagnosticLog.record("path_restart", ["generation": Int64(generation.rawValue), "refresh": work.refreshOnly ? 1 : 0])
    let launched = runtime.launchStartup(generation: generation) { [weak self] in
      guard let self else { return }
      self.finishPathRestart(generation, restartID: restartID,
                             code: await self.boundedSwitch(plan: plan, generation: generation,
                                                            refreshOnly: work.refreshOnly))
    }
    if !launched {
      lifecycle.finishSwitch(generation, restored: true)
      backendLock.withLock {
        _ = pathRestart.finish(restartID)
        retryPathCheck()
      }
    }
  }

  private func finishPathRestart(_ generation: ProviderLifecycleGeneration, restartID: UInt64, code: String) {
#if os(iOS)
    let current = lifecycle.state
    if current == .protectedFailure(generation) || current == .quarantinedFailClosed(generation) {
      ConnectionWidgetStatus.publish(state: .connecting)
      alerts.failed(generation)
    } else if code == "switched" {
      ConnectionWidgetStatus.publish(state: runningWidgetState())
      alerts.connected(generation, now: ProcessInfo.processInfo.systemUptime)
    }
#endif
    DiagnosticLog.record("path_restart_done", ["switched": code == "switched" ? 1 : 0])
    runtime.startupFinished(generation)
    backendLock.withLock {
      let yielded = pathRestart.finish(restartID)
      if !lifecycle.bridgeLost(generation),
         let delay = pathTracker.delayAfterRefresh(code: code, stalled: coreStalled,
                                                   yielded: yielded) {
        schedulePathCheck(after: delay)
      }
    }
  }

#if os(iOS)
  /// Stops the user did not ask for. Settings, another VPN, sleep and removal stay quiet.
  private static func unexpectedStopCause(_ reason: NEProviderStopReason) -> String? {
    switch reason {
    case .noNetworkAvailable: String(localized: "no network was available")
    case .unrecoverableNetworkChange: String(localized: "the network changed")
    case .providerFailed, .connectionFailed, .configurationFailed, .internalError: String(localized: "the connection failed")
    case .idleTimeout: String(localized: "the connection was idle")
    case .appUpdate: String(localized: "Elarni was updated")
    default: nil
    }
  }
#endif

  /// Bytes the malloc zones hold for Rust, Swift and the system frameworks; Go maps its own memory.
  private static func mallocInUse() -> Int {
    var stats = malloc_statistics_t()
    malloc_zone_statistics(nil, &stats)
    return stats.size_in_use
  }

  /// The footprint iOS holds against the extension's 50 MB limit; resident size counts shared pages too.
  private static func memoryFootprint() -> UInt64 {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(MemoryLayout.size(ofValue: info) / MemoryLayout<natural_t>.size)
    let status = withUnsafeMutablePointer(to: &info) { pointer in
      pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
        task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
      }
    }
    return status == KERN_SUCCESS ? info.phys_footprint : 0
  }

  private func runStartup(
    generation: ProviderLifecycleGeneration,
    attempt: ProviderBoundaryAttempt,
    options: [String: NSObject]? = nil,
    completionHandler: @escaping (Error?) -> Void
  ) async {
    var debugRequestID: UUID?
    do {
      try requireActive(generation)
#if DEBUG
      if let data = options?["elarniDebugFault"] as? Data {
        guard data.count <= 4096 else { throw ProviderDebugFaults.Failure.rejected }
        let request = try JSONDecoder().decode(ProviderDebugFaults.Request.self, from: data)
        guard request.action == .startupFailure else { throw ProviderDebugFaults.Failure.rejected }
        try debugFaults.arm(request, instanceID: instanceID, generation: generation.rawValue,
                            now: ProcessInfo.processInfo.systemUptime)
        debugRequestID = request.id
      }
#endif
      let plan = try loadPlan()
      let backend = plan.effectiveBackend
      var loaded = try await resolveInputs(plan, attempt: attempt) {
        self.runtime.markKeychainResolved(generation)
      }
      defer { loaded.clear() }
      var inboundCredentials: InboundCredentials?
      if plan.runtimeSettings.inboundAuthEnabled == true {
        guard let reference = plan.runtimeSettings.inboundCredentialRef else {
          throw TunnelPlanError.invalidBounds
        }
        var secret = try await ProviderLifecycleRuntime.runBlocking {
          try self.secretStore.resolve(secretRef: reference, attempt: attempt)
        }
        defer { secret.clear() }
        inboundCredentials = try InboundCredentials(data: secret.bytes)
      } else {
        func token() -> String { (0..<16).map { _ in String(format: "%02x", UInt8.random(in: .min ... .max)) }.joined() }
        let session = try InboundCredentials(data: JSONSerialization.data(
          withJSONObject: ["username": token(), "password": token()]))
        backendLock.withLock { sessionCredentials = session }
        inboundCredentials = session
      }
      defer { inboundCredentials?.clear() }
      try requireActive(generation)

      let preparedPath = backendLock.withLock { pathTracker.token() }
      let prepared = try await xray.prepare(
        plan: plan,
        endpoint: &loaded.endpoint,
        servers: loaded.servers,
        inboundCredentials: inboundCredentials,
        attempt: attempt
      )
      try requireActive(generation)
      ProviderBoundaryEvidence.begin(.tunnelSettings, attempt: attempt)
      do {
        try await apply(settings(plan, prepared))
        ProviderBoundaryEvidence.success(.tunnelSettings, attempt: attempt)
      } catch {
        ProviderBoundaryEvidence.failure(
          .tunnelSettings,
          code: .tunnelSettingsApplyFailed,
          attempt: attempt
        )
        throw error
      }
      guard lifecycle.isActive(generation), !Task.isCancelled else {
        _ = await clearSettings()
        try? await bridge.stop(deadline: .seconds(2))
        try? await xray.stop()
        throw ProviderError.startCancelled
      }

#if DEBUG
      if try debugFaults.consume(.startup, generation: generation.rawValue, now: ProcessInfo.processInfo.systemUptime) {
        throw ProviderDebugFaults.Failure.injected
      }
#endif
      try await xray.start(prepared, attempt: attempt)
      noteCorePath(preparedPath)
      guard lifecycle.isActive(generation), !Task.isCancelled else {
        try? await xray.stop()
        throw ProviderError.startCancelled
      }

      if backend == .nativeTun2Proxy {
        try await bridge.start(
          socksPort: plan.socksPort,
          mtu: plan.mtu,
          tcpMaxConnections: plan.runtimeSettings.tcpMaxConnections,
          udpMaxConnections: plan.runtimeSettings.udpMaxConnections,
          inboundCredentials: inboundCredentials,
          attempt: attempt
        )
        guard lifecycle.isActive(generation), !Task.isCancelled else {
          try? await bridge.stop(deadline: .seconds(2))
          try? await xray.stop()
          throw ProviderError.startCancelled
        }
      }

      if backend == .nativeTun2Proxy {
        ProviderBoundaryEvidence.begin(.packetPump, attempt: attempt)
        let packetPump = PacketFlowPump(flow: packetFlow, bridge: bridge) { [weak self] _ in
          self?.handlePacketBridgeFailure(generation, attempt: attempt)
        }
        guard runtime.installAndStartPump(packetPump, generation: generation) else {
          packetPump.stop()
          throw ProviderError.startCancelled
        }
        ProviderBoundaryEvidence.success(.packetPump, attempt: attempt)
      }

      setActiveBackend(backend)
      backendLock.withLock {
        activeConfiguration = (plan, prepared)
        activeConfigurationEpoch &+= 1
      }
      guard lifecycle.markRunning(generation) else { throw ProviderError.startCancelled }
      if !runtime.launchMonitor(generation: generation, operation: {
        [weak self] in
        await self?.runMonitor(generation: generation, attempt: attempt)
      }) {
        throw ProviderError.startCancelled
      }

      ProviderBoundaryEvidence.success(.providerLifecycle, attempt: attempt)
      runtime.startupFinished(generation)
      updateEndpointRetry(generation: generation, plan: plan, prepared: prepared)
#if os(iOS)
      ConnectionWidgetStatus.publish(state: runningWidgetState())
      alerts.reportStart(generation) { completionHandler(nil) }
#else
      completionHandler(nil)
      // Listed apps that were running keep their open connections outside the tunnel.
      scheduleMoveOpenedConnections(generation: generation)
#endif
    } catch {
      runtime.startupFinished(generation)
      ProviderBoundaryEvidence.finalFailure(attempt: attempt)
      if lifecycle.beginFailureCleanup(generation) {
        let detached = runtime.detach(generation)
        beginCleanup(
          generation: generation,
          detached: detached,
          startupError: error,
          startupCompletion: completionHandler,
          debugRequestID: debugRequestID
        )
      } else {
        // Stop owns cleanup now. Reporting startup failure before it drains can
        // let macOS terminate the provider before prepareStop receives its reply.
        let action = lifecycle.beginStop(expectedGeneration: generation.rawValue) {
          completionHandler(error)
        }
        if action == .rejected { completionHandler(error) }
      }
    }
  }

  private static func switchResponse(_ code: String, digest: Data? = nil) -> Data? {
    var response = ["code": code]
    if let digest { response["digest"] = digest.base64EncodedString() }
    return try? JSONSerialization.data(withJSONObject: response)
  }

  /// runSwitch within the plan's bound with the running one, which a failed switch starts again (TunnelPlan.switchSeconds).
  /// Cancelled (by the bound or `cancelled`) before it committed, the old core keeps running; after, the switch ends in a
  /// protected failure.
  private func boundedSwitch(plan: TunnelPlan, digest: Data? = nil, generation: ProviderLifecycleGeneration, refreshOnly: Bool = false,
                             operationID: UUID? = nil, hasDebugFault: Bool = false, onDeadline: @escaping () -> Bool = { true },
                             cancelled: () -> Bool = { false }) async -> String {
    let seconds = plan.switchSeconds(from: backendLock.withLock { activeConfiguration?.0 })
    let deadline = Task { [weak self] in
      do { try await Task.sleep(for: .seconds(seconds)) } catch { return }
      guard let self, onDeadline() else { return }
      self.runtime.cancelStartup(generation)
    }
    defer { deadline.cancel() }
    var code = cancelled() ? "cancelled" :
      await runSwitch(plan: plan, digest: digest, generation: generation, refreshOnly: refreshOnly, operationID: operationID, hasDebugFault: hasDebugFault)
    let committed = backendLock.withLock {
      defer { if switchCommitted == generation { switchCommitted = nil } }
      return switchCommitted == generation
    }
    if cancelled() || Task.isCancelled {
      lifecycle.finishSwitch(generation, restored: !committed)
      if committed { lifecycle.protectFailure(generation) }
      code = "cancelled"
    }
    // The bridge was lost during the switch: finishSwitch ended it in a protected failure, whatever
    // the core did, and the app restarts the tunnel.
    if lifecycle.bridgeLost(generation), lifecycle.state == .protectedFailure(generation) {
      reasserting = true
      code = "quarantined"
    }
    return code
  }

  private func runSwitch(plan: TunnelPlan, digest: Data? = nil, generation: ProviderLifecycleGeneration, refreshOnly: Bool = false, operationID: UUID? = nil, hasDebugFault: Bool = false) async -> String {
    guard !lifecycle.bridgeLost(generation) else {
      lifecycle.finishSwitch(generation, restored: false)
      return "quarantined"
    }
    let previous = backendLock.withLock { activeConfiguration }
    guard let (oldPlan, oldCore) = previous,
          oldPlan.effectiveBackend == plan.effectiveBackend,
          plan.effectiveBackend == .nativeTun2Proxy || (oldPlan.isPolicyV2 && plan.isPolicyV2),
          oldPlan.runtimeSettings.matchesForLiveSwitch(plan.runtimeSettings),
          oldPlan.socksPort == plan.socksPort, oldPlan.mtu == plan.mtu else {
      lifecycle.finishSwitch(generation, restored: true)
      return "rejected"
    }
    guard let attempt = runtime.currentAttempt else {
      lifecycle.finishSwitch(generation, restored: true)
      return "rejected"
    }
    // The core resets the connections a network change left on a dead path and keeps the rest at once;
    // the lookups below can take a while on a network that just came up, or fail on it.
    let toldPath = refreshOnly ? backendLock.withLock { pathTracker.token() } : nil
    let told = refreshOnly ? await xray.socketPathChanged() : false
    if told, let toldPath { noteCorePath(toldPath, clearStalled: false) }
    let restoring = told && oldCore.failover?.missing.isEmpty == false
    let token = restoring ? await xray.failover()?.restoreToken : nil
    var rollbackCore = oldCore
    var coreStopped = false
    var settingsAttempted = false
    let preparedPath = backendLock.withLock { pathTracker.token() }
    var candidateRoute = oldCore.checkRoute
    do {
      // Resolve/compile while the old path can still carry DNS. Rollback uses
      // the retained configuration and never depends on new DNS or Keychain work.
      let candidate = try await prepareAgain(plan, attempt: attempt)
      candidateRoute = candidate.checkRoute
      try requireActive(generation)
      let settingsChanged = plan.dnsServers != oldPlan.dnsServers || !candidate.sameEndpointAddresses(as: oldCore)
      let preparationChanged = !oldCore.preparationMatches(candidate)
      // The core keeps its connections; one that cannot be told restarts.
      if restoring {
        guard let token, await xray.failover()?.restoreToken == token else { throw NativeAdapterError.notRunning }
      }
      // The core keeps its connections only when both network exclusions and per-member preparation
      // state are identical; changed member availability under an identical exclusion union still switches.
      if refreshOnly, told, plan.secretRef == oldPlan.secretRef, !settingsChanged, !preparationChanged, !restoring {
        rearmEndpointRetry(generation)
        guard lifecycle.finishSwitch(generation, restored: true) else { return "cancelled" }
        return "unchanged"
      }
      // A reserve group's member whose name has an address again comes back to the core, which keeps the server it
      // runs on until that member passes its checks; a restart would drop a working reserve. Anything else that
      // changed restarts as before.
      if let token,
         try await Self.attemptPathRefreshRestoreMissing(
           oldPlan: oldPlan,
           plan: plan,
           oldCore: oldCore,
           candidate: candidate,
           token: token,
           xray: xray,
           includeAllNetworks: protocolConfiguration.includeAllNetworks,
           enforceRoutes: protocolConfiguration.enforceRoutes,
           holds: {
             self.lifecycle.isActive(generation) && !Task.isCancelled &&
               toldPath.map { told in self.backendLock.withLock { self.pathTracker.holds(told) } } == true
           },
           applySettings: { try await self.apply($0) },
           isStillRunning: { self.backendLock.withLock { self.activeConfiguration?.1.config == oldCore.config } },
           commitRestored: { tags, config, next in
             self.backendLock.withLock {
               // Beside an adoption, which keeps this core and reorders its request.
               guard let (current, core) = self.activeConfiguration, core.config == oldCore.config else { return }
               self.activeConfiguration = (current, core.restoring(tags, config: config, from: next))
             }
           }
         ) || (plan.secretRef == oldPlan.secretRef && !settingsChanged && !preparationChanged) {
        try requireActive(generation)
        rearmEndpointRetry(generation)
        guard lifecycle.finishSwitch(generation, restored: true) else { return "cancelled" }
        return "unchanged"
      }
      // Atomic policy routing reload fast-path: updates routing rules and PolicyManifest in place
      // without restarting Xray, recreating the packet bridge, or calling setTunnelNetworkSettings
      // when exclusions/settings are unchanged (works for both nativeTun2Proxy and macOS xrayTun).
      // Fenced against preparedPath and cancellation, tracking native mutation before the blocking invoke.
      if !hasDebugFault, !settingsChanged, !restoring, oldCore.policyManifest != nil, candidate.policyManifest != nil {
        let atomicOutcome = await ProviderAtomicReloadCoordinator.attemptReload(
          xray: xray,
          generation: generation,
          oldCore: oldCore,
          candidate: candidate,
          expectedPath: preparedPath,
          hooks: .init(
            isActive: { [weak self] gen in
              guard let self else { return false }
              return self.lifecycle.isActive(gen) && !self.lifecycle.bridgeLost(gen)
            },
            isPathCurrent: { [weak self] gen, token in
              guard let self else { return false }
              return self.backendLock.withLock {
                !self.lifecycle.bridgeLost(gen) &&
                  self.pathTracker.token() == token &&
                  self.pathTracker.satisfied
              }
            },
            markMutated: { [weak self] gen in
              self?.backendLock.withLock { self?.switchCommitted = gen }
            },
            clearMutated: { [weak self] gen in
              self?.backendLock.withLock {
                if self?.switchCommitted == gen { self?.switchCommitted = nil }
              }
            },
            commitCandidate: { [weak self] gen, token in
              guard let self else { return false }
              return self.backendLock.withLock {
                guard self.lifecycle.isActive(gen),
                      !Task.isCancelled,
                      !self.lifecycle.bridgeLost(gen),
                      self.pathTracker.token() == token,
                      self.pathTracker.satisfied else {
                  return false
                }
                self.pathTracker.noteCore(token)
                self.sleepClock.reset()
                self.coreStalled = false
                self.checkEvidence.commitSwitch(from: oldCore.checkRoute, to: candidate.checkRoute)
                self.activeConfiguration = (plan, candidate)
                if let digest { self.activePlanDigest = digest }
                self.activeConfigurationEpoch &+= 1
                if self.switchCommitted == gen { self.switchCommitted = nil }
                return true
              }
            }
          )
        )
        switch atomicOutcome {
        case .committed:
          guard lifecycle.finishSwitch(generation, restored: true, started: true) else { return "cancelled" }
          updateEndpointRetry(generation: generation, plan: plan, prepared: candidate)
          return "switched"
        case .fallbackToRestart:
          break
        case .cancelled:
          if lifecycle.bridgeLost(generation) {
            lifecycle.finishSwitch(generation, restored: false)
            lifecycle.protectFailure(generation)
            reasserting = true
            return "quarantined"
          }
          return "cancelled"
        case .pathMoved(let needsRestartRollback):
          if !needsRestartRollback {
            guard lifecycle.finishSwitch(generation, restored: true) else { return "cancelled" }
            backendLock.withLock { schedulePathCheck(after: .zero) }
            return "restored"
          }
          if plan.effectiveBackend != .nativeTun2Proxy {
            // Xray owns the TUN device and atomic rollback failed: fail closed (never report restored).
            lifecycle.finishSwitch(generation, restored: false)
            lifecycle.protectFailure(generation)
            reasserting = true
            backendLock.withLock { schedulePathCheck(after: .zero) }
            return "restore_failed"
          }
          rollbackCore = await runtime.pauseMonitor(generation) {
            backendLock.withLock { activeConfiguration?.1 ?? oldCore }
          }
          reasserting = true
          backendLock.withLock {
            switchCommitted = generation
            coreStops &+= 1
          }
          coreStopped = true
          throw ProviderError.atomicReloadPathMoved
        }
      }
      guard plan.effectiveBackend == .nativeTun2Proxy else {
        guard lifecycle.finishSwitch(generation, restored: true) else { return "cancelled" }
        return "rejected"
      }
      // A full refresh can change a second address as well as a missing one.
      // Keep that fallback bound to the same lookup, including while stopping the old core.
      func requireLookupPath() throws {
        if let toldPath, !backendLock.withLock({ pathTracker.token() == toldPath }) {
          throw NativeAdapterError.notRunning
        }
      }
      // Validate/build candidate network settings BEFORE stopping the old core or mutating active routes.
      let candidateSettings = settingsChanged ? try settings(plan, candidate) : nil
      try backendLock.withLock {
        if let toldPath, pathTracker.token() != toldPath { throw NativeAdapterError.notRunning }
        switchCommitted = generation
        coreStops &+= 1
      }
      rollbackCore = await runtime.pauseMonitor(generation) {
        backendLock.withLock { activeConfiguration?.1 ?? oldCore }
      }
      backendLock.withLock { checkEvidence.commitSwitch(from: rollbackCore.checkRoute, to: candidateRoute) }
      try requireActive(generation)
      let routesChanged = plan.dnsServers != oldPlan.dnsServers ||
        routeExclusions(candidate).sorted() != routeExclusions(rollbackCore).sorted()
      let nextSettings: NEPacketTunnelNetworkSettings?
      if routesChanged {
        nextSettings = try candidateSettings ?? settings(plan, candidate)
      } else {
        nextSettings = nil
      }
      reasserting = true
      coreStopped = true
      try await xray.stop()
      try requireActive(generation)
      // Keep installed routes when only the core changes. If settings differ,
      // replace them completely and restore even after a partially failed apply.
      try requireLookupPath()
      if let nextSettings {
        settingsAttempted = true
        try await apply(nextSettings)
      }
      try requireActive(generation)
#if DEBUG
      if try debugFaults.consume(.candidate, generation: generation.rawValue, operationID: operationID,
                                now: ProcessInfo.processInfo.systemUptime) {
        throw ProviderDebugFaults.Failure.injected
      }
#endif
      try requireLookupPath()
      // Bind core path to the token captured before preparation (or toldPath) so a mid-switch move keeps `moved == true`.
      let startPath = toldPath ?? preparedPath
      try await xray.start(candidate, attempt: attempt)
      try requireLookupPath()
      noteCorePath(startPath)
      try requireActive(generation)
      backendLock.withLock {
        activeConfiguration = (plan, candidate)
        if let digest { activePlanDigest = digest }
        activeConfigurationEpoch &+= 1
        checkEvidence.commitSwitch(from: rollbackCore.checkRoute, to: candidateRoute)
      }
      guard lifecycle.finishSwitch(generation, restored: true, started: true) else { return "cancelled" }
      reasserting = false
      _ = runtime.launchMonitor(generation: generation) { [weak self] in
        await self?.runMonitor(generation: generation, attempt: attempt)
      }
      updateEndpointRetry(generation: generation, plan: plan, prepared: candidate)
#if os(macOS)
      // A new core starts a new connections list.
      scheduleMoveOpenedConnections(generation: generation)
#endif
      return "switched"
    } catch {
      guard lifecycle.isActive(generation), !Task.isCancelled else { return "cancelled" }
      if coreStopped {
        var stopConfirmed = false
        do {
          try await xray.stop()
          stopConfirmed = true
          try requireActive(generation)
          if settingsAttempted {
            try await apply(settings(oldPlan, rollbackCore))
          }
          try requireActive(generation)
#if DEBUG
          if try debugFaults.consume(.restoration, generation: generation.rawValue, operationID: operationID,
                                    now: ProcessInfo.processInfo.systemUptime) {
            throw ProviderDebugFaults.Failure.injected
          }
#endif
          backendLock.withLock { checkEvidence.commitSwitch(from: rollbackCore.checkRoute, to: candidateRoute) }
          let restorePath = toldPath ?? preparedPath
          try await xray.start(rollbackCore, attempt: attempt)
          noteCorePath(restorePath)
          try requireActive(generation)
        } catch {
          guard lifecycle.isActive(generation), !Task.isCancelled else { return "cancelled" }
          // Keep the provider and routes installed until an explicit stop.
          lifecycle.finishSwitch(generation, restored: false, quarantined: !stopConfirmed)
          return stopConfirmed ? "restore_failed" : "quarantined"
        }
      }
      let unchanged = !coreStopped && refreshOnly && told && plan.secretRef == oldPlan.secretRef
      if unchanged { rearmEndpointRetry(generation) }
      guard lifecycle.finishSwitch(generation, restored: true, started: coreStopped) else { return "cancelled" }
      // A switch from a protected failure that failed before stopping the core leaves that failure.
      reasserting = lifecycle.state != .running(generation)
      if coreStopped {
        backendLock.withLock {
          if switchCommitted == generation { switchCommitted = nil }
        }
        _ = runtime.launchMonitor(generation: generation) { [weak self] in
          await self?.runMonitor(generation: generation, attempt: attempt)
        }
        if lifecycle.state == .running(generation) {
          // Rollback incremented `coreStops`; rebind endpoint recovery to the restored session.
          updateEndpointRetry(generation: generation, plan: oldPlan, prepared: rollbackCore)
        }
      }
      if case ProviderError.atomicReloadPathMoved = error {
        backendLock.withLock { schedulePathCheck(after: .zero) }
      }
      if !coreStopped {
        if unchanged { return "unchanged" }
        if error is KeychainError { return "missing_credentials" }
        if case NativeAdapterError.resolutionFailed = error { return "resolution_failed" }
        return "invalid_configuration"
      }
      return "restored"
    }
  }

  /// The addresses `core` takes out of the tunnel's routes with this tunnel's protection.
  private func routeExclusions(_ core: PreparedXray) -> [String] {
    core.routeExclusions(includeAllNetworks: protocolConfiguration.includeAllNetworks,
                         enforceRoutes: protocolConfiguration.enforceRoutes)
  }

  /// The tunnel's settings for `core`, which runs `plan`, with this protection.
  static func settings(_ plan: TunnelPlan, _ core: PreparedXray,
                       includeAllNetworks: Bool, enforceRoutes: Bool) throws -> NEPacketTunnelNetworkSettings {
    try TunnelSettingsFactory.make(
      plan: plan,
      excludedEndpointAddresses: core.routeExclusions(includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes),
      keepDiscovery: includeAllNetworks,
      // Where no address is excluded, only the core tells whether it has a server to dial.
      allowEmptyEndpoints: !core.addresses.isEmpty || core.readiness?.requiresDefaultProxy == false,
      resolversOnly: core.resolversOnly
    )
  }
  private func settings(_ plan: TunnelPlan, _ core: PreparedXray) throws -> NEPacketTunnelNetworkSettings {
    try Self.settings(plan, core, includeAllNetworks: protocolConfiguration.includeAllNetworks,
                      enforceRoutes: protocolConfiguration.enforceRoutes)
  }

  /// `plan` prepared again for the core that runs it: its secrets read and its servers' addresses looked up now.
  private func prepareAgain(_ plan: TunnelPlan, attempt: ProviderBoundaryAttempt) async throws -> PreparedXray {
    var loaded = try await resolveInputs(plan, attempt: attempt)
    defer { loaded.clear() }
    var credentials: InboundCredentials?
    if plan.runtimeSettings.inboundAuthEnabled == true {
      guard let reference = plan.runtimeSettings.inboundCredentialRef else {
        throw TunnelPlanError.invalidBounds
      }
      var secret = try await ProviderLifecycleRuntime.runBlocking {
        try self.secretStore.resolve(secretRef: reference, attempt: attempt)
      }
      defer { secret.clear() }
      credentials = try InboundCredentials(data: secret.bytes)
    } else {
      // The bridge keeps the login it started with.
      credentials = backendLock.withLock { sessionCredentials }
      guard credentials != nil else { throw TunnelPlanError.invalidBounds }
    }
    defer { credentials?.clear() }
    return try await xray.prepare(
      plan: plan, endpoint: &loaded.endpoint, servers: loaded.servers, inboundCredentials: credentials, attempt: attempt
    )
  }

  static func samePolicyManifestIgnoringConfigDigest(_ lhs: Data?, _ rhs: Data?) -> Bool {
    PreparedXray.samePolicyManifestIgnoringConfigDigest(lhs, rhs)
  }

  static func attemptPathRefreshRestoreMissing(
    oldPlan: TunnelPlan,
    plan: TunnelPlan,
    oldCore: PreparedXray,
    candidate: PreparedXray,
    token: String,
    xray: XrayCore,
    includeAllNetworks: Bool,
    enforceRoutes: Bool,
    holds: () -> Bool,
    applySettings: (NEPacketTunnelNetworkSettings) async throws -> Void,
    isStillRunning: () -> Bool,
    commitRestored: ([String], String, PreparedXray) -> Void
  ) async throws -> Bool {
    guard plan.secretRef == oldPlan.secretRef,
          plan.dnsServers == oldPlan.dnsServers,
          samePolicyManifestIgnoringConfigDigest(oldCore.policyManifest, candidate.policyManifest) else {
      return false
    }
    return try await restoreMissing(
      plan: oldPlan,
      running: oldCore,
      next: candidate,
      onlyMissing: true,
      token: token,
      xray: xray,
      includeAllNetworks: includeAllNetworks,
      enforceRoutes: enforceRoutes,
      holds: holds,
      applySettings: applySettings,
      isStillRunning: isStillRunning,
      commitRestored: commitRestored
    )
  }

  static func restoreMissing(
    plan: TunnelPlan,
    running: PreparedXray,
    next: PreparedXray,
    onlyMissing: Bool,
    token: String,
    xray: XrayCore,
    includeAllNetworks: Bool,
    enforceRoutes: Bool,
    holds: () -> Bool,
    applySettings: (NEPacketTunnelNetworkSettings) async throws -> Void,
    isStillRunning: () -> Bool,
    commitRestored: ([String], String, PreparedXray) -> Void
  ) async throws -> Bool {
    func object(_ config: String) -> [String: Any]? {
      (try? JSONSerialization.jsonObject(with: Data(config.utf8))) as? [String: Any]
    }
    guard let failover = running.failover, !failover.missing.isEmpty,
          let ran = object(running.config), let coming = object(next.config),
          let back = failover.restoring(running: ran, next: coming, nextFailover: next.failover),
          back.same || !onlyMissing else { return false }
    guard !token.isEmpty, await xray.failover()?.restoreToken == token else { throw NativeAdapterError.notRunning }
    let config = String(decoding: try JSONSerialization.data(withJSONObject: back.config, options: [.sortedKeys]), as: UTF8.self)
    let restored = running.restoring(back.tags, config: config, from: next)
    if onlyMissing && !restored.sameEndpointAddresses(as: next) { return false }
    let excluded = restored.routeExclusions(includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes)
    let changed = excluded != running.routeExclusions(includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes).sorted()
    let outbounds = try back.outbounds.map { try JSONSerialization.data(withJSONObject: $0) }
    do {
      guard holds() else { throw CancellationError() }
      if changed {
        try await applySettings(settings(plan, restored, includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes))
        guard holds() else { throw CancellationError() }
      }
      try await xray.restoreFailover(outbounds, token: token)
    } catch {
      if changed, isStillRunning() {
        try await applySettings(settings(plan, running, includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes))
      }
      throw error
    }
    commitRestored(back.tags, config, next)
    DiagnosticLog.record("core_servers_restored", ["count": Int64(back.tags.count)])
    return true
  }

  /// Gives the running core the members of its reserve group that have an address in `next`, the running plan
  /// prepared again (PreparedFailover.restoring), with no restart: the addresses that leave the tunnel's routes
  /// for them (PreparedXray.routeExclusions) do so first, and the core checks each before it moves traffic there. With `onlyMissing`, only when nothing else in `next` changed.
  /// `holds`: whether the lookups are still the running core's, on the network it was told of; checked before the
  /// tunnel's settings change and before the core takes the members. False when none came back.
  private func restoreMissing(plan: TunnelPlan, running: PreparedXray, next: PreparedXray, onlyMissing: Bool, token: String,
                              holds: () -> Bool) async throws -> Bool {
    try await Self.restoreMissing(
      plan: plan,
      running: running,
      next: next,
      onlyMissing: onlyMissing,
      token: token,
      xray: xray,
      includeAllNetworks: protocolConfiguration.includeAllNetworks,
      enforceRoutes: protocolConfiguration.enforceRoutes,
      holds: holds,
      applySettings: { try await self.apply($0) },
      isStillRunning: { self.backendLock.withLock { self.activeConfiguration?.1.config == running.config } },
      commitRestored: { tags, config, next in
        self.backendLock.withLock {
          // Beside an adoption, which keeps this core and reorders its request.
          guard let (current, core) = self.activeConfiguration, core.config == running.config else { return }
          self.activeConfiguration = (current, core.restoring(tags, config: config, from: next))
        }
      }
    )
  }

  /// The running core asked again for its reserve group's names that had no address: whatever has one now comes back.
  private func restoreMissing(generation: ProviderLifecycleGeneration, attempt: ProviderBoundaryAttempt, token: String) async {
    // On a network the core was not told of yet, the path refresh that comes restores them.
    let read = backendLock.withLock { (activeConfiguration, coreStops, pathTracker.token()) }
    let holds = { [self] in
      lifecycle.state == .running(generation) && !Task.isCancelled &&
        backendLock.withLock { coreStops == read.1 && pathTracker.holds(read.2) }
    }
    guard holds(), let (plan, running) = read.0, running.failover?.missing.isEmpty == false,
          let next = try? await prepareAgain(plan, attempt: attempt), holds() else { return }
    do {
      _ = try await restoreMissing(plan: plan, running: running, next: next, onlyMissing: false, token: token, holds: holds)
    } catch {
      DiagnosticLog.record("core_servers_restore_failed")
    }
  }

  // Waits up to 30 s while idle; core notifications and wake() end the wait early (see ProviderMonitorWake).
  private func runMonitor(generation: ProviderLifecycleGeneration, attempt: ProviderBoundaryAttempt) async {
    let transferRunner = ProviderTransferCheck.Runner()
    await transferRunner.withCancellation { await runMonitorLoop(generation: generation, attempt: attempt, transferRunner: transferRunner) }
  }

  private func runMonitorLoop(generation: ProviderLifecycleGeneration, attempt: ProviderBoundaryAttempt,
                              transferRunner: ProviderTransferCheck.Runner) async {
    guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
    var tracker = ProviderLiveness()
    var transfer = ProviderTransferCheck()
    transfer.started(at: ProcessInfo.processInfo.systemUptime)
    backendLock.withLock { checkEvidence.transfer(confirmed: false, passed: false, generation: generation.rawValue, on: checkIdentity()) }
#if os(iOS)
    var lastWidgetHeartbeat: TimeInterval = 0
    // A reserve group whose core has no server that answers shows as not connected until the core has one again.
    var groupExhausted = false
#endif
    ProviderMonitorWake.shared.reset()
    var delay = ProviderMonitorWake.pace
    // The core's count of its requests for its missing members' names (ProviderFailoverStatus.resolve).
    var resolveSeen: (token: String, request: UInt64)?
    while !Task.isCancelled {
      await ProviderMonitorWake.shared.wait(seconds: delay)
      guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
      let now = ProcessInfo.processInfo.systemUptime
#if os(iOS)
      let exhausted = await providerGroupExhausted()
      if exhausted != groupExhausted, lifecycle.state == .running(generation) {
        groupExhausted = exhausted
        lastWidgetHeartbeat = now
        ConnectionWidgetStatus.publish(state: runningWidgetState(groupExhausted: exhausted), nowUptime: now)
      }
      if now - lastWidgetHeartbeat >= ConnectionWidgetStatus.heartbeatInterval {
        lastWidgetHeartbeat = now
        switch lifecycle.state {
        case .running(generation):
          ConnectionWidgetStatus.heartbeat(state: runningWidgetState(groupExhausted: groupExhausted), nowUptime: now)
        case .protectedFailure(generation), .quarantinedFailClosed(generation):
          ConnectionWidgetStatus.heartbeat(state: .connecting, nowUptime: now)
        default:
          break
        }
      }
#endif
      var probed = false
      // A core with an XDNS outbound is checked through the plan's own outbound, or not at all (CoreCheckRoute).
      let route = xray.checkRoute
      if tracker.due(at: now), !backendLock.withLock({ sleeping }),
         tracker.needsProbe(uplink: await xray.metrics()["uplinkBytes"] ?? 0, at: now) {
        guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
        probed = true
        let begun = backendLock.withLock { checkIdentity() }
        let passed = begun.route == .unattributable ? false : await ProviderLiveness.passes(core: xray)
        guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
        let uplink = await xray.metrics()["uplinkBytes"] ?? 0, checkedAt = ProcessInfo.processInfo.systemUptime
        guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
        // A core that moves to another server by itself is not restarted for the one that fails.
        let selects = passed || begun.route == .unattributable ? false : await coreSelects()
        guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
        // Published in one step after the last wait. No check, or one that began on another core, path or route, says
        // nothing of an XDNS core: no success, no failure, no restart.
        let (verified, stalled) = backendLock.withLock { () -> (Bool, Bool) in
          let current = checkIdentity()
          guard begun.route != .unattributable, begun.holds(for: current) else {
            tracker.unverified(uplink: uplink, at: checkedAt)
            checkEvidence.liveness(nil, generation: generation.rawValue, on: current)
            return (false, false)
          }
          tracker.record(passed: passed, uplink: uplink, at: checkedAt, on: current)
          checkEvidence.liveness(tracker.state, generation: generation.rawValue, on: current)
          let failures = tracker.failures
          if passed {
            coreStalled = false
            stallRestarts = 0
            return (true, false)
          }
          // Two failed checks in a row restart the core as a path change does; after each restart
          // that did not help, twice as many, up to 16 (checks run a minute apart, while traffic leaves).
          guard !selects, !coreStalled, failures >= 2 << min(stallRestarts, 3) else { return (true, false) }
          coreStalled = true
          stallRestarts += 1
          schedulePathCheck(after: .zero)
          return (true, true)
        }
        if verified, !passed { transfer.noTraffic() }
        if stalled { DiagnosticLog.record("core_stalled", ["failures": Int64(tracker.failures)]) }
      }
      // A reserve group's member whose name had no address: the core asks for its name again on a schedule, at once
      // after a network change or a wake, and the member comes back without a restart once it has one.
      if !backendLock.withLock({ sleeping }), let status = await xray.failover(), status.missing, status.resolve > 0,
         let token = status.restoreToken, resolveSeen?.token != token || resolveSeen?.request != status.resolve {
        resolveSeen = (token, status.resolve)
        await restoreMissing(generation: generation, attempt: attempt, token: token)
        guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
      }
      // A core that changes servers by itself checks their transfers itself. What this loop found of the
      // server that was in use says nothing of the one the core is on once it has none left to move to:
      // the checks start over, and one still running is not waited for.
      guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
      let selects = await coreSelects()
      guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
      if selects {
        transferRunner.cancelCurrent()
        transfer.started(at: now)
        backendLock.withLock { checkEvidence.transfer(confirmed: false, passed: false, generation: generation.rawValue, on: checkIdentity()) }
      }
      // A transfer check runs beside this loop (see ProviderTransferCheck); this pass takes the verdict of
      // one that ended since the last.
      if let verdict = transfer.takeVerdict() {
        let uplink = await xray.metrics()["uplinkBytes"] ?? 0, checkedAt = ProcessInfo.processInfo.systemUptime
        guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
        // Published in one step after the last wait, for what the check began on (ProviderTransferCheck.record).
        backendLock.withLock {
          let current = checkIdentity()
          _ = transfer.record(verdict: verdict, uplink: uplink, at: checkedAt, on: current)
          checkEvidence.transfer(confirmed: transfer.confirmed, passed: transfer.passed, generation: generation.rawValue, on: current)
        }
      }
      // About 100 KB, so none starts in a round that ran a liveness check.
      if !probed, route != .unattributable, !ProviderTransferCheck.targets.isEmpty, transfer.due(at: now),
         !backendLock.withLock({ sleeping }), !selects {
        guard await transferRunner.startIfNeeded(transfer: &transfer, core: xray, at: now,
                                                 isActive: { lifecycle.isActive(generation) },
                                                 identity: { backendLock.withLock { checkIdentity() } }) else { return }
      }
      if DiagnosticLog.isCollecting {
        let counters = currentBackend == .xrayTun ? await xray.metrics() : bridge.counters
        guard !Task.isCancelled, lifecycle.isActive(generation) else { return }
        var diagnostic: [String: Int64] = ["generation": Int64(generation.rawValue), "memory_bytes": Int64(Self.memoryFootprint()), "malloc_bytes": Int64(Self.mallocInUse()), "sleeping": backendLock.withLock { sleeping ? 1 : 0 }]
        let allowed = ["packetsIn": "packets_in", "packetsOut": "packets_out", "bytesIn": "bytes_in", "bytesOut": "bytes_out", "malformed": "malformed", "overflows": "overflows", "uplinkBytes": "uplink_bytes", "downlinkBytes": "downlink_bytes", "activeTcpSessions": "tcp_sessions", "activeUdpSessions": "udp_sessions", "droppedTcpSessions": "dropped_tcp_sessions", "droppedUdpSessions": "dropped_udp_sessions"]
        for (key, value) in counters {
          if let name = allowed[key] { diagnostic[name] = Int64(clamping: value) }
        }
        DiagnosticLog.record("runtime_metrics", diagnostic)
      }
#if os(iOS)
      alerts.refreshIfDue(generation, now: ProcessInfo.processInfo.systemUptime)
#endif
      // A sleeping tunnel is not asked; an exit while asleep shows at the first check after wake.
      if !backendLock.withLock({ sleeping }) {
        // The generation fails first, then its core is stopped when it explicitly reported stopped, as one
        // whose TUN failed still serves its proxies; routes and packet ownership are retained until recovery
        // or explicit stop.
        let keepMonitoring = await ProviderCoreLoss.checkPass(
          core: xray,
          lifecycle: lifecycle,
          generation: generation
        ) {
          ProviderBoundaryEvidence.failure(
            .libXrayState,
            code: .libXrayNotRunning,
            attempt: attempt
          )
          ProviderBoundaryEvidence.finalFailure(attempt: attempt)
          reasserting = true
#if os(iOS)
          ConnectionWidgetStatus.publish(state: .connecting)
          alerts.failed(generation)
#endif
#if DEBUG
          debugFaults.finish("coreExited", generation: generation.rawValue)
#endif
        }
        if !keepMonitoring { return }
      }
      let time = ProcessInfo.processInfo.systemUptime
      let asleep = backendLock.withLock { sleeping }
      delay = ProviderMonitorWake.delay(
        busy: DiagnosticLog.isCollecting || transfer.running || lifecycle.state != .running(generation),
        // A sleeping tunnel starts no check; wake() ends the wait.
        due: asleep ? [] : [tracker.nextDue(at: time),
                            selects || route == .unattributable || ProviderTransferCheck.targets.isEmpty ? nil
                              : transfer.nextDue(at: time)],
        now: time,
        since: now)
    }
  }

  /// The pump saw this generation's packet bridge stop. The loss is latched while the generation
  /// still owns the bridge, also in a protected failure (see `recordBridgeLoss`); a stop or a later
  /// generation ignores it.
  private func handlePacketBridgeFailure(_ generation: ProviderLifecycleGeneration, attempt: ProviderBoundaryAttempt) {
    guard let found = lifecycle.recordBridgeLoss(generation, onAccepted: { _ in
      // Record before startup can see the latch fail markRunning and finalize the attempt.
      ProviderBoundaryEvidence.failure(.packetPump, code: .packetPumpRuntimeFailed, attempt: attempt)
    }) else { return }
    ProviderBoundaryEvidence.finalFailure(attempt: attempt)
    // A startup in flight then fails at markRunning, and a switch ends in a protected failure that
    // boundedSwitch reports; cancelling ends either without waiting for its next step.
    runtime.cancelStartup(generation)
    guard found == .running(generation) else { return }
    reasserting = true
#if os(iOS)
    ConnectionWidgetStatus.publish(state: .connecting)
    alerts.failed(generation)
#endif
  }

  private func prepareStop(_ message: Data, completionHandler: ((Data?) -> Void)?) {
    struct Request: Decodable {
      let schemaVersion: Int
      let operation: String
      let instanceID: String
      let generation: UInt64
    }
    guard message.count <= 1024,
          let request = try? JSONDecoder().decode(Request.self, from: message),
          request.schemaVersion == 1, request.operation == "prepareStop",
          request.instanceID == instanceID else {
      completionHandler?(Self.switchResponse("rejected"))
      return
    }
    let action = lifecycle.beginStop(expectedGeneration: request.generation) {
      completionHandler?(try? JSONSerialization.data(withJSONObject: [
        "code": self.lifecycle.state == .idle ? "stopped" : "quarantined",
        "instanceID": self.instanceID, "generation": request.generation,
      ]))
    }
    switch action {
    case .cleanup(let generation):
      // Drain owners while the OS still retains the tunnel's network settings.
      beginCleanup(generation: generation, detached: runtime.detach(generation), startupError: nil)
    case .rejected:
      completionHandler?(Self.switchResponse("rejected"))
    case .joined, .completed:
      break
    }
  }

  private func beginCleanup(
    generation: ProviderLifecycleGeneration,
    detached: ProviderDetachedResources,
    startupError: Error?,
    startupCompletion: ((Error?) -> Void)? = nil,
    debugRequestID: UUID? = nil
  ) {
    // Capture and cancel all in-flight retry loop tasks synchronously so cleanup joins them
    // before running the final native stop (preventing late retry startup from outliving shutdown).
    let pendingRetryTasks = retryEngine.captureAndCancelRetries()
    backendLock.withLock {
      pathSettle?.cancel()
      pathSettle = nil
    }
    let requiresSettingsRollback = startupError != nil
    ProviderLifecycleRuntime.cleanup(
      detached: detached,
      clearSettings: {
        guard requiresSettingsRollback else { return true }
        return await self.clearSettings(attempt: detached.attempt)
      },
      stopBridge: {
        do {
          try await self.bridge.stop(deadline: .seconds(2))
          return true
        } catch {
          if let attempt = detached.attempt {
            ProviderBoundaryEvidence.failure(
              .providerLifecycle,
              code: .providerBridgeStopFailed,
              attempt: attempt
            )
          }
          return false
        }
      },
      stopXray: {
        await self.retryEngine.joinRetriesAndStopXray(
          pendingRetryTasks: pendingRetryTasks,
          attempt: detached.attempt,
          beforeStop: {
#if os(macOS)
            self.backendLock.withLock {
              let tasks = Array(self.moveOpenedTasks.values)
              self.moveOpenedTasks.removeAll()
              return tasks
            }
#else
            return []
#endif
          }
        )
      },
      completion: { ownersRemain in
        if let attempt = detached.attempt {
          if ownersRemain {
            ProviderBoundaryEvidence.failure(
              .providerLifecycle,
              code: .providerStopDeadlineExceeded,
              attempt: attempt
            )
            ProviderBoundaryEvidence.finalFailure(attempt: attempt)
          } else if startupError == nil {
            ProviderBoundaryEvidence.success(.providerLifecycle, attempt: attempt)
          }
          ProviderBoundaryEvidence.finish(attempt)
        }
#if DEBUG
        if !ownersRemain, startupError == nil, self.lifecycle.state == .stopping(generation),
           let instance = UUID(uuidString: self.instanceID) {
          // All tunnel owners are confirmed stopped. Persist before notifying the
          // OS; further provider execution after that callback is not guaranteed.
          try? self.debugSaveStop(.init(instanceID: instance, generation: generation.rawValue,
            completedAtMs: Int64((Date().timeIntervalSince1970 * 1000).rounded(.up))))
        }
#endif
        self.setActiveBackend(nil)
        self.endpointRetry.cancel()
        self.backendLock.withLock {
          self.activeConfiguration = nil
          self.activePlanDigest = nil
          self.activeConfigurationEpoch &+= 1
          self.pathSettle?.cancel()
          self.pathSettle = nil
          self.pathRestart.reset()
          self.switchCommitted = nil
          self.coreStops &+= 1
          self.checkEvidence = ProviderCheckEvidence()
          self.pathTracker.reset()
          self.sleepClock = ProviderSleepClock()
          self.coreStalled = false
          self.stallRestarts = 0
          self.sessionCredentials?.clear()
          self.sessionCredentials = nil
#if os(macOS)
          for task in self.moveOpenedTasks.values { task.cancel() }
          self.moveOpenedTasks.removeAll()
#endif
        }
        self.xray.clearPreparedCache()
        self.switchCancellation.reset()
#if os(iOS)
        ConnectionWidgetStatus.publish(state: .disconnected)
#endif
#if DEBUG
        self.debugFaults.finish(ownersRemain ? "cleanupFailed" : (startupError == nil ? "stopped" : "startupFailed"),
                               generation: generation.rawValue, requestID: debugRequestID)
#endif
        self.lifecycle.finishStop(generation, ownersRemain: ownersRemain)
        startupCompletion?(startupError)
      }
    )
  }

#if os(macOS)
  private func scheduleMoveOpenedConnections(generation: ProviderLifecycleGeneration) {
    let id = UUID()
    let xray = self.xray
    let task = Task { [weak self] in
      defer {
        self?.backendLock.withLock { _ = self?.moveOpenedTasks.removeValue(forKey: id) }
      }
      guard let self, !Task.isCancelled, self.lifecycle.isActive(generation) else { return }
      await xray.moveOpenedConnections { [weak self] in
        guard let self else { return false }
        return self.lifecycle.isActive(generation)
      }
    }
    backendLock.withLock { moveOpenedTasks[id] = task }
  }
#endif

  /// The core just opened its connections on `token`, or was told about it.
  private func noteCorePath(_ token: ProviderPathTracker.Token, clearStalled: Bool = true) {
    backendLock.withLock {
      pathTracker.noteCore(token)
      sleepClock.reset()
      if clearStalled { coreStalled = false }
    }
  }

  /// Call with backendLock held. What a check now would speak for (ProviderCheckIdentity).
  private func checkIdentity() -> ProviderCheckIdentity {
    ProviderCheckIdentity(core: coreStops, path: pathTracker.token(), route: xray.checkRoute)
  }

  private func requireActive(_ generation: ProviderLifecycleGeneration) throws {
    guard lifecycle.isActive(generation), !Task.isCancelled else {
      throw ProviderError.startCancelled
    }
  }

  /// Incrementally loads primary, per-app, policy, and optional failover Keychain secrets while
  /// enforcing the active-policy combined input budget BEFORE reading remaining secrets.
  private func resolveInputs(
    _ plan: TunnelPlan,
    attempt: ProviderBoundaryAttempt,
    onPrimaryResolved: (() -> Void)? = nil
  ) async throws -> TunnelPlanInputLoader.LoadedInputs {
    try await TunnelPlanInputLoader.load(
      plan: plan,
      secretStore: secretStore,
      attempt: attempt,
      budget: .current,
      routingContainer: { TunnelPlan.routingContainer },
      onPrimaryResolved: onPrimaryResolved
    )
  }

  /// Arms or cancels F3 stable-network retry backoff whenever the running configuration has
  /// failed optional policy/backup endpoints.
  private func updateEndpointRetry(generation: ProviderLifecycleGeneration, plan: TunnelPlan, prepared: PreparedXray) {
    retryEngine.update(generation: generation, plan: plan, prepared: prepared)
  }

  /// Starts a retry again that ended during a switch which leaves the running core as it is. Call before finishSwitch:
  /// afterwards a retry may already be replacing the core, and arming would cancel it half way.
  private func rearmEndpointRetry(_ generation: ProviderLifecycleGeneration) {
    guard let (plan, core) = backendLock.withLock({ activeConfiguration }) else { return }
    updateEndpointRetry(generation: generation, plan: plan, prepared: core)
  }

  /// Whether the core changes servers by itself now: its selector runs and has a server that answers.
  /// The provider's restart of a core that passes no traffic and its own transfer checks wait meanwhile.
  private func coreSelects() async -> Bool {
    if backendLock.withLock({ activeConfiguration?.1.failover?.reserve.isEmpty == false }) { return true }
    return await xray.failover().map { !$0.exhausted } ?? false
  }

  /// A provider's reserve group whose core found no server that answers: its core runs on and keeps looking.
  private func providerGroupExhausted() async -> Bool {
    guard backendLock.withLock({ activeConfiguration?.1.failover?.reserve.isEmpty == false }) else { return false }
    return await xray.failover()?.exhausted == true
  }
#if os(iOS)
  /// What the widget shows of a tunnel that runs.
  private func runningWidgetState(groupExhausted: Bool = false) -> ConnectionWidgetStatus.State {
    ConnectionWidgetStatus.state([.connected], groupExhausted: groupExhausted,
                                 serverUnused: backendLock.withLock { activeConfiguration?.1.serverUse == "unused" })
  }
#endif

  /// The app's plan for the server the core moved to by itself becomes the running plan, with
  /// nothing restarted: the core that runs is that plan's too (TunnelPlan.adopts). Refused unless
  /// the core's selector is on that plan's server now.
  private func adopt(_ plan: TunnelPlan, digest: Data, completionHandler: ((Data?) -> Void)?) {
    // No switch: the core runs on, and its monitor with it, which reports a failure only of a tunnel
    // that runs. The plan is replaced only while what was read still stands (including path token and config epoch).
    guard case .running = lifecycle.state else {
      completionHandler?(Self.switchResponse("rejected"))
      return
    }
    let coordinator = self.adoptionCoordinator!
    Task {
      let outcome = await coordinator.adopt(plan: plan, digest: digest)
      switch outcome {
      case .adopted(let generation, let adoptedPlan, let adoptedCore):
        DiagnosticLog.record("core_server_adopted", ["generation": Int64(generation.rawValue)])
        self.updateEndpointRetry(generation: generation, plan: adoptedPlan, prepared: adoptedCore)
        completionHandler?(Self.switchResponse("adopted", digest: digest))
      case .rejected:
        completionHandler?(Self.switchResponse("rejected", digest: digest))
      }
    }
  }

  private func loadPlan() throws -> TunnelPlan {
    let (plan, digest) = try savedPlan()
    backendLock.withLock { activePlanDigest = digest }
    return plan
  }

  private func savedPlan() throws -> (plan: TunnelPlan, digest: Data) {
    guard
      let protocolConfiguration = protocolConfiguration as? NETunnelProviderProtocol,
      let configuration = protocolConfiguration.providerConfiguration,
      let payload = configuration["planPayload"] as? Data,
      let digest = configuration["planDigest"] as? Data
    else { throw ProviderError.missingPlan }
    return (try TunnelPlanEnvelope(payload: payload, digest: digest).validatedPlan(), digest)
  }

  private func apply(_ settings: NEPacketTunnelNetworkSettings?) async throws {
    try await withCheckedThrowingContinuation {
      (continuation: CheckedContinuation<Void, Error>) in
      setTunnelNetworkSettings(settings) { error in
        self.backendLock.withLock { self.utunDiagnostic = nil }
        if let error {
          continuation.resume(throwing: error)
        } else {
          continuation.resume(returning: ())
        }
      }
    }
  }

  private func clearSettings(attempt: ProviderBoundaryAttempt? = nil) async -> Bool {
    do {
      try await apply(nil)
      return true
    } catch {
      if let attempt {
        let value = error as NSError
        let code: ProviderBoundaryCode
        if value.domain != NETunnelProviderErrorDomain {
          code = .providerClearSettingsOther
        } else {
          switch value.code {
          case NETunnelProviderError.networkSettingsInvalid.rawValue:
            code = .providerClearSettingsInvalid
          case NETunnelProviderError.networkSettingsCanceled.rawValue:
            code = .providerClearSettingsCanceled
          case NETunnelProviderError.networkSettingsFailed.rawValue:
            code = .providerClearSettingsRequestFailed
          default:
            code = .providerClearSettingsOther
          }
        }
        ProviderBoundaryEvidence.failure(
          .providerLifecycle,
          code: code,
          attempt: attempt
        )
      }
      return false
    }
  }

  private var currentBackend: TunnelBackend? {
    backendLock.lock()
    defer { backendLock.unlock() }
    return activeBackend
  }

  private func setActiveBackend(_ backend: TunnelBackend?) {
    backendLock.lock()
    utunDiagnostic = nil
    activeBackend = backend
    backendLock.unlock()
  }
}

/// Owns F3 stable-network endpoint retry orchestration, rollback session rebinding,
/// per-phase path-currency enforcement during candidate replacement, and shutdown retry draining.
/// Kept independent of `NEPacketTunnelProvider` inheritance so unit tests exercise the exact
/// production replacement, rollback, path-move, and shutdown-join paths without extension init.
final class ProviderEndpointRetryEngine: @unchecked Sendable {
  struct Snapshot: Sendable {
    let plan: TunnelPlan
    let oldCore: PreparedXray
    let digest: String
    let session: UInt64
    let pathToken: ProviderPathTracker.Token
    let sleeping: Bool
    let satisfied: Bool
  }

  struct NetworkSettingsBox: @unchecked Sendable {
    let value: NEPacketTunnelNetworkSettings
  }

  struct Hooks: Sendable {
    let snapshot: @Sendable () -> Snapshot?
    let currentContext: @Sendable (ProviderLifecycleGeneration) -> EndpointRetryCoordinator.Context
    let isCurrent: @Sendable (ProviderLifecycleGeneration, EndpointRetryCoordinator.Context, ProviderPathTracker.Token) -> Bool
    let isPathCurrent: @Sendable (ProviderLifecycleGeneration, ProviderPathTracker.Token) -> Bool
    let pathMoved: @Sendable () -> Bool
    let beginCoreStop: @Sendable (ProviderLifecycleGeneration) -> Void
    let markSwitchCommitted: @Sendable (ProviderLifecycleGeneration) -> Void
    let clearSwitchCommitted: @Sendable (ProviderLifecycleGeneration) -> Void
    let commitCandidate: @Sendable (ProviderLifecycleGeneration, TunnelPlan, PreparedXray, ProviderPathTracker.Token) -> Bool
    let noteCorePath: @Sendable (ProviderPathTracker.Token) -> Void
    let schedulePathCheck: @Sendable (Duration) -> Void
    let includeAllNetworks: @Sendable () -> Bool
    let enforceRoutes: @Sendable () -> Bool
    let setReasserting: @Sendable (Bool) -> Void
    let applySettings: @Sendable (NetworkSettingsBox) async throws -> Void
    let launchMonitor: @Sendable (ProviderLifecycleGeneration, ProviderBoundaryAttempt) -> Void
    let resolveInputs: @Sendable (TunnelPlan, ProviderBoundaryAttempt) async throws -> TunnelPlanInputLoader.LoadedInputs
    let resolveInboundCredentials: @Sendable (TunnelPlan, ProviderBoundaryAttempt) async throws -> InboundCredentials?
  }

  private enum RetryAbort: Error {
    case pathMoved
  }

  private let lifecycle: ProviderLifecycleCoordinator
  private let runtime: ProviderLifecycleRuntime
  private let endpointRetry: EndpointRetryCoordinator
  private let xray: XrayCore
  private let hooks: Hooks

  init(
    lifecycle: ProviderLifecycleCoordinator,
    runtime: ProviderLifecycleRuntime,
    endpointRetry: EndpointRetryCoordinator,
    xray: XrayCore,
    hooks: Hooks
  ) {
    self.lifecycle = lifecycle
    self.runtime = runtime
    self.endpointRetry = endpointRetry
    self.xray = xray
    self.hooks = hooks
  }

  func update(generation: ProviderLifecycleGeneration, plan: TunnelPlan, prepared: PreparedXray) {
    guard plan.effectiveBackend == .nativeTun2Proxy, prepared.hasRetryableOptionalEndpoints else {
      endpointRetry.cancel()
      return
    }
    let context = hooks.currentContext(generation)
    endpointRetry.arm(context: context, unresolvedPaths: prepared.retryableOptionalPaths) { [weak self] expected in
      guard let self else { return .stale }
      return try await self.runEndpointRetry(expectedContext: expected)
    }
  }

  /// Synchronously cancels and captures every live retry loop task (including any in-flight native startup)
  /// so cleanup can join all of them before running the final native core stop.
  func captureAndCancelRetries() -> [Task<Void, Never>] {
    endpointRetry.cancelAndCaptureTasks()
  }

  /// Awaits all captured in-flight retry tasks BEFORE invoking `xray.stop()`.
  func joinRetriesAndStopXray(
    pendingRetryTasks: [Task<Void, Never>],
    attempt: ProviderBoundaryAttempt?,
    beforeStop: @Sendable () -> [Task<Void, Never>] = { [] }
  ) async -> Bool {
    for task in pendingRetryTasks { await task.value }
    let extraTasks = beforeStop()
    for task in extraTasks { task.cancel() }
    do {
      try await xray.stop()
      for task in extraTasks { await task.value }
      return true
    } catch {
      if let attempt {
        ProviderBoundaryEvidence.failure(
          .providerLifecycle,
          code: .providerXrayStopFailed,
          attempt: attempt
        )
      }
      return false
    }
  }

  private func requireActive(_ generation: ProviderLifecycleGeneration) throws {
    guard lifecycle.isActive(generation), !Task.isCancelled else {
      throw ProviderError.startCancelled
    }
  }

  /// The running configuration while `context`'s generation, session and plan are still its own. A switch or path
  /// refresh in progress may leave them so.
  private func sameSession(_ generation: ProviderLifecycleGeneration, _ context: EndpointRetryCoordinator.Context) -> Snapshot? {
    guard lifecycle.isActive(generation), !lifecycle.bridgeLost(generation), let snapshot = hooks.snapshot(),
          snapshot.digest == context.planDigest, snapshot.session == context.session else { return nil }
    return snapshot
  }

  /// Ends an attempt that `context`'s path, a sleeping device or another switch stopped: the retry goes on, on the
  /// current path.
  private func postponed(_ generation: ProviderLifecycleGeneration, _ context: EndpointRetryCoordinator.Context) -> EndpointRetryCoordinator.Outcome {
    guard let snapshot = sameSession(generation, context) else { return .stale }
    return .stillUnresolved(.init(generation: context.generation, session: context.session, planDigest: context.planDigest,
                                  pathToken: snapshot.pathToken.version), snapshot.oldCore.retryableOptionalPaths)
  }

  /// One F3 retry attempt for failed optional policy/backup endpoints on a stable network.
  /// Re-prepares the candidate without touching active routes or the running core, discards stale
  /// completions when generation/session/plan changed, stays armed when only the path moved, and rebinds
  /// retry context after rollback.
  func runEndpointRetry(expectedContext: EndpointRetryCoordinator.Context) async throws -> EndpointRetryCoordinator.Outcome {
    let generation = ProviderLifecycleGeneration(rawValue: expectedContext.generation)
    guard let snapshot = sameSession(generation, expectedContext) else { return .stale }
    guard snapshot.oldCore.hasRetryableOptionalEndpoints else { return .resolved }
    guard lifecycle.state == .running(generation), !snapshot.sleeping, snapshot.satisfied,
          snapshot.pathToken.version == expectedContext.pathToken else {
      return postponed(generation, expectedContext)
    }
    guard let attempt = runtime.currentAttempt else { return .stale }
    let preparedPath = snapshot.pathToken

    // Prepare candidate while the active core and routes stay untouched.
    var loaded = try await hooks.resolveInputs(snapshot.plan, attempt)
    defer { loaded.clear() }
    var credentials = try await hooks.resolveInboundCredentials(snapshot.plan, attempt)
    guard credentials != nil else { return .stale }
    defer { credentials?.clear() }

    let candidate = try await xray.prepare(
      plan: snapshot.plan,
      endpoint: &loaded.endpoint,
      servers: loaded.servers,
      inboundCredentials: credentials,
      attempt: attempt
    )
    try Task.checkCancellation()

    // Re-verify generation, session, plan digest, and exact path token before publishing/restarting.
    guard lifecycle.state == .running(generation),
          hooks.isCurrent(generation, expectedContext, preparedPath) else {
      return postponed(generation, expectedContext)
    }
    if snapshot.oldCore.preparationMatches(candidate) {
      return .stillUnresolved(expectedContext, candidate.retryableOptionalPaths)
    }

    // Apply the newly resolved candidate through the serialized switch lifecycle.
    let admission = lifecycle.beginSwitch()
    guard case let .admitted(admittedGen) = admission else {
      return .stillUnresolved(expectedContext, snapshot.oldCore.retryableOptionalPaths)
    }
    guard admittedGen == generation else {
      lifecycle.finishSwitch(admittedGen, restored: true)
      return .stale
    }
    guard hooks.isCurrent(generation, expectedContext, preparedPath) else {
      lifecycle.finishSwitch(generation, restored: true)
      return postponed(generation, expectedContext)
    }
    let code = await applyPreparedRetryCandidate(
      plan: snapshot.plan,
      oldPlan: snapshot.plan,
      oldCore: snapshot.oldCore,
      candidate: candidate,
      expectedPath: preparedPath,
      generation: generation,
      attempt: attempt
    )
    if code == "switched" {
      let nextContext = hooks.currentContext(generation)
      return candidate.hasRetryableOptionalEndpoints
        ? .stillUnresolved(nextContext, candidate.retryableOptionalPaths)
        : .resolved
    }
    if code == "restored" || code == "path_moved" {
      guard lifecycle.state == .running(generation), !lifecycle.bridgeLost(generation) else {
        return .stale
      }
      // Rebind to the current session (`coreStops`) and latest path token so rollback or mid-switch
      // path moves never permanently disarm endpoint recovery.
      return .stillUnresolved(hooks.currentContext(generation), snapshot.oldCore.retryableOptionalPaths)
    }
    return .stale
  }

  private func applyPreparedRetryCandidate(
    plan: TunnelPlan,
    oldPlan: TunnelPlan,
    oldCore: PreparedXray,
    candidate: PreparedXray,
    expectedPath: ProviderPathTracker.Token,
    generation: ProviderLifecycleGeneration,
    attempt: ProviderBoundaryAttempt
  ) async -> String {
    var monitorPaused = false
    var coreStopped = false
    var settingsAttempted = false
    var rollbackCore = oldCore

    func requirePathCurrent() throws {
      guard hooks.isPathCurrent(generation, expectedPath) else { throw RetryAbort.pathMoved }
    }

    // The monitor may have given a standby server back since the snapshot, up to its end: a failed retry starts the
    // core that ran, not the snapshot's.
    func pauseMonitor() async {
      rollbackCore = await runtime.pauseMonitor(generation) { hooks.snapshot()?.oldCore ?? oldCore }
      monitorPaused = true
    }

    do {
      try requireActive(generation)
      try requirePathCurrent()
      let settingsChanged = plan.dnsServers != oldPlan.dnsServers ||
        !candidate.sameEndpointAddresses(as: oldCore)
      if !settingsChanged, oldCore.policyManifest != nil, candidate.policyManifest != nil {
        let atomicOutcome = await ProviderAtomicReloadCoordinator.attemptReload(
          xray: xray,
          generation: generation,
          oldCore: oldCore,
          candidate: candidate,
          expectedPath: expectedPath,
          hooks: .init(
            isActive: { [lifecycle] gen in
              lifecycle.isActive(gen) && !lifecycle.bridgeLost(gen)
            },
            isPathCurrent: { [hooks] gen, token in
              hooks.isPathCurrent(gen, token)
            },
            markMutated: { [hooks] gen in
              hooks.markSwitchCommitted(gen)
            },
            clearMutated: { [hooks] gen in
              hooks.clearSwitchCommitted(gen)
            },
            commitCandidate: { [hooks] gen, token in
              hooks.commitCandidate(gen, plan, candidate, token)
            }
          )
        )
        switch atomicOutcome {
        case .committed:
          guard lifecycle.finishSwitch(generation, restored: true, started: true) else { return "cancelled" }
          return "switched"
        case .fallbackToRestart:
          break
        case .cancelled(let restored):
          if lifecycle.bridgeLost(generation) {
            lifecycle.finishSwitch(generation, restored: false)
            lifecycle.protectFailure(generation)
            hooks.setReasserting(true)
            return "quarantined"
          }
          if lifecycle.isActive(generation) {
            lifecycle.finishSwitch(generation, restored: restored)
            if !restored { lifecycle.protectFailure(generation) }
          }
          return "cancelled"
        case .pathMoved(let needsRestartRollback):
          if needsRestartRollback {
            await pauseMonitor()
            hooks.beginCoreStop(generation)
            hooks.setReasserting(true)
            coreStopped = true
          }
          throw RetryAbort.pathMoved
        }
      }
      let includeAllNetworks = hooks.includeAllNetworks(), enforceRoutes = hooks.enforceRoutes()
      let candidateSettings = try PacketTunnelProvider.settings(
        plan, candidate, includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes)
      await pauseMonitor()
      // Compared with the core that ran, not with `oldCore`: until pauseMonitor returned, the monitor may have given a
      // standby server back and changed the installed exclusions. The same settings again would reset the tunnel's
      // interface for nothing.
      let routesChanged = plan.dnsServers != oldPlan.dnsServers ||
        candidate.routeExclusions(includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes).sorted() !=
        rollbackCore.routeExclusions(includeAllNetworks: includeAllNetworks, enforceRoutes: enforceRoutes).sorted()
      try requireActive(generation)
      try requirePathCurrent()
      hooks.beginCoreStop(generation)
      hooks.setReasserting(true)
      coreStopped = true
      try await xray.stop()
      try requireActive(generation)
      // Re-verify path currency before mutating active tunnel settings or starting the candidate core.
      try requirePathCurrent()
      if routesChanged {
        settingsAttempted = true
        try await hooks.applySettings(NetworkSettingsBox(value: candidateSettings))
      }
      try requireActive(generation)
      try requirePathCurrent()
      try await xray.start(candidate, attempt: attempt)
      try requireActive(generation)
      // Atomically verify path currency and publish candidate under one lock acquisition so a
      // concurrent path move A -> B can never slip between the check and activeConfiguration commit.
      guard hooks.commitCandidate(generation, plan, candidate, expectedPath) else {
        throw RetryAbort.pathMoved
      }
      guard lifecycle.finishSwitch(generation, restored: true, started: true) else { return "cancelled" }
      hooks.setReasserting(false)
      hooks.launchMonitor(generation, attempt)
      return "switched"
    } catch {
      guard lifecycle.isActive(generation), !Task.isCancelled else { return "cancelled" }
      let pathMoved = error is RetryAbort
      if coreStopped {
        var stopConfirmed = false
        do {
          try await xray.stop()
          stopConfirmed = true
          try requireActive(generation)
          if settingsAttempted {
            try await hooks.applySettings(NetworkSettingsBox(value: PacketTunnelProvider.settings(
              oldPlan, rollbackCore, includeAllNetworks: hooks.includeAllNetworks(), enforceRoutes: hooks.enforceRoutes()
            )))
          }
          try requireActive(generation)
          try await xray.start(rollbackCore, attempt: attempt)
          // Note `expectedPath` (not current pathTracker.token()) so a mid-replacement move A -> B
          // keeps `pathTracker.moved == true` and triggers a clean refresh on B.
          hooks.noteCorePath(expectedPath)
          try requireActive(generation)
        } catch {
          guard lifecycle.isActive(generation), !Task.isCancelled else { return "cancelled" }
          lifecycle.finishSwitch(generation, restored: false, quarantined: !stopConfirmed)
          return stopConfirmed ? "restore_failed" : "quarantined"
        }
      }
      hooks.clearSwitchCommitted(generation)
      guard lifecycle.finishSwitch(generation, restored: true, started: coreStopped) else { return "cancelled" }
      hooks.setReasserting(lifecycle.state != .running(generation))
      if coreStopped || monitorPaused {
        hooks.launchMonitor(generation, attempt)
      }
      if pathMoved || hooks.pathMoved() {
        hooks.schedulePathCheck(.zero)
      }
      return pathMoved ? "path_moved" : "restored"
    }
  }
}

private struct ProviderSwitchRequest: Decodable {
  let operationID: UUID?
  let schemaVersion: Int
  let operation: String
  let envelope: TunnelPlanEnvelope
#if DEBUG
  let debugFault: ProviderDebugFaults.Request?
#endif
}

enum ProviderError: Error {
  case invalidState
  case missingPlan
  case startCancelled
  case atomicReloadPathMoved
}

#if os(iOS)
extension ProviderAlertPublisher {
  /// iOS may end the extension any time after this report: the alert that would tell of it is with the service by then.
  func reportStart(_ generation: ProviderLifecycleGeneration, _ report: @escaping () -> Void) {
    connected(generation, now: ProcessInfo.processInfo.systemUptime)
    // On Demand has undone a stop from the iOS VPN switch; only the app can turn it off.
    if IOSOnDemandRestart.restarted() { IOSOnDemandRestart.notify() }
    IOSNotifications.afterAnswers(sent: true, report)
  }
}
#endif
