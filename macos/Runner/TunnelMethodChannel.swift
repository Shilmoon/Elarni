import CryptoKit
import AppKit
import Darwin
import FlutterMacOS
import Foundation
import Network
import NetworkExtension
import ServiceManagement

@MainActor
final class TunnelMethodChannel {
  let channel: FlutterMethodChannel
  var manager: NETunnelProviderManager?
  /// On Demand writes the system has not confirmed yet (setOnDemand); the cached manager already shows their rules.
  var onDemandWrites = 0
  /// True after `loadAllOwnedManagers()` confirmed no Elarni VPN profile exists, avoiding repeated
  /// preferences reads during idle polls until configuration changes or a local mutation runs.
  var managerMissing = false
  private var managerCacheGeneration: UInt64 = 0
  private var maintenancePendingCatalog = false
  var subscriptions: SubscriptionStore?
  let settingsStore: TunnelSettingsStore
  let commands: TunnelCommandCoordinator
  let automationDefaults: UserDefaults
  let observesSystem: Bool
  let loadPreferences: () async throws -> [NETunnelProviderManager]
  private let makeSubscriptions: @MainActor () throws -> SubscriptionStore
  /// Where the catalog is kept, for a reset of what in it cannot be read again.
  private let storageFolders: @MainActor () throws -> CatalogStorage
  /// Why the catalog's last open failed, until one succeeds (storageStatus).
  private(set) var storageFailure: StorageFailure?
  /// The last `directSources` answer by its request's digest, and how many requests reached the domain (checks).
  var directSourcesAnswer: (key: Data, answer: [String: Any])?
  var directSourcesRequests = 0
  /// The domain's `directSources` answer to a request, nil when it refuses it (replaced in checks).
  var directSourcesDomain: ([String: Any]) async -> [String: Any]? = {
    try? await RoutingDomainDecoder.explain("directSources", payload: $0)
  }
  /// Session-scoped bounded logical-input replay cache for live `selectPolicyMember`.
  var policyReplay = PolicySelectionReplayCache()
  /// Bounded immutable revision history for dispatch-time `readConnections` slot label resolution.
  var policyRevisionHistory = PolicyRevisionHistory()
  /// Most recent strictly validated live policy snapshot from the running provider.
  var lastLivePolicySnapshot: PolicyLiveSnapshot?
  /// Protected repair publication state when a connected update keeps the previous live tunnel config.
  var policyRepairStatus = PolicyRepairStatus()
  /// Serialized v2 plan currently active on the provider (used for topology matching across live `selectPolicyMember`).
  var runningPolicyPlanData: Data?
  /// Test hook to simulate a catalog persistence failure after a live `selectPolicyMember` provider switch.
  var liveSelectPersistenceFailure: (() throws -> Void)?
  private var deepLinkObserver: NSObjectProtocol?
  /// The channel the app's window created, which the Shortcuts actions drive (ConnectionIntents.swift).
  static weak var shared: TunnelMethodChannel?
  var automation = AutomationPolicy()
  var automationConfiguration = AutomationConfiguration()
  /// Shared pacing ledger across active health checks, recovery/optimization rounds, and manual probes.
  let probeStarts = ProbeStartSpacing()
  /// Test hook for standalone CLI checks without a bundled elarni-core executable.
  var validatePlanOverride: ((Data) async throws -> Void)?
  /// Test hook overriding the link confirmation sheet when running without NSApp.
  var confirmLinkAction: ((_ message: String, _ action: String) async -> Bool)?
  /// Test hook overriding `checkUpdate` core fetch; production routes through `SubscriptionFeedFetcher.checkUpdate`.
  var checkUpdateFetcher: (URL, String?) async throws -> [String: Any] = {
    try await SubscriptionFeedFetcher.checkUpdate($0, held: $1)
  }
  /// Test hook overriding `NSWorkspace.shared.open` for `openUpdateLink` in standalone control checks.
  var openExternalURL: (URL) -> Bool = { NSWorkspace.shared.open($0) }

  /// Validates an update feed URL (`checkUpdate`): HTTPS, at most 2048 UTF-8 bytes, no control
  /// characters/spaces/quotes, non-empty host, no credentials, and valid explicit port (1...65535).
  static func validUpdateFeedURL(_ text: String) -> URL? {
    guard !text.isEmpty, text.utf8.count <= 2048,
          !text.unicodeScalars.contains(where: {
            $0.value <= 0x20 || $0.value == 0x7f || $0 == "\"" || $0 == "'"
          }),
          text.count > 8,
          text.prefix(8).lowercased() == "https://" else {
      return nil
    }
    let afterScheme = text.dropFirst(8)
    let authorityEnd = afterScheme.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? afterScheme.endIndex
    let authority = afterScheme[..<authorityEnd]
    guard !authority.isEmpty, !authority.contains("@"), !authority.contains("\\") else { return nil }
    let portText: Substring?
    if authority.hasPrefix("[") {
      guard let close = authority.firstIndex(of: "]") else { return nil }
      let tail = authority[authority.index(after: close)...]
      if tail.isEmpty {
        portText = nil
      } else if tail.hasPrefix(":") {
        portText = tail.dropFirst()
      } else {
        return nil
      }
    } else if let colon = authority.lastIndex(of: ":") {
      guard authority.firstIndex(of: ":") == colon else { return nil }
      portText = authority[authority.index(after: colon)...]
    } else {
      portText = nil
    }
    if let portText {
      guard !portText.isEmpty else { return nil }
      var port = 0
      for byte in portText.utf8 {
        guard byte >= 0x30 && byte <= 0x39 else { return nil }
        port = port * 10 + Int(byte - 0x30)
        if port > 65535 { return nil }
      }
      guard port >= 1 else { return nil }
    }
    guard let url = URL(string: text), url.scheme?.lowercased() == "https",
          url.host?.isEmpty == false, url.user == nil, url.password == nil,
          url.port.map({ (1...65535).contains($0) }) ?? true else {
      return nil
    }
    return url
  }

  /// Validates an update release page URL for browser opening (`openUpdateLink`): lowercase `https`,
  /// at most 2048 UTF-8 bytes, no control characters/spaces/quotes, non-empty host, no credentials,
  /// and valid explicit port (1...65535).
  static func validUpdateOpenURL(_ text: String) -> URL? {
    guard let url = validUpdateFeedURL(text), url.scheme == "https" else { return nil }
    return url
  }
  var automationUnreadable = false
  var automationStatus = "disabled"
  var automationCandidateFailures: [String: String] = [:]
  /// Per subscription, the last publication's word on the server it replaced, until its refresh reports it.
  private var refreshNotices: [String: String] = [:]
  /// True while a server edit publishes. Unlike a provider's update, an edit that cannot reach the running
  /// tunnel is refused. The command owner's task inherits the value.
  @TaskLocal private static var publishingEdit = false
  @TaskLocal static var automaticPublication = false
  var healthDiagnostics: [ProbeDiagnostic] = []
  var verifiedHealth: (node: String, at: Double, epoch: UInt64)?
  /// The last failed health check counted only because another server may take over (`countsAgainstServer`).
  var healthFailureUnverified = false
  /// The last failed health check failed for the provider's confirmed transfer stall.
  var healthFailureStalled = false
  var automationPaused = false
  var automationRefreshPath = false
  var automationFailover = false
  /// Where the running core's own selector stands (the provider's "failover"), at the last read of the
  /// provider; nil for a core that has one server.
  var coreFailover: [String: Any]?
  /// The move of the core a recovery round was last asked for, so that a refused one is asked for once.
  var coreMoveSeen: String?
  /// The tunnel did not take the plan its servers' change asked for (reconcileCorePlan): offered again.
  var corePlanStale = false
  /// A plan the provider took while the system kept the saved one, and that it could not be taken back from.
  var corePlanUnsaved: Data?
  var automationTimer: Task<Void, Never>?
  // What the pending timers wait for: a call that changes nothing, such as a status poll, keeps the timer it found.
  var automationTimerDue: (at: Double, epoch: UInt64)?
  private var maintenanceTimerDue: Date?
  var automationWork: Task<Void, Never>?
  // Ends an exhausted episode's unattended wait (AutomationPolicy.rearmUnattended).
  var automationRearmTimer: Task<Void, Never>?
  var automationRearmDue: Double?
  // Restarts of a core that stopped by itself while recovery is off (restartStoppedCore).
  var coreRestarts = CoreRestartBudget()
  var coreRestartWork: Task<Void, Never>?
  // Full provider restarts after a lost packet bridge (restartLostBridge), with recovery on or off.
  var bridgeRestarts = CoreRestartBudget()
  var bridgeRestartWork: Task<Void, Never>?
  var bridgeRestartNow: () -> Double = { Date().timeIntervalSince1970 }
  /// True when an automatic bridge restart stopped the provider and failed to bring it back.
  var bridgeRestartFailed = false
  /// Non-zero while fullRestartProvider intentionally stops and starts the tunnel; its expected
  /// `.disconnected` notification must not cancel the restart, while explicit Stop still does.
  var providerRestartDepth = 0
  /// Non-zero while a publication or selection rollback is restoring the previous plan; passive
  /// polls must not cancel the active restoration with an interrupted-publication Stop.
  var activeRollbackDepth = 0
  /// Negotiated automatic Clash group import version reported by the active PacketTunnel extension
  /// (`0` until verified >= 1 from a live extension `policyCapabilities` reply; never hardcoded to 1).
  private var negotiatedExtensionGroupImportVersion: Int = 0
  private var negotiatedExtensionCapabilityEpoch: UInt64 = 0

  @MainActor
  func invalidateNegotiatedExtensionCapabilities() {
    negotiatedExtensionCapabilityEpoch &+= 1
    negotiatedExtensionGroupImportVersion = 0
  }
  /// Explicit user actions that may cancel an in-progress rollback or tear down a kill-switch-blocking
  /// tunnel when runtime reconciliation is pending.
  private static let explicitTeardownMethods: Set<String> = [
    "connect", "disconnect", "repairTunnel", "restoreCatalogBackup",
  ]
  private static let readOnlyMethods: Set<String> = [
    "state", "subscriptions", "routingProfiles", "tunnelSettings", "inboundCredentials",
    "automationStatus", "runtimeMetrics", "readLogs", "readConnections", "systemInfo", "routeTable",
    "nodeConfig", "qrCode", "shareLinks", "subscriptionDeviceID", "composeServer",
    "policyGroups", "readPolicyGroups", "policyGroupStatus", "policyRepairState", "policyCapabilities",
    "routingPolicy", "validateRoutingPolicy", "routingPolicyImpact", "routingPolicyBudget", "exportRoutingProfile",
  ]
  private var maintenanceTimer: Task<Void, Never>?
  private var maintenanceWork: Task<Void, Never>?
  var maintenanceNow: () -> Date = Date.init
  /// Count of `scheduleMaintenance()` evaluations while observing the system (for tests).
  var maintenanceScheduleCount = 0
  /// Connect's download of routing lists never downloaded; Stop ends it.
  var connectListDownload: Task<Bool, Never>?
  var automationObservers: [NSObjectProtocol] = []
  let pathMonitors = [NWPathMonitor(requiredInterfaceType: .wifi),
                              NWPathMonitor(requiredInterfaceType: .wiredEthernet)]
  var physicalPaths: [Int: (signature: String, available: Bool,
                                   status: String, unsatisfiedReason: String)] = [:]
  var observedProviderStatus: NEVPNStatus?
  // The connection whose success the state poll last recorded: node, revision, provider instance, generation and plan digest.
  private var recordedSession: String?
  private var recordedSessionMatched = false
  // Digests of candidate plans rolled back during this connection, so a late metrics reply
  // from a failed candidate cannot clear or trigger stall state on the restored server.
  var rolledBackPlanDigests: Set<String> = []
  // The provider instance whose version the app last compared with its own.
  private var versionCheckedInstance: String?
  // The provider session (instance, generation, plan digest) for which a per-app unresolved-target notice was emitted.
  var perAppUnresolvedNotified: (instanceID: String, generation: UInt64, configurationDigest: String)?
  var automationNow: () -> Double = { ProcessInfo.processInfo.systemUptime }
  var automationSleep: (Double) async throws -> Void = { try await Task.sleep(for: .seconds($0)) }
  var automationJitter: () -> Double = { Double.random(in: -1...1) }
  /// Optional override for tests that run without the bundled `elarni-core` auxiliary executable.
  var validateRefresh: ((Data) async throws -> Void)?
  /// Failed switches that are putting the previous plan back right now; see `publicationRestored()`.
  var restoringPublication = 0
  private var restorationWaiters: [CheckedContinuation<Void, Never>] = []
  private var reconcilingPublication: (id: UUID, allowProtectedTeardown: Bool, task: Task<Void, Error>)?
  /// Advances on every explicit Stop receipt so an earlier Connect/mutation waiting in rollback or
  /// reconciliation is rejected instead of entering the coordinator behind Stop.
  private var explicitStopGeneration: UInt64 = 0
  /// Latency measurement of a server through a probe core of its own.
  var automationProbe: ([String: Any]) async throws -> NativeProbeResult = { try await TunnelMethodChannel.automaticNativeProbe($0) }
  /// Single transfer check request; overridden in tests that run without `libXray`.
  var automationTransferProbe: ([String: Any]) async throws -> [String: Any] = { try await TunnelMethodChannel.automaticNativeTransfer($0) }
  /// Shared with the extension: the log level it reads and the lines it kept when it stopped.
  var logsDirectory: () -> URL? = {
    FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.elarni.mac")?
      .appendingPathComponent("Logs", isDirectory: true)
  }
#if DEBUG
  var debugStopCompletedAtMs: Int64?
  var debugOSDisconnectedAtMs: Int64?
  var debugStopIdentity: (UUID, UInt64)?
  var debugReadStop: () -> ProviderDebugFaults.StopReceipt? = { try? ProviderDebugFaults.readStop() }
#endif

  init(messenger: FlutterBinaryMessenger, defaults: UserDefaults = .standard,
       observesSystem: Bool = true,
       makeSubscriptions: (@MainActor () throws -> SubscriptionStore)? = nil,
       storageFolders: @escaping @MainActor () throws -> CatalogStorage = { try CatalogStorage.standard() },
       loadPreferences: @escaping () async throws -> [NETunnelProviderManager] = {
         try await NETunnelProviderManager.loadAllFromPreferences()
       }) {
    commands = TunnelCommandCoordinator(defaults: defaults)
    settingsStore = TunnelSettingsStore(defaults: defaults)
    automationDefaults = defaults
    bridgeRestarts = CoreRestartBudget(defaults: defaults, now: Date().timeIntervalSince1970)
    self.observesSystem = observesSystem
    self.loadPreferences = loadPreferences
    let settingsStore = self.settingsStore
    self.makeSubscriptions = makeSubscriptions ?? {
      try SubscriptionStore(restorePerAppTargets: { try settingsStore.restorePerAppTargets($0) })
    }
    self.storageFolders = storageFolders
    channel = FlutterMethodChannel(name: "com.elarni/tunnel", binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self else { return result(Self.flutterError("unavailable")) }
      // Routing explanations are pure functions of profile text and file paths; they run off the
      // main actor on a serial queue and never wait on the catalog or command coordinator.
      switch call.method {
      case "routingOverview", "routingCheck", "routingLists", "routingEntries", "routingDescribe", "routePlan",
           "dnsDraft", "dnsCompose", "routingPresets", "routingDraft":
        Task { @MainActor in
          do {
            var arguments: [String: Any]
            if call.arguments == nil || call.arguments is NSNull {
              arguments = [:]
            } else if let map = call.arguments as? [String: Any] {
              arguments = map
            } else {
              throw RoutingDomainDecoder.ExplainError.nativeUnavailable
            }
            let headless = arguments["headless"] as? Bool == true
            let hasCatalogID = ["routingOverview", "routingCheck"].contains(call.method) &&
              ((arguments["id"] != nil && !(arguments["id"] is NSNull)) ||
               (arguments["profileId"] != nil && !(arguments["profileId"] is NSNull)))
            if headless || hasCatalogID {
              if Self.containsForbiddenHeadlessPaths(arguments, method: call.method) {
                return result(Self.flutterError("policy_invalid"))
              }
              arguments.removeValue(forKey: "headless")
            }
            if ["routingOverview", "routingCheck"].contains(call.method),
               let profileID = (arguments["id"] as? String) ?? (arguments["profileId"] as? String) {
              guard !profileID.isEmpty else {
                return result(Self.flutterError("policy_invalid"))
              }
              let reply = try await self.explainCatalogProfile(
                operation: call.method,
                profileID: profileID,
                target: arguments["target"] as? String
              )
              return result(reply)
            }
            result(try await RoutingDomainDecoder.explain(call.method, payload: arguments))
          } catch let failure as RoutingDomainDecoder.ExplainError {
            result(Self.flutterError(failure.code))
          } catch RoutingStoreError.notFound {
            result(Self.flutterError("not_found"))
          } catch RoutingStoreError.policy(let policyError) {
            result(FlutterError(code: policyError.code, message: policyError.reason ?? "Policy validation failed.", details: policyError.details))
          } catch {
            result(Self.flutterError("native_unavailable"))
          }
        }
        return
      // Advisory and read-only: it never waits for the command owner.
      case "directSources":
        Task { @MainActor in result(await self.directSources()) }
        return
      default:
        break
      }
      Task { @MainActor in
        // Why the catalog's last open failed: asking opens nothing, not even through the schedulers below.
        if call.method == "storageStatus" {
          return result(["code": self.storageFailure.map { $0.code as Any } ?? NSNull(),
                         "resettable": self.storageFailure?.resettable == true])
        }
        if let rawArgs = call.arguments as? [String: Any] {
          let isHeadlessCall = rawArgs["headless"] as? Bool == true
          if (isHeadlessCall || Self.pathFreeChannelMethods.contains(call.method)),
             Self.containsForbiddenHeadlessPaths(rawArgs, method: call.method) {
            let errCode = Self.policyChannelMethods.contains(call.method) ? "policy_invalid" : "invalid_request"
            return result(Self.flutterError(errCode))
          }
        }
        let checksRevision = Self.automationMutationMethods.contains(call.method)
        let revision = checksRevision ? self.automationRevision() : nil
        let readOnly = Self.readOnlyMethods.contains(call.method)
        if !readOnly { self.invalidateManagerCache() }
        defer {
          self.scheduleAutomation()
          if !readOnly { self.scheduleMaintenance() }
        }
        do {
          // The recording stays reachable when the catalog cannot be opened, and never reconciles a connection.
          if call.method == "markRecording" {
            try await self.markRecording()
            return result([:])
          }
          if call.method == "exportRecording" {
            return result(try await self.exportRecording(headless: (call.arguments as? [String: Any])?["headless"] as? Bool == true))
          }
          // Bytes the app made, such as share text or a QR image, need no catalog.
          if call.method == "saveFile" {
            return result(try self.saveFile(Self.arguments(call)))
          }
          // Reading the update feed needs neither the catalog nor the connection command owner.
          if call.method == "checkUpdate" {
            let arguments = try Self.arguments(call)
            guard let text = arguments["url"] as? String,
                  let url = Self.validUpdateFeedURL(text) else {
              throw SubscriptionError.invalidURL
            }
            guard arguments["held"] == nil || arguments["held"] is NSNull || arguments["held"] is String else {
              throw SubscriptionError.invalidFeed
            }
            return result(try await self.checkUpdateFetcher(url, arguments["held"] as? String))
          }
          // Refused before it takes Stop's intent, which would stop a running tunnel.
          if call.method == "resetStorage", !self.storageResettable() { throw RunnerTunnelError.busy }
          // Stop, and the reset of a catalog that does not open, must remain available.
          let stopping = ["disconnect", "repairTunnel", "resetStorage"].contains(call.method)
          let explicitStop = stopping || call.method == "restoreCatalogBackup"
          let allowsTeardown = Self.explicitTeardownMethods.contains(call.method)
          if explicitStop { self.explicitStopGeneration += 1 }
          let stopGeneration = self.explicitStopGeneration
          try await self.reconcileInterruptedIfNeeded(stopping: stopping, allowProtectedTeardown: allowsTeardown)
          if !explicitStop && !readOnly && self.explicitStopGeneration != stopGeneration {
            throw CancellationError()
          }
          self.automationCommandReceived(call.method)
          if call.method == "setNodeIPPreference" {
            let arguments = try Self.arguments(call)
            guard let nodeID = arguments["nodeId"] as? String,
                  arguments["preference"] == nil || arguments["preference"] is NSNull || arguments["preference"] is String
            else { throw SubscriptionError.invalidFeed }
            let store = try self.subscriptionStore()
            result(try await Self.$publishingEdit.withValue(true) {
              try await store.setNodeIPPreference(nodeID: nodeID, preference: arguments["preference"] as? String)
            }.channelMap)
            return
          }
          if call.method == "selectProfileGroup" {
            let arguments = try Self.arguments(call)
            guard let nodeID = arguments["nodeId"] as? String, let group = arguments["group"] as? String,
                  let choice = arguments["choice"] as? String else { throw SubscriptionError.invalidFeed }
            let store = try self.subscriptionStore()
            result(try await Self.$publishingEdit.withValue(true) {
              try await store.selectProfileGroup(nodeID: nodeID, group: group, choice: choice)
            }.channelMap)
            return
          }
          // Published like a group choice, which takes the command owner itself.
          if call.method == "updateNodeConfig" {
            let arguments = try Self.arguments(call)
            guard let nodeID = arguments["nodeId"] as? String, let content = arguments["content"] as? String else {
              throw SubscriptionError.invalidFeed
            }
            let store = try self.subscriptionStore()
            result(try await Self.$publishingEdit.withValue(true) {
              try await store.replaceNodeConfig(nodeID: nodeID, content: content)
            })
            return
          }
          if call.method == "importClientProfiles" {
            let arguments = try Self.arguments(call)
            let content: String
            switch arguments["source"] as? String ?? "text" {
            case "text":
              guard let value = arguments["content"] as? String else { throw SubscriptionError.invalidFeed }; content = value
            case "file": content = try RoutingImportReader.file()
            case "qrImage": content = try RoutingImportReader.qrImage()
            case "camera": content = try await RoutingImportReader.camera()
            default: throw SubscriptionError.invalidFeed
            }
            let store = try self.subscriptionStore()
            let input = try store.normalizeClientInput(content)
            if RoutingDomainDecoder.containsForgedPolicyGroupImportVersion(content) ||
               RoutingDomainDecoder.containsForgedPolicyGroupImportVersion(input.text) {
              throw SubscriptionError.incompatibleProfile(
                "This Clash profile contains invalid or unsupported options. Use the provider’s Xray JSON format for advanced groups, rules, or DNS."
              )
            }
            if RoutingDomainDecoder.isRoutingLink(input.text),
               RoutingDomainDecoder.containsForbiddenRoutingPolicyKeys(input.text) {
              throw RoutingStoreError.invalidImport
            }
            if RoutingDomainDecoder.isRoutingInput(input.text) {
              try await self.commands.perform { _ = try await self.importRoutingContent(input.text) }
              result(SubscriptionOperationResult(snapshot: store.snapshot(), removedSelection: false, warning: nil).channelMap)
              return
            }
            var id = ""
            try await self.commands.perform { id = try await store.registerProfiles(content) }
            // What the user imports, a subscription or a local server, selects its first server when none is selected (D-6).
            result(self.refreshMap(try await store.refresh(id: id, explicitImport: true), id: id))
            return
          }
          // Downloads must not occupy the connection command owner.
          if ["refreshSubscription", "addSubscription", "refreshRoutingGeofiles", "refreshManagedLists",
              "subscriptionAccountInfo"].contains(call.method) {
            let arguments = try Self.arguments(call)
            let store = try self.subscriptionStore()
            if call.method == "subscriptionAccountInfo" {
              // Asked when the subscription's details open (D-4). Only keeping what it taught (its format links, a
              // hidden URL) waits for the command owner, and only when there is something to keep.
              guard let id = arguments["id"] as? String else { throw SubscriptionError.invalidState }
              let page = try await store.accountPage(subscriptionID: id)
              if let page, store.learns(from: page) {
                var learned = false
                try await self.commands.perform { learned = try store.learn(from: page) }
                if learned { self.channel.invokeMethod("subscriptionsChanged", arguments: nil) }
              }
              result(["info": page.map { $0.info as Any } ?? NSNull()])
            } else if call.method == "addSubscription" {
              guard let url = arguments["url"] as? String else { throw SubscriptionError.invalidURL }
              var id = ""
              try await self.commands.perform { id = try store.registerSubscription(urlText: url) }
              result(self.refreshMap(try await store.refresh(id: id, explicitImport: true), id: id))
            } else {
              guard let id = arguments["id"] as? String else { throw SubscriptionError.notFound }
              if call.method == "refreshSubscription" {
                result(self.refreshMap(try await store.refresh(id: id, challenge: arguments["challenge"] as? String,
                                                               format: arguments["format"] as? String), id: id))
              } else if call.method == "refreshManagedLists" {
                // Each list downloads on its own, as the schedule does. Like a geofile refresh, a failed
                // download is recorded on the profile, which keeps the list's last good copy, and reported.
                let sources = try (arguments["sourceId"] as? String).map { [$0] } ?? store.routing.managedSourceIDs(profileID: id)
                var failure: Error?
                for source in sources {
                  do { try await store.routing.refreshManaged(id: id, sourceID: source) }
                  catch is CancellationError { throw CancellationError() }
                  catch { failure = failure ?? error }
                }
                try await self.commands.perform { await self.reclaimRoutingFiles() }
                if let failure { throw failure }
                result(store.routing.snapshot())
              } else {
                let refreshed = try await store.routing.refreshGeofiles(id: id, force: true, file: arguments["file"] as? String)
                try await self.commands.perform { await self.reclaimRoutingFiles() }
                result(refreshed)
              }
            }
            return
          }
          if call.method == "connect" { try await self.downloadMissingLists() }
          if !explicitStop && !readOnly && self.explicitStopGeneration != stopGeneration {
            throw CancellationError()
          }
          let intent: TunnelCommandCoordinator.Intent? = ["disconnect", "restoreCatalogBackup", "repairTunnel", "resetStorage"]
            .contains(call.method) ? .disconnected : (call.method == "connect" ? .connected : nil)
          let concurrentProbe = call.method == "pingNode" &&
            (call.arguments as? [String: Any])?["protocol"] as? String != "icmp"
          try await self.commands.perform(intent: intent, concurrent: concurrentProbe, readOnly: readOnly) {
            if !["disconnect", "restoreCatalogBackup", "repairTunnel", "resetStorage"].contains(call.method) {
              try await self.reconcileDisconnectedIntent()
            }
            switch call.method {
            case "configureAutomation":
              result(try await self.configureAutomation(Self.arguments(call)))
            case "automationStatus":
              result(self.automationSnapshot())
            case "tunnelSettings":
              result(self.settingsStore.current.channelMap)
            case "inboundCredentials":
              result(try self.settingsStore.current.inboundCredentialRef.map { try self.subscriptionStore().inboundCredentials(ref: $0) } ?? [:])
            case "systemInfo":
              result(await Self.systemInfo())
            case "setLaunchAtLogin":
              let arguments = try Self.arguments(call)
              guard let enabled = arguments["enabled"] as? Bool else {
                throw RunnerTunnelError.invalidSettings
              }
              do {
                try await LoginStart.apply(enabled: enabled, hidden: arguments["hidden"] as? Bool, in: .standard) {
                  let service = SMAppService.mainApp
                  if enabled {
                    if service.status != .enabled && service.status != .requiresApproval {
                      try service.register()
                    }
                  } else if service.status != .notRegistered {
                    try await service.unregister()
                  }
                }
                result(await Self.systemInfo())
              } catch {
                let failure = error as NSError
                result(FlutterError(
                  code: "login_registration_failed",
                  message: "macOS could not update launch at login (\(failure.domain): \(failure.code)).",
                  details: await Self.systemInfo()
                ))
              }
            case "routeTable":
              result(try await Task.detached { try Self.routeTable() }.value)
            case "checkProcessRules":
              // The core counts running programs per per-app rule with its own matcher.
              // It also tells which saved rule each app of the editor's list is.
              let arguments = try Self.arguments(call)
              guard let rules = arguments["rules"] as? [String] else {
                throw RunnerTunnelError.invalidSettings
              }
              let apps = arguments["apps"] as? [String] ?? []
              result(try await SubscriptionFeedFetcher.invokeAsync("checkProcessRules", ["rules": rules, "apps": apps]))
            case "updateTunnelSettings":
              let settings = try AppTunnelSettings(arguments: Self.arguments(call), base: self.settingsStore.current)
              let applied = try await self.apply(settings: settings)
              self.syncHostRecording()
              result(applied)
            case "updateInboundCredentials":
              let arguments = try Self.arguments(call)
              guard let username = arguments["username"] as? String,
                    let password = arguments["password"] as? String else {
                throw RunnerTunnelError.invalidSettings
              }
              let store = try self.subscriptionStore()
              let reference = try store.storeInboundCredentials(username: username, password: password)
              let previous = self.settingsStore.current.inboundCredentialRef
              var settings = self.settingsStore.current
              settings.inboundCredentialRef = reference
              settings.inboundAuthEnabled = true
              do {
                result(try await self.apply(settings: settings))
                if let previous { store.removeInboundCredentials(ref: previous) }
              } catch {
                if self.settingsStore.current.inboundCredentialRef != reference {
                  store.removeInboundCredentials(ref: reference)
                }
                throw error
              }
            case "subscriptions":
              result(try self.subscriptionStore().snapshot())
            case "setNodeFavorite":
              let arguments = try Self.arguments(call)
              guard let id = arguments["nodeId"] as? String, let favorite = arguments["favorite"] as? Bool else { throw SubscriptionError.invalidState }
              result(try self.subscriptionStore().setFavorite(nodeID: id, favorite: favorite))
            case "renameNode":
              let arguments = try Self.arguments(call)
              guard let id = arguments["nodeId"] as? String, let name = arguments["name"] as? String else { throw SubscriptionError.invalidState }
              result(try self.subscriptionStore().renameNode(id: id, name: name))
            case "deleteNode":
              let arguments = try Self.arguments(call)
              guard let id = arguments["nodeId"] as? String else { throw SubscriptionError.invalidState }
              let expectedRev = try Self.optionalStrictUInt64(arguments["expectedRevision"])
              let approvedImpact = arguments["approvedImpact"] as? Bool ?? false
              do {
                result(try await self.deleteNodesAndCleanup(ids: [id], expectedRevision: expectedRev, approvedImpact: approvedImpact))
              } catch RoutingStoreError.policy(let policyError) where policyError.reason == "impactApprovalRequired" {
                let store = try self.subscriptionStore()
                let impact = (try? store.subscriptionID(nodeID: id)).flatMap { subID in
                  try? store.policyImpact(
                    mutation: .deleteServer(PolicyServerRef(subscriptionId: subID, nodeId: id)),
                    perAppTargets: self.settingsStore.current.perAppTargets
                  )
                }
                result(FlutterError(code: policyError.code, message: policyError.reason ?? "Impact approval required.", details: impact ?? policyError.details))
              }
            case "deleteNodes":
              let arguments = try Self.arguments(call)
              guard let ids = arguments["nodeIds"] as? [String] else { throw SubscriptionError.invalidState }
              let expectedRev = try Self.optionalStrictUInt64(arguments["expectedRevision"])
              let approvedImpact = arguments["approvedImpact"] as? Bool ?? false
              result(try await self.deleteNodesAndCleanup(ids: ids, expectedRevision: expectedRev, approvedImpact: approvedImpact))
            case "showNode":
              let arguments = try Self.arguments(call)
              guard let id = arguments["nodeId"] as? String else { throw SubscriptionError.invalidState }
              let snapshot = try self.subscriptionStore().showNode(id: id)
              await self.reconcileCorePlanLater()
              result(snapshot)
            case "subscriptionDeviceID":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String else { throw SubscriptionError.invalidState }
              result(["deviceId": try self.subscriptionStore().deviceID(subscriptionID: id)])
            case "resetSubscriptionDeviceID":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String else { throw SubscriptionError.invalidState }
              result(try self.subscriptionStore().resetDeviceID(subscriptionID: id))
            case "routingProfiles":
              let snap = try self.subscriptionStore().routing.snapshot()
              let args = (call.arguments as? [String: Any]) ?? [:]
              let rawID = args["id"] ?? args["profileId"]
              if let rawID, !(rawID is NSNull) {
                guard let id = rawID as? String, !id.isEmpty else {
                  throw RoutingStoreError.invalidImport
                }
                let profiles = snap["profiles"] as? [[String: Any]] ?? []
                guard let match = profiles.first(where: { ($0["id"] as? String) == id }) else {
                  throw RoutingStoreError.notFound
                }
                var filtered = snap
                filtered["profile"] = match
                filtered["profiles"] = [match]
                result(filtered)
              } else {
                result(snap)
              }
            case "importRouting":
              let arguments = try Self.arguments(call)
              guard let content = arguments["content"] as? String else {
                throw RoutingStoreError.invalidImport
              }
              result(try await self.importRoutingContent(content))
            case "createRoutingProfile":
              let arguments = try Self.arguments(call)
              guard let content = arguments["content"] as? String else {
                throw RoutingStoreError.invalidImport
              }
              let store = try self.subscriptionStore()
              var created = ""
              var snapshot = try await self.performRoutingMutation(store) {
                created = try store.routing.create(content)
                return store.routing.snapshot()
              }
              snapshot["createdId"] = created
              result(snapshot)
            case "updateRoutingProfile":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String,
                    let content = arguments["content"] as? String else {
                throw RoutingStoreError.invalidImport
              }
              let discardRemoved = arguments["discardRemovedPolicyRules"] as? Bool ?? false
              let store = try self.subscriptionStore()
              result(try await self.performRoutingMutation(store) {
                try store.routing.update(id: id, content: content, discardRemovedPolicyRules: discardRemoved)
              })
            case "policyGroups":
              let store = try self.subscriptionStore()
              let args = (call.arguments as? [String: Any]) ?? [:]
              let rawID = args["id"] ?? args["groupId"]
              let encodedGroups = try RoutingDomainDecoder.encodeJSONArray(store.routing.policyGroupsSnapshot())
              if let rawID, !(rawID is NSNull) {
                guard let id = rawID as? String, !id.isEmpty else {
                  throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
                }
                guard let match = encodedGroups.first(where: { ($0["id"] as? String) == id }) else {
                  throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing"))
                }
                result([
                  "revision": store.coordinatedRevision,
                  "group": match,
                  "groups": [match],
                  "policyGroups": [match],
                  "pendingIdentityChangeDetails": store.routing.pendingIdentityChangeDetails(),
                ])
              } else {
                result([
                  "revision": store.coordinatedRevision,
                  "groups": encodedGroups,
                  "policyGroups": encodedGroups,
                  "pendingIdentityChangeDetails": store.routing.pendingIdentityChangeDetails(),
                ])
              }
            case "policyCapabilities":
              result(try await self.readPolicyCapabilities())
            case "readPolicyGroups", "policyGroupStatus":
              result(try await self.readPolicyGroupsStatus())
            case "selectPolicyMember":
              result(try await self.selectPolicyMember(try Self.arguments(call)))
            case "checkPolicyGroup":
              result(try await self.checkPolicyGroup(try Self.arguments(call)))
            case "policyRepairState":
              result(try self.policyRepairStateSnapshot())
            case "createPolicyGroup", "updatePolicyGroup":
              let store = try self.subscriptionStore()
              guard store.trustedPolicyGroupsEnabled else {
                throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
              }
              let arguments = try Self.arguments(call)
              let expected = try Self.strictRequiredRevision(arguments["expectedRevision"])
              let isUpdate = call.method == "updatePolicyGroup"
              let group = try Self.decodePolicyGroupMutation(
                arguments,
                isUpdate: isUpdate,
                existingGroups: store.routing.policyGroupsSnapshot()
              )
              var snapshot = try store.savePolicyGroup(
                group,
                expectedRevision: expected,
                createOnly: !isUpdate,
                updateOnly: isUpdate
              )
              let savedGroups = store.routing.policyGroupsSnapshot()
              let encodedGroups = try RoutingDomainDecoder.encodeJSONArray(savedGroups)
              if let saved = savedGroups.first(where: { $0.id == group.id }) {
                snapshot["group"] = try RoutingDomainDecoder.encodeJSONObject(saved)
              }
              snapshot["groups"] = encodedGroups
              snapshot["revision"] = store.coordinatedRevision
              result(snapshot)
            case "deletePolicyGroup":
              let store = try self.subscriptionStore()
              guard store.trustedPolicyGroupsEnabled else {
                throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
              }
              let arguments = try Self.arguments(call)
              let rawID = arguments["id"] ?? arguments["groupId"]
              guard let id = rawID as? String, !id.isEmpty else {
                throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
              }
              let expected = try Self.strictRequiredRevision(arguments["expectedRevision"])
              let policyResolution: [String: Any]?
              if let rawRes = arguments["policyResolution"], !(rawRes is NSNull) {
                guard let map = rawRes as? [String: Any] else {
                  throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
                }
                policyResolution = map
              } else {
                policyResolution = nil
              }
              let impact = (try? store.policyImpact(mutation: .deleteGroup(id), perAppTargets: self.settingsStore.current.perAppTargets)) ?? [:]
              do {
                var snapshot = try store.deletePolicyGroup(
                  id: id,
                  expectedRevision: expected,
                  policyResolution: policyResolution
                )
                let encodedGroups = try RoutingDomainDecoder.encodeJSONArray(store.routing.policyGroupsSnapshot())
                snapshot["revision"] = store.coordinatedRevision
                snapshot["impact"] = impact
                snapshot["groups"] = encodedGroups
                result(snapshot)
              } catch RoutingStoreError.policy(let policyError) where policyError.code == "policy_group_in_use" {
                result(FlutterError(
                  code: "policy_group_in_use",
                  message: policyError.reason ?? "Policy group is in use.",
                  details: impact.isEmpty ? policyError.details : impact
                ))
              }
            case "routingPolicy":
              let arguments = try Self.arguments(call)
              guard let id = (arguments["id"] as? String) ?? (arguments["profileId"] as? String),
                    !id.isEmpty else { throw RoutingStoreError.notFound }
              let store = try self.subscriptionStore()
              _ = try store.routing.profileWorkingJSON(id: id)
              var response: [String: Any] = [
                "id": id,
                "revision": store.coordinatedRevision,
                "pendingIdentityChangeDetails": store.routing.pendingIdentityChangeDetails(forProfileID: id),
              ]
              if let policy = store.routing.profilePolicy(id: id) {
                response["policy"] = try RoutingDomainDecoder.encodeJSONObject(policy)
              } else {
                response["policy"] = NSNull()
              }
              result(response)
            case "validateRoutingPolicy":
              let arguments = try Self.arguments(call)
              guard let id = (arguments["id"] as? String) ?? (arguments["profileId"] as? String),
                    !id.isEmpty else {
                throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
              }
              let store = try self.subscriptionStore()
              result(try Self.validateRoutingPolicyResponse(store: store, profileID: id, rawPolicy: arguments["policy"]))
            case "updateRoutingPolicy":
              let arguments = try Self.arguments(call)
              guard let id = (arguments["id"] as? String) ?? (arguments["profileId"] as? String),
                    !id.isEmpty else {
                throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
              }
              let expected = try Self.strictRequiredRevision(arguments["expectedRevision"])
              let policy: RoutingPolicyDocument?
              if let rawPolicy = arguments["policy"], !(rawPolicy is NSNull) {
                policy = try RoutingDomainDecoder.decodeJSONObject(RoutingPolicyDocument.self, from: rawPolicy)
              } else {
                policy = nil
              }
              var snapshot = try self.subscriptionStore().updateRoutingPolicy(profileID: id, policy: policy, expectedRevision: expected)
              snapshot["profileId"] = id
              snapshot["revision"] = try self.subscriptionStore().coordinatedRevision
              result(snapshot)
            case "routingPolicyImpact":
              let arguments = try Self.arguments(call)
              let store = try self.subscriptionStore()
              result(try Self.handleRoutingPolicyImpact(
                store: store,
                arguments: arguments,
                perAppTargets: self.settingsStore.current.perAppTargets
              ))
            case "confirmRoutingTarget":
              let arguments = try Self.arguments(call)
              let store = try self.subscriptionStore()
              let confirmations = try Self.decodePolicyConfirmations(arguments)
              let reply = try store.confirmRoutingTargets(confirmations)
              let repairs = store.routing.policyRepairSummary()
              self.policyRepairStatus.pendingIdentityChanges = repairs.pendingIdentityChanges
              self.policyRepairStatus.unavailableRules = repairs.unavailableRules
              self.policyRepairStatus.blockedGroups = repairs.blockedGroups
              self.policyRepairStatus.emptyGroups = repairs.emptyGroups
              self.policyRepairStatus.pendingCatalogRevision = store.coordinatedRevision
              self.channel.invokeMethod("subscriptionsChanged", arguments: nil)
              result(reply)
            case "routingPolicyBudget":
              var arguments = try Self.arguments(call)
              arguments["deviceClass"] = SubscriptionStore.hostDeviceClass
              result(try self.subscriptionStore().evaluatePolicyBudget(arguments))
            case "exportRoutingProfile":
              let arguments = try Self.arguments(call)
              guard let id = (arguments["id"] as? String) ?? (arguments["profileId"] as? String),
                    !id.isEmpty else { throw RoutingStoreError.notFound }
              let mode = arguments["mode"] ?? "export"
              let format = arguments["format"] ?? "json"
              guard let modeStr = mode as? String, ["preview", "export"].contains(modeStr),
                    let formatStr = format as? String, ["json", "base64"].contains(formatStr) else {
                throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
              }
              let acceptLoss: Bool
              if let raw = arguments["acceptLoss"], !(raw is NSNull) {
                guard let flag = raw as? Bool else {
                  throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
                }
                acceptLoss = flag
              } else { acceptLoss = false }
              let allowManaged: Bool
              if let raw = arguments["allowManagedSnapshot"], !(raw is NSNull) {
                guard let flag = raw as? Bool else {
                  throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
                }
                allowManaged = flag
              } else { allowManaged = false }
              result(try self.subscriptionStore().exportRoutingProfile(
                profileID: id,
                mode: modeStr,
                format: formatStr,
                acceptLoss: acceptLoss,
                allowManagedSnapshot: allowManaged
              ))
            case "duplicateRoutingProfile":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String else { throw RoutingStoreError.notFound }
              result(try self.subscriptionStore().routing.duplicate(id: id))
            case "deleteRoutingProfile":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String else { throw RoutingStoreError.notFound }
              let store = try self.subscriptionStore()
              result(try await self.performRoutingMutation(store) {
                try store.routing.delete(id: id)
              })
            case "resetRoutingProfile":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String else { throw RoutingStoreError.notFound }
              let store = try self.subscriptionStore()
              result(try await self.performRoutingMutation(store) {
                try store.routing.reset(id: id)
              })
            case "setRoutingProfileEnabled":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String,
                    let enabled = arguments["enabled"] as? Bool else {
                throw RoutingStoreError.notFound
              }
              let store = try self.subscriptionStore()
              result(try await self.performRoutingMutation(store) {
                try store.routing.setEnabled(id: id, enabled: enabled)
              })
            case "assignRoutingProfile":
              let arguments = try Self.arguments(call)
              guard let subscriptionID = arguments["subscriptionId"] as? String else {
                throw RoutingStoreError.notFound
              }
              let store = try self.subscriptionStore()
              guard store.hasSubscription(id: subscriptionID) else {
                throw SubscriptionError.notFound
              }
              result(try await self.performRoutingMutation(store) {
                try store.routing.assign(
                  subscriptionID: subscriptionID,
                  profileID: arguments["profileId"] as? String,
                  enable: arguments["enable"] as? Bool ?? false
                )
              })
            case "updateSubscriptionFetchOptions":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String, let options = arguments["options"] as? [String: Any] else {
                throw SubscriptionError.invalidURL
              }
              result(try self.subscriptionStore().updateFetchOptions(id: id, options: options))
            case "exportCatalogBackup":
              let arguments = try Self.arguments(call)
              guard let password = arguments["password"] as? String else { throw SubscriptionError.invalidFeed }
              let store = try self.subscriptionStore()
              let forceV2 = (arguments["version"] as? Int) == 2
              let text: String
              let excluded: [[String: String]]
              var extraCounts: [String: Any]? = nil
              if store.routing.hasV2PolicyState || forceV2 {
                let sealed = try store.sealBackup(password: password, forceV2: true)
                text = sealed.text
                excluded = sealed.excluded
                extraCounts = sealed.counts
              } else {
                // Subscriptions a backup may not hold are left out; the result names them.
                let backup = try store.backupCatalog()
                let sealed = try await Self.invokeCore(method: "sealCatalogBackup",
                  payload: ["catalog": backup.document, "password": password], timeout: 60)
                guard let value = sealed["text"] as? String else { throw SubscriptionError.invalidFeed }
                text = value
                excluded = backup.excluded
              }
              if arguments["headless"] as? Bool == true {
                var out: [String: Any] = ["text": text, "excluded": excluded]
                if let extraCounts { out["excludedCounts"] = extraCounts }
                result(out)
              } else {
                try CatalogBackupFile.save(text)
                var out: [String: Any] = ["excluded": excluded]
                if let extraCounts { out["excludedCounts"] = extraCounts }
                result(out)
              }
            case "restoreCatalogBackup":
              try await self.stopForCatalogChange()
              let arguments = try Self.arguments(call)
              guard let password = arguments["password"] as? String else { throw SubscriptionError.invalidFeed }
              let text: String
              if arguments["headless"] as? Bool == true {
                guard let content = arguments["content"] as? String,
                      content.utf8.count <= 12 * 1024 * 1024 else { throw SubscriptionError.invalidFeed }
                text = content
              } else { text = try CatalogBackupFile.open() }
              let envelopeVersion = try CatalogBackupEnvelope.envelopeVersion(text)
              let payload: [String: Any]
              if envelopeVersion == 2 {
                let opened = try SubscriptionStore.openBackup(text: text, password: password)
                guard opened.version == 2 else { throw SubscriptionError.invalidFeed }
                payload = opened.catalog
              } else {
                let opened = try await Self.invokeCore(method: "openCatalogBackup",
                  payload: ["text": text, "password": password], timeout: 60)
                guard let v1 = opened["catalog"] as? [String: Any],
                      let verNum = v1["version"] as? NSNumber,
                      CFGetTypeID(verNum) != CFBooleanGetTypeID(),
                      verNum.doubleValue == Double(verNum.intValue),
                      verNum.intValue == 1 else { throw SubscriptionError.invalidFeed }
                payload = v1
              }
              let disabled = AutomationConfiguration()
              let disabledData = try JSONEncoder().encode(disabled)
              let store = try self.subscriptionStore()
              let perAppServerIDs = Set(self.settingsStore.current.perAppTargets.values.compactMap {
                $0.hasPrefix("node:") ? String($0.dropFirst(5)) : nil
              })
              do {
                _ = try await store.beginBackupRestore(payload, expectedVersion: envelopeVersion, perAppServerIDs: perAppServerIDs)
                try await self.removeSavedPlan()
                try Task.checkCancellation()
                try store.finishBackupRestore()
              } catch {
                try store.rollbackPublication()
                throw error
              }
              // Per-app server targets name servers by ID, which the restore renumbered.
              try? self.settingsStore.save(self.settingsStore.current.remappingPerAppServers(store.restoredNodeIDs))
              self.invalidateAutomation(configuration: true)
              self.automationConfiguration = disabled
              self.automationDefaults.set(disabledData, forKey: Self.automationKey)
              self.automationUnreadable = false
              self.automationPaused = false
              self.automationStatus = "disabled"
              self.saveEpisode()
              self.scheduleMaintenance()
              await self.reclaimRoutingFiles()
              result(store.snapshot())
            case "resetStorage":
              result(try await self.resetStorage())
            case "repairTunnel":
              try await self.repairTunnel()
              result(["state": "disconnected"])
            case "renameSubscription":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String else {
                throw SubscriptionError.notFound
              }
              result(try self.subscriptionStore().rename(id: id, name: arguments["name"] as? String))
            case "openProviderLink":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String, let action = arguments["action"] as? String else { throw SubscriptionError.notFound }
              let url = try self.subscriptionStore().providerURL(subscriptionID: id, action: action)
              guard NSWorkspace.shared.open(url) else { throw SubscriptionError.invalidURL }
              result(["opened": true])
            case "shareClient":
              let args = try Self.arguments(call)
              guard let id = args["id"] as? String else { throw SubscriptionError.notFound }
              let text = try self.subscriptionStore().sharingText(id: id, subscription: args["subscription"] as? Bool == true)
              var shared = try await Self.invokeCore(method: "clientQR", payload: ["text": text])
              shared["text"] = text
              result(shared)
            // A local group has no subscription link; its servers share as links. Flutter words a refusal
            // from the codes the Windows and Linux backend gives, with the server's name as the details.
            case "shareLinks":
              let args = try Self.arguments(call)
              guard let id = args["subscriptionId"] as? String, let nodeIDs = args["nodeIds"] as? [String] else {
                throw SubscriptionError.notFound
              }
              do {
                result(["text": try await self.subscriptionStore().shareLinks(subscriptionID: id, nodeIDs: nodeIDs)])
              } catch SubscriptionError.incompatibleProfile(let message) where message.hasSuffix(SubscriptionStore.noShareLinkSuffix) {
                result(FlutterError(code: "no_share_link", message: message,
                                    details: String(message.dropLast(SubscriptionStore.noShareLinkSuffix.count))))
              } catch SubscriptionError.incompatibleProfile(SubscriptionStore.sharingDisabledMessage) {
                throw NodeConfigRefusal.sharingDisabled
              }
            case "qrCode":
              guard let text = try Self.arguments(call)["text"] as? String, !text.isEmpty else { throw SubscriptionError.invalidFeed }
              result(try await Self.invokeCore(method: "clientQR", payload: ["text": text]))
            // New server: the core makes the one server's text, or names the field to fix; nothing is stored.
            case "composeServer":
              let arguments = try Self.arguments(call)
              var payload: [String: Any] = [:]
              if let fields = arguments["fields"] as? [String: Any] { payload["fields"] = fields }
              if let text = arguments["text"] as? String { payload["text"] = text }
              result(try await Self.invokeCore(method: "composeServer", payload: payload))
            // Showing a server's config is subject to the same provider limits as sharing it.
            case "nodeConfig":
              guard let id = try Self.arguments(call)["id"] as? String else { throw SubscriptionError.notFound }
              result(["config": try self.subscriptionStore().nodeConfig(nodeID: id)])
            case "openTelegramProxy":
              guard let id = try Self.arguments(call)["id"] as? String else { throw SubscriptionError.notFound }
              let url = try self.subscriptionStore().telegramURL(nodeID: id)
              guard NSWorkspace.shared.open(url) else { throw SubscriptionError.invalidURL }
              result(["opened": true])
            case "openUpdateLink":
              // Only the https page an update feed named; the core reads the feed through checkUpdate.
              guard let text = try Self.arguments(call)["url"] as? String,
                    let url = Self.validUpdateOpenURL(text) else {
                throw SubscriptionError.invalidURL
              }
              guard self.openExternalURL(url) else { throw SubscriptionError.invalidURL }
              result(["opened": true])
            case "deleteSubscription":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String else {
                throw SubscriptionError.notFound
              }
              let expectedRev = try Self.optionalStrictUInt64(arguments["expectedRevision"])
              let approvedImpact = arguments["approvedImpact"] as? Bool ?? false
              let store = try self.subscriptionStore()
              let previousRouting = try store.routing.checkpoint()
              let previousRevision = try store.routing.runtimeRevision(subscriptionID: store.selectedSubscriptionID())
              // A refresh that dropped the selected server can leave the tunnel running on it, its secret
              // retired in this subscription while another subscription's server is selected. The deletion
              // takes that secret, so it stops the tunnel too, as when the selection is in it.
              let runningSecret = (try? await self.loadManager()).flatMap { manager -> String? in
                guard ![.disconnected, .invalid].contains(manager.connection.status),
                      let payload = (manager.protocolConfiguration as? NETunnelProviderProtocol)?
                        .providerConfiguration?["planPayload"] as? Data,
                      let plan = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] else { return nil }
                return plan["secretRef"] as? String
              }
              let removesSelection = store.removesSelection(subscriptionID: id) ||
                runningSecret.map { store.holdsSecret($0, subscriptionID: id) } == true
              let previousIntent = self.commands.intent
              let previousSettings = self.settingsStore.current
              let deletedNodes = store.nodeIDs(subscriptionID: id)
              let rewrittenSettings = previousSettings.routingPerAppServersInstead(deletedNodes)
              let affectedTargets = previousSettings.perAppTargets.filter { rewrittenSettings.perAppTargets[$0.key] != $0.value }
              let requiresPerAppSync = removesSelection ? false : try await self.runningPlanUsesPerAppTargets(
                affectedTargets, deletedNodeIDs: deletedNodes, subscriptionID: id, store: store)
              let previousCorePlanStale = self.corePlanStale
              var synchronized = false, stopped = false, savedSettings = false
              let deleted: (snapshot: [String: Any], removedSelection: Bool)
              do {
                deleted = try await store.delete(id: id, perAppTargets: affectedTargets,
                                                 expectedRevision: expectedRev, approvedImpact: approvedImpact) {
                  // The store has journaled and saved the deletion by now. One that fails earlier leaves
                  // the subscription, so the tunnel, its saved plan and the intent stay as they were.
                  if !affectedTargets.isEmpty {
                    try self.settingsStore.save(rewrittenSettings)
                    savedSettings = true
                  }
                  if removesSelection {
                    stopped = true
                    try self.commands.persist(.disconnected)
                    try await self.stopForCatalogChange()
                    try await self.removeSavedPlan()
                    return
                  }
                  let revision = try store.routing.runtimeRevision(subscriptionID: store.selectedSubscriptionID())
                  if store.selectedNodeID() != nil && revision != previousRevision {
                    _ = try await self.performRoutingMutation(store, checkpoint: previousRouting) {
                      store.routing.snapshot()
                    }
                    synchronized = true
                  } else {
                    // Its servers leave the tunnel whose core may move to them: deleting a keychain entry
                    // does not take a server from a core that already has it.
                    try await self.reconcileDeleteCorePlan(store: store, requirePerAppTargetSync: requiresPerAppSync)
                  }
                }
              } catch {
                if savedSettings { try? self.settingsStore.save(previousSettings) }
                if self.corePlanUnsaved == nil { self.corePlanStale = previousCorePlanStale }
                if synchronized && !Task.isCancelled {
                  _ = try await self.performRoutingMutation(store) { store.routing.snapshot() }
                }
                if stopped && !Task.isCancelled && previousIntent == .connected {
                  // The store put the subscription back; the connection it carried comes back with it.
                  do {
                    try self.commands.persist(.connected)
                    try await self.prepareSelectedConnection()
                    try await self.connect(automatic: false)
                  } catch { try? self.commands.persist(.disconnected) }
                }
                if case RoutingStoreError.policy(let policyError) = error,
                   policyError.reason == "impactApprovalRequired" {
                  let impact = try? store.policyImpact(
                    mutation: .removeSubscription(id),
                    perAppTargets: self.settingsStore.current.perAppTargets
                  )
                  result(FlutterError(code: policyError.code, message: policyError.reason ?? "Impact approval required.", details: impact ?? policyError.details))
                  return
                }
                throw error
              }
              self.scheduleMaintenance()
              await self.reclaimRoutingFiles()
              result(deleted.snapshot)
            case "selectNode":
              let arguments = try Self.arguments(call)
              guard let id = arguments["id"] as? String else {
                throw SubscriptionError.notFound
              }
              let selection = try await self.selectNode(id: id)
              // The picked server becomes the primary; the allowed backups stay.
              if self.automationConfiguration.enabled {
                let next = self.automationConfiguration.afterManualChoice(nodeID: id,
                  subscriptionID: try self.subscriptionStore().subscriptionID(nodeID: id))
                self.automationConfiguration = next
                self.automationDefaults.set(try JSONEncoder().encode(next), forKey: Self.automationKey)
              }
              result(selection)
            case "connect":
              try await self.prepareSelectedConnection()
#if DEBUG
              if let text = (call.arguments as? [String: Any])?["debugFaultID"] as? String {
                guard let id = UUID(uuidString: text), !self.automationConfiguration.enabled,
                      (try? ProviderDebugFaults.read(id: id)) == nil else {
                  throw RunnerTunnelError.invalidSettings
                }
                let fault = ProviderDebugFaults.Request(id: id, action: .startupFailure,
                  expiresAt: ProcessInfo.processInfo.systemUptime + 30, instanceID: nil, generation: nil)
                try await self.connect(options: ["elarniDebugFault": try JSONEncoder().encode(fault) as NSData],
                                       automatic: false)
              } else {
                try await self.connect(automatic: false)
              }
#else
              try await self.connect(automatic: false)
#endif
              result(["state": "connecting"])
#if DEBUG
            case "debugFault":
              result(try await self.debugFault(Self.arguments(call)))
            case "debugFaultReceipt":
              guard let text = try Self.arguments(call)["id"] as? String, let id = UUID(uuidString: text) else {
                throw RunnerTunnelError.invalidSettings
              }
              if let receipt = try? ProviderDebugFaults.read(id: id) {
                result(try JSONSerialization.jsonObject(with: JSONEncoder().encode(receipt)))
              } else { result(["outcome": "pending"]) }
#endif
            case "disconnect":
              try await self.disconnect()
#if DEBUG
              guard let stoppedAt = self.debugStopCompletedAtMs,
                    let osDisconnectedAt = self.debugOSDisconnectedAtMs else { throw RunnerTunnelError.invalidState }
              result(["state": self.stateName(self.manager?.connection.status ?? .disconnected),
                      "stoppedAtMs": stoppedAt, "osDisconnectedAtMs": osDisconnectedAt])
#else
              result(["state": self.stateName(self.manager?.connection.status ?? .disconnected)])
#endif
            case "state":
              var state: String
              var metrics: [String: Any]?
              do {
                let selected = try await self.loadManager()
                state = self.stateName(selected.connection.status)
                if state == "connected" { self.bridgeRestartFailed = false }
                if ["connected", "reasserting"].contains(state) { metrics = try? await self.runtimeMetrics() }
                else { self.coreFailover = nil; self.perAppUnresolvedNotified = nil }
                // The provider keeps its routes when its core stops by itself, and the system then
                // says reasserting, as during a server switch; the provider tells the two apart.
                if state == "reasserting", let metrics, CoreRestartBudget.coreFailed(metrics) {
                  state = "failed"
                  if CoreRestartBudget.bridgeLost(metrics) {
                    self.restartLostBridge(selected)
                  } else {
                    self.restartStoppedCore(selected)
                  }
                } else if state == "disconnected", self.bridgeRestartFailed, self.commands.intent == .connected {
                  state = "failed"
                  self.restartLostBridge(selected)
                }
              }
              // A successful preferences read with no Elarni profile is a
              // known disconnected state. Actual query errors still propagate.
              catch RunnerTunnelError.notPrepared { state = "disconnected"; self.perAppUnresolvedNotified = nil }
              var liveness = state == "connected" ? metrics?["liveness"] as? String : nil
              if state == "connected", self.coreFailover?["reserveGroup"] as? Bool == true,
                 self.coreFailover?["exhausted"] as? Bool == true { liveness = "exhausted" }
              let repairSummary = self.subscriptions?.routing.policyRepairSummary()
              result(["state": state,
                      "connectionIntent": self.commands.intent?.rawValue ?? "unknown",
                      "liveness": liveness.map { $0 as Any } ?? NSNull(),
                      "usingPreviousConfig": self.policyRepairStatus.usingPreviousConfig,
                      "runningSnapshotDiverged": self.policyRepairStatus.runningSnapshotDiverged,
                      "policyRepairCount": repairSummary?.affectedCount ?? self.policyRepairStatus.affectedCount])
            case "runtimeMetrics":
              result(try await self.runtimeMetrics())
            case "readLogs":
              let after = ((call.arguments as? [String: Any])?["after"] as? NSNumber)?.int64Value ?? 0
              result(try await self.readLogs(after: after))
            case "readConnections":
              let arguments = call.arguments as? [String: Any]
              result(try await self.readConnections(epoch: (arguments?["epoch"] as? NSNumber)?.int64Value ?? 0,
                                                    after: (arguments?["after"] as? NSNumber)?.int64Value ?? 0))
            case "saveLogs":
              try self.saveLogs((call.arguments as? [String: Any])?["content"] as? String)
              result([:])
            case "pingNode":
              result(try await self.pingNode(arguments: Self.arguments(call)))
            case "exportEvidence":
              result(try await self.exportEvidence(issueCodes: (call.arguments as? [String: Any])?["issueCodes"] as? [String] ?? [],
                headless: (call.arguments as? [String: Any])?["headless"] as? Bool == true))
            default:
              result(FlutterMethodNotImplemented)
            }
          }
          if checksRevision && self.automationRevision() != revision {
            self.invalidateAutomation(configuration: true)
            self.automation.rearm(now: self.automationNow())
            self.automationPaused = false
            self.saveEpisode()
          }
        } catch is CancellationError {
          result(Self.flutterError("operation_cancelled"))
        } catch DiagnosticLog.Failure.empty {
          result(Self.flutterError("recording_empty"))
        } catch TunnelCommandCoordinator.Failure.unreadableIntent {
          result(Self.flutterError("connection_intent_unreadable"))
        } catch RunnerTunnelError.onDemandSuspensionFailed {
          result(Self.flutterError("on_demand_suspension_failed"))
        } catch RunnerTunnelError.disconnectTimedOut {
          result(Self.flutterError("disconnect_timed_out"))
        } catch RunnerTunnelError.connectionIntentRequired {
          result(Self.flutterError("connection_intent_required"))
        } catch RunnerTunnelError.busy {
          result(Self.flutterError("busy"))
        } catch RunnerTunnelError.settingsBusyConnecting {
          result(Self.flutterError("settings_busy_connecting"))
        } catch RunnerTunnelError.nodeSwitchFailedRestored {
          result(Self.flutterError("node_switch_failed_restored"))
        } catch RunnerTunnelError.nodeSwitchRestoreFailed {
          result(Self.flutterError("node_switch_restore_failed"))
        } catch RunnerTunnelError.icmpFailedRestored {
          result(Self.flutterError("icmp_failed_restored"))
        } catch RunnerTunnelError.icmpRestoreFailed {
          result(Self.flutterError("icmp_restore_failed"))
        } catch RunnerTunnelError.disconnectToTest {
          result(FlutterError(code: "disconnect_to_test", message: "While connected, this test can't reach the server. Disconnect to test it.", details: nil))
        } catch RunnerTunnelError.unsupportedPingMethod {
          result(FlutterError(code: "unsupported_ping_method", message: "Direct TCP is not supported by this endpoint's transport. Use Proxy testing.", details: nil))
        } catch RunnerTunnelError.listenerUnavailable(let port) {
          result(FlutterError(code: "listener_unavailable", message: "Port \(port) is occupied or unavailable. Choose another listener port.", details: port))
        } catch RunnerTunnelError.perAppTargetMissing(let rules) {
          result(FlutterError(code: "per_app_target_missing", message: "An app in Per-app routing uses a server that no longer exists. Choose another target for it in Per-app routing.", details: rules))
        } catch RunnerTunnelError.perAppTargetChained(let rules) {
          result(FlutterError(code: "per_app_target_chained", message: "An app in Per-app routing is routed through a server that connects through another server. Such a server cannot be an app's target. Choose another server for that app in Per-app routing.", details: rules))
        } catch RunnerTunnelError.perAppProxyOwnPort(let rules) {
          result(FlutterError(code: "per_app_proxy_own_port", message: "An app in Per-app routing uses a local proxy on that port. Choose another port, or change that app's target first.", details: rules))
        } catch RunnerTunnelError.invalidRouteEnforcement {
          result(FlutterError(code: "invalid_route_enforcement", message: "Route enforcement requires specific included routes and Include all networks off. For a full tunnel, turn enforcement off and use Include all networks.", details: nil))
        } catch let failure as RunnerProbeFailure {
          result(FlutterError(code: "operation_failed", message: "Proxy probe failed", details: failure.details))
        } catch let failure as AutomationFailure {
          result(Self.flutterError("automation_" + failure.rawValue))
        } catch RoutingStoreError.noSelectedSubscription {
          result(FlutterError(code: "no_selected_subscription", message: Self.noSelectionMessage, details: nil))
        } catch RoutingStoreError.routeModelTooLarge {
          result(FlutterError(code: "route_model_too_large", message: "This routing profile is too large: its rules and lists exceed 8 MB. Remove some rules or managed lists.", details: nil))
        } catch RoutingStoreError.geofileTooLarge {
          result(FlutterError(code: "input_too_large", message: RoutingStore.geofileTooLargeMessage, details: nil))
        } catch RoutingStoreError.missingGeodata(let missing) {
          result(FlutterError(code: "missing_geodata", message: "Proxy rules and servers need codes the geofiles lack: \(missing.joined(separator: ", ")). Fix the profile or its geofile links.", details: nil))
        } catch RoutingStoreError.policy(let policyError) {
          result(FlutterError(code: policyError.code, message: policyError.reason ?? "Policy validation failed.", details: policyError.details))
        } catch let liveError as PolicyLiveControlError {
          result(Self.flutterError(liveError.errorCode))
        } catch RoutingStoreError.unsupportedSchemaVersion, SubscriptionError.unsupportedSchemaVersion {
          result(Self.flutterError(StorageFailure.unsupportedVersion))
        } catch let refusal as NodeConfigRefusal {
          result(Self.flutterError(refusal.rawValue))
        } catch FileSaveFailure.invalidRequest {
          result(Self.flutterError("invalid_request"))
        } catch FileSaveFailure.saveFailed {
          result(Self.flutterError("save_failed"))
        } catch SubscriptionError.incompatibleProfile(let message) {
          result(FlutterError(code: "unsupported_profile", message: message, details: nil))
        } catch SubscriptionError.noSupportedNodes {
          result(FlutterError(code: "unsupported_profile", message: "No supported server configuration was found.", details: nil))
        } catch SubscriptionError.unencryptedServer {
          result(FlutterError(code: "unencrypted_server", message: "This server has no encryption: no TLS, REALITY or VLESS encryption. Elarni accepts such a server only on a private network.", details: nil))
        } catch SubscriptionError.invalidFeed {
          result(FlutterError(code: "invalid_profile", message: "The input is not a valid client profile or subscription.", details: nil))
        } catch SubscriptionError.hwidRequired {
          result(Self.flutterError("hwid_required"))
        } catch SubscriptionError.hwidLimit {
          result(Self.flutterError("hwid_limit"))
        } catch SubscriptionError.feedTooLarge {
          result(Self.flutterError("input_too_large"))
        } catch SubscriptionError.invalidURL {
          result(Self.flutterError("invalid_url"))
        } catch SubscriptionError.notSubscriptionURL {
          result(Self.flutterError("not_subscription_url"))
        } catch RunnerTunnelError.invalidState, RunnerTunnelError.bridgeLost, RunnerTunnelError.protectedRestartForbidden {
          result(Self.flutterError("connection_failed"))
        } catch RunnerTunnelError.notPrepared {
          result(Self.flutterError("native_unavailable"))
        } catch SubscriptionError.keychainFailure {
          result(Self.flutterError("missing_credentials"))
        } catch SubscriptionError.fetchClass(let code) {
          result(Self.flutterError(code))
        } catch SubscriptionError.fetchFailed {
          result(Self.flutterError("fetch_failed"))
        } catch RunnerTunnelError.invalidSettings {
          result(Self.flutterError("invalid_settings"))
        } catch let failure as StorageFailure {
          result(Self.flutterError(failure.code))
        } catch {
          let failure = error as NSError
          result(Self.flutterError(failure.domain == NEVPNErrorDomain ? "vpn_configuration_failed" : "operation_failed"))
        }
      }
    }
    guard observesSystem else { return }
    syncHostRecording()
    deepLinkObserver = NotificationCenter.default.addObserver(
      forName: RoutingDeepLinkInbox.notification,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      Task { @MainActor in
        await self?.processDeepLinks(RoutingDeepLinkInbox.takeAll())
      }
    }
    // Observe VPN configuration changes before startup's first preferences lookup so an
    // invalidation during startup cannot be lost behind a negative-cached miss.
    automationObservers.append(NotificationCenter.default.addObserver(
      forName: .NEVPNConfigurationChange, object: nil, queue: .main
    ) { [weak self] _ in
      Task { @MainActor in
        guard let self else { return }
        self.handleConfigurationChange()
      }
    })
    Task { @MainActor [weak self] in
      await self?.processDeepLinks(RoutingDeepLinkInbox.takeAll())
    }
    Task { @MainActor [weak self] in
      guard let self else { return }
      try? await self.commands.perform {
        try await self.reconcileDisconnectedIntent()
        try await self.reconcileInterruptedPublication(allowProtectedTeardown: false)
      }
      self.startAutomationObservation()
      self.scheduleMaintenance()
    }
  }

  deinit {
    channel.setMethodCallHandler(nil)
    if let deepLinkObserver { NotificationCenter.default.removeObserver(deepLinkObserver) }
    automationTimer?.cancel()
    maintenanceTimer?.cancel()
    maintenanceWork?.cancel()
    automationWork?.cancel()
    pathMonitors.forEach { $0.cancel() }
    for observer in automationObservers {
      NotificationCenter.default.removeObserver(observer)
      NSWorkspace.shared.notificationCenter.removeObserver(observer)
    }
  }

  @MainActor
  private func processDeepLinks(_ values: [String]) async {
    var failure: String?
    var notice: String?
    for value in values {
      do {
        try Task.checkCancellation()
        if let action = RoutingDomainDecoder.classifyLinkAction(value) {
          try await performConnectionAction(action, confirm: true)
          continue
        }
        let stopGeneration = explicitStopGeneration
        try await reconcileInterruptedIfNeeded(stopping: false, allowProtectedTeardown: false)
        if explicitStopGeneration != stopGeneration { throw CancellationError() }
        let store = try subscriptionStore()
        let input = try store.normalizeClientInput(value)
        if RoutingDomainDecoder.containsForgedPolicyGroupImportVersion(value) ||
           RoutingDomainDecoder.containsForgedPolicyGroupImportVersion(input.text) {
          throw SubscriptionError.incompatibleProfile(
            "This Clash profile contains invalid or unsupported options. Use the provider’s Xray JSON format for advanced groups, rules, or DNS."
          )
        }
        let routing = RoutingDomainDecoder.isRoutingLink(input.text)
        if routing && RoutingDomainDecoder.containsForbiddenRoutingPolicyKeys(input.text) {
          throw RoutingStoreError.invalidImport
        }
        guard await confirmLink(routing ? String(localized: "A link wants to import a routing profile.") : String(localized: "A link wants to import a client profile."),
                                action: String(localized: "Import")) else { continue }
        if routing {
          try await commands.perform { _ = try await self.importRoutingContent(input.text) }
        } else {
          defer { scheduleMaintenance() }
          var id = ""
          try await commands.perform { id = try await store.registerProfiles(value) }
          _ = try await store.refresh(id: id, explicitImport: true)
          notice = refreshNotices.removeValue(forKey: id) ?? notice
        }
      } catch RoutingStoreError.noSelectedSubscription { failure = failure ?? Self.noSelectionMessage }
      catch { failure = failure ?? "One or more client links could not be handled. Check the link and connection status." }
    }
    channel.invokeMethod("subscriptionsChanged", arguments: (failure ?? notice).map { ["error": $0] })
  }

  /// Runs a connection link's action ("connect", "disconnect", "toggle" or "status", as
  /// `RoutingDomainDecoder.classifyLinkAction` names them) and the Shortcuts actions. A link
  /// confirms connect/disconnect state changes first; an authenticated Shortcuts action does not.
  @MainActor
  func performConnectionAction(_ action: String, confirm: Bool) async throws {
    // Capture Toggle before recovery changes intent; a requested Stop must
    // not turn into Connect after the interrupted publication is reconciled.
    let method = action == "toggle" ? (commands.intent == .connected ? "disconnect" : "connect") : action
    let stopping = method == "disconnect"
    if confirm && method != "status" {
      let message = stopping
        ? String(localized: "A link asks Elarni to disconnect.")
        : String(localized: "A link asks Elarni to connect.")
      let title = stopping ? String(localized: "Disconnect") : String(localized: "Connect")
      guard await confirmLink(message, action: title) else { return }
    }
    if stopping { explicitStopGeneration += 1 }
    let stopGeneration = explicitStopGeneration
    try await reconcileInterruptedIfNeeded(stopping: stopping, allowProtectedTeardown: method != "status")
    if !stopping && method != "status" && explicitStopGeneration != stopGeneration { throw CancellationError() }
    // The native control checks run no application, so NSApp is nil there.
    NSApp?.mainWindow?.deminiaturize(nil)
    NSApp?.activate(ignoringOtherApps: true)
    if method == "status" { return }
    invalidateManagerCache()
    automationCommandReceived(method)
    defer { scheduleAutomation(); scheduleMaintenance() }
    if !stopping { try await downloadMissingLists() }
    if !stopping && explicitStopGeneration != stopGeneration { throw CancellationError() }
    try await commands.perform(intent: stopping ? .disconnected : .connected) {
      if stopping {
        try await self.disconnect()
      } else {
        try await self.reconcileDisconnectedIntent()
        try await self.prepareSelectedConnection()
        try await self.connect(automatic: false)
      }
    }
  }

  // Links come from web pages and other apps; imports and state changes wait for the user.
  @MainActor
  private func confirmLink(_ message: String, action: String) async -> Bool {
    if let confirmLinkAction { return await confirmLinkAction(message, action) }
    guard let app = NSApp else { return false }
    let alert = NSAlert()
    alert.messageText = String(localized: "Open Elarni link?")
    alert.informativeText = message
    alert.addButton(withTitle: action)
    alert.addButton(withTitle: String(localized: "Cancel"))
    app.activate(ignoringOtherApps: true)
    guard let window = app.mainWindow ?? app.windows.first(where: { $0.canBecomeMain }) else {
      return alert.runModal() == .alertFirstButtonReturn
    }
    window.deminiaturize(nil)
    window.makeKeyAndOrderFront(nil)
    return await withCheckedContinuation { done in
      alert.beginSheetModal(for: window) { done.resume(returning: $0 == .alertFirstButtonReturn) }
    }
  }

  @MainActor
  private func exportEvidence(issueCodes: [String], headless: Bool = false) async throws -> [String: Any] {
    let state: String
    do { state = stateName(try await loadManager().connection.status) }
    catch RunnerTunnelError.notPrepared { state = "disconnected" }
    catch { state = "unavailable" }
    var evidence = ConnectionSupportSnapshot.make(state: state,
      provider: (try? await runtimeMetrics()) ?? [:], automation: automationSnapshot(), issueCodes: issueCodes)
    let live = try? await readPolicyGroupsStatus()
    evidence["policy"] = ConnectionSupportSnapshot.policy(live?["active"] as? Bool == true ? lastLivePolicySnapshot : nil,
      unknown: live?["unknown"] as? Bool ?? true, errorCode: live?["error"] as? String, repair: policyRepairStatus)
    if headless { return evidence }
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "elarni-diagnostics.json"
    panel.title = String(localized: "Save connection diagnostics")
    guard panel.runModal() == .OK, let url = panel.url else { throw CancellationError() }
    let data = try JSONSerialization.data(withJSONObject: evidence, options: [.sortedKeys, .prettyPrinted])
    try data.write(to: url, options: [.atomic])
    return evidence
  }

  func writeLogLevel(_ level: String) {
    guard let directory = logsDirectory() else { return }
    try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    try? Data(level.utf8).write(to: directory.appendingPathComponent("level"), options: [.atomic])
  }

  @MainActor
  func readLogs(after: Int64) async throws -> [String: Any] {
    var value: [String: Any] = [:]
    if let selected = try? await loadManager(), let session = selected.connection as? NETunnelProviderSession,
       [.connected, .reasserting].contains(selected.connection.status) {
      // A running extension that did not answer is asked again, not mistaken for one that stopped.
      let request = try JSONSerialization.data(withJSONObject: ["operation": "logs", "after": after])
      guard let response = try await sendProviderMessage(request, session: session),
            let object = try JSONSerialization.jsonObject(with: response) as? [String: Any] else {
        throw RunnerTunnelError.invalidState
      }
      value = object
    } else if let url = logsDirectory()?.appendingPathComponent("last.json"),
              let data = try? Data(contentsOf: url),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
      value = object
      value["entries"] = (object["entries"] as? [[String: Any]] ?? []).filter {
        (($0["seq"] as? NSNumber)?.int64Value ?? 0) > after
      }
    }
    value["level"] = settingsStore.current.logLevel
    if value["entries"] == nil { value["entries"] = [[String: Any]]() }
    return value
  }

  // The running extension's recent connections; none without a tunnel.
  func readConnections(epoch: Int64, after: Int64) async throws -> [String: Any] {
    guard let selected = try? await loadManager(), let session = selected.connection as? NETunnelProviderSession,
          [.connected, .reasserting].contains(selected.connection.status) else {
      return ["epoch": 0, "seq": 0, "connections": [Any]()]
    }
    let request = try JSONSerialization.data(withJSONObject: ["operation": "connections", "epoch": epoch, "after": max(after, 0)])
    guard let response = try await sendProviderMessage(request, session: session),
          let object = try JSONSerialization.jsonObject(with: response) as? [String: Any] else {
      throw RunnerTunnelError.invalidState
    }
    return policyRevisionHistory.enrichConnections(object)
  }

  @MainActor
  func clearLivePolicySessionState() {
    invalidateNegotiatedExtensionCapabilities()
    policyReplay.clear()
    lastLivePolicySnapshot = nil
    runningPolicyPlanData = nil
    policyRepairStatus.usingPreviousConfig = false
    policyRepairStatus.runningSnapshotDiverged = false
    policyRepairStatus.installedPolicyRevision = nil
    policyRepairStatus.divergenceReason = nil
  }

  @MainActor
  func providerMatchesPlan(_ reportedDigest: String?, plan: Data) -> Bool {
    guard let reportedDigest, !reportedDigest.isEmpty else { return false }
    if reportedDigest == Self.planDigest(plan) { return true }
    if let running = runningPolicyPlanData,
       reportedDigest == Self.planDigest(running),
       PolicyPlanTopology.sameTopologyForLiveSelect(running, plan) {
      return true
    }
    if let saved = (manager?.protocolConfiguration as? NETunnelProviderProtocol)?
      .providerConfiguration?["planPayload"] as? Data,
       reportedDigest == Self.planDigest(saved),
       PolicyPlanTopology.sameTopologyForLiveSelect(saved, plan) {
      return true
    }
    return false
  }

  @MainActor
  func readPolicyCapabilities() async throws -> [String: Any] {
    let store = self.subscriptions
    let checkpoint = store?.releaseCheckpoint ?? ApplePolicyCapabilities.releaseCheckpoint
    let fixedEnabled = store?.trustedFixedTargetsEnabled ?? ApplePolicyCapabilities.releaseFixedTargetsEnabled
    let groupsEnabled = store?.trustedPolicyGroupsEnabled ?? ApplePolicyCapabilities.releasePolicyGroupsEnabled
    let capEpoch = negotiatedExtensionCapabilityEpoch
    var extCaps: [String: Any]?
    var extConnected = false
    if let selected = try? await loadManager(),
       [.connected, .reasserting].contains(selected.connection.status),
       let session = selected.connection as? NETunnelProviderSession {
      extConnected = true
      let request = try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "operation": "policyCapabilities"])
      if let data = try? await sendProviderMessage(request, session: session, timeout: 5),
         let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
         object["code"] as? String == "ok",
         let caps = object["capabilities"] as? [String: Any] {
        extCaps = caps
      }
    }
    let stillConnected = manager.map { [.connected, .reasserting].contains($0.connection.status) } ?? false
    let extClashCap: Int
    if extConnected, stillConnected, capEpoch == negotiatedExtensionCapabilityEpoch,
       let extCaps, (extCaps["manifest"] as? Int) == 1 {
      extClashCap = max(0, min(1, (extCaps["clashGroupImport"] as? Int) ?? 0))
    } else {
      extClashCap = 0
    }
    if capEpoch == negotiatedExtensionCapabilityEpoch {
      negotiatedExtensionGroupImportVersion = stillConnected ? extClashCap : 0
    } else if !stillConnected {
      negotiatedExtensionGroupImportVersion = 0
    }
    let coreCaps = SubscriptionFeedFetcher.corePolicyCapabilities()
    let coreClashCap: Int
    if let coreCaps, (coreCaps["manifest"] as? Int) == 1 {
      coreClashCap = max(0, min(1, (coreCaps["clashGroupImport"] as? Int) ?? 0))
    } else {
      coreClashCap = 0
    }
    let intersectedClashCap = ApplePolicyCapabilities.intersect(
      checkpoint: checkpoint,
      host: checkpoint.policyGroupImportVersion,
      domain: 1,
      core: coreClashCap,
      helper: extClashCap
    )
    let rawManifest = (extCaps?["manifest"] as? Int) ?? (coreCaps?["manifest"] as? Int) ?? (fixedEnabled ? 1 : 0)
    let rawSelection = (extCaps?["selection"] as? Int) ?? (coreCaps?["selection"] as? Int) ?? (groupsEnabled ? 1 : 0)
    let rawReload = (extCaps?["reload"] as? Int) ?? (coreCaps?["reload"] as? Int) ?? (fixedEnabled ? 1 : 0)
    let rawDNS = (extCaps?["dns"] as? Int) ?? (coreCaps?["dns"] as? Int) ?? (fixedEnabled ? 1 : 0)
    return [
      "manifest": fixedEnabled ? rawManifest : 0,
      "selection": groupsEnabled ? min(1, max(0, rawSelection)) : 0,
      "reload": fixedEnabled ? min(1, max(0, rawReload)) : 0,
      "dns": fixedEnabled ? min(1, max(0, rawDNS)) : 0,
      "clashGroupImport": intersectedClashCap,
      "releaseCheckpoint": checkpoint.rawValue,
      "fixedTargetsEnabled": fixedEnabled,
      "policyGroupsEnabled": groupsEnabled,
    ]
  }

  @MainActor
  private func savedPlanPolicyRevision(from manager: NETunnelProviderManager?) -> UInt64? {
    let payload = runningPolicyPlanData ?? (manager?.protocolConfiguration as? NETunnelProviderProtocol)?
      .providerConfiguration?["planPayload"] as? Data
    guard let payload,
          let obj = try? JSONSerialization.jsonObject(with: payload) as? [String: Any],
          (obj["schemaVersion"] as? NSNumber)?.intValue == 2,
          let policy = obj["policy"] as? [String: Any] else { return nil }
    return PolicyLiveSnapshot.strictUInt64(policy["revision"])
  }

  @MainActor
  private func queryLivePolicySnapshot(session: NETunnelProviderSession) async throws -> PolicyLiveSnapshotDecodeResult {
    let request = try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "operation": "readPolicyGroups"])
    guard let responseData = try await sendProviderMessage(request, session: session, timeout: 5),
          let object = try? JSONSerialization.jsonObject(with: responseData) as? [String: Any] else {
      return .unknown(errorCode: "policy_invalid")
    }
    return PolicyLiveSnapshot.decodeEnvelope(object)
  }

  @MainActor
  func readPolicyGroupsStatus() async throws -> [String: Any] {
    let catalogRev = subscriptions?.coordinatedRevision
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared {
      var inactive: [String: Any] = [
        "active": false, "unknown": false, "stale": false,
        "usingPreviousConfig": false, "runningSnapshotDiverged": false,
        "groups": [Any](),
      ]
      if let catalogRev { inactive["catalogRevision"] = catalogRev }
      return inactive
    }
    guard [.connected, .reasserting].contains(selected.connection.status),
          let session = selected.connection as? NETunnelProviderSession else {
      var inactive: [String: Any] = [
        "active": false, "unknown": false, "stale": false,
        "usingPreviousConfig": false, "runningSnapshotDiverged": false,
        "groups": [Any](),
      ]
      if let catalogRev { inactive["catalogRevision"] = catalogRev }
      return inactive
    }
    let decoded: PolicyLiveSnapshotDecodeResult
    do {
      decoded = try await queryLivePolicySnapshot(session: session)
    } catch {
      lastLivePolicySnapshot = nil
      return [
        "active": true, "unknown": true, "stale": false,
        "usingPreviousConfig": policyRepairStatus.usingPreviousConfig,
        "runningSnapshotDiverged": policyRepairStatus.runningSnapshotDiverged,
        "error": "policy_session_changed", "groups": [Any](),
      ]
    }
    switch decoded {
    case .valid(let snapshot):
      policyReplay.syncSession(snapshot.session)
      lastLivePolicySnapshot = snapshot
      policyRepairStatus.installedPolicyRevision = snapshot.revision
      let mapping = policyRevisionHistory.mapping(for: snapshot.revision)
      return enrichLivePolicyStatusMap(snapshot.translatedMap(using: mapping), catalogRevision: catalogRev)
    case .unknown(let errorCode):
      lastLivePolicySnapshot = nil
      return [
        "active": true, "unknown": true, "stale": false,
        "usingPreviousConfig": policyRepairStatus.usingPreviousConfig,
        "runningSnapshotDiverged": policyRepairStatus.runningSnapshotDiverged,
        "error": errorCode, "groups": [Any](),
      ]
    }
  }

  @MainActor
  private func enrichLivePolicyStatusMap(_ raw: [String: Any], catalogRevision: UInt64?) -> [String: Any] {
    var out = raw
    if let groups = out["groups"] as? [[String: Any]] {
      out["groups"] = groups.map { row -> [String: Any] in
        var g = row
        if g["id"] == nil, let gid = g["groupId"] { g["id"] = gid }
        if let members = g["members"] as? [[String: Any]] {
          g["members"] = members.map { mRow -> [String: Any] in
            var m = mRow
            if m["id"] == nil, let mid = m["memberId"] { m["id"] = mid }
            return m
          }
        }
        return g
      }
    }
    out["stale"] = policyRepairStatus.runningSnapshotDiverged
    out["usingPreviousConfig"] = policyRepairStatus.usingPreviousConfig
    out["runningSnapshotDiverged"] = policyRepairStatus.runningSnapshotDiverged
    if let catalogRevision { out["catalogRevision"] = catalogRevision }
    return out
  }

  @MainActor
  func selectPolicyMember(_ arguments: [String: Any]) async throws -> [String: Any] {
    let store = try subscriptionStore()
    guard store.trustedPolicyGroupsEnabled else {
      throw PolicyLiveControlError.code("policy_runtime_unsupported")
    }
    let selected = try? await loadManager()
    let connectedSession = (selected.map { [.connected, .reasserting].contains($0.connection.status) } == true)
      ? (selected?.connection as? NETunnelProviderSession)
      : nil
    let activePolicyPlan = connectedSession != nil && (savedPlanPolicyRevision(from: selected) != nil || lastLivePolicySnapshot != nil)
    var normalizedArgs = arguments
    let isHeadlessSelect = normalizedArgs.removeValue(forKey: "headless") as? Bool == true
    if isHeadlessSelect {
      let requiredCatRev = try Self.strictRequiredRevision(normalizedArgs["expectedRevision"])
      if let rawAlias = normalizedArgs["revision"], !(rawAlias is NSNull) {
        guard let aliasRev = Self.strictUInt64(rawAlias), aliasRev == requiredCatRev else {
          throw PolicyLiveControlError.code("policy_invalid")
        }
      }
    }
    var separateCatalogRevision: UInt64? = nil
    if let rawLiveRev = normalizedArgs.removeValue(forKey: "expectedLiveRevision"), !(rawLiveRev is NSNull) {
      guard let liveRev = Self.strictUInt64(rawLiveRev) else {
        throw PolicyLiveControlError.code("policy_invalid")
      }
      if let rawCatRev = normalizedArgs["expectedRevision"], !(rawCatRev is NSNull) {
        guard let catRev = Self.strictUInt64(rawCatRev) else {
          throw PolicyLiveControlError.code("policy_invalid")
        }
        separateCatalogRevision = catRev
      }
      normalizedArgs["expectedRevision"] = liveRev
    }
    let hasLiveGuardsInArgs =
      (normalizedArgs["session"] != nil && !(normalizedArgs["session"] is NSNull)) ||
      (normalizedArgs["expectedGroupGeneration"] != nil && !(normalizedArgs["expectedGroupGeneration"] is NSNull)) ||
      (normalizedArgs["requestId"] != nil && !(normalizedArgs["requestId"] is NSNull))
    let targetGroupID = (normalizedArgs["id"] as? String) ?? (normalizedArgs["groupId"] as? String)
    let installedMapping = (lastLivePolicySnapshot?.revision ?? savedPlanPolicyRevision(from: selected))
      .flatMap { policyRevisionHistory.mapping(for: $0) }
    let groupInstalledLive = activePolicyPlan && (
      hasLiveGuardsInArgs ||
      installedMapping == nil ||
      (targetGroupID.flatMap { installedMapping?.groupSlot(for: $0) } != nil)
    )
    let parsed = try LivePolicyGuardValidator.parseSelect(normalizedArgs, liveSessionActive: groupInstalledLive)

    if !groupInstalledLive {
      let updated = try store.selectPolicyMember(
        groupID: parsed.groupID,
        memberID: parsed.memberID,
        expectedRevision: separateCatalogRevision ?? parsed.expectedRevision
      )
      let encodedGroup = try RoutingDomainDecoder.encodeJSONObject(updated.group)
      let encodedGroups = try RoutingDomainDecoder.encodeJSONArray(updated.groups)
      return [
        "revision": updated.revision,
        "group": encodedGroup,
        "groups": encodedGroups,
        "policyGroups": encodedGroups,
        "replayed": false,
      ]
    }
    if let separateCatalogRevision, separateCatalogRevision != store.coordinatedRevision {
      throw PolicyLiveControlError.code("policy_revision_conflict")
    }

    guard let providerSession = connectedSession,
          let policySession = parsed.session,
          let expectedRevision = parsed.expectedRevision,
          let expectedGroupGeneration = parsed.expectedGroupGeneration,
          let requestID = parsed.requestID else {
      throw PolicyLiveControlError.code("policy_session_changed")
    }

    // 1. Bounded logical-input replay lookup BEFORE slot resolution.
    let logicalKey = PolicySelectionReplayCache.LogicalKey(
      session: policySession,
      expectedRevision: expectedRevision,
      expectedGroupGeneration: expectedGroupGeneration,
      groupID: parsed.groupID,
      memberID: parsed.memberID
    )
    switch policyReplay.lookup(requestID: requestID, key: logicalKey) {
    case .conflict:
      throw PolicyLiveControlError.code("policy_invalid")
    case .compensated:
      throw PolicyLiveControlError.code("policy_revision_conflict")
    case .hit(let cachedJSON):
      guard var cached = try? JSONSerialization.jsonObject(with: cachedJSON) as? [String: Any] else {
        throw PolicyLiveControlError.code("policy_invalid")
      }
      cached["replayed"] = true
      return cached
    case .miss:
      break
    }

    // 2. Resolve numeric slots strictly against the exact installed policy revision mapping.
    guard let mapping = policyRevisionHistory.mapping(for: expectedRevision) else {
      throw PolicyLiveControlError.code("policy_revision_conflict")
    }
    guard let groupSlot = mapping.groupSlot(for: parsed.groupID),
          let groupMeta = mapping.groupsBySlot[groupSlot] else {
      throw PolicyLiveControlError.code("policy_invalid")
    }
    guard groupMeta.strategy == "select" else {
      throw PolicyLiveControlError.code("policy_strategy_unsupported")
    }
    guard let memberSlot = mapping.memberSlot(groupSlot: groupSlot, memberID: parsed.memberID) else {
      throw PolicyLiveControlError.code("policy_member_unavailable")
    }

    let previousSelectedID = store.routing.policyGroupsSnapshot()
      .first(where: { $0.id == parsed.groupID })?.selectedMemberId

    // 3. Dispatch live balancer selection directly to the running provider (zero restart / bridge / settings).
    let providerRequest = try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1,
      "operation": "selectPolicyMember",
      "session": policySession,
      "revision": expectedRevision,
      "expectedGroupGeneration": expectedGroupGeneration,
      "requestId": requestID,
      "group": groupSlot,
      "member": memberSlot,
    ])
    let committedSnapshot: PolicyLiveSnapshot
    do {
      guard let replyData = try await sendProviderMessage(providerRequest, session: providerSession, timeout: 10),
            let replyObj = try? JSONSerialization.jsonObject(with: replyData) as? [String: Any] else {
        throw PolicyLiveControlError.code("policy_lost_reply")
      }
      switch PolicyLiveSnapshot.decodeEnvelope(replyObj) {
      case .valid(let snap):
        committedSnapshot = snap
      case .unknown(let code):
        throw PolicyLiveControlError.code(code)
      }
    } catch let error as PolicyLiveControlError where error.errorCode != "policy_lost_reply" {
      throw error
    } catch {
      // Lost reply recovery: re-read fresh provider state to verify whether the switch actually landed.
      guard case .valid(let fresh) = try await queryLivePolicySnapshot(session: providerSession),
            fresh.session == policySession,
            fresh.revision == expectedRevision,
            let freshGroup = fresh.groups.first(where: { $0.slot == groupSlot }),
            freshGroup.active == memberSlot,
            (freshGroup.generation > expectedGroupGeneration
              || (previousSelectedID == parsed.memberID && freshGroup.generation == expectedGroupGeneration)) else {
        throw PolicyLiveControlError.code("policy_session_changed")
      }
      committedSnapshot = fresh
    }

    // Guard against stale replayed snapshots (for example from Go's native requestId cache after
    // a prior compensation) BEFORE persisting the selection to the catalog.
    let verifiedSnapshot: PolicyLiveSnapshot
    switch PolicyLiveSnapshot.verifySelectResult(
      committedSnapshot,
      expectedSession: policySession,
      expectedRevision: expectedRevision,
      expectedGroupGeneration: expectedGroupGeneration,
      groupSlot: groupSlot,
      memberSlot: memberSlot,
      previousSnapshot: lastLivePolicySnapshot
    ) {
    case .verified:
      verifiedSnapshot = committedSnapshot
    case .stale:
      throw PolicyLiveControlError.code("policy_revision_conflict")
    case .needsFreshRead:
      guard case .valid(let fresh) = try await queryLivePolicySnapshot(session: providerSession) else {
        throw PolicyLiveControlError.code("policy_revision_conflict")
      }
      guard PolicyLiveSnapshot.confirmFreshSelect(
        fresh: fresh,
        committed: committedSnapshot,
        groupSlot: groupSlot,
        memberSlot: memberSlot
      ) else {
        lastLivePolicySnapshot = fresh
        throw PolicyLiveControlError.code("policy_revision_conflict")
      }
      verifiedSnapshot = fresh
    }

    // 4. Persist manual choice to catalog; on failure, record compensated tombstone and run generation-guarded compensation.
    let updatedGroup: PolicyGroup
    let updatedGroups: [PolicyGroup]
    do {
      if let injectFailure = liveSelectPersistenceFailure { try injectFailure() }
      let persisted = try store.selectPolicyMember(
        groupID: parsed.groupID,
        memberID: parsed.memberID,
        expectedRevision: nil
      )
      updatedGroup = persisted.group
      updatedGroups = persisted.groups
    } catch {
      policyReplay.invalidate(requestID: requestID, key: logicalKey)
      let prevSlot = previousSelectedID.flatMap { mapping.memberSlot(groupSlot: groupSlot, memberID: $0) }
        ?? lastLivePolicySnapshot?.groups.first(where: { $0.slot == groupSlot })?.active
      if let prevSlot, prevSlot != memberSlot,
         let committedGroup = verifiedSnapshot.groups.first(where: { $0.slot == groupSlot }) {
        let compensateReq = try? JSONSerialization.data(withJSONObject: [
          "schemaVersion": 1,
          "operation": "selectPolicyMember",
          "session": verifiedSnapshot.session,
          "revision": verifiedSnapshot.revision,
          "expectedGroupGeneration": committedGroup.generation,
          "requestId": "compensate-\(UUID().uuidString.lowercased())",
          "group": groupSlot,
          "member": prevSlot,
        ])
        if let compensateReq,
           let compReply = try? await sendProviderMessage(compensateReq, session: providerSession, timeout: 5),
           let compObj = try? JSONSerialization.jsonObject(with: compReply) as? [String: Any],
           case .valid(let compSnap) = PolicyLiveSnapshot.decodeEnvelope(compObj) {
          lastLivePolicySnapshot = compSnap
        } else {
          lastLivePolicySnapshot = nil
        }
      }
      throw error
    }

    lastLivePolicySnapshot = verifiedSnapshot
    policyRepairStatus.installedPolicyRevision = verifiedSnapshot.revision
    let encodedGroup = try RoutingDomainDecoder.encodeJSONObject(updatedGroup)
    let encodedGroups = try RoutingDomainDecoder.encodeJSONArray(updatedGroups)
    let liveMap = enrichLivePolicyStatusMap(verifiedSnapshot.translatedMap(using: mapping), catalogRevision: store.coordinatedRevision)
    let response: [String: Any] = [
      "revision": store.coordinatedRevision,
      "installedRevision": verifiedSnapshot.revision,
      "session": verifiedSnapshot.session,
      "policySequence": verifiedSnapshot.policySequence,
      "group": encodedGroup,
      "groups": encodedGroups,
      "policyGroups": encodedGroups,
      "live": liveMap,
      "liveStatus": liveMap,
      "replayed": false,
    ]
    if let responseData = try? JSONSerialization.data(withJSONObject: response, options: [.sortedKeys]) {
      policyReplay.record(requestID: requestID, key: logicalKey, responseJSON: responseData)
    }
    return response
  }

  @MainActor
  func checkPolicyGroup(_ arguments: [String: Any]) async throws -> [String: Any] {
    // Rejects caller-supplied `url`, `target`, or any extra keys strictly.
    let parsed = try LivePolicyGuardValidator.parseCheck(arguments)
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared { throw PolicyLiveControlError.code("policy_session_changed") }
    guard [.connected, .reasserting].contains(selected.connection.status),
          let providerSession = selected.connection as? NETunnelProviderSession else {
      throw PolicyLiveControlError.code("policy_session_changed")
    }
    // Unconditionally verify guards against a fresh native `readPolicyGroups()` snapshot (never cached).
    let freshResult = try await queryLivePolicySnapshot(session: providerSession)
    guard case .valid(let fresh) = freshResult else {
      if case .unknown(let code) = freshResult { throw PolicyLiveControlError.code(code) }
      throw PolicyLiveControlError.code("policy_invalid")
    }
    guard fresh.session == parsed.session else {
      throw PolicyLiveControlError.code("policy_session_changed")
    }
    guard fresh.revision == parsed.expectedRevision else {
      throw PolicyLiveControlError.code("policy_revision_conflict")
    }
    guard let mapping = policyRevisionHistory.mapping(for: fresh.revision),
          let groupSlot = mapping.groupSlot(for: parsed.groupID),
          let freshGroup = fresh.groups.first(where: { $0.slot == groupSlot }) else {
      throw PolicyLiveControlError.code("policy_invalid")
    }
    guard freshGroup.strategy == "fallback" || freshGroup.strategy == "url-test" else {
      throw PolicyLiveControlError.code("policy_strategy_unsupported")
    }
    guard freshGroup.generation == parsed.expectedGroupGeneration else {
      throw PolicyLiveControlError.code("policy_revision_conflict")
    }

    let request = try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1,
      "operation": "checkPolicyGroup",
      "session": parsed.session,
      "revision": parsed.expectedRevision,
      "expectedGroupGeneration": parsed.expectedGroupGeneration,
      "group": groupSlot,
    ])
    guard let replyData = try await sendProviderMessage(request, session: providerSession, timeout: 15),
          let replyObj = try? JSONSerialization.jsonObject(with: replyData) as? [String: Any] else {
      throw PolicyLiveControlError.code("policy_runtime_unsupported")
    }
    switch PolicyLiveSnapshot.decodeEnvelope(replyObj) {
    case .valid(let updated):
      lastLivePolicySnapshot = updated
      policyRepairStatus.installedPolicyRevision = updated.revision
      return enrichLivePolicyStatusMap(updated.translatedMap(using: mapping), catalogRevision: subscriptions?.coordinatedRevision)
    case .unknown(let code):
      throw PolicyLiveControlError.code(code)
    }
  }

  @MainActor
  func policyRepairStateSnapshot() throws -> [String: Any] {
    let store = try subscriptionStore()
    let summary = store.routing.policyRepairSummary()
    policyRepairStatus.pendingIdentityChanges = summary.pendingIdentityChanges
    policyRepairStatus.unavailableRules = summary.unavailableRules
    policyRepairStatus.blockedGroups = summary.blockedGroups
    policyRepairStatus.emptyGroups = summary.emptyGroups
    policyRepairStatus.pendingCatalogRevision = store.coordinatedRevision
    return policyRepairStatus.channelMap(pendingIdentityChangeDetails: summary.pendingIdentityChangeDetails)
  }

  /// Saves share text, a QR image or routing JSON where the user chooses; a cancelled panel saves nothing.
  @MainActor
  func saveFile(_ arguments: [String: Any]) throws -> [String: Any] {
    let files: [String: (name: String, title: String)] = [
      "text": ("elarni-share.txt", String(localized: "Save shared text")),
      "png": ("elarni-qr.png", String(localized: "Save the QR image")),
      "json": ("elarni-routing.json", String(localized: "Save the routing profile")),
    ]
    guard let kind = arguments["kind"] as? String, let file = files[kind],
          let bytes = (arguments["bytes"] as? FlutterStandardTypedData)?.data,
          !bytes.isEmpty, bytes.count <= 16 * 1024 * 1024 else { throw FileSaveFailure.invalidRequest }
    let panel = NSSavePanel()
    panel.nameFieldStringValue = file.name
    panel.title = file.title
    guard panel.runModal() == .OK, let url = panel.url else { return ["saved": false] }
    do { try bytes.write(to: url, options: [.atomic]) } catch { throw FileSaveFailure.saveFailed }
    return ["saved": true]
  }

  @MainActor
  func saveLogs(_ content: String?) throws {
    guard let content, !content.isEmpty, content.utf8.count <= 4 * 1024 * 1024 else {
      throw RunnerTunnelError.invalidSettings
    }
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "elarni-log.txt"
    panel.title = String(localized: "Save the Elarni log")
    guard panel.runModal() == .OK, let url = panel.url else { throw CancellationError() }
    try Data(content.utf8).write(to: url, options: [.atomic])
  }

  @MainActor
  func runtimeMetrics() async throws -> [String: Any] {
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared {
      coreFailover = nil
      perAppUnresolvedNotified = nil
      return [:]
    }
    guard let session = selected.connection as? NETunnelProviderSession,
          [.connected, .reasserting].contains(selected.connection.status) else {
      coreFailover = nil
      perAppUnresolvedNotified = nil
      return [:]
    }
    guard let response = try await sendProviderMessage(Data("state".utf8), session: session),
          let object = try JSONSerialization.jsonObject(with: response) as? [String: Any] else {
      // No reply says nothing about a live group's recovery.
      if coreFailover?["reserveGroup"] as? Bool != true || coreFailover?["exhausted"] as? Bool != true {
        coreFailover = nil
      }
      return [:]
    }
    coreFailover = object["state"] as? String == "connected" ? object["failover"] as? [String: Any] : nil
    // A stale build that registered its own extension can run instead of this app's.
    if let instance = object["instanceID"] as? String, instance != versionCheckedInstance {
      versionCheckedInstance = instance
      let running = object["extensionVersion"] as? String ?? "?"
      if let own = Self.bundleVersion, running != own {
        channel.invokeMethod("subscriptionsChanged", arguments: ["error": String(localized:
          "The VPN extension that is running (\(running)) is not this app's (\(own)). Delete other copies of Elarni, then disconnect and connect again.")])
      }
    }
    if object["state"] as? String == "connected" {
      if object["perAppTargetUnresolved"] as? Bool == true,
         let instance = object["instanceID"] as? String,
         let generation = object["generation"] as? UInt64 {
        let key = (instanceID: instance, generation: generation,
                   configurationDigest: object["configurationDigest"] as? String ?? "")
        if perAppUnresolvedNotified.map({ $0 != key }) ?? true {
          perAppUnresolvedNotified = key
          channel.invokeMethod("subscriptionsChanged", arguments: ["error": "per_app_target_unresolved"])
        }
      } else {
        perAppUnresolvedNotified = nil
      }
    }
    if object["state"] as? String == "connected", commands.intent == .connected,
       let instance = object["instanceID"] as? String, let generation = object["generation"] as? UInt64,
       let store = try? subscriptionStore(), !store.publicationInProgress, let node = store.selectedNodeID() {
      // Hashing the route model and the plan takes tens of milliseconds with a large profile, on the
      // main thread at every poll; once per node, revision, session and running plan is enough.
      let revision = (try? store.configurationRevision(nodeID: node)) ?? ""
      let digest = object["configurationDigest"] as? String ?? ""
      // A core on another of its servers (a provider's reserve) carries no session of the selected one.
      let active = (object["failover"] as? [String: Any])?["active"] as? String ?? ""
      let session = "\(node) \(revision) \(instance):\(generation) \(digest) \(active)"
      if session != recordedSession {
        recordedSessionMatched = false
        do {
          let routing = try store.routing.runtimeRevision(subscriptionID: store.subscriptionID(nodeID: node))
          let plan = try makePlan(secretRef: store.outboundRef(nodeID: node), routingRevision: routing)
          let matched = self.providerMatchesPlan(digest, plan: plan)
          recordedSessionMatched = matched
          if matched, try active.isEmpty || active == store.outboundRef(nodeID: node) {
            try store.recordSuccess(nodeID: node, revision: revision, session: "\(instance):\(generation)")
          }
          recordedSession = session
        } catch { /* A failed history write must not change the connection; the next poll tries again. */ }
      }
      coreRead(selected: node, session: "\(instance):\(generation)", store: store)
      // A newly confirmed stall makes the health check due now, as on desktop and Android; the app's
      // state poll reads the provider every second. Only drop verdicts whose non-empty digest names
      // a rolled-back candidate plan that differs from the selected server's plan; keep applying them
      // when the running plan legitimately diverges (for example a kept plan after refresh, a newer
      // routing revision, or an omitted digest).
      let staleCandidateReply = !digest.isEmpty && !recordedSessionMatched && rolledBackPlanDigests.contains(digest)
      if !staleCandidateReply,
         automation.transferRead(server: stallServer(node), session: "\(instance):\(generation)",
                                 stalled: object["transferStalled"] as? Bool == true,
                                 passed: object["transferPassed"] as? Bool == true, now: automationNow()),
         automationWork == nil {
        scheduleAutomation()
      }
    }
    return object
  }

  nonisolated static func planDigest(_ plan: Data) -> String {
    Data(SHA256.hash(data: plan)).base64EncodedString()
  }

  func noteRolledBackPlan(_ candidate: Data, restored previous: Data?) {
    let candidateDigest = Self.planDigest(candidate)
    if let previous {
      let previousDigest = Self.planDigest(previous)
      rolledBackPlanDigests.remove(previousDigest)
      guard candidateDigest != previousDigest else { return }
    }
    rolledBackPlanDigests.insert(candidateDigest)
  }

  /// The pubspec version, in the version+build form the desktop builds report.
  nonisolated static var bundleVersion: String? {
    guard let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
          !version.isEmpty else { return nil }
    let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
    return build.isEmpty ? version : "\(version)+\(build)"
  }

  @MainActor
  private func importRoutingContent(_ content: String) async throws -> [String: Any] {
    let store = try subscriptionStore()
    return try await performRoutingMutation(store) {
      _ = try store.routing.importContent(
        content,
        selectedSubscriptionID: store.selectedSubscriptionID()
      )
      return store.routing.snapshot()
    }
  }

  @MainActor
  private func performRoutingMutation(
    _ store: SubscriptionStore,
    checkpoint savedCheckpoint: Data? = nil,
    mutation: () async throws -> [String: Any]
  ) async throws -> [String: Any] {
    let checkpoint = try savedCheckpoint ?? store.routing.checkpoint()
    if savedCheckpoint == nil {
      // Compiling every server validates the edit before it reaches the tunnel.
      let stage = try store.routing.beginStaging()
      let proposed: Data
      do {
        _ = try await mutation()
        try store.validateNodes()
        proposed = try store.routing.checkpoint()
        try store.routing.endStaging(stage)
      } catch {
        try store.routing.endStaging(stage)
        throw error
      }
      return try await performRoutingMutation(store, checkpoint: checkpoint) {
        try store.routing.restore(proposed)
        return store.routing.snapshot()
      }
    }
    let selected: NETunnelProviderManager?
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared { selected = nil }
    try Task.checkCancellation()
    let active = selected.map { [.connected, .reasserting].contains($0.connection.status) } ?? false
    if active && commands.intent != .connected { throw RunnerTunnelError.connectionIntentRequired }
    if let selected, !active && ![.disconnected, .invalid].contains(selected.connection.status) {
      throw RunnerTunnelError.invalidState
    }
    let previousPlan = (selected?.protocolConfiguration as? NETunnelProviderProtocol)?
      .providerConfiguration?["planPayload"] as? Data
    let node = store.selectedNodeID()
    let ownsJournal = node != nil && !store.publicationInProgress
    var journaled = false
    var planMutated = false
    var planRestored = false
    defer { scheduleMaintenance() }
    do {
      if ownsJournal {
        try store.beginRoutingPublication(checkpoint: checkpoint)
        journaled = true
      }
      _ = try await mutation()
      try await store.routing.prepareAssets(subscriptionID: store.selectedSubscriptionID())
      try Task.checkCancellation()
      if let node {
        let revision = try store.routing.runtimeRevision(subscriptionID: store.subscriptionID(nodeID: node))
        if let plan = try planUnlessTargetMissing(secretRef: store.outboundRef(nodeID: node),
                                                  routingRevision: revision, active: active) {
          try await applyRefreshPlan(plan, previous: previousPlan, selected: active ? selected : nil, health: nil,
                                     automatic: Self.automaticPublication,
                                     onMutated: { planMutated = true; planRestored = false },
                                     onRestored: { planRestored = true })
        }
      }
      if journaled {
        try store.finishRoutingPublication()
        journaled = false
      } else if !store.publicationInProgress {
        try store.commitRoutingRevision()
      }
      await reclaimRoutingFiles()
      return store.routing.snapshot()
    } catch {
      let restoreFailed: Bool
      if case RunnerTunnelError.nodeSwitchRestoreFailed = error { restoreFailed = true }
      else { restoreFailed = false }
      let unconfirmedMutation = restoreFailed || (planMutated && !planRestored)
      try store.routing.restore(checkpoint)
      if journaled {
        try store.rollbackPublication(recoveringAfterInterruption: unconfirmedMutation)
      } else if unconfirmedMutation, store.publicationInProgress {
        // Outer deletion transaction owns the journal; mark reconciliation pending before it unwinds.
        try store.rollbackPublication(recoveringAfterInterruption: true)
      }
      throw error
    }
  }

  /// The route models and asset sets a saved plan starts from; nil for a plan this build cannot read.
  static func routingFiles(ofPlan payload: Data) -> (routes: Set<String>, assets: Set<String>)? {
    guard let plan = try? JSONSerialization.jsonObject(with: payload) as? [String: Any],
          [1, 2].contains(plan["schemaVersion"] as? Int),
          plan["routingRevision"] == nil || plan["routingRevision"] is String,
          plan["assetRevision"] == nil || plan["assetRevision"] is String else { return nil }
    // The plan's backups under rules of their own are compiled from their route models at each start.
    let members = (plan["failover"] as? [String: Any])?["members"] as? [[String: Any]] ?? []
    return (Set(([plan] + members).compactMap { $0["routingRevision"] as? String }),
            Set([plan["assetRevision"] as? String].compactMap { $0 }))
  }

  @MainActor
  func reclaimRoutingFiles() async {
    guard let store = subscriptions, !store.publicationInProgress, !store.publicationRecoveryRequired else { return }
    do {
      let selected: NETunnelProviderManager?
      do { selected = try await loadManager() }
      catch RunnerTunnelError.notPrepared { selected = nil }
      guard selected == nil || [.disconnected, .invalid].contains(selected!.connection.status),
            !store.publicationInProgress, !store.publicationRecoveryRequired else { return }
      var routes = Set<String>(), assets = Set<String>()
      if let selected {
        guard let configuration = (selected.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
              let payload = configuration["planPayload"] as? Data,
              let digest = configuration["planDigest"] as? Data else { return }
        guard Data(SHA256.hash(data: payload)) == digest,
              let files = Self.routingFiles(ofPlan: payload) else { return }
        (routes, assets) = files
      }
      try store.routing.reclaimUnusedFiles(routeNames: routes, assetRevisions: assets)
    } catch { /* Retain files when the live/durable references cannot be established. */ }
  }

  /// The host records network changes and the marks made while no tunnel runs.
  func syncHostRecording() {
    if DiagnosticLog.always || settingsStore.current.recordDiagnostics {
      DiagnosticLog.start(role: "host")
    } else {
      DiagnosticLog.stop()
    }
  }

  func diagnosticProvider(mark: Bool) async -> Bool {
    guard let selected = try? await loadManager(),
          [.connected, .reasserting].contains(selected.connection.status),
          let session = selected.connection as? NETunnelProviderSession,
          let response = try? await sendProviderMessage(Data((mark ? "diagnostics_mark" : "diagnostics_flush").utf8), session: session),
          let reply = try? JSONSerialization.jsonObject(with: response) as? [String: Any] else { return false }
    let recorded = reply["recorded"] as? Bool == true
    DiagnosticLog.record("app_state", ["provider_flush_ok": recorded ? 1 : 0])
    return recorded
  }

  /// The provider's mark lists its open connections; the host's still dates a failed connect.
  func markRecording() async throws {
    if await diagnosticProvider(mark: true) { return }
    try await DiagnosticLog.perform("mark")
  }

  /// The sandboxed app cannot write a CLI's path, so a headless export returns a file in its temporary folder.
  private func exportRecording(headless: Bool) async throws -> [String: Any] {
    _ = await diagnosticProvider(mark: false)
    let file = FileManager.default.temporaryDirectory.appendingPathComponent("Elarni-recording-\(UUID().uuidString).zip")
    try await DiagnosticLog.perform("export", destination: file)
    if headless { return ["path": file.path] }
    defer { try? FileManager.default.removeItem(at: file) }
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "Elarni-recording.zip"
    panel.title = String(localized: "Save connection recording")
    guard panel.runModal() == .OK, let url = panel.url else { throw CancellationError() }
    try Data(contentsOf: file, options: .mappedIfSafe).write(to: url, options: [.atomic])
    return [:]
  }

  /// Whether the catalog fails to open now as `storage_corrupt`, the only failure a reset sets aside.
  @MainActor
  func storageResettable() -> Bool {
    (try? subscriptionStore()) == nil && storageFailure?.resettable == true
  }

  /// The desktop core's resetStorage: sets aside what cannot be read again (CatalogStorage.reset) and
  /// starts empty. As a restore, it stops the tunnel for the catalog change, removes the saved plan and
  /// turns recovery off, whose servers are gone; Keychain items and settings stay.
  @MainActor
  private func resetStorage() async throws -> [String: Any] {
    guard storageResettable() else { throw RunnerTunnelError.busy }
    let storage: CatalogStorage
    do { storage = try storageFolders() } catch { throw StorageFailure(error) }
    try await stopForCatalogChange()
    try await removeSavedPlan()
    try Task.checkCancellation()
    try commands.requireReadableIntent()
    let name = try storage.reset { _ = try self.subscriptionStore() }
    let disabled = AutomationConfiguration()
    let disabledData = try JSONEncoder().encode(disabled)
    invalidateAutomation(configuration: true)
    automationConfiguration = disabled
    automationDefaults.set(disabledData, forKey: Self.automationKey)
    automationUnreadable = false
    automationPaused = false
    automationStatus = "disabled"
    saveEpisode()
    await reclaimRoutingFiles()
    return ["setAside": name != nil, "name": name.map { $0 as Any } ?? NSNull(), "state": "disconnected"]
  }

  @MainActor
  func subscriptionStore() throws -> SubscriptionStore {
    if let subscriptions {
      guard !subscriptions.publicationRecoveryRequired else { throw SubscriptionError.invalidState }
      return subscriptions
    }
    let store: SubscriptionStore
    do { store = try makeSubscriptions() }
    catch {
      let failure = StorageFailure(error)
      storageFailure = failure
      throw failure
    }
    storageFailure = nil
    if store.explicitReleaseCheckpoint == nil {
      store.policyCapabilitiesProvider = { [weak self, weak store] in
        let checkpoint = store?.releaseCheckpoint ?? ApplePolicyCapabilities.releaseCheckpoint
        let coreCap: Int
        if checkpoint.policyGroupImportVersion > 0,
           let coreCaps = SubscriptionFeedFetcher.corePolicyCapabilities(),
           (coreCaps["manifest"] as? Int) == 1 {
          coreCap = max(0, min(1, (coreCaps["clashGroupImport"] as? Int)
            ?? (coreCaps["policyGroupImportVersion"] as? Int)
            ?? 0))
        } else {
          coreCap = 0
        }
        let extActive = self?.manager.map { [.connected, .reasserting].contains($0.connection.status) } ?? false
        let helperCap = extActive ? (self?.negotiatedExtensionGroupImportVersion ?? 0) : 0
        let effective = ApplePolicyCapabilities.intersect(
          checkpoint: checkpoint,
          host: checkpoint.policyGroupImportVersion,
          domain: 1,
          core: coreCap,
          helper: helperCap
        )
        return ApplePolicyCapabilities(
          policyGroupImportVersion: effective,
          policyGroupsEnabled: checkpoint.policyGroupsEnabled,
          fixedTargetsEnabled: checkpoint.fixedTargetsEnabled,
          corePolicyGroupImportVersion: coreCap,
          helperPolicyGroupImportVersion: helperCap
        )
      }
    }
    store.activeSnapshotSecretRefs = { [weak self] in self?.activePlanSecretRefs() ?? [] }
    store.restorePerAppTargets = { [weak self] in try self?.settingsStore.restorePerAppTargets($0) }
    store.recovery = { [weak self] in
      guard let self else { return (false, []) }
      return (self.automationConfiguration.enabled, self.automationConfiguration.nodeIDs)
    }
    store.autoUpdateInterval = { [weak self] in
      Double(self?.settingsStore.current.subscriptionAutoUpdateHours ?? 4) * 3600
    }
    store.previewContext = { [weak self] in
      guard let self else { return "" }
      let settings = self.settingsStore.current
      let value: [String: Any] = ["runtime": settings.compilerRuntime,
        "backend": settings.xrayTunEnabled, "profileIP": settings.profilePreferredIP ?? "inherit"]
      return (try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]).base64EncodedString()) ?? ""
    }
    store.compileContext = { [weak self] in
      guard let self else { return "" }
      let settings = self.settingsStore.current
      return "\(settings.socksPort) \(settings.inboundAuthEnabled) \(settings.inboundCredentialRef ?? "")"
    }
    store.compilePreview = { [weak self, weak store] outbound, routes, preference in
      guard let self, let store else { throw CancellationError() }
      let request = try self.tunnelCompilePayload(outbound: outbound, routes: routes, preference: preference, store: store)
      let text = try Self.compiledConfig(request.operation, request.payload)
      guard let config = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else { throw SubscriptionError.invalidFeed }
      return config
    }
    subscriptions = store
    // Other local apps must not reach a fresh install's listeners without a login (v2rayNG #5457).
    // Without a keychain the install keeps unauthenticated listeners rather than failing to open.
    if settingsStore.isFresh, settingsStore.current.inboundCredentialRef == nil {
      let token = { (0..<16).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined() }
      if let reference = try? store.storeInboundCredentials(username: token(), password: token()) {
        var settings = settingsStore.current
        settings.inboundCredentialRef = reference
        settings.inboundAuthEnabled = true
        if (try? settingsStore.save(settings)) == nil { store.removeInboundCredentials(ref: reference) }
      }
    }
    store.publishRefresh = { [weak self, weak store] candidate in
      guard let self, let store else { throw CancellationError() }
      try await self.commands.perform {
        try await self.publishSubscription(candidate, store: store)
      }
    }
    store.routing.publishManaged = { [weak self, weak store] candidate in
      guard let self, let store else { throw CancellationError() }
      try await self.commands.perform {
        guard !store.publicationRecoveryRequired else { throw SubscriptionError.invalidState }
        try store.routing.requireCandidate(candidate)
        _ = try await self.performRoutingMutation(store) {
          try store.routing.publish(candidate)
          return store.routing.snapshot()
        }
      }
    }
    if maintenancePendingCatalog {
      maintenancePendingCatalog = false
      scheduleMaintenance()
    }
    return store
  }

  @MainActor
  func beginPublicationRestoration() {
    restoringPublication += 1
  }

  @MainActor
  func endPublicationRestoration() {
    restoringPublication -= 1
    if restoringPublication == 0 {
      let waiters = restorationWaiters
      restorationWaiters = []
      for waiter in waiters { waiter.resume() }
    }
  }

  /// A failed server switch puts the previous plan back under the catalog's mark of an interrupted
  /// switch, and clears the mark when the plan is back. A call that arrives meanwhile waits for
  /// that here: taking the mark for an interruption stops the tunnel and saves a Stop nobody gave.
  /// The window reads its state every second, also while recovery switches servers.
  @MainActor
  func publicationRestored() async {
    while restoringPublication > 0 {
      await withCheckedContinuation { restorationWaiters.append($0) }
    }
  }

  /// Waits for any active rollback to finish (unless `stopping`, which cancels it), then reconciles
  /// an interrupted publication if its mark remains. Concurrent callers share one reconciliation
  /// task so a waking read cannot cancel a Stop's in-flight reconciliation.
  @MainActor
  func reconcileInterruptedIfNeeded(stopping: Bool, allowProtectedTeardown: Bool) async throws {
    let store = stopping ? try? subscriptionStore() : try subscriptionStore()
    while true {
      if !stopping { await publicationRestored() }
      guard store?.runtimeReconciliationRequired == true else { return }
      if !allowProtectedTeardown && activeRollbackDepth > 0 { return }
      if let active = reconcilingPublication {
        if !allowProtectedTeardown || active.allowProtectedTeardown {
          try await active.task.value
          continue
        }
        try? await active.task.value
        continue
      }
      let id = UUID()
      let task = Task { @MainActor in
        if allowProtectedTeardown {
          try await self.commands.perform(intent: .disconnected) {
            try await self.reconcileInterruptedPublication(allowProtectedTeardown: true)
          }
        } else {
          // Non-connection calls must never cancel an in-progress rollback or drop kill-switch protection.
          try await self.commands.perform {
            try await self.reconcileInterruptedPublication(allowProtectedTeardown: false)
          }
        }
      }
      reconcilingPublication = (id, allowProtectedTeardown, task)
      defer { if reconcilingPublication?.id == id { reconcilingPublication = nil } }
      try await task.value
      return
    }
  }

  @MainActor
  private func reconcileInterruptedPublication(allowProtectedTeardown: Bool = true) async throws {
    let store = try subscriptionStore()
    guard store.runtimeReconciliationRequired else { return }
    invalidateManagerCache()
    let selected: NETunnelProviderManager?
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared { selected = nil }
    catch {
      if allowProtectedTeardown || !settingsStore.current.retainsProtection {
        if commands.intent != .disconnected { try? commands.persist(.disconnected) }
      }
      throw error
    }
    if !allowProtectedTeardown, let selected,
       !allowsAutomaticProviderRestart(selected),
       ![.disconnected, .invalid].contains(selected.connection.status)
         || selected.isOnDemandEnabled {
      // Keep a kill-switch-blocking tunnel or armed On Demand profile up until an explicit user Stop or Connect reconciles it.
      return
    }
    // The provider can outlive a host crash after candidate activation. A rolled
    // back catalog is not proof that the runtime or OS-saved plan rolled back.
    if commands.intent != .disconnected { try commands.persist(.disconnected) }
    invalidateAutomation()
    automation.stop()
    automationStatus = "stopped"
    saveEpisode()
    if let selected {
      if selected.connection.status == .invalid {
        // There is no active tunnel to stop; discard the unusable saved plan.
        try await removeSavedPlan()
      } else {
        try await disconnect()
        if store.selectedNodeID() != nil { try await synchronizeSelectedPlan(store) }
        else { try await removeSavedPlan() }
      }
    }
    try Task.checkCancellation()
    try commands.requireReadableIntent()
    try store.finishRuntimeReconciliation()
    scheduleMaintenance()
    try? store.reclaimRetiredSecrets()
    await reclaimRoutingFiles()
  }

  /// Whether a running/transitioning tunnel's plan uses any rewritten per-app target or deleted server secret.
  @MainActor
  private func runningPlanUsesPerAppTargets(_ affected: [String: String], deletedNodeIDs: Set<String>,
                                            subscriptionID: String? = nil, store: SubscriptionStore) async throws -> Bool {
    guard !affected.isEmpty else { return false }
    let selected: NETunnelProviderManager
    do { selected = try await loadManager() } catch RunnerTunnelError.notPrepared { return false }
    guard ![.disconnected, .invalid].contains(selected.connection.status) else { return false }
    let refs = Set(deletedNodeIDs.compactMap { try? store.outboundRef(nodeID: $0) })
    let saved = (selected.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    return [saved, corePlanUnsaved].compactMap { $0 }.contains {
      (((try? JSONSerialization.jsonObject(with: $0) as? [String: Any])?["settings"] as? [String: Any])?["perAppTargets"] as? [String: String] ?? [:]).contains { rule, value in
        value.hasPrefix("server:") && {
          let ref = String(value.dropFirst(7))
          return affected[rule] != nil || refs.contains(ref) || subscriptionID.map { store.holdsSecret(ref, subscriptionID: $0) } == true
        }()
      }
    }
  }

  /// Whether the tunnel's saved plan, or the one its provider runs unsaved, has a provider's reserve group that
  /// names one of `deletedNodeIDs`.
  @MainActor
  private func tunnelGroupHolds(_ deletedNodeIDs: Set<String>, store: SubscriptionStore) async throws -> Bool {
    let refs = Set(deletedNodeIDs.compactMap { try? store.outboundRef(nodeID: $0) })
    guard !refs.isEmpty else { return false }
    let saved: Data?
    do {
      let selected = try await loadManager()
      saved = (selected.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    } catch RunnerTunnelError.notPrepared { saved = nil }
    return [saved, corePlanUnsaved].compactMap { $0 }.contains {
      let plan = try? JSONSerialization.jsonObject(with: $0) as? [String: Any]
      guard let group = plan?["failover"] as? [String: Any],
            (group["reserve"] as? [String])?.isEmpty == false else { return false }
      return refs.contains(plan?["secretRef"] as? String ?? "") || !refs.isDisjoint(with: group["servers"] as? [String] ?? [])
    }
  }

  @MainActor
  private func reconcileDeleteCorePlan(store: SubscriptionStore, requirePerAppTargetSync: Bool) async throws {
    do { try await reconcileCorePlan(requirePerAppTargetSync: requirePerAppTargetSync) }
    catch {
      let restoreFailed = { if case RunnerTunnelError.nodeSwitchRestoreFailed = error { return true }; return false }()
      if (restoreFailed || corePlanUnsaved != nil), store.publicationInProgress { try store.rollbackPublication(recoveringAfterInterruption: true) }
      throw error
    }
  }

  /// Deletes [ids], rewriting per-app server targets naming them to follow routing rules so headless
  /// callers never leave broken targets. Settings roll back if the store deletion or running sync fails.
  @MainActor
  private func activePlanSecretRefs() -> Set<String> {
    guard let manager, ![.disconnected, .invalid].contains(manager.connection.status),
          let payload = (manager.protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration?["planPayload"] as? Data,
          let plan = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] else { return [] }
    var refs: Set<String> = []
    if let primary = plan["secretRef"] as? String, !primary.isEmpty { refs.insert(primary) }
    if let failover = plan["failover"] as? [String: Any] {
      for ref in failover["servers"] as? [String] ?? [] where !ref.isEmpty { refs.insert(ref) }
      for member in failover["members"] as? [[String: Any]] ?? [] {
        if let ref = member["secretRef"] as? String, !ref.isEmpty { refs.insert(ref) }
      }
    }
    if let policy = plan["policy"] as? [String: Any] {
      for server in policy["servers"] as? [[String: Any]] ?? [] {
        if let ref = server["secretRef"] as? String, !ref.isEmpty { refs.insert(ref) }
      }
    }
    if let settings = plan["settings"] as? [String: Any] {
      if let inbound = settings["inboundCredentialRef"] as? String, !inbound.isEmpty { refs.insert(inbound) }
      for target in (settings["perAppTargets"] as? [String: String] ?? [:]).values where target.hasPrefix("server:") {
        refs.insert(String(target.dropFirst("server:".count)))
      }
    }
    return refs
  }

  private static let policyChannelMethods: Set<String> = [
    "policyCapabilities", "policyGroups", "createPolicyGroup", "updatePolicyGroup",
    "deletePolicyGroup", "selectPolicyMember", "policyGroupStatus", "readPolicyGroups",
    "checkPolicyGroup", "policyRepairState", "routingPolicy", "updateRoutingPolicy",
    "validateRoutingPolicy", "routingPolicyImpact", "confirmRoutingTarget",
    "routingOverview", "routingCheck", "exportRoutingProfile",
  ]

  private static let pathFreeChannelMethods: Set<String> = [
    "policyCapabilities", "policyGroups", "createPolicyGroup", "updatePolicyGroup",
    "deletePolicyGroup", "selectPolicyMember", "policyGroupStatus", "readPolicyGroups",
    "checkPolicyGroup", "policyRepairState", "routingPolicy", "updateRoutingPolicy",
    "validateRoutingPolicy", "routingPolicyImpact", "confirmRoutingTarget",
    "exportRoutingProfile", "routingProfiles", "readConnections",
  ]

  private static func strictRequiredRevision(_ value: Any?, alias: Any? = nil) throws -> UInt64 {
    let hasPrimary = value != nil && !(value is NSNull)
    let hasAlias = alias != nil && !(alias is NSNull)
    if !hasPrimary && !hasAlias {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    var primaryRev: UInt64? = nil
    if hasPrimary {
      guard let parsed = Self.strictUInt64(value) else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      primaryRev = parsed
    }
    var aliasRev: UInt64? = nil
    if hasAlias {
      guard let parsed = Self.strictUInt64(alias) else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      aliasRev = parsed
    }
    if let p = primaryRev, let a = aliasRev, p != a {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
    }
    return primaryRev ?? aliasRev!
  }

  private static func containsForbiddenHeadlessPaths(_ value: Any, method: String, depth: Int = 0) -> Bool {
    guard depth <= 16 else { return true }
    let alwaysForbidden: Set<String> = [
      "files", "sites", "networks", "path", "filePath", "localPath",
      "geoipPath", "geositePath", "assetDirectory", "assetsDir",
      "configPath", "sourcePath", "outputPath",
    ]
    if let dict = value as? [String: Any] {
      for (k, v) in dict {
        if alwaysForbidden.contains(k) { return true }
        if k == "file" {
          let allowedGeoFile = depth == 0 && method == "refreshRoutingGeofiles" &&
            ((v is NSNull) || (v as? String).map({ $0 == "geosite" || $0 == "geoip" }) == true)
          if !allowedGeoFile { return true }
        }
        if k == "destination" {
          if !(depth == 0 && method == "exportRecording") { return true }
        }
        if containsForbiddenHeadlessPaths(v, method: method, depth: depth + 1) { return true }
      }
    } else if let arr = value as? [Any] {
      for item in arr where containsForbiddenHeadlessPaths(item, method: method, depth: depth + 1) {
        return true
      }
    }
    return false
  }

  @MainActor
  private func explainCatalogProfile(
    operation: String,
    profileID: String,
    target: String?
  ) async throws -> [String: Any] {
    let store = try subscriptionStore()
    let profileJSON = try store.routing.profileWorkingJSON(id: profileID)
    let routingSnap = store.routing.snapshot()
    let profiles = routingSnap["profiles"] as? [[String: Any]] ?? []
    guard let profileMeta = profiles.first(where: { ($0["id"] as? String) == profileID }) else {
      throw RoutingStoreError.notFound
    }
    var geoFiles: [String: String] = [:]
    for entry in profileMeta["geofiles"] as? [[String: Any]] ?? [] {
      guard let name = entry["name"] as? String,
            let original = entry["original"] as? String, !original.isEmpty else { continue }
      if name == "geosite" { geoFiles["sites"] = original }
      if name == "geoip" { geoFiles["networks"] = original }
    }
    var servers: [[String: Any]] = []
    let subSnap = store.snapshot()
    for sub in subSnap["subscriptions"] as? [[String: Any]] ?? [] {
      guard let subID = sub["id"] as? String else { continue }
      let sourceLabel = sub["name"] as? String ?? ""
      for node in sub["nodes"] as? [[String: Any]] ?? [] {
        guard let nodeID = node["id"] as? String else { continue }
        let proto = (node["protocol"] as? String ?? "").uppercased()
        servers.append([
          "server": ["subscriptionId": subID, "nodeId": nodeID],
          "label": node["name"] as? String ?? nodeID,
          "sourceLabel": sourceLabel,
          "hidden": false,
          "eligibility": "eligible",
          "carriesUdp": proto != "HTTP",
        ])
      }
      for node in sub["hiddenNodes"] as? [[String: Any]] ?? [] {
        guard let nodeID = node["id"] as? String else { continue }
        servers.append([
          "server": ["subscriptionId": subID, "nodeId": nodeID],
          "label": node["name"] as? String ?? nodeID,
          "sourceLabel": sourceLabel,
          "hidden": true,
          "eligibility": "eligible",
          "carriesUdp": true,
        ])
      }
    }
    let managed = try store.routing.managedListStates(profileID: profileID)
    var payload: [String: Any] = [
      "policyVersion": 1,
      "profile": profileJSON,
      "catalog": [
        "servers": servers,
        "groups": try RoutingDomainDecoder.encodeJSONArray(store.routing.policyGroupsSnapshot()),
      ],
      "files": geoFiles,
      "validationMode": "trustedRepair",
    ]
    if let policy = store.routing.profilePolicy(id: profileID) {
      payload["policy"] = try RoutingDomainDecoder.encodeJSONObject(policy)
    }
    if !managed.isEmpty { payload["managedLists"] = managed }
    if let snap = lastLivePolicySnapshot,
       let selNode = store.selectedNodeID(),
       let selSub = try? store.subscriptionID(nodeID: selNode),
       (routingSnap["assignments"] as? [String: String])?[selSub] == profileID {
      let mapping = policyRevisionHistory.mapping(for: snap.revision)
      let groupSnapshots: [[String: Any]] = snap.groups.map { g in
        let mapped = mapping?.groupsBySlot[g.slot]
        let memberSnapshots: [[String: Any]] = g.members.map { m in
          var row: [String: Any] = ["slot": m.slot, "state": m.state]
          if let mid = mapped?.membersBySlot[m.slot]?.memberID { row["memberId"] = mid }
          if let reason = m.reason { row["reason"] = reason }
          if let lat = m.latencyMs { row["latencyMs"] = lat }
          if let age = m.sampleAgeMs { row["sampleAgeMs"] = age }
          return row
        }
        var row: [String: Any] = [
          "slot": g.slot, "generation": g.generation,
          "state": g.state, "members": memberSnapshots,
        ]
        if let gid = mapped?.groupID { row["groupId"] = gid }
        if let active = g.active {
          row["activeSlot"] = active
          if let aid = mapped?.membersBySlot[active]?.memberID { row["activeMemberId"] = aid }
        }
        if let reason = g.reason { row["reason"] = reason }
        return row
      }
      payload["runtimeSnapshot"] = [
        "version": 1,
        "revision": snap.revision,
        "policySequence": snap.policySequence,
        "usingPreviousConfig": policyRepairStatus.usingPreviousConfig,
        "groups": groupSnapshots,
      ]
    }
    if operation == "routingCheck" {
      guard let target, !target.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      payload["target"] = target
      let s = settingsStore.current
      payload["routes"] = [
        "included": s.includedRoutes,
        "excluded": s.excludedRoutes,
        "includeAll": s.includeAllNetworks,
      ]
      return try await RoutingDomainDecoder.explain("routingCheck", payload: payload)
    }
    var overview = try await RoutingDomainDecoder.explain("routingOverview", payload: payload)
    overview["id"] = profileID
    overview["name"] = profileMeta["name"] ?? ""
    overview["enabled"] = profileMeta["enabled"] as? Bool ?? false
    overview["edited"] = profileMeta["edited"] as? Bool ?? false
    overview["revision"] = store.coordinatedRevision
    return overview
  }

  private static func decodePolicyGroupMutation(
    _ arguments: [String: Any],
    isUpdate: Bool,
    existingGroups: [PolicyGroup]
  ) throws -> PolicyGroup {
    func freshGroupID() -> String {
      let taken = Set(existingGroups.map(\.id))
      var candidate = UUID().uuidString.lowercased()
      while taken.contains(candidate) {
        candidate = UUID().uuidString.lowercased()
      }
      return candidate
    }

    if let rawGroup = arguments["group"] as? [String: Any] {
      var normalized = rawGroup
      if !isUpdate {
        // Never allow caller-supplied group IDs to overwrite an existing group on creation.
        normalized["id"] = freshGroupID()
        if let rawMembers = normalized["members"] as? [[String: Any]] {
          let fixedMembers = normalizePolicyMembers(rawMembers)
          normalized["members"] = fixedMembers
          if (normalized["strategy"] as? String ?? "select") == "select",
             normalized["selectedMemberId"] == nil,
             let firstID = fixedMembers.first?["id"] as? String {
            normalized["selectedMemberId"] = firstID
          }
        }
        return try RoutingDomainDecoder.decodeJSONObject(PolicyGroup.self, from: normalized)
      }
      let topID = (arguments["id"] as? String) ?? (arguments["groupId"] as? String)
      let innerID = normalized["id"] as? String
      if let topID, let innerID, topID != innerID {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      guard let targetID = topID ?? innerID, !targetID.isEmpty else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      guard let current = existingGroups.first(where: { $0.id == targetID }) else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing"))
      }
      var merged = try RoutingDomainDecoder.encodeJSONObject(current)
      merged["id"] = targetID
      if let name = normalized["name"] { merged["name"] = name }
      if let strategy = normalized["strategy"] { merged["strategy"] = strategy }
      if let rawMembers = normalized["members"] {
        guard let list = rawMembers as? [[String: Any]] else {
          throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
        }
        merged["members"] = normalizePolicyMembers(list)
      }
      if arguments["clearSelectedMember"] as? Bool == true || normalized["clearSelectedMember"] as? Bool == true {
        merged.removeValue(forKey: "selectedMemberId")
      } else if let selected = normalized["selectedMemberId"] {
        if selected is NSNull {
          merged.removeValue(forKey: "selectedMemberId")
        } else {
          merged["selectedMemberId"] = selected
        }
      }
      if let blocked = normalized["blockedReason"] {
        if blocked is NSNull { merged.removeValue(forKey: "blockedReason") }
        else { merged["blockedReason"] = blocked }
      }
      return try RoutingDomainDecoder.decodeJSONObject(PolicyGroup.self, from: merged)
    }
    if !isUpdate {
      guard let name = arguments["name"] as? String, !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
            let rawMembers = arguments["members"] as? [[String: Any]] else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      let strategy = arguments["strategy"] as? String ?? "select"
      let id = freshGroupID()
      let members = normalizePolicyMembers(rawMembers)
      var raw: [String: Any] = [
        "id": id,
        "name": name,
        "strategy": strategy,
        "members": members,
      ]
      if let selected = arguments["selectedMemberId"] as? String, !selected.isEmpty {
        raw["selectedMemberId"] = selected
      } else if strategy == "select", let firstID = members.first?["id"] as? String {
        raw["selectedMemberId"] = firstID
      }
      return try RoutingDomainDecoder.decodeJSONObject(PolicyGroup.self, from: raw)
    }
    guard let id = (arguments["id"] as? String) ?? (arguments["groupId"] as? String), !id.isEmpty else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
    }
    guard let current = existingGroups.first(where: { $0.id == id }) else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing"))
    }
    var merged = try RoutingDomainDecoder.encodeJSONObject(current)
    if let name = arguments["name"] as? String { merged["name"] = name }
    if let strategy = arguments["strategy"] as? String { merged["strategy"] = strategy }
    if let rawMembers = arguments["members"] {
      guard let list = rawMembers as? [[String: Any]] else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      merged["members"] = normalizePolicyMembers(list)
    }
    if arguments["clearSelectedMember"] as? Bool == true {
      merged.removeValue(forKey: "selectedMemberId")
    } else if let selected = arguments["selectedMemberId"] as? String {
      merged["selectedMemberId"] = selected
    }
    return try RoutingDomainDecoder.decodeJSONObject(PolicyGroup.self, from: merged)
  }

  private static func normalizePolicyMembers(_ rawMembers: [[String: Any]]) -> [[String: Any]] {
    rawMembers.map { item in
      var member: [String: Any] = [
        "id": (item["id"] as? String).flatMap({ $0.isEmpty ? nil : $0 }) ?? UUID().uuidString.lowercased(),
      ]
      if let srv = item["server"] as? [String: Any] {
        member["server"] = srv
      } else if let subID = item["subscriptionId"] as? String, let nodeID = item["nodeId"] as? String {
        member["server"] = ["subscriptionId": subID, "nodeId": nodeID]
      }
      return member
    }
  }

  private static func decodePolicyConfirmations(_ arguments: [String: Any]) throws -> [PolicyIdentityConfirmation] {
    let topExpected = try optionalStrictUInt64(arguments["expectedRevision"])
    let rawItems: [Any]
    if let list = arguments["confirmations"] as? [Any] {
      guard !list.isEmpty else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      rawItems = list
    } else if let single = arguments["confirmation"] {
      rawItems = [single]
    } else if arguments["locator"] != nil {
      rawItems = [arguments]
    } else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
    }
    var result: [PolicyIdentityConfirmation] = []
    for raw in rawItems {
      guard let map = raw as? [String: Any] else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      _ = try strictRequiredRevision(map["expectedRevision"])
      let decoded: PolicyIdentityConfirmation
      do {
        decoded = try RoutingDomainDecoder.decodeJSONObject(PolicyIdentityConfirmation.self, from: map)
      } catch {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      if let topExpected, decoded.expectedRevision != topExpected {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      result.append(decoded)
    }
    return result
  }

  @MainActor
  private static func validateRoutingPolicyResponse(
    store: SubscriptionStore,
    profileID: String,
    rawPolicy: Any?
  ) throws -> [String: Any] {
    let hasDraft = rawPolicy != nil && !(rawPolicy is NSNull)
    let storedPolicy = store.routing.profilePolicy(id: profileID)
    let policy: RoutingPolicyDocument
    if hasDraft {
      do {
        policy = try RoutingDomainDecoder.decodeJSONObject(RoutingPolicyDocument.self, from: rawPolicy!)
      } catch {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
    } else if let storedPolicy {
      policy = storedPolicy
    } else {
      let json = try store.routing.profileWorkingJSON(id: profileID)
      let obj = (try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any]) ?? [:]
      let order = (obj["RouteOrder"] as? String) ?? "block-proxy-direct"
      let parts = order.split(separator: "-").map(String.init)
      let builtins = (parts.count == 3 && Set(parts) == ["block", "proxy", "direct"])
        ? parts : ["block", "proxy", "direct"]
      var rules: [PolicyRule] = builtins.map { .builtin(action: $0) }
      for src in obj["ManagedSources"] as? [[String: Any]] ?? [] {
        guard let sid = src["id"] as? String, !sid.isEmpty else { continue }
        let dest = (src["destination"] as? String) ?? "block"
        if dest == "dns" { continue }
        let target: PolicyTarget = dest == "direct" ? .direct : (dest == "proxy" ? .proxy : .block)
        rules.append(.managed(sourceId: sid, target: target))
      }
      policy = RoutingPolicyDocument(rules: rules)
    }
    let validationMode = (hasDraft || storedPolicy == nil) ? "userEdit" : "trustedRepair"
    let reply = try store.validatePolicyDraft(profileID: profileID, policy: policy, validationMode: validationMode)
    var issues: [[String: Any]] = []
    if !hasDraft && storedPolicy != nil {
      let referencedGroups = policy.referencedGroupIDs
      for rule in policy.rules {
        switch rule {
        case .custom(let rid, _, _, .unavailable(let reason)):
          issues.append(["kind": "customRule", "profileId": profileID, "ruleId": rid, "reason": reason.rawValue])
        case .managed(let sid, .unavailable(let reason)):
          issues.append(["kind": "managedRule", "profileId": profileID, "sourceId": sid, "reason": reason.rawValue])
        default: break
        }
      }
      for group in store.routing.policyGroupsSnapshot() where referencedGroups.contains(group.id) {
        if let reason = group.blockedReason {
          issues.append(["kind": "group", "groupId": group.id, "reason": reason.rawValue])
        }
      }
      for pending in store.routing.pendingIdentityChangeDetails(forProfileID: profileID) {
        issues.append(pending)
      }
    }
    return [
      "policyVersion": 1,
      "id": profileID,
      "revision": store.coordinatedRevision,
      "valid": issues.isEmpty,
      "issues": issues,
      "policy": try RoutingDomainDecoder.encodeJSONObject(policy),
      "routeOrder": policy.builtinRouteOrder ?? "block-proxy-direct",
      "warnings": reply["warnings"] ?? [Any](),
      "overlaps": reply["overlaps"] ?? [Any](),
      "assets": reply["assets"] ?? [String: Any](),
      "cacheKey": reply["cacheKey"] ?? NSNull(),
    ]
  }

  @MainActor
  private static func handleRoutingPolicyImpact(
    store: SubscriptionStore,
    arguments: [String: Any],
    perAppTargets: [String: String]
  ) throws -> [String: Any] {
    if let list = arguments["mutations"] as? [Any] {
      let parsed = try list.map { try parsePolicyMutation($0) }
      return try store.policyBatchImpact(mutations: parsed, perAppTargets: perAppTargets)
    }
    if let rawMutation = arguments["mutation"] {
      return try store.policyImpact(mutation: try parsePolicyMutation(rawMutation), perAppTargets: perAppTargets)
    }
    if arguments["kind"] is String {
      return try store.policyImpact(mutation: try parsePolicyMutation(arguments), perAppTargets: perAppTargets)
    }
    if let profileID = (arguments["id"] as? String) ?? (arguments["profileId"] as? String), !profileID.isEmpty {
      let snap = store.routing.snapshot()
      let profiles = snap["profiles"] as? [[String: Any]] ?? []
      guard let meta = profiles.first(where: { ($0["id"] as? String) == profileID }) else {
        throw RoutingStoreError.notFound
      }
      let policy = store.routing.profilePolicy(id: profileID)
      var refGroups: Set<String> = []
      var refServers: [[String: String]] = []
      var seenServers: Set<String> = []
      var customCount = 0
      var managedCount = 0
      var unavailableCount = 0
      for rule in policy?.rules ?? [] {
        let target: PolicyTarget?
        switch rule {
        case .builtin: target = nil
        case .custom(_, _, _, let t): customCount += 1; target = t
        case .managed(_, let t): managedCount += 1; target = t
        }
        switch target {
        case .group(let gid): refGroups.insert(gid)
        case .server(let srv):
          let key = "\(srv.subscriptionId):\(srv.nodeId)"
          if seenServers.insert(key).inserted {
            refServers.append(["subscriptionId": srv.subscriptionId, "nodeId": srv.nodeId])
          }
        case .unavailable: unavailableCount += 1
        default: break
        }
      }
      let rawAssignments = snap["assignments"] as? [String: String] ?? [:]
      let affectedAssignments = rawAssignments.keys.sorted().compactMap { subID -> [String: String]? in
        rawAssignments[subID] == profileID ? ["subscriptionId": subID, "profileId": profileID] : nil
      }
      let pendingCount = store.routing.pendingIdentityChangeDetails(forProfileID: profileID).count
      let resetRemovesBindings = policy != nil || customCount > 0
      return [
        "policyVersion": 1,
        "revision": store.coordinatedRevision,
        "profileId": profileID,
        "enabled": meta["enabled"] as? Bool ?? false,
        "hasPolicy": policy != nil,
        "hasImpact": !affectedAssignments.isEmpty || !refGroups.isEmpty || !refServers.isEmpty || resetRemovesBindings,
        "affectedAssignments": affectedAssignments,
        "referencedGroups": refGroups.sorted(),
        "referencedServers": refServers,
        "customRuleCount": customCount,
        "managedRuleCount": managedCount,
        "unavailableRuleCount": unavailableCount,
        "pendingIdentityChanges": pendingCount,
        "resetRemovesBindings": resetRemovesBindings,
      ]
    }
    throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
  }

  private static func parsePolicyMutation(_ raw: Any?) throws -> PolicyCatalogMutation {
    guard let map = raw as? [String: Any], let kind = map["kind"] as? String else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
    }
    switch kind {
    case "deleteServer":
      guard let srv = map["server"] as? [String: Any],
            let subID = srv["subscriptionId"] as? String, let nodeID = srv["nodeId"] as? String else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      return .deleteServer(PolicyServerRef(subscriptionId: subID, nodeId: nodeID))
    case "hideServer":
      guard let srv = map["server"] as? [String: Any],
            let subID = srv["subscriptionId"] as? String, let nodeID = srv["nodeId"] as? String else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      return .hideServer(PolicyServerRef(subscriptionId: subID, nodeId: nodeID))
    case "removeSubscription":
      guard let id = map["subscriptionId"] as? String else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      return .removeSubscription(id)
    case "deleteGroup":
      guard let id = map["groupId"] as? String else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      return .deleteGroup(id)
    default:
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
    }
  }

  private func deleteNodesAndCleanup(ids: [String], expectedRevision: UInt64? = nil, approvedImpact: Bool = false) async throws -> [String: Any] {
    let store = try subscriptionStore(), deletedIDs = Set(ids), previousSettings = settingsStore.current
    let rewrittenSettings = previousSettings.routingPerAppServersInstead(deletedIDs)
    let affected = previousSettings.perAppTargets.filter { rewrittenSettings.perAppTargets[$0.key] != $0.value }
    // No recovery round offers a provider's reserve group its plan again (its recovery is off): the tunnel takes
    // the plan without a hidden member with the hide, or the hide is undone.
    let grouped = try await tunnelGroupHolds(deletedIDs, store: store)
    let snapshot: [String: Any]
    if affected.isEmpty && !grouped {
      snapshot = try store.deleteNodes(ids: ids, expectedRevision: expectedRevision, approvedImpact: approvedImpact)
      await reconcileCorePlanLater()
      return snapshot
    }
    let requiresSync = try await grouped ? true : runningPlanUsesPerAppTargets(affected, deletedNodeIDs: deletedIDs, store: store)
    let previousStale = corePlanStale
    var savedSettings = false
    do {
      snapshot = try await store.deleteNodes(ids: ids, perAppTargets: affected,
                                             expectedRevision: expectedRevision, approvedImpact: approvedImpact) {
        if !affected.isEmpty { try self.settingsStore.save(rewrittenSettings); savedSettings = true }
        try await self.reconcileDeleteCorePlan(store: store, requirePerAppTargetSync: requiresSync)
      }
    } catch {
      if savedSettings { try? settingsStore.save(previousSettings) }
      if corePlanUnsaved == nil { corePlanStale = previousStale }
      throw error
    }
    return snapshot
  }

  /// A refresh's result for the window, with the notice its publication left.
  @MainActor
  private func refreshMap(_ result: SubscriptionOperationResult, id: String) -> [String: Any] {
    var map = result.channelMap
    if let notice = refreshNotices.removeValue(forKey: id) { map["notice"] = notice }
    return map
  }

  @MainActor
  private func publishSubscription(_ candidate: RefreshCandidate, store: SubscriptionStore) async throws {
    let selected: NETunnelProviderManager?
    do { selected = try await loadManager() }
    catch RunnerTunnelError.notPrepared { selected = nil }
    try Task.checkCancellation()
    let previousPlan = (selected?.protocolConfiguration as? NETunnelProviderProtocol)?
      .providerConfiguration?["planPayload"] as? Data
    let active = selected.map { [.connected, .reasserting].contains($0.connection.status) } ?? false
    if active && commands.intent != .connected { throw RunnerTunnelError.connectionIntentRequired }
    if let selected, !active && ![.disconnected, .invalid].contains(selected.connection.status) {
      throw RunnerTunnelError.invalidState
    }
    refreshNotices.removeValue(forKey: candidate.subscriptionID)
    // What the window called the selected server, which this publication may remove.
    let previousNode = store.selectedNodeID()
    let previousNames = previousNode.flatMap { store.names(nodeID: $0) }
    let watchPerApp = !active && !Self.publishingEdit
    let brokenBefore = watchPerApp ? perAppBrokenTargets(store: store) : (missing: [], chained: [])
    let runningCatalogRevBefore = policyRepairStatus.runningCatalogRevision ?? store.coordinatedRevision
    let automatic = !candidate.interactive || Self.automaticPublication
    let removed = try store.beginPublication(candidate)
    let repairsAfter = store.routing.policyRepairSummary()
    let keepProtectedForPolicyRepair = policyRepairStatus.usingPreviousConfig || repairsAfter.hasRepairs
    var released = selected == nil || selected?.connection.status == .disconnected || selected?.connection.status == .invalid
    var applied = false
    var planMutated = false
    var planRestored = false
    var appliedPlan: Data?
    var stopped = false
    var stoppedIntent = false
    var perAppTargetGone = false
    // Why the old plan was kept: an app's server now dials through another one rather than being gone.
    var perAppTargetChained = false
    var policyRepairKeptPrevious = false
    do {
      try await store.routing.prepareAssets(subscriptionID: store.selectedSubscriptionID())
      if removed {
        var replaced = false
        if active && !Self.publishingEdit && keepProtectedForPolicyRepair,
           let node = store.refreshCandidates(candidate).first {
          // Keep the running tunnel protected on its previous configuration while policy repairs
          // remain unresolved or protected divergence is active; commit fallback selection in catalog only.
          try store.commitSelection(nodeID: node)
          replaced = true
          policyRepairKeptPrevious = true
        } else {
        // As on the iPhone, another server takes over instead of a disconnect, in the shared merge's order (D-5):
        // recovery's list first when it is on, then this subscription's servers. One bounded round tries them and
        // keeps the first that works, which keeps the connection and its intent; a server of recovery's list is
        // health-checked first when recovery may probe.
        let probes = active && automationConfiguration.enabled && automationConfiguration.policy != .fixed
        let deadline = automationNow() + 60
        for node in store.refreshCandidates(candidate).prefix(10) {
          try Task.checkCancellation()
          guard automationNow() < deadline else { break }
          if probes, let context = try? automationContext(nodeID: node) {
            do {
              try requireProbePolicy(subscriptionID: store.subscriptionID(nodeID: node))
              try await applyRefreshPlan(context.plan, previous: previousPlan, selected: selected, health: context,
                                         automatic: automatic,
                                         onMutated: { planMutated = true; planRestored = false },
                                         onRestored: { planRestored = true })
              applied = true
              appliedPlan = context.plan
              try store.commitSelection(nodeID: node)
              replaced = true
              released = true
              break
            } catch is CancellationError { throw CancellationError() }
            catch RunnerTunnelError.nodeSwitchRestoreFailed { throw RunnerTunnelError.nodeSwitchRestoreFailed }
            catch RunnerTunnelError.bridgeLost { throw RunnerTunnelError.bridgeLost }
            catch RunnerTunnelError.protectedRestartForbidden { throw RunnerTunnelError.protectedRestartForbidden }
            catch AutomationFailure.quarantine { throw AutomationFailure.quarantine }
            catch AutomationFailure.unsupportedPolicy {
              // Probing is forbidden under the active tunnel or routing policy (for example split routing added
              // in this feed): fall through to normal handover without probing instead of disconnecting.
            }
            catch { automationCandidateFailures[node] = "refreshReplacementFailed"; continue }
          }
          do {
            let subscriptionID = try store.subscriptionID(nodeID: node)
            try await store.routing.prepareAssets(subscriptionID: subscriptionID)
            let revision = try store.routing.runtimeRevision(subscriptionID: subscriptionID)
            // Only a provider's update removes a server: an edit keeps every server's ID.
            let next = try refreshPlan(node: node, store: store, routingRevision: revision, active: active,
                                       keepsRunning: active)
            if case .plan(let plan) = next {
              if let plan {
                try await applyRefreshPlan(plan, previous: previousPlan, selected: active ? selected : nil, health: nil,
                                           automatic: automatic,
                                           onMutated: { planMutated = true; planRestored = false },
                                           onRestored: { planRestored = true })
                appliedPlan = plan
              }
              applied = true
            }
            // An app's server is gone or chained too. As when only that server changed, the replacement is
            // selected but nothing reaches the provider.
            try store.commitSelection(nodeID: node)
            replaced = true
            if case .kept(let chained) = next {
              perAppTargetGone = true
              perAppTargetChained = chained
            } else if case .keptPolicyRepair = next {
              policyRepairKeptPrevious = true
            } else {
              released = true
            }
            break
          } catch is CancellationError { throw CancellationError() }
          catch RunnerTunnelError.nodeSwitchRestoreFailed { throw RunnerTunnelError.nodeSwitchRestoreFailed }
          catch RunnerTunnelError.bridgeLost { throw RunnerTunnelError.bridgeLost }
          catch RunnerTunnelError.protectedRestartForbidden { throw RunnerTunnelError.protectedRestartForbidden }
          catch AutomationFailure.quarantine { throw AutomationFailure.quarantine }
          catch {}
        }
        }
        if !replaced {
          if automatic, let selected, !allowsAutomaticProviderRestart(selected),
             active || selected.isOnDemandEnabled {
            throw RunnerTunnelError.protectedRestartForbidden
          }
          if selected != nil { try await disconnect() }
          stopped = true
          released = true
          automationStatus = "selectedNodeRemoved"
        }
      } else if let node = store.selectedNodeID() {
        let revision = try store.routing.runtimeRevision(subscriptionID: store.subscriptionID(nodeID: node))
        if active && !Self.publishingEdit && keepProtectedForPolicyRepair {
          // Protected repair publication: keep the live tunnel running safely on its previous configuration,
          // retain previous secrets and routing files, and commit the catalog with its pending repairs.
          policyRepairKeptPrevious = true
        } else {
          // An edit is no provider's update: it still has to reach the running tunnel, so it is refused.
          switch try refreshPlan(node: node, store: store, routingRevision: revision, active: active,
                                 keepsRunning: active && !Self.publishingEdit) {
          case .plan(let plan):
            if let plan {
              try await applyRefreshPlan(plan, previous: previousPlan, selected: active ? selected : nil, health: nil,
                                         automatic: automatic,
                                         onMutated: { planMutated = true; planRestored = false },
                                         onRestored: { planRestored = true })
              appliedPlan = plan
            }
            applied = true
            released = true
          case .kept(let chained):
            perAppTargetGone = true
            perAppTargetChained = chained
          case .keptPolicyRepair:
            policyRepairKeptPrevious = true
          }
        }
      }
      try Task.checkCancellation()
      if stopped, commands.intent == .connected {
        try commands.persist(.disconnected)
        stoppedIntent = true
      }
      try store.finishPublication(candidate)
      let previousUsingPrevious = policyRepairStatus.usingPreviousConfig
      let previousDiverged = policyRepairStatus.runningSnapshotDiverged
      let previousRepairs = policyRepairStatus.affectedCount
      if policyRepairKeptPrevious {
        policyRepairStatus = PolicyRepairStatus(
          usingPreviousConfig: true,
          runningSnapshotDiverged: true,
          runningCatalogRevision: runningCatalogRevBefore,
          pendingCatalogRevision: store.coordinatedRevision,
          installedPolicyRevision: lastLivePolicySnapshot?.revision ?? savedPlanPolicyRevision(from: selected),
          pendingIdentityChanges: repairsAfter.pendingIdentityChanges,
          unavailableRules: repairsAfter.unavailableRules,
          blockedGroups: repairsAfter.blockedGroups,
          emptyGroups: repairsAfter.emptyGroups,
          divergenceReason: "policy_repair_required"
        )
      } else if applied && !repairsAfter.hasRepairs {
        policyRepairStatus = PolicyRepairStatus(
          usingPreviousConfig: false,
          runningSnapshotDiverged: false,
          runningCatalogRevision: store.coordinatedRevision,
          pendingCatalogRevision: store.coordinatedRevision,
          installedPolicyRevision: lastLivePolicySnapshot?.revision ?? savedPlanPolicyRevision(from: selected)
        )
      } else {
        policyRepairStatus.pendingCatalogRevision = store.coordinatedRevision
        policyRepairStatus.pendingIdentityChanges = repairsAfter.pendingIdentityChanges
        policyRepairStatus.unavailableRules = repairsAfter.unavailableRules
        policyRepairStatus.blockedGroups = repairsAfter.blockedGroups
        policyRepairStatus.emptyGroups = repairsAfter.emptyGroups
      }
      if policyRepairStatus.usingPreviousConfig != previousUsingPrevious
        || policyRepairStatus.runningSnapshotDiverged != previousDiverged
        || policyRepairStatus.affectedCount != previousRepairs
        || policyRepairKeptPrevious
        || repairsAfter.hasRepairs {
        channel.invokeMethod("subscriptionsChanged", arguments: nil)
      }
    } catch {
      // Restore durable state even when Stop cancelled this operation. Mark reconciliation pending
      // on the first rollback whenever the provider or saved plan may have changed, and clear it
      // only after confirming restoration; an explicit Stop need not reconnect.
      activeRollbackDepth += 1
      defer { activeRollbackDepth -= 1 }
      let restoreFailed: Bool
      if case RunnerTunnelError.nodeSwitchRestoreFailed = error { restoreFailed = true }
      else { restoreFailed = false }
      let unconfirmedMutation = restoreFailed || (planMutated && !planRestored) || applied || stopped
      try store.rollbackPublication(recoveringAfterInterruption: unconfirmedMutation)
      beginPublicationRestoration()
      defer { endPublicationRestoration() }
      if active, let appliedPlan { noteRolledBackPlan(appliedPlan, restored: previousPlan) }
      if !Task.isCancelled, stoppedIntent { try commands.persist(.connected) }
      if !Task.isCancelled, unconfirmedMutation {
        if case RunnerTunnelError.nodeSwitchRestoreFailed = error { throw error }
        if error as? AutomationFailure == .quarantine { throw error }
        if !applied, !stopped, case RunnerTunnelError.bridgeLost = error { throw error }
        if active, selected != nil, let previousPlan {
          if !stopped {
            let current = try await loadManager()
            if current.connection.status == .disconnected {
              try await persistPlan(previousPlan)
              try await connect(automatic: automatic)
              try await waitForConnected()
            } else {
              do { try await switchProvider(plan: previousPlan, selected: current, automatic: automatic, rollback: true, running: appliedPlan) }
              catch RunnerTunnelError.bridgeLost {
                if !automatic || allowsAutomaticProviderRestart(current) {
                  try await fullRestartProvider(current, plan: previousPlan)
                } else {
                  try await persistPlan(previousPlan)
                  throw RunnerTunnelError.bridgeLost
                }
              }
            }
          }
          try await persistPlan(previousPlan)
          if stopped { try await connect(automatic: automatic); try await waitForConnected() }
          try store.finishRuntimeReconciliation()
        } else if !active, selected != nil, let previousPlan {
          try await persistPlan(previousPlan)
          try store.finishRuntimeReconciliation()
        }
      }
      throw error
    }
    let brokenAfter = watchPerApp ? perAppBrokenTargets(store: store) : (missing: [], chained: [])
    let newlyMissing = watchPerApp && !brokenAfter.missing.subtracting(brokenBefore.missing).isEmpty
    let newlyChained = watchPerApp && !brokenAfter.chained.subtracting(brokenBefore.chained).isEmpty
    // The refresh result or the scheduled refresh's reload says which server took over.
    if removed, let previousNames, let node = store.selectedNodeID(), node != previousNode,
       let next = store.names(nodeID: node) {
      refreshNotices[candidate.subscriptionID] = perAppTargetChained
        ? String(localized: "\(previousNames.server) is gone from \(previousNames.subscription), and a server that an app is routed through now connects through another server, so it cannot be an app's target. The connection keeps the old settings; choose another server for that app in Per-app routing. \(next.server) is selected now.")
        : perAppTargetGone
          ? String(localized: "\(previousNames.server) is gone from \(previousNames.subscription), and so is a server that an app is routed through. The connection keeps the old settings; choose another server for that app in Per-app routing. \(next.server) is selected now.")
          : newlyMissing
            ? String(localized: "\(previousNames.server) is gone from \(previousNames.subscription), and so is a server that an app is routed through. Choose another server for that app in Per-app routing. \(next.server) is selected now.")
            : newlyChained
              ? String(localized: "\(previousNames.server) is gone from \(previousNames.subscription), and a server that an app is routed through now connects through another server, so it cannot be an app's target. Choose another server for that app in Per-app routing. \(next.server) is selected now.")
              : active
                ? String(localized: "\(previousNames.server) is gone from \(previousNames.subscription). Connected to \(next.server).")
                : String(localized: "\(previousNames.server) is gone from \(previousNames.subscription). \(next.server) is selected now.")
    } else if policyRepairKeptPrevious {
      refreshNotices[candidate.subscriptionID] = String(localized: "Some routing policy targets changed or became unavailable. The connection keeps its previous configuration until you review and repair those targets.")
    } else if perAppTargetChained {
      refreshNotices[candidate.subscriptionID] = String(localized: "A server that an app is routed through now connects through another server, so it cannot be an app's target. The connection keeps the old settings; choose another server for that app in Per-app routing.")
    } else if perAppTargetGone {
      refreshNotices[candidate.subscriptionID] = String(localized: "A server that an app is routed through is gone from its subscription. The connection keeps the old settings; choose another server for that app in Per-app routing.")
    } else if newlyMissing {
      refreshNotices[candidate.subscriptionID] = String(localized: "A server that an app is routed through is gone from its subscription. Choose another server for that app in Per-app routing.")
    } else if newlyChained {
      refreshNotices[candidate.subscriptionID] = String(localized: "A server that an app is routed through now connects through another server, so it cannot be an app's target. Choose another server for that app in Per-app routing.")
    }
    if released {
      try? store.reclaimRetiredSecrets()
      await reclaimRoutingFiles()
    }
    invalidateAutomation(configuration: true)
    // Nothing took over the removed server, so the connection intent ended (D-5): so does recovery's episode,
    // also when no tunnel ran.
    if stopped {
      automation.stop()
      saveEpisode()
    }
  }

  /// What a published refresh gives the provider for `node`: a plan, or none while nothing runs.
  private enum RefreshPlan {
    case plan(Data?)
    /// An app's server is gone, or `chained` through another server, which a target cannot be. As on Windows,
    /// Linux and Android the update stands and the tunnel runs on: nothing reaches the provider, and the old
    /// plan's secrets and routing files stay for it until a Stop. The next Connect names the rule.
    case kept(chained: Bool)
    /// A policy target or group requires repair after a refresh while connected: keep the previous live tunnel
    /// configuration running safely until the user reviews or repairs the policy targets.
    case keptPolicyRepair
  }

  /// The plan for `node` after a refresh; `keepsRunning` lets a running tunnel keep its plan where an app's
  /// server cannot be built or a policy target requires repair.
  private func refreshPlan(node: String, store: SubscriptionStore, routingRevision: RuntimeRoutingRevision?,
                           active: Bool, keepsRunning: Bool) throws -> RefreshPlan {
    do {
      return .plan(try planUnlessTargetMissing(secretRef: store.outboundRef(nodeID: node),
                                               routingRevision: routingRevision, active: active))
    } catch RunnerTunnelError.perAppTargetMissing where keepsRunning {
      return .kept(chained: false)
    } catch RunnerTunnelError.perAppTargetChained where keepsRunning {
      return .kept(chained: true)
    } catch where keepsRunning && (store.routing.hasV2PolicyState || store.routing.policyRepairSummary().hasRepairs) {
      return .keptPolicyRepair
    }
  }

  @MainActor
  func applyRefreshPlan(_ plan: Data, previous: Data?, selected: NETunnelProviderManager?,
                        health: AutomationContext?, automatic: Bool = false,
                        onMutated: () -> Void = {}, onRestored: () -> Void = {}) async throws {
    // Feed timestamps and display metadata must not interrupt the active tunnel.
    guard plan != previous else { return }
    if let validateRefresh { try await validateRefresh(plan) }
    else { try await validateRefreshPlan(plan) }
    var mutated = false
    var switched = false
    do {
      if let selected {
        do {
          try await switchProvider(plan: plan, selected: selected, automatic: automatic, onMutated: {
            mutated = true
            onMutated()
          })
        } catch RunnerTunnelError.bridgeLost {
          guard !automatic || (allowsAutomaticProviderRestart(selected) && takeAutoBridgeRestart()) else {
            // Do not call onRestored(): bridge loss during a live switch may have already mutated
            // provider routes/core, so keep reconciliation pending if the switch was attempted.
            throw RunnerTunnelError.bridgeLost
          }
          // Track from the first side effect: fullRestartProvider stops the provider and persists
          // `plan` before connecting, so any failure after this must restore `previous`.
          mutated = true
          onMutated()
          try await fullRestartProvider(selected, plan: plan)
        }
        switched = true
        mutated = true
        onMutated()
        if let health { _ = try await activeHealth(health) }
      }
      try Task.checkCancellation()
      mutated = true
      onMutated()
      try await persistPlan(plan)
    } catch {
      if selected != nil { noteRolledBackPlan(plan, restored: previous) }
      if !switched, Self.keptPreviousPlan(error) {
        // Provider or non-live reconnect confirmed `previous` is still running and saved.
        onRestored()
        throw error
      }
      if case RunnerTunnelError.nodeSwitchRestoreFailed = error {
        // Provider or non-live reconnect failed to restore `previous`; keep reconciliation pending.
        throw error
      }
      if case RunnerTunnelError.bridgeLost = error {
        // Bridge restart was disallowed before changing the saved plan (handled above),
        // or rollback hit bridgeLost under kill switch (reconciliation stays pending).
        throw error
      }
      if error as? AutomationFailure == .quarantine {
        // A pre-switch `quarantined` reply means the provider refused the switch before changing
        // anything; only a post-switch quarantine leaves reconciliation pending.
        if !switched { onRestored() }
        throw error
      }
      if mutated, !Task.isCancelled, selected != nil, let previous {
        do {
          let current = try await loadManager()
          if current.connection.status == .disconnected {
            try await persistPlan(previous)
            try await connect(automatic: automatic)
            try await waitForConnected()
          } else {
            do { try await switchProvider(plan: previous, selected: current, automatic: automatic, rollback: true, running: plan) }
            catch RunnerTunnelError.bridgeLost {
              if !automatic || allowsAutomaticProviderRestart(current) {
                // Rollback restores previously committed safe state even if the automatic budget is full.
                try await fullRestartProvider(current, plan: previous)
              } else {
                try await persistPlan(previous)
                throw RunnerTunnelError.bridgeLost
              }
            }
          }
          try await persistPlan(previous)
          onRestored()
        } catch RunnerTunnelError.bridgeLost {
          throw RunnerTunnelError.bridgeLost
        } catch {
          throw RunnerTunnelError.nodeSwitchRestoreFailed
        }
      }
      throw error
    }
  }

  @MainActor
  private func validateRefreshPlan(_ plan: Data) async throws {
    if let validatePlanOverride { try await validatePlanOverride(plan); return }
    guard let object = try JSONSerialization.jsonObject(with: plan) as? [String: Any],
          let reference = object["secretRef"] as? String,
          let executable = ProbeProcess.executableURL() else {
      throw RunnerTunnelError.invalidSettings
    }
    let store = try subscriptionStore()
    let nodeID = try store.nodeID(secretRef: reference)
    let outbound = try store.outbound(nodeID: nodeID)
    let routing = try store.routing.runtimeProbeConfiguration(subscriptionID: store.subscriptionID(nodeID: nodeID))
    let settings = settingsStore.current.applyingIPPreference(try store.ipPreference(nodeID: nodeID))
    var runtime = settings.compilerRuntime
    if settings.inboundAuthEnabled, let ref = settings.inboundCredentialRef {
      runtime["inboundAuth"] = try store.inboundCredentials(ref: ref)
    }
    let config = try Self.compilePingConfig(outbound: outbound, socksPort: settings.socksPort,
      routes: routing.routes, runtime: runtime, assetDirectory: routing.assetDirectory,
      profilePreferredIP: settings.profilePreferredIP,
      packetBackend: object["backend"] as? String ?? "nativeTun2Proxy")
    do { try await ProbeProcess.validate(config: config, executable: executable) }
    catch is CancellationError { throw CancellationError() }
    catch { throw RunnerTunnelError.invalidSettings }
    try Task.checkCancellation()
  }

  /// Connect first downloads the lists the selected server's routing profile never downloaded, within the
  /// store's bound; without them their rules are not in the plan. It runs before the command owner, which each
  /// list's publication takes. A failure fails no connection; a Stop meanwhile wins over this Connect.
  @MainActor
  func downloadMissingLists() async throws {
    let store = try subscriptionStore()
    let subscriptionID = store.selectedNodeID().flatMap { try? store.subscriptionID(nodeID: $0) }
    guard !store.routing.missingManagedSources(subscriptionID: subscriptionID).isEmpty else { return }
    let revision = commands.revision
    let download = Task { @MainActor in await store.routing.downloadMissingManaged(subscriptionID: subscriptionID) }
    connectListDownload = download
    _ = await download.value
    if connectListDownload == download { connectListDownload = nil }
    if commands.revision != revision, commands.intent == .disconnected { throw CancellationError() }
  }

  @MainActor
  func suspendMaintenance() {
    maintenanceTimer?.cancel(); maintenanceTimer = nil
    // Publishing may change the observed path itself; Stop still cancels its command owner.
    if subscriptions?.publicationInProgress != true {
      maintenanceWork?.cancel()
      subscriptions?.cancelRefreshes()
    }
    subscriptions?.routing.cancelManagedRefreshes()
  }

  @MainActor
  func invalidateManagerCache() {
    managerMissing = false
    managerCacheGeneration &+= 1
  }

  @MainActor
  func currentManagerCacheGeneration() -> UInt64 {
    managerCacheGeneration
  }

  @MainActor
  func scheduleMaintenance(force: Bool = false) {
    guard observesSystem else { return }
    maintenanceScheduleCount += 1
    guard maintenanceWork == nil, !automation.sleeping, automation.online else {
      maintenanceTimer?.cancel(); maintenanceTimer = nil; maintenanceTimerDue = nil
      return
    }
    guard let store = try? subscriptionStore() else {
      maintenancePendingCatalog = true
      maintenanceTimer?.cancel(); maintenanceTimer = nil; maintenanceTimerDue = nil
      return
    }
    maintenancePendingCatalog = false
    guard !store.runtimeReconciliationRequired,
          let due = [store.nextRefreshDate(), store.routing.nextManagedDate(), store.routing.nextGeofileDate()]
            .compactMap({ $0 }).min() else {
      maintenanceTimer?.cancel(); maintenanceTimer = nil; maintenanceTimerDue = nil
      return
    }
    if !force, let timer = maintenanceTimer, !timer.isCancelled, maintenanceTimerDue == due { return }
    maintenanceTimer?.cancel()
    maintenanceTimerDue = due
    let delay = max(0, due.timeIntervalSince(maintenanceNow()))
    let sleep = automationSleep
    maintenanceTimer = Task { @MainActor [weak self] in
      do { try await sleep(delay) } catch { return }
      guard let self, !Task.isCancelled else { return }
      self.maintenanceTimer = nil
      self.maintenanceWork = Task { @MainActor in
        defer { self.maintenanceWork = nil; self.scheduleMaintenance() }
        // Snapshot once: wake/startup never replays missed periodic intervals.
        let subscriptions = store.dueSubscriptions()
        let sources = store.routing.dueManagedSources()
        let geofiles = store.routing.dueGeofiles()
        for id in subscriptions {
          if Task.isCancelled || store.publicationRecoveryRequired { return }
          _ = try? await store.refresh(id: id, interactive: false)
          // The window's reload shows the notice, as Windows and Linux show theirs.
          self.channel.invokeMethod("subscriptionsChanged",
                                    arguments: self.refreshNotices.removeValue(forKey: id).map { ["error": $0] })
        }
        for source in sources {
          if Task.isCancelled || store.publicationRecoveryRequired { return }
          try? await Self.$automaticPublication.withValue(true) {
            try await store.routing.refreshManaged(id: source.profileID, sourceID: source.sourceID)
          }
        }
        for id in geofiles {
          if Task.isCancelled || store.publicationRecoveryRequired { return }
          _ = try? await Self.$automaticPublication.withValue(true) {
            try await store.routing.refreshGeofiles(id: id)
          }
        }
        try? await self.commands.perform { await self.reclaimRoutingFiles() }
      }
    }
  }

  private nonisolated static let coreVersionLock = NSLock()
  private nonisolated(unsafe) static var cachedCoreVersion: String?

  nonisolated private static func coreVersion() async -> String? {
    if let cached = coreVersionLock.withLock({ cachedCoreVersion }) { return cached }
    guard let version = (try? await SubscriptionFeedFetcher.invokeAsync("xrayVersion", [:], timeout: 10))?["version"] as? String,
          !version.isEmpty else { return nil }
    coreVersionLock.withLock { cachedCoreVersion = version }
    return version
  }

  nonisolated private static func systemInfo() async -> [String: Any] {
    let process = ProcessInfo.processInfo
    let loginItem = SMAppService.mainApp.status
    let loginStatus: String
    switch loginItem {
    case .notRegistered: loginStatus = "notRegistered"
    case .enabled: loginStatus = "enabled"
    case .requiresApproval: loginStatus = "requiresApproval"
    case .notFound: loginStatus = "notFound"
    @unknown default: loginStatus = "unknown"
    }
    #if arch(arm64)
    let architecture = "arm64"
    #elseif arch(x86_64)
    let architecture = "x86_64"
    #else
    let architecture = "unknown"
    #endif
    var info: [String: Any] = [
      "os": process.operatingSystemVersionString,
      "architecture": architecture,
      "processorCount": process.processorCount,
      "activeProcessorCount": process.activeProcessorCount,
      "physicalMemoryBytes": process.physicalMemory,
      "launchAtLoginStatus": loginStatus,
      "launchHidden": LoginStart.reported(in: .standard, loginItem: loginItem),
    ]
    if let version = bundleVersion { info["appVersion"] = version }
    if let version = await coreVersion() { info["coreVersion"] = version }
    return info
  }

  nonisolated private static func routeTable() throws -> [String: Any] {
    let process = Process()
    let pipe = Pipe()
    process.executableURL = URL(fileURLWithPath: "/usr/sbin/netstat")
    process.arguments = ["-r", "-n"]
    process.environment = ["LC_ALL": "C"]
    process.standardOutput = pipe
    process.standardError = FileHandle.nullDevice
    try process.run()
    var output = Data()
    while let chunk = try pipe.fileHandleForReading.read(upToCount: 65_536), !chunk.isEmpty {
      output.append(chunk)
      if output.count > 512 * 1024 {
        process.terminate()
        process.waitUntilExit()
        throw RunnerTunnelError.evidenceFailure
      }
    }
    process.waitUntilExit()
    guard process.terminationStatus == 0,
          let text = String(data: output, encoding: .utf8),
          text.contains("Destination"), text.contains("Gateway") else {
      throw RunnerTunnelError.evidenceFailure
    }
    return ["table": text, "timestamp": Date().timeIntervalSince1970]
  }

  nonisolated private static func optionalStrictUInt64(_ raw: Any?) throws -> UInt64? {
    guard let raw, !(raw is NSNull) else { return nil }
    guard let parsed = strictUInt64(raw) else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
    }
    return parsed
  }

  nonisolated private static func strictUInt64(_ raw: Any?) -> UInt64? {
    guard let num = raw as? NSNumber,
          CFGetTypeID(num) != CFBooleanGetTypeID(),
          !CFNumberIsFloatType(num),
          num.doubleValue >= 0,
          num.doubleValue.isFinite,
          num.doubleValue == Double(num.uint64Value) else { return nil }
    return num.uint64Value
  }

  nonisolated private static func arguments(_ call: FlutterMethodCall) throws -> [String: Any] {
    guard let arguments = call.arguments as? [String: Any] else {
      throw RunnerTunnelError.invalidEndpoint
    }
    return arguments
  }

  private func stateName(_ state: NEVPNStatus) -> String {
    switch state {
    case .invalid: "invalid"
    case .disconnected: "disconnected"
    case .connecting: "connecting"
    case .connected: "connected"
    case .reasserting: "reasserting"
    case .disconnecting: "disconnecting"
    @unknown default: "unknown"
    }
  }

  nonisolated static let noSelectionMessage = "Select a server first. This routing link turns its profile on for the selected server’s subscription."

  nonisolated private static func flutterError(_ code: String) -> FlutterError {
    FlutterError(code: code, message: "Elarni operation failed.", details: nil)
  }
}

/// A save request with a kind or bytes the app never sends, or a chosen place that took no file.
enum FileSaveFailure: Error {
  case invalidRequest
  case saveFailed
}

enum RunnerTunnelError: Error {
  case onDemandSuspensionFailed
  case disconnectTimedOut
  case connectionIntentRequired
  /// The tunnel is stopping; a change of its settings waits until it settles.
  case busy
  /// The tunnel is starting, which may never succeed; a change of its settings waits until it connects,
  /// or is made after a disconnect.
  case settingsBusyConnecting
  case listenerUnavailable(Int)
  case invalidRouteEnforcement
  case evidenceFailure
  case invalidEndpoint
  case invalidSettings
  /// The per-app rules whose server no longer exists, in the order of the app list.
  case perAppTargetMissing([String])
  /// The per-app rules whose server dials through another server, which a target's lone outbound cannot,
  /// in the order of the app list.
  case perAppTargetChained([String])
  /// The per-app rules whose local proxy uses one of Elarni's own listener ports, in the order of the app list.
  case perAppProxyOwnPort([String])
  case invalidState
  case bridgeLost
  /// Automatic non-live provider restart refused under failure protection (`retainsProtection`).
  case protectedRestartForbidden
  case notPrepared
  case nodeSwitchFailedRestored
  case nodeSwitchRestoreFailed
  case pingFailure
  case unsupportedPingMethod
  case disconnectToTest
  case icmpFailedRestored
  case icmpRestoreFailed
}
