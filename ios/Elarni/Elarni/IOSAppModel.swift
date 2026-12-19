import CryptoKit
import Foundation
import Network
import NetworkExtension
import Observation
import Security
import UIKit
import UserNotifications

enum AutomaticPublication {
  @TaskLocal static var active = false
}

@MainActor @Observable
final class IOSAppModel {
  /// The app's model; Shortcuts and Control Center reach it too. Unit tests swap in their own.
  static var shared = IOSAppModel()
  let vpn = IOSVPNController()
  private(set) var subscriptions: [ServerSubscription] = []
  private(set) var routingProfiles: [RoutingProfile] = []
  private(set) var assignments: [String: String] = [:]
  private(set) var selectedID: String?
  private(set) var preferences = IOSPreferences()
  private(set) var settings = IOSTunnelSettings()
  private(set) var probes: [String: ProbeResult] = [:]
  private(set) var exits: [String: ExitResult] = [:]
  private(set) var exitFailures = Set<String>()
  /// Changes with every catalog reload, so that views can keep what they derive from it.
  private(set) var catalogRevision = 0
  @ObservationIgnored private var nodesCache: (revision: Int, nodes: [ServerNode]) = (-1, [])
  private(set) var busyCount = 0
  private(set) var loaded = false
  private(set) var storageFailure: StorageFailure?
  var storageResettable: Bool { !loaded && storageFailure?.resettable == true }
  private(set) var lastCheck: Date?
  private(set) var recoveryStatus = String(localized: "Off")
  private(set) var whitelistMode = false
  private(set) var testingIDs = Set<String>()
  private(set) var probeQuarantined = false
  private(set) var networkInfo: [String: String] = [:]
  /// Home's speed line, from the provider's tunnel byte counters while the app is open and connected.
  private(set) var traffic = TrafficRate()
  var errorMessage: String?
  private(set) var recentIssues: [RecentIssue] = []
  var errorPresenters: [UUID] = []
  var notice: String?
  var approval: SubscriptionSafetyWarning?
  @ObservationIgnored private var approvalFormats: [String: String] = [:]
  var incomingText: String?
  var linkConnectRequested = false
  var linkStopRequested = false
  var selectedTab = 0
  /// The routing profile the Routing tab shows instead of the one the selected subscription runs, while the app runs.
  var routingViewedID: String?
  /// Set while a setting saves itself and for a moment after; the page title shows it.
  var saveStatus: SaveStatus?
  /// Protected repair publication state when a connected update keeps the previous live tunnel config.
  private(set) var policyRepairStatus = PolicyRepairStatus()
  var usingPreviousConfig: Bool { policyRepairStatus.usingPreviousConfig }
  var runningSnapshotDiverged: Bool { policyRepairStatus.runningSnapshotDiverged }
  private(set) var livePolicySnapshot: PolicyLiveSnapshot?
  private(set) var livePolicyError: String?
  /// Atomic catalog policy snapshot state kept in lockstep by `reload()`.
  private(set) var policyGroupsList: [PolicyGroup] = []
  private(set) var policyCatalogRevision: UInt64 = 0
  private(set) var policyRepairSummary = RoutingStore.PolicyRepairSummary(
    pendingIdentityChanges: 0, pendingIdentityChangeDetails: [], unavailableRules: 0, blockedGroups: 0, emptyGroups: 0
  )
  var isPolicyGroupsEnabled: Bool { store?.trustedPolicyGroupsEnabled ?? policyGroupsEnabled }
  private(set) var deviceIDVersions: [String: Int] = [:]
  @ObservationIgnored var accountPageLoader: ((SubscriptionStore, String) async throws -> SubscriptionAccountPage?)?
  @ObservationIgnored private(set) var store: SubscriptionStore?
  @ObservationIgnored private var startup: Task<Void, Never>?
  @ObservationIgnored private let storageDirectory: URL?
  @ObservationIgnored private(set) var directory: URL?
  @ObservationIgnored private var pathMonitorStarted = false
  @ObservationIgnored private var commands: TunnelCommandCoordinator
  @ObservationIgnored private let defaults: UserDefaults
  @ObservationIgnored private var maintenance: Task<Void, Never>?
  @ObservationIgnored private var trafficTask: Task<Void, Never>?
  @ObservationIgnored private var probeTask: Task<Void, Never>?
  @ObservationIgnored let probeStarts = ProbeStartSpacing()
  @ObservationIgnored var probeNow: () -> Double = { ProcessInfo.processInfo.systemUptime }
  @ObservationIgnored var probeSleep: (Double) async throws -> Void = { try await Task.sleep(for: .seconds($0)) }
  @ObservationIgnored var probeReplyOverride: (([String: Any]) async throws -> [String: Any])?
  @ObservationIgnored var foreground = false
  @ObservationIgnored var recovery = AutomationPolicy()
  // Live restarts of a core that stopped by itself while recovery is off: at most twice in ten minutes.
  @ObservationIgnored var coreRestarts = CoreRestartBudget()
  @ObservationIgnored var coreRestartNow: () -> Double = { ProcessInfo.processInfo.systemUptime }
  // Full provider restarts after a lost packet bridge: at most twice in ten minutes, recovery on or off.
  @ObservationIgnored var bridgeRestarts = CoreRestartBudget()
  @ObservationIgnored var bridgeRestartNow: () -> Double = { Date().timeIntervalSince1970 }
  /// True when an automatic bridge restart stopped the provider and failed to bring it back.
  var bridgeRestartFailed: Bool {
    get { vpn.bridgeRestartFailed }
    set { vpn.bridgeRestartFailed = newValue }
  }
  /// Digests of candidate plans rolled back during this connection, so a late provider reply
  /// from a failed candidate cannot clear or trigger stall state on the restored server.
  @ObservationIgnored var rolledBackPlanDigests: Set<String> = []
  /// Bounded 256-entry FIFO map tracking optional catalog `expectedRevision` bound to each replayed
  /// `requestId` in lockstep with `PolicySelectionReplayCache.maxEntries`.
  private struct BoundedReplayCatalogRevisions {
    static let maxEntries = PolicySelectionReplayCache.maxEntries
    private var values: [String: UInt64] = [:]
    private var order: [String] = []

    var count: Int { values.count }
    subscript(_ requestID: String) -> UInt64? { values[requestID] }

    mutating func record(requestID: String, revision: UInt64) {
      if values[requestID] == nil {
        if order.count >= Self.maxEntries {
          let evicted = order.removeFirst()
          values.removeValue(forKey: evicted)
        }
        order.append(requestID)
      }
      values[requestID] = revision
    }

    mutating func remove(_ requestID: String) {
      values.removeValue(forKey: requestID)
      order.removeAll { $0 == requestID }
    }

    mutating func removeAll() {
      values.removeAll()
      order.removeAll()
    }
  }

  /// Cached secret-free explain server metadata keyed by catalog/coordinated/group-import revisions
  /// so SwiftUI renders and repeated explain calls avoid quadratic `store.snapshot()` and Keychain reads.
  private struct CachedExplainCatalog {
    let catalogRevision: Int
    let coordinatedRevision: UInt64
    let groupImportVersion: Int
    let serversPayload: [[String: Any]]
  }

  /// Session-scoped bounded logical-input replay cache for live `selectPolicyMember`.
  @ObservationIgnored var policyReplay = PolicySelectionReplayCache()
  /// Bounded FIFO catalog revisions bound to replayed `requestId`s (max 256, matching `policyReplay`).
  @ObservationIgnored private var policyReplayCatalogRevisions = BoundedReplayCatalogRevisions()
  /// Exposed for regression tests verifying the 256-entry FIFO eviction cap.
  var policyReplayCatalogRevisionCount: Int { policyReplayCatalogRevisions.count }
  /// Returns the recorded catalog revision for a replayed `requestId`, if still retained.
  func policyReplayCatalogRevision(for requestID: String) -> UInt64? { policyReplayCatalogRevisions[requestID] }
  /// Monotonic session/state epoch fencing async live policy polls, checks, and foreground reconciliations.
  @ObservationIgnored private(set) var livePolicySessionEpoch: UInt64 = 0
  /// Highest `policy.revision` activated on a tunnel in this session so post-rollback switches never reuse a revision.
  @ObservationIgnored private var highestActivatedPolicyRevision: UInt64 = 0
  /// Highest `store.routing.persistedRoutingRevision` acknowledged by the running tunnel (including live manual
  /// `selectPolicyMember` commits), distinguishing unsynchronized routing/policy edits from unrelated catalog
  /// metadata mutations (such as Favorites or display renames) and acknowledged live member switches.
  @ObservationIgnored private var acknowledgedLiveRoutingRevision: UInt64?
  /// Memoized explain server metadata for the current catalog revision.
  @ObservationIgnored private var cachedExplainCatalog: CachedExplainCatalog?
  /// Number of times `cachedExplainCatalog` was rebuilt from the store (for performance regression tests).
  @ObservationIgnored private(set) var explainCatalogBuildCount = 0
  /// Bounded immutable revision history for dispatch-time `readConnections` slot label resolution.
  @ObservationIgnored var policyRevisionHistory = PolicyRevisionHistory()
  /// Serialized v2 plan currently active on the provider (for topology matching across live `selectPolicyMember`).
  @ObservationIgnored var runningPolicyPlanData: Data?
  /// Test hook to inject a catalog persistence failure after a live `selectPolicyMember` switch.
  @ObservationIgnored var liveSelectPersistenceFailure: (() throws -> Void)?
  /// Optional override for `directSources` domain invocation in unit tests.
  @ObservationIgnored var directSourcesDomainOverride: (([String: Any]) async throws -> DirectSourcesData)?
  /// Recovery's servers or targets changed since the tunnel's plan was built (see `applyRecoveryPlan`).
  /// The tunnel's plan may name other servers for its core to move to than recovery allows now: looked at
  /// by the next tick, and at the first one, since a tunnel may have kept an older plan (applyRecoveryPlan).
  @ObservationIgnored private var recoveryPlanStale = true
  /// When a tunnel that did not take its new plan is offered it again.
  @ObservationIgnored var recoveryPlanRetryAt = 0.0
  /// Counts the changes `recoveryPlanStale` stands for: one made while the tunnel takes a plan leaves it stale.
  @ObservationIgnored private var recoveryPlanChange = 0
  /// The user changed recovery since the tunnel's plan was built: the next plan takes the servers in the order
  /// given, and does not keep the saved plan's (see `coreFailover`).
  @ObservationIgnored private var recoveryEdited = false
  @ObservationIgnored private var applyingRecoveryPlan = false
  /// A move of the extension's core that was not followed, and until when it is not tried again (see `followCore`).
  @ObservationIgnored var coreHold: (move: String, until: Double)?
  @ObservationIgnored private let pathMonitors = [
    NWPathMonitor(requiredInterfaceType: .wifi),
    NWPathMonitor(requiredInterfaceType: .cellular),
    NWPathMonitor(requiredInterfaceType: .wiredEthernet),
  ]
  @ObservationIgnored private var physicalPaths: [Int: PhysicalPathSnapshot] = [:]
  @ObservationIgnored private var reminderSnapshot: String?
  @ObservationIgnored private var reminderFailureSignature: String?
  @ObservationIgnored private var reminderRetryAfter: Date?
  @ObservationIgnored private var reminderBackoff: TimeInterval = 0
  @ObservationIgnored private var isolation: String?
  @ObservationIgnored private var tunnelChanges: [UUID: Task<Void, Error>] = [:]
  @ObservationIgnored private var backgroundTime = UIBackgroundTaskIdentifier.invalid
  @ObservationIgnored private var sawConnected = false

  struct PhysicalInterface: Equatable {
    let index: Int
    let type: NWInterface.InterfaceType
    let name: String
  }

  struct PhysicalPathSnapshot: Equatable {
    let available: Bool
    let supportsIPv4: Bool
    let supportsIPv6: Bool
    let isConstrained: Bool
    let isExpensive: Bool
    let interfaces: [PhysicalInterface]
    let gateways: [String]

    static func isPhysical(_ type: NWInterface.InterfaceType) -> Bool {
      switch type {
      case .wifi, .cellular, .wiredEthernet: true
      case .other, .loopback: false
      @unknown default: false
      }
    }

    static func isAvailable(status: Network.NWPath.Status, vpnInactive: Bool) -> Bool {
      status == .satisfied || vpnInactive
    }

    init(path: Network.NWPath) {
      let vpnInactive: Bool
      if #available(iOS 17.0, *) {
        vpnInactive = path.unsatisfiedReason == .vpnInactive
      } else {
        vpnInactive = false
      }
      self.available = Self.isAvailable(status: path.status, vpnInactive: vpnInactive)
      self.supportsIPv4 = path.supportsIPv4
      self.supportsIPv6 = path.supportsIPv6
      self.isConstrained = path.isConstrained
      self.isExpensive = path.isExpensive
      self.interfaces = path.availableInterfaces.map { PhysicalInterface(index: $0.index, type: $0.type, name: $0.name) }
      self.gateways = path.gateways.map { "\($0)" }
    }

    init(available: Bool, supportsIPv4: Bool = true, supportsIPv6: Bool = false,
         isConstrained: Bool = false, isExpensive: Bool = false,
         interfaces: [PhysicalInterface], gateways: [String] = []) {
      self.available = available
      self.supportsIPv4 = supportsIPv4
      self.supportsIPv6 = supportsIPv6
      self.isConstrained = isConstrained
      self.isExpensive = isExpensive
      self.interfaces = interfaces
      self.gateways = gateways
    }

    var signature: String {
      let physical = interfaces.filter { Self.isPhysical($0.type) }
        .map { "\($0.index):\($0.type)" }.sorted().joined(separator: ",")
      let sortedGateways = gateways.sorted().joined(separator: ",")
      return "\(available):\(supportsIPv4):\(supportsIPv6):\(physical):\(sortedGateways)"
    }
  }

  static func combinedPhysicalPath(_ snapshots: [Int: PhysicalPathSnapshot], monitorCount: Int) -> (signature: String, available: Bool)? {
    guard snapshots.count == monitorCount else { return nil }
    let available = snapshots.sorted { $0.key < $1.key }.filter { $0.value.available }
    let signature = available.map { "\($0.key):\($0.value.signature)" }.joined(separator: "|")
    return (signature, !available.isEmpty)
  }

  @discardableResult
  func applyPhysicalPath(_ snapshot: PhysicalPathSnapshot, monitorIndex: Int, now: Double = ProcessInfo.processInfo.systemUptime) -> Bool {
    physicalPaths[monitorIndex] = snapshot
    let active = physicalPaths.sorted { $0.key < $1.key }.map(\.value).filter(\.available)
    let allInterfaces = active.flatMap(\.interfaces).filter { PhysicalPathSnapshot.isPhysical($0.type) }
    let allGateways = Array(Set(active.flatMap(\.gateways))).sorted()
    networkInfo = [
      "Status": !active.isEmpty ? String(localized: "Available") : String(localized: "Unavailable"),
      "Interfaces": allInterfaces.map { "\(Self.interfaceTypeName($0.type)) (\($0.name))" }.joined(separator: ", "),
      "Gateways": allGateways.isEmpty ? String(localized: "None") : allGateways.joined(separator: ", "),
      "IPv4": active.contains(where: \.supportsIPv4) ? String(localized: "Supported") : String(localized: "Unavailable"),
      "IPv6": active.contains(where: \.supportsIPv6) ? String(localized: "Supported") : String(localized: "Unavailable"),
      "Constrained": (!active.isEmpty && active.allSatisfy(\.isConstrained)) ? String(localized: "Yes") : String(localized: "No"),
      "Expensive": (!active.isEmpty && active.allSatisfy(\.isExpensive)) ? String(localized: "Yes") : String(localized: "No"),
    ]
    guard let combined = Self.combinedPhysicalPath(physicalPaths, monitorCount: pathMonitors.count) else { return false }
    guard recovery.pathChanged(combined.signature, available: combined.available, now: now) else { return false }
    commands.invalidateAutomatic()
    return true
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

  static func interfaceTypeName(_ type: NWInterface.InterfaceType) -> String {
    switch type {
    case .wifi: String(localized: "Wi-Fi")
    case .cellular: String(localized: "Cellular")
    case .wiredEthernet: String(localized: "Wired")
    case .loopback: String(localized: "Loopback")
    case .other: String(localized: "Other")
    @unknown default: String(localized: "Other")
    }
  }

  static func gatewaysText(_ gateways: [Network.NWEndpoint]) -> String {
    gateways.isEmpty ? String(localized: "None") : gateways.map { "\($0)" }.joined(separator: ", ")
  }

  var busy: Bool { busyCount > 0 }
  var nodes: [ServerNode] {
    if nodesCache.revision != catalogRevision { nodesCache = (catalogRevision, subscriptions.flatMap(\.nodes)) }
    return nodesCache.nodes
  }
  var runningNode: ServerNode? {
    guard vpn.providerReady, let status = vpn.provider["failover"] as? [String: Any],
          status["reserveGroup"] as? Bool == true, let active = status["active"] as? String,
          let id = try? store?.nodeID(secretRef: active) else { return selected }
    return nodes.first { $0.id == id } ?? selected
  }

  var selected: ServerNode? { nodes.first { $0.id == selectedID } }
  var selectedSubscription: ServerSubscription? { subscriptions.first { $0.id == selected?.subscriptionID } }

  @ObservationIgnored private let policyGroupsEnabled: Bool
  @ObservationIgnored private let releaseCheckpoint: ApplePolicyReleaseCheckpoint?
  /// Negotiated automatic Clash group import version reported by the active iOS PacketTunnel extension
  /// (`0` until verified >= 1 from a live extension `policyCapabilities` reply; never hardcoded to 1).
  @ObservationIgnored private(set) var negotiatedExtensionGroupImportVersion: Int = 0

  /// `watchesNetworkPath: false` leaves the system path monitors off, so a test feeds `applyPhysicalPath` alone.
  init(storageDirectory: URL? = nil, userDefaults: UserDefaults? = nil, watchesNetworkPath: Bool = true,
       policyGroupsEnabled: Bool = ApplePolicyCapabilities.releasePolicyGroupsEnabled,
       releaseCheckpoint: ApplePolicyReleaseCheckpoint? = nil) {
    self.storageDirectory = storageDirectory
    self.releaseCheckpoint = releaseCheckpoint
    self.policyGroupsEnabled = releaseCheckpoint?.policyGroupsEnabled ?? policyGroupsEnabled
    pathMonitorStarted = !watchesNetworkPath
#if DEBUG
    let args = ProcessInfo.processInfo.arguments
    if let index = args.firstIndex(of: "--ui-testing"), args.indices.contains(index + 1), UUID(uuidString: args[index + 1]) != nil {
      isolation = args[index + 1]
    }
#endif
    let defaults = userDefaults ?? isolation.flatMap { UserDefaults(suiteName: "elarni.ios.tests.\($0)") } ?? .standard
    self.defaults = defaults
    commands = TunnelCommandCoordinator(defaults: defaults)
    bridgeRestarts = CoreRestartBudget(defaults: defaults, now: Date().timeIntervalSince1970)
    vpn.untrustedWiFiArmed = { [weak self] in self?.untrustedWiFiArmed ?? false }
    vpn.onStatusChange = { [weak self] in self?.handleVPNStatusChangeForLogs() }
    vpn.onGroupMove = { [weak self] previous, active in
      guard let self, let store = self.store else { return }
      for ref in [previous, active] {
        guard let id = try? store.nodeID(secretRef: ref) else { continue }
        self.probes[id] = nil
        self.exits[id] = nil
        self.exitFailures.remove(id)
      }
    }
    vpn.onProviderRefreshed = { [weak self] in self?.reconcilePolicyDivergence() }
    vpn.onPersistedPlan = { [weak self] plan in
      guard let self else { return }
      self.rolledBackPlanDigests.remove(Self.planDigest(plan))
      if let rev = Self.policyRevision(in: plan) {
        self.runningPolicyPlanData = plan
        self.highestActivatedPolicyRevision = max(self.highestActivatedPolicyRevision, rev)
        self.acknowledgedLiveRoutingRevision = min(rev, self.store?.routing.persistedRoutingRevision ?? rev)
      } else {
        self.runningPolicyPlanData = nil
        self.acknowledgedLiveRoutingRevision = nil
      }
      if self.store?.publicationInProgress != true {
        self.reconcilePolicyDivergence()
      }
    }
  }

  static func defaultSecretAccess() -> SubscriptionSecretAccess {
    var access = SubscriptionSecretAccess()
#if targetEnvironment(simulator)
    // Simulator has no provisioned shared Keychain. Use its app-only Keychain;
    // device and extension builds always require the actual signed access group.
    func localQuery(_ value: CFDictionary) -> CFDictionary {
      let result = (value as NSDictionary).mutableCopy() as! NSMutableDictionary
      result.removeObject(forKey: kSecAttrAccessGroup)
      return result as CFDictionary
    }
    access.accessGroup = { "simulator.com.elarni.ios.shared" }
    access.add = { SecItemAdd(localQuery($0), $1) }
    access.copy = { SecItemCopyMatching(localQuery($0), $1) }
    access.update = { SecItemUpdate(localQuery($0), $1) }
    access.delete = { SecItemDelete(localQuery($0)) }
#endif
    return access
  }

  func start() async {
    guard !loaded else { return }
    if let startup { await startup.value; return }
    let task = Task { @MainActor in await self.initialize() }
    startup = task
    await task.value
    startup = nil
  }

  private func storageRoot() throws -> URL {
    if let storageDirectory { return storageDirectory }
#if targetEnvironment(simulator)
    return try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
      .appendingPathComponent(isolation.map { "UITests-\($0)" } ?? "Elarni", isDirectory: true)
#else
    guard let shared = IOSPlatform.containerURL else { throw IOSPlatformError.signingRequired }
    return shared
#endif
  }

  private func loadValidatedSettings() throws -> IOSTunnelSettings? {
    var saved = try read(IOSTunnelSettings.self, name: "ios-settings.json")
    saved?.normalizeLegacyPersistedRoutes()
    var candidate = saved ?? IOSTunnelSettings.resolvedDefaults()
    if saved != nil { candidate.canonicalizeLegacyFragmentRanges() }
    // A saved list without an effective route or with legacy mapped IPv6 routes still opens;
    // Save and connect refuse it until corrected.
    do { try candidate.validate(requireEffectiveRoutes: false, allowLegacyRoutes: saved != nil) }
    catch {
      if saved != nil, error is IOSAppError || error is TunnelPlanError || error is DecodingError {
        throw StorageFailure(code: StorageFailure.corrupt)
      }
      throw error
    }
    return saved == nil ? nil : candidate
  }

  private func initialize() async {
    var storageOpened = false
    do {
      let root = try storageRoot()
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      directory = root
      for name in ["Logs", "Diagnostics"] {
        let subdir = root.appendingPathComponent(name, isDirectory: true)
        try? FileManager.default.createDirectory(at: subdir, withIntermediateDirectories: true)
        Self.excludeFromBackup(subdir)
      }
      preferences = try read(IOSPreferences.self, name: "ios-preferences.json") ?? IOSPreferences()
      preferences.probeMode = IOSTunnelSettings.migrateProbeMode(preferences.probeMode)
      let savedEpisode = try read(AutomationPolicy.Episode.self, name: "ios-recovery.json")
        .flatMap { $0.schemaVersion == 1 && (0...6).contains($0.attempts) ? $0 : nil }
      recovery = AutomationPolicy(savedEpisode: savedEpisode)
      let savedSettings = try loadValidatedSettings()
      settings = savedSettings ?? IOSTunnelSettings.resolvedDefaults()
      // The old 256 TCP / 128 UDP defaults refuse new flows, DNS queries first, under daily load.
      // Raise them once; a value the user picks afterwards is kept.
      if !defaults.bool(forKey: "ElarniSessionLimitsMigrated") {
        var raised = settings
        if raised.tcpMaxConnections == 256 { raised.tcpMaxConnections = 2_048 }
        if raised.udpMaxConnections == 128 { raised.udpMaxConnections = 1_024 }
        if raised != settings { try write(raised, name: "ios-settings.json"); settings = raised }
        defaults.set(true, forKey: "ElarniSessionLimitsMigrated")
      }
      let routing = try RoutingStore(directory: root.appendingPathComponent("Routing", isDirectory: true))
      let catalog = try SubscriptionStore(
        directory: root,
        routing: routing,
        secretAccess: Self.defaultSecretAccess(),
        policyGroupsEnabled: policyGroupsEnabled,
        releaseCheckpoint: releaseCheckpoint
      )
      store = catalog
      storageOpened = true
      storageFailure = nil
      // As on macOS: other local apps must not reach a fresh install's listeners without a login (v2rayNG #5457).
      // Also recover devices restored from backup without ThisDeviceOnly Keychain items, while leaving temporary
      // Keychain lock errors untouched.
      let needsInboundCredentials: Bool
      if savedSettings == nil, settings.inboundCredentialRef == nil {
        needsInboundCredentials = true
      } else if let ref = settings.inboundCredentialRef,
                (try? catalog.inboundCredentialsMissing(ref: ref)) == true {
        needsInboundCredentials = true
      } else {
        needsInboundCredentials = false
      }
      if needsInboundCredentials {
        let token = { (0..<16).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined() }
        if let reference = try? catalog.storeInboundCredentials(username: token(), password: token()) {
          var next = settings; next.inboundCredentialRef = reference
          if savedSettings == nil { next.inboundAuthEnabled = true }
          do { try write(next, name: "ios-settings.json"); settings = next } catch { catalog.removeInboundCredentials(ref: reference) }
        }
      }
      catalog.activeSnapshotSecretRefs = { [weak self] in self?.activePlanSecretRefs() ?? [] }
      catalog.policyCapabilitiesProvider = { [weak self, weak catalog] in
        let checkpoint = catalog?.releaseCheckpoint ?? ApplePolicyCapabilities.releaseCheckpoint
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
        let helperCap = (self?.vpn.connected == true) ? (self?.negotiatedExtensionGroupImportVersion ?? 0) : 0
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
      catalog.autoUpdateInterval = { [weak self] in Double(self?.preferences.autoUpdateHours ?? 4) * 3600 }
      catalog.recovery = { [weak self] in
        (self?.preferences.automation.enabled ?? false, self?.preferences.automation.nodeIDs ?? [])
      }
      catalog.previewContext = { [weak self] in
        guard let self else { return "" }
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        return (try? encoder.encode(self.settings).base64EncodedString()) ?? "unavailable"
      }
      catalog.compilePreview = { [weak self] config, routes, preference in
        guard let self else { throw IOSAppError.busy }
        return try self.compile(config, routes: routes, preference: preference, port: self.settings.socksPort)
      }
      catalog.publishRefresh = { [weak self] candidate in
        guard let self else { throw IOSAppError.busy }
        try await self.publish(candidate)
      }
      routing.publishManaged = { [weak self] candidate in
        guard let self else { throw IOSAppError.busy }
        try await self.commitRouting { routing in try routing.publish(candidate) }
      }
      try await vpn.load()
      if catalog.runtimeReconciliationRequired {
        if vpn.active || killSwitchProtected { notice = String(localized: "A previous update was interrupted. Disconnect to finish catalog recovery.") }
        else { try await vpn.clearSavedPlan(); try catalog.finishRuntimeReconciliation() }
      }
      reload()
      reconcileRecovery()
      loaded = true
      if !pathMonitorStarted {
        pathMonitorStarted = true
        for (index, monitor) in pathMonitors.enumerated() {
          monitor.pathUpdateHandler = { [weak self] path in
            let snapshot = PhysicalPathSnapshot(path: path)
            Task { @MainActor in
              self?.applyPhysicalPath(snapshot, monitorIndex: index)
            }
          }
          monitor.start(queue: DispatchQueue(label: "elarni.ios.path.\(index)"))
        }
      }
    } catch {
      if !storageOpened {
        let failure = StorageFailure.classify(error)
        storageFailure = failure
        show(failure)
      } else { show(error) }
    }
  }

  private func currentStorageFailure() -> StorageFailure? {
    do {
      let root = try storageRoot()
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      directory = root
      _ = try read(IOSPreferences.self, name: "ios-preferences.json")
      _ = try read(AutomationPolicy.Episode.self, name: "ios-recovery.json")
      _ = try loadValidatedSettings()
      let routing = try RoutingStore(directory: root.appendingPathComponent("Routing", isDirectory: true))
      _ = try SubscriptionStore(directory: root, routing: routing, secretAccess: Self.defaultSecretAccess())
      return nil
    } catch {
      return StorageFailure.classify(error)
    }
  }

  func resetStorage() async {
    guard storageResettable else { return }
    if let failure = currentStorageFailure() {
      storageFailure = failure
      guard failure.resettable else { show(failure); return }
    } else {
      errorMessage = nil
      await start()
      return
    }
    probeTask?.cancel()
    for change in tunnelChanges.values { change.cancel() }
    var didReset = false
    let reset = await perform(intent: .disconnected) {
      guard self.storageResettable else { return }
      if let failure = self.currentStorageFailure() {
        self.storageFailure = failure
        guard failure.resettable else { throw failure }
      } else {
        self.errorMessage = nil
        await self.initialize()
        return
      }
      do {
        let root: URL
        do { root = try self.storageRoot() } catch { throw StorageFailure.classify(error) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        self.directory = root
        if self.vpn.manager == nil || self.vpn.duplicateManagers { try await self.vpn.load() }
        try await self.vpn.disconnect()
        try await self.vpn.clearSavedPlan()
        try Task.checkCancellation()
        try self.commands.requireReadableIntent()
        let storage = CatalogStorage(directory: root, routingDirectory: root.appendingPathComponent("Routing", isDirectory: true))
        let checks: [(String, () throws -> Void)] = [
          ("ios-preferences.json", { _ = try self.read(IOSPreferences.self, name: "ios-preferences.json") }),
          ("ios-recovery.json", { _ = try self.read(AutomationPolicy.Episode.self, name: "ios-recovery.json") }),
          ("ios-settings.json", { _ = try self.loadValidatedSettings() }),
        ]
        for (name, check) in checks {
          do { try check() }
          catch {
            let failure = StorageFailure.classify(error)
            guard failure.resettable else { throw failure }
            _ = try storage.setAside(root.appendingPathComponent(name))
          }
        }
        _ = try storage.reset {
          let routing = try RoutingStore(directory: storage.routingDirectory)
          _ = try SubscriptionStore(directory: storage.directory, routing: routing, secretAccess: Self.defaultSecretAccess())
        }
        if var prefs = try self.read(IOSPreferences.self, name: "ios-preferences.json"), prefs.automation != AutomationConfiguration() {
          prefs.automation = AutomationConfiguration()
          try self.write(prefs, name: "ios-preferences.json")
        }
        self.recovery.stop()
        self.recoveryStatus = String(localized: "Off")
        try self.saveEpisode()
        self.errorMessage = nil
        didReset = true
        await self.initialize()
      } catch let failure as StorageFailure {
        self.storageFailure = failure
        throw failure
      }
    }
    if reset && didReset && loaded {
      notice = String(localized: "Elarni was reset. Restore a backup or add a subscription.")
    }
  }

  func setForeground(_ active: Bool) {
    foreground = active
    maintenance?.cancel(); maintenance = nil
    trafficTask?.cancel(); trafficTask = nil; traffic.reset()
    guard active else {
      store?.cancelRefreshes(); store?.routing.cancelManagedRefreshes(); probeTask?.cancel()
      commands.invalidateAutomatic()
      if !tunnelChanges.isEmpty { holdBackgroundTime() }
      return
    }
    maintenance = Task { [weak self] in
      guard let self else { return }
      await self.start()
      while !Task.isCancelled {
        await self.tick()
        do { try await Task.sleep(for: .seconds(2)) } catch { break }
      }
    }
    // Its own loop, whatever Monitoring shows: a long tick (a refresh, a health check) must not stall the speed.
    trafficTask = Task { [weak self] in
      guard let self else { return }
      while !Task.isCancelled {
        await self.sampleTraffic()
        do { try await Task.sleep(for: .seconds(2)) } catch { break }
      }
    }
  }

  /// Down is what the tunnel hands back to iPhone, up what it takes from it, IP headers included.
  private func sampleTraffic() async {
    // Writes notify Home even when equal; a reset happens once per disconnect.
    guard loaded, vpn.connected else { if traffic != TrafficRate() { traffic.reset() }; return }
    try? await vpn.refreshProvider()
    let counters = vpn.provider["counters"] as? [String: Any]
    traffic.record(down: (counters?["bytesOut"] as? NSNumber)?.uint64Value, up: (counters?["bytesIn"] as? NSNumber)?.uint64Value,
                   at: ProcessInfo.processInfo.systemUptime)
  }

  private func tick() async {
    guard loaded else { return }
    try? await vpn.refreshProvider()
    await reconcileForegroundPolicyState(refreshProviderFirst: false)
    syncPendingLogLevelIfConnected()
    await adoptUntrustedWiFiConnection()
    noteUnexpectedDisconnect()
    guard !busy, let store else { return }
    noteTransferCheck()
    await restartLostBridgeIfNeeded()
    await restartStoppedCoreIfNeeded()
    await applyRecoveryPlan()
    await followCore()
    for id in store.dueSubscriptions() {
      guard foreground, !Task.isCancelled else { return }
      _ = await perform(automatic: true, reportError: false) {
        _ = try await store.refresh(id: id, interactive: false)
      }
    }
    for item in store.routing.dueManagedSources() {
      guard foreground, !Task.isCancelled else { return }
      _ = await perform(automatic: true, reportError: false) {
        try await AutomaticPublication.$active.withValue(true) {
          try await store.routing.refreshManaged(id: item.profileID, sourceID: item.sourceID)
        }
      }
    }
    for id in store.routing.dueGeofiles() {
      guard foreground, !Task.isCancelled else { return }
      _ = await perform(automatic: true, reportError: false) {
        _ = try await AutomaticPublication.$active.withValue(true) {
          try await store.routing.refreshGeofiles(id: id)
        }
      }
    }
    await refreshReminders()
    await recoverIfNeeded()
  }

  @discardableResult
  func perform(intent: TunnelCommandCoordinator.Intent? = nil, automatic: Bool = false,
               reportError: Bool = true, _ action: @escaping @MainActor () async throws -> Void) async -> Bool {
    busyCount += 1
    var done = false
    let change = recoveryPlanChange
    do {
      try await commands.perform(intent: intent, automatic: automatic) {
        try await action()
        self.reclaimRoutingFiles()
      }
      done = true
    } catch is CancellationError {}
    catch { if reportError { show(error) } }
    busyCount -= 1; reload(); reconcileRecovery()
    // What the command changed of recovery's servers reaches the tunnel before the command is reported done:
    // an app that then leaves the screen has no tick to do it in, and the extension works on without it.
    // A plan that was stale before the command is the tick's, as its retries are.
    if recoveryPlanChange != change, !applyingRecoveryPlan, !Task.isCancelled { await applyRecoveryPlan(automatic: automatic) }
    return done
  }

  /// Recovery's servers or targets changed, or the servers themselves: the tunnel's plan is built again
  /// (`applyRecoveryPlan`). `edited`: by the user's own change of recovery.
  private func recoveryPlanChanged(edited: Bool = false) {
    recoveryPlanStale = true
    recoveryPlanRetryAt = 0
    recoveryPlanChange &+= 1
    if edited { recoveryEdited = true }
  }

  /// Deletes route models and asset revisions that neither the catalog nor the saved plan names.
  /// A running provider may read any of them, so this waits until it has stopped.
  private func reclaimRoutingFiles() {
    guard loaded, let store, !vpn.active, !store.publicationInProgress,
          !store.publicationRecoveryRequired, !store.runtimeReconciliationRequired else { return }
    var routes = Set<String>(), assets = Set<String>()
    if let saved = vpn.savedPlan {
      // Retain every file when the saved plan cannot say which ones it needs.
      guard let plan = try? JSONDecoder().decode(TunnelPlan.self, from: saved) else { return }
      if let name = plan.routingRevision { routes.insert(name) }
      if let revision = plan.assetRevision { assets.insert(revision) }
      // The plan's backups under rules of their own are compiled from their route models at each start.
      for member in plan.failover?.members ?? [] {
        if let name = member.routingRevision { routes.insert(name) }
      }
    }
    // A failed reclaim keeps the remaining files; the next command retries.
    try? store.routing.reclaimUnusedFiles(routeNames: routes, assetRevisions: assets)
  }

  func launch(_ action: @escaping @MainActor () async throws -> Void) {
    Task { await perform(action) }
  }

  /// A save the page title reports: "Saving…", then "Saved" for a moment. `failed` runs when the save is refused.
  func launchShown(_ action: @escaping @MainActor () async throws -> Void, failed: @escaping @MainActor () -> Void = {}) {
    saveStatus = .saving
    Task {
      guard await perform(action) else { saveStatus = nil; failed(); return }
      saveStatus = .saved
      try? await Task.sleep(for: savedNoteDuration)
      if saveStatus == .saved { saveStatus = nil }
    }
  }

  /// Runs a tunnel change to its end or rollback even when backgrounding, a network change,
  /// a refresh cancel or the recovery deadline cancels the caller: stopping between
  /// disconnect and reconnect would leave the VPN off. Only an explicit Stop cancels it.
  private func changingTunnel(_ change: @escaping @MainActor () async throws -> Void) async throws {
    try Task.checkCancellation()
    let id = UUID()
    let task = Task { @MainActor in try await change() }
    tunnelChanges[id] = task
    if !foreground { holdBackgroundTime() }
    defer {
      tunnelChanges.removeValue(forKey: id)
      if tunnelChanges.isEmpty { releaseBackgroundTime() }
    }
    try await task.value
  }

  // iOS suspends the app soon after it leaves the screen; finish the change first.
  private func holdBackgroundTime() {
    guard backgroundTime == .invalid else { return }
    // The expiration handler runs on the main thread and must end the task before returning.
    backgroundTime = UIApplication.shared.beginBackgroundTask(withName: "Elarni connection change") { [weak self] in
      MainActor.assumeIsolated {
        guard let self else { return }
        self.releaseBackgroundTime()
      }
    }
  }

  private func releaseBackgroundTime() {
    guard backgroundTime != .invalid else { return }
    UIApplication.shared.endBackgroundTask(backgroundTime)
    backgroundTime = .invalid
  }

  /// On Demand connected an untrusted Wi-Fi network; that connection is the app's from now on. Under failure
  /// protection or the user's On Demand its profile then carries the unconditional Connect rule a Connect installs,
  /// instead of the Wi-Fi rule; a Stop removes it. The rule is saved before the intent: an attempt that does not
  /// save it leaves the connection to be taken over again.
  func adoptUntrustedWiFiConnection() async {
    guard vpn.connected, commands.intent != .connected, untrustedWiFiArmed, !busy else { return }
    guard settings.onDemandEnabled || settings.retainsProtection else { try? commands.persist(.connected); return }
    try? await commands.perform(automatic: true) { [self] in
      guard vpn.connected, commands.intent != .connected, untrustedWiFiArmed, let plan = vpn.savedPlan else { return }
      try await vpn.persist(plan, settings: settings, allowOnDemand: true)
      try commands.persist(.connected)
    }
  }

  /// Reports a VPN that went down without the user's Stop, while the app was open or suspended.
  /// A stop with iOS's own VPN switch (Settings, Control Center) is the user's too.
  func noteUnexpectedDisconnect() {
    if vpn.connected { sawConnected = true; return }
    guard sawConnected, !vpn.active, !busy, !bridgeRestartFailed else { return }
    sawConnected = false
    guard commands.intent == .connected, !IOSConnectionAlerts.stoppedByUser() else { return }
    notice = String(localized: "Elarni disconnected without a Stop from you. Tap Connect to reconnect.") +
      (settings.onDemandEnabled || settings.retainsProtection ? "" : String(localized: " Turn on On Demand in Settings › General so iOS reconnects it automatically."))
  }

  /// Disconnect alerts come from the VPN extension under the app's notification permission.
  private func requestAlertPermission() async {
#if targetEnvironment(simulator)
    if vpn.allowSimulatorConnect { return }
#endif
    let center = UNUserNotificationCenter.current()
    guard await center.notificationSettings().authorizationStatus == .notDetermined else { return }
    _ = try? await center.requestAuthorization(options: [.alert, .sound])
  }

  private func catalog() throws -> SubscriptionStore {
    guard let store else { throw IOSPlatformError.signingRequired }
    return store
  }

  func reload() {
    guard let store else { return }
    let snapshot = store.snapshot()
    subscriptions = (snapshot["subscriptions"] as? [[String: Any]] ?? []).map(ServerSubscription.init(raw:))
    catalogRevision &+= 1
    selectedID = snapshot["selectedNodeId"] as? String
    // At launch and after each catalog change: a new selection or a renamed server.
    ConnectionWidgetStatus.publish(serverName: selected?.name)
    let routes = store.routing.snapshot()
    routingProfiles = (routes["profiles"] as? [[String: Any]] ?? []).map(RoutingProfile.init(raw:))
    assignments = routes["assignments"] as? [String: String] ?? [:]
    policyGroupsList = store.routing.policyGroupsSnapshot()
    policyCatalogRevision = store.coordinatedRevision
    policyRepairSummary = store.routing.policyRepairSummary()
    cachedExplainCatalog = nil
    if !store.publicationInProgress {
      reconcilePolicyDivergence()
    }
  }

  // Allowed servers may come from any subscription.
  private func recoverySelectionExists(_ config: AutomationConfiguration) -> Bool {
    guard let selected, config.nodeIDs.contains(selected.id) else { return false }
    return config.nodeIDs.allSatisfy { id in nodes.contains { $0.id == id && $0.format != "telegram" } }
  }

  private func reconcileRecovery() {
    guard preferences.automation.enabled, !recoverySelectionExists(preferences.automation) else { return }
    preferences.automation.enabled = false
    // The tunnel's plan was built while recovery was on, and names servers for its core to move to.
    recoveryPlanChanged()
    recovery.stop()
    commands.invalidateAutomatic()
    recoveryStatus = String(localized: "Off — allowed servers changed")
    notice = String(localized: "Automatic recovery was turned off because an allowed server was removed. Review the servers in Settings.")
    do { try write(preferences, name: "ios-preferences.json"); try saveEpisode() }
    catch { show(error) }
  }

  func importInput(_ content: String) async throws {
    let store = try catalog()
    guard content.utf8.count <= 4 * 1024 * 1024 else { throw IOSAppError.invalidFile }
    if RoutingDomainDecoder.containsForgedPolicyGroupImportVersion(content) {
      throw SubscriptionError.incompatibleProfile(
        "This Clash profile contains invalid or unsupported options. Use the provider’s Xray JSON format for advanced groups, rules, or DNS."
      )
    }
    if RoutingDomainDecoder.isRoutingLink(content.trimmingCharacters(in: .whitespacesAndNewlines)),
       RoutingDomainDecoder.containsForbiddenRoutingPolicyKeys(content) {
      throw RoutingStoreError.invalidImport
    }
    if RoutingDomainDecoder.isRoutingInput(content) {
      let known = Set((store.routing.snapshot()["profiles"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String })
      try await editRouting { _ = try $0.importContent(content, selectedSubscriptionID: store.selectedSubscriptionID()) }
      // The Routing tab opens on the profile just imported.
      routingViewedID = (store.routing.snapshot()["profiles"] as? [[String: Any]])?
        .compactMap { $0["id"] as? String }.first { !known.contains($0) } ?? routingViewedID
      selectedTab = 3
    } else {
      try await downloadImported(try await store.registerProfiles(content))
    }
    reload()
  }

  /// New server: the core makes the one server's link from the form's [fields], or takes the advanced [text] as one
  /// server; otherwise it names the field to fix. Nothing is stored or downloaded here; `importInput` adds the text.
  func composeServer(fields: [String: Any]?, text: String?) throws -> (text: String?, field: String?) {
    var payload: [String: Any] = [:]
    if let fields { payload["fields"] = fields }
    if let text { payload["text"] = text }
    let value = try NativeAPI.invoke("composeServer", payload)
    return ((value["text"] as? String).flatMap { $0.isEmpty ? nil : $0 }, value["field"] as? String)
  }

  /// Enter subscription URL: what the user typed comes in as a subscription only, never as a server, an HTTP proxy or a
  /// routing profile. A refused link throws before anything is stored; the first download is `downloadImported`'s.
  func addSubscription(_ text: String) throws -> String {
    let id = try catalog().registerSubscription(urlText: text)
    reload()
    return id
  }

  /// The first download of what the user imported or added, which selects its first tunnel server when none is (D-6).
  func downloadImported(_ id: String) async throws {
    let store = try catalog()
    try await refresh(id, explicitImport: true)
    if store.selectedNodeID() == nil,
       let source = (store.snapshot()["subscriptions"] as? [[String: Any]])?.first(where: { $0["id"] as? String == id }),
       let first = (source["nodes"] as? [[String: Any]])?.first(where: { $0["format"] as? String != "telegram" }),
       let node = first["id"] as? String { try store.commitSelection(nodeID: node) }
    selectedTab = 0
  }

  func refresh(_ id: String, challenge: String? = nil, format: String? = nil, explicitImport: Bool = false, interactive: Bool = true) async throws {
    let store = try catalog()
    // The approval prompt answers with the challenge alone; keep the format that asked for it.
    let format = format ?? (challenge == nil ? nil : approvalFormats[id])
    let result: SubscriptionOperationResult
    do { result = try await store.refresh(id: id, interactive: interactive, challenge: challenge, format: format, explicitImport: explicitImport) }
    catch let error as SubscriptionError {
      // A failed download names its provider, so the provider's outages are not reported as app bugs.
      guard case .fetchClass(let code) = error, let source = subscriptions.first(where: { $0.id == id }) else { throw error }
      let name = source.name
      let text = switch code {
      case "provider_unreachable": String(localized: "\(name)’s server did not answer. Your network may block it, or it is down. Retry later or ask the provider for a mirror.")
      case "provider_error": String(localized: "\(name)’s server reported an error. Nothing is wrong with Elarni or this device; retry later.")
      case "rate_limited": String(localized: "\(name) is limiting requests. Elarni retries later; wait before refreshing again.")
      case "subscription_denied": String(localized: "\(name) refused the request. The subscription may have expired, run out of traffic or reached its device limit. Contact the provider.")
      case "subscription_unavailable": String(localized: "\(name) removed or changed this link. Ask the provider for a new one.")
      case "encrypted_feed": String(localized: "\(name) encrypted this subscription for another app, such as Happ, and Elarni cannot read it. Ask the provider for a link without encryption.")
      default: describe(error)
      }
      // A subscription without servers, one that never downloaded, has none to keep, as on desktop.
      throw IOSAppError.refreshFailed(source.nodes.isEmpty ? text : text + String(localized: " The last working servers were kept."))
    }
    approvalFormats[id] = result.warning == nil ? nil : format
    // Another subscription's success must not hide a pending prompt.
    if result.warning != nil || approval?.subscriptionID == id { approval = result.warning }
  }

  /// A pass over every subscription runs, from Home's button or a pull; a second one starts nothing.
  private(set) var refreshingAll = false

  /// Pull to refresh stops at a subscription that needs approval, as on Android.
  func refreshAll() async {
    guard !refreshingAll else { return }
    refreshingAll = true
    defer { refreshingAll = false }
    for source in subscriptions where !source.local {
      _ = await perform { try await self.refresh(source.id) }
      if approval != nil { return }
    }
  }

  func rename(_ group: ServerSubscription, name: String) throws { _ = try catalog().rename(id: group.id, name: name) }
  func delete(_ group: ServerSubscription, expectedRevision: UInt64? = nil, approvedImpact: Bool = false,
              preDeleteRewrites: SubscriptionStore.PolicyPreDeleteRewrites? = nil) async throws {
    let store = try catalog()
    let removesSelection = store.removesSelection(subscriptionID: group.id)
    // A provider's routing profile goes with it, also where the selected server's
    // subscription uses it; the tunnel must not keep those rules (as on macOS).
    let revision = try store.routing.runtimeRevision(subscriptionID: store.selectedSubscriptionID())
    try await changingTunnel { [self] in
      let previous = vpn.savedPlan
      let wasConnected = vpn.connected
      let waiting = onDemandWaiting
      let intent = commands.intent
      var synchronized = false, stopped = false, mutated = false
      var attemptedPlan: Data?
      do {
        _ = try await store.delete(
          id: group.id,
          expectedRevision: expectedRevision,
          approvedImpact: approvedImpact,
          preDeleteRewrites: preDeleteRewrites
        ) {
          // The store has journaled and saved the deletion by now. One that fails earlier leaves the
          // subscription, so the tunnel, its saved plan and the intent stay as they were (as on macOS).
          if removesSelection {
            stopped = true
            try await self.vpn.disconnect(); try await self.vpn.clearSavedPlan()
            try self.commands.persist(.disconnected); self.recovery.stop(); try self.saveEpisode()
            return
          }
          // Its servers leave a tunnel whose core may move to them too: deleting a keychain entry does not
          // take a server from a core that already has it.
          let named = (self.vpn.connected || self.onDemandWaiting) && self.vpn.savedPlan.flatMap {
            try? JSONDecoder().decode(TunnelPlan.self, from: $0) }?.failover != nil
          let policyChanged = preDeleteRewrites != nil || store.routing.hasV2PolicyState
          guard store.selectedNodeID() != nil,
                try store.routing.runtimeRevision(subscriptionID: store.selectedSubscriptionID()) != revision || named || policyChanged else { return }
          synchronized = true
          try await self.synchronize(onMutated: { mutated = true }, onPlanAttempted: { attemptedPlan = $0 })
        }
      } catch {
        if let attemptedPlan, wasConnected, mutated { noteRolledBackPlan(attemptedPlan, restored: previous) }
        try Task.checkCancellation()
        // The deletion rolled back its routing; the tunnel goes back with it, as after a refused publish.
        if synchronized, wasConnected, mutated, let previous {
          if !IOSVPNController.keptPreviousPlan(error) {
            try await vpn.replacePlan(previous, settings: settings, running: attemptedPlan)
            try await vpn.persist(previous, settings: settings, allowOnDemand: commands.intent == .connected)
          }
        } else if synchronized, waiting, let previous { try await vpn.persist(previous, settings: settings, allowOnDemand: commands.intent == .connected) }
        if stopped, let intent, let previous {
          // The store put the subscription back; the connection it carried comes back with it.
          do {
            try commands.persist(intent)
            if wasConnected {
              recovery.rearm(now: ProcessInfo.processInfo.systemUptime); try saveEpisode()
              try await vpn.connect(previous, settings: settings)
            } else if waiting { try await vpn.persist(previous, settings: settings, allowOnDemand: intent == .connected) }
          } catch {
            try? commands.persist(.disconnected); recovery.stop(); try? saveEpisode()
          }
        }
        reload()
        throw error
      }
      reload()
    }
  }
  func setFavorite(_ node: ServerNode) throws { _ = try catalog().setFavorite(nodeID: node.id, favorite: !node.favorite) }
  func renameNode(_ node: ServerNode, name: String) throws { _ = try catalog().renameNode(id: node.id, name: name) }
  func showNode(id: String) throws {
    _ = try catalog().showNode(id: id)
    recoveryPlanChanged()
  }
  func deviceID(subscriptionID: String) throws -> String { try catalog().deviceID(subscriptionID: subscriptionID) }
  /// The provider's account page, asked live (D-4); nil when there is none or it cannot be read now. The format links
  /// it names and a URL it hides are kept.
  func accountInfo(subscriptionID: String) async -> [String: Any]? {
    guard let store = try? catalog() else { return nil }
    let loaded: SubscriptionAccountPage? = if let loader = accountPageLoader { (try? await loader(store, subscriptionID)) ?? nil }
      else { (try? await store.accountPage(subscriptionID: subscriptionID)) ?? nil }
    guard let page = loaded else { return nil }
    if (try? store.learn(from: page)) == true { deviceIDVersions[subscriptionID, default: 0] += 1; reload() }
    return page.info
  }
  func resetDeviceID(subscriptionID: String) throws { _ = try catalog().resetDeviceID(subscriptionID: subscriptionID); deviceIDVersions[subscriptionID, default: 0] += 1 }
  func deleteNode(_ node: ServerNode, expectedRevision: UInt64? = nil, approvedImpact: Bool = false) async throws {
    try await deleteNodes([node], expectedRevision: expectedRevision, approvedImpact: approvedImpact)
  }
  /// Hides provider servers and deletes local ones, all or none.
  func deleteNodes(_ values: [ServerNode], expectedRevision: UInt64? = nil, approvedImpact: Bool = false) async throws {
    let ids = values.map(\.id)
    let store = try catalog()
    if let plan = vpn.savedPlan.flatMap({ try? JSONDecoder().decode(TunnelPlan.self, from: $0) }),
       let group = plan.failover, group.reserve != nil,
       try values.filter({ $0.format != "telegram" }).contains(where: {
         let ref = try store.outboundRef(nodeID: $0.id)
         return plan.secretRef == ref || group.servers.contains(ref)
       }) {
      // The hide and the plan must commit together, even if the app leaves the foreground before another tick.
      try await changingTunnel { [self] in
        let saved = vpn.savedPlan
        var attempted: Data?
        var mutated = false
        do {
          _ = try await store.deleteNodes(ids: ids, expectedRevision: expectedRevision, approvedImpact: approvedImpact) {
            if vpn.connected {
              try await synchronize(automatic: false, onMutated: { mutated = true }, onPlanAttempted: { attempted = $0 })
            } else {
              try await updateRecoveryPlan(automatic: false)
            }
          }
        } catch {
          if mutated, let saved, let attempted, !IOSVPNController.keptPreviousPlan(error) {
            try Task.checkCancellation()
            noteRolledBackPlan(attempted, restored: saved)
            try await vpn.replacePlan(saved, settings: settings, running: attempted)
            try await vpn.persist(saved, settings: settings, allowOnDemand: commands.intent == .connected)
          }
          throw error
        }
      }
    } else {
      _ = try store.deleteNodes(ids: ids, expectedRevision: expectedRevision, approvedImpact: approvedImpact)
    }
    // One of them may be a server the tunnel's core moves to by itself (applyRecoveryPlan).
    recoveryPlanChanged()
    // Recovery requires every listed server, so it keeps the rest; one left is fixed recovery.
    guard preferences.automation.nodeIDs.contains(where: ids.contains) else { return }
    var next = preferences
    next.automation.nodeIDs.removeAll { ids.contains($0) }
    if next.automation.nodeIDs.count < 2 { next.automation.policy = .fixed }
    reload()
    try savePreferences(next)
  }
  func setIP(_ node: ServerNode, value: String) async throws {
    _ = try await catalog().setNodeIPPreference(nodeID: node.id, preference: value == "inherit" ? nil : value)
  }
  func selectGroup(_ node: ServerNode, group: String, value: String) async throws {
    _ = try await catalog().selectProfileGroup(nodeID: node.id, group: group, choice: value)
  }
  /// A server's stored Xray JSON, refused where sharing it would be.
  func nodeConfig(_ node: ServerNode) throws -> String {
    let config = try catalog().nodeConfig(nodeID: node.id)
    return String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]), as: UTF8.self)
  }
  /// A hand edit, published like a group choice; the provider's next refresh replaces it.
  func replaceNodeConfig(_ node: ServerNode, text: String) async throws {
    do { _ = try await catalog().replaceNodeConfig(nodeID: node.id, content: text) }
    // Text the importer refuses is not one Xray server either; macOS reports both as unsupported_profile.
    catch SubscriptionError.incompatibleProfile { throw NodeConfigRefusal.unsupportedProfile }
  }
  func updateFetch(_ id: String, options: [String: Any]) throws { _ = try catalog().updateFetchOptions(id: id, options: options) }
  func share(id: String, subscription: Bool) throws -> String { try catalog().sharingText(id: id, subscription: subscription) }
  func shareLinks(_ group: ServerSubscription, nodeIDs: [String]) throws -> String { try catalog().shareLinks(subscriptionID: group.id, nodeIDs: nodeIDs) }
  func linkableNodeIDs(_ group: ServerSubscription) -> Set<String> { (try? catalog().linkableNodeIDs(subscriptionID: group.id)) ?? [] }
  func providerURL(_ group: ServerSubscription, action: String) throws -> URL { try catalog().providerURL(subscriptionID: group.id, action: action) }
  func telegramURL(_ node: ServerNode) throws -> URL { try catalog().telegramURL(nodeID: node.id) }

  func select(_ node: ServerNode, manual: Bool = true) async throws {
    let store = try catalog()
    guard node.format != "telegram" else { throw IOSAppError.invalidSettings }
    // On Demand starts the saved plan while it waits, so the new choice must be saved too.
    let waiting = onDemandWaiting
    if vpn.connected || waiting {
      try await changingTunnel { [self] in
        let previous = vpn.savedPlan
        let previousRevisionHistory = policyRevisionHistory
        try store.beginSelectionPublication(minimumTargetRevision: nextMinimumPolicyRevision)
        var mutated = false
        var attemptedPlan: Data?
        do {
          try store.applyPreparedSelectionPublication(nodeID: node.id)
          // For recovery as this choice leaves it, so that the tunnel is not switched a second time for it.
          let plan = try await makePlan(nodeID: node.id,
                                        automation: manual ? preferences.automation.afterManualChoice(nodeID: node.id, subscriptionID: node.subscriptionID) : nil,
                                        edited: manual)
          attemptedPlan = plan
          bumpLivePolicySessionEpoch()
          if !waiting { try await vpn.replacePlan(plan, settings: settings, onMutated: { mutated = true }) }
          else { mutated = true }
          try await vpn.persist(plan, settings: settings, allowOnDemand: commands.intent == .connected)
          try store.finishSelectionPublication(nodeID: node.id)
          if let rev = Self.policyRevision(in: plan) { highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev) }
          acknowledgedLiveRoutingRevision = store.routing.persistedRoutingRevision
          reconcilePolicyDivergence()
          bumpLivePolicySessionEpoch()
          if !waiting && vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
        } catch {
          if !mutated || IOSVPNController.keptPreviousPlan(error) || (waiting && vpn.savedPlan == previous) {
            policyRevisionHistory = previousRevisionHistory
          } else if let rev = Self.policyRevision(in: attemptedPlan) {
            highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev)
          }
          try store.rollbackPublication(recoveringAfterInterruption: true)
          bumpLivePolicySessionEpoch()
          if !waiting, mutated, let attemptedPlan { noteRolledBackPlan(attemptedPlan, restored: previous) }
          try Task.checkCancellation()
          // A refused switch left the previous plan running and saved; switching back would restart it.
          if (!waiting && !mutated) || (waiting && vpn.savedPlan == previous) || IOSVPNController.keptPreviousPlan(error) {
            try store.finishRuntimeReconciliation()
          } else if let previous {
            do {
              if !waiting { try await vpn.replacePlan(previous, settings: settings, running: attemptedPlan) }
              try await vpn.persist(previous, settings: settings, allowOnDemand: commands.intent == .connected)
              try store.finishRuntimeReconciliation()
            } catch { throw IOSAppError.switchRestoreFailed }
          }
          if !waiting && vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
          reconcilePolicyDivergence()
          throw error
        }
      }
    } else {
      guard !vpn.active else { throw IOSAppError.busy }
      try store.commitSelection(nodeID: node.id)
      bumpLivePolicySessionEpoch()
    }
    reload()
    if manual {
      recovery.invalidate(configuration: true)
      if preferences.automation.enabled {
        var next = preferences
        next.automation = preferences.automation.afterManualChoice(nodeID: node.id, subscriptionID: node.subscriptionID)
        try savePreferences(next)
      }
    }
  }

  func connect() async {
    probeTask?.cancel()
    let connected = await perform(intent: .connected) {
      if self.vpn.active { try? await self.vpn.refreshProvider() }
      let recoveringFailed = self.vpn.status == .reasserting && self.vpn.failed
      guard !self.vpn.active || recoveringFailed else { throw IOSAppError.busy }
      IOSConnectionAlerts.clear()
      self.bridgeRestartFailed = false
      try await self.changingTunnel { [self] in
        let store = try catalog()
        guard var id = store.selectedNodeID() else { throw IOSAppError.noSelection }
        let original = id
        recovery.rearm(now: ProcessInfo.processInfo.systemUptime)
        healthPassedNode = nil
        healthFailureUnverified = []
        try saveEpisode()
        if preferences.automation.enabled, preferences.automation.policy == .lowestLatency, !vpn.active {
          id = try await chooseBeforeConnecting(current: id)
          try Task.checkCancellation()
        }
        // The plan holds no rules of a routing list that was never downloaded. The store bounds this download,
        // whose failure fails no connection; Stop cancels it.
        await store.routing.downloadMissingManaged(subscriptionID: try? store.subscriptionID(nodeID: id))
        try Task.checkCancellation()
        let previousRevisionHistory = policyRevisionHistory
        let ownsSelectionJournal = id != original
        if ownsSelectionJournal {
          try store.beginSelectionPublication(minimumTargetRevision: nextMinimumPolicyRevision)
        }
        var attemptedPlan: Data?
        var startedTunnel = false
        do {
          if ownsSelectionJournal {
            try store.applyPreparedSelectionPublication(nodeID: id)
          }
          let plan = try await makePlan(nodeID: id)
          attemptedPlan = plan
          if recoveringFailed {
            // A core that stopped by itself leaves the provider reasserting behind its routes;
            // live-switch when possible (unless bridgeLost/quarantined/resourceRecoveryRequired),
            // otherwise disconnect and start the provider fresh.
            let canLiveRestart = !vpn.bridgeLost
              && vpn.provider["state"] as? String != "quarantinedFailClosed"
              && vpn.provider["resourceRecoveryRequired"] as? Bool != true
              && IOSVPNController.canSwitchLive(from: vpn.savedPlan, to: plan)
            if canLiveRestart {
              var liveRecovered = false
              do {
                try await vpn.switchPlan(plan)
                liveRecovered = vpn.providerReady
              } catch is CancellationError {
                throw CancellationError()
              } catch {
                try? await vpn.refreshProvider()
                liveRecovered = vpn.providerReady
                  && vpn.provider["configurationDigest"] as? String == Self.planDigest(plan)
              }
              try Task.checkCancellation()
              if liveRecovered {
                startedTunnel = true
                try await vpn.persist(plan, settings: settings, allowOnDemand: true)
                if ownsSelectionJournal { try store.finishSelectionPublication(nodeID: id) }
                if let rev = Self.policyRevision(in: plan) { highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev) }
                acknowledgedLiveRoutingRevision = store.routing.persistedRoutingRevision
                reload()
                bumpLivePolicySessionEpoch()
                if vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
                recoveryStatus = String(localized: "Connected, awaiting check")
                return
              }
            }
            try await vpn.disconnect()
            try Task.checkCancellation()
          }
          startedTunnel = true
          try await vpn.connect(plan, settings: settings)
          try Task.checkCancellation()
          if ownsSelectionJournal { try store.finishSelectionPublication(nodeID: id) }
          if let rev = Self.policyRevision(in: plan) { highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev) }
          acknowledgedLiveRoutingRevision = store.routing.persistedRoutingRevision
        } catch {
          if !startedTunnel {
            policyRevisionHistory = previousRevisionHistory
          } else if let rev = Self.policyRevision(in: attemptedPlan) {
            highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev)
          }
          if ownsSelectionJournal {
            try store.rollbackPublication(recoveringAfterInterruption: true)
            // Cancellation leaves the durable journal for Stop/startup to reconcile.
            try Task.checkCancellation()
            if startedTunnel {
              try await vpn.disconnect()
              try await vpn.clearSavedPlan()
            }
            try store.finishRuntimeReconciliation()
          }
          throw error
        }
        reload()
        bumpLivePolicySessionEpoch()
        if vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
        recoveryStatus = String(localized: "Connected, awaiting check")
      }
    }
    if connected { await requestAlertPermission() }
  }

  func disconnect() async {
    probeTask?.cancel(); store?.cancelRefreshes(); store?.routing.cancelManagedRefreshes()
    for change in tunnelChanges.values { change.cancel() }
    await perform(intent: .disconnected) {
      self.bridgeRestartFailed = false
      self.rolledBackPlanDigests.removeAll()
      self.clearLivePolicySessionState()
      self.recovery.stop(); self.recoveryStatus = String(localized: "Stopped")
      try self.saveEpisode()
      try await self.vpn.disconnect()
      // A switch this Stop interrupted may have posted a "connection lost" alert.
      IOSConnectionAlerts.clear()
      if let store = self.store, store.runtimeReconciliationRequired {
        try await self.vpn.clearSavedPlan(); try store.finishRuntimeReconciliation()
      }
    }
  }

  private func publish(_ candidate: RefreshCandidate) async throws {
    let automatic = !candidate.interactive || AutomaticPublication.active
    try await changingTunnel { [self] in
      let store = try catalog()
      let previous = vpn.savedPlan
      let wasConnected = vpn.connected
      let waiting = onDemandWaiting
      let selected = store.selectedNodeID().flatMap { id in nodes.first { $0.id == id } }
      let runningCatalogRevBefore = policyRepairStatus.runningCatalogRevision ?? store.coordinatedRevision
      let removed = try store.beginPublication(candidate)
      let repairsAfter = store.routing.policyRepairSummary()
      let keepProtectedForPolicyRepair =
        (policyRepairStatus.usingPreviousConfig && policyRepairStatus.divergenceReason == "policy_repair_required")
        || repairsAfter.hasRepairs
      var endedIntent = false
      var mutated = false
      var attemptedPlan: Data?
      var keptPreviousForPolicyRepair = false
      do {
        // A server the provider dropped hands over to the next one instead of disconnecting.
        let next = removed ? fallback(for: candidate, in: store) : nil
        if let next { try store.commitSelection(nodeID: next.id) }
        // Never tear down a kill-switch-protected tunnel or disarm its On Demand rules
        // during an automatic refresh when no replacement server took over.
        if automatic, removed, next == nil, killSwitchProtected {
          throw AutomationFailure.unsupportedPolicy
        }
        // Nothing took over (D-5): the connection intent ends, also while On Demand waits to reconnect, so that no
        // later selection connects by itself. A running tunnel stops in synchronize().
        if removed, next == nil, !vpn.connected, commands.intent == .connected {
          try commands.persist(.disconnected); endedIntent = true
          recovery.stop(); try saveEpisode()
        }
        if wasConnected, (!removed || next != nil), keepProtectedForPolicyRepair {
          // Protected repair publication: keep the live tunnel running safely on its previous configuration,
          // preserve previous plan secrets and routing files, and commit pending policy repairs.
          keptPreviousForPolicyRepair = true
        } else {
          do {
            try await synchronize(automatic: automatic, onMutated: { mutated = true }, onPlanAttempted: { attemptedPlan = $0 })
          } catch where wasConnected && !mutated && (store.routing.hasV2PolicyState || repairsAfter.hasRepairs) {
            keptPreviousForPolicyRepair = true
          }
        }
        try store.finishPublication(candidate)
        bumpLivePolicySessionEpoch()
        if keptPreviousForPolicyRepair {
          policyRepairStatus = PolicyRepairStatus(
            usingPreviousConfig: true,
            runningSnapshotDiverged: true,
            runningCatalogRevision: runningCatalogRevBefore,
            pendingCatalogRevision: store.coordinatedRevision,
            installedPolicyRevision: livePolicySnapshot?.revision ?? savedPlanPolicyRevision(),
            pendingIdentityChanges: repairsAfter.pendingIdentityChanges,
            unavailableRules: repairsAfter.unavailableRules,
            blockedGroups: repairsAfter.blockedGroups,
            emptyGroups: repairsAfter.emptyGroups,
            divergenceReason: "policy_repair_required"
          )
          notice = String(localized: "Some routing policy targets changed or became unavailable. The connection keeps its previous configuration until you review and repair those targets.")
        } else {
          if let rev = Self.policyRevision(in: attemptedPlan) {
            highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev)
          }
          if wasConnected && !repairsAfter.hasRepairs {
            acknowledgedLiveRoutingRevision = store.routing.persistedRoutingRevision
            policyRepairStatus = PolicyRepairStatus(
              usingPreviousConfig: false,
              runningSnapshotDiverged: false,
              runningCatalogRevision: store.coordinatedRevision,
              pendingCatalogRevision: store.coordinatedRevision,
              installedPolicyRevision: livePolicySnapshot?.revision ?? savedPlanPolicyRevision()
            )
          } else {
            policyRepairStatus.pendingCatalogRevision = store.coordinatedRevision
            policyRepairStatus.pendingIdentityChanges = repairsAfter.pendingIdentityChanges
            policyRepairStatus.unavailableRules = repairsAfter.unavailableRules
            policyRepairStatus.blockedGroups = repairsAfter.blockedGroups
            policyRepairStatus.emptyGroups = repairsAfter.emptyGroups
          }
          if let selected, let next, wasConnected {
            notice = String(localized: "\(selected.name) is gone from \(subscriptions.first { $0.id == selected.subscriptionID }?.name ?? String(localized: "its subscription")). Connected to \(next.name).")
          }
        }
        if !vpn.active && !keptPreviousForPolicyRepair { try store.reclaimRetiredSecrets() }
      } catch {
        bumpLivePolicySessionEpoch()
        try store.rollbackPublication(recoveringAfterInterruption: true)
        // The rolled-back catalog has the server again, and the intent comes back with it.
        if endedIntent { try? commands.persist(.connected) }
        if let attemptedPlan, wasConnected, mutated { noteRolledBackPlan(attemptedPlan, restored: previous) }
        try Task.checkCancellation()
        var reconciled = true
        if wasConnected, let previous {
          if !mutated {
            // Refused or failed before mutating the running tunnel or saved plan.
            reconciled = vpn.savedPlan == previous
          } else if case IOSAppError.bridgeLost = error {
            // Mid-switch bridgeLost after switchPlan was sent: keep reconciliation pending.
            reconciled = false
          } else if error as? AutomationFailure == .quarantine {
            reconciled = false
          } else if !IOSVPNController.keptPreviousPlan(error) {
            var keptBlockingKillSwitch = false
            do {
              try await vpn.replacePlan(previous, settings: settings, running: attemptedPlan, automatic: automatic, allowBridgeRestart: {
                !automatic || self.vpn.allowsAutomaticProviderRestart(settings: self.settings)
              })
            } catch IOSAppError.bridgeLost {
              // Kill switch is enabled: keep the failed tunnel blocking and restore only the saved plan.
              keptBlockingKillSwitch = true
            }
            try await vpn.persist(previous, settings: settings, allowOnDemand: commands.intent == .connected)
            if keptBlockingKillSwitch { reconciled = false }
          }
        } else if waiting {
          if let previous, !IOSVPNController.keptPreviousPlan(error) || vpn.savedPlan != previous {
            try await vpn.persist(previous, settings: settings, allowOnDemand: commands.intent == .connected)
          }
        } else if !vpn.active, !(automatic && killSwitchProtected) {
          try await vpn.clearSavedPlan()
        }
        if reconciled { try store.finishRuntimeReconciliation() }
        if wasConnected && vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
        throw error
      }
    }
  }

  // The shared merge's order (D-5): recovery's allowed servers first when it is on, then the subscription's own
  // servers in the provider's order.
  private func fallback(for candidate: RefreshCandidate, in store: SubscriptionStore) -> ServerNode? {
    guard let id = store.refreshCandidates(candidate).first else { return nil }
    let fresh = (store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).map(ServerSubscription.init(raw:))
    return fresh.flatMap(\.nodes).first { $0.id == id }
  }

  /// On Demand reads as disconnected while it waits to reconnect, yet it still owns the saved plan.
  /// An armed Wi-Fi rule owns it too: iOS may start it on the next untrusted network.
  private var onDemandWaiting: Bool {
    !vpn.active && (commands.intent == .connected && vpn.manager?.isOnDemandEnabled == true || untrustedWiFiArmed)
  }
  /// Recovery restarts the tunnel itself while connected, so the Wi-Fi rule then waits as On Demand does.
  private var untrustedWiFiArmed: Bool {
    AppleProtectionPolicy.isUntrustedWiFiArmed(
      connectOnUntrustedWiFi: settings.connectOnUntrustedWiFi == true,
      coordinatorArmed: commands.untrustedWiFiArmed,
      intentConnected: commands.intent == .connected,
      recoveryEnabled: preferences.automation.enabled
    )
  }

  /// Whether the active tunnel or armed On Demand kill-switch profile currently protects traffic
  /// and must not be torn down automatically.
  private var killSwitchProtected: Bool {
    !vpn.allowsAutomaticProviderRestart(settings: settings)
      && (vpn.active || vpn.manager?.isOnDemandEnabled == true)
  }

  private func synchronize(automatic: Bool = AutomaticPublication.active,
                           onMutated: () -> Void = {},
                           onPlanAttempted: (Data) -> Void = { _ in }) async throws {
    let store = try catalog()
    if vpn.connected, let node = store.selectedNodeID() {
      let plan = try await makePlan(nodeID: node)
      if !TunnelPlan.sameEffectivePlan(vpn.savedPlan, plan) {
        onPlanAttempted(plan)
        try await vpn.replacePlan(plan, settings: settings, automatic: automatic, allowBridgeRestart: {
          !automatic || (self.vpn.allowsAutomaticProviderRestart(settings: self.settings) && self.takeAutoBridgeRestart())
        }, onMutated: onMutated)
        try await vpn.persist(plan, settings: settings, allowOnDemand: commands.intent == .connected)
      }
    } else if vpn.connected, store.selectedNodeID() == nil {
      if automatic && !vpn.allowsAutomaticProviderRestart(settings: settings) {
        throw AutomationFailure.unsupportedPolicy
      }
      onMutated()
      try await vpn.disconnect(); try await vpn.clearSavedPlan(); try commands.persist(.disconnected); recovery.stop(); try saveEpisode()
    } else if vpn.active {
      throw IOSAppError.busy
    } else if onDemandWaiting, let node = store.selectedNodeID() {
      onMutated()
      try await vpn.persist(try await makePlan(nodeID: node), settings: settings, allowOnDemand: commands.intent == .connected)
    } else {
      if automatic && killSwitchProtected {
        throw AutomationFailure.unsupportedPolicy
      }
      try await vpn.clearSavedPlan()
    }
  }

  /// One more profile from `text`, a new profile as the editor writes it, under a free name when another has its name.
  /// The Routing tab then shows it; nothing is assigned.
  func addRoutingProfile(_ text: String) async throws {
    let known = Set(routingProfiles.map(\.id))
    try await editRouting { _ = try $0.importContent(text, selectedSubscriptionID: selected?.subscriptionID, asNew: true) }
    reload()
    if let id = routingProfiles.map(\.id).first(where: { !known.contains($0) }) { routingViewedID = id }
  }

  /// New profile's Create: the editor's defaults under `name`, as its Save writes them.
  func createRoutingProfile(named name: String) async throws {
    var draft = RoutingDraft(nil)
    draft["Name"] = name.trimmingCharacters(in: .whitespacesAndNewlines)
    try await addRoutingProfile(prettyJSON(draft.validated()))
  }

  func editRouting(_ mutation: (RoutingStore) throws -> Void) async throws {
    let store = try catalog()
    let previous = try store.routing.beginStaging()
    let checkpoint: Data
    // Compiling every server validates the edit before it reaches the tunnel.
    do { try mutation(store.routing); try store.validateNodes(); checkpoint = try store.routing.checkpoint(); try store.routing.endStaging(previous) }
    catch { try store.routing.endStaging(previous); throw error }
    try await commitRouting { try $0.restore(checkpoint) }
  }

  /// Executes a staged routing/policy update as ONE atomic journaled transaction under `expectedRevision`,
  /// synchronizing the tunnel exactly ONCE after persistence and rolling back the entire pre-edit state on failure.
  private func commitCoordinatedRouting(
    expectedRevision: UInt64,
    stage: @escaping (SubscriptionStore) throws -> (stagedRouting: Data, changed: Bool)
  ) async throws {
    let automatic = AutomaticPublication.active
    try await changingTunnel { [self] in
      let store = try catalog()
      guard store.coordinatedRevision == expectedRevision else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
      }
      let (stagedRouting, changed) = try stage(store)
      guard changed else { return }
      let checkpoint = try store.routing.checkpoint()
      let previousPlan = vpn.savedPlan
      let wasConnected = vpn.connected
      let waiting = onDemandWaiting
      let ownsJournal = !store.publicationInProgress
      var journaled = false
      var mutated = false
      var attemptedPlan: Data?
      let previousRevisionHistory = policyRevisionHistory
      if ownsJournal {
        try store.beginRoutingPublication(checkpoint: checkpoint, minimumTargetRevision: nextMinimumPolicyRevision)
        journaled = true
      }
      do {
        if journaled {
          try store.applyPreparedRoutingPublication(stagedRouting)
        } else {
          try store.routing.restore(stagedRouting)
        }
        bumpLivePolicySessionEpoch()
        try await synchronize(automatic: automatic, onMutated: { mutated = true }, onPlanAttempted: { attemptedPlan = $0 })
        if journaled {
          try store.finishRoutingPublication()
          journaled = false
        } else if !store.publicationInProgress {
          try store.commitRoutingRevision()
        }
        if let rev = Self.policyRevision(in: attemptedPlan) { highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev) }
        if vpn.connected { acknowledgedLiveRoutingRevision = store.routing.persistedRoutingRevision }
        reconcilePolicyDivergence()
        bumpLivePolicySessionEpoch()
        if vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
      } catch {
        bumpLivePolicySessionEpoch()
        if !mutated || IOSVPNController.keptPreviousPlan(error) || (!wasConnected && vpn.savedPlan == previousPlan) {
          policyRevisionHistory = previousRevisionHistory
        } else if let rev = Self.policyRevision(in: attemptedPlan) {
          highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev)
        }
        if journaled {
          try store.rollbackPublication(recoveringAfterInterruption: true)
          journaled = false
        } else {
          if mutated, store.publicationInProgress {
            try store.rollbackPublication(recoveringAfterInterruption: true)
          }
          try store.routing.restore(checkpoint)
        }
        if let attemptedPlan, wasConnected, mutated { noteRolledBackPlan(attemptedPlan, restored: previousPlan) }
        try Task.checkCancellation()
        var reconciled = true
        if wasConnected, let previousPlan {
          if !mutated {
            reconciled = vpn.savedPlan == previousPlan
          } else if case IOSAppError.bridgeLost = error {
            reconciled = false
          } else if error as? AutomationFailure == .quarantine {
            reconciled = false
          } else if !IOSVPNController.keptPreviousPlan(error) {
            var keptBlockingKillSwitch = false
            do {
              try await vpn.replacePlan(previousPlan, settings: settings, running: attemptedPlan, automatic: automatic, allowBridgeRestart: {
                !automatic || self.vpn.allowsAutomaticProviderRestart(settings: self.settings)
              })
            } catch IOSAppError.bridgeLost {
              keptBlockingKillSwitch = true
            }
            try await vpn.persist(previousPlan, settings: settings, allowOnDemand: commands.intent == .connected)
            if keptBlockingKillSwitch { reconciled = false }
          }
        } else if waiting {
          if let previousPlan, !IOSVPNController.keptPreviousPlan(error) || vpn.savedPlan != previousPlan {
            try await vpn.persist(previousPlan, settings: settings, allowOnDemand: commands.intent == .connected)
          }
        } else if !vpn.active, !(automatic && killSwitchProtected) {
          try await vpn.clearSavedPlan()
        }
        if ownsJournal && reconciled { try store.finishRuntimeReconciliation() }
        reload()
        if wasConnected && vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
        throw error
      }
      reload()
    }
  }

  private func commitRouting(_ mutation: @escaping (RoutingStore) throws -> Void) async throws {
    let automatic = AutomaticPublication.active
    try await changingTunnel { [self] in
      let store = try catalog()
      let checkpoint = try store.routing.checkpoint()
      let previousPlan = vpn.savedPlan
      let wasConnected = vpn.connected
      let waiting = onDemandWaiting
      let node = store.selectedNodeID()
      let ownsJournal = node != nil && !store.publicationInProgress
      var journaled = false
      var mutated = false
      var attemptedPlan: Data?
      let previousRevisionHistory = policyRevisionHistory
      if ownsJournal {
        try store.beginRoutingPublication(checkpoint: checkpoint, minimumTargetRevision: nextMinimumPolicyRevision)
        journaled = true
      }
      do {
        try mutation(store.routing)
        if journaled {
          try store.applyPreparedRoutingPublication()
        }
        bumpLivePolicySessionEpoch()
        try await synchronize(automatic: automatic, onMutated: { mutated = true }, onPlanAttempted: { attemptedPlan = $0 })
        if journaled {
          try store.finishRoutingPublication()
          journaled = false
        } else if !store.publicationInProgress {
          try store.commitRoutingRevision()
        }
        if let rev = Self.policyRevision(in: attemptedPlan) { highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev) }
        if vpn.connected { acknowledgedLiveRoutingRevision = store.routing.persistedRoutingRevision }
        reconcilePolicyDivergence()
        bumpLivePolicySessionEpoch()
        if vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
      } catch {
        bumpLivePolicySessionEpoch()
        if !mutated || IOSVPNController.keptPreviousPlan(error) || (!wasConnected && vpn.savedPlan == previousPlan) {
          policyRevisionHistory = previousRevisionHistory
        } else if let rev = Self.policyRevision(in: attemptedPlan) {
          highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev)
        }
        if journaled {
          try store.rollbackPublication(recoveringAfterInterruption: true)
          journaled = false
        } else if mutated, store.publicationInProgress {
          try store.rollbackPublication(recoveringAfterInterruption: true)
        }
        try store.routing.restore(checkpoint)
        if let attemptedPlan, wasConnected, mutated { noteRolledBackPlan(attemptedPlan, restored: previousPlan) }
        try Task.checkCancellation()
        var reconciled = true
        if wasConnected, let previousPlan {
          if !mutated {
            reconciled = vpn.savedPlan == previousPlan
          } else if case IOSAppError.bridgeLost = error {
            // Mid-switch bridgeLost after switchPlan was sent: keep reconciliation pending.
            reconciled = false
          } else if error as? AutomationFailure == .quarantine {
            reconciled = false
          } else if !IOSVPNController.keptPreviousPlan(error) {
            var keptBlockingKillSwitch = false
            do {
              try await vpn.replacePlan(previousPlan, settings: settings, running: attemptedPlan, automatic: automatic, allowBridgeRestart: {
                !automatic || self.vpn.allowsAutomaticProviderRestart(settings: self.settings)
              })
            } catch IOSAppError.bridgeLost {
              // Kill switch is enabled: keep the failed tunnel blocking and restore only the saved plan.
              keptBlockingKillSwitch = true
            }
            try await vpn.persist(previousPlan, settings: settings, allowOnDemand: commands.intent == .connected)
            if keptBlockingKillSwitch { reconciled = false }
          }
        } else if waiting {
          if let previousPlan, !IOSVPNController.keptPreviousPlan(error) || vpn.savedPlan != previousPlan {
            try await vpn.persist(previousPlan, settings: settings, allowOnDemand: commands.intent == .connected)
          }
        } else if !vpn.active, !(automatic && killSwitchProtected) {
          try await vpn.clearSavedPlan()
        }
        if ownsJournal && reconciled { try store.finishRuntimeReconciliation() }
        if wasConnected && vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
        throw error
      }
    }
  }

  func refreshAssets(_ profile: RoutingProfile, file: String? = nil) async throws {
    _ = try await catalog().routing.refreshGeofiles(id: profile.id, force: true, file: file)
    try await changingTunnel { [self] in try await synchronize() }
  }

  func refreshManaged(profileID: String, sourceID: String) async throws {
    try await catalog().routing.refreshManaged(id: profileID, sourceID: sourceID)
  }

  /// Refreshes a profile's geofiles and all of its downloaded domain lists.
  func refreshRoutingData(_ profile: RoutingProfile) async throws {
    let routing = try catalog().routing
    let sourceIDs = try routing.managedSourceIDs(profileID: profile.id)
    var refreshedAny = false
    var firstError: Error?
    do {
      _ = try await routing.refreshGeofiles(id: profile.id, force: true)
      refreshedAny = true
    } catch is CancellationError {
      throw CancellationError()
    } catch {
      firstError = error
    }
    for sourceID in sourceIDs {
      try Task.checkCancellation()
      do {
        try await routing.refreshManaged(id: profile.id, sourceID: sourceID)
        refreshedAny = true
      } catch is CancellationError {
        throw CancellationError()
      } catch {
        firstError = firstError ?? error
      }
    }
    if refreshedAny {
      try await changingTunnel { [self] in try await synchronize() }
    }
    if let firstError { throw firstError }
  }

  /// The servers the extension's core moves to by itself when `nodeID`'s fails, without the restart a change of
  /// server is otherwise (the plan's `failover`): the other servers recovery may use, in the user's order, each with
  /// the rules it runs under (`members`: its subscription's routing profile and its IP preference), and the pages
  /// recovery checks by. The core holds a server under other rules as a tunnel of its own and changes rules with the
  /// server; which of them fit the extension's memory the provider says (`TunnelPlan.backupRequests`), and which the
  /// core can hold, the compiler: one left out is not moved to. None for a pinned server, and none where the tunnel's
  /// settings admit no recovery (`recoverySettingsHold`). Routing rules do not matter here as they do to the app's own
  /// checks (`requireRecoveryPolicy`): the core's probes go through the server they check. The extension works while
  /// the app is closed, which recovery does not. A provider's reserve group (`reserve`) is the core's alone, with
  /// nothing the app checks or moves by, so the kill switch level and the tunnel's routes do not matter to it either.
  private func coreFailover(nodeID: String, subscriptionID: String, automation: AutomationConfiguration,
                            store: SubscriptionStore, edited: Bool, reserve: [String] = [],
                            settings: IOSTunnelSettings? = nil) -> TunnelFailover? {
    let effectiveSettings = settings ?? self.settings
    guard automation.enabled, automation.policy != .fixed, automation.nodeIDs.contains(nodeID), !automation.targets.isEmpty,
          !reserve.isEmpty || recoverySettingsHold(for: effectiveSettings) else { return nil }
    // A subscription's servers share its rules; a profile that cannot be read gives its servers no tunnel.
    var rules: [String: TunnelFailover.Member?] = [:]
    func ruled(_ source: String) -> TunnelFailover.Member? {
      if let known = rules[source] { return known }
      var member: TunnelFailover.Member? = .init(sameGeofiles: store.routing.sameLists(subscriptionID: source, as: subscriptionID))
      do {
        if let revision = try store.routing.runtimeRevision(subscriptionID: source) {
          member?.routingRevision = revision.name
          member?.routingDigest = revision.digest
          member?.assetRevision = revision.assetRevision
        }
      } catch { member = nil }
      rules[source] = member
      return member
    }
    // What the settings give a server without an IP preference of its own, as its own plan has it (`runtime`).
    let inherited = effectiveSettings.profilePreferredIP == "inherit" ? nil : effectiveSettings.profilePreferredIP
    var members: [String: TunnelFailover.Member] = [:]
    let eligible = store.backups(for: nodeID, among: automation.nodeIDs).filter { server in
      guard var member = ruled(server.subscriptionID) else { return false }
      member.preferredIP = server.ipPreference ?? inherited
      members[server.ref] = member
      return true
    }.map(\.ref)
    // With more than a core takes, the servers of the saved plan stay when it is this tunnel's (AutomationPolicy.standIns).
    // Not after the user's own change of recovery, whose order is taken as given.
    var kept: Set<String> = []
    if !edited, eligible.count > TunnelFailover.maxServers, let saved = vpn.savedPlan.flatMap({ try? JSONDecoder().decode(TunnelPlan.self, from: $0) }) {
      let named = Set((saved.failover?.servers ?? []) + [saved.secretRef])
      if let reference = try? store.outboundRef(nodeID: nodeID), named.contains(reference) { kept = named }
    }
    let servers = AutomationPolicy.standIns(eligible, kept: kept, limit: TunnelFailover.maxServers)
    guard !servers.isEmpty else { return nil }
    var failover = TunnelFailover(servers: servers, targets: automation.targets.map(\.url),
                                  members: servers.map { members[$0] ?? .init(sameGeofiles: false) })
    // A provider's reserve group names its metered servers, only while the core holds the whole group.
    let group = automation.nodeIDs.filter { $0 != nodeID }.compactMap { try? store.outboundRef(nodeID: $0) }
    if !reserve.isEmpty, group.count == automation.nodeIDs.count - 1, Set(group).isSubset(of: servers) {
      failover.reserve = reserve.compactMap { try? store.outboundRef(nodeID: $0) }
    }
    return failover
  }

  /// `automation`: recovery's configuration the plan is for, when it is not the saved one yet. `edited`: the plan
  /// follows the user's own change of recovery or of the server.
  func makePlan(nodeID: String, automation: AutomationConfiguration? = nil, edited: Bool = false,
                settings: IOSTunnelSettings? = nil) async throws -> Data {
    let store = try catalog()
    let effectiveSettings = settings ?? self.settings
    try effectiveSettings.validate()
    let source = try store.subscriptionID(nodeID: nodeID)
    try await store.routing.prepareAssets(subscriptionID: source)
    let routes = try store.routing.runtimeRevision(subscriptionID: source)
    let preference = try store.ipPreference(nodeID: nodeID)
    let ref = try store.outboundRef(nodeID: nodeID)
    let format = OutboundFormat(rawValue: try store.outboundFormat(secretRef: ref))
    let activeAutomation = automation ?? preferences.automation
    // A provider's reserve group runs the core's selector on its automatic entry while the user's recovery is off.
    let core = AutomationConfiguration.core(activeAutomation, group: store.providerGroup(nodeID: nodeID))
    let failover = format == .xrayProfile ? coreFailover(nodeID: nodeID, subscriptionID: source,
                                                         automation: core.configuration, store: store,
                                                         edited: edited || recoveryEdited, reserve: core.reserve,
                                                         settings: effectiveSettings) : nil
    let primaryPolicy = store.routing.assignedProfilePolicy(subscriptionID: source)
    let failoverHasPolicy = failover?.servers.contains(where: { backupRef in
      guard let backupNodeID = try? store.nodeID(secretRef: backupRef),
            let backupSubID = try? store.subscriptionID(nodeID: backupNodeID) else { return false }
      return store.routing.assignedProfilePolicy(subscriptionID: backupSubID) != nil
    }) ?? false
    if primaryPolicy != nil || failoverHasPolicy {
      return try makePolicyPlanV2(
        nodeID: nodeID,
        sourceSubscriptionID: source,
        secretRef: ref,
        format: format,
        preference: preference,
        legacyRevision: routes,
        failover: failover,
        effectiveSettings: effectiveSettings,
        store: store
      )
    }
    // Legacy v1 plan path: behavior and budgets remain completely untouched.
    _ = try compile(try store.outbound(nodeID: nodeID), routes: try store.routing.previewRoutes(subscriptionID: source),
                    preference: preference, port: effectiveSettings.socksPort, settings: effectiveSettings)
    let plan = TunnelPlan(schemaVersion: 1, secretRef: ref, socksPort: UInt16(effectiveSettings.socksPort), mtu: 1500,
      dnsServers: TunnelSettingsFactory.dnsServers(includedRoutes: effectiveSettings.includedRoutes, excludedRoutes: effectiveSettings.effectiveExcludedRoutes), controlledRoutes: [], staticHosts: [:],
      outboundFormat: format, fallbackAction: .proxy,
      routingRevision: routes?.name, routingDigest: routes?.digest, assetRevision: routes?.assetRevision,
      backend: .nativeTun2Proxy, settings: try effectiveSettings.runtime(nodePreference: preference),
      failover: failover)
    try plan.validate()
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    let data = try encoder.encode(plan)
    guard data.count <= TunnelPlanEnvelope.maxPayloadBytes else { throw IOSAppError.invalidSettings }
    return data
  }

  /// Builds and validates a TunnelPlan v2 (`schemaVersion == 2`) with immutable digest-verified
  /// `RouteModelV2` files, Keychain-only `secretRef`s, per-server `ipPreference`, and strict iOS
  /// pre-allocation and post-helper resource bounds (Plan §§2.2, 3.2, 4.6 PR 30).
  private func makePolicyPlanV2(
    nodeID: String,
    sourceSubscriptionID: String,
    secretRef: String,
    format: OutboundFormat?,
    preference: String?,
    legacyRevision: RuntimeRoutingRevision?,
    failover: TunnelFailover?,
    effectiveSettings: IOSTunnelSettings,
    store: SubscriptionStore
  ) throws -> Data {
    let budget = TunnelPolicyBudget.ios
    guard let rootDir = directory else { throw IOSPlatformError.signingRequired }
    let revisionsDir = rootDir
      .appendingPathComponent("Routing", isDirectory: true)
      .appendingPathComponent("Revisions", isDirectory: true)
    try FileManager.default.createDirectory(at: revisionsDir, withIntermediateDirectories: true)

    let primaryOutbound = try store.outbound(nodeID: nodeID)
    guard !TunnelPlan.containsProcessRules(in: primaryOutbound) else {
      throw IOSAppError.unsupportedProcessRouting
    }
    let primaryOutboundBytes = try JSONSerialization.data(withJSONObject: primaryOutbound, options: [.sortedKeys]).count
    let groupsByID = Dictionary(uniqueKeysWithValues: store.routing.policyGroupsSnapshot().map { ($0.id, $0) })
    let routingSnapshot = store.routing.snapshot()
    let assignments = routingSnapshot["assignments"] as? [String: String] ?? [:]
    let profilesByID = Dictionary(uniqueKeysWithValues: (routingSnapshot["profiles"] as? [[String: Any]] ?? [])
      .compactMap { row -> (String, [String: Any])? in
        guard let id = row["id"] as? String else { return nil }
        return (id, row)
      })

    var serverSlotByRef: [PolicyServerRef: UInt32] = [:]
    var policyServers: [TunnelPolicyRouting.Server] = []
    var policyServerPayload: [[String: Any]] = []
    var serverMappings: [Int: PolicyRevisionMapping.ServerMapping] = [:]
    var extraPolicyInputs: [(key: String, bytes: Int)] = []
    var groupSlotByID: [String: UInt32] = [:]
    var policyGroups: [TunnelPolicyRouting.Group] = []
    var policyGroupPayload: [[String: Any]] = []
    var groupMappings: [Int: PolicyRevisionMapping.GroupMapping] = [:]

    func registerServer(_ serverRef: PolicyServerRef) throws -> UInt32 {
      if let existing = serverSlotByRef[serverRef] { return existing }
      // Reject missing, hidden, cross-subscription, ineligible (`telegram`), and chained nodes.
      guard (try? store.subscriptionID(nodeID: serverRef.nodeId)) == serverRef.subscriptionId else {
        throw IOSAppError.invalidSettings
      }
      let refKey = try store.outboundRef(nodeID: serverRef.nodeId)
      let outbound = try store.outbound(nodeID: serverRef.nodeId)
      guard !TunnelPlan.containsProcessRules(in: outbound) else {
        throw IOSAppError.unsupportedProcessRouting
      }
      guard !SubscriptionStore.outboundDialsThrough(outbound) else {
        throw IOSAppError.invalidSettings
      }
      let firstOutbound = (outbound["outbounds"] as? [[String: Any]])?.first ?? outbound
      if let proxyTag = (firstOutbound["proxySettings"] as? [String: Any])?["tag"] as? String, !proxyTag.isEmpty {
        throw IOSAppError.invalidSettings
      }
      let canonicalData = try JSONSerialization.data(withJSONObject: outbound, options: [.sortedKeys])
      let digest = SHA256.hash(data: canonicalData).map { String(format: "%02x", $0) }.joined()
      // Each policy server carries its OWN `ipPreference`, never inheriting the primary server's.
      let ownPreference = try store.ipPreference(nodeID: serverRef.nodeId)
      let slot = UInt32(policyServers.count)
      serverSlotByRef[serverRef] = slot
      policyServers.append(TunnelPolicyRouting.Server(
        slot: slot,
        secretRef: refKey,
        preferredIP: ownPreference,
        configDigest: digest
      ))
      let entry: [String: Any] = ["slot": slot, "server": outbound, "preferredIp": ownPreference ?? "automatic"]
      policyServerPayload.append(entry)
      extraPolicyInputs.append((key: refKey, bytes: canonicalData.count))
      let label = store.nodeDisplayName(subscriptionID: serverRef.subscriptionId, nodeID: serverRef.nodeId) ?? serverRef.nodeId
      serverMappings[Int(slot)] = PolicyRevisionMapping.ServerMapping(
        slot: Int(slot),
        subscriptionID: serverRef.subscriptionId,
        nodeID: serverRef.nodeId,
        label: label
      )
      return slot
    }

    func registerGroup(_ groupID: String) throws -> UInt32 {
      if let existing = groupSlotByID[groupID] { return existing }
      guard let group = groupsByID[groupID], !group.members.isEmpty else {
        throw IOSAppError.invalidSettings
      }
      var memberSlots: [UInt32] = []
      var seen = Set<UInt32>()
      var memberMappings: [Int: PolicyRevisionMapping.MemberMapping] = [:]
      for (mIdx, member) in group.members.enumerated() {
        let sSlot = try registerServer(member.server)
        guard seen.insert(sSlot).inserted else { throw IOSAppError.invalidSettings }
        memberSlots.append(sSlot)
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
      var selectedIndex: UInt32?
      if group.strategy == .select, let selectedMemberID = group.selectedMemberId {
        guard let pos = group.members.firstIndex(where: { $0.id == selectedMemberID }) else {
          throw IOSAppError.invalidSettings
        }
        selectedIndex = UInt32(pos)
      }
      let slot = UInt32(policyGroups.count)
      groupSlotByID[groupID] = slot
      policyGroups.append(TunnelPolicyRouting.Group(
        slot: slot,
        strategy: group.strategy.rawValue,
        members: memberSlots,
        selected: selectedIndex
      ))
      var entry: [String: Any] = [
        "slot": slot,
        "strategy": group.strategy.rawValue,
        "members": memberSlots,
      ]
      if let selectedIndex { entry["selected"] = selectedIndex }
      policyGroupPayload.append(entry)
      groupMappings[Int(slot)] = PolicyRevisionMapping.GroupMapping(
        slot: Int(slot),
        groupID: group.id,
        name: group.name,
        strategy: group.strategy.rawValue,
        membersBySlot: memberMappings
      )
      return slot
    }

    func materializeRouteModelV2(for subscriptionID: String) throws -> (name: String, digest: String, data: Data, object: [String: Any]) {
      if let policy = store.routing.assignedProfilePolicy(subscriptionID: subscriptionID),
         let profileID = assignments[subscriptionID],
         profilesByID[profileID]?["enabled"] as? Bool == true {
        let workingText = try store.routing.profileWorkingJSON(id: profileID)
        guard let workingProfile = try JSONSerialization.jsonObject(with: Data(workingText.utf8)) as? [String: Any],
              let legacyModel = try store.routing.previewRoutes(subscriptionID: subscriptionID) else {
          throw IOSAppError.invalidSettings
        }
        let managedLists = try store.routing.managedListStates(profileID: profileID)
        let builtinResponse = try RoutingDomainDecoder.request("mergeManagedRouting", payload: [
          "profile": workingProfile,
          "lists": [String: [String]](),
        ])
        let builtinModel = builtinResponse["routeModel"] as? [String: Any] ?? legacyModel
        var builtinByAction: [String: (domains: [String], ips: [String])] = [:]
        for rule in builtinModel["rules"] as? [[String: Any]] ?? [] {
          guard let action = rule["action"] as? String else { continue }
          builtinByAction[action] = (rule["domains"] as? [String] ?? [], rule["ips"] as? [String] ?? [])
        }
        var effectiveRules: [[String: Any]] = []
        for (idx, rule) in policy.rules.enumerated() {
          switch rule {
          case .builtin(let action):
            if let norm = builtinByAction[action], (!norm.domains.isEmpty || !norm.ips.isEmpty) {
              effectiveRules.append([
                "id": "builtin:\(action)",
                "target": ["kind": action],
                "domains": norm.domains,
                "ips": norm.ips,
                "origin": ["kind": "builtin", "action": action, "index": idx],
              ])
            }
          case .custom(let id, let domains, let ips, let target):
            guard !domains.isEmpty || !ips.isEmpty else { continue }
            let encodedTarget: [String: Any]
            switch target {
            case .block: encodedTarget = ["kind": "block"]
            case .direct: encodedTarget = ["kind": "direct"]
            case .proxy: encodedTarget = ["kind": "proxy"]
            case .server(let sRef): encodedTarget = ["kind": "server", "slot": try registerServer(sRef)]
            case .group(let gid): encodedTarget = ["kind": "group", "slot": try registerGroup(gid)]
            case .unavailable(let reason): encodedTarget = ["kind": "unavailable", "reason": reason.rawValue]
            }
            effectiveRules.append([
              "id": id,
              "target": encodedTarget,
              "domains": domains,
              "ips": ips,
              "origin": ["kind": "custom", "index": idx],
            ])
          case .managed(let sid, let target):
            if let state = managedLists[sid],
               state["state"] as? String == "ready",
               let domains = state["domains"] as? [String], !domains.isEmpty {
              let encodedTarget: [String: Any]
              switch target {
              case .block: encodedTarget = ["kind": "block"]
              case .direct: encodedTarget = ["kind": "direct"]
              case .proxy: encodedTarget = ["kind": "proxy"]
              case .server(let sRef): encodedTarget = ["kind": "server", "slot": try registerServer(sRef)]
              case .group(let gid): encodedTarget = ["kind": "group", "slot": try registerGroup(gid)]
              case .unavailable(let reason): encodedTarget = ["kind": "unavailable", "reason": reason.rawValue]
              }
              effectiveRules.append([
                "id": "managed:\(sid)",
                "target": encodedTarget,
                "domains": domains,
                "ips": [String](),
                "origin": ["kind": "managed", "sourceId": sid, "index": idx],
              ])
            }
          }
        }
        var model: [String: Any] = [
          "version": 2,
          "rules": effectiveRules,
          "fallbackAction": (legacyModel["fallbackAction"] as? String) ?? ((workingProfile["GlobalProxy"] as? String) == "false" ? "direct" : "proxy"),
          "domainStrategy": (legacyModel["domainStrategy"] as? String) ?? (workingProfile["DomainStrategy"] as? String) ?? "IPIfNonMatch",
        ]
        if let dnsServers = legacyModel["dnsServers"] as? [Any], !dnsServers.isEmpty { model["dnsServers"] = dnsServers }
        if let staticHosts = legacyModel["staticHosts"] as? [String: Any], !staticHosts.isEmpty { model["staticHosts"] = staticHosts }
        if legacyModel["fakeDns"] as? Bool == true { model["fakeDns"] = true }
        if let dnsPolicy = legacyModel["dnsPolicy"], !(dnsPolicy is NSNull) { model["dnsPolicy"] = dnsPolicy }
        let data = try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys, .withoutEscapingSlashes])
        guard data.count <= budget.maxEffectiveRouteModelBytes else {
          throw TunnelPlanError.budgetExceeded("effectiveRouteModelBytes")
        }
        let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let name = "route-model-\(digest).json"
        let fileURL = revisionsDir.appendingPathComponent(name, isDirectory: false)
        if !FileManager.default.fileExists(atPath: fileURL.path) {
          try data.write(to: fileURL, options: [.atomic])
        }
        return (name, digest, data, model)
      }
      // Fallback: subscription without a policy document (e.g., primary when only a backup has policy).
      let legacy = try store.routing.previewRoutes(subscriptionID: subscriptionID)
      var rules: [[String: Any]] = []
      for (idx, rule) in (legacy?["rules"] as? [[String: Any]] ?? []).enumerated() {
        guard let action = rule["action"] as? String else { continue }
        let domains = rule["domains"] as? [String] ?? []
        let ips = rule["ips"] as? [String] ?? []
        guard !domains.isEmpty || !ips.isEmpty else { continue }
        rules.append([
          "id": "builtin:\(action)",
          "target": ["kind": action],
          "domains": domains,
          "ips": ips,
          "origin": ["kind": "builtin", "action": action, "index": idx],
        ])
      }
      var model: [String: Any] = [
        "version": 2,
        "rules": rules,
        "fallbackAction": (legacy?["fallbackAction"] as? String) ?? "proxy",
        "domainStrategy": (legacy?["domainStrategy"] as? String) ?? "IPIfNonMatch",
      ]
      if let dnsServers = legacy?["dnsServers"] as? [Any], !dnsServers.isEmpty { model["dnsServers"] = dnsServers }
      else { model["dnsServers"] = ["1.1.1.1"] }
      if let staticHosts = legacy?["staticHosts"] as? [String: Any], !staticHosts.isEmpty { model["staticHosts"] = staticHosts }
      if legacy?["fakeDns"] as? Bool == true { model["fakeDns"] = true }
      if let dnsPolicy = legacy?["dnsPolicy"], !(dnsPolicy is NSNull) { model["dnsPolicy"] = dnsPolicy }
      let data = try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys, .withoutEscapingSlashes])
      guard data.count <= budget.maxEffectiveRouteModelBytes else {
        throw TunnelPlanError.budgetExceeded("effectiveRouteModelBytes")
      }
      let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
      let name = "route-model-\(digest).json"
      let fileURL = revisionsDir.appendingPathComponent(name, isDirectory: false)
      if !FileManager.default.fileExists(atPath: fileURL.path) {
        try data.write(to: fileURL, options: [.atomic])
      }
      return (name, digest, data, model)
    }

    let primaryV2 = try materializeRouteModelV2(for: sourceSubscriptionID)
    var updatedFailover = failover
    var backupServerInputs: [(key: String, bytes: Int)] = []
    var backupModelInputs: [(key: String?, bytes: Int, sharesStorageWithPrimary: Bool)] = []
    var failoverCandidatePayloads: [[String: Any]] = []
    var v2CacheBySub: [String: (name: String, digest: String, data: Data, object: [String: Any])] = [sourceSubscriptionID: primaryV2]

    if var currentFailover = failover {
      let existingMembers = currentFailover.members ?? currentFailover.servers.map { _ in TunnelFailover.Member(sameGeofiles: true) }
      var newMembers: [TunnelFailover.Member] = []
      let minePref = preference ?? (effectiveSettings.profilePreferredIP == "inherit" ? nil : effectiveSettings.profilePreferredIP)
      for (index, backupRef) in currentFailover.servers.enumerated() {
        var member = existingMembers.indices.contains(index) ? existingMembers[index] : TunnelFailover.Member(sameGeofiles: false)
        guard let backupNodeID = try? store.nodeID(secretRef: backupRef),
              let backupSubID = try? store.subscriptionID(nodeID: backupNodeID),
              let backupOutbound = try? store.outbound(nodeID: backupNodeID) else {
          newMembers.append(member)
          continue
        }
        let backupBytes = try JSONSerialization.data(withJSONObject: backupOutbound, options: [.sortedKeys]).count
        // Reject iOS process rules on every backup (policy or legacy, with or without a routing revision).
        guard !TunnelPlan.containsProcessRules(in: backupOutbound) else {
          throw IOSAppError.unsupportedProcessRouting
        }
        backupServerInputs.append((key: backupRef, bytes: backupBytes))
        let backupHasPolicy = store.routing.assignedProfilePolicy(subscriptionID: backupSubID) != nil
        if backupSubID == sourceSubscriptionID {
          member.routingRevision = primaryV2.name
          member.routingDigest = primaryV2.digest
          member.routingVersion = 2
          let shares = (member.preferredIP ?? "automatic") == (minePref ?? "automatic")
          backupModelInputs.append((key: primaryV2.digest, bytes: primaryV2.data.count, sharesStorageWithPrimary: shares))
          var cand: [String: Any] = ["server": backupOutbound, "sameRoutes": true, "sameGeofiles": true]
          if let pref = member.preferredIP { cand["preferredIp"] = pref }
          failoverCandidatePayloads.append(cand)
        } else if backupHasPolicy {
          let backupV2: (name: String, digest: String, data: Data, object: [String: Any])
          if let cached = v2CacheBySub[backupSubID] { backupV2 = cached }
          else {
            backupV2 = try materializeRouteModelV2(for: backupSubID)
            v2CacheBySub[backupSubID] = backupV2
          }
          member.routingRevision = backupV2.name
          member.routingDigest = backupV2.digest
          member.routingVersion = 2
          backupModelInputs.append((key: backupV2.digest, bytes: backupV2.data.count, sharesStorageWithPrimary: false))
          var cand: [String: Any] = ["server": backupOutbound, "sameGeofiles": member.sameGeofiles, "routesV2": backupV2.object]
          if let pref = member.preferredIP { cand["preferredIp"] = pref }
          failoverCandidatePayloads.append(cand)
        } else {
          var cand: [String: Any] = ["server": backupOutbound, "sameGeofiles": member.sameGeofiles]
          if let rev = member.routingRevision, let dig = member.routingDigest {
            let revURL = TunnelPlan.routeModelURL(revision: rev, container: rootDir)
            if let data = try? Data(contentsOf: revURL, options: [.mappedIfSafe]),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
              backupModelInputs.append((key: dig, bytes: data.count, sharesStorageWithPrimary: false))
              cand["routes"] = obj
            } else {
              backupModelInputs.append((key: nil, bytes: 0, sharesStorageWithPrimary: false))
            }
          } else {
            // Legacy backup without a routing revision still compiles with plain fallback routes in the extension.
            backupModelInputs.append((key: nil, bytes: 0, sharesStorageWithPrimary: false))
            cand["routes"] = [
              "rules": [[String: Any]](),
              "dnsServers": ["1.1.1.1"],
              "staticHosts": [String: [String]](),
              "fallbackAction": "proxy",
            ]
          }
          if let pref = member.preferredIP { cand["preferredIp"] = pref }
          failoverCandidatePayloads.append(cand)
        }
        newMembers.append(member)
      }
      currentFailover.members = newMembers
      updatedFailover = currentFailover
    }

    let catalogDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: store.coordinatedRevision,
      primarySecretRef: secretRef,
      primaryRoutingDigest: primaryV2.digest,
      failover: updatedFailover,
      servers: policyServers,
      groups: policyGroups
    )
    let policyRouting = TunnelPolicyRouting(
      version: TunnelPolicyRouting.supportedVersion,
      revision: store.coordinatedRevision,
      catalogDigest: catalogDigest,
      servers: policyServers,
      groups: policyGroups
    )
    // Pre-allocation iOS policy topology and 768 KiB combined input budget checks.
    try policyRouting.validate(
      primarySecretRef: secretRef,
      primaryRoutingDigest: primaryV2.digest,
      failover: updatedFailover,
      budget: budget
    )
    let requiredBytes = try budget.validateCombinedInputBytes(
      primarySecretKey: secretRef,
      primarySecretBytes: primaryOutboundBytes,
      primaryRouteModelKey: primaryV2.digest,
      primaryRouteModelBytes: primaryV2.data.count,
      extraPolicyServers: extraPolicyInputs
    )
    // Filter preview failover candidates against remaining 768 KiB input budget as the extension does.
    var remaining = max(0, budget.maxInputBytes - requiredBytes)
    var admittedCandidates: [[String: Any]] = []
    var chargedKeys: Set<String> = Set([secretRef] + extraPolicyInputs.map(\.key))
    for (idx, cand) in failoverCandidatePayloads.enumerated() {
      let srvCharge = idx < backupServerInputs.count && !chargedKeys.contains(backupServerInputs[idx].key) ? backupServerInputs[idx].bytes : 0
      let modCharge = idx < backupModelInputs.count && !backupModelInputs[idx].sharesStorageWithPrimary ? backupModelInputs[idx].bytes : 0
      if srvCharge + modCharge <= remaining {
        remaining -= (srvCharge + modCharge)
        if idx < backupServerInputs.count { chargedKeys.insert(backupServerInputs[idx].key) }
        admittedCandidates.append(cand)
      }
    }

    // Compile preview via Rust v2 contract and enforce post-helper 1 MiB / 32 outbounds / 24 endpoints / no iOS process rules.
    let profileMode = primaryOutbound["outbounds"] != nil
    var runtime = effectiveSettings.compilerRuntime
    let effectivePref = preference ?? (!profileMode || effectiveSettings.profilePreferredIP == "inherit" ? nil : effectiveSettings.profilePreferredIP)
    if let effectivePref { runtime["preferredIp"] = effectivePref }
    if let inboundRef = effectiveSettings.inboundCredentialRef, effectiveSettings.inboundAuthEnabled {
      runtime["inboundAuth"] = try store.inboundCredentials(ref: inboundRef)
    }
    runtime["udpSocketFlows"] = true
    runtime["policyRouting"] = [
      "version": TunnelPolicyRouting.supportedVersion,
      "revision": store.coordinatedRevision,
      "budgetClass": budget.budgetClass,
      "servers": policyServerPayload,
      "groups": policyGroupPayload,
    ]
    if !admittedCandidates.isEmpty {
      runtime["failoverCandidates"] = admittedCandidates
      runtime["failoverBudget"] = [
        "configBytes": budget.maxFinalConfigBytes,
        "outbounds": budget.maxFinalOutbounds,
        "ruleSetBytes": max(0, budget.maxInputBytes - requiredBytes),
      ]
    }
    var compileReq: [String: Any] = [
      "policyVersion": 1,
      profileMode ? "profile" : "outbound": primaryOutbound,
      "routesV2": primaryV2.object,
      "socksPort": effectiveSettings.socksPort,
      "packetBackend": "nativeTun2Proxy",
      "tunMtu": 1500,
      "runtime": runtime,
    ]
    if profileMode, let effectivePref { compileReq["preferredIp"] = effectivePref }
    let compiledReply = try RoutingDomainDecoder.request(profileMode ? "compileProfile" : "compileOutbound", payload: compileReq)
    guard let configUtf8 = compiledReply["configUtf8"] as? String,
          var compiledObj = try JSONSerialization.jsonObject(with: Data(configUtf8.utf8)) as? [String: Any],
          let manifestObj = compiledReply["policyManifest"] as? [String: Any] else {
      throw IOSAppError.nativeFailure
    }
    // Reject process rules strictly on iOS across primary and every backup rule set (string or array, any case).
    guard !TunnelPlan.containsProcessRules(in: compiledObj) else {
      throw IOSAppError.unsupportedProcessRouting
    }
    // Check additional physical endpoints via Rust profileEndpoints before adding helpers.
    let epReply = try RoutingDomainDecoder.request("profileEndpoints", payload: [
      "configUtf8": configUtf8,
      "policyManifest": manifestObj,
    ])
    let decodedEndpoints = try JSONDecoder().decode(
      [NativeProfileEndpoint].self,
      from: JSONSerialization.data(withJSONObject: epReply["endpoints"] ?? [])
    )
    let additionalPhysical = CompiledEndpoint.countAdditionalPolicyPhysicalEndpoints(endpoints: decodedEndpoints)
    // Account for platform helpers (`env`) when rechecking 1 MiB final config and 32 outbounds on iOS.
    var postHelperConfigBytes = configUtf8.utf8.count
    if let assetRev = legacyRevision?.assetRevision {
      let assetPath = rootDir.appendingPathComponent("Routing/Assets/\(assetRev)", isDirectory: true).path
      compiledObj["env"] = ["xray.location.asset": assetPath]
      postHelperConfigBytes = try JSONSerialization.data(withJSONObject: compiledObj, options: [.sortedKeys]).count
    }
    let outboundsCount = (compiledObj["outbounds"] as? [Any])?.count ?? 0
    try budget.validateFinalConfig(
      configBytes: postHelperConfigBytes,
      outboundsCount: outboundsCount,
      additionalPhysicalEndpoints: additionalPhysical
    )

    let plan = TunnelPlan(
      schemaVersion: TunnelPlan.policySchemaVersion,
      secretRef: secretRef,
      socksPort: UInt16(effectiveSettings.socksPort),
      mtu: 1500,
      dnsServers: TunnelSettingsFactory.dnsServers(
        includedRoutes: effectiveSettings.includedRoutes,
        excludedRoutes: effectiveSettings.effectiveExcludedRoutes
      ),
      controlledRoutes: [],
      staticHosts: [:],
      outboundFormat: format,
      fallbackAction: .proxy,
      routingRevision: primaryV2.name,
      routingDigest: primaryV2.digest,
      assetRevision: legacyRevision?.assetRevision,
      backend: .nativeTun2Proxy,
      settings: try effectiveSettings.runtime(nodePreference: preference),
      failover: updatedFailover,
      policy: policyRouting
    )
    try plan.validate(budget: budget)
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    let data = try encoder.encode(plan)
    guard data.count <= TunnelPlanEnvelope.maxPayloadBytes else { throw IOSAppError.invalidSettings }
    _ = try TunnelPlanEnvelope(payload: data, digest: Data(SHA256.hash(data: data))).validatedPlan(budget: budget)
    // Capture immutable slot-to-label revision history for readConnections and live policy control.
    // Rust `compiler.rs` assigns PolicyRuleManifest slots exclusively to `target.kind == "group"` rules.
    let ruleMappings = PolicyRevisionMapping.groupRuleMappings(
      fromRouteModelV2Rules: primaryV2.object["rules"] as? [[String: Any]] ?? []
    )
    policyRevisionHistory.record(PolicyRevisionMapping(
      policyRevision: store.coordinatedRevision,
      groupsBySlot: groupMappings,
      serversBySlot: serverMappings,
      rulesBySlot: ruleMappings
    ))
    return data
  }

  func compile(_ config: [String: Any], routes: [String: Any]?, preference: String?, port: Int,
                       probe: Bool = false, settings: IOSTunnelSettings? = nil) throws -> [String: Any] {
    let request = try compilePayload(config, routes: routes, preference: preference, port: port, probe: probe, settings: settings)
    let result = try RoutingDomainDecoder.request(request.operation, payload: request.payload)
    guard let json = result["configUtf8"] as? String,
          let compiled = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] else { throw IOSAppError.nativeFailure }
    guard !TunnelPlan.containsProcessRules(in: compiled) else { throw IOSAppError.unsupportedProcessRouting }
    return compiled
  }

  /// The compile operation and payload `compile` sends; `directSources` takes the same payload.
  func compilePayload(_ config: [String: Any], routes: [String: Any]?, preference: String?, port: Int,
                      probe: Bool = false, settings: IOSTunnelSettings? = nil) throws -> (operation: String, payload: [String: Any]) {
    let effectiveSettings = settings ?? self.settings
    let profile = config["outbounds"] != nil
    var runtime = effectiveSettings.compilerRuntime
    let effective = preference ?? (!profile || effectiveSettings.profilePreferredIP == "inherit" ? nil : effectiveSettings.profilePreferredIP)
    if let effective { runtime["preferredIp"] = effective }
    if let ref = effectiveSettings.inboundCredentialRef, effectiveSettings.inboundAuthEnabled { runtime["inboundAuth"] = try catalog().inboundCredentials(ref: ref) }
    if probe { runtime["httpInboundEnabled"] = false; runtime["allowLan"] = false; runtime.removeValue(forKey: "inboundAuth") }
    var payload: [String: Any] = [profile ? "profile" : "outbound": config, "socksPort": port, "runtime": runtime, "packetBackend": "nativeTun2Proxy"]
    if let routes { payload["routes"] = routes }
    else if !profile { payload["routes"] = ["rules": [], "dnsServers": ["1.1.1.1"], "staticHosts": [:], "fallbackAction": "proxy"] }
    if profile, let effective { payload["preferredIp"] = effective }
    return (profile ? "compileProfile" : "compileOutbound", payload)
  }

  /// What the selected server sends Direct under the saved settings (or `settings`) and the routing of its
  /// subscription, as the domain's v2 policy-aware `directSources` tells it; nil when that is not known.
  /// Honors Standard vs Strict kill-switch context (`strictKillSwitch`, `systemDnsUnavailable`), v2 `routesV2` /
  /// `policyRouting`, and live group selections when matching.
  func directSources(settings: IOSTunnelSettings? = nil) async -> [DirectSource]? {
    let effectiveSettings = settings ?? self.settings
    guard let nodeID = selectedID, let store = try? catalog(), let source = try? store.subscriptionID(nodeID: nodeID),
          let primaryOutbound = try? store.outbound(nodeID: nodeID),
          var payload = try? compilePayload(primaryOutbound, routes: store.routing.previewRoutes(subscriptionID: source),
            preference: store.ipPreference(nodeID: nodeID), port: effectiveSettings.socksPort, settings: effectiveSettings).payload
    else { return nil }
    payload["policyVersion"] = 1
    payload["strictKillSwitch"] = effectiveSettings.includeAllNetworks
    payload["systemDnsUnavailable"] = effectiveSettings.includeAllNetworks
    if let policy = store.routing.assignedProfilePolicy(subscriptionID: source) {
      guard let v2Payload = try? buildDirectSourcesPolicyV2Overlay(
        nodeID: nodeID,
        subscriptionID: source,
        policy: policy,
        settings: effectiveSettings,
        store: store
      ) else { return nil }
      payload.removeValue(forKey: "routes")
      payload["routesV2"] = v2Payload.routesV2
      var runtime = payload["runtime"] as? [String: Any] ?? [:]
      runtime["policyRouting"] = v2Payload.policyRouting
      runtime["udpSocketFlows"] = true
      payload["runtime"] = runtime
      if let liveState = v2Payload.liveState {
        payload["liveState"] = liveState
      }
    }
    payload["files"] = store.routing.geoFiles(subscriptionID: source)
    guard let body = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]) else { return nil }
    let key = Data(SHA256.hash(data: body))
    if let kept = directSourcesAnswer, kept.key == key { return kept.sources }
    directSourcesRequests += 1
    let answer: DirectSourcesData
    do {
      if let override = directSourcesDomainOverride {
        answer = try await override(payload)
      } else {
        answer = try await RoutingExplain.directSources(payload)
      }
    } catch { return nil }
    guard answer.policyVersion == 1 else { return nil }
    directSourcesAnswer = (key, answer.sources)
    return answer.sources
  }

  private func buildDirectSourcesPolicyV2Overlay(
    nodeID: String,
    subscriptionID: String,
    policy: RoutingPolicyDocument,
    settings: IOSTunnelSettings,
    store: SubscriptionStore
  ) throws -> (routesV2: [String: Any], policyRouting: [String: Any], liveState: [String: Any]?) {
    let groupsByID = Dictionary(uniqueKeysWithValues: store.routing.policyGroupsSnapshot().map { ($0.id, $0) })
    let routingSnapshot = store.routing.snapshot()
    let assignments = routingSnapshot["assignments"] as? [String: String] ?? [:]
    guard let profileID = assignments[subscriptionID],
          let workingText = try? store.routing.profileWorkingJSON(id: profileID),
          let workingProfile = try JSONSerialization.jsonObject(with: Data(workingText.utf8)) as? [String: Any],
          let legacyModel = try store.routing.previewRoutes(subscriptionID: subscriptionID) else {
      throw IOSAppError.invalidSettings
    }
    let managedLists = try store.routing.managedListStates(profileID: profileID)
    let builtinResponse = try RoutingDomainDecoder.request("mergeManagedRouting", payload: [
      "profile": workingProfile,
      "lists": [String: [String]](),
    ])
    let builtinModel = builtinResponse["routeModel"] as? [String: Any] ?? legacyModel
    var builtinByAction: [String: (domains: [String], ips: [String])] = [:]
    for rule in builtinModel["rules"] as? [[String: Any]] ?? [] {
      guard let action = rule["action"] as? String else { continue }
      builtinByAction[action] = (rule["domains"] as? [String] ?? [], rule["ips"] as? [String] ?? [])
    }

    var serverSlotByRef: [PolicyServerRef: UInt32] = [:]
    var serverPayloads: [[String: Any]] = []
    var groupSlotByID: [String: UInt32] = [:]
    var groupPayloads: [[String: Any]] = []

    func regServer(_ sRef: PolicyServerRef) throws -> UInt32 {
      if let slot = serverSlotByRef[sRef] { return slot }
      let outbound = try store.outbound(nodeID: sRef.nodeId)
      let ownPref = try store.ipPreference(nodeID: sRef.nodeId)
      let slot = UInt32(serverPayloads.count)
      serverSlotByRef[sRef] = slot
      serverPayloads.append(["slot": slot, "server": outbound, "preferredIp": ownPref ?? "automatic"])
      return slot
    }

    func regGroup(_ gid: String) throws -> UInt32 {
      if let slot = groupSlotByID[gid] { return slot }
      guard let group = groupsByID[gid], !group.members.isEmpty else { throw IOSAppError.invalidSettings }
      var members: [UInt32] = []
      for member in group.members {
        members.append(try regServer(member.server))
      }
      let slot = UInt32(groupPayloads.count)
      groupSlotByID[gid] = slot
      var entry: [String: Any] = ["slot": slot, "strategy": group.strategy.rawValue, "members": members]
      if group.strategy == .select, let sid = group.selectedMemberId,
         let pos = group.members.firstIndex(where: { $0.id == sid }) {
        entry["selected"] = UInt32(pos)
      }
      groupPayloads.append(entry)
      return slot
    }

    func encTarget(_ target: PolicyTarget) throws -> [String: Any] {
      switch target {
      case .block: return ["kind": "block"]
      case .direct: return ["kind": "direct"]
      case .proxy: return ["kind": "proxy"]
      case .server(let sRef): return ["kind": "server", "slot": try regServer(sRef)]
      case .group(let gid): return ["kind": "group", "slot": try regGroup(gid)]
      case .unavailable(let reason): return ["kind": "unavailable", "reason": reason.rawValue]
      }
    }

    var effectiveRules: [[String: Any]] = []
    for (idx, rule) in policy.rules.enumerated() {
      switch rule {
      case .builtin(let action):
        if let norm = builtinByAction[action], !norm.domains.isEmpty || !norm.ips.isEmpty {
          effectiveRules.append([
            "id": "builtin:\(action)", "target": ["kind": action],
            "domains": norm.domains, "ips": norm.ips,
            "origin": ["kind": "builtin", "action": action, "index": idx],
          ])
        }
      case .custom(let id, let domains, let ips, let target) where !domains.isEmpty || !ips.isEmpty:
        effectiveRules.append([
          "id": id, "target": try encTarget(target),
          "domains": domains, "ips": ips,
          "origin": ["kind": "custom", "index": idx],
        ])
      case .managed(let sid, let target):
        if let st = managedLists[sid], st["state"] as? String == "ready",
           let domains = st["domains"] as? [String], !domains.isEmpty {
          effectiveRules.append([
            "id": "managed:\(sid)", "target": try encTarget(target),
            "domains": domains, "ips": [String](),
            "origin": ["kind": "managed", "sourceId": sid, "index": idx],
          ])
        }
      default: break
      }
    }
    var model: [String: Any] = [
      "version": 2,
      "rules": effectiveRules,
      "fallbackAction": (legacyModel["fallbackAction"] as? String) ?? ((workingProfile["GlobalProxy"] as? String) == "false" ? "direct" : "proxy"),
      "domainStrategy": (legacyModel["domainStrategy"] as? String) ?? (workingProfile["DomainStrategy"] as? String) ?? "IPIfNonMatch",
    ]
    if let dns = legacyModel["dnsServers"] as? [Any], !dns.isEmpty { model["dnsServers"] = dns }
    if let hosts = legacyModel["staticHosts"] as? [String: Any], !hosts.isEmpty { model["staticHosts"] = hosts }
    if legacyModel["fakeDns"] as? Bool == true { model["fakeDns"] = true }
    if let dp = legacyModel["dnsPolicy"], !(dp is NSNull) { model["dnsPolicy"] = dp }

    let policyRouting: [String: Any] = [
      "version": TunnelPolicyRouting.supportedVersion,
      "revision": store.coordinatedRevision,
      "budgetClass": TunnelPolicyBudget.ios.budgetClass,
      "servers": serverPayloads,
      "groups": groupPayloads,
    ]
    var liveState: [String: Any]?
    if let snap = livePolicySnapshot,
       !policyRepairStatus.runningSnapshotDiverged,
       snap.groups.count == groupPayloads.count,
       snap.groups.enumerated().allSatisfy({ idx, group in
         let planned = groupPayloads[idx]
         return (planned["strategy"] as? String) == group.strategy
           && (planned["members"] as? [UInt32])?.count == group.members.count
       }) {
      liveState = ["groups": snap.directSourcesLiveStateGroups()]
    }
    return (model, policyRouting, liveState)
  }
  @ObservationIgnored private var directSourcesAnswer: (key: Data, sources: [DirectSource])?
  /// Requests that reached the domain, for tests.
  @ObservationIgnored private(set) var directSourcesRequests = 0

  /// What `directSources` answers from: the catalog, the selection, the routing, the settings, and live policy state.
  struct DirectSourcesKey: Equatable {
    let loaded: Bool
    let catalog: Int
    let settings: IOSTunnelSettings
    let liveSession: String?
    let liveRevision: UInt64?
    let liveSequence: UInt64?
    let diverged: Bool
  }
  func directSourcesKey(_ settings: IOSTunnelSettings? = nil) -> DirectSourcesKey {
    DirectSourcesKey(
      loaded: loaded,
      catalog: catalogRevision,
      settings: settings ?? self.settings,
      liveSession: livePolicySnapshot?.session,
      liveRevision: livePolicySnapshot?.revision,
      liveSequence: livePolicySnapshot?.policySequence,
      diverged: runningSnapshotDiverged
    )
  }

  static let strictDirectNoticeKey = "ElarniStrictDirectNoticeShown"
  /// After the update that brought the kill switch's levels: while the saved Strict meets a known answer with something
  /// going Direct, Home shows this warning until it is answered once (`answerStrictDirect`). Its own field: another
  /// notice never replaces it, and it goes with the level or the answer.
  private(set) var strictDirectNotice: String?
  func noteStrictDirect() async {
    guard loaded, settings.killSwitch == .strict, !defaults.bool(forKey: Self.strictDirectNoticeKey) else { strictDirectNotice = nil; return }
    let sources = await directSources()
    guard !Task.isCancelled else { return }
    strictDirectNotice = defaults.bool(forKey: Self.strictDirectNoticeKey) ? nil : settings.strictDirectWarning(sources)
  }
  /// Dismiss or Switch to Standard on Home: the warning was seen and is not said there again.
  func answerStrictDirect() { defaults.set(true, forKey: Self.strictDirectNoticeKey); strictDirectNotice = nil }

  /// The joined Wi-Fi network's name, or nil without one. iOS tells it to an app that holds the Access Wi-Fi Information
  /// entitlement and has a VPN configuration installed, which is Elarni once it has connected.
  func joinedWiFi() async -> String? {
#if DEBUG
    if isolation != nil {
      let args = ProcessInfo.processInfo.arguments
      return args.firstIndex(of: "--joined-wifi").flatMap { args.indices.contains($0 + 1) ? args[$0 + 1] : nil }
    }
#endif
    guard let name = await NEHotspotNetwork.fetchCurrent()?.ssid, !name.isEmpty else { return nil }
    return name
  }

  func saveSettings(_ next: IOSTunnelSettings) async throws {
    try next.validate()
    guard next != settings else { return }
    try await changingTunnel { [self] in
      let previous = settings
      var connectionSettings = next
      connectionSettings.onDemandEnabled = previous.onDemandEnabled
      connectionSettings.connectOnUntrustedWiFi = previous.connectOnUntrustedWiFi
      connectionSettings.trustedWiFiNetworks = previous.trustedWiFiNetworks
      connectionSettings.monitoringEnabled = previous.monitoringEnabled
      // A Custom DNS draft changes no connection while another DNS choice is in force.
      if next.profileDNSMode != "custom" && previous.profileDNSMode != "custom" {
        connectionSettings.customDNS = previous.customDNS
      }
      connectionSettings.protectOnFailure = previous.protectOnFailure
      // Policy/UI-only edits update preferences and On-Demand rules without tearing down an active VPN.
      let policyOnly = connectionSettings == previous
      guard policyOnly || vpn.connected || !vpn.active else { throw IOSAppError.busy }
      let wasConnected = vpn.connected
      let waiting = onDemandWaiting
      let previousPlan = vpn.savedPlan
      let willArmUntrustedWiFi = next.connectOnUntrustedWiFi == true && previous.connectOnUntrustedWiFi != true
      let nextUntrustedWiFiArmed = AppleProtectionPolicy.isUntrustedWiFiArmed(
        connectOnUntrustedWiFi: next.connectOnUntrustedWiFi == true,
        coordinatorArmed: commands.untrustedWiFiArmed || willArmUntrustedWiFi,
        intentConnected: commands.intent == .connected,
        recoveryEnabled: preferences.automation.enabled
      )
      let nextOnDemandWaiting = !vpn.active
        && (commands.intent == .connected && vpn.manager?.isOnDemandEnabled == true || nextUntrustedWiFiArmed)
      if policyOnly {
        let onDemandChanged = next.onDemandEnabled != previous.onDemandEnabled
          || next.connectOnUntrustedWiFi != previous.connectOnUntrustedWiFi
          || next.trustedWiFiNetworks != previous.trustedWiFiNetworks
          || next.retainsProtection != previous.retainsProtection
        // Failure protection keeps On Demand while the app wants to be connected, also over a tunnel that went down
        // by itself and left no rule to wait behind.
        let protectedWaiting = !vpn.active && commands.intent == .connected && next.retainsProtection
        let nextPlan: Data?
        if onDemandChanged, !vpn.active, waiting || nextOnDemandWaiting || protectedWaiting, let id = selectedID {
          nextPlan = try await makePlan(nodeID: id, settings: next)
        } else {
          nextPlan = nil
        }
        try Task.checkCancellation()
        if nextPlan != nil { vpn.updateStatus() }
        let currentPlan = vpn.savedPlan ?? previousPlan
        let isWaiting = onDemandWaiting
        if willArmUntrustedWiFi { commands.armUntrustedWiFi() }
        do {
          settings = next
          if onDemandChanged {
            if vpn.active, let existingPlan = currentPlan {
              try await vpn.persist(existingPlan, settings: next, allowOnDemand: commands.intent == .connected)
            } else if onDemandWaiting || protectedWaiting, let nextPlan {
              try await vpn.persist(nextPlan, settings: next, allowOnDemand: commands.intent == .connected)
            } else if !vpn.active {
              try await vpn.clearSavedPlan()
            }
          }
          try write(next, name: "ios-settings.json")
        } catch {
          settings = previous
          try Task.checkCancellation()
          if onDemandChanged, vpn.active || isWaiting || protectedWaiting {
            do {
              if let currentPlan {
                try await vpn.persist(currentPlan, settings: previous, allowOnDemand: commands.intent == .connected)
              } else if protectedWaiting, !vpn.active {
                // No plan was saved before: the rule this change armed goes with the plan it was armed over.
                try await vpn.clearSavedPlan()
              }
            } catch { throw IOSAppError.switchRestoreFailed }
          }
          throw error
        }
        return
      }
      // Build the candidate plan with `next` before mutating On Demand or disconnecting the active tunnel,
      // so a failing plan build leaves the active tunnel, Kill Switch, and On Demand untouched.
      let nextPlan: Data?
      if wasConnected || waiting || nextOnDemandWaiting, let id = selectedID {
        nextPlan = try await makePlan(nodeID: id, settings: next)
      } else {
        nextPlan = nil
      }
      try Task.checkCancellation()
      if nextPlan != nil { vpn.updateStatus() }
      guard vpn.connected || !vpn.active else { throw IOSAppError.busy }
      let isConnected = vpn.connected
      let isWaiting = onDemandWaiting
      let currentPlan = vpn.savedPlan ?? previousPlan
      if isConnected { try await vpn.disconnect() }
      if willArmUntrustedWiFi { commands.armUntrustedWiFi() }
      do {
        settings = next
        if isConnected, let nextPlan { try await vpn.connect(nextPlan, settings: next) }
        else if onDemandWaiting, let nextPlan {
          try await vpn.persist(nextPlan, settings: next, allowOnDemand: commands.intent == .connected)
        } else { try await vpn.clearSavedPlan() }
        try write(next, name: "ios-settings.json")
        recovery.invalidate(configuration: true)
      } catch {
        if let nextPlan, isConnected { noteRolledBackPlan(nextPlan, restored: currentPlan) }
        settings = previous
        try Task.checkCancellation()
        if isConnected, let currentPlan {
          do {
            try await vpn.replacePlan(currentPlan, settings: previous, running: nextPlan)
            try await vpn.persist(currentPlan, settings: previous, allowOnDemand: commands.intent == .connected)
          } catch { throw IOSAppError.switchRestoreFailed }
        } else if isWaiting, let currentPlan {
          do { try await vpn.persist(currentPlan, settings: previous, allowOnDemand: commands.intent == .connected) }
          catch { throw IOSAppError.switchRestoreFailed }
        }
        throw error
      }
    }
  }

  /// Saves the settings as they are when this save's turn in the command queue comes, with `change` applied, and
  /// returns them. Built from an earlier copy, a save that waited behind another would put that one's fields back.
  @discardableResult
  func saveSettings(changing change: (inout IOSTunnelSettings) -> Void) async throws -> IOSTunnelSettings {
    var next = settings; change(&next)
    try await saveSettings(next)
    return next
  }

  func updateCredentials(username: String, password: String) async throws {
    let store = try catalog()
    let ref = try store.storeInboundCredentials(username: username, password: password)
    var next = settings; next.inboundCredentialRef = ref; next.inboundAuthEnabled = true
    do {
      try await saveSettings(next)
      // Old references may still be named by an interrupted provider; retain them.
    } catch { if !vpn.active { store.removeInboundCredentials(ref: ref) }; throw error }
  }

  func savePreferences(_ next: IOSPreferences) throws {
    try validatePreferences(next)
    try write(next, name: "ios-preferences.json")
    if preferences.automation != next.automation {
      recoveryPlanChanged(edited: true)
      recovery.invalidate(configuration: true)
      if !next.automation.enabled { recovery.stop() }
      recoveryStatus = next.automation.enabled ? String(localized: "Ready while app is open") : String(localized: "Off")
      try saveEpisode()
    }
    preferences = next
  }

  /// What `savePreferences` requires; a settings page asks before it lets its draft be left.
  func validatePreferences(_ next: IOSPreferences) throws {
    guard next.version == 1, (1...168).contains(next.autoUpdateHours), (1...15).contains(next.probeTimeout),
          ["GET", "HEAD"].contains(next.probeMethod), next.probeMethod != "HEAD" || next.probeExpectedBody.isEmpty else { throw IOSAppError.invalidSettings }
    try AutomationConfiguration.Target(id: "manual", url: next.probeURL, expectedStatus: next.probeExpectedStatus, expectedBody: next.probeExpectedBody).validate()
    try next.automation.validate()
    if next.automation.enabled {
      guard recoverySelectionExists(next.automation),
            next.automation.policy == .fixed || (next.automation.targets.count == 2 && next.automation.nodeIDs.count > 1)
      else { throw IOSAppError.invalidRecovery }
    }
  }

  func setReminders(_ enabled: Bool) async throws {
    if enabled {
      guard try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) else { throw IOSAppError.notificationPermission }
    }
    var next = preferences; next.expiryReminders = enabled; try savePreferences(next)
    await refreshReminders(force: true)
  }

  private func refreshReminders(force: Bool = false) async {
    let center = UNUserNotificationCenter.current()
    let now = Date()
    let signature = "\(preferences.expiryReminders)|\(Calendar.current.startOfDay(for: now))|" + subscriptions.map { "\($0.id):\($0.expireSeconds ?? 0)" }.sorted().joined(separator: "|")
    guard signature != reminderSnapshot else { return }
    if !force, signature == reminderFailureSignature, let retryAfter = reminderRetryAfter, now < retryAfter {
      return
    }
    if signature != reminderFailureSignature {
      reminderBackoff = 0
      reminderRetryAfter = nil
    }
    var saved: [String: Double] = [:]
    var recorded: [String: Double]?
    do {
      saved = try read([String: Double].self, name: "ios-reminders.json") ?? [:]
      let plan = IOSExpiryReminders.plan(sources: subscriptions, enabled: preferences.expiryReminders, recorded: saved, now: now)
      let pending = await center.pendingNotificationRequests()
      let desired = Set((Array(plan.retained.keys) + plan.additions.map(\.id)).map { "elarni.expiry.\($0)" })
      center.removePendingNotificationRequests(withIdentifiers: pending.map(\.identifier).filter { $0.hasPrefix("elarni.expiry.") && !desired.contains($0) } + plan.removals.map { "elarni.expiry.\($0)" })
      var updated = plan.retained
      recorded = updated
      for reminder in plan.additions {
        let content = UNMutableNotificationContent(); content.title = String(localized: "Subscription expiry")
        content.body = String(localized: "Check your subscription in Elarni before it expires."); content.sound = .default
        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: reminder.delay, repeats: false)
        try await center.add(UNNotificationRequest(identifier: "elarni.expiry.\(reminder.id)", content: content, trigger: trigger))
        updated[reminder.id] = reminder.expiration
        recorded = updated
      }
      try write(updated, name: "ios-reminders.json")
      reminderSnapshot = signature
      reminderFailureSignature = nil
      reminderRetryAfter = nil
      reminderBackoff = 0
    } catch {
      if let recorded, recorded != saved {
        try? write(recorded, name: "ios-reminders.json")
      }
      reminderBackoff = reminderBackoff == 0 ? 30 : min(reminderBackoff * 2, 1_800)
      reminderRetryAfter = now.addingTimeInterval(reminderBackoff)
      if force || reminderFailureSignature != signature {
        notice = String(localized: "Expiry reminders could not be updated. Check notification access in iPhone Settings.")
      }
      reminderFailureSignature = signature
    }
  }

  private func activePlanSecretRefs() -> Set<String> {
    guard vpn.active, let data = vpn.savedPlan,
          let plan = try? JSONDecoder().decode(TunnelPlan.self, from: data) else { return [] }
    return plan.allSecretRefs
  }

  /// The sealed backup, and what to say once it is saved: the subscriptions it left out, or nil.
  func exportBackup(password: String) async throws -> (text: String, leftOut: String?) {
    let store = try catalog()
    if store.routing.hasV2PolicyState {
      let backup = try store.backupCatalogV2()
      let result = try await NativeAPI.perform("sealCatalogBackupV2", [
        "catalog": backup.document,
        "password": password,
        "policyGroupImportVersion": store.trustedPolicyGroupImportVersion,
      ])
      guard let text = result["text"] as? String else { throw IOSAppError.nativeFailure }
      return (text, Self.backupLeftOut(backup.excluded))
    }
    let backup = try store.backupCatalog()
    let result = try await NativeAPI.perform("sealCatalogBackup", ["catalog": backup.document, "password": password])
    guard let text = result["text"] as? String else { throw IOSAppError.nativeFailure }
    return (text, Self.backupLeftOut(backup.excluded))
  }

  /// What a saved backup left out and why, in one message, as on the desktop; nil when it left out nothing.
  static func backupLeftOut(_ excluded: [[String: String]]) -> String? {
    let forbidden = excluded.filter { $0["reason"] == "sharing_disabled" }.compactMap { $0["name"] }
    let unrefreshed = excluded.filter { $0["reason"] != "sharing_disabled" }.compactMap { $0["name"] }
    var parts: [String] = []
    if !forbidden.isEmpty {
      let names = forbidden.joined(separator: ", ")
      parts.append(String(localized: "Backup saved without \(forbidden.count) subscriptions: \(names). Their providers do not allow backups."))
    }
    if !unrefreshed.isEmpty {
      let names = unrefreshed.joined(separator: ", ")
      parts.append(forbidden.isEmpty
        ? String(localized: "Backup saved without \(unrefreshed.count) subscriptions: \(names). Update them once first.")
        : String(localized: "Also left out \(unrefreshed.count) subscriptions that were never updated: \(names). Update them once first."))
    }
    return parts.isEmpty ? nil : parts.joined(separator: " ")
  }

  func restoreBackup(text: String, password: String) async throws {
    guard !vpn.active, text.utf8.count <= 12 * 1024 * 1024 else { throw IOSAppError.busy }
    let store = try catalog()
    let envelopeVersion = try CatalogBackupEnvelope.envelopeVersion(text)
    // Open v1 or v2 without remapIds (v1 rejects remapIds: true); beginBackupRestore validates & remaps fresh IDs.
    let result = try await NativeAPI.perform("openCatalogBackupV2", [
      "text": text,
      "password": password,
      "policyGroupImportVersion": store.trustedPolicyGroupImportVersion,
    ])
    guard let payload = result["catalog"] as? [String: Any],
          let reportedVer = result["version"] as? NSNumber,
          CFGetTypeID(reportedVer) != CFBooleanGetTypeID(),
          reportedVer.doubleValue == Double(reportedVer.intValue),
          reportedVer.intValue == envelopeVersion else { throw SubscriptionError.invalidFeed }
    do {
      _ = try await store.beginBackupRestore(payload, expectedVersion: envelopeVersion)
      try await vpn.clearSavedPlan()
      var next = preferences; next.automation = AutomationConfiguration(); try savePreferences(next)
      try commands.persist(.disconnected); recovery.stop(); try saveEpisode()
      try store.finishBackupRestore()
      reload()
    } catch { try store.rollbackPublication(); throw error }
  }

  var coordinatedRevision: UInt64 { store?.coordinatedRevision ?? 0 }

  func pendingIdentityChangeDetails(forProfileID profileID: String? = nil) -> [[String: Any]] {
    store?.routing.pendingIdentityChangeDetails(forProfileID: profileID) ?? []
  }

  func policyGroups() -> [PolicyGroup] {
    store?.routing.policyGroupsSnapshot() ?? []
  }

  func routingPolicy(profileID: String) -> RoutingPolicyDocument? {
    store?.routing.profilePolicy(id: profileID)
  }

  func savePolicyGroup(_ group: PolicyGroup, expectedRevision: UInt64) throws {
    _ = try catalog().savePolicyGroup(group, expectedRevision: expectedRevision)
    bumpLivePolicySessionEpoch()
    reload()
  }

  func deletePolicyGroup(id: String, expectedRevision: UInt64) throws {
    _ = try catalog().deletePolicyGroup(id: id, expectedRevision: expectedRevision)
    bumpLivePolicySessionEpoch()
    reload()
  }

  func updateRoutingPolicy(profileID: String, policy: RoutingPolicyDocument?, expectedRevision: UInt64) throws {
    _ = try catalog().updateRoutingPolicy(profileID: profileID, policy: policy, expectedRevision: expectedRevision)
    bumpLivePolicySessionEpoch()
    reload()
  }

  func confirmRoutingTarget(_ confirmation: PolicyIdentityConfirmation) throws -> [String: Any] {
    let reply = try catalog().confirmRoutingTarget(confirmation)
    bumpLivePolicySessionEpoch()
    reload()
    return reply
  }

  func policyImpact(mutation: PolicyCatalogMutation) throws -> [String: Any] {
    try catalog().policyImpact(mutation: mutation)
  }

  func exportRoutingProfile(profileID: String, mode: String = "export", format: String = "json",
                            acceptLoss: Bool = false, allowManagedSnapshot: Bool = false) throws -> [String: Any] {
    try catalog().exportRoutingProfile(profileID: profileID, mode: mode, format: format,
                                       acceptLoss: acceptLoss, allowManagedSnapshot: allowManagedSnapshot)
  }

  // MARK: - Policy Editing Coordinator (PR 35A)

  /// Classifies a server outbound/profile for per-rule policy eligibility, matching Rust `compiler.rs` & `profile.rs`.
  nonisolated static func classifyServerOutbound(
    _ outbound: [String: Any],
    format: String,
    groupImportVersion: Int
  ) -> PolicyServerEligibility {
    if format == "telegram" { return .unsupported(reason: "telegram") }
    if let rawGroups = outbound["elarniGroups"] as? [[String: Any]], !rawGroups.isEmpty {
      var groupNames: Set<String> = []
      var optionsByGroup: [String: [String]] = [:]
      var hasAutomaticDisabled = false
      var hasAmbiguousGroup = false
      for group in rawGroups {
        guard let name = group["name"] as? String, !name.isEmpty,
              let options = group["options"] as? [String], !options.isEmpty else {
          return .ambiguous
        }
        let kind = (group["type"] as? String) ?? "select"
        groupNames.insert(name)
        optionsByGroup[name] = options
        if kind != "select" {
          if groupImportVersion == 0 { hasAutomaticDisabled = true }
          else { hasAmbiguousGroup = true }
        } else {
          let selected = (group["selected"] as? String) ?? ""
          if selected.isEmpty || !options.contains(selected) { hasAmbiguousGroup = true }
        }
      }
      // 3-color DFS cycle detection across elarniGroups before reporting ambiguity.
      var state: [String: Int] = [:] // 0 unvisited, 1 visiting, 2 visited
      func hasCycle(_ node: String) -> Bool {
        state[node] = 1
        for option in optionsByGroup[node] ?? [] where groupNames.contains(option) {
          if state[option] == 1 { return true }
          if state[option, default: 0] == 0 && hasCycle(option) { return true }
        }
        state[node] = 2
        return false
      }
      for name in groupNames where state[name, default: 0] == 0 {
        if hasCycle(name) { return .cycle }
      }
      if hasAutomaticDisabled { return .unsupported(reason: "automaticGroupDisabled") }
      if hasAmbiguousGroup { return .ambiguous }
    }

    let first: [String: Any]
    let allOutbounds: [[String: Any]]?
    if outbound["outbounds"] != nil {
      guard let outbounds = outbound["outbounds"] as? [[String: Any]], let head = outbounds.first else {
        return .ambiguous
      }
      first = head
      allOutbounds = outbounds
    } else {
      first = outbound
      allOutbounds = nil
    }

    let proto = (first["protocol"] as? String ?? "").lowercased()
    let nonClient: Set<String> = ["freedom", "blackhole", "dns", "loopback"]
    // Matches `is_client_protocol` in native/elarni-domain/src/compiler.rs:614.
    let supportedClients: Set<String> = [
      "vless", "vmess", "trojan", "shadowsocks", "socks", "http",
      "hysteria", "tuic", "shadowquic", "wireguard", "amneziawg",
    ]
    if nonClient.contains(proto) { return .ambiguous }
    guard supportedClients.contains(proto) else { return .unsupported(reason: "protocol") }
    if proto == "hysteria" {
      let version = ((first["settings"] as? [String: Any])?["version"] as? NSNumber)?.intValue
      if version != 2 { return .unsupported(reason: "protocol") }
    }

    // Check chained dependencies unconditionally before multi-server ambiguity, matching
    // `check_fixed_outbound_unchained` in native/elarni-domain/src/compiler.rs:3474-3522
    // (including XHTTP/SplitHTTP downloadSettings even when `penetrate == true`).
    if let chainedCheck = Self.classifyFixedOutboundUnchained(first) { return chainedCheck }
    if SubscriptionStore.outboundDialsThrough(outbound) { return .chained }

    // Multi-server ambiguity (`chooses_among_servers` in profile.rs:501).
    if let outbounds = allOutbounds, outbounds.count > 1 {
      let otherClientTags: Set<String> = Set(outbounds.dropFirst().compactMap { entry in
        guard let p = (entry["protocol"] as? String)?.lowercased(), supportedClients.contains(p),
              let tag = entry["tag"] as? String, !tag.isEmpty else { return nil }
        return tag
      })
      let rules = (outbound["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
      let chooses = rules.contains { rule in
        if let balancer = rule["balancerTag"] as? String, !balancer.isEmpty { return true }
        if let tag = rule["outboundTag"] as? String, otherClientTags.contains(tag) { return true }
        return false
      }
      if chooses { return .ambiguous }
    }
    return .eligible
  }

  /// Mirrors `check_fixed_outbound_unchained` in `native/elarni-domain/src/compiler.rs:3474-3522`.
  private nonisolated static func classifyFixedOutboundUnchained(_ raw: [String: Any]) -> PolicyServerEligibility? {
    func checkSockopt(_ value: Any?) -> PolicyServerEligibility? {
      guard let value, !(value is NSNull) else { return nil }
      guard let sock = value as? [String: Any] else { return .unsupported(reason: "malformed") }
      if let dp = sock["dialerProxy"], !(dp is NSNull) {
        guard let tag = dp as? String else { return .unsupported(reason: "malformed") }
        if !tag.isEmpty { return .chained }
      }
      return nil
    }
    func checkDownloadSettings(_ value: Any?) -> PolicyServerEligibility? {
      guard let value, !(value is NSNull) else { return nil }
      guard let dl = value as? [String: Any] else { return .unsupported(reason: "malformed") }
      if let res = checkSockopt(dl["sockopt"]) { return res }
      if let rawTLS = dl["tlsSettings"], !(rawTLS is NSNull) {
        guard let tls = rawTLS as? [String: Any] else { return .unsupported(reason: "malformed") }
        if let res = checkSockopt(tls["echSockopt"]) { return res }
      }
      return nil
    }
    if let rawStream = raw["streamSettings"], !(rawStream is NSNull) {
      guard let stream = rawStream as? [String: Any] else { return .unsupported(reason: "malformed") }
      if let res = checkSockopt(stream["sockopt"]) { return res }
      if let rawTLS = stream["tlsSettings"], !(rawTLS is NSNull) {
        guard let tls = rawTLS as? [String: Any] else { return .unsupported(reason: "malformed") }
        if let res = checkSockopt(tls["echSockopt"]) { return res }
      }
      for transportKey in ["xhttpSettings", "splithttpSettings"] {
        if let rawTransport = stream[transportKey], !(rawTransport is NSNull),
           let transport = rawTransport as? [String: Any] {
          if let res = checkDownloadSettings(transport["downloadSettings"]) { return res }
          if let extra = transport["extra"] as? [String: Any],
             let res = checkDownloadSettings(extra["downloadSettings"]) {
            return res
          }
        }
      }
    }
    if let rawProxy = raw["proxySettings"], !(rawProxy is NSNull) {
      guard let proxy = rawProxy as? [String: Any] else { return .unsupported(reason: "malformed") }
      if let rawTag = proxy["tag"], !(rawTag is NSNull) {
        guard let tag = rawTag as? String else { return .unsupported(reason: "malformed") }
        if !tag.isEmpty { return .chained }
      }
    }
    return nil
  }

  /// Classifies a catalog server reference from live store state (including hidden, missing, chained, ambiguous, cycle, unsupported).
  func classifyServerEligibility(_ ref: PolicyServerRef) -> PolicyServerEligibility {
    guard let store else { return .missing }
    let snap = store.snapshot()
    let rawSubs = snap["subscriptions"] as? [[String: Any]] ?? []
    guard let subRaw = rawSubs.first(where: { $0["id"] as? String == ref.subscriptionId }) else { return .missing }
    let sub = ServerSubscription(raw: subRaw)
    if sub.hiddenNodes.contains(where: { $0.id == ref.nodeId }) { return .hidden }
    guard let node = sub.nodes.first(where: { $0.id == ref.nodeId }) else { return .missing }
    if node.format == "telegram" { return .unsupported(reason: "telegram") }
    guard let outbound = try? store.outbound(nodeID: node.id) else {
      return .unsupported(reason: "unreadable")
    }
    return Self.classifyServerOutbound(
      outbound,
      format: node.format,
      groupImportVersion: store.trustedPolicyGroupImportVersion
    )
  }

  /// Captures ONE atomic catalog snapshot at a single `coordinatedRevision` for opening or reloading any policy editor,
  /// raw JSON editor, shared group editor, or repair sheet.
  func policyEditingSnapshot() -> PolicyEditingSnapshot {
    guard let store else {
      return PolicyEditingSnapshot(
        revision: 0, subscriptions: [], profiles: [], assignments: [:], policyGroups: [],
        profilePolicies: [:], pendingIdentityItems: [], unavailableRules: [],
        repairSummary: RoutingStore.PolicyRepairSummary(
          pendingIdentityChanges: 0, pendingIdentityChangeDetails: [], unavailableRules: 0, blockedGroups: 0, emptyGroups: 0
        ),
        serverChoices: [], policyGroupsEnabled: policyGroupsEnabled
      )
    }
    let rev = store.coordinatedRevision
    let subSnap = store.snapshot()
    let subs = (subSnap["subscriptions"] as? [[String: Any]] ?? []).map(ServerSubscription.init(raw:))
    let routeSnap = store.routing.snapshot()
    let profiles = (routeSnap["profiles"] as? [[String: Any]] ?? []).map(RoutingProfile.init(raw:))
    let assign = routeSnap["assignments"] as? [String: String] ?? [:]
    let groups = store.routing.policyGroupsSnapshot()
    var policiesByID: [String: RoutingPolicyDocument] = [:]
    for profile in profiles {
      if let pol = store.routing.profilePolicy(id: profile.id) { policiesByID[profile.id] = pol }
    }
    let summary = store.routing.policyRepairSummary()
    let groupCap = store.trustedPolicyGroupImportVersion

    // Build server choices with duplicate-name detection across all subscriptions.
    var nameCounts: [String: Int] = [:]
    for sub in subs {
      for node in sub.nodes {
        nameCounts[ServerLocation.displayName(for: node), default: 0] += 1
      }
    }
    var choices: [PolicyServerChoice] = []
    for sub in subs {
      for node in sub.nodes {
        let ref = PolicyServerRef(subscriptionId: sub.id, nodeId: node.id)
        let eligibility: PolicyServerEligibility
        if node.format == "telegram" {
          eligibility = .unsupported(reason: "telegram")
        } else if let outbound = try? store.outbound(nodeID: node.id) {
          eligibility = Self.classifyServerOutbound(outbound, format: node.format, groupImportVersion: groupCap)
        } else {
          eligibility = .unsupported(reason: "unreadable")
        }
        let display = ServerLocation.displayName(for: node)
        choices.append(PolicyServerChoice(
          ref: ref,
          name: display,
          subscriptionName: sub.name,
          protocolName: node.protocolName,
          transport: node.transport,
          security: node.security,
          location: ServerLocation.of(node),
          eligibility: eligibility,
          isDuplicateName: (nameCounts[display] ?? 0) > 1
        ))
      }
    }

    // Parse pending identity changes from the same revision.
    var pendingItems: [PolicyPendingIdentityItem] = []
    for (idx, raw) in summary.pendingIdentityChangeDetails.enumerated() {
      guard let rawLoc = raw["locator"],
            let locator = try? RoutingDomainDecoder.decodeJSONObject(PolicyBindingLocator.self, from: rawLoc),
            let rawCand = raw["candidateServer"],
            let candidate = try? RoutingDomainDecoder.decodeJSONObject(PolicyServerRef.self, from: rawCand),
            let digest = raw["candidateIdentityDigest"] as? String else { continue }
      let evidenceLabel = (raw["evidence"] as? [String: Any])?["label"] as? String ?? String(localized: "Previous server")
      let candidateLabel = (raw["candidateLabel"] as? String)
        ?? choices.first(where: { $0.ref == candidate })?.disambiguatedName
        ?? String(localized: "Server")
      let detected = (raw["detectedRevision"] as? NSNumber)?.uint64Value ?? rev
      let reason = raw["reason"] as? String ?? "identityChanged"
      pendingItems.append(PolicyPendingIdentityItem(
        id: "\(idx)-\(digest.prefix(12))",
        expectedRevision: rev,
        locator: locator,
        previousLabel: evidenceLabel,
        candidateServer: candidate,
        candidateIdentityDigest: digest,
        candidateLabel: candidateLabel,
        reason: reason,
        detectedRevision: detected
      ))
    }

    // Collect unavailable custom/managed rules across profiles.
    var unavailableItems: [PolicyUnavailableRuleItem] = []
    let pendingLocators = Set(pendingItems.map(\.locator))
    for profile in profiles {
      guard let pol = policiesByID[profile.id] else { continue }
      let sources = profile.managedSources
      for rule in pol.rules {
        switch rule {
        case .custom(let rid, let domains, let ips, .unavailable(let reason)):
          if pendingLocators.contains(.customRule(profileId: profile.id, ruleId: rid)) { continue }
          let summaryText = RoutingWords.join(domains + ips)
          unavailableItems.append(PolicyUnavailableRuleItem(
            id: "custom:\(profile.id):\(rid)",
            profileID: profile.id,
            profileName: profile.name,
            ruleKind: "custom",
            ruleID: rid,
            summary: summaryText.isEmpty ? String(localized: "Custom rule") : summaryText,
            reason: reason
          ))
        case .managed(let sid, .unavailable(let reason)):
          if pendingLocators.contains(.managedRule(profileId: profile.id, sourceId: sid)) { continue }
          let url = sources.first { $0["id"] as? String == sid }?["url"] as? String ?? sid
          unavailableItems.append(PolicyUnavailableRuleItem(
            id: "managed:\(profile.id):\(sid)",
            profileID: profile.id,
            profileName: profile.name,
            ruleKind: "managed",
            ruleID: sid,
            summary: RoutingWords.managedList(url),
            reason: reason
          ))
        default:
          break
        }
      }
    }

    return PolicyEditingSnapshot(
      revision: rev,
      subscriptions: subs,
      profiles: profiles,
      assignments: assign,
      policyGroups: groups,
      profilePolicies: policiesByID,
      pendingIdentityItems: pendingItems,
      unavailableRules: unavailableItems,
      repairSummary: summary,
      serverChoices: choices,
      policyGroupsEnabled: store.trustedPolicyGroupsEnabled
    )
  }

  /// Evaluates a routing draft's policy against iOS admission budgets (unique servers, reachable groups,
  /// members per group, rule count, and effective route model bytes) before saving.
  func evaluateDraftPolicyBudget(
    profileID: String?,
    profileObject: [String: Any],
    policy: RoutingPolicyDocument,
    groups: [PolicyGroup]? = nil
  ) -> PolicyBudgetSummary {
    let allGroups = groups ?? policyGroups()
    let groupsByID = Dictionary(uniqueKeysWithValues: allGroups.map { ($0.id, $0) })
    let managedLists = profileID.flatMap { try? store?.routing.managedListStates(profileID: $0) } ?? [:]

    var directServers: [PolicyServerRef] = []
    var seenGroupIDs: Set<String> = []
    var reachableGroups: [PolicyGroup] = []
    for rule in policy.rules {
      let target: PolicyTarget?
      switch rule {
      case .builtin: target = nil
      case .custom(_, _, _, let t): target = t
      case .managed(let sid, let t):
        if let state = managedLists[sid],
           state["state"] as? String == "ready",
           (state["domains"] as? [Any])?.isEmpty == true {
          continue
        }
        target = t
      }
      guard let target else { continue }
      switch target {
      case .server(let ref): directServers.append(ref)
      case .group(let gid):
        if seenGroupIDs.insert(gid).inserted, let g = groupsByID[gid] { reachableGroups.append(g) }
      default: break
      }
    }
    var uniqueRefs = Set(directServers)
    var maxMembers = 0
    for g in reachableGroups {
      maxMembers = max(maxMembers, g.members.count)
      for m in g.members { uniqueRefs.insert(m.server) }
    }
    let ruleCount = policy.rules.count
    let profileBytes = (try? JSONSerialization.data(withJSONObject: profileObject, options: [.sortedKeys]).count) ?? 0
    let policyBytes = (try? JSONEncoder().encode(policy).count) ?? 0
    let estimatedBytes = profileBytes + policyBytes

    var exceeded: (String, UInt64, UInt64)?
    if ruleCount > PolicyBudgetSummary.maxRules {
      exceeded = ("policyRules", UInt64(ruleCount), UInt64(PolicyBudgetSummary.maxRules))
    } else if reachableGroups.count > PolicyBudgetSummary.maxReachableGroups {
      exceeded = ("reachablePolicyGroups", UInt64(reachableGroups.count), UInt64(PolicyBudgetSummary.maxReachableGroups))
    } else if maxMembers > PolicyBudgetSummary.maxMembersPerGroup {
      exceeded = ("membersPerReachableGroup", UInt64(maxMembers), UInt64(PolicyBudgetSummary.maxMembersPerGroup))
    } else if uniqueRefs.count > PolicyBudgetSummary.maxUniqueServers {
      exceeded = ("additionalUniquePolicyServers", UInt64(uniqueRefs.count), UInt64(PolicyBudgetSummary.maxUniqueServers))
    } else if estimatedBytes > PolicyBudgetSummary.maxRouteModelBytes {
      exceeded = ("effectiveRouteModelBytes", UInt64(estimatedBytes), UInt64(PolicyBudgetSummary.maxRouteModelBytes))
    } else if let store {
      let sortedDirect = Array(Set(directServers)).sorted { ($0.subscriptionId, $0.nodeId) < ($1.subscriptionId, $1.nodeId) }
      let sortedAll = Array(uniqueRefs).sorted { ($0.subscriptionId, $0.nodeId) < ($1.subscriptionId, $1.nodeId) }
      let payload: [String: Any] = [
        "policyVersion": 1,
        "deviceClass": TunnelPolicyBudget.ios.budgetClass,
        "policyActive": true,
        "directPolicyServers": sortedDirect.map { ["subscriptionId": $0.subscriptionId, "nodeId": $0.nodeId] },
        "reachableGroups": reachableGroups.map { group in
          [
            "groupId": group.id,
            "members": group.members.map { ["subscriptionId": $0.server.subscriptionId, "nodeId": $0.server.nodeId] },
          ] as [String: Any]
        },
        "policyServers": sortedAll.map { ["server": ["subscriptionId": $0.subscriptionId, "nodeId": $0.nodeId]] },
        "effectiveRouteModel": ["payload": ["kind": "measuredBytes", "bytes": UInt64(estimatedBytes)]],
      ]
      if let reply = try? store.evaluatePolicyBudget(payload),
         reply["admitted"] as? Bool == false {
        let rejected = reply["rejected"] as? [String: Any]
        exceeded = (
          rejected?["dimension"] as? String ?? "policyBudget",
          (rejected?["actual"] as? NSNumber)?.uint64Value ?? 0,
          (rejected?["allowed"] as? NSNumber)?.uint64Value ?? 0
        )
      }
    }

    return PolicyBudgetSummary(
      uniqueServers: uniqueRefs.count,
      reachableGroups: reachableGroups.count,
      maxMembersInReachableGroup: maxMembers,
      ruleCount: ruleCount,
      estimatedRouteModelBytes: estimatedBytes,
      exceededDimension: exceeded?.0,
      actualValue: exceeded?.1,
      allowedValue: exceeded?.2
    )
  }

  private func validatePolicyTargetEligible(
    _ target: PolicyTarget,
    groupsByID: [String: PolicyGroup],
    allowExistingUnavailable: Bool = false
  ) throws {
    switch target {
    case .server(let ref):
      let eligibility = classifyServerEligibility(ref)
      guard eligibility.isEligible else { throw RoutingStoreError.policy(eligibility.domainError) }
    case .group(let gid):
      guard let group = groupsByID[gid] else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing"))
      }
      if !allowExistingUnavailable {
        guard !group.members.isEmpty else {
          throw RoutingStoreError.policy(PolicyDomainError(code: "policy_group_empty"))
        }
        guard group.blockedReason == nil else {
          throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "blockedReason"))
        }
      }
    case .unavailable:
      if !allowExistingUnavailable {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "unavailableTargetNotAllowed"))
      }
    case .block, .direct, .proxy:
      break
    }
  }

  private func validatePolicyTargetsEligible(
    _ policy: RoutingPolicyDocument,
    groups: [PolicyGroup],
    existingPolicy: RoutingPolicyDocument? = nil
  ) throws {
    guard policy.rules.count <= RoutingDraft.maxPolicyRules else {
      throw RoutingStoreError.policy(PolicyDomainError(
        code: "policy_budget_exceeded", reason: "policyBudgetExceeded",
        dimension: "policyRules", actual: UInt64(policy.rules.count), allowed: UInt64(RoutingDraft.maxPolicyRules)
      ))
    }
    let groupsByID = Dictionary(uniqueKeysWithValues: groups.map { ($0.id, $0) })
    var existingTargets: [String: PolicyTarget] = [:]
    if let existingPolicy {
      for rule in existingPolicy.rules {
        switch rule {
        case .custom(let id, _, _, let t): existingTargets["c:\(id)"] = t
        case .managed(let id, let t): existingTargets["m:\(id)"] = t
        case .builtin: break
        }
      }
    }
    for rule in policy.rules {
      let key: String?
      let target: PolicyTarget?
      switch rule {
      case .builtin: key = nil; target = nil
      case .custom(let id, _, _, let t): key = "c:\(id)"; target = t
      case .managed(let id, let t): key = "m:\(id)"; target = t
      }
      guard let target else { continue }
      let preservedExisting = key.flatMap { existingTargets[$0] } == target
      try validatePolicyTargetEligible(target, groupsByID: groupsByID, allowExistingUnavailable: preservedExisting)
    }
  }

  /// Saves a new or existing routing profile and optional local policy as ONE atomic journaled transaction
  /// under `expectedRevision`, synchronizing the tunnel ONCE on commit and preserving legacy v1 untouched
  /// when no edits occurred.
  @discardableResult
  func saveRoutingProfile(
    profileID: String?,
    content: String,
    policy: RoutingPolicyDocument?,
    expectedRevision: UInt64,
    discardRemovedPolicyRules: Bool = false
  ) async throws -> String {
    let parsedObj = (try? JSONSerialization.jsonObject(with: Data(content.utf8)) as? [String: Any]) ?? [:]
    var savedID = profileID ?? ""
    try await commitCoordinatedRouting(expectedRevision: expectedRevision) { store in
      let groups = store.routing.policyGroupsSnapshot()
      let existingPolicyForProfile = profileID.flatMap { store.routing.profilePolicy(id: $0) }
      if let policy {
        try self.validatePolicyTargetsEligible(policy, groups: groups, existingPolicy: existingPolicyForProfile)
        let budget = self.evaluateDraftPolicyBudget(profileID: profileID, profileObject: parsedObj, policy: policy, groups: groups)
        if !budget.isWithinBudget {
          throw RoutingStoreError.policy(PolicyDomainError(
            code: "policy_budget_exceeded",
            reason: "policyBudgetExceeded",
            dimension: budget.exceededDimension,
            actual: budget.actualValue,
            allowed: budget.allowedValue
          ))
        }
      }
      let jsonChanged: Bool
      if let profileID {
        let existingJSON = try store.routing.profileWorkingJSON(id: profileID)
        let existingObj = (try? JSONSerialization.jsonObject(with: Data(existingJSON.utf8)) as? [String: Any]) ?? [:]
        let existingNormalized = RoutingDraft(object: existingObj).composed()
        let candidateNormalized = RoutingDraft(object: parsedObj).composed()
        jsonChanged = !RoutingChanges.same(existingObj, parsedObj) && !RoutingChanges.same(existingNormalized, candidateNormalized)
      } else {
        jsonChanged = true
      }
      let existingHasPreservedRepair = policy.map { pol in
        guard let existing = existingPolicyForProfile else { return false }
        var existingByKey: [String: PolicyTarget] = [:]
        for r in existing.rules {
          switch r {
          case .custom(let id, _, _, let t): existingByKey["c:\(id)"] = t
          case .managed(let id, let t): existingByKey["m:\(id)"] = t
          case .builtin: break
          }
        }
        return pol.rules.contains { rule in
          let pair: (String, PolicyTarget)? = switch rule {
          case .custom(let id, _, _, let t): ("c:\(id)", t)
          case .managed(let id, let t): ("m:\(id)", t)
          case .builtin: nil
          }
          guard let (k, t) = pair, existingByKey[k] == t else { return false }
          switch t {
          case .unavailable: return true
          case .group(let gid): return groups.first(where: { $0.id == gid }).map { $0.members.isEmpty || $0.blockedReason != nil } == true
          default: return false
          }
        }
      } ?? false
      let staged = try store.stageProfileSave(
        profileID: profileID,
        content: content,
        policy: policy,
        applyPolicyUpdate: true,
        jsonChanged: jsonChanged,
        expectedRevision: expectedRevision,
        discardRemovedPolicyRules: discardRemovedPolicyRules,
        validationMode: existingHasPreservedRepair ? "trustedRepair" : "userEdit"
      )
      savedID = staged.profileID
      return (staged.stagedRouting, staged.changed)
    }
    return savedID
  }

  /// Saves raw portable JSON from `RoutingJSONEditor` at `expectedRevision` as ONE atomic journaled transaction,
  /// reconciling local policy bindings and validating the reconciled policy + measured budgets for ALL profiles
  /// (assigned or unassigned) before committing.
  func saveRoutingProfileJSON(
    profileID: String,
    content: String,
    expectedRevision: UInt64,
    discardRemovedPolicyRules: Bool = false
  ) async throws {
    try await commitCoordinatedRouting(expectedRevision: expectedRevision) { store in
      let staged = try store.stageProfileSave(
        profileID: profileID,
        content: content,
        policy: nil,
        applyPolicyUpdate: false,
        jsonChanged: true,
        expectedRevision: expectedRevision,
        discardRemovedPolicyRules: discardRemovedPolicyRules
      )
      return (staged.stagedRouting, staged.changed)
    }
  }

  /// Validates a `PolicyGroupDraft` (cap 16, member cap 4, non-empty, eligibility) and saves it at `expectedRevision`.
  /// Refuses silently recreating an existing group that was deleted concurrently.
  func saveEditedPolicyGroup(_ draft: PolicyGroupDraft, expectedRevision: UInt64) throws {
    let store = try catalog()
    guard store.coordinatedRevision == expectedRevision else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    let existingGroups = store.routing.policyGroupsSnapshot()
    if !draft.isNew && !existingGroups.contains(where: { $0.id == draft.id }) {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing", reason: "groupDeleted"))
    }
    let validated = try draft.validate(
      existingGroupCount: existingGroups.count,
      eligibility: classifyServerEligibility
    )
    try savePolicyGroup(validated, expectedRevision: expectedRevision)
  }

  /// Aggregates `routingPolicyImpact` across one or more catalog mutations at ONE single snapshot revision.
  func previewPolicyImpact(mutations: [PolicyCatalogMutation]) throws -> PolicyImpactPreview {
    let store = try catalog()
    let rev = store.coordinatedRevision
    let routeSnap = store.routing.snapshot()
    let profiles = (routeSnap["profiles"] as? [[String: Any]] ?? []).map(RoutingProfile.init(raw:))
    let profileByID = Dictionary(uniqueKeysWithValues: profiles.map { ($0.id, $0) })
    let groupByID = Dictionary(uniqueKeysWithValues: store.routing.policyGroupsSnapshot().map { ($0.id, $0) })

    var hasImpact = false
    var requiresResolution = false
    var blockingError: String?
    var rules: [PolicyImpactPreview.AffectedRuleItem] = []
    var seenRuleKeys: Set<String> = []
    var groupsByID: [String: PolicyImpactPreview.AffectedGroupItem] = [:]
    var assignmentKeys: Set<String> = []

    for mutation in mutations {
      let report = try store.policyImpact(mutation: mutation)
      if report["hasImpact"] as? Bool == true { hasImpact = true }
      if report["requiresResolution"] as? Bool == true { requiresResolution = true }
      if blockingError == nil, let code = report["blockingError"] as? String, !code.isEmpty { blockingError = code }

      for entry in report["affectedProfiles"] as? [[String: Any]] ?? [] {
        guard let pid = entry["profileId"] as? String else { continue }
        let name = profileByID[pid]?.name ?? pid
        let enabled = entry["enabled"] as? Bool ?? true
        for rule in entry["affectedRules"] as? [[String: Any]] ?? [] {
          let kind = rule["ruleKind"] as? String ?? "custom"
          let rid = rule["ruleId"] as? String
          let sid = rule["sourceId"] as? String
          let key = "\(pid):\(kind):\(rid ?? sid ?? "\(rule["position"] ?? 0)")"
          guard seenRuleKeys.insert(key).inserted else { continue }
          rules.append(PolicyImpactPreview.AffectedRuleItem(
            id: key,
            profileID: pid,
            profileName: name,
            profileEnabled: enabled,
            ruleKind: kind,
            ruleID: rid,
            sourceID: sid,
            referenceKind: rule["referenceKind"] as? String ?? "",
            consequence: rule["consequence"] as? String ?? "",
            requiresDecision: rule["requiresDecision"] as? Bool ?? false
          ))
        }
      }

      for entry in report["affectedGroups"] as? [[String: Any]] ?? [] {
        guard let gid = entry["groupId"] as? String else { continue }
        let groupName = groupByID[gid]?.name ?? gid
        let strategy = (entry["strategy"] as? String).flatMap(PolicyGroupStrategy.init(rawValue:))
          ?? groupByID[gid]?.strategy ?? .select
        let affectedCount = (entry["affectedMemberIds"] as? [Any])?.count ?? 0
        let remaining = entry["remainingMemberCount"] as? Int ?? 0
        let selectedAffected = entry["selectedMemberAffected"] as? Bool ?? false
        let wouldEmpty = entry["wouldEmptyGroup"] as? Bool ?? false
        let wouldBlock = entry["wouldBlockGroup"] as? Bool ?? false
        let consequence = entry["consequence"] as? String ?? ""
        if let prev = groupsByID[gid] {
          let totalAffected = min(groupByID[gid]?.members.count ?? (prev.affectedMemberCount + affectedCount),
                                  prev.affectedMemberCount + affectedCount)
          let totalRem = max(0, (groupByID[gid]?.members.count ?? 0) - totalAffected)
          groupsByID[gid] = PolicyImpactPreview.AffectedGroupItem(
            id: gid,
            groupName: groupName,
            strategy: strategy,
            affectedMemberCount: totalAffected,
            remainingMemberCount: totalRem,
            selectedMemberAffected: prev.selectedMemberAffected || selectedAffected,
            wouldEmptyGroup: totalRem == 0,
            wouldBlockGroup: prev.wouldBlockGroup || wouldBlock || totalRem == 0,
            consequence: totalRem == 0 ? "becomesEmptyBlocked" : (prev.selectedMemberAffected || selectedAffected ? "selectedMemberLostBlocked" : consequence)
          )
        } else {
          groupsByID[gid] = PolicyImpactPreview.AffectedGroupItem(
            id: gid,
            groupName: groupName,
            strategy: strategy,
            affectedMemberCount: affectedCount,
            remainingMemberCount: remaining,
            selectedMemberAffected: selectedAffected,
            wouldEmptyGroup: wouldEmpty,
            wouldBlockGroup: wouldBlock,
            consequence: consequence
          )
        }
      }

      for assign in report["affectedAssignments"] as? [[String: Any]] ?? [] {
        let sid = assign["subscriptionId"] as? String ?? ""
        let pid = assign["profileId"] as? String ?? ""
        assignmentKeys.insert("\(sid):\(pid)")
      }
    }

    return PolicyImpactPreview(
      revision: rev,
      hasImpact: hasImpact || !rules.isEmpty || !groupsByID.isEmpty,
      requiresResolution: requiresResolution,
      blockingError: blockingError,
      affectedRules: rules,
      affectedGroups: Array(groupsByID.values).sorted { $0.groupName.localizedStandardCompare($1.groupName) == .orderedAscending },
      affectedAssignmentCount: assignmentKeys.count
    )
  }

  /// Deletes a shared policy group together with all referencing profile rewrites inside ONE atomic
  /// journaled transaction under `expectedRevision`, synchronizing the tunnel once and rolling back on failure.
  func deletePolicyGroupWithResolution(
    id: String,
    expectedRevision: UInt64,
    resolution: PolicyDeleteResolution?
  ) async throws {
    try await commitCoordinatedRouting(expectedRevision: expectedRevision) { store in
      let routeSnap = store.routing.snapshot()
      let profiles = (routeSnap["profiles"] as? [[String: Any]] ?? []).map(RoutingProfile.init(raw:))
      let referencing = profiles.compactMap { profile -> (String, RoutingPolicyDocument)? in
        guard let pol = store.routing.profilePolicy(id: profile.id), pol.referencedGroupIDs.contains(id) else { return nil }
        return (profile.id, pol)
      }
      var rewrittenMap: [String: RoutingPolicyDocument] = [:]
      if !referencing.isEmpty {
        guard let resolution else {
          throw RoutingStoreError.policy(PolicyDomainError(code: "policy_group_in_use", reason: "groupReferencedByProfile"))
        }
        let replacement: PolicyTarget
        switch resolution {
        case .block: replacement = .block
        case .replaceWithServer(let ref): replacement = .server(ref)
        case .replaceWithTarget(let target): replacement = target
        }
        if case .group(let targetGID) = replacement, targetGID == id {
          throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "cannotReplaceWithDeletedGroup"))
        }
        let remainingGroups = store.routing.policyGroupsSnapshot().filter { $0.id != id }
        for (pid, pol) in referencing {
          var updated = pol
          updated.rules = pol.rules.map { rule in
            switch rule {
            case .custom(let rid, let d, let ips, .group(let gid)) where gid == id:
              return .custom(id: rid, domains: d, ips: ips, target: replacement)
            case .managed(let sid, .group(let gid)) where gid == id:
              return .managed(sourceId: sid, target: replacement)
            default:
              return rule
            }
          }
          try self.validatePolicyTargetsEligible(updated, groups: remainingGroups, existingPolicy: pol)
          let workingObj = (try? JSONSerialization.jsonObject(with: Data((try store.routing.profileWorkingJSON(id: pid)).utf8)) as? [String: Any]) ?? [:]
          let budget = self.evaluateDraftPolicyBudget(profileID: pid, profileObject: workingObj, policy: updated, groups: remainingGroups)
          if !budget.isWithinBudget {
            throw RoutingStoreError.policy(PolicyDomainError(
              code: "policy_budget_exceeded", reason: "policyBudgetExceeded",
              dimension: budget.exceededDimension, actual: budget.actualValue, allowed: budget.allowedValue
            ))
          }
          rewrittenMap[pid] = updated
        }
      }
      let staged = try store.stageDeletePolicyGroup(
        id: id,
        expectedRevision: expectedRevision,
        rewrittenProfiles: rewrittenMap
      )
      return (staged, true)
    }
  }

  /// Purely computes pre-delete policy group and profile rewrites without committing them to storage,
  /// so `SubscriptionStore.delete` / `deleteNodes` can apply them atomically inside the deletion transaction.
  private func buildServerDeletionRewrites(
    removedServerRefs: Set<PolicyServerRef>,
    removedSubscriptionID: String?,
    resolution: PolicyDeleteResolution,
    store: SubscriptionStore
  ) throws -> SubscriptionStore.PolicyPreDeleteRewrites {
    let groups = store.routing.policyGroupsSnapshot()
    let routeSnap = store.routing.snapshot()
    let profiles = (routeSnap["profiles"] as? [[String: Any]] ?? []).map(RoutingProfile.init(raw:))
    let matchesRemoved: (PolicyServerRef) -> Bool = { ref in
      removedServerRefs.contains(ref) || (removedSubscriptionID != nil && ref.subscriptionId == removedSubscriptionID)
    }

    switch resolution {
    case .block:
      // Rewrite directly-affected profile rules to explicit Block; group membership removal is handled
      // atomically by `store.delete` / `store.deleteNodes` reconciliation (including empty/blocked repair states).
      var rewrittenProfiles: [String: RoutingPolicyDocument] = [:]
      for profile in profiles where removedSubscriptionID == nil || profile.owner != removedSubscriptionID {
        guard let pol = store.routing.profilePolicy(id: profile.id) else { continue }
        var changed = false
        var updated = pol
        updated.rules = pol.rules.map { rule in
          switch rule {
          case .custom(let rid, let d, let ips, .server(let ref)) where matchesRemoved(ref):
            changed = true
            return .custom(id: rid, domains: d, ips: ips, target: .block)
          case .managed(let sid, .server(let ref)) where matchesRemoved(ref):
            changed = true
            return .managed(sourceId: sid, target: .block)
          default:
            return rule
          }
        }
        if changed { rewrittenProfiles[profile.id] = updated }
      }
      return SubscriptionStore.PolicyPreDeleteRewrites(groups: [], profilePolicies: rewrittenProfiles)

    case .replaceWithServer(let replacement), .replaceWithTarget(.server(let replacement)):
      guard !matchesRemoved(replacement) else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "replacementBeingDeleted"))
      }
      let eligibility = classifyServerEligibility(replacement)
      guard eligibility.isEligible else { throw RoutingStoreError.policy(eligibility.domainError) }

      // Rewrite affected shared groups (deduplicating if replacement is already a member).
      var rewrittenGroups: [PolicyGroup] = []
      for group in groups {
        guard group.members.contains(where: { matchesRemoved($0.server) }) else { continue }
        var nextMembers: [PolicyGroupMember] = []
        var existingReplacementMemberID: String? = group.members.first(where: { $0.server == replacement })?.id
        var nextSelected = group.selectedMemberId
        for member in group.members {
          if matchesRemoved(member.server) {
            if let existingID = existingReplacementMemberID {
              if nextSelected == member.id { nextSelected = existingID }
            } else {
              let replaced = PolicyGroupMember(id: member.id, server: replacement)
              nextMembers.append(replaced)
              existingReplacementMemberID = replaced.id
            }
          } else {
            nextMembers.append(member)
          }
        }
        var updated = group
        updated.members = nextMembers
        if updated.strategy == .select {
          if let sel = nextSelected, nextMembers.contains(where: { $0.id == sel }) {
            updated.selectedMemberId = sel
            updated.blockedReason = nil
          } else {
            updated.selectedMemberId = nextMembers.first?.id
            updated.blockedReason = updated.selectedMemberId == nil ? .missing : nil
          }
        } else {
          updated.selectedMemberId = nil
          updated.blockedReason = nextMembers.isEmpty ? .missing : nil
        }
        rewrittenGroups.append(updated)
      }

      // Rewrite directly-affected surviving profiles.
      var rewrittenProfiles: [String: RoutingPolicyDocument] = [:]
      for profile in profiles where removedSubscriptionID == nil || profile.owner != removedSubscriptionID {
        guard let pol = store.routing.profilePolicy(id: profile.id) else { continue }
        var changed = false
        var updated = pol
        updated.rules = pol.rules.map { rule in
          switch rule {
          case .custom(let rid, let d, let ips, .server(let ref)) where matchesRemoved(ref):
            changed = true
            return .custom(id: rid, domains: d, ips: ips, target: .server(replacement))
          case .managed(let sid, .server(let ref)) where matchesRemoved(ref):
            changed = true
            return .managed(sourceId: sid, target: .server(replacement))
          default:
            return rule
          }
        }
        if changed { rewrittenProfiles[profile.id] = updated }
      }
      return SubscriptionStore.PolicyPreDeleteRewrites(groups: rewrittenGroups, profilePolicies: rewrittenProfiles)

    case .replaceWithTarget:
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "unsupportedResolution"))
    }
  }

  func deleteServerWithResolution(
    _ node: ServerNode,
    expectedRevision: UInt64,
    resolution: PolicyDeleteResolution?
  ) async throws {
    try await deleteNodesWithResolution([node], expectedRevision: expectedRevision, resolution: resolution)
  }

  /// Atomically deletes/hides `values` together with any `resolution` rewrites inside ONE journaled
  /// `SubscriptionStore` transaction, synchronizing the tunnel once and rolling back the entire pre-rewrite
  /// catalog if deletion or tunnel synchronization fails.
  func deleteNodesWithResolution(
    _ values: [ServerNode],
    expectedRevision: UInt64,
    resolution: PolicyDeleteResolution?
  ) async throws {
    let ids = values.map(\.id)
    let refs = Set(values.map { PolicyServerRef(subscriptionId: $0.subscriptionID, nodeId: $0.id) })
    try await changingTunnel { [self] in
      let store = try catalog()
      guard store.coordinatedRevision == expectedRevision else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
      }
      let rewrites: SubscriptionStore.PolicyPreDeleteRewrites? = try resolution.map {
        try buildServerDeletionRewrites(removedServerRefs: refs, removedSubscriptionID: nil, resolution: $0, store: store)
      }
      let previous = vpn.savedPlan
      let wasConnected = vpn.connected
      let waiting = onDemandWaiting
      let reserveGroupMatch: Bool = try {
        guard let plan = previous.flatMap({ try? JSONDecoder().decode(TunnelPlan.self, from: $0) }),
              let group = plan.failover, group.reserve != nil else { return false }
        return try values.filter({ $0.format != "telegram" }).contains(where: {
          let ref = try store.outboundRef(nodeID: $0.id)
          return plan.secretRef == ref || group.servers.contains(ref)
        })
      }()
      var synchronized = false, mutated = false
      var attemptedPlan: Data?
      do {
        _ = try await store.deleteNodes(
          ids: ids,
          expectedRevision: expectedRevision,
          approvedImpact: resolution != nil,
          preDeleteRewrites: rewrites
        ) {
          let active = self.vpn.connected || self.onDemandWaiting
          if active, store.selectedNodeID() != nil {
            synchronized = true
            try await self.synchronize(onMutated: { mutated = true }, onPlanAttempted: { attemptedPlan = $0 })
          } else if !active, reserveGroupMatch {
            synchronized = true
            try await self.updateRecoveryPlan(automatic: false)
          }
        }
      } catch {
        if let attemptedPlan, wasConnected, mutated { noteRolledBackPlan(attemptedPlan, restored: previous) }
        try Task.checkCancellation()
        if synchronized, wasConnected, mutated, let previous {
          if !IOSVPNController.keptPreviousPlan(error) {
            try await vpn.replacePlan(previous, settings: settings, running: attemptedPlan)
            try await vpn.persist(previous, settings: settings, allowOnDemand: commands.intent == .connected)
          }
        } else if synchronized, waiting, let previous {
          try await vpn.persist(previous, settings: settings, allowOnDemand: commands.intent == .connected)
        } else if synchronized, !wasConnected, !waiting, reserveGroupMatch, let previous, vpn.savedPlan != previous {
          try await vpn.persist(previous, settings: settings, allowOnDemand: false)
        }
        reload()
        throw error
      }
      recoveryPlanChanged()
      if preferences.automation.nodeIDs.contains(where: ids.contains) {
        var next = preferences
        next.automation.nodeIDs.removeAll { ids.contains($0) }
        if next.automation.nodeIDs.count < 2 { next.automation.policy = .fixed }
        reload()
        try savePreferences(next)
      } else {
        reload()
      }
    }
  }

  /// Atomically deletes `source` together with any `resolution` rewrites inside ONE journaled
  /// `SubscriptionStore` transaction, rolling back the entire pre-rewrite catalog if deletion or tunnel sync fails.
  func deleteSubscriptionWithResolution(
    _ source: ServerSubscription,
    expectedRevision: UInt64,
    resolution: PolicyDeleteResolution?
  ) async throws {
    let store = try catalog()
    guard store.coordinatedRevision == expectedRevision else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    let rewrites: SubscriptionStore.PolicyPreDeleteRewrites? = try resolution.map {
      try buildServerDeletionRewrites(removedServerRefs: [], removedSubscriptionID: source.id, resolution: $0, store: store)
    }
    try await delete(
      source,
      expectedRevision: expectedRevision,
      approvedImpact: resolution != nil,
      preDeleteRewrites: rewrites
    )
    reload()
  }

  /// Repairs an unavailable custom or managed rule target in place at `expectedRevision`.
  func repairUnavailableRule(
    profileID: String,
    ruleKind: String,
    ruleID: String,
    replacement: PolicyTarget,
    expectedRevision: UInt64
  ) throws {
    let store = try catalog()
    guard store.coordinatedRevision == expectedRevision else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    guard var policy = store.routing.profilePolicy(id: profileID) else {
      throw RoutingStoreError.notFound
    }
    let groups = store.routing.policyGroupsSnapshot()
    let groupsByID = Dictionary(uniqueKeysWithValues: groups.map { ($0.id, $0) })
    try validatePolicyTargetEligible(replacement, groupsByID: groupsByID, allowExistingUnavailable: false)
    let originalPolicy = policy
    var replaced = false
    policy.rules = policy.rules.map { rule in
      switch rule {
      case .custom(let rid, let d, let ips, _) where ruleKind == "custom" && rid == ruleID:
        replaced = true
        return .custom(id: rid, domains: d, ips: ips, target: replacement)
      case .managed(let sid, _) where ruleKind == "managed" && sid == ruleID:
        replaced = true
        return .managed(sourceId: sid, target: replacement)
      default:
        return rule
      }
    }
    guard replaced else { throw RoutingStoreError.notFound }
    try validatePolicyTargetsEligible(policy, groups: groups, existingPolicy: originalPolicy)
    _ = try store.updateRoutingPolicy(
      profileID: profileID,
      policy: policy,
      expectedRevision: expectedRevision,
      validationMode: "trustedRepair"
    )
    reload()
  }

  func resetPreview(profileID: String) -> (hasPolicy: Bool, removedCustomRules: Int, removedManagedBindings: Int)? {
    guard let preview = try? store?.routing.resetPreview(id: profileID) else { return nil }
    return (
      preview["hasPolicy"] as? Bool == true,
      preview["removedCustomRules"] as? Int ?? 0,
      preview["removedManagedBindings"] as? Int ?? 0
    )
  }

  private static func parseExportPreview(_ raw: [String: Any]) -> RoutingExportPreview {
    let loss = raw["loss"] as? [String: Any] ?? [:]
    let exported = raw["exported"] as? [String: Any]
    return RoutingExportPreview(
      status: raw["status"] as? String ?? "notRepresentable",
      representable: raw["representable"] as? Bool ?? false,
      hasLoss: loss["hasLoss"] as? Bool ?? false,
      downgradedServerRules: loss["downgradedServerRules"] as? Int ?? 0,
      downgradedGroupRules: loss["downgradedGroupRules"] as? Int ?? 0,
      downgradedUnavailableRules: loss["downgradedUnavailableRules"] as? Int ?? 0,
      downgradedManagedRules: loss["downgradedManagedRules"] as? Int ?? 0,
      snapshottedManagedSources: loss["snapshottedManagedSources"] as? Int ?? 0,
      strippedUnknownFields: loss["strippedUnknownFields"] as? Int ?? 0,
      strippedSystemDNSDomains: loss["strippedSystemDnsDomains"] as? Int ?? 0,
      requiresLossConsent: loss["requiresLossConsent"] as? Bool ?? false,
      requiresManagedSnapshotConsent: loss["requiresManagedSnapshotConsent"] as? Bool ?? false,
      refusalCode: raw["refusalCode"] as? String,
      refusalReason: raw["refusalReason"] as? String,
      exportedContent: exported?["content"] as? String,
      exportedFormat: exported?["format"] as? String
    )
  }

  func previewRoutingExport(profileID: String, format: String = "json") throws -> RoutingExportPreview {
    let raw = try exportRoutingProfile(profileID: profileID, mode: "preview", format: format, acceptLoss: false, allowManagedSnapshot: false)
    return Self.parseExportPreview(raw)
  }

  func performRoutingExport(
    profileID: String,
    format: String = "json",
    acceptLoss: Bool,
    allowManagedSnapshot: Bool
  ) throws -> RoutingExportPreview {
    let raw = try exportRoutingProfile(
      profileID: profileID,
      mode: "export",
      format: format,
      acceptLoss: acceptLoss,
      allowManagedSnapshot: allowManagedSnapshot
    )
    return Self.parseExportPreview(raw)
  }

  struct LivePolicyMemberView: Identifiable, Equatable, Sendable {
    let slot: Int
    let memberID: String
    let label: String
    let serverRef: PolicyServerRef?
    let state: String
    let reason: String?
    let latencyMs: Int64?
    let sampleAgeMs: Int64?
    var id: String { "\(slot):\(memberID)" }
  }

  struct LivePolicyGroupView: Identifiable, Equatable, Sendable {
    let slot: Int
    let groupID: String
    let name: String
    let strategy: String
    let state: String
    let generation: UInt64
    let activeSlot: Int?
    let activeMemberID: String?
    let activeMemberLabel: String?
    let reason: String?
    let members: [LivePolicyMemberView]
    var id: String { "\(slot):\(groupID)" }
    var isBlockedOrLost: Bool {
      state == "blocked" || (strategy == "select" && activeSlot == nil)
    }
  }

  var hasActiveLivePolicyContext: Bool {
    savedPlanPolicyRevision() != nil || livePolicySnapshot != nil || livePolicyError != nil
      || policyRepairStatus.usingPreviousConfig || policyRepairStatus.runningSnapshotDiverged
  }

  /// Extracts `policy.revision` from a serialized v2 `TunnelPlan`, or `nil` for legacy/missing plans.
  static func policyRevision(in planData: Data?) -> UInt64? {
    guard let planData,
          let obj = try? JSONSerialization.jsonObject(with: planData) as? [String: Any],
          (obj["schemaVersion"] as? NSNumber)?.intValue == TunnelPlan.policySchemaVersion,
          let policy = obj["policy"] as? [String: Any] else { return nil }
    return PolicyLiveSnapshot.strictUInt64(policy["revision"])
  }

  /// Ensures any new selection/routing publication receives a revision strictly greater than every
  /// revision already activated on a tunnel in this session (even after a post-activation rollback).
  private var nextMinimumPolicyRevision: UInt64? {
    highestActivatedPolicyRevision > 0 ? highestActivatedPolicyRevision + 1 : nil
  }

  /// Verifies complete structural agreement between a decoded live snapshot and the installed
  /// `PolicyRevisionMapping` (group count/slots, strategy, every member slot, and active member slot).
  /// Any mismatch returns `nil` so callers fail closed to explicit `unknown` and disable live controls.
  private func validatedLiveMapping(for snapshot: PolicyLiveSnapshot) -> PolicyRevisionMapping? {
    guard let mapping = policyRevisionHistory.mapping(for: snapshot.revision) else {
      return (snapshot.groups.isEmpty && savedPlanPolicyRevision() == nil)
        ? PolicyRevisionMapping(policyRevision: snapshot.revision, groupsBySlot: [:], serversBySlot: [:], rulesBySlot: [:])
        : nil
    }
    guard snapshot.groups.count == mapping.groupsBySlot.count else { return nil }
    for group in snapshot.groups {
      guard let meta = mapping.groupsBySlot[group.slot],
            meta.strategy == group.strategy,
            group.members.count == meta.membersBySlot.count else {
        return nil
      }
      for member in group.members {
        guard meta.membersBySlot[member.slot] != nil else { return nil }
      }
      if let activeSlot = group.active {
        guard meta.membersBySlot[activeSlot] != nil else { return nil }
      }
    }
    return mapping
  }

  private static func isFailClosedLiveError(_ code: String) -> Bool {
    code == "policy_runtime_unsupported" || code == "policy_invalid"
  }

  private func isOlderSequence(_ candidate: PolicyLiveSnapshot, than current: PolicyLiveSnapshot?) -> Bool {
    guard let current, current.session == candidate.session, current.revision == candidate.revision else {
      return false
    }
    return candidate.policySequence < current.policySequence
  }

  private func failClosedLivePolicy(_ code: String) {
    livePolicySnapshot = nil
    livePolicyError = code
    bumpLivePolicySessionEpoch()
  }

  /// True when the tunnel is connected with an active policy context and live group status is unreadable,
  /// unknown-version, or structurally inconsistent with the installed revision mapping (fail-closed).
  var isLivePolicyUnknown: Bool {
    guard vpn.connected else { return false }
    if livePolicyError != nil { return true }
    if let snap = livePolicySnapshot {
      return validatedLiveMapping(for: snap) == nil
    }
    return false
  }

  func bumpLivePolicySessionEpoch() {
    livePolicySessionEpoch &+= 1
  }

  func clearLivePolicySessionState() {
    bumpLivePolicySessionEpoch()
    policyReplay.clear()
    policyReplayCatalogRevisions.removeAll()
    livePolicySnapshot = nil
    livePolicyError = nil
    negotiatedExtensionGroupImportVersion = 0
    runningPolicyPlanData = nil
    acknowledgedLiveRoutingRevision = nil
    policyRepairStatus.usingPreviousConfig = false
    policyRepairStatus.runningSnapshotDiverged = false
    policyRepairStatus.installedPolicyRevision = nil
    policyRepairStatus.divergenceReason = nil
  }

  /// Resolves live active policy groups strictly from `livePolicySnapshot` and its structurally verified
  /// `PolicyRevisionMapping` for `snapshot.revision` (never guessing or silently dropping unmapped slots).
  func activeLivePolicyGroups(forProfileID profileID: String? = nil) -> [LivePolicyGroupView] {
    guard vpn.connected, !isLivePolicyUnknown, let snap = livePolicySnapshot,
          let mapping = validatedLiveMapping(for: snap) else { return [] }
    let referencedIDs: Set<String>? = profileID.flatMap { store?.routing.profilePolicy(id: $0)?.referencedGroupIDs }
    var views: [LivePolicyGroupView] = []
    views.reserveCapacity(snap.groups.count)
    for group in snap.groups {
      guard let meta = mapping.groupsBySlot[group.slot] else { return [] }
      if let referencedIDs, !referencedIDs.isEmpty, !referencedIDs.contains(meta.groupID) { continue }
      var members: [LivePolicyMemberView] = []
      members.reserveCapacity(group.members.count)
      for member in group.members {
        guard let mMeta = meta.membersBySlot[member.slot] else { return [] }
        members.append(LivePolicyMemberView(
          slot: member.slot,
          memberID: mMeta.memberID,
          label: mMeta.serverLabel,
          serverRef: PolicyServerRef(subscriptionId: mMeta.subscriptionID, nodeId: mMeta.nodeID),
          state: member.state,
          reason: member.reason,
          latencyMs: member.latencyMs,
          sampleAgeMs: member.sampleAgeMs
        ))
      }
      let activeMeta: PolicyRevisionMapping.MemberMapping?
      if let activeSlot = group.active {
        guard let found = meta.membersBySlot[activeSlot] else { return [] }
        activeMeta = found
      } else {
        activeMeta = nil
      }
      views.append(LivePolicyGroupView(
        slot: group.slot,
        groupID: meta.groupID,
        name: meta.name,
        strategy: group.strategy,
        state: group.state,
        generation: group.generation,
        activeSlot: group.active,
        activeMemberID: activeMeta?.memberID,
        activeMemberLabel: activeMeta?.serverLabel,
        reason: group.reason,
        members: members
      ))
    }
    return views
  }

  /// Foreground reconciliation entry point: refreshes provider state, live policy group status,
  /// and active vs pending revision divergence banners.
  func reconcileForegroundState() async {
    await reconcileForegroundPolicyState(refreshProviderFirst: true)
  }

  private func reconcileForegroundPolicyState(refreshProviderFirst: Bool) async {
    if refreshProviderFirst { try? await vpn.refreshProvider() }
    guard vpn.connected else {
      if livePolicySnapshot != nil || livePolicyError != nil || policyRepairStatus.usingPreviousConfig || policyRepairStatus.runningSnapshotDiverged {
        clearLivePolicySessionState()
      }
      if let store {
        let summary = store.routing.policyRepairSummary()
        policyRepairSummary = summary
        policyRepairStatus.pendingCatalogRevision = store.coordinatedRevision
        policyRepairStatus.pendingIdentityChanges = summary.pendingIdentityChanges
        policyRepairStatus.unavailableRules = summary.unavailableRules
        policyRepairStatus.blockedGroups = summary.blockedGroups
        policyRepairStatus.emptyGroups = summary.emptyGroups
      }
      return
    }
    if hasActiveLivePolicyContext {
      _ = await refreshLivePolicyGroups()
    }
    reconcilePolicyDivergence()
  }

  func reconcilePolicyDivergence() {
    guard let store else { return }
    // Never latch transient mid-switch digest mismatches while a journaled selection/routing publication
    // is between `switchPlan` (which refreshes provider state) and `persist` + `finishPublication`.
    guard !store.publicationInProgress else { return }
    let summary = store.routing.policyRepairSummary()
    policyRepairSummary = summary
    policyRepairStatus.pendingCatalogRevision = store.coordinatedRevision
    policyRepairStatus.pendingIdentityChanges = summary.pendingIdentityChanges
    policyRepairStatus.unavailableRules = summary.unavailableRules
    policyRepairStatus.blockedGroups = summary.blockedGroups
    policyRepairStatus.emptyGroups = summary.emptyGroups
    let installedRev = livePolicySnapshot?.revision ?? savedPlanPolicyRevision()
    policyRepairStatus.installedPolicyRevision = installedRev

    guard vpn.connected, hasActiveLivePolicyContext else {
      negotiatedExtensionGroupImportVersion = 0
      policyRepairStatus.usingPreviousConfig = false
      policyRepairStatus.runningSnapshotDiverged = false
      policyRepairStatus.divergenceReason = nil
      return
    }
    if let caps = vpn.provider["policyCapabilities"] as? [String: Any],
       (caps["manifest"] as? Int) == 1,
       let extCap = caps["clashGroupImport"] as? Int {
      negotiatedExtensionGroupImportVersion = max(0, min(1, extCap))
    } else if vpn.provider["policyCapabilities"] != nil {
      negotiatedExtensionGroupImportVersion = 0
    } else {
      let capEpoch = livePolicySessionEpoch
      let expectedSession = livePolicySnapshot?.session
      Task { @MainActor [weak self] in
        guard let self, self.vpn.connected, self.hasActiveLivePolicyContext,
              self.livePolicySessionEpoch == capEpoch,
              self.livePolicySnapshot?.session == expectedSession else { return }
        let reply = try? await self.vpn.policyCapabilities()
        guard self.vpn.connected,
              self.hasActiveLivePolicyContext,
              self.livePolicySessionEpoch == capEpoch,
              self.livePolicySnapshot?.session == expectedSession else { return }
        if let reply,
           reply["code"] as? String == "ok",
           let caps = reply["capabilities"] as? [String: Any],
           (caps["manifest"] as? Int) == 1,
           let extCap = caps["clashGroupImport"] as? Int {
          self.negotiatedExtensionGroupImportVersion = max(0, min(1, extCap))
        } else {
          self.negotiatedExtensionGroupImportVersion = 0
        }
      }
    }
    let savedRev = savedPlanPolicyRevision()
    let acknowledgedRoutingRev = acknowledgedLiveRoutingRevision ?? installedRev ?? savedRev
    let reportedDigest = vpn.provider["configurationDigest"] as? String
    let digestMatchesSaved = vpn.savedPlan.map { providerMatchesPlan(reportedDigest, plan: $0) } ?? true
    let revDivergedFromSaved = (installedRev != nil && savedRev != nil && installedRev != savedRev)
    let pendingCatalogDiverged = (acknowledgedRoutingRev != nil && store.routing.persistedRoutingRevision > acknowledgedRoutingRev!)
    if summary.hasRepairs && (savedRev != nil || livePolicySnapshot != nil) {
      policyRepairStatus.usingPreviousConfig = true
      policyRepairStatus.runningSnapshotDiverged = true
      policyRepairStatus.divergenceReason = "policy_repair_required"
    } else if revDivergedFromSaved || (reportedDigest != nil && !(reportedDigest?.isEmpty ?? true) && !digestMatchesSaved) {
      policyRepairStatus.usingPreviousConfig = true
      policyRepairStatus.runningSnapshotDiverged = true
      policyRepairStatus.divergenceReason = policyRepairStatus.divergenceReason ?? "running_snapshot_diverged"
    } else if pendingCatalogDiverged {
      policyRepairStatus.usingPreviousConfig = true
      policyRepairStatus.runningSnapshotDiverged = true
      policyRepairStatus.divergenceReason = policyRepairStatus.divergenceReason ?? "pending_catalog_revision"
    } else {
      policyRepairStatus.usingPreviousConfig = false
      policyRepairStatus.runningSnapshotDiverged = false
      policyRepairStatus.runningCatalogRevision = store.coordinatedRevision
      policyRepairStatus.divergenceReason = nil
    }
  }

  func savedPlanPolicyRevision() -> UInt64? {
    Self.policyRevision(in: runningPolicyPlanData ?? vpn.savedPlan)
  }

  func providerMatchesPlan(_ reportedDigest: String?, plan: Data) -> Bool {
    guard let reportedDigest, !reportedDigest.isEmpty else { return false }
    if reportedDigest == Self.planDigest(plan) { return true }
    if let running = runningPolicyPlanData,
       reportedDigest == Self.planDigest(running),
       TunnelPlan.sameTopologyForLiveSelect(running, plan) {
      return true
    }
    if let saved = vpn.savedPlan,
       reportedDigest == Self.planDigest(saved),
       TunnelPlan.sameTopologyForLiveSelect(saved, plan) {
      return true
    }
    return false
  }

  func policyRepairState() -> [String: Any] {
    if let store {
      let summary = store.routing.policyRepairSummary()
      policyRepairStatus.pendingIdentityChanges = summary.pendingIdentityChanges
      policyRepairStatus.unavailableRules = summary.unavailableRules
      policyRepairStatus.blockedGroups = summary.blockedGroups
      policyRepairStatus.emptyGroups = summary.emptyGroups
      policyRepairStatus.pendingCatalogRevision = store.coordinatedRevision
      return policyRepairStatus.channelMap(pendingIdentityChangeDetails: summary.pendingIdentityChangeDetails)
    }
    return policyRepairStatus.channelMap()
  }

  func refreshLivePolicyGroups() async -> [String: Any] {
    let requestEpoch = livePolicySessionEpoch
    guard vpn.connected else {
      livePolicySnapshot = nil
      livePolicyError = nil
      return ["active": false, "unknown": false, "groups": [Any]()]
    }
    let raw: [String: Any]
    do { raw = try await vpn.readPolicyGroups() }
    catch {
      guard requestEpoch == livePolicySessionEpoch, vpn.connected else {
        return ["active": vpn.connected, "stale": true, "unknown": isLivePolicyUnknown, "groups": [Any]()]
      }
      failClosedLivePolicy("policy_session_changed")
      return ["active": true, "unknown": true, "error": "policy_session_changed", "groups": [Any]()]
    }
    guard requestEpoch == livePolicySessionEpoch, vpn.connected else {
      return ["active": vpn.connected, "stale": true, "unknown": isLivePolicyUnknown, "groups": [Any]()]
    }
    switch PolicyLiveSnapshot.decodeEnvelope(raw) {
    case .valid(let snapshot):
      // Monotonic policySequence fence: never allow a delayed earlier poll on the same session/revision
      // to overwrite a newer observed live snapshot.
      if isOlderSequence(snapshot, than: livePolicySnapshot), let current = livePolicySnapshot {
        return current.translatedMap(using: validatedLiveMapping(for: current))
      }
      guard let mapping = validatedLiveMapping(for: snapshot) else {
        let code = policyRevisionHistory.mapping(for: snapshot.revision) == nil ? "policy_revision_conflict" : "policy_invalid"
        failClosedLivePolicy(code)
        return ["active": true, "unknown": true, "error": code, "groups": [Any]()]
      }
      let sessionOrRevisionChanged: Bool
      if let previous = livePolicySnapshot {
        sessionOrRevisionChanged = (previous.session != snapshot.session || previous.revision != snapshot.revision)
      } else {
        sessionOrRevisionChanged = (policyReplay.session != nil && policyReplay.session != snapshot.session)
      }
      if sessionOrRevisionChanged {
        bumpLivePolicySessionEpoch()
      }
      if policyReplay.session != snapshot.session {
        policyReplayCatalogRevisions.removeAll()
      }
      policyReplay.syncSession(snapshot.session)
      livePolicySnapshot = snapshot
      livePolicyError = nil
      policyRepairStatus.installedPolicyRevision = snapshot.revision
      reconcilePolicyDivergence()
      return snapshot.translatedMap(using: mapping)
    case .unknown(let code):
      failClosedLivePolicy(code)
      return ["active": true, "unknown": true, "error": code, "groups": [Any]()]
    }
  }

  /// Selects a `select` policy group member live (when connected on a policy plan) or offline.
  /// Keeps catalog revision (`expectedRevision`) and live manifest revision (`expectedLiveRevision`)
  /// strictly separate so consecutive live selections `A -> B -> A` succeed without reconnecting,
  /// validates all live guards even on unchanged re-selection, and gates behind `isPolicyGroupsEnabled`.
  func selectPolicyMember(
    groupID: String,
    memberID: String,
    session: String? = nil,
    expectedRevision: UInt64? = nil,
    expectedLiveRevision: UInt64? = nil,
    expectedGroupGeneration: UInt64? = nil,
    requestID: String? = nil
  ) async throws -> [String: Any] {
    guard isPolicyGroupsEnabled else {
      throw PolicyLiveControlError.code("policy_runtime_unsupported")
    }
    let store = try catalog()
    let activePolicyPlan = vpn.connected && (savedPlanPolicyRevision() != nil || livePolicySnapshot != nil || isLivePolicyUnknown)

    if !activePolicyPlan {
      if expectedLiveRevision != nil || session != nil || expectedGroupGeneration != nil || requestID != nil {
        throw PolicyLiveControlError.code("policy_session_changed")
      }
      var arguments: [String: Any] = ["groupId": groupID, "memberId": memberID]
      if let expectedRevision { arguments["expectedRevision"] = expectedRevision }
      let parsed = try LivePolicyGuardValidator.parseSelect(arguments, liveSessionActive: false)
      let updated = try store.selectPolicyMember(
        groupID: parsed.groupID,
        memberID: parsed.memberID,
        expectedRevision: parsed.expectedRevision
      )
      bumpLivePolicySessionEpoch()
      reload()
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

    let liveRevArg = expectedLiveRevision ?? expectedRevision
    let catalogRevArg: UInt64? = expectedLiveRevision != nil ? expectedRevision : nil
    var arguments: [String: Any] = ["groupId": groupID, "memberId": memberID]
    if let session { arguments["session"] = session }
    if let liveRevArg { arguments["expectedRevision"] = liveRevArg }
    if let expectedGroupGeneration { arguments["expectedGroupGeneration"] = expectedGroupGeneration }
    if let requestID { arguments["requestId"] = requestID }
    // Always validate all live guards (`session`, `expectedLiveRevision`, `expectedGroupGeneration`, `requestId`)
    // unconditionally, even when re-selecting the already-selected member.
    let parsed = try LivePolicyGuardValidator.parseSelect(arguments, liveSessionActive: true)

    guard let policySession = parsed.session,
          let expectedLiveRev = parsed.expectedRevision,
          let expectedGen = parsed.expectedGroupGeneration,
          let reqID = parsed.requestID else {
      throw PolicyLiveControlError.code("policy_session_changed")
    }

    let logicalKey = PolicySelectionReplayCache.LogicalKey(
      session: policySession,
      expectedRevision: expectedLiveRev,
      expectedGroupGeneration: expectedGen,
      groupID: parsed.groupID,
      memberID: parsed.memberID
    )
    switch policyReplay.lookup(requestID: reqID, key: logicalKey) {
    case .conflict:
      throw PolicyLiveControlError.code("policy_invalid")
    case .compensated:
      throw PolicyLiveControlError.code("policy_revision_conflict")
    case .hit(let cachedJSON):
      if let recordedCat = policyReplayCatalogRevisions[reqID], let cat = catalogRevArg, recordedCat != cat {
        throw PolicyLiveControlError.code("policy_invalid")
      }
      guard var cached = try? JSONSerialization.jsonObject(with: cachedJSON) as? [String: Any] else {
        throw PolicyLiveControlError.code("policy_invalid")
      }
      cached["replayed"] = true
      return cached
    case .miss:
      break
    }

    // Validate optimistic catalog revision BEFORE mutating the live provider when supplied separately.
    if let catalogRevArg, store.coordinatedRevision != catalogRevArg {
      throw PolicyLiveControlError.code("policy_revision_conflict")
    }

    guard let mapping = policyRevisionHistory.mapping(for: expectedLiveRev) else {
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
    let requestEpoch = livePolicySessionEpoch

    let committedSnapshot: PolicyLiveSnapshot
    do {
      let raw = try await vpn.selectPolicyMember(
        session: policySession,
        revision: expectedLiveRev,
        expectedGroupGeneration: expectedGen,
        requestID: reqID,
        groupSlot: groupSlot,
        memberSlot: memberSlot
      )
      switch PolicyLiveSnapshot.decodeEnvelope(raw) {
      case .valid(let snap):
        guard validatedLiveMapping(for: snap) != nil else {
          if requestEpoch == livePolicySessionEpoch && vpn.connected { failClosedLivePolicy("policy_invalid") }
          throw PolicyLiveControlError.code("policy_invalid")
        }
        committedSnapshot = snap
      case .unknown(let code):
        if Self.isFailClosedLiveError(code), requestEpoch == livePolicySessionEpoch, vpn.connected {
          failClosedLivePolicy(code)
        }
        throw PolicyLiveControlError.code(code)
      }
    } catch let error as PolicyLiveControlError {
      throw error
    } catch {
      // Lost-reply recovery: verify fresh provider state before failing, failing closed on transport/unsupported/inconsistent replies.
      let freshRaw: [String: Any]
      do {
        freshRaw = try await vpn.readPolicyGroups()
      } catch {
        if requestEpoch == livePolicySessionEpoch, vpn.connected {
          failClosedLivePolicy("policy_session_changed")
        }
        throw PolicyLiveControlError.code("policy_session_changed")
      }
      let freshDecoded = PolicyLiveSnapshot.decodeEnvelope(freshRaw)
      guard case .valid(let fresh) = freshDecoded else {
        let code = if case .unknown(let err) = freshDecoded { err } else { "policy_invalid" }
        if Self.isFailClosedLiveError(code), requestEpoch == livePolicySessionEpoch, vpn.connected {
          failClosedLivePolicy(code)
        }
        throw PolicyLiveControlError.code(code)
      }
      guard validatedLiveMapping(for: fresh) != nil else {
        if requestEpoch == livePolicySessionEpoch && vpn.connected { failClosedLivePolicy("policy_invalid") }
        throw PolicyLiveControlError.code("policy_invalid")
      }
      guard requestEpoch == livePolicySessionEpoch, vpn.connected,
            !isOlderSequence(fresh, than: livePolicySnapshot),
            fresh.session == policySession,
            fresh.revision == expectedLiveRev,
            let freshGroup = fresh.groups.first(where: { $0.slot == groupSlot }),
            freshGroup.active == memberSlot,
            (freshGroup.generation > expectedGen
              || (previousSelectedID == parsed.memberID && freshGroup.generation == expectedGen)) else {
        if requestEpoch == livePolicySessionEpoch, vpn.connected,
           (fresh.session != policySession || fresh.revision != expectedLiveRev),
           !isOlderSequence(fresh, than: livePolicySnapshot) {
          bumpLivePolicySessionEpoch()
          if policyReplay.session != fresh.session {
            policyReplayCatalogRevisions.removeAll()
          }
          policyReplay.syncSession(fresh.session)
          livePolicySnapshot = fresh
          livePolicyError = nil
          policyRepairStatus.installedPolicyRevision = fresh.revision
          reconcilePolicyDivergence()
        }
        throw PolicyLiveControlError.code("policy_session_changed")
      }
      committedSnapshot = fresh
    }

    guard committedSnapshot.session == policySession else {
      throw PolicyLiveControlError.code("policy_session_changed")
    }
    // Guard against stale replayed snapshots BEFORE persisting the selection to the catalog.
    let verifiedSnapshot: PolicyLiveSnapshot
    switch PolicyLiveSnapshot.verifySelectResult(
      committedSnapshot,
      expectedSession: policySession,
      expectedRevision: expectedLiveRev,
      expectedGroupGeneration: expectedGen,
      groupSlot: groupSlot,
      memberSlot: memberSlot,
      previousSnapshot: livePolicySnapshot
    ) {
    case .verified:
      verifiedSnapshot = committedSnapshot
    case .stale:
      throw PolicyLiveControlError.code("policy_revision_conflict")
    case .needsFreshRead:
      guard requestEpoch == livePolicySessionEpoch, vpn.connected,
            (livePolicySnapshot == nil || (livePolicySnapshot?.session == policySession && livePolicySnapshot?.revision == expectedLiveRev)) else {
        throw PolicyLiveControlError.code("policy_session_changed")
      }
      let freshRaw: [String: Any]
      do {
        freshRaw = try await vpn.readPolicyGroups()
      } catch {
        if requestEpoch == livePolicySessionEpoch, vpn.connected {
          failClosedLivePolicy("policy_session_changed")
        }
        throw PolicyLiveControlError.code("policy_revision_conflict")
      }
      let freshDecoded = PolicyLiveSnapshot.decodeEnvelope(freshRaw)
      guard case .valid(let fresh) = freshDecoded else {
        let code = if case .unknown(let err) = freshDecoded { err } else { "policy_invalid" }
        if Self.isFailClosedLiveError(code), requestEpoch == livePolicySessionEpoch, vpn.connected {
          failClosedLivePolicy(code)
        }
        throw PolicyLiveControlError.code(code)
      }
      guard validatedLiveMapping(for: fresh) != nil else {
        if requestEpoch == livePolicySessionEpoch && vpn.connected { failClosedLivePolicy("policy_invalid") }
        throw PolicyLiveControlError.code("policy_invalid")
      }
      guard PolicyLiveSnapshot.confirmFreshSelect(
        fresh: fresh,
        committed: committedSnapshot,
        groupSlot: groupSlot,
        memberSlot: memberSlot
      ) else {
        if requestEpoch == livePolicySessionEpoch, vpn.connected,
           !isOlderSequence(fresh, than: livePolicySnapshot),
           (livePolicySnapshot == nil || (livePolicySnapshot?.session == policySession && livePolicySnapshot?.revision == expectedLiveRev)) {
          bumpLivePolicySessionEpoch()
          if policyReplay.session != fresh.session {
            policyReplayCatalogRevisions.removeAll()
          }
          policyReplay.syncSession(fresh.session)
          livePolicySnapshot = fresh
          livePolicyError = nil
          policyRepairStatus.installedPolicyRevision = fresh.revision
          reconcilePolicyDivergence()
        }
        throw PolicyLiveControlError.code("policy_revision_conflict")
      }
      verifiedSnapshot = fresh
    }

    // Fence successful select / `.needsFreshRead` confirmations against concurrent session or revision replacement
    // BEFORE persisting the selection to the catalog or writing to the replay cache.
    guard requestEpoch == livePolicySessionEpoch, vpn.connected,
          (livePolicySnapshot == nil || (livePolicySnapshot?.session == policySession && livePolicySnapshot?.revision == expectedLiveRev)) else {
      throw PolicyLiveControlError.code("policy_session_changed")
    }

    let routingRevBeforePersist = store.routing.persistedRoutingRevision
    let updatedGroup: PolicyGroup
    let updatedGroups: [PolicyGroup]
    do {
      if let injectFailure = liveSelectPersistenceFailure { try injectFailure() }
      let persisted = try store.selectPolicyMember(
        groupID: parsed.groupID,
        memberID: parsed.memberID,
        expectedRevision: catalogRevArg
      )
      updatedGroup = persisted.group
      updatedGroups = persisted.groups
    } catch {
      policyReplay.invalidate(requestID: reqID, key: logicalKey)
      policyReplayCatalogRevisions.remove(reqID)
      bumpLivePolicySessionEpoch()
      let compEpoch = livePolicySessionEpoch
      let prevSlot = previousSelectedID.flatMap { mapping.memberSlot(groupSlot: groupSlot, memberID: $0) }
        ?? livePolicySnapshot?.groups.first(where: { $0.slot == groupSlot })?.active
      if let prevSlot, prevSlot != memberSlot,
         let committedGroup = verifiedSnapshot.groups.first(where: { $0.slot == groupSlot }) {
        if let compRaw = try? await vpn.selectPolicyMember(
          session: verifiedSnapshot.session,
          revision: verifiedSnapshot.revision,
          expectedGroupGeneration: committedGroup.generation,
          requestID: "compensate-\(UUID().uuidString.lowercased())",
          groupSlot: groupSlot,
          memberSlot: prevSlot
        ) {
          switch PolicyLiveSnapshot.decodeEnvelope(compRaw) {
          case .valid(let compSnap):
            guard compEpoch == livePolicySessionEpoch, vpn.connected else { break }
            guard validatedLiveMapping(for: compSnap) != nil else {
              failClosedLivePolicy("policy_invalid")
              break
            }
            if compSnap.session == verifiedSnapshot.session,
               compSnap.revision == verifiedSnapshot.revision,
               compSnap.policySequence >= verifiedSnapshot.policySequence,
               !isOlderSequence(compSnap, than: livePolicySnapshot) {
              livePolicySnapshot = compSnap
              livePolicyError = nil
              bumpLivePolicySessionEpoch()
            } else {
              livePolicySnapshot = nil
              _ = await refreshLivePolicyGroups()
            }
          case .unknown(let code):
            if compEpoch == livePolicySessionEpoch, vpn.connected {
              if Self.isFailClosedLiveError(code) {
                failClosedLivePolicy(code)
              } else {
                livePolicySnapshot = nil
                _ = await refreshLivePolicyGroups()
              }
            }
          }
        } else if compEpoch == livePolicySessionEpoch, vpn.connected {
          livePolicySnapshot = nil
          _ = await refreshLivePolicyGroups()
        }
      } else if compEpoch == livePolicySessionEpoch, vpn.connected {
        _ = await refreshLivePolicyGroups()
      }
      throw error
    }

    if routingRevBeforePersist <= (acknowledgedLiveRoutingRevision ?? verifiedSnapshot.revision) {
      acknowledgedLiveRoutingRevision = store.routing.persistedRoutingRevision
    }
    if requestEpoch == livePolicySessionEpoch, vpn.connected,
       !isOlderSequence(verifiedSnapshot, than: livePolicySnapshot),
       (livePolicySnapshot == nil || (livePolicySnapshot?.session == verifiedSnapshot.session && livePolicySnapshot?.revision == verifiedSnapshot.revision)) {
      bumpLivePolicySessionEpoch()
      livePolicySnapshot = verifiedSnapshot
      livePolicyError = nil
      policyRepairStatus.installedPolicyRevision = verifiedSnapshot.revision
    }
    reload()
    let encodedGroup = try RoutingDomainDecoder.encodeJSONObject(updatedGroup)
    let encodedGroups = try RoutingDomainDecoder.encodeJSONArray(updatedGroups)
    let response: [String: Any] = [
      "revision": store.coordinatedRevision,
      "installedRevision": verifiedSnapshot.revision,
      "liveRevision": verifiedSnapshot.revision,
      "session": verifiedSnapshot.session,
      "policySequence": verifiedSnapshot.policySequence,
      "group": encodedGroup,
      "groups": encodedGroups,
      "policyGroups": encodedGroups,
      "liveStatus": verifiedSnapshot.translatedMap(using: mapping),
      "replayed": false,
    ]
    if policyReplay.session == nil || policyReplay.session == verifiedSnapshot.session,
       let data = try? JSONSerialization.data(withJSONObject: response, options: [.sortedKeys]) {
      policyReplay.record(requestID: reqID, key: logicalKey, responseJSON: data)
      if let catalogRevArg { policyReplayCatalogRevisions.record(requestID: reqID, revision: catalogRevArg) }
    }
    return response
  }

  /// UI entry point for selecting a `select` policy group member live (using separate catalog & live revisions) or offline.
  func selectPolicyMemberFromUI(groupID: String, memberID: String) async throws {
    guard isPolicyGroupsEnabled else {
      throw PolicyLiveControlError.code("policy_runtime_unsupported")
    }
    let activePolicyPlan = vpn.connected && (savedPlanPolicyRevision() != nil || livePolicySnapshot != nil || isLivePolicyUnknown)
    if activePolicyPlan {
      guard !isLivePolicyUnknown,
            let snap = livePolicySnapshot,
            let liveGroup = activeLivePolicyGroups().first(where: { $0.groupID == groupID }) else {
        throw PolicyLiveControlError.code(livePolicyError ?? "policy_session_changed")
      }
      _ = try await selectPolicyMember(
        groupID: groupID,
        memberID: memberID,
        session: snap.session,
        expectedRevision: coordinatedRevision,
        expectedLiveRevision: snap.revision,
        expectedGroupGeneration: liveGroup.generation,
        requestID: "ios-ui-\(UUID().uuidString.lowercased())"
      )
    } else {
      _ = try await selectPolicyMember(
        groupID: groupID,
        memberID: memberID,
        expectedRevision: coordinatedRevision
      )
    }
  }

  func checkPolicyGroup(_ arguments: [String: Any]) async throws -> [String: Any] {
    guard isPolicyGroupsEnabled else {
      throw PolicyLiveControlError.code("policy_runtime_unsupported")
    }
    // Rejects caller-supplied `url`, `target`, or any extra key strictly.
    let parsed = try LivePolicyGuardValidator.parseCheck(arguments)
    guard vpn.connected else { throw PolicyLiveControlError.code("policy_session_changed") }
    let requestEpoch = livePolicySessionEpoch
    // Unconditionally verify guards against a fresh native `readPolicyGroups()` snapshot (never cached).
    let freshRaw: [String: Any]
    do {
      freshRaw = try await vpn.readPolicyGroups()
    } catch {
      if requestEpoch == livePolicySessionEpoch, vpn.connected {
        failClosedLivePolicy("policy_session_changed")
      }
      throw PolicyLiveControlError.code("policy_session_changed")
    }
    guard requestEpoch == livePolicySessionEpoch, vpn.connected else {
      throw PolicyLiveControlError.code("policy_session_changed")
    }
    let freshResult = PolicyLiveSnapshot.decodeEnvelope(freshRaw)
    guard case .valid(let fresh) = freshResult else {
      let code = if case .unknown(let err) = freshResult { err } else { "policy_invalid" }
      failClosedLivePolicy(code)
      throw PolicyLiveControlError.code(code)
    }
    guard let mapping = validatedLiveMapping(for: fresh) else {
      let code = policyRevisionHistory.mapping(for: fresh.revision) == nil ? "policy_revision_conflict" : "policy_invalid"
      failClosedLivePolicy(code)
      throw PolicyLiveControlError.code(code)
    }
    guard !isOlderSequence(fresh, than: livePolicySnapshot) else {
      throw PolicyLiveControlError.code("policy_revision_conflict")
    }
    guard fresh.session == parsed.session else {
      throw PolicyLiveControlError.code("policy_session_changed")
    }
    guard fresh.revision == parsed.expectedRevision else {
      throw PolicyLiveControlError.code("policy_revision_conflict")
    }
    guard let groupSlot = mapping.groupSlot(for: parsed.groupID),
          let freshGroup = fresh.groups.first(where: { $0.slot == groupSlot }) else {
      throw PolicyLiveControlError.code("policy_invalid")
    }
    guard freshGroup.strategy == "fallback" || freshGroup.strategy == "url-test" else {
      throw PolicyLiveControlError.code("policy_strategy_unsupported")
    }
    guard freshGroup.generation == parsed.expectedGroupGeneration else {
      throw PolicyLiveControlError.code("policy_revision_conflict")
    }
    let reply: [String: Any]
    do {
      reply = try await vpn.checkPolicyGroup(
        session: parsed.session,
        revision: parsed.expectedRevision,
        expectedGroupGeneration: parsed.expectedGroupGeneration,
        groupSlot: groupSlot
      )
    } catch {
      if requestEpoch == livePolicySessionEpoch, vpn.connected {
        failClosedLivePolicy("policy_session_changed")
      }
      throw PolicyLiveControlError.code("policy_session_changed")
    }
    guard requestEpoch == livePolicySessionEpoch, vpn.connected else {
      throw PolicyLiveControlError.code("policy_session_changed")
    }
    switch PolicyLiveSnapshot.decodeEnvelope(reply) {
    case .valid(let updated):
      guard updated.session == parsed.session else {
        throw PolicyLiveControlError.code("policy_session_changed")
      }
      guard updated.revision == parsed.expectedRevision else {
        throw PolicyLiveControlError.code("policy_revision_conflict")
      }
      if let current = livePolicySnapshot {
        if current.session != parsed.session {
          throw PolicyLiveControlError.code("policy_session_changed")
        }
        if current.revision != parsed.expectedRevision {
          throw PolicyLiveControlError.code("policy_revision_conflict")
        }
      }
      guard let updatedMapping = validatedLiveMapping(for: updated) else {
        failClosedLivePolicy("policy_invalid")
        throw PolicyLiveControlError.code("policy_invalid")
      }
      if isOlderSequence(updated, than: livePolicySnapshot) {
        if let current = livePolicySnapshot, let currentMapping = validatedLiveMapping(for: current) {
          var stale = current.translatedMap(using: currentMapping)
          stale["stale"] = true
          return stale
        }
        throw PolicyLiveControlError.code("policy_revision_conflict")
      }
      bumpLivePolicySessionEpoch()
      livePolicySnapshot = updated
      livePolicyError = nil
      policyRepairStatus.installedPolicyRevision = updated.revision
      reconcilePolicyDivergence()
      return updated.translatedMap(using: updatedMapping)
    case .unknown(let code):
      if Self.isFailClosedLiveError(code) {
        failClosedLivePolicy(code)
      }
      throw PolicyLiveControlError.code(code)
    }
  }

  /// UI entry point for triggering a live automatic group health check (`fallback` / `url-test`).
  func checkPolicyGroupFromUI(groupID: String) async throws {
    guard isPolicyGroupsEnabled else {
      throw PolicyLiveControlError.code("policy_runtime_unsupported")
    }
    guard vpn.connected, !isLivePolicyUnknown,
          let snap = livePolicySnapshot,
          let liveGroup = activeLivePolicyGroups().first(where: { $0.groupID == groupID }) else {
      throw PolicyLiveControlError.code(livePolicyError ?? "policy_session_changed")
    }
    _ = try await checkPolicyGroup([
      "groupId": groupID,
      "session": snap.session,
      "expectedRevision": snap.revision,
      "expectedGroupGeneration": liveGroup.generation,
    ])
  }

  // MARK: - Unified v2 Rust Explain Payloads (`policyVersion: 1`, secret-free)

  private static func sanitizeExplainLabel(_ text: String, fallback: String) -> String {
    let stripped = String(text.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
      .trimmingCharacters(in: .whitespacesAndNewlines)
    guard !stripped.isEmpty else { return fallback }
    var out = ""
    for ch in stripped {
      let s = String(ch)
      if out.utf8.count + s.utf8.count > 256 { break }
      out += s
    }
    return out.isEmpty ? fallback : out
  }

  /// Linear single-pass memoized explain server catalog keyed by `(catalogRevision, coordinatedRevision,
  /// groupImportVersion)` so repeated explain calls never re-run `store.snapshot()` or re-read Keychain.
  private func cachedExplainServersPayload() -> [[String: Any]] {
    let coordRev = store?.coordinatedRevision ?? policyCatalogRevision
    let groupCap = store?.trustedPolicyGroupImportVersion ?? 0
    if let cached = cachedExplainCatalog,
       cached.catalogRevision == catalogRevision,
       cached.coordinatedRevision == coordRev,
       cached.groupImportVersion == groupCap {
      return cached.serversPayload
    }
    explainCatalogBuildCount += 1
    var seenRefs: Set<PolicyServerRef> = []
    var serversPayload: [[String: Any]] = []
    for sub in subscriptions {
      let subLabel = Self.sanitizeExplainLabel(sub.name, fallback: "Subscription")
      for node in sub.nodes {
        let ref = PolicyServerRef(subscriptionId: sub.id, nodeId: node.id)
        guard seenRefs.insert(ref).inserted else { continue }
        let eligibility: PolicyServerEligibility
        if node.format == "telegram" {
          eligibility = .unsupported(reason: "telegram")
        } else if let outbound = try? store?.outbound(nodeID: node.id) {
          eligibility = Self.classifyServerOutbound(outbound, format: node.format, groupImportVersion: groupCap)
        } else {
          eligibility = .unsupported(reason: "unreadable")
        }
        let eligString: String = switch eligibility {
        case .eligible: "eligible"
        case .chained: "chained"
        case .ambiguous: "ambiguous"
        case .cycle: "groupCycle"
        case .hidden, .unsupported, .missing: "ineligible"
        }
        serversPayload.append([
          "server": ["subscriptionId": sub.id, "nodeId": node.id],
          "label": Self.sanitizeExplainLabel(node.name, fallback: "Server"),
          "sourceLabel": subLabel,
          "hidden": false,
          "eligibility": eligString,
          "carriesUdp": node.protocolName.uppercased() != "HTTP",
        ])
      }
      for hidden in sub.hiddenNodes {
        let ref = PolicyServerRef(subscriptionId: sub.id, nodeId: hidden.id)
        guard seenRefs.insert(ref).inserted else { continue }
        serversPayload.append([
          "server": ["subscriptionId": sub.id, "nodeId": hidden.id],
          "label": Self.sanitizeExplainLabel(hidden.name, fallback: "Server"),
          "sourceLabel": subLabel,
          "hidden": true,
          "eligibility": "ineligible",
          "carriesUdp": true,
        ])
      }
    }
    cachedExplainCatalog = CachedExplainCatalog(
      catalogRevision: catalogRevision,
      coordinatedRevision: coordRev,
      groupImportVersion: groupCap,
      serversPayload: serversPayload
    )
    return serversPayload
  }

  private func buildExplainCatalogAndRuntime(isViewedOnly: Bool) -> (catalog: [String: Any], runtimeSnapshot: [String: Any]?) {
    let serversPayload = cachedExplainServersPayload()
    let groups = store?.routing.policyGroupsSnapshot() ?? policyGroupsList
    let encodedGroups = (try? RoutingDomainDecoder.encodeJSONArray(groups)) ?? []
    var catalogObj: [String: Any] = [:]
    if !serversPayload.isEmpty { catalogObj["servers"] = serversPayload }
    if !encodedGroups.isEmpty { catalogObj["groups"] = encodedGroups }

    var runtimeObj: [String: Any]?
    if vpn.connected, !isViewedOnly, !isLivePolicyUnknown,
       let snap = livePolicySnapshot,
       let mapping = validatedLiveMapping(for: snap) {
      let catalogGroupsByID = Dictionary(uniqueKeysWithValues: groups.map { ($0.id, $0) })
      var rtGroups: [[String: Any]] = []
      for group in snap.groups {
        guard let meta = mapping.groupsBySlot[group.slot],
              let catGroup = catalogGroupsByID[meta.groupID] else { continue }
        let catMemberIDs = Set(catGroup.members.map(\.id))
        var rtMembers: [[String: Any]] = []
        var membersValid = true
        for member in group.members {
          guard let mMeta = meta.membersBySlot[member.slot], catMemberIDs.contains(mMeta.memberID) else {
            membersValid = false; break
          }
          var row: [String: Any] = ["memberId": mMeta.memberID, "state": member.state]
          if let reason = member.reason { row["reason"] = reason }
          if let lat = member.latencyMs { row["latencyMs"] = lat }
          if let age = member.sampleAgeMs { row["sampleAgeMs"] = age }
          rtMembers.append(row)
        }
        guard membersValid else { continue }
        var gRow: [String: Any] = [
          "groupId": meta.groupID,
          "generation": group.generation,
          "state": group.state,
          "members": rtMembers,
        ]
        if let activeSlot = group.active {
          guard let activeMeta = meta.membersBySlot[activeSlot], catMemberIDs.contains(activeMeta.memberID) else { continue }
          gRow["activeMemberId"] = activeMeta.memberID
        }
        if let reason = group.reason { gRow["reason"] = reason }
        rtGroups.append(gRow)
      }
      runtimeObj = [
        "version": 1,
        "revision": snap.revision,
        "policySequence": snap.policySequence,
        "usingPreviousConfig": usingPreviousConfig,
        "groups": rtGroups,
      ]
    }
    return (catalogObj, runtimeObj)
  }

  private func buildDefaultProxyMeta() -> [String: Any] {
    var meta: [String: Any] = [
      "kind": selected?.serverRouting == true ? "providerProfile" : "node",
      "carriesUdp": selected?.protocolName.uppercased() != "HTTP",
    ]
    if let sel = selected {
      meta["label"] = Self.sanitizeExplainLabel(sel.name, fallback: "Server")
    }
    if let sub = selectedSubscription {
      meta["sourceLabel"] = Self.sanitizeExplainLabel(sub.name, fallback: "Subscription")
    }
    return meta
  }

  func policyOverviewPayload(profile: RoutingProfile, isViewedOnly: Bool) -> [String: Any] {
    let built = buildExplainCatalogAndRuntime(isViewedOnly: isViewedOnly)
    var payload: [String: Any] = [
      "policyVersion": 1,
      "profile": profile.json,
      "files": profile.explainFiles.payload,
      "defaultProxy": buildDefaultProxyMeta(),
      "serverCarriesUdp": selected?.protocolName.uppercased() != "HTTP",
      "systemDnsUnavailable": settings.includeAllNetworks,
      "validationMode": "trustedRepair",
    ]
    if let policy = store?.routing.profilePolicy(id: profile.id),
       let encodedPolicy = try? RoutingDomainDecoder.encodeJSONObject(policy) {
      payload["policy"] = encodedPolicy
    }
    if !built.catalog.isEmpty { payload["catalog"] = built.catalog }
    if let managed = try? store?.routing.managedListStates(profileID: profile.id), !managed.isEmpty {
      payload["managedLists"] = managed
    }
    if let rt = built.runtimeSnapshot { payload["runtimeSnapshot"] = rt }
    return payload
  }

  func policyCheckPayload(
    profile: RoutingProfile?,
    isViewedOnly: Bool,
    target: String,
    routes: RoutingNetworkRoutes?
  ) -> [String: Any] {
    let built = buildExplainCatalogAndRuntime(isViewedOnly: isViewedOnly)
    var payload: [String: Any] = [
      "policyVersion": 1,
      "files": (profile?.explainFiles ?? RoutingFiles()).payload,
      "target": target,
      "defaultProxy": buildDefaultProxyMeta(),
      "serverCarriesUdp": selected?.protocolName.uppercased() != "HTTP",
      "systemDnsUnavailable": settings.includeAllNetworks,
      "validationMode": "trustedRepair",
    ]
    if let routes { payload["routes"] = routes.payload }
    if let profile {
      payload["profile"] = profile.json
      if let policy = store?.routing.profilePolicy(id: profile.id),
         let encodedPolicy = try? RoutingDomainDecoder.encodeJSONObject(policy) {
        payload["policy"] = encodedPolicy
      }
      if let managed = try? store?.routing.managedListStates(profileID: profile.id), !managed.isEmpty {
        payload["managedLists"] = managed
      }
    }
    if !built.catalog.isEmpty { payload["catalog"] = built.catalog }
    if let rt = built.runtimeSnapshot { payload["runtimeSnapshot"] = rt }
    return payload
  }

  /// Lightweight scalar overview identity safe to evaluate inside SwiftUI `body` (zero FFI payloads,
  /// zero `store.snapshot()`, and zero Keychain reads).
  func policyOverviewCacheKey(profile: RoutingProfile, isViewedOnly: Bool) -> RoutingExplainCache.PolicyKey {
    let activeLive = vpn.connected && !isViewedOnly && !isLivePolicyUnknown
    let snap = activeLive ? livePolicySnapshot : nil
    return RoutingExplainCache.PolicyKey(
      profileID: profile.id,
      profileJSON: profile.json,
      files: profile.explainFiles,
      isViewedOnly: isViewedOnly,
      catalogRevision: catalogRevision,
      coordinatedRevision: store?.coordinatedRevision ?? policyCatalogRevision,
      selectedID: selectedID,
      serverCarriesUdp: selected?.protocolName.uppercased() != "HTTP",
      serverRouting: selected?.serverRouting == true,
      systemDNSUnavailable: settings.includeAllNetworks,
      liveSession: snap?.session,
      liveRevision: snap?.revision,
      livePolicySequence: snap?.policySequence,
      liveUnknown: vpn.connected && !isViewedOnly && isLivePolicyUnknown,
      usingPreviousConfig: vpn.connected && !isViewedOnly && usingPreviousConfig
    )
  }

  func loadPolicyOverview(profile: RoutingProfile, isViewedOnly: Bool) async throws -> PolicyOverviewData {
    try await RoutingExplain.policyOverview(policyOverviewPayload(profile: profile, isViewedOnly: isViewedOnly))
  }

  func checkPolicyRoute(
    profile: RoutingProfile?,
    isViewedOnly: Bool,
    target: String,
    routes: RoutingNetworkRoutes?
  ) async throws -> PolicyCheckData {
    try await RoutingExplain.policyCheck(
      policyCheckPayload(profile: profile, isViewedOnly: isViewedOnly, target: target, routes: routes)
    )
  }

  func readConnections(epoch: Int64 = 0, after: UInt64 = 0) async throws -> [String: Any] {
    guard vpn.connected else { return ["epoch": 0, "seq": 0, "connections": [Any]()] }
    let raw = try await vpn.connections(epoch: epoch, after: after)
    return policyRevisionHistory.enrichConnections(raw)
  }

  func repair() async throws {
    guard !vpn.active else { throw IOSAppError.busy }
    bridgeRestartFailed = false
    rolledBackPlanDigests.removeAll()
    try await vpn.removePlan()
    try commands.persist(.disconnected)
    recovery.stop(); try saveEpisode()
    if let store, store.runtimeReconciliationRequired { try store.finishRuntimeReconciliation() }
    if !loaded { await start() }
    notice = String(localized: "VPN configuration removed. Connect to create it again.")
  }

  static let logLevels = ["none", "error", "warning", "info", "debug"]
  /// Shared with the extension: the level it applies and the lines it kept when it last stopped.
  var logsDirectory: URL? { directory?.appendingPathComponent("Logs", isDirectory: true) }

  var logLevel: String {
    guard let url = logsDirectory?.appendingPathComponent("level"),
          let level = try? String(contentsOf: url, encoding: .utf8), Self.logLevels.contains(level) else { return "warning" }
    return level
  }

  private static func excludeFromBackup(_ url: URL) {
    var target = url
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try? target.setResourceValues(values)
  }

  @ObservationIgnored private var logLevelRevision: UInt64 = 0
  @ObservationIgnored private var syncedLogLevelRevision: UInt64 = 0
  @ObservationIgnored private var logLevelSyncTask: Task<Void, Never>?

  func setLogLevel(_ level: String) throws {
    guard Self.logLevels.contains(level), let directory = logsDirectory else { throw IOSAppError.invalidSettings }
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    Self.excludeFromBackup(directory)
    try Data(level.utf8).write(to: directory.appendingPathComponent("level"), options: .atomic)
    if vpn.active {
      logLevelRevision &+= 1
      syncPendingLogLevelIfConnected()
    }
  }

  private func handleVPNStatusChangeForLogs() {
    if !vpn.active {
      clearLivePolicySessionState()
      syncedLogLevelRevision = logLevelRevision
      logLevelSyncTask?.cancel()
      logLevelSyncTask = nil
      return
    }
    bumpLivePolicySessionEpoch()
    syncPendingLogLevelIfConnected()
  }

  private func syncPendingLogLevelIfConnected() {
    guard syncedLogLevelRevision < logLevelRevision, vpn.connected else { return }
    logLevelSyncTask?.cancel()
    logLevelSyncTask = Task { @MainActor [weak self] in
      await self?.flushPendingLogLevel()
    }
  }

  private func flushPendingLogLevel() async {
    while syncedLogLevelRevision < logLevelRevision, vpn.connected, !Task.isCancelled {
      let target = logLevelRevision
      do {
        _ = try await vpn.logs(after: 0)
        syncedLogLevelRevision = max(syncedLogLevelRevision, target)
      } catch {
        return
      }
    }
  }

  nonisolated private static let internalPolicyTagRegex = try! NSRegularExpression(
    pattern: "(?:elarni-policy-[A-Za-z0-9_-]+|elarni-rule-[A-Za-z0-9_-]+|elarni-exact:[^\\s,\\]\\)\"]+)",
    options: [.caseInsensitive]
  )

  /// Defense-in-depth scrubbing of internal policy/rule tags before rendering or sharing logs.
  nonisolated static func sanitizeLogText(_ text: String) -> String {
    let range = NSRange(text.startIndex..., in: text)
    return internalPolicyTagRegex.stringByReplacingMatches(in: text, range: range, withTemplate: "[policy-target]")
  }

  /// The running extension's lines, or nil when it did not answer; while it does not run, the ones it kept.
  func readLogs(after: Int64) async -> [String: Any]? {
    let scrub: ([String: Any]) -> [String: Any] = { raw in
      var out = raw
      if let entries = raw["entries"] as? [[String: Any]] {
        out["entries"] = entries.map { entry in
          var row = entry
          if let text = entry["text"] as? String { row["text"] = Self.sanitizeLogText(text) }
          return row
        }
      }
      return out
    }
    if vpn.connected {
      let target = logLevelRevision
      guard let reply = try? await vpn.logs(after: after) else { return nil }
      syncedLogLevelRevision = max(syncedLogLevelRevision, target)
      return scrub(reply)
    }
    guard let url = logsDirectory?.appendingPathComponent("last.json"), let data = try? Data(contentsOf: url),
          var kept = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return ["entries": [Any](), "last": 0] }
    kept["entries"] = (kept["entries"] as? [[String: Any]] ?? []).filter { (($0["seq"] as? NSNumber)?.int64Value ?? 0) > after }
    return scrub(kept)
  }

  /// The provider's mark lists its open connections; with no tunnel, the app's own mark still dates a failed connect.
  func markRecording() async throws {
    if !(await vpn.recording(mark: true)) {
      guard DiagnosticLog.start(role: "host") else { throw IOSAppError.recordingFailed }
      defer { DiagnosticLog.stop() }
      do { try await DiagnosticLog.perform("mark") } catch { throw IOSAppError.recordingFailed }
    }
    notice = String(localized: "Problem marked at \(Date().formatted(date: .omitted, time: .standard)). Export the recording in Troubleshooting when you are done.")
  }

  /// A ZIP in the temporary folder; the caller removes it once saved.
  func exportRecording() async throws -> URL {
    _ = await vpn.recording(mark: false)
    let file = FileManager.default.temporaryDirectory.appendingPathComponent("Elarni-recording-\(UUID().uuidString).zip")
    do { try await DiagnosticLog.perform("export", destination: file) }
    catch DiagnosticLog.Failure.empty { throw IOSAppError.recordingEmpty }
    catch { throw IOSAppError.recordingFailed }
    return file
  }

  func diagnostics() throws -> String {
    let state: String
    switch vpn.status {
    case .connected: state = "connected"
    case .connecting: state = "connecting"
    case .disconnecting: state = "disconnecting"
    case .reasserting: state = "reasserting"
    case .invalid: state = "invalid"
    default: state = "disconnected"
    }
    var snapshot = ConnectionSupportSnapshot.make(state: state, provider: vpn.provider,
      automation: ["enabled": preferences.automation.enabled, "policy": preferences.automation.policy.rawValue,
        "pendingRetry": recovery.retryAt != nil, "exhausted": recovery.episode.exhausted,
        "pathAvailable": recovery.online, "attempts": recovery.episode.attempts,
        "status": !preferences.automation.enabled ? "disabled" : recovery.episode.exhausted ? "exhausted" : recovery.retryAt != nil ? "replacing" : vpn.providerReady ? "connectedUnchecked" : "waitingForPath"],
      issueCodes: recentIssues.map(\.code))
    snapshot["platform"] = "ios"
    snapshot["systemVersion"] = ProcessInfo.processInfo.operatingSystemVersionString
    snapshot["appVersion"] = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    snapshot["coreVersion"] = NativeAPI.xrayVersion
    snapshot["generatedAt"] = ISO8601DateFormatter().string(from: Date())
    snapshot["policy"] = safePolicyDiagnosticsSummary()
    return try prettyJSON(snapshot)
  }

  /// Allowlisted policy diagnostics summary: counters, strategies, states, and reason codes only —
  /// NEVER server/group names, IDs, domains, IPs, URLs, raw tags, credentials, or sentinel tokens.
  private func safePolicyDiagnosticsSummary() -> [String: Any] {
    let allowedErrorCodes: Set<String> = [
      "policy_session_changed", "policy_revision_conflict", "policy_member_unavailable",
      "policy_strategy_unsupported", "policy_runtime_unsupported", "policy_invalid",
    ]
    let allowedStrategies: Set<String> = ["select", "fallback", "url-test"]
    let allowedStates: Set<String> = ["inactive", "checking", "ready", "degraded", "blocked"]
    let allowedReasons: Set<String> = [
      "noAvailableServers", "empty", "allUnavailable", "missingSelection", "selectedMemberLost",
      "missing", "identityChanged", "unsupportedChain", "excluded", "unresolved", "unprepared",
      "timeout", "stalled", "cooldown",
    ]
    let groupSummaries: [[String: Any]] = (livePolicySnapshot?.groups ?? []).map { group in
      var row: [String: Any] = [
        "strategy": allowedStrategies.contains(group.strategy) ? group.strategy : "unknown",
        "state": allowedStates.contains(group.state) ? group.state : "unknown",
        "memberCount": group.members.count,
        "availableMemberCount": group.members.filter { $0.state == "active" || $0.state == "available" }.count,
      ]
      if let reason = group.reason, allowedReasons.contains(reason) { row["reason"] = reason }
      return row
    }
    var summary: [String: Any] = [
      "usingPreviousConfig": usingPreviousConfig,
      "runningSnapshotDiverged": runningSnapshotDiverged,
      "liveUnknown": isLivePolicyUnknown,
      "repairCounts": [
        "pendingIdentityChanges": policyRepairSummary.pendingIdentityChanges,
        "unavailableRules": policyRepairSummary.unavailableRules,
        "blockedGroups": policyRepairSummary.blockedGroups,
        "emptyGroups": policyRepairSummary.emptyGroups,
      ],
      "activeGroupCount": groupSummaries.count,
      "activeGroups": groupSummaries,
    ]
    if let err = livePolicyError {
      summary["liveErrorCode"] = allowedErrorCodes.contains(err) ? err : "policy_invalid"
    }
    return summary
  }

  func acceptURL(_ url: URL) {
    Task {
      await start()
      guard loaded else { return }
    if let action = RoutingDomainDecoder.classifyLinkAction(url.absoluteString) {
        // Links come from web pages and other apps; ContentView confirms state changes and imports.
        switch action {
        case "connect": linkConnectRequested = true
        case "disconnect": linkStopRequested = true
        case "toggle": if vpn.active { linkStopRequested = true } else { linkConnectRequested = true }
        default: selectedTab = 0
        }
    } else if url.isFileURL {
      do { incomingText = try IOSImport.readText(url) } catch { show(error) }
    } else { incomingText = url.absoluteString }
    }
  }

  func testServers(_ values: [ServerNode]) {
    guard probeTask == nil, !probeQuarantined else { return }
    let eligible = values.filter { $0.format != "telegram" }
    if vpn.active && (["tcp", "icmp"].contains(preferences.probeMode) || eligible.contains { $0.id != runningNode?.id }) {
      notice = String(localized: "Disconnect before testing other servers, direct TCP, or ICMP. While connected, test the selected server to check the current VPN path.")
      return
    }
    probeTask = Task {
      defer { probeTask = nil; testingIDs = [] }
      await perform(reportError: false) {
        let mode = self.preferences.probeMode
        let intentRevision = self.commands.revision
        self.testingIDs = Set(eligible.map(\.id))
        enum BulkProbeEvent {
          case result(String, ProbeResult)
          case laneReady
        }
        try await withThrowingTaskGroup(of: BulkProbeEvent.self) { group in
          let pacingStore = try? self.catalog()
          var lanes = ProbeLanes(eligible, starts: self.probeStarts) { self.pacingKeys(for: $0, in: pacingStore) }
          var keys: [String: Set<String>] = [:]
          var running = 0
          var waiting = false
          func enqueue(_ node: ServerNode) {
            group.addTask { @MainActor in
              try Task.checkCancellation()
              let result: ProbeResult
              do {
                let delay = try await self.probe(node, mode: mode)
                result = ProbeResult(milliseconds: delay, status: "Passed", revision: node.revision, date: Date(), mode: mode)
              } catch is CancellationError { throw CancellationError() }
              catch AutomationFailure.staleContext { throw AutomationFailure.staleContext }
              catch {
                try Task.checkCancellation()
                if self.probeQuarantined { self.show(error); throw error }
                result = ProbeResult(milliseconds: nil, status: "Failed", revision: node.revision, date: Date(), mode: mode,
                  failure: Self.probeFailure(error), serverFailure: Self.probeFailedToReachServer(error))
              }
              return .result(node.id, result)
            }
          }
          @MainActor func fill() {
            let now = ProcessInfo.processInfo.systemUptime
            while running < 32, let (key, node) = lanes.next(at: now) {
              keys[node.id] = key; running += 1; enqueue(node)
            }
            if running < 32, !waiting, let next = lanes.nextStart() {
              waiting = true
              group.addTask {
                try await Task.sleep(for: .seconds(max(0, next - ProcessInfo.processInfo.systemUptime)))
                return .laneReady
              }
            }
          }
          fill()
          while let event = try await group.next() {
            try Task.checkCancellation()
            guard case let .result(id, result) = event else {
              waiting = false
              fill()
              continue
            }
            guard self.commands.revision == intentRevision,
                  self.nodes.first(where: { $0.id == id })?.revision == result.revision else { throw AutomationFailure.staleContext }
            self.probes[id] = result
            self.testingIDs.remove(id)
            if let key = keys.removeValue(forKey: id) { lanes.finish(key) }
            running -= 1
            fill()
          }
        }
        self.lastCheck = Date()
      }
    }
  }

  static let exitTraceURL = "https://cp.cloudflare.com/cdn-cgi/trace"

  /// Where a server reaches the internet, from Cloudflare's trace through it.
  func checkExit(_ node: ServerNode) {
    guard probeTask == nil, !probeQuarantined, node.format != "telegram" else { return }
    if vpn.active && node.id != runningNode?.id {
      notice = String(localized: "Disconnect before testing other servers, direct TCP, or ICMP. While connected, test the selected server to check the current VPN path.")
      return
    }
    exits[node.id] = nil
    exitFailures.remove(node.id)
    probeTask = Task {
      defer { probeTask = nil; testingIDs = [] }
      testingIDs = [node.id]
      let checked = await perform(reportError: false) {
        let exit: [String: Any]?
        do { exit = try await self.measure(node, mode: "proxy", target: .init(id: "exit", url: Self.exitTraceURL, expectedStatus: 200, expectedBody: ""), trace: true).exit }
        catch AutomationFailure.staleContext { return }
        guard let ip = exit?["ip"] as? String, let country = exit?["country"] as? String else { throw IOSAppError.nativeFailure }
        self.exits[node.id] = ExitResult(ip: ip, country: country, revision: node.revision)
      }
      if !checked { exitFailures.insert(node.id) }
    }
  }

  func cancelTests() { probeTask?.cancel() }
  func cancelOperations() { probeTask?.cancel(); store?.cancelRefreshes(); store?.routing.cancelManagedRefreshes() }

  /// What a failed test tells the user; the probes report these through shared error cases.
  private static func probeFailure(_ error: Error) -> String {
    switch error {
    case let failure as IOSProbeFailure:
      failure.code == "timeout" ? String(localized: "Timed out.") : failure.code == "target_dns_failed" ? String(localized: "The test address could not be resolved.")
        : failure.receivedHTTP ? String(localized: "The test address returned an unexpected response.") : String(localized: "The connection through this server failed.")
    case IOSAppError.operationTimedOut: String(localized: "Timed out.")
    case IOSAppError.providerUnavailable: String(localized: "The server could not be reached.")
    case IOSAppError.invalidSettings: String(localized: "This test type does not support this server.")
    case AutomationFailure.staleContext: String(localized: "The server or connection changed during the test.")
    default: String(localized: "The test could not run.")
    }
  }

  /// Whether a failed test failed to reach the server, which Select unreachable ticks. A test that could not run
  /// against it does not: one the core was busy for or cancelled, a test type the server lacks, a refused test
  /// address, configuration or setting, a changed connection, or a catalog that could not be read.
  static func probeFailedToReachServer(_ error: Error) -> Bool {
    switch error {
    case let failure as IOSProbeFailure: !["probe_busy", "canceled", "invalid_target", "invalid_configuration"].contains(failure.code)
    case IOSAppError.operationTimedOut, IOSAppError.providerUnavailable: true
    default: false
    }
  }

  func nativeProbe(_ payload: [String: Any]) async throws -> Int {
    let reply = try await nativeProbeReply(payload)
    return reply["delay"] as? Int ?? 0
  }

  static func prepareProbePayload(_ payload: [String: Any], operationID: String) -> [String: Any] {
    var prepare: [String: Any] = ["operationId": operationID, "timeout": payload["timeout"] as? Int ?? 5]
    if payload["transfer"] as? Bool == true { prepare["transfer"] = true }
    // A sampled probe's warm-up and samples keep the timeout each; the operation gets their sum.
    if let samples = payload["samples"] as? Int { prepare["samples"] = samples }
    // Forward probe mode so libXray budgets doubleModeGap (500 ms) on op.ctx.
    if let mode = payload["mode"] as? String { prepare["mode"] = mode }
    return prepare
  }

  /// The core's whole ping reply, which for a trace names the exit.
  func nativeProbeReply(_ payload: [String: Any]) async throws -> [String: Any] {
    guard !probeQuarantined else { throw IOSAppError.busy }
    let operation = UUID().uuidString.lowercased()
    let prepare = Self.prepareProbePayload(payload, operationID: operation)
    if let override = probeReplyOverride { return try await override(prepare) }
    _ = try NativeAPI.invoke("prepareProbe", prepare)
    defer { _ = try? NativeAPI.invoke("releaseProbe", ["operationId": operation]) }
    var request = payload; request["operationId"] = operation
    do {
      let reply = try await withTaskCancellationHandler {
        try Task.checkCancellation()
        return try await NativeAPI.perform("ping", request)
      } onCancel: { _ = try? NativeAPI.invoke("cancelProbe", ["operationId": operation]) }
      guard let delay = reply["delay"] as? Int, delay >= 0 else { throw IOSAppError.nativeFailure }
      return reply
    } catch let error as IOSProbeFailure {
      if error.cleanupPending { probeQuarantined = true }
      try Task.checkCancellation()
      throw error
    }
  }

  private static func mapProbeError(_ error: Error) -> Error {
    switch error {
    case DarwinNetworkProbe.Failure.invalidPort: return IOSAppError.invalidSettings
    case DarwinNetworkProbe.Failure.timedOut: return IOSAppError.operationTimedOut
    case DarwinNetworkProbe.Failure.unavailable: return IOSAppError.providerUnavailable
    case DarwinNetworkProbe.Failure.socketFailed: return IOSAppError.nativeFailure
    default: return error
    }
  }

  private func probe(_ node: ServerNode, mode: String, target: AutomationConfiguration.Target? = nil,
                     expectedPlan: Data? = nil, space: Bool = false, validate: (() throws -> Void)? = nil) async throws -> Int {
    try await measure(node, mode: mode, target: target, expectedPlan: expectedPlan, space: space, validate: validate).delay
  }

  private func measure(_ node: ServerNode, mode: String, target: AutomationConfiguration.Target? = nil, expectedPlan: Data? = nil,
                       trace: Bool = false, samples: Int? = nil, deadline: Double? = nil, space: Bool = false,
                       validate: (() throws -> Void)? = nil) async throws -> (delay: Int, exit: [String: Any]?, delays: [Double]) {
    let store = try catalog()
    let revision = try store.configurationRevision(nodeID: node.id)
    let intentRevision = commands.revision
    let config = try store.outbound(nodeID: node.id)
    let delay: Int
    var exit: [String: Any]?
    var delays: [Double] = []
    if mode == "tcp" || mode == "icmp" {
      guard !vpn.active else { throw IOSAppError.busy }
      let endpoints = try RoutingDomainDecoder.request("profileEndpoints", payload: ["config": config])["endpoints"] as? [[String: Any]] ?? []
      // As on macOS: the server the device dials, which for a chain is its entry.
      guard let endpoint = endpoints.first(where: { $0["physical"] as? Bool == true }),
            mode == "icmp" || endpoint["supportsTcpProbe"] as? Bool == true,
            let host = endpoint["host"] as? String, let port = endpoint["port"] as? Int,
            let number = UInt16(exactly: port) else { throw IOSAppError.invalidSettings }
      let runtime = try settings.runtime(nodePreference: store.ipPreference(nodeID: node.id))
      let preference = config["outbounds"] == nil ? runtime.preferredIP : runtime.profilePreferredIP ?? "automatic"
      do {
        if mode == "icmp" { delay = try await DarwinNetworkProbe.icmp(host: host, timeout: preferences.probeTimeout, preference: preference, minimumMilliseconds: 0) }
        else { delay = try await DarwinNetworkProbe.tcp(host: host, port: number, timeout: preferences.probeTimeout, preference: preference, prohibitedInterfaceTypes: [], minimumMilliseconds: 0) }
      } catch { throw Self.mapProbeError(error) }
    } else {
      var payload: [String: Any] = ["url": target?.url ?? preferences.probeURL,
        "expectedStatus": target?.expectedStatus ?? preferences.probeExpectedStatus,
        "expectedBody": target?.expectedBody ?? preferences.probeExpectedBody,
        "method": target == nil ? preferences.probeMethod : "GET", "mode": target == nil ? preferences.probeVariant : "default",
        "timeout": target == nil ? preferences.probeTimeout : 5]
      if trace { payload["trace"] = true }
      if let samples { payload["samples"] = samples }
      let check: (() throws -> Void)? = space ? {
        guard self.commands.revision == intentRevision,
              try store.configurationRevision(nodeID: node.id) == revision else { throw AutomationFailure.staleContext }
        try validate?()
      } : nil
      let reply = try await coreReply(node, payload: payload, mode: mode, expectedPlan: expectedPlan, store: store, config: config,
                                      deadline: deadline, space: space, validate: check)
      delay = reply["delay"] as? Int ?? 0
      exit = reply["exit"] as? [String: Any]
      delays = (reply["delays"] as? [NSNumber] ?? []).map(\.doubleValue)
    }
    try Task.checkCancellation()
    guard commands.revision == intentRevision, try store.configurationRevision(nodeID: node.id) == revision else { throw AutomationFailure.staleContext }
    if !["tcp", "icmp"].contains(mode) { try store.recordSuccess(nodeID: node.id, revision: revision) }
    return (delay, exit, delays)
  }

  /// The core's reply to a ping `payload` for `node`: through the tunnel's packet path while it runs the
  /// selected server (or `expectedPlan`), else through a probe core.
  private func coreReply(_ node: ServerNode, payload: [String: Any], mode: String, expectedPlan: Data?,
                         store: SubscriptionStore, config: [String: Any], deadline: Double? = nil,
                         space: Bool = false, validate: (() throws -> Void)? = nil) async throws -> [String: Any] {
    var payload = payload
    let timeout = payload["timeout"] as? Int ?? 5
    let samples = payload["samples"] as? Int ?? 0
    let budget = AutomationPolicy.probeSeconds(timeout: timeout, samples: samples)
    func checkDeadline() throws {
      guard AutomationPolicy.probeFits(now: probeNow(), deadline: deadline, timeout: timeout, samples: samples) else {
        throw AutomationFailure.deadline
      }
    }
    if vpn.connected {
      guard expectedPlan != nil || runningNode?.id == node.id, let plan = expectedPlan ?? vpn.savedPlan else { throw IOSAppError.busy }
      let savedPlan = vpn.savedPlan
      try await vpn.refreshProvider()
      let before = vpn.provider
      let reportedDigest = before["configurationDigest"] as? String
      guard before["state"] as? String == "connected", providerMatchesPlan(reportedDigest, plan: plan),
            let instance = before["instanceID"] as? String, let generation = before["generation"] as? UInt64,
            before["bridgeLost"] as? Bool != true,
            before["resourceRecoveryRequired"] as? Bool != true else { throw AutomationFailure.providerFailure }
      // A core that moved to another server, which was not followed (yet), carries the probe through that one:
      // its answer says nothing of `node`.
      let reference = try store.outboundRef(nodeID: node.id)
      guard AutomationPolicy.coreOn(before["failover"] as? [String: Any], server: reference) else { throw AutomationFailure.staleContext }
      func contextHolds() throws {
        guard vpn.connected, expectedPlan != nil || runningNode?.id == node.id,
              vpn.provider["state"] as? String == "connected", vpn.provider["instanceID"] as? String == instance,
              vpn.provider["generation"] as? UInt64 == generation,
              vpn.provider["configurationDigest"] as? String == reportedDigest,
              vpn.provider["bridgeLost"] as? Bool != true,
              vpn.provider["resourceRecoveryRequired"] as? Bool != true, vpn.savedPlan == savedPlan,
              (before["failover"] as? [String: Any])?["instance"] as? String == (vpn.provider["failover"] as? [String: Any])?["instance"] as? String,
              (before["failover"] as? [String: Any])?["switches"] as? Int == (vpn.provider["failover"] as? [String: Any])?["switches"] as? Int,
              AutomationPolicy.coreOn(vpn.provider["failover"] as? [String: Any], server: reference) else { throw AutomationFailure.staleContext }
        try validate?()
      }
      payload["packetPath"] = true
      if space {
        try await spaceProbe(node, in: store, deadline: deadline, budget: budget, validate: contextHolds)
      }
      try checkDeadline()
      let outcome: Result<[String: Any], Error>
      do { outcome = .success(try await nativeProbeReply(payload)) } catch { outcome = .failure(error) }
      try Task.checkCancellation()
      do { try await vpn.refreshProvider() }
      catch is CancellationError { throw CancellationError() }
      catch { throw AutomationFailure.staleContext }
      try contextHolds()
      return try outcome.get()
    } else {
      guard !vpn.active else { throw IOSAppError.busy }
      let port: Int
      do { port = try DarwinNetworkProbe.freePort() } catch { throw Self.mapProbeError(error) }
      let context = mode == "activeProxy" ? try store.routing.runtimeProbeConfiguration(subscriptionID: node.subscriptionID) : (routes: nil, assetDirectory: nil)
      var compiled = try compile(config, routes: context.routes, preference: try store.ipPreference(nodeID: node.id), port: port, probe: true)
      if let assets = context.assetDirectory { compiled["env"] = ["xray.location.asset": assets] }
      payload["configJSON"] = try prettyJSON(compiled)
      payload["proxy"] = "socks5://127.0.0.1:\(port)"
      if space {
        try await spaceProbe(node, in: store, deadline: deadline, budget: budget) {
          guard !self.vpn.active else { throw IOSAppError.busy }
          try validate?()
        }
      }
      try checkDeadline()
      return try await nativeProbeReply(payload)
    }
  }

  /// One transfer check of `node` over `AutomationConfiguration.transferTargets`, on the path a health check takes:
  /// "ok", "stalled" or "inconclusive".
  private func transferCheck(_ node: ServerNode, expectedPlan: Data? = nil) async throws -> String {
    let store = try catalog()
    let config = try store.outbound(nodeID: node.id)
    var verdicts: [String] = []
    for url in AutomationConfiguration.transferTargets where !verdicts.contains("ok") {
      var payload: [String: Any] = ["url": url, "method": "GET", "timeout": 8, "transfer": true]
      if let idle = AutomationConfiguration.transferIdleMs { payload["transferIdleMs"] = idle }
      do {
        let reply = try await coreReply(node, payload: payload, mode: "activeProxy", expectedPlan: expectedPlan, store: store, config: config)
        verdicts.append(reply["verdict"] as? String ?? "inconclusive")
      } catch let error as IOSProbeFailure {
        if error.cleanupPending { throw AutomationFailure.quarantine }
        // A check that could not run says nothing about a freeze.
        verdicts.append("inconclusive")
      }
    }
    return AutomationConfiguration.transferVerdict(verdicts)
  }

  private func saveEpisode() throws { try write(recovery.episode, name: "ios-recovery.json") }

  private func requireRecoveryPolicy(_ node: ServerNode) throws {
    try requireRecoveryPolicy(nodeID: node.id, subscriptionID: node.subscriptionID)
  }

  /// The tunnel's own part of the recovery policy: it carries all traffic. Recovery other than a pinned server
  /// needs it.
  private var recoverySettingsHold: Bool { recoverySettingsHold(for: settings) }
  private func recoverySettingsHold(for settings: IOSTunnelSettings) -> Bool {
    settings.includeAllNetworks && settings.excludedRoutes.isEmpty && Set(settings.includedRoutes) == Set(["0.0.0.0/0", "::/0"])
  }

  /// Whether the app itself may check `nodeID`, and so move to it: routing rules, a profile's or the server's own,
  /// would take its check elsewhere. The extension's core needs only `recoverySettingsHold` for its moves.
  private func requireRecoveryPolicy(nodeID: String, subscriptionID: String) throws {
    guard recoverySettingsHold else { throw AutomationFailure.unsupportedPolicy }
    let store = try catalog()
    if store.routing.assignedProfilePolicy(subscriptionID: subscriptionID) != nil {
      throw AutomationFailure.unsupportedPolicy
    }
    if let route = try store.routing.runtimeProbeConfiguration(subscriptionID: subscriptionID).routes {
      guard route["fallbackAction"] as? String == "proxy", (route["rules"] as? [[String: Any]] ?? []).isEmpty else { throw AutomationFailure.unsupportedPolicy }
    }
    let config = try store.outbound(nodeID: nodeID)
    if let rules = (config["routing"] as? [String: Any])?["rules"] as? [Any], !rules.isEmpty { throw AutomationFailure.unsupportedPolicy }
  }

  /// The server whose active health check passed on this connection; see `countsAgainstServer`.
  @ObservationIgnored private var healthPassedNode: String?
  /// Servers whose last failed health check counted only because another server could take over.
  /// Kept per server: checking a backup must not change what is known about the current one.
  /// An inconclusive check leaves it: the server is as unverified as before, so a retry does not reconnect it.
  @ObservationIgnored private var healthFailureUnverified: Set<String> = []

  func pacingKeys(for node: ServerNode, outbound: [String: Any]? = nil, in store: SubscriptionStore? = nil) -> Set<String> {
    guard let store = store ?? (try? catalog()) else { return node.probeKeys }
    if let persisted = store.persistedPacingKeys(nodeID: node.id) { return node.probeKeys.isEmpty ? persisted : node.probeKeys }
    if let outbound { return store.pacingKeys(nodeID: node.id, outbound: outbound) }
    if let loaded = try? store.outbound(nodeID: node.id) { return store.pacingKeys(nodeID: node.id, outbound: loaded) }
    let fallback = store.pacingKeys(nodeID: node.id)
    return fallback.isEmpty ? node.probeKeys : fallback
  }

  func spaceProbe(_ node: ServerNode, in store: SubscriptionStore? = nil, deadline: Double? = nil,
                  budget: Double = 0, validate: (() throws -> Void)? = nil) async throws {
    let keys = pacingKeys(for: node, in: store)
    while true {
      let now = probeNow(), start = max(now, probeStarts.earliestStart(keys))
      if let deadline, start + budget >= deadline { throw AutomationFailure.deadline }
      if start <= now {
        try Task.checkCancellation(); try validate?()
        probeStarts.started(keys, at: now); return
      }
      try await probeSleep(max(0, start - now))
      try Task.checkCancellation(); try validate?()
      let after = probeNow()
      if after <= now {
        if let deadline, after + budget >= deadline { throw AutomationFailure.deadline }
        probeStarts.started(keys, at: max(after, start)); return
      }
    }
  }

  func activeHealth(_ node: ServerNode, expectedPlan: Data? = nil) async throws {
    try requireRecoveryPolicy(node)
    // As on macOS and desktop: every target gets its probe before the check is classified.
    var timeouts = 0, verified = 0, invalidTarget = false
    let russianEntry = preferences.automation.russianEntryNodeIDs?.contains(node.id) == true
    // A running server whose transfers stalled twice in a row fails the check whatever its small probes do,
    // and gets the 60 s cooldown.
    if expectedPlan == nil, vpn.connected {
      try? await vpn.refreshProvider()
      if vpn.provider["transferStalled"] as? Bool == true {
        healthFailureUnverified.remove(node.id)
        recovery.observe(node: node.id, passed: false, russianEntry: russianEntry); whitelistMode = recovery.whitelist
        recovery.reject(node: node.id, transient: true, now: ProcessInfo.processInfo.systemUptime)
        throw AutomationFailure.endpointFailure
      }
    }
    let passedBefore = healthPassedNode == node.id
    // A server to move to, not only a policy that allows moving: with none allowed now (a list of
    // one, the others cooling down) such a failure stays indeterminate and the connection is kept.
    // An episode out of attempts moves nowhere either. Computed once per round, at the first failed check.
    lazy var canLeave = !recovery.episode.exhausted && !recovery.recoveryCandidates(policy: preferences.automation.policy,
      order: recoveryOrder(current: node.id), current: node.id, now: ProcessInfo.processInfo.systemUptime).isEmpty
    for target in preferences.automation.targets {
      do {
        _ = try await probe(node, mode: "activeProxy", target: target, expectedPlan: expectedPlan, space: true) {
          try self.requireRecoveryPolicy(node)
        }
        healthPassedNode = node.id
        healthFailureUnverified.remove(node.id)
        recovery.observe(node: node.id, passed: true, russianEntry: russianEntry); whitelistMode = recovery.whitelist
        return
      } catch let error as IOSProbeFailure {
        if error.cleanupPending { throw AutomationFailure.quarantine }
        if error.receivedHTTP || error.code == "target_dns_failed" { invalidTarget = true }
        if AutomationConfiguration.countsAgainstServer(code: error.code, stage: error.stage, passedBefore: passedBefore, canLeave: canLeave) { timeouts += 1 }
        if AutomationConfiguration.countsAgainstServer(code: error.code, stage: error.stage, passedBefore: passedBefore) { verified += 1 }
      } catch { throw error }
    }
    if invalidTarget { throw AutomationFailure.invalidTarget }
    guard timeouts >= preferences.automation.endpointFailureTimeouts else { throw AutomationFailure.indeterminate }
    if verified < preferences.automation.endpointFailureTimeouts { healthFailureUnverified.insert(node.id) }
    else { healthFailureUnverified.remove(node.id) }
    recovery.observe(node: node.id, passed: false, russianEntry: russianEntry); whitelistMode = recovery.whitelist
    throw AutomationFailure.endpointFailure
  }

  /// Russian entries first in whitelist mode, then TCP 443 servers after a UDP or other-port failure.
  private func recoveryOrder(current: String) -> [String] {
    let config = preferences.automation, store = try? catalog()
    return recovery.recoveryOrder(config.nodeIDs, current: current,
      tcp443: Set(config.nodeIDs.filter { id in (try? store?.outbound(nodeID: id)).map(AutomationPolicy.tcp443) == true }),
      russianEntry: Set(config.russianEntryNodeIDs ?? []))
  }

  func chooseBeforeConnecting(current: String) async throws -> String {
    let config = preferences.automation
    guard nodes.contains(where: { $0.id == current }),
          config.nodeIDs.contains(current), let target = config.targets.first else { throw IOSAppError.invalidRecovery }
    let store = try catalog()
    let epoch = recovery.epoch
    let deadline = probeNow() + 60
    let round = recovery.round(nodes: config.nodeIDs, current: current, now: probeNow())
    // The probe's warm-up and samples keep their timeout each; one that cannot end by the deadline does not start.
    let budget = AutomationPolicy.probeSeconds(timeout: 5, samples: AutomationPolicy.roundSamples)
    defer { testingIDs = [] }
    // The first server the deadline left unmeasured opens the next round.
    var unmeasured: String?
    var warmupScores: [String: Double] = [:]
    for id in round {
      try Task.checkCancellation()
      guard foreground, epoch == recovery.epoch else { throw CancellationError() }
      guard probeNow() + budget < deadline else { unmeasured = unmeasured ?? id; break }
      guard let node = nodes.first(where: { $0.id == id }) else { continue }
      recoveryStatus = String(localized: "Comparing allowed servers")
      testingIDs = [id]
      do {
        try await spaceProbe(node, in: store, deadline: deadline, budget: budget) {
          guard self.foreground, epoch == self.recovery.epoch else { throw CancellationError() }
        }
        let result = try await measure(node, mode: "activeProxy", target: target, samples: AutomationPolicy.roundSamples, deadline: deadline)
        try Task.checkCancellation()
        guard foreground, epoch == recovery.epoch else { throw CancellationError() }
        if !result.delays.isEmpty {
          recovery.record(node: id, reference: try store.configurationRevision(nodeID: id), samples: result.delays, now: ProcessInfo.processInfo.systemUptime)
        } else {
          warmupScores[id] = Double(result.delay)
        }
        probes[id] = ProbeResult(milliseconds: result.delay, status: "Passed", revision: node.revision, date: Date(), mode: "activeProxy")
      } catch is CancellationError { throw CancellationError() }
      // Waiting its turn took the time it needed: it is not a failure.
      catch AutomationFailure.deadline { unmeasured = unmeasured ?? id }
      catch {
        if probeQuarantined { throw AutomationFailure.quarantine }
        recovery.reject(node: id, transient: true, now: ProcessInfo.processInfo.systemUptime)
      }
    }
    if let unmeasured { recovery.roundStopped(unmeasured) }
    var scores: [String: Double] = [:]
    for id in round {
      scores[id] = recovery.score(node: id, reference: try store.configurationRevision(nodeID: id), now: ProcessInfo.processInfo.systemUptime)
    }
    // Keep warm-up-only replies out of persistent-connection scores; fall back to warm-up-only
    // comparison only when no server produced post-warm-up samples.
    if scores.isEmpty { scores = warmupScores }
    guard var chosen = recovery.choose(policy: .lowestLatency, order: config.nodeIDs, current: current, scores: scores, healthy: false, now: ProcessInfo.processInfo.systemUptime) else {
      throw AutomationFailure.exhaustedCandidates
    }
    // The winner must pass transfers too before Connect takes it; one that stalls is skipped like a failed
    // measurement. After a skip, the selected server stays when the time is up or no other is left.
    var skipped = false
    while chosen != current, !AutomationConfiguration.transferTargets.isEmpty {
      if skipped && ProcessInfo.processInfo.systemUptime >= deadline { return current }
      guard let node = nodes.first(where: { $0.id == chosen }) else { break }
      testingIDs = [chosen]
      let verdict: String
      do { verdict = try await transferCheck(node) }
      catch is CancellationError { throw CancellationError() }
      catch AutomationFailure.quarantine { throw AutomationFailure.quarantine }
      catch { break }
      try Task.checkCancellation()
      guard foreground, epoch == recovery.epoch else { throw CancellationError() }
      guard verdict == "stalled" else { break }
      recovery.observe(node: chosen, passed: false, russianEntry: config.russianEntryNodeIDs?.contains(chosen) == true)
      whitelistMode = recovery.whitelist
      recovery.reject(node: chosen, transient: true, now: ProcessInfo.processInfo.systemUptime)
      scores.removeValue(forKey: chosen)
      skipped = true
      guard let next = recovery.choose(policy: .lowestLatency, order: config.nodeIDs, current: current, scores: scores, healthy: false,
                                       now: ProcessInfo.processInfo.systemUptime) else { return current }
      chosen = next
    }
    return chosen
  }

  func canAutoRestartBridge() -> Bool {
    bridgeRestarts.allows(now: bridgeRestartNow())
  }

  func takeAutoBridgeRestart() -> Bool {
    let now = bridgeRestartNow()
    guard bridgeRestarts.take(now: now) else { return false }
    bridgeRestarts.save(to: defaults, now: now)
    return true
  }

  func resetBridgeRestarts() {
    bridgeRestarts = CoreRestartBudget()
    defaults.removeObject(forKey: CoreRestartBudget.bridgeRestartsKey)
  }

  func replaceAutomatically(_ node: ServerNode) async throws {
    try await changingTunnel { [self] in
      let store = try catalog()
      guard let previous = vpn.savedPlan else { throw IOSAppError.providerUnavailable }
      let previousRevisionHistory = policyRevisionHistory
      try store.beginSelectionPublication(minimumTargetRevision: nextMinimumPolicyRevision)
      var mutated = false
      var switched = false
      var attemptedPlan: Data?
      do {
        try store.applyPreparedSelectionPublication(nodeID: node.id)
        let plan = try await makePlan(nodeID: node.id)
        attemptedPlan = plan
        try await vpn.replacePlan(plan, settings: settings, automatic: true, allowBridgeRestart: {
          self.vpn.allowsAutomaticProviderRestart(settings: self.settings) && self.takeAutoBridgeRestart()
        }, onMutated: { mutated = true })
        switched = true
        try await activeHealth(node, expectedPlan: plan)
        // The server failover is about to keep must pass transfers too; one that stalls is skipped with the 60 s cooldown.
        if !AutomationConfiguration.transferTargets.isEmpty, try await transferCheck(node, expectedPlan: plan) == "stalled" {
          recovery.observe(node: node.id, passed: false, russianEntry: preferences.automation.russianEntryNodeIDs?.contains(node.id) == true)
          whitelistMode = recovery.whitelist
          throw AutomationFailure.endpointFailure
        }
        try Task.checkCancellation()
        try await vpn.persist(plan, settings: settings, allowOnDemand: commands.intent == .connected)
        try store.finishSelectionPublication(nodeID: node.id)
        if let rev = Self.policyRevision(in: plan) { highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev) }
        acknowledgedLiveRoutingRevision = store.routing.persistedRoutingRevision
        reconcilePolicyDivergence()
        bumpLivePolicySessionEpoch()
        reload()
        if vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
      } catch {
        bumpLivePolicySessionEpoch()
        if !mutated || IOSVPNController.keptPreviousPlan(error) {
          policyRevisionHistory = previousRevisionHistory
        } else if let rev = Self.policyRevision(in: attemptedPlan) {
          highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev)
        }
        try store.rollbackPublication(recoveringAfterInterruption: true)
        if mutated, let attemptedPlan { noteRolledBackPlan(attemptedPlan, restored: previous) }
        try Task.checkCancellation() // Stop owns cleanup; never reconnect after it.
        if !switched, case IOSAppError.bridgeLost = error {
          // Only finish reconciliation if bridgeLost refused BEFORE mutating the provider; mid-switch
          // bridgeLost (mutated == true) keeps runtimeReconciliationRequired pending.
          if !mutated, vpn.savedPlan == previous { try store.finishRuntimeReconciliation() }
          reconcilePolicyDivergence()
          throw AutomationFailure.providerFailure
        }
        if !mutated, vpn.savedPlan == previous {
          try store.finishRuntimeReconciliation()
          reconcilePolicyDivergence()
          throw error
        }
        if !switched, IOSVPNController.keptPreviousPlan(error), vpn.savedPlan == previous {
          // Candidate was refused by replacePlan before mutating the running tunnel or saved plan.
          try store.finishRuntimeReconciliation()
          reconcilePolicyDivergence()
          throw error
        }
        if error as? AutomationFailure == .quarantine { throw error }
        var keptBlockingKillSwitch = false
        do {
          do {
            // Rollback restores previously committed safe state even when the automatic budget is full,
            // while never dropping kill-switch protection.
            try await vpn.replacePlan(previous, settings: settings, running: attemptedPlan, automatic: true, allowBridgeRestart: {
              self.vpn.allowsAutomaticProviderRestart(settings: self.settings)
            })
          } catch IOSAppError.bridgeLost {
            keptBlockingKillSwitch = true
          }
          try await vpn.persist(previous, settings: settings, allowOnDemand: commands.intent == .connected)
          if !keptBlockingKillSwitch { try store.finishRuntimeReconciliation() }
        } catch { throw IOSAppError.switchRestoreFailed }
        if !keptBlockingKillSwitch && vpn.connected && hasActiveLivePolicyContext {
          _ = await refreshLivePolicyGroups()
        }
        reconcilePolicyDivergence()
        if keptBlockingKillSwitch { throw AutomationFailure.providerFailure }
        throw error
      }
    }
  }

  /// Restarts the provider in full after its packet bridge stopped on its own, at most twice in ten
  /// minutes (CoreRestartBudget, persisted across relaunches), with recovery on or off. Skipped when
  /// Include all networks (kill switch) is enabled so the failed tunnel keeps blocking traffic.
  func restartLostBridgeIfNeeded(requireForeground: Bool = true) async {
    let recoveringFailedRestart = bridgeRestartFailed && vpn.status == .disconnected
    guard loaded, !requireForeground || foreground, commands.intent == .connected, !busy,
          let store, !store.runtimeReconciliationRequired,
          vpn.bridgeLost || recoveringFailedRestart, vpn.allowsAutomaticProviderRestart(settings: settings),
          canAutoRestartBridge() else { return }
    _ = await perform(automatic: true, reportError: false) {
      try? await self.vpn.refreshProvider()
      let recoveringFailedRestart = self.bridgeRestartFailed && self.vpn.status == .disconnected
      guard self.commands.intent == .connected,
            let store = self.store, !store.runtimeReconciliationRequired,
            self.vpn.bridgeLost || recoveringFailedRestart,
            self.vpn.allowsAutomaticProviderRestart(settings: self.settings),
            let nodeID = store.selectedNodeID() else { return }
      try await self.changingTunnel { [self] in
        let plan = try await makePlan(nodeID: nodeID)
        guard takeAutoBridgeRestart() else { return }
        var restartError: Error?
        var restarted = false
        var disconnected = !vpn.active
        do {
          if vpn.active {
            try await vpn.disconnect()
            disconnected = true
          }
          try Task.checkCancellation()
          try await vpn.connect(plan, settings: settings)
          restarted = vpn.providerReady
          if !restarted { restartError = IOSAppError.providerUnavailable }
        } catch is CancellationError {
          throw CancellationError()
        } catch {
          restartError = error
        }
        if restarted {
          bridgeRestartFailed = false
          if preferences.automation.enabled {
            recoveryStatus = String(localized: "Recovered")
          }
          return
        }
        // disconnect() or a failed connect() cleanup disabled On Demand. Restore On Demand and retry once;
        // if still down, re-arm On Demand, mark bridgeRestartFailed so the failed state surfaces and the next
        // tick retries within remaining budget, and wake recovery if enabled.
        guard commands.intent == .connected else {
          if let restartError { throw restartError }
          return
        }
        if !vpn.active || disconnected {
          if !vpn.active {
            try? await vpn.persist(plan, settings: settings, allowOnDemand: true)
            do {
              try Task.checkCancellation()
              try await vpn.connect(plan, settings: settings)
              restarted = vpn.providerReady
            } catch is CancellationError {
              throw CancellationError()
            } catch {
              restartError = error
            }
          }
          if restarted {
            bridgeRestartFailed = false
            if preferences.automation.enabled {
              recoveryStatus = String(localized: "Recovered")
            }
            return
          }
          if commands.intent == .connected && !vpn.active {
            try? await vpn.persist(plan, settings: settings, allowOnDemand: true)
          }
          bridgeRestartFailed = true
          if preferences.automation.enabled {
            recovery.invalidate()
            _ = recovery.scheduleRetry(now: ProcessInfo.processInfo.systemUptime, jitter: 0)
            try? saveEpisode()
            recoveryStatus = String(localized: "Waiting to retry")
          }
        }
        if let restartError { throw restartError }
      }
    }
  }

  /// With recovery off nothing else restarts a core that stopped by itself, so the app live-restarts
  /// the saved plan behind the routes the provider kept, at most twice in ten minutes (CoreRestartBudget).
  /// Safe under Kill Switch; never touches quarantinedFailClosed or bridgeLost providers.
  func restartStoppedCoreIfNeeded(requireForeground: Bool = true) async {
    guard loaded, !requireForeground || foreground, commands.intent == .connected,
          !preferences.automation.enabled, !busy,
          let store, !store.runtimeReconciliationRequired,
          vpn.status == .reasserting,
          vpn.provider["state"] as? String == "protectedFailure",
          !vpn.bridgeLost,
          vpn.provider["resourceRecoveryRequired"] as? Bool != true,
          vpn.savedPlan != nil,
          coreRestarts.allows(now: coreRestartNow()) else { return }
    _ = await perform(automatic: true, reportError: false) {
      try? await self.vpn.refreshProvider()
      guard self.commands.intent == .connected,
            !self.preferences.automation.enabled,
            let store = self.store, !store.runtimeReconciliationRequired,
            self.vpn.status == .reasserting,
            self.vpn.provider["state"] as? String == "protectedFailure",
            !self.vpn.bridgeLost,
            self.vpn.provider["resourceRecoveryRequired"] as? Bool != true,
            let savedPlan = self.vpn.savedPlan,
            self.coreRestarts.take(now: self.coreRestartNow()) else { return }
      try await self.changingTunnel { [self] in
        do { try await vpn.switchPlan(savedPlan) }
        catch is CancellationError { throw CancellationError() }
        catch {
          // "restored" means the retained core of the same plan started again; refresh to read state.
        }
        try Task.checkCancellation()
        try? await vpn.refreshProvider()
      }
    }
  }

  /// What recovery may use decides the servers the extension's core moves between by itself (the plan's `failover`):
  /// after a change of it, or of the servers themselves, a connected tunnel takes its new plan by a live switch, as a
  /// change of server is, and a plan On Demand waits with is saved again. A tunnel that does not take the plan keeps
  /// the servers its core had, so it is offered the plan again, a minute apart, until it has it. `automatic`: as
  /// the command the change came with, since leaving the screen ends only the app's own work.
  func applyRecoveryPlan(automatic: Bool = true) async {
    let now = ProcessInfo.processInfo.systemUptime
    guard recoveryPlanStale, !applyingRecoveryPlan, loaded, !busy, vpn.connected || !vpn.active, now >= recoveryPlanRetryAt else { return }
    // A tunnel that is down and not waiting is started with a plan made then. A provider's reserve group the system
    // may still start from its saved profile (iOS Settings) is saved again, so a server hidden since never runs.
    let idle = !vpn.connected && !onDemandWaiting
    guard !idle || vpn.savedPlan.flatMap({ try? JSONDecoder().decode(TunnelPlan.self, from: $0) })?.failover?.reserve != nil else {
      recoveryPlanStale = false; recoveryEdited = false; return
    }
    applyingRecoveryPlan = true
    defer { applyingRecoveryPlan = false }
    let change = recoveryPlanChange
    if await perform(automatic: automatic, reportError: false, { try await self.changingTunnel { [self] in
      try await updateRecoveryPlan(automatic: automatic)
    } }) {
      if recoveryPlanChange == change { recoveryPlanStale = false; recoveryEdited = false }
    } else {
      recoveryPlanRetryAt = now + 60
    }
  }

  private func updateRecoveryPlan(automatic: Bool) async throws {
    if vpn.active || onDemandWaiting { return try await synchronize(automatic: automatic) }
    // A plan that cannot be made leaves no profile to start the group from.
    if let node = try catalog().selectedNodeID(), let plan = try? await makePlan(nodeID: node) {
      guard !vpn.active else { throw IOSAppError.busy }
      if !TunnelPlan.sameEffectivePlan(vpn.savedPlan, plan) { try await vpn.persist(plan, settings: settings, allowOnDemand: false) }
    } else { try await vpn.clearSavedPlan() }
  }

  /// The selection follows the extension's core: the server it moved new connections to becomes the selected one,
  /// as after a failover by restart, so that the next start begins from a server that works. Nothing restarts: the
  /// extension takes that server's plan for the core it runs. One that refuses keeps the selection and the plan,
  /// and is asked again after a minute or once its core moved again. A follow that failed otherwise (no answer
  /// that tells, or the plan or the selection not saved) is tried again shortly: the extension may run that
  /// server's plan by then, which the next try finds taken and finishes.
  func followCore() async {
    let config = preferences.automation
    guard loaded, config.enabled, config.policy != .fixed, commands.intent == .connected, !busy, vpn.providerReady,
          let store, let current = selectedID,
          let active = (vpn.provider["failover"] as? [String: Any])?["active"] as? String,
          let own = try? store.outboundRef(nodeID: current), active != own,
          let id = try? store.nodeID(secretRef: active), config.nodeIDs.contains(id) else { return }
    let move = "\(vpn.provider["instanceID"] as? String ?? ""):\(vpn.provider["generation"] as? UInt64 ?? 0) \(active)"
    let now = ProcessInfo.processInfo.systemUptime
    if let held = coreHold, held.move == move, now < held.until { return }
    await perform(automatic: true, reportError: false) {
      try await self.changingTunnel { [self] in
        let previousRevisionHistory = policyRevisionHistory
        try store.beginSelectionPublication(minimumTargetRevision: nextMinimumPolicyRevision)
        // Whether the extension runs this plan (true) or the one it had (false); nil while it did not say.
        var adopted: Bool?
        var attemptedPlan: Data?
        do {
          try store.applyPreparedSelectionPublication(nodeID: id)
          let plan = try await makePlan(nodeID: id)
          attemptedPlan = plan
          adopted = try await vpn.adoptPlan(plan, previousDigest: runningPolicyPlanData.map(Self.planDigest))
          guard adopted == true else { throw IOSAppError.switchFailed }
          try await vpn.persist(plan, settings: settings, allowOnDemand: commands.intent == .connected)
          try store.finishSelectionPublication(nodeID: id)
          if let rev = Self.policyRevision(in: plan) { highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev) }
          acknowledgedLiveRoutingRevision = store.routing.persistedRoutingRevision
          reconcilePolicyDivergence()
        } catch {
          if attemptedPlan == nil || adopted == false {
            policyRevisionHistory = previousRevisionHistory
          } else if let rev = Self.policyRevision(in: attemptedPlan) {
            highestActivatedPolicyRevision = max(highestActivatedPolicyRevision, rev)
          }
          // The catalog did not change, so this only closes the journal: the selection stays, and so does the
          // core, which runs on. After a refusal it runs the saved plan, and nothing is left to settle. After
          // any other failure it may run this plan while the selection, or the saved plan, is the old one: no
          // check counts for the selected server meanwhile (coreReply), and the move is followed again.
          try store.rollbackPublication()
          coreHold = (move, now + (adopted == false ? 60 : 10))
          throw error
        }
        coreHold = nil
        bumpLivePolicySessionEpoch()
        reload()
        if vpn.connected && hasActiveLivePolicyContext { _ = await refreshLivePolicyGroups() }
        // The retries that waited were the old server's (AutomationPolicy.followed).
        _ = recovery.followed(now: ProcessInfo.processInfo.systemUptime, intent: commands.intent == .connected)
        try? saveEpisode()
        recoveryStatus = String(localized: "Recovered")
      }
    }
  }

  /// The server a restart for a stall counts for: the node and its configuration revision.
  private func stallServer(_ node: ServerNode) -> String { "\(node.id):\(node.revision)" }

  /// A newly confirmed transfer stall makes the health check due now, as on desktop, Android and macOS.
  /// Drops stale provider replies whose non-empty configurationDigest names a rolled-back candidate plan
  /// differing from the saved plan, while still applying matching, omitted, or legitimately diverged digests.
  func noteTransferCheck(now: Double = ProcessInfo.processInfo.systemUptime) {
    guard vpn.connected, let store, !store.publicationInProgress, let node = selected,
          let instance = vpn.provider["instanceID"] as? String,
          let generation = vpn.provider["generation"] as? UInt64 else { return }
    let digest = vpn.provider["configurationDigest"] as? String ?? ""
    let matched = vpn.savedPlan.map { providerMatchesPlan(digest, plan: $0) } ?? false
    let staleCandidateReply = !digest.isEmpty && !matched && rolledBackPlanDigests.contains(digest)
    guard !staleCandidateReply else { return }
    _ = recovery.transferRead(server: stallServer(node), session: "\(instance):\(generation)",
                              stalled: vpn.provider["transferStalled"] as? Bool == true,
                              passed: vpn.provider["transferPassed"] as? Bool == true,
                              now: now)
  }

  func recoverIfNeeded() async {
    let config = preferences.automation
    guard config.enabled, foreground, commands.intent == .connected, !busy, !probeQuarantined,
          let node = selected, config.nodeIDs.contains(node.id) else { return }
    let now = probeNow()
    guard recovery.online else { recoveryStatus = String(localized: "Waiting for network"); return }
    // A spent episode starts over by itself after a wait, as on the other platforms.
    if recovery.episode.exhausted && recovery.rearmUnattended(now: now, intent: true) { try? saveEpisode() }
    guard !recovery.episode.exhausted else { recoveryStatus = String(localized: "Retry limit reached. Tap Connect to retry."); return }
    // A failed provider reports reasserting until it is restarted; treat it as down.
    // Unconfirmed cleanup quarantine requires user action; a lost bridge uses its own bounded
    // restart budget (restartLostBridgeIfNeeded) rather than burning recovery's episode.
    guard vpn.provider["state"] as? String != "quarantinedFailClosed", !vpn.bridgeLost else { return }
    let failed = vpn.failed
    guard failed || ![.connecting, .disconnecting, .reasserting].contains(vpn.status) else { return }
    if (!vpn.connected || failed) && recovery.retryAt == nil { _ = recovery.scheduleRetry(now: now, jitter: Double.random(in: -1...1)); try? saveEpisode() }
    let retry = recovery.retryAt.map { now >= $0 } ?? false
    let health = vpn.connected && !failed && recovery.retryAt == nil && now >= (recovery.healthAt ?? now)
    guard retry || health else { return }
    let deadline = min(now + 60, recovery.remainingEpisodeTime ?? now + 60)
    let deadlineTask = Task { [weak self] in
      do { try await Task.sleep(for: .seconds(max(0, deadline - ProcessInfo.processInfo.systemUptime))) }
      catch { return }
      self?.commands.invalidateAutomatic()
    }
    defer { deadlineTask.cancel() }
    await perform(automatic: true, reportError: false) {
      let tickEpoch = self.recovery.epoch
      let switchesInEvent = 0
      let stalled = self.vpn.connected && !failed && self.vpn.provider["transferStalled"] as? Bool == true
      if retry {
        guard self.recovery.beginRetry(now: now) else { return }
        try self.saveEpisode()
        self.recoveryStatus = String(localized: "Recovery attempt \(self.recovery.episode.attempts) of 6")
      }
      do {
        var canVerifyTraffic = true
        do { try self.requireRecoveryPolicy(node) }
        // Under routing rules the app checks nothing and moves to no server; the extension's core does both.
        catch AutomationFailure.unsupportedPolicy where config.policy == .fixed || self.recoverySettingsHold { canVerifyTraffic = false }
        // Reconnecting a running server that never passed its check changes nothing; the retry checks it again.
        // One reconnect per stall episode (AutomationPolicy.restartForStall): after it the server keeps
        // running, still stalled, while the retries go on.
        if retry, !(self.healthFailureUnverified.contains(node.id) && self.vpn.connected && !failed),
           !stalled || self.recovery.restartForStall(server: self.stallServer(node)) {
          try await self.changingTunnel { [self] in
            // Build the replacement plan before any switch or teardown.
            let plan = try await makePlan(nodeID: node.id)
            try Task.checkCancellation()
            if !vpn.allowsAutomaticProviderRestart(settings: settings) {
              // Never drop a kill-switch-protected tunnel automatically: recover via live in-provider switch.
              do {
                try await vpn.replacePlan(plan, settings: settings, automatic: true, allowBridgeRestart: { false })
              } catch IOSAppError.bridgeLost {
                throw AutomationFailure.providerFailure
              } catch AutomationFailure.unsupportedPolicy where vpn.active {
                throw AutomationFailure.providerFailure
              }
              try Task.checkCancellation()
              if vpn.savedPlan != plan {
                try await vpn.persist(plan, settings: settings, allowOnDemand: commands.intent == .connected)
              }
            } else {
              // Without the kill switch, full restart recovers wedged, timed-out, or quarantined providers too.
              let wasBridgeRestartFailed = bridgeRestartFailed
              if vpn.active { try await vpn.disconnect() }
              try Task.checkCancellation()
              do {
                try await vpn.connect(plan, settings: settings)
              } catch is CancellationError {
                throw CancellationError()
              } catch {
                try Task.checkCancellation()
                if wasBridgeRestartFailed { bridgeRestartFailed = true }
                if bridgeRestartFailed && commands.intent == .connected && !vpn.active {
                  try? await vpn.persist(plan, settings: settings, allowOnDemand: true)
                }
                throw error
              }
            }
          }
        }
        if !canVerifyTraffic {
          // OS/provider readiness supports same-server reconnect with custom
          // routes, but does not establish that HTTP used the protected path.
          try await self.vpn.refreshProvider()
          guard self.vpn.providerReady else { throw AutomationFailure.providerFailure }
          self.recovery.healthy(now: ProcessInfo.processInfo.systemUptime, jitter: 0)
          self.recoveryStatus = String(localized: "Connected; traffic check unavailable with these routes")
          try self.saveEpisode()
          return
        }
        try await self.activeHealth(node)
        self.recovery.healthy(now: ProcessInfo.processInfo.systemUptime, jitter: Double.random(in: -1...1))
        self.recoveryStatus = String(localized: "Healthy"); self.lastCheck = Date(); try self.saveEpisode()
      } catch is CancellationError { throw CancellationError() }
      catch {
        let failure = error as? AutomationFailure ?? .indeterminate
        if failure == .unsupportedPolicy {
          self.recoveryStatus = String(localized: "Recovery requires the Strict kill switch and no bypass routes.")
          self.recovery.scheduleHealth(now: now, jitter: 0); return
        }
        let confirmedFailure = self.recovery.failedHealth(failure, stalled: stalled && failure == .endpointFailure)
        // The extension's core leaves a failed server by itself while it has one to move to (the check read
        // its state just now): this check only reports, and restarts nothing. Not a third in a row
        // (AutomationPolicy.leftToCore), which is recovery's as without such a core.
        if AutomationPolicy.leftToCore(failure, confirmed: confirmedFailure, failover: self.vpn.provider["failover"] as? [String: Any]) {
          self.recoveryStatus = String(localized: "Server not answering; moving to a backup")
          self.recovery.scheduleHealth(now: now, jitter: 0); return
        }
        if retry || confirmedFailure || failure == .providerFailure {
          if config.policy != .fixed && confirmedFailure {
            for id in self.recovery.recoveryCandidates(policy: config.policy, order: self.recoveryOrder(current: node.id), current: node.id, now: now) {
              guard let candidate = self.nodes.first(where: { $0.id == id }) else { continue }
              let verdict = self.recovery.acceptCompletion(
                epoch: tickEpoch,
                now: self.probeNow(),
                intent: self.commands.intent == .connected,
                switchCountInEvent: switchesInEvent
              )
              guard verdict.accepted else { return }
              guard verdict.allowSwitch else { break }
              do {
                try await self.spaceProbe(candidate, deadline: deadline, budget: 10)
                try self.requireRecoveryPolicy(candidate)
                try await self.replaceAutomatically(candidate)
                let completion = self.recovery.acceptCompletion(
                  epoch: tickEpoch,
                  now: self.probeNow(),
                  intent: self.commands.intent == .connected,
                  switchCountInEvent: switchesInEvent
                )
                guard completion.accepted else { return }
                guard completion.allowSwitch,
                      self.recovery.switched(now: self.probeNow(), intent: self.commands.intent == .connected, switchCountInEvent: switchesInEvent) else {
                  break
                }
                self.recovery.healthy(now: self.probeNow(), jitter: 0)
                self.recoveryStatus = String(localized: "Recovered"); try self.saveEpisode(); return
              } catch is CancellationError { throw CancellationError() }
              catch AutomationFailure.deadline {
                guard self.recovery.acceptCompletion(
                  epoch: tickEpoch,
                  now: self.probeNow(),
                  intent: self.commands.intent == .connected,
                  switchCountInEvent: switchesInEvent
                ).accepted else { return }
                break
              }
              catch {
                if self.store?.runtimeReconciliationRequired == true { self.recovery.expireEpisode(); try self.saveEpisode(); self.recoveryStatus = String(localized: "Recovery stopped. Disconnect to reconcile the previous connection."); return }
                let completion = self.recovery.acceptCompletion(
                  epoch: tickEpoch,
                  now: self.probeNow(),
                  intent: self.commands.intent == .connected,
                  switchCountInEvent: switchesInEvent
                )
                guard completion.accepted else { return }
                self.recovery.reject(node: candidate.id, transient: true, now: self.probeNow())
              }
            }
          }
          _ = self.recovery.scheduleRetry(now: ProcessInfo.processInfo.systemUptime, jitter: Double.random(in: -1...1))
          try self.saveEpisode()
          self.recoveryStatus = self.recovery.episode.exhausted ? String(localized: "Retry limit reached. Tap Connect to retry.") : String(localized: "Waiting to retry")
        } else {
          self.recovery.scheduleHealth(now: now, jitter: 0)
          self.recoveryStatus = failure == .endpointFailure ? String(localized: "Health check failed \(self.recovery.failures) of 3") : String(localized: "Check inconclusive; connection retained")
        }
      }
    }
    if ProcessInfo.processInfo.systemUptime >= deadline, commands.intent == .connected {
      recovery.expireEpisode(); try? saveEpisode()
      recoveryStatus = String(localized: "Recovery time limit reached. Disconnect, then tap Connect to retry.")
    }
  }

  func show(_ error: Error) {
    if error is CancellationError { return }
    if let cocoa = error as? CocoaError, cocoa.code == .userCancelled { return }
    let message = describe(error)
    errorMessage = message
    // As on desktop: the last eight, a repeat of the latest one folded into it.
    if recentIssues.last?.message != message {
      recentIssues.append(RecentIssue(code: Self.issueCode(error), message: message, date: Date()))
      if recentIssues.count > 8 { recentIssues.removeFirst() }
    }
  }

  /// Codes from ConnectionSupportSnapshot's allowlist; messages never leave the device.
  private static func issueCode(_ error: Error) -> String {
    switch error {
    case let failure as StorageFailure: failure.code
    case TunnelCommandCoordinator.Failure.unreadableIntent: "connection_intent_unreadable"
    case let failure as IOSProbeFailure: failure.receivedHTTP || failure.code == "target_dns_failed" ? "check_target_failed" : "check_failed"
    case IOSAppError.providerUnavailable: "provider_unavailable"
    case IOSAppError.cleanupFailed: "disconnect_unconfirmed"
    case IOSAppError.invalidRecovery: "invalid_recovery"
    case IOSAppError.nativeFailure, IOSAppError.invalidSettings, IOSAppError.unsupportedProcessRouting: "invalid_configuration"
    case IOSAppError.bridgeLost, IOSAppError.switchFailed, IOSAppError.switchRestoreFailed, IOSAppError.serverUnresolvable: "connection_failed"
    case AutomationFailure.unsupportedPolicy: "unsupported_policy"
    case PolicyLiveControlError.code(let code): code
    case RoutingStoreError.policy(let err): err.code
    default: "operation_failed"
    }
  }

  func describe(_ error: Error) -> String {
    if let failure = error as? StorageFailure {
      if failure.code == StorageFailure.unsupportedVersion {
        return String(localized: "Elarni’s saved data was written by a newer version of Elarni. Update Elarni before opening this catalog; do not reset storage.")
      }
      return failure.resettable
        ? String(localized: "Elarni’s saved data on this device can no longer be read. Reset Elarni in Settings › Backup and repair, then restore a backup or add your subscriptions again.")
        : String(localized: "Elarni could not read its saved data on this device. Reopen the app or check available storage, then try again.")
    }
    if let error = error as? SubscriptionError {
      switch error {
      case .keychainFailure: return String(localized: "Secure storage is unavailable. Use a correctly signed build and reopen the app.")
      case .invalidURL: return String(localized: "The subscription address or download options are invalid. Check the URL and provider-supported formats.")
      case .notSubscriptionURL: return String(localized: "This is not a subscription link. A link without a path is an HTTP proxy, and a server’s link goes in through Import.")
      case .invalidFeed, .noSupportedNodes, .incompatibleProfile: return String(localized: "No supported server configuration was found. Check the link or file format and try again.")
      case .unencryptedServer: return String(localized: "This server has no encryption: no TLS, REALITY or VLESS encryption. Elarni accepts such a server only on a private network.")
      case .hwidRequired: return String(localized: "This provider requires device registration. Open your provider account or contact support.")
      case .hwidLimit: return String(localized: "The provider’s device limit has been reached. Manage registered devices in your provider account.")
      case .invalidDisplayName: return String(localized: "Use a nonempty name without control characters.")
      case .feedTooLarge: return String(localized: "This subscription exceeds the supported size. Ask the provider for a smaller feed.")
      case .fetchFailed: return String(localized: "The subscription could not be downloaded. Check the provider address and try again.")
      case .fetchClass("dns_failed"): return String(localized: "The address could not be looked up. Check this device’s network and DNS, then retry.")
      case .fetchClass("provider_unreachable"): return String(localized: "The provider’s server did not answer. Your network may block it, or it is down. Retry later or ask the provider for a mirror.")
      case .fetchClass("provider_error"): return String(localized: "The provider’s server reported an error. Nothing is wrong with Elarni or this device; retry later.")
      case .fetchClass("rate_limited"): return String(localized: "The provider is limiting requests. Elarni retries later; wait before refreshing again.")
      case .fetchClass("subscription_denied"): return String(localized: "The provider refused the request. The subscription may have expired, run out of traffic or reached its device limit. Contact the provider.")
      case .fetchClass("subscription_unavailable"): return String(localized: "The provider removed or changed this link. Ask the provider for a new one.")
      case .fetchClass("encrypted_feed"): return String(localized: "The provider encrypted this subscription for another app, such as Happ, and Elarni cannot read it. Ask the provider for a link without encryption.")
      case .fetchClass: return String(localized: "The subscription could not be downloaded. Check the provider address and try again.")
      default: return String(localized: "The catalog changed or could not be read. Refresh the screen and retry.")
      }
    }
    switch error as? NodeConfigRefusal {
    case .sharingDisabled?: return String(localized: "The provider does not allow viewing this server’s configuration.")
    case .refreshRequired?: return String(localized: "Refresh the subscription once before viewing this server’s configuration.")
    case .unsupportedProfile?: return String(localized: "The configuration must be one Xray server.")
    case nil: break
    }
    switch error as? RoutingStoreError {
    case .noSelectedSubscription?:
      return String(localized: "Select a server first. This routing link turns its profile on for the selected server’s subscription.")
    case .missingGeodata(let missing)?:
      return String(localized: "Proxy rules and servers need codes the geofiles lack: \(missing.joined(separator: ", ")). Fix the profile or its geofile links.")
    case .geofileTooLarge?:
      return String(localized: "A geofile is over 64 MB, which the core cannot load whole. Turn on Reduce routing-data size for this profile or use a smaller geofile.")
    case .routeModelTooLarge?:
      return String(localized: "This routing profile is too large for iPhone: its rules and lists exceed 2 MB. Remove some rules or managed lists.")
    case .policy(let err)?:
      return Self.describePolicyError(err)
    default: break
    }
    if case .code(let code) = error as? PolicyLiveControlError {
      return Self.describePolicyError(PolicyDomainError(code: code))
    }
    return (error as? LocalizedError)?.errorDescription ?? String(localized: "The operation could not be completed. Check the configuration and try again.")
  }

  static func describePolicyError(_ err: PolicyDomainError) -> String {
    switch err.code {
    case "policy_revision_conflict":
      return err.reason == "impactApprovalRequired"
        ? String(localized: "Review affected routing rules and server groups before continuing.")
        : String(localized: "Routing changed since you opened this screen. Reload to see the latest version.")
    case "policy_budget_exceeded":
      let actual = Int64(clamping: err.actual ?? 0)
      let allowed = Int64(clamping: err.allowed ?? 0)
      switch err.dimension {
      case "policyGroups":
        return String(localized: "You can save at most \(allowed) shared server groups.")
      case "membersPerReachableGroup":
        return String(localized: "A server group exceeds iPhone’s limit (\(actual) of \(allowed) servers per group).")
      case "reachablePolicyGroups":
        return String(localized: "Too many server groups in this profile (\(actual) of \(allowed)).")
      case "additionalUniquePolicyServers":
        return String(localized: "Too many policy servers for iPhone (\(actual) of \(allowed)). Remove a server or share a server group.")
      case "effectiveRouteModelBytes":
        return String(localized: "This routing profile exceeds iPhone’s 2 MB policy route limit.")
      default:
        return allowed > 0
          ? String(localized: "This routing configuration exceeds iPhone’s policy budget (\(actual) of \(allowed)).")
          : String(localized: "This routing configuration exceeds iPhone’s policy budget.")
      }
    case "policy_target_chained":
      return String(localized: "This server chains through another server and cannot be used as a routing target.")
    case "policy_target_ambiguous":
      return String(localized: "This server configuration chooses among multiple servers and cannot be used as a single routing target.")
    case "policy_group_cycle":
      return String(localized: "This server configuration contains a group cycle and cannot be used as a routing target.")
    case "policy_group_empty":
      return String(localized: "A server group must include at least one server.")
    case "policy_group_in_use":
      return String(localized: "This server group is used by a routing profile. Replace or block its references before deleting it.")
    case "policy_member_unavailable":
      return String(localized: "One or more selected servers are unavailable or cannot be used as a routing target.")
    case "policy_strategy_unsupported":
      return String(localized: "This group strategy is not supported.")
    case "policy_reference_missing":
      switch err.reason {
      case "managedSourceRemoved":
        return String(localized: "Removing this downloaded list will also remove its server or group routing binding.")
      case "groupDeleted":
        return String(localized: "This server group was deleted.")
      default:
        return String(localized: "A referenced server, group, or downloaded list is missing.")
      }
    case "policy_identity_changed":
      return String(localized: "A server changed its identity. Review and confirm the change in Repair.")
    case "policy_dns_conflict":
      return String(localized: "The selected server’s transport is incompatible with the profile’s UDP-only DNS resolver. Use a TCP or DoH resolver.")
    case "policy_assets_missing":
      return String(localized: "Required routing list files are missing. Refresh routing data and try again.")
    case "policy_runtime_unsupported":
      return err.reason == "policyGroupsDisabled"
        ? String(localized: "Server groups are not enabled in this build.")
        : String(localized: "This routing policy feature is not supported by this version of Elarni.")
    case "policy_session_changed":
      return String(localized: "The active tunnel session changed. Refresh and try again.")
    case "routing_export_not_representable":
      return PolicyCopy.exportRefusal(err.reason)
    default:
      return String(localized: "The routing policy configuration is invalid. Check its rules and targets.")
    }
  }

  private func read<T: Decodable>(_ type: T.Type, name: String) throws -> T? {
    guard let url = directory?.appendingPathComponent(name) else { throw IOSPlatformError.signingRequired }
    guard FileManager.default.fileExists(atPath: url.path) else { return nil }
    return try JSONDecoder().decode(type, from: Data(contentsOf: url))
  }
  private func write<T: Encodable>(_ value: T, name: String) throws {
    guard let url = directory?.appendingPathComponent(name) else { throw IOSPlatformError.signingRequired }
    try JSONEncoder().encode(value).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
  }
}
