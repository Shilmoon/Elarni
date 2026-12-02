import CryptoKit
import FlutterMacOS
import Foundation
import NetworkExtension
import Security

// Exercises the registered production handler, with no OS VPN preferences,
// subscriptions, network observers or automation timers available to the fixture.
@main
@MainActor
struct NativeControlChecks {
  struct Failure: Error { let message: String }

  // Selection checks record their failure; run() fails once at the end so each one reports.
  static var selectionFailures: [String] = []
  static func record(_ body: () async throws -> Void) async {
    do { try await body() }
    catch let failure as Failure { selectionFailures.append(failure.message) }
    catch { selectionFailures.append("\(error)") }
  }

  static func main() async {
    DispatchQueue.global().asyncAfter(deadline: .now() + 20) {
      fputs("FAIL native control checks timed out\n", stderr)
      exit(1)
    }
    do { try await run() }
    catch let failure as Failure { fputs("FAIL \(failure.message)\n", stderr); exit(1) }
    catch { fputs("FAIL native control checks\n", stderr); exit(1) }
  }

  static func run() async throws {
    let suite = "com.elarni.control-checks.\(UUID())"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    // An existing install; a fresh one stores a generated listener login (freshInstallLoginChecks).
    defaults.set(try JSONEncoder().encode(AppTunnelSettings.defaults), forKey: "ElarniTunnelSettingsV1")
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-native-control-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    var keychainCalls = 0
    func openStore() throws -> SubscriptionStore {
      let secrets = SubscriptionSecretAccess(
        add: { _, _ in keychainCalls += 1; return errSecInteractionNotAllowed },
        copy: { _, _ in keychainCalls += 1; return errSecInteractionNotAllowed },
        update: { _, _ in keychainCalls += 1; return errSecInteractionNotAllowed },
        delete: { _ in keychainCalls += 1; return errSecInteractionNotAllowed },
        accessGroup: { "TEST.com.elarni.control-checks" })
      return try SubscriptionStore(directory: directory,
        routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets)
    }
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: openStore, loadPreferences: { [] })
    defer { withExtendedLifetime(controller) {} }
    guard try await messenger.call("state")["state"] as? String == "disconnected" else {
      throw Failure(message: "fresh controller state")
    }
    for _ in 0..<2 {
      guard try await messenger.call("disconnect")["state"] as? String == "disconnected" else {
        throw Failure(message: "Stop without a profile")
      }
    }
    guard TunnelCommandCoordinator(defaults: defaults).intent == .disconnected else {
      throw Failure(message: "Stop intent did not survive recreation")
    }
    print("PASS native Stop is idempotent without a saved VPN profile and persists intent")
    // scripts/check-macos-control embeds NativeControlInfo.plist in this binary.
    guard try await messenger.call("systemInfo")["appVersion"] as? String == "1.2.3+45" else {
      throw Failure(message: "systemInfo has no app version for Settings")
    }
    print("PASS systemInfo reports the bundle's version and build")
    // The extension runs a 40-50 MB limit unlimited, as plans saved when that was the only range need;
    // a new choice there is refused instead of silently dropped, and a saved one still migrates.
    do {
      _ = try AppTunnelSettings(arguments: ["memoryLimitMB": 45], base: .defaults)
      throw Failure(message: "a 45 MB memory limit was accepted although the extension would not apply it")
    } catch RunnerTunnelError.invalidSettings {}
    guard try AppTunnelSettings(arguments: ["memoryLimitMB": 45]).memoryLimitMB == 0,
          try AppTunnelSettings(arguments: ["memoryLimitMB": 64], base: .defaults).memoryLimitMB == 64 else {
      throw Failure(message: "a saved 40-50 MB limit did not migrate, or a valid one was lost")
    }
    print("PASS a 40-50 MB memory limit is refused when picked and migrated when saved")
    do {
      _ = try await messenger.call("importClientProfiles", arguments: ["content": "happ://routing/off"])
      throw Failure(message: "a routing link without a selected server was accepted")
    } catch let failure as Failure where failure.message == "importClientProfiles: no_selected_subscription" {}
    print("PASS a routing link without a selected server asks for one")
    // Shortcuts reports this error (ConnectionIntents.swift) instead of a connection that never started.
    let keptIntent = defaults.object(forKey: "ElarniConnectionIntentV1")
    do {
      try await controller.performConnectionAction("connect", confirm: false)
      throw Failure(message: "a Shortcuts Connect without a selected server succeeded")
    } catch RunnerTunnelError.notPrepared {}
    defaults.set(keptIntent, forKey: "ElarniConnectionIntentV1")
    print("PASS a Shortcuts Connect without a selected server fails instead of reporting success")

    let startingMessenger = ControlMessenger()
    var pendingLoad: CheckedContinuation<[NETunnelProviderManager], Error>?
    var pauseFirstLoad = true
    let startingController = TunnelMethodChannel(messenger: startingMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: openStore, loadPreferences: {
        guard pauseFirstLoad else { return [] }
        pauseFirstLoad = false
        return try await withCheckedThrowingContinuation { pendingLoad = $0 }
      })
    defer { withExtendedLifetime(startingController) {} }
    let start = Task { try await startingMessenger.call("connect") }
    while pendingLoad == nil { await Task.yield() }
    let stop = Task { try await startingMessenger.call("disconnect") }
    while TunnelCommandCoordinator(defaults: defaults).intent != .disconnected { await Task.yield() }
    let first = pendingLoad!
    pendingLoad = nil
    first.resume(returning: [])
    do { _ = try await start.value; throw Failure(message: "late Start survived Stop") }
    catch let failure as Failure where failure.message == "connect: operation_cancelled" {}
    _ = try await stop.value
    print("PASS native Stop cancels Start waiting for OS preferences; late completion cannot reconnect")

    // This is the durable post-journal state after an interrupted publication.
    let catalog = directory.appendingPathComponent("subscriptions-v1.json")
    try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "subscriptions": [],
      "runtimeReconciliationRequired": true]).write(to: catalog, options: .atomic)
    let recovered = try openStore()
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    var denyPreferences = true
    let recoveryMessenger = ControlMessenger()
    let recoveryController = TunnelMethodChannel(messenger: recoveryMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { recovered }, loadPreferences: {
        if denyPreferences { throw NSError(domain: NEVPNErrorDomain, code: 5) }
        return []
      })
    defer { withExtendedLifetime(recoveryController) {} }
    do { _ = try await recoveryMessenger.call("state"); throw Failure(message: "failed recovery accepted") }
    catch let failure as Failure where failure.message == "state: vpn_configuration_failed" {}
    guard recovered.runtimeReconciliationRequired, try openStore().runtimeReconciliationRequired,
          TunnelCommandCoordinator(defaults: defaults).intent == .disconnected else {
      throw Failure(message: "failed OS reconciliation lost durable recovery/Stop state")
    }
    denyPreferences = false
    _ = try await recoveryMessenger.call("state")
    guard !recovered.runtimeReconciliationRequired, try !openStore().runtimeReconciliationRequired else {
      throw Failure(message: "successful reconciliation was not acknowledged")
    }
    print("PASS failed OS reconciliation retains recovery marker and Stop; retry clears it only after confirmation")

    for status in [NEVPNStatus.disconnected, .invalid] {
      try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "subscriptions": [],
        "runtimeReconciliationRequired": true]).write(to: catalog, options: .atomic)
      let pendingRemoval = try openStore()
      let manager = ControlManager()
      manager.fixtureConnection.fixtureStatus = status
      let configuration = NETunnelProviderProtocol()
      configuration.providerBundleIdentifier = "com.elarni.mac.packet-tunnel"
      manager.protocolConfiguration = configuration
      manager.isOnDemandEnabled = status != .invalid
      manager.onDemandRules = status != .invalid ? [NEOnDemandRuleConnect()] : nil
      let removalMessenger = ControlMessenger()
      let removalController = TunnelMethodChannel(messenger: removalMessenger, defaults: defaults,
        observesSystem: false, makeSubscriptions: { pendingRemoval }, loadPreferences: {
          manager.removed ? [] : [manager]
        })
      defer { withExtendedLifetime(removalController) {} }
      do { _ = try await removalMessenger.call("state"); throw Failure(message: "failed removal accepted") }
      catch let failure as Failure where failure.message == "state: vpn_configuration_failed" {}
      guard (manager.saved || status == .invalid), !manager.isOnDemandEnabled, pendingRemoval.runtimeReconciliationRequired else {
        throw Failure(message: "recovery did not disarm before removal, or acknowledged failed cleanup")
      }
      manager.failRemoval = false
      _ = try await removalMessenger.call("state")
      guard manager.removed, !pendingRemoval.runtimeReconciliationRequired else {
        throw Failure(message: "saved plan removal did not complete recovery")
      }
      print("PASS recovery reconciles \(status == .invalid ? "invalid" : "disconnected") profile and retains marker until removal succeeds")
    }

    let damagedMessenger = ControlMessenger()
    let damagedController = TunnelMethodChannel(messenger: damagedMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { throw SubscriptionError.invalidCatalog }, loadPreferences: { [] })
    defer { withExtendedLifetime(damagedController) {} }
    for method in ["disconnect", "repairTunnel"] {
      guard try await damagedMessenger.call(method)["state"] as? String == "disconnected" else {
        throw Failure(message: "damaged catalog prevented \(method)")
      }
    }
    print("PASS unreadable catalog does not prevent Stop or profile repair")

    try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "subscriptions": [],
      "runtimeReconciliationRequired": true]).write(to: catalog, options: .atomic)
    let unreadableStore = try openStore()
    let unknownIntent = Data("unknown intent schema".utf8)
    defaults.set(unknownIntent, forKey: "ElarniConnectionIntentV1")
    var attemptedCleanup = false
    let unreadableMessenger = ControlMessenger()
    let unreadableController = TunnelMethodChannel(messenger: unreadableMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { unreadableStore }, loadPreferences: {
        attemptedCleanup = true
        return []
      })
    defer { withExtendedLifetime(unreadableController) {} }
    do { _ = try await unreadableMessenger.call("disconnect"); throw Failure(message: "unreadable intent silently replaced") }
    catch let failure as Failure where failure.message == "disconnect: connection_intent_unreadable" {}
    guard attemptedCleanup, unreadableStore.runtimeReconciliationRequired,
          defaults.data(forKey: "ElarniConnectionIntentV1") == unknownIntent else {
      throw Failure(message: "unreadable intent prevented cleanup or lost durable recovery state")
    }
    print("PASS unreadable intent allows Stop cleanup and preserves unknown durable state")
    try await selectionChecks(defaults: defaults)
    try await freshInstallLoginChecks()
    await record { try await otherSubscriptionAssetsCheck(defaults: defaults) }
    await record { try await crossSubscriptionRecoveryCheck(defaults: defaults) }
    await record { try await coreFailoverCheck(defaults: defaults) }
    await record { try await coreFailoverOrderCheck(defaults: defaults) }
    await record { try await coreFailoverUnderRulesCheck(defaults: defaults) }
    await record { try await perAppTargetCheck(defaults: defaults) }
    await record { try await perAppTargetRestoreCheck(defaults: defaults) }
    await record { try await perAppTargetRestoreFallbackCheck(defaults: defaults) }
    await record { try await perAppTargetRestoreHiddenCheck(defaults: defaults) }
    await record { try await perAppTargetRefreshCheck(defaults: defaults) }
    await record { try await missingTargetSettingsCheck(defaults: defaults) }
    await record { try await replacedTargetSettingsCheck(defaults: defaults) }
    await record { try await reassertingSettingsCheck(defaults: defaults) }
    await record { try await settlingSettingsCheck(defaults: defaults) }
    await record { try await settlingOnDemandCheck(defaults: defaults) }
    await record { try await perAppTargetStoreErrorCheck(defaults: defaults) }
    await record { try await perAppTargetSelectionRefreshCheck(defaults: defaults) }
    await record { try await perAppTargetRulesCheck(defaults: defaults) }
    await record { try await perAppTargetChainedCheck(defaults: defaults) }
    await record { try await perAppTargetChainedRefreshCheck(defaults: defaults) }
    await record { try await perAppTargetChainedFallbackFailureCheck(defaults: defaults) }
    await record { try await retiredSecretDeletionCheck(defaults: defaults) }
    await record { try await failedDeletionCheck(defaults: defaults) }
    await record { try await coreLogCheck(defaults: defaults) }
    await record { try await nodeConfigCheck(defaults: defaults) }
    await record { try await shareLinksCheck(defaults: defaults) }
    await record { try versionsFolderCheck() }

    // Call the actual socket probe without measureICMP, which requires an OS
    // VPN manager. Loopback exposes address-family selection without a tunnel.
    for (host, preference) in [("::1", "automatic"), ("::1", "ipv6"),
                               ("127.0.0.1", "automatic"), ("127.0.0.1", "ipv4")] {
      let delay = try TunnelMethodChannel.checkICMPProbe(host: host, timeout: 1, preferredIP: preference)
      guard delay >= 1 && delay < 2000 else { throw Failure(message: "loopback ICMP timing") }
    }
    do {
      _ = try TunnelMethodChannel.checkICMPProbe(host: "::1", timeout: 1, preferredIP: "ipv4")
      throw Failure(message: "IPv4 preference accepted IPv6")
    } catch RunnerTunnelError.pingFailure {}
    guard try TunnelMethodChannel.checkICMPFallback() >= 1 else {
      throw Failure(message: "ICMP did not try the next address after socket failure")
    }
    print("PASS production ICMP probe supports Automatic IPv4/IPv6, address fallback and explicit family")
    guard keychainCalls == 0 else { throw Failure(message: "fixture unexpectedly needed credentials") }
    guard selectionFailures.isEmpty else { throw Failure(message: selectionFailures.joined(separator: "; ")) }
    print("38 native control checks passed; no VPN preferences or credentials used; ICMP uses loopback only")
  }

  // Claude Code as the Claude app installs it, claude-code/<version>/<build>/claude.app, gets a new
  // version folder with each update. Its rule is the folder of versions, when that holds nothing else.
  static func versionsFolderCheck() throws {
    let manager = FileManager.default
    let base = manager.temporaryDirectory.appendingPathComponent("elarni-versions-\(UUID())")
    defer { try? manager.removeItem(at: base) }
    let claude = base.appendingPathComponent("claude-code"), mixed = base.appendingPathComponent("Mixed")
    let apps = [claude.appendingPathComponent("2.1.309/5af865b9901c/claude.app"),
                claude.appendingPathComponent("2.1.317/91184d3d9ba3/claude.app"),
                mixed.appendingPathComponent("1.0/Tool.app")]
    for app in apps { try manager.createDirectory(at: app, withIntermediateDirectories: true) }
    try manager.createDirectory(at: mixed.appendingPathComponent("Plugins"), withIntermediateDirectories: true)
    try Data().write(to: claude.appendingPathComponent(".DS_Store"))
    let rules = apps.map { RoutingApplicationRule.versionsFolder(of: $0.path) }
    guard rules[0] == claude.path + "/", rules[1] == claude.path + "/" else {
      throw Failure(message: "Claude Code did not match its folder of versions: \(rules)")
    }
    guard rules[2] == nil, RoutingApplicationRule.versionsFolder(of: "/Applications/Claude.app") == nil else {
      throw Failure(message: "a version folder beside other folders widened the rule: \(rules)")
    }
    // The App Sandbox refuses to list the user's Library (Cocoa error 257, seen on macOS 26),
    // where Claude Code lives; the rule follows its versions there, and only there.
    final class SandboxedLister: FileManager {
      override func contentsOfDirectory(atPath path: String) throws -> [String] {
        throw CocoaError(.fileReadNoPermission)
      }
    }
    let home = "/Users/fixture", denied = SandboxedLister()
    let library = home + "/Library/Application Support/Claude/claude-code"
    guard RoutingApplicationRule.versionsFolder(of: library + "/2.1.317/91184d3d9ba3/claude.app",
                                                fileManager: denied, home: home) == library + "/",
          RoutingApplicationRule.versionsFolder(of: home + "/Tools/1.0/Tool.app", fileManager: denied, home: home) == nil
    else { throw Failure(message: "a sandboxed listing did not keep the rule to the user's Library") }
    // A rule saved for one version, here one an update removed, is offered the folder of versions.
    guard RoutingApplicationRule.suggestion(forSaved: claude.path + "/2.1.300/0f1e2d3c4b5a/claude.app/") == claude.path + "/",
          RoutingApplicationRule.suggestion(forSaved: claude.path + "/") == nil,
          RoutingApplicationRule.suggestion(forSaved: apps[2].path + "/") == nil
    else { throw Failure(message: "a saved rule for one version was not offered its folder of versions") }
    print("PASS apps in version folders, such as Claude Code, match every version")
  }

  // Other local apps must not reach a fresh install's listeners without a login (v2rayNG #5457).
  static func freshInstallLoginChecks() async throws {
    var values: [String: Data] = [:]
    func key(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as! String }
    let secrets = SubscriptionSecretAccess(add: { query, _ in
      values[key(query)] = (query as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
    }, copy: { query, output in
      guard let data = values[key(query)] else { return errSecItemNotFound }
      output?.pointee = data as CFData; return errSecSuccess
    }, update: { query, attributes in
      values[key(query)] = (attributes as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
    }, delete: { query in values.removeValue(forKey: key(query)); return errSecSuccess },
      accessGroup: { "TEST.com.elarni.login-checks" })
    for upgraded in [false, true] {
      let suite = "com.elarni.login-checks.\(UUID())"
      let defaults = UserDefaults(suiteName: suite)!
      defer { defaults.removePersistentDomain(forName: suite) }
      let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-login-control-\(UUID())")
      defer { try? FileManager.default.removeItem(at: directory) }
      if upgraded {
        defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false]), forKey: "ElarniTunnelSettingsV1")
      }
      let store = try SubscriptionStore(directory: directory,
        routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets)
      let messenger = ControlMessenger()
      let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
        makeSubscriptions: { store }, loadPreferences: { [] })
      defer { withExtendedLifetime(controller) {} }
      let settings = try await messenger.call("tunnelSettings")
      let required = settings["inboundAuthEnabled"] as? Bool == true && settings["inboundCredentialsConfigured"] as? Bool == true
      guard required != upgraded else {
        throw Failure(message: upgraded ? "an upgraded install's listeners changed" : "a fresh install's listeners take no login")
      }
      if !upgraded {
        let login = try store.inboundCredentials(ref: try requiredRef(controller.settingsStore.current.inboundCredentialRef))
        guard [login["username"], login["password"]].allSatisfy({ $0?.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil }) else {
          throw Failure(message: "a fresh install's generated login")
        }
      }
      // Settings shows the saved login so apps can be set up with it.
      let shown = try await messenger.call("inboundCredentials")
      let saved = try controller.settingsStore.current.inboundCredentialRef.map { try store.inboundCredentials(ref: $0) } ?? [:]
      guard shown as NSDictionary == saved as NSDictionary else {
        throw Failure(message: "the app shows a login other than the saved one")
      }
    }
    print("PASS a fresh install's listeners require a generated login; an upgraded install's stay as they were")
  }

  private static func requiredRef(_ value: String?) throws -> String {
    guard let value else { throw Failure(message: "no inbound credential reference") }
    return value
  }

  static func selectionChecks(defaults: UserDefaults) async throws {
    defaults.removeObject(forKey: "ElarniConnectionIntentV1")
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-switch-control-\(UUID())")
    let directory = root.appendingPathComponent("source"), interrupted = root.appendingPathComponent("interrupted")
    defer { try? FileManager.default.removeItem(at: root) }
    var values: [String: Data] = [:]
    func key(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as! String }
    let secrets = SubscriptionSecretAccess(add: { query, _ in
      let account = key(query)
      guard values[account] == nil else { return errSecDuplicateItem }
      values[account] = (query as NSDictionary)[kSecValueData] as? Data
      return errSecSuccess
    }, copy: { query, output in
      guard let data = values[key(query)] else { return errSecItemNotFound }
      output?.pointee = data as CFData; return errSecSuccess
    }, update: { query, attributes in
      values[key(query)] = (attributes as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
    }, delete: { query in values.removeValue(forKey: key(query)); return errSecSuccess },
      accessGroup: { "TEST.com.elarni.switch-checks" })
    func open(_ directory: URL) throws -> SubscriptionStore {
      try SubscriptionStore(directory: directory,
        routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets)
    }
    let store = try open(directory)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate); try store.finishPublication(candidate)
    }
    let id = try store.registerProfiles("socks://127.0.0.1:1080#First\nsocks://127.0.0.1:1081#Second")
    _ = try await store.refresh(id: id)
    let groups = store.snapshot()["subscriptions"] as! [[String: Any]]
    let nodes = groups[0]["nodes"] as! [[String: Any]]
    guard nodes.count == 2 else { throw Failure(message: "selection fixture import") }
    let first = nodes[0]["id"] as! String, second = nodes[1]["id"] as! String
    try store.commitSelection(nodeID: first)
    let firstRef = try store.outboundRef(nodeID: first)
    let oldPlan = try JSONSerialization.data(withJSONObject: ["secretRef": firstRef])
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false]), forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: oldPlan)
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    manager.pauseSave = true
    let switching = Task { try await messenger.call("selectNode", arguments: ["id": second]) }
    while manager.pendingSave == nil { await Task.yield() }
    guard store.publicationInProgress, manager.fixtureSession.switches == 1 else {
      throw Failure(message: "selection was not journaled before provider/save publication")
    }
    // Copy only this synthetic fixture while the real handler is suspended at
    // OS persistence. Reopening it models host death without killing any app.
    try FileManager.default.copyItem(at: directory, to: interrupted)
    let recovered = try open(interrupted)
    guard recovered.selectedNodeID() == first, recovered.runtimeReconciliationRequired else {
      throw Failure(message: "relaunch lost the previous selection")
    }
    let candidate = (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as! Data
    let recoveredManager = SwitchManager(plan: candidate)
    let recoveredMessenger = ControlMessenger()
    let recoveredController = TunnelMethodChannel(messenger: recoveredMessenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { recovered }, loadPreferences: { [recoveredManager] })
    defer { withExtendedLifetime(recoveredController) {} }
    _ = try await recoveredMessenger.call("state")
    let restored = try JSONSerialization.jsonObject(with:
      (recoveredManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as! Data) as! [String: Any]
    guard !recovered.runtimeReconciliationRequired, recoveredManager.fixtureSession.status == .disconnected,
          restored["secretRef"] as? String == firstRef else {
      throw Failure(message: "real handler did not reconcile interrupted selection")
    }
    // The original owner is an independent simulated process; restore its
    // fixture intent after the simulated relaunch's orderly Stop.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    manager.resumeSave()
    _ = try await switching.value
    guard store.selectedNodeID() == second, !store.publicationInProgress else {
      throw Failure(message: "completed handler selection was not committed")
    }
    print("PASS real selection handler journals provider/save gap and relaunch restores catalog/plan agreement")

    manager.pauseSave = true
    let cancelled = Task { try await messenger.call("selectNode", arguments: ["id": first]) }
    while manager.pendingSave == nil { await Task.yield() }
    let stopping = Task { try await messenger.call("disconnect") }
    while TunnelCommandCoordinator(defaults: defaults).intent != .disconnected { await Task.yield() }
    manager.resumeSave()
    do { _ = try await cancelled.value; throw Failure(message: "cancelled selection completed") }
    catch let failure as Failure where failure.message == "selectNode: operation_cancelled" {}
    _ = try await stopping.value
    _ = try await messenger.call("state")
    guard store.selectedNodeID() == second, !store.publicationInProgress, !store.runtimeReconciliationRequired,
          manager.fixtureSession.status == .disconnected,
          TunnelCommandCoordinator(defaults: defaults).intent == .disconnected else {
      throw Failure(message: "Stop lost selection recovery or restarted provider")
    }
    print("PASS Stop crossing saved-plan publication preserves committed selection and reconciles without reconnecting")

    // A fail-closed provider answers prepareStop with "quarantined"; Stop is the way out.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let quarantined = SwitchManager(plan: candidate)
    quarantined.fixtureSession.stopCode = "quarantined"
    quarantined.onDemandRules = [NEOnDemandRuleConnect()]
    quarantined.isOnDemandEnabled = true
    let quarantinedMessenger = ControlMessenger()
    let quarantinedController = TunnelMethodChannel(messenger: quarantinedMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { store }, loadPreferences: { [quarantined] })
    defer { withExtendedLifetime(quarantinedController) {} }
    _ = try await quarantinedMessenger.call("disconnect")
    guard quarantined.fixtureSession.status == .disconnected, !quarantined.isOnDemandEnabled else {
      throw Failure(message: "Stop failed while the provider was quarantined")
    }
    print("PASS Stop disables On Demand and stops a quarantined provider")

    // These replies mean the provider kept the previous plan running.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let refused = SwitchManager(plan: candidate)
    let refusedMessenger = ControlMessenger()
    let refusedController = TunnelMethodChannel(messenger: refusedMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { store }, loadPreferences: { [refused] })
    defer { withExtendedLifetime(refusedController) {} }
    for (code, expected) in [("restored", "node_switch_failed_restored"), ("rejected", "node_switch_failed_restored"),
                             ("missing_credentials", "automation_missingCredentials"),
                             ("invalid_configuration", "automation_invalidConfiguration"),
                             ("resolution_failed", "automation_indeterminate")] {
      refused.fixtureSession.switchCode = code
      let switches = refused.fixtureSession.switches
      do {
        _ = try await refusedMessenger.call("selectNode", arguments: ["id": first])
        throw Failure(message: "refused \(code) switch was accepted")
      } catch let failure as Failure where failure.message == "selectNode: \(expected)" {}
      let pending = store.runtimeReconciliationRequired
      let state = try await refusedMessenger.call("state")
      let saved = (refused.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as? Data
      guard !pending, state["state"] as? String == "connected", state["connectionIntent"] as? String == "connected",
            store.selectedNodeID() == second, refused.fixtureSession.switches == switches + 1, saved == candidate else {
        throw Failure(message: "refused \(code) switch left reconciliation that stops the working previous plan")
      }
    }
    print("PASS refused node switch keeps the previous plan connected with nothing left to reconcile")

    // The provider rejects a live switch to other runtime settings, so a server with its
    // own IP preference needs a restart, as on iOS.
    _ = try await store.setNodeIPPreference(nodeID: first, preference: "ipv6")
    let restarting = SwitchManager(plan: candidate)
    restarting.fixtureSession.switchCode = "rejected"
    restarting.fixtureSession.startable = true
    let restartingMessenger = ControlMessenger()
    let restartingController = TunnelMethodChannel(messenger: restartingMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { store }, loadPreferences: { [restarting] })
    defer { withExtendedLifetime(restartingController) {} }
    do { _ = try await restartingMessenger.call("selectNode", arguments: ["id": first]) }
    catch let failure as Failure { throw Failure(message: "switch to another IP preference: \(failure.message)") }
    let restarted = try JSONSerialization.jsonObject(with:
      (restarting.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as! Data) as! [String: Any]
    guard store.selectedNodeID() == first, restarting.fixtureSession.switches == 0, restarting.fixtureSession.starts == 1,
          (restarted["settings"] as? [String: Any])?["preferredIP"] as? String == "ipv6" else {
      throw Failure(message: "a switch to another IP preference did not restart the provider with the new plan")
    }
    print("PASS a switch to a server with another IP preference restarts the provider")
    // A settings change rebuilds the selected server's plan; global settings must not replace it.
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    _ = try await restartingMessenger.call("updateTunnelSettings", arguments: ["muxEnabled": true, "tlsFingerprint": "firefox"])
    let reapplied = try JSONSerialization.jsonObject(with:
      (restarting.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as! Data) as! [String: Any]
    let reappliedSettings = reapplied["settings"] as? [String: Any]
    guard reapplied["backend"] == nil, reappliedSettings?["preferredIP"] as? String == "ipv6",
          reappliedSettings?["muxEnabled"] as? Bool == true, reappliedSettings?["tlsFingerprint"] as? String == "firefox",
          restarting.fixtureSession.status == .connected else {
      throw Failure(message: "a settings change replaced the selected server's plan with global settings")
    }
    defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
    print("PASS a settings change keeps the selected server's IP preference and native plan")
    // With a Connect rule installed the system restarts a stopped tunnel by itself on the plan it
    // already has, so a settings change or an ICMP ping must lift the rule while it restarts the provider.
    let demanding = SwitchManager(plan: candidate)
    demanding.fixtureSession.startable = true
    let demandingMessenger = ControlMessenger()
    let demandingController = TunnelMethodChannel(messenger: demandingMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { store }, loadPreferences: { [demanding] })
    defer { withExtendedLifetime(demandingController) {} }
    _ = try await demandingMessenger.call("updateTunnelSettings", arguments: ["onDemandEnabled": true])
    guard demanding.isOnDemandEnabled, demanding.fixtureSession.starts == 0 else {
      throw Failure(message: "On Demand did not install on the connected tunnel")
    }
    _ = try await demandingMessenger.call("updateTunnelSettings", arguments: ["muxEnabled": true])
    _ = try await demandingMessenger.call("pingNode", arguments: ["nodeId": second, "protocol": "icmp",
      "method": "GET", "mode": "default", "timeout": 5, "url": ""])
    guard demanding.fixtureSession.onDemandRestarts == 0, demanding.fixtureSession.starts == 2,
          demanding.isOnDemandEnabled, demanding.fixtureSession.status == .connected else {
      throw Failure(message: "a restart left On Demand to bring back the old plan: " +
        "\(demanding.fixtureSession.onDemandRestarts) system restarts, \(demanding.fixtureSession.starts) starts")
    }
    defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
    print("PASS a settings change and an ICMP ping restart the provider themselves and keep On Demand")
    await record { try await untrustedWiFiCheck(store: store, defaults: defaults, plan: candidate) }
    await record { try await shortcutConnectionCheck(store: store, defaults: defaults, plan: candidate) }
    // Back on the second server's plan, clearing the first server's preference changes no running plan,
    // which this fixture could not validate without the core helper.
    try store.commitSelection(nodeID: second)
    let resetting = SwitchManager(plan: candidate)
    let resettingMessenger = ControlMessenger()
    let resettingController = TunnelMethodChannel(messenger: resettingMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { store }, loadPreferences: { [resetting] })
    defer { withExtendedLifetime(resettingController) {} }
    _ = try await resettingMessenger.call("state")
    _ = try await store.setNodeIPPreference(nodeID: first, preference: nil)
    try await pingChecks(store: store, defaults: defaults)
    await record { try await fixedAutomationSelectionCheck(store: store, defaults: defaults, plan: candidate, pinned: second, other: first) }
    await record { try await refusedAutomaticSwitchCheck(store: store, defaults: defaults, nodes: [first, second]) }
    await record { try await extensionVersionCheck(store: store, defaults: defaults, plan: candidate) }
    await record { try await stoppedCoreCheck(store: store, defaults: defaults, plan: candidate) }
  }

  // The provider keeps its routes when its core stops by itself and the system says reasserting,
  // as during a server switch. The app reads the provider to tell them apart.
  static func stoppedCoreCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data) async throws {
    let kept = defaults.object(forKey: "ElarniConnectionIntentV1")
    defer { defaults.set(kept, forKey: "ElarniConnectionIntentV1") }
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: plan)
    let session = manager.fixtureSession
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    func state() async throws -> String { try await messenger.call("state")["state"] as? String ?? "" }
    func stop() { session.fixtureStatus = .reasserting; session.providerState = "protectedFailure" }
    func restarted(_ count: Int) async throws {
      while session.switches < count || controller.coreRestartWork != nil { await Task.yield() }
      guard try await state() == "connected" else { throw Failure(message: "restart \(count) left the core stopped") }
    }
    session.fixtureStatus = .reasserting
    session.providerState = "reasserting"
    guard try await state() == "reasserting", controller.coreRestartWork == nil else {
      throw Failure(message: "a server switch in progress was reported as a stopped core")
    }
    // With recovery off the app restarts the core itself, live: the routes stay and nothing stops.
    stop()
    guard try await state() == "failed" else { throw Failure(message: "a core that stopped by itself showed as reconnecting") }
    try await restarted(1)
    stop()
    guard try await state() == "failed" else { throw Failure(message: "a second stop was not reported") }
    try await restarted(2)
    // A third stop within ten minutes stays failed.
    stop()
    guard try await state() == "failed", controller.coreRestartWork == nil, session.switches == 2 else {
      throw Failure(message: "a core restarted more than twice in ten minutes")
    }
    // Connect still restarts it, past that bound.
    _ = try await messenger.call("connect")
    guard session.switches == 3, session.starts == 0, try await state() == "connected" else {
      throw Failure(message: "Connect left a stopped core: \(session.switches) switches, \(session.starts) starts")
    }
    // Recovery, when on, restarts the core within its own budget.
    controller.coreRestarts = CoreRestartBudget()
    controller.automationConfiguration.enabled = true
    stop()
    guard try await state() == "failed", controller.coreRestartWork == nil, session.switches == 3 else {
      throw Failure(message: "the app restarted a core that recovery owns")
    }
    controller.automationConfiguration.enabled = false
    // Xray's own TUN cannot switch live, and a stopped provider would open the routes, so it stays failed.
    var xray = try JSONSerialization.jsonObject(with: plan) as! [String: Any]
    xray["backend"] = "xrayTun"
    let configuration = manager.protocolConfiguration as! NETunnelProviderProtocol
    configuration.providerConfiguration = ["planPayload": try JSONSerialization.data(withJSONObject: xray)]
    guard try await state() == "failed", controller.coreRestartWork == nil, session.switches == 3 else {
      throw Failure(message: "the app restarted Xray's own TUN by itself")
    }
    // Stop releases the routes of a failed provider.
    _ = try await messenger.call("disconnect")
    guard session.fixtureStatus == .disconnected, try await state() == "disconnected" else {
      throw Failure(message: "Stop left a failed provider running")
    }
    print("PASS a core that stopped by itself shows as failed, restarts live twice in ten minutes, then on Connect")
  }

  // A stale build can register its own extension, which macOS then runs for this app; the app says so once per instance.
  static func extensionVersionCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data) async throws {
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: plan)
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    _ = try await messenger.call("state")
    guard messenger.notices.isEmpty else { throw Failure(message: "this app's own extension was reported as another copy's") }
    manager.fixtureSession.instanceID = "stale"
    manager.fixtureSession.extensionVersion = "1.2.2+44"
    _ = try await messenger.call("state")
    _ = try await messenger.call("state")
    guard messenger.notices.count == 1, messenger.notices[0].contains("1.2.2+44"), messenger.notices[0].contains("1.2.3+45") else {
      throw Failure(message: "a running extension of another version was not reported once: \(messenger.notices)")
    }
    manager.fixtureSession.instanceID = "older"
    manager.fixtureSession.extensionVersion = nil
    _ = try await messenger.call("state")
    guard messenger.notices.count == 2 else { throw Failure(message: "an extension too old to report its version was not reported") }
    print("PASS the app warns once per instance when the running extension is not its own version")
  }

  // Settings hide the test URL for TCP and ICMP, so the app sends it empty.
  static func pingChecks(store: SubscriptionStore, defaults: UserDefaults) async throws {
    // A listening socket completes the TCP handshake without accept().
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    defer { close(listener) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    var length = socklen_t(address.sin_len)
    let listening = withUnsafeMutablePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        bind(listener, $0, length) == 0 && listen(listener, 4) == 0 && getsockname(listener, $0, &length) == 0
      }
    }
    guard listener >= 0, listening else { throw Failure(message: "ping fixture listener") }
    let id = try store.registerProfiles("socks://127.0.0.1:\(UInt16(bigEndian: address.sin_port))#Ping")
    _ = try await store.refresh(id: id)
    let subscriptions = store.snapshot()["subscriptions"] as! [[String: Any]]
    guard let nodes = subscriptions.first(where: { $0["id"] as? String == id })?["nodes"] as? [[String: Any]],
          let node = nodes.first(where: { $0["name"] as? String == "Ping" })?["id"] as? String else { throw Failure(message: "ping fixture import") }
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [] })
    defer { withExtendedLifetime(controller) {} }
    func ping(_ pingProtocol: String) async throws -> [String: Any] {
      try await messenger.call("pingNode", arguments: ["nodeId": node, "protocol": pingProtocol,
        "method": "GET", "mode": "default", "timeout": 5, "url": ""])
    }
    let reply = try await ping("tcp")
    guard reply["status"] as? String == "success", reply["latencyMs"] is Int else {
      throw Failure(message: "TCP ping without a test URL")
    }
    do { _ = try await ping("proxy"); throw Failure(message: "proxy ping accepted an empty test URL") }
    catch let failure as Failure where failure.message == "pingNode: operation_failed" {}
    print("PASS TCP ping needs no test URL; proxy ping still requires one")

    // Include all networks sends the Runner's own probes into the tunnel, whose stack completes
    // any handshake itself: a test of the unselected server would report a made-up latency or fail.
    let settings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer { defaults.set(settings, forKey: "ElarniTunnelSettingsV1") }
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let connected = ControlMessenger()
    let connectedController = TunnelMethodChannel(messenger: connected, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [SwitchManager(plan: Data())] })
    defer { withExtendedLifetime(connectedController) {} }
    guard store.selectedNodeID() != node else { throw Failure(message: "ping fixture is the selected server") }
    for pingProtocol in ["tcp", "proxy"] {
      do {
        _ = try await connected.call("pingNode", arguments: ["nodeId": node, "protocol": pingProtocol,
          "method": "GET", "mode": "default", "timeout": 5, "url": pingProtocol == "tcp" ? "" : "https://example.invalid/"])
        throw Failure(message: "a connected \(pingProtocol) test under Include all networks ran")
      } catch let failure as Failure where failure.message == "pingNode: disconnect_to_test" {}
    }
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    print("PASS while connected with Include all networks, Direct TCP and other servers' proxy tests ask for a disconnect")
  }

  // Two servers in separate subscriptions, kept in an in-memory keychain; the first is selected unless
  // [selecting] is false.
  static func twoSubscriptions(_ directory: URL, selecting: Bool = true) async throws
    -> (store: SubscriptionStore, selected: (subscription: String, node: String), other: (subscription: String, node: String)) {
    var values: [String: Data] = [:]
    func key(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as! String }
    let secrets = SubscriptionSecretAccess(add: { query, _ in
      let account = key(query)
      guard values[account] == nil else { return errSecDuplicateItem }
      values[account] = (query as NSDictionary)[kSecValueData] as? Data
      return errSecSuccess
    }, copy: { query, output in
      guard let data = values[key(query)] else { return errSecItemNotFound }
      output?.pointee = data as CFData; return errSecSuccess
    }, update: { query, attributes in
      values[key(query)] = (attributes as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
    }, delete: { query in values.removeValue(forKey: key(query)); return errSecSuccess },
      accessGroup: { "TEST.com.elarni.other-assets-checks" })
    let store = try SubscriptionStore(directory: directory,
      routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate); try store.finishPublication(candidate)
    }
    func importNode(_ link: String) async throws -> (subscription: String, node: String) {
      let id = try store.registerProfiles(link)
      _ = try await store.refresh(id: id)
      let groups = store.snapshot()["subscriptions"] as! [[String: Any]]
      let nodes = groups.first(where: { $0["id"] as? String == id })!["nodes"] as! [[String: Any]]
      return (id, nodes[0]["id"] as! String)
    }
    let selected = try await importNode("socks://127.0.0.1:1080#Selected")
    // A hidden import keeps its own group, so this server is in another subscription.
    let other = try await importNode("#hide-url: yes\nsocks://127.0.0.1:1081#Other")
    if selecting { try store.commitSelection(nodeID: selected.node) }
    return (store, selected, other)
  }

  // A server's Xray JSON shows and takes a hand edit under the rules sharing follows, with the
  // Windows and Linux codes. No server is selected: a selected one's new plan needs the core helper.
  static func nodeConfigCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-node-config-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, local, hidden) = try await twoSubscriptions(directory, selecting: false)
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [] })
    defer { withExtendedLifetime(controller) {} }
    func shown() async throws -> String {
      guard let config = try await messenger.call("nodeConfig", arguments: ["id": local.node])["config"] as? [String: Any],
            config["outbounds"] is [[String: Any]] else { throw Failure(message: "nodeConfig did not return the stored Xray JSON") }
      return String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]), as: UTF8.self)
    }
    let stored = try await shown()
    guard stored.contains("1080") else { throw Failure(message: "the shown config is not the imported server's: \(stored)") }
    for (method, arguments) in [("nodeConfig", ["id": hidden.node]),
                                ("updateNodeConfig", ["nodeId": hidden.node, "content": stored])] {
      do { _ = try await messenger.call(method, arguments: arguments); throw Failure(message: "\(method) ignored a provider that hides configs") }
      catch let failure as Failure where failure.message == "\(method): sharing_disabled" {}
    }
    let ref = try store.outboundRef(nodeID: local.node), revision = try store.configurationRevision(nodeID: local.node)
    // Two servers, a Telegram proxy and text that is no server are not one Xray server.
    for content in ["socks://127.0.0.1:1090#One\nsocks://127.0.0.1:1091#Two",
                    "tg://proxy?server=127.0.0.1&port=443&secret=0123456789abcdef0123456789abcdef", "not a server"] {
      do {
        _ = try await messenger.call("updateNodeConfig", arguments: ["nodeId": local.node, "content": content])
        throw Failure(message: "an edit that is not one Xray server was saved: \(content)")
      } catch let failure as Failure where failure.message == "updateNodeConfig: unsupported_profile" {}
      guard try store.outboundRef(nodeID: local.node) == ref, try await shown() == stored else {
        throw Failure(message: "a refused edit changed the server")
      }
    }
    // An edit that changes nothing keeps the server's secret and revision.
    _ = try await messenger.call("updateNodeConfig", arguments: ["nodeId": local.node, "content": stored])
    guard try store.outboundRef(nodeID: local.node) == ref else { throw Failure(message: "an unchanged edit replaced the secret") }
    let edit = stored.replacingOccurrences(of: "1080", with: "1090")
    let reply = try await messenger.call("updateNodeConfig", arguments: ["nodeId": local.node, "content": edit])
    let saved = try await shown()
    let catalog = try JSONSerialization.jsonObject(with: Data(contentsOf: directory.appendingPathComponent("subscriptions-v1.json"))) as? [String: Any]
    let persisted = (catalog?["subscriptions"] as? [[String: Any]])?.flatMap { $0["nodes"] as? [[String: Any]] ?? [] }
      .first { $0["id"] as? String == local.node }
    let newRef = try store.outboundRef(nodeID: local.node)
    guard reply["subscriptions"] is [[String: Any]], saved.contains("1090"), !saved.contains("1080"),
          newRef != ref, persisted?["outboundRef"] as? String == newRef,
          try store.configurationRevision(nodeID: local.node) != revision else {
      throw Failure(message: "a valid edit was not saved as the server's config with a new revision: \(saved)")
    }
    print("PASS a server's config shows and takes one Xray server; hidden providers and other edits are refused")

    guard try await messenger.call("qrCode", arguments: ["text": "elarni-check"])["png"] is String else {
      throw Failure(message: "qrCode returned no image")
    }
    do {
      _ = try await messenger.call("saveFile", arguments: ["kind": "zip", "bytes": FlutterStandardTypedData(bytes: Data([1]))])
      throw Failure(message: "saveFile accepted a kind the app never saves")
    } catch let failure as Failure where failure.message == "saveFile: invalid_request" {}
    print("PASS qrCode draws any text, and saveFile refuses an unknown kind before a panel opens")
  }

  // A local group's servers share as the store's links. A server without one is refused by name and a
  // hidden import's group not at all, with the Windows and Linux codes the Flutter side words.
  static func shareLinksCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-share-links-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, local, hidden) = try await twoSubscriptions(directory, selecting: false)
    // libXray writes no link for an HTTP proxy; it joins the first local group.
    _ = try await store.refresh(id: try store.registerProfiles("http://127.0.0.1:8080#Web"))
    let groups = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let nodes = groups.first { $0["id"] as? String == local.subscription }?["nodes"] as? [[String: Any]] ?? []
    guard let web = nodes.first(where: { $0["name"] as? String == "Web" })?["id"] as? String else {
      throw Failure(message: "the HTTP proxy did not join the local group")
    }
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [] })
    defer { withExtendedLifetime(controller) {} }
    let text = try await messenger.call("shareLinks",
      arguments: ["subscriptionId": local.subscription, "nodeIds": [local.node]])["text"] as? String
    guard let text, text == (try store.shareLinks(subscriptionID: local.subscription, nodeIDs: [local.node])),
          text.hasPrefix("socks://"), text.hasSuffix("#Selected") else {
      throw Failure(message: "shareLinks did not return the store's link of a local group's server: \(text ?? "none")")
    }
    let refusals: [(arguments: [String: Any], code: String, details: String?)] = [
      (["subscriptionId": local.subscription, "nodeIds": [local.node, web]], "no_share_link", "Web"),
      (["subscriptionId": hidden.subscription, "nodeIds": [hidden.node]], "sharing_disabled", nil),
    ]
    for (arguments, code, details) in refusals {
      do {
        _ = try await messenger.call("shareLinks", arguments: arguments)
        throw Failure(message: "shareLinks shared a server it must refuse: \(arguments)")
      } catch let failure as Failure where failure.message == "shareLinks: \(code)" {}
      guard messenger.lastError?.details as? String == details else {
        throw Failure(message: "shareLinks refused \(code) with details \(String(describing: messenger.lastError?.details))")
      }
    }
    print("PASS a local group's servers share as links; one without a link is named and a hidden group refused")
  }

  // Recovery may list servers of any subscription, and a manual choice keeps them as backups.
  static func crossSubscriptionRecoveryCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-cross-recovery-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, other) = try await twoSubscriptions(directory)
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    // Backups are checked only through a tunnel that carries all traffic.
    _ = try await messenger.call("updateTunnelSettings", arguments: ["includeAllNetworks": true])
    func target(_ id: String) -> [String: Any] {
      ["id": id, "url": "https://\(id).invalid/", "expectedStatus": 204, "expectedBody": ""]
    }
    let configured = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
      "policy": "orderedFallback", "subscriptionID": selected.subscription, "nodeIDs": [selected.node, other.node],
      "russianEntryNodeIDs": [other.node], "targets": [target("one"), target("two")]])
    guard configured["whitelistMode"] as? Bool == false else {
      throw Failure(message: "the recovery status does not report whitelist mode")
    }
    _ = try await messenger.call("selectNode", arguments: ["id": other.node])
    let configuration = try await messenger.call("automationStatus")["configuration"] as? [String: Any]
    guard configuration?["policy"] as? String == "orderedFallback",
          configuration?["nodeIDs"] as? [String] == [other.node, selected.node],
          configuration?["russianEntryNodeIDs"] as? [String] == [other.node] else {
      throw Failure(message: "a manual choice did not keep the backups of another subscription: \(String(describing: configuration))")
    }
    print("PASS recovery lists servers of any subscription, and a manual choice keeps them as backups")
  }

  // A tunnel that recovery may move names the other allowed servers in its plan, for its core to move to by
  // itself (TunnelPlan.failover). When the core has moved, the selection follows it with nothing restarted;
  // a provider that refuses leaves the selection and the plan as they were.
  static func coreFailoverCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-core-failover-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, other) = try await twoSubscriptions(directory)
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    // Backups are checked only through a tunnel that carries all traffic.
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { manager.system() })
    defer { withExtendedLifetime(controller) {} }
    func configure(_ policy: String, _ nodes: [String]) async throws {
      _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
        "policy": policy, "subscriptionID": selected.subscription, "nodeIDs": nodes,
        "targets": [["id": "one", "url": "https://one.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
    }
    func failover(_ plan: Data?) throws -> [String: Any]? {
      try plan.flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: Any] }?["failover"] as? [String: Any]
    }
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration?["planPayload"] as? Data
    }
    let own = try store.outboundRef(nodeID: selected.node), backup = try store.outboundRef(nodeID: other.node)
    // A pinned server has none to move to. The provider runs the plan this controller builds for it.
    try await configure("fixed", [selected.node])
    let pinned = try controller.automationContext(nodeID: selected.node).plan
    guard try failover(pinned) == nil, session.switches == 0 else {
      throw Failure(message: "a pinned server's plan names servers to move to, or pinning it restarted the core")
    }
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": pinned]
    // Allowing another server gives the running tunnel its new plan: a live switch, as a change of server is.
    try await configure("orderedFallback", [selected.node, other.node])
    let running = try controller.automationContext(nodeID: selected.node).plan
    guard let named = try failover(running), named["servers"] as? [String] == [backup],
          named["targets"] as? [String] == ["https://one.invalid/"],
          try failover(try controller.automationContext(nodeID: other.node).plan)?["servers"] as? [String] == [own],
          session.switches == 1, savedPlan() == running else {
      throw Failure(message: "the plan does not name the other allowed server, or the connected tunnel did not take it")
    }
    // The same servers again change nothing.
    try await configure("orderedFallback", [selected.node, other.node])
    guard session.switches == 1 else { throw Failure(message: "an unchanged recovery list restarted the core") }

    // The core moved to the backup. A provider that refuses the backup's plan keeps everything as it was.
    session.providerState = "connected"
    session.failover = ["active": backup, "switches": 1, "exhausted": false, "members": [
      ["server": own, "state": "failed", "reason": "silent"], ["server": backup, "state": "active"]]]
    // The app reads the move with the provider's state. The round that follows the core is due at once, and
    // stays due whatever asks for the next round after that read, as each channel call does at its end: on a
    // Mac the selection followed only at the next health check, up to half a minute later.
    let clock = controller.automationNow
    controller.automationNow = { 100 }
    _ = controller.automation.pathChanged("path", available: true, now: 100)
    controller.automation.healthy(now: 100, jitter: 0)
    // A round that runs may have begun before the move, and sets the next one's time as it ends: the
    // first read after it asks.
    controller.automationWork = Task {}
    _ = try await messenger.call("runtimeMetrics")
    guard controller.automation.healthAt == 130 else {
      throw Failure(message: "a core's move read during a round was counted as asked for")
    }
    controller.automationWork = nil
    _ = try await messenger.call("runtimeMetrics")
    guard controller.automation.healthAt == 100 else {
      throw Failure(message: "a core that moved by itself is followed only at the next health check: " +
        "due at \(String(describing: controller.automation.healthAt)), read at 100")
    }
    controller.automationNow = clock
    session.adoptCode = "rejected"
    guard try await controller.followCore() == false, session.adopts == 1, store.selectedNodeID() == selected.node,
          !store.runtimeReconciliationRequired, savedPlan() == running else {
      throw Failure(message: "a refused adoption changed the selection or the saved plan")
    }
    session.adoptCode = "adopted"
    let moved = try controller.automationContext(nodeID: other.node).plan
    guard try await controller.followCore(), session.adopts == 2, session.adopted == moved,
          store.selectedNodeID() == other.node, savedPlan() == moved, session.switches == 1,
          !store.runtimeReconciliationRequired else {
      throw Failure(message: "the selection did not follow the core to its backup without a restart")
    }
    let status = try await messenger.call("automationStatus")["core"] as? [String: Any]
    guard status?["activeNodeID"] as? String == other.node, status?["switches"] as? Int == 1,
          status?["exhausted"] as? Bool == false,
          (status?["members"] as? [[String: Any]])?.first?["nodeID"] as? String == selected.node,
          (status?["members"] as? [[String: Any]])?.first?["reason"] as? String == "silent" else {
      throw Failure(message: "the recovery status does not show the core's servers: \(String(describing: status))")
    }
    // On the server the selection names there is nothing to follow.
    guard try await controller.followCore() == false, session.adopts == 2 else {
      throw Failure(message: "a core on the selected server was adopted again")
    }
    // The core moved back, and the answer to the adoption is lost. What the provider runs decides: its
    // plan is the old one (nothing was taken, the selection stays, and nothing is left to reconcile) ...
    session.failover = ["active": own, "switches": 2, "exhausted": false, "members": [
      ["server": backup, "state": "failed", "reason": "silent"], ["server": own, "state": "active"]]]
    session.runningPlan = moved
    session.adoptCode = "dropped"
    guard try await controller.followCore() == false, session.adopts == 3, store.selectedNodeID() == other.node,
          savedPlan() == moved, !store.runtimeReconciliationRequired else {
      throw Failure(message: "an adoption that was not taken and not answered changed the selection, or left a reconciliation: " +
        "selected \(store.selectedNodeID() ?? "-"), reconciliation \(store.runtimeReconciliationRequired)")
    }
    // ... or the new one: the selection follows, as when the answer came.
    session.adoptCode = "lost"
    guard try await controller.followCore(), session.adopts == 4, store.selectedNodeID() == selected.node,
          savedPlan() == running, !store.runtimeReconciliationRequired, session.switches == 1 else {
      throw Failure(message: "an adoption that was taken and not answered did not move the selection: " +
        "selected \(store.selectedNodeID() ?? "-"), reconciliation \(store.runtimeReconciliationRequired)")
    }
    session.adoptCode = "adopted"
    session.failover = nil

    // With recovery off the core must not move by itself: the tunnel takes a plan without servers to move
    // to. A tunnel that refuses it keeps recovery as it was, with its servers: the call fails.
    func recovery(_ enabled: Bool) async throws -> [String: Any] {
      if enabled {
        return try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
          "policy": "orderedFallback", "subscriptionID": selected.subscription, "nodeIDs": [selected.node, other.node],
          "targets": [["id": "one", "url": "https://one.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
      }
      return try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": false,
        "policy": "fixed", "subscriptionID": "", "nodeIDs": [String](), "targets": [[String: Any]]()])
    }
    session.switchCode = "rejected"
    do {
      _ = try await recovery(false)
      throw Failure(message: "recovery was turned off though the tunnel kept the servers its core moves to")
    } catch let failure as Failure where failure.message.hasPrefix("configureAutomation: ") {}
    guard try await messenger.call("automationStatus")["enabled"] as? Bool == true, session.switches == 2,
          try failover(savedPlan())?["servers"] as? [String] == [backup] else {
      throw Failure(message: "a refused plan left recovery off, or the saved plan without the servers the core has")
    }
    session.switchCode = "switched"
    guard try await recovery(false)["enabled"] as? Bool == false, session.switches == 3, try failover(savedPlan()) == nil else {
      throw Failure(message: "turning recovery off left the core its servers to move to")
    }
    guard try await recovery(true)["enabled"] as? Bool == true, session.switches == 4,
          try failover(savedPlan())?["servers"] as? [String] == [backup] else {
      throw Failure(message: "turning recovery on again did not give the tunnel its servers")
    }
    // A tunnel that does not run is started by the system from its saved plan: that plan changes too.
    session.fixtureStatus = .disconnected
    guard try await recovery(false)["enabled"] as? Bool == false, session.switches == 4, try failover(savedPlan()) == nil else {
      throw Failure(message: "turning recovery off while the tunnel was down left its saved plan the servers to move to")
    }
    guard try await recovery(true)["enabled"] as? Bool == true, session.switches == 4,
          try failover(savedPlan())?["servers"] as? [String] == [backup] else {
      throw Failure(message: "turning recovery on while the tunnel was down did not reach its saved plan")
    }
    session.fixtureStatus = .connected
    // The provider takes a plan and the system refuses to save it: the provider goes back to the saved
    // plan, and recovery stays as it was, as after a refusal. Neither is left with what the other has not.
    let kept = savedPlan()
    manager.saveError = NSError(domain: NEVPNErrorDomain, code: 5)
    do {
      _ = try await recovery(false)
      throw Failure(message: "recovery was turned off though the system did not save the tunnel's plan")
    } catch let failure as Failure where failure.message.hasPrefix("configureAutomation: ") {}
    manager.saveError = nil
    _ = try await controller.loadManager()
    guard try await messenger.call("automationStatus")["enabled"] as? Bool == true, session.switches == 6,
          session.switched == kept, savedPlan() == kept, controller.corePlanUnsaved == nil else {
      throw Failure(message: "a plan the system did not save was left with the provider: \(session.switches) switches, " +
        "failover \(String(describing: try failover(savedPlan())))")
    }
    // A third allowed server. A tunnel that refuses its plan when that server is deleted does not undo the
    // deletion, which is saved by then: the call succeeds, and the plan is offered again (a recovery
    // round does that) until the tunnel has it.
    let group = try store.registerProfiles("socks://127.0.0.1:1082#Extra")
    _ = try await store.refresh(id: group)
    let listed = (store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == group }!["nodes"] as! [[String: Any]]
    let extra = listed.compactMap { $0["id"] as? String }.first { $0 != selected.node }!
    let third = try store.outboundRef(nodeID: extra)
    try await configure("orderedFallback", [selected.node, other.node, extra])
    guard session.switches == 7, try failover(savedPlan())?["servers"] as? [String] == [backup, third] else {
      throw Failure(message: "a third allowed server did not reach the tunnel's plan")
    }
    session.switchCode = "rejected"
    _ = try await messenger.call("deleteNode", arguments: ["nodeId": extra])
    guard controller.corePlanStale, session.switches == 8, (try? store.outboundRef(nodeID: extra)) == nil,
          try failover(savedPlan())?["servers"] as? [String] == [backup, third] else {
      throw Failure(message: "a tunnel that refused its plan undid a server's deletion, or the plan is not offered again")
    }
    session.switchCode = "switched"
    try await controller.reconcileCorePlan()
    guard !controller.corePlanStale, session.switches == 9, try failover(savedPlan())?["servers"] as? [String] == [backup] else {
      throw Failure(message: "a deleted server stayed in the tunnel's plan after it was offered again")
    }
    // A deleted backup leaves the running core at once: deleting its keychain entry does not take the
    // server from a core that already has it.
    _ = try await messenger.call("deleteSubscription", arguments: ["id": other.subscription])
    guard session.switches == 10, try failover(savedPlan()) == nil, store.selectedNodeID() == selected.node else {
      throw Failure(message: "deleting a backup's subscription left the server in the tunnel's plan: " +
        "\(session.switches) switches, failover \(String(describing: try failover(savedPlan())))")
    }
    print("PASS a recovery tunnel's plan names its backups, the selection follows the core to one without a restart, and a change of them reaches the tunnel")
  }

  // A routing profile with rules keeps the app from checking a server: its check would follow the rules. The
  // core's own probes go through the server they check, so recovery is accepted under such a profile and the
  // core moves between the servers, each under its own profile's rules, which the plan names. The app itself
  // still checks and moves nothing there.
  static func coreFailoverUnderRulesCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-core-rules-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, other) = try await twoSubscriptions(directory)
    func rules(_ name: String, site: String = "full:example.com") -> String {
      #"{"Name":"\#(name)","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["\#(site)"]}"#
    }
    try store.routing.importProvider(rules("Core rules"), subscriptionID: selected.subscription)
    // The other subscription has a routing profile of its own that says something else, and its server another IP
    // preference than the settings give the selected one: a tunnel of its own, which the core holds behind the
    // selected server's and moves to with its rules.
    try store.routing.importProvider(rules("Other rules", site: "full:example.org"), subscriptionID: other.subscription)
    _ = try await store.setNodeIPPreference(nodeID: other.node, preference: "ipv6")
    guard Set((store.routing.snapshot()["assignments"] as! [String: String]).values).count == 2 else {
      throw Failure(message: "rules fixture: the two subscriptions share one routing profile")
    }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true,
      "preferredIP": "ipv4", "profilePreferredIP": "ipv4"]), forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { manager.system() })
    defer { withExtendedLifetime(controller) {} }
    func configure(_ policy: String, _ nodes: [String]) async throws {
      _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
        "policy": policy, "subscriptionID": selected.subscription, "nodeIDs": nodes,
        "targets": [["id": "one", "url": "https://one.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
    }
    func failover(_ plan: Data?) throws -> [String: Any]? {
      try plan.flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: Any] }?["failover"] as? [String: Any]
    }
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration?["planPayload"] as? Data
    }
    guard try controller.probePolicyHolds(subscriptionID: selected.subscription) == false else {
      throw Failure(message: "rules fixture: the app's own checks are allowed under routing rules")
    }
    let own = try store.outboundRef(nodeID: selected.node), backup = try store.outboundRef(nodeID: other.node)
    // The provider runs the plan this controller builds for the pinned server.
    try await configure("fixed", [selected.node])
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration =
      ["planPayload": try controller.automationContext(nodeID: selected.node).plan]
    do { try await configure("orderedFallback", [selected.node, other.node]) }
    catch { throw Failure(message: "recovery was refused for servers under a routing profile with rules: \(error)") }
    let running = try controller.automationContext(nodeID: selected.node).plan
    guard try failover(running)?["servers"] as? [String] == [backup], session.switches == 1, savedPlan() == running else {
      throw Failure(message: "under routing rules the plan does not name the server the core moves to: " +
        "\(String(describing: try failover(running))), \(session.switches) switches")
    }
    // Each backup with the rules it runs under: its own profile's route model and its own IP preference. The plan of
    // the backup names the selected server the same way.
    let theirs = try store.routing.runtimeRevision(subscriptionID: other.subscription), mine = try store.routing.runtimeRevision(subscriptionID: selected.subscription)
    let members = try failover(running)?["members"] as? [[String: Any]]
    let back = try failover(try controller.automationContext(nodeID: other.node).plan)?["members"] as? [[String: Any]]
    guard let theirs, let mine, theirs.digest != mine.digest, members?.count == 1,
          members?[0]["routingRevision"] as? String == theirs.name, members?[0]["routingDigest"] as? String == theirs.digest,
          members?[0]["preferredIP"] as? String == "ipv6", members?[0]["sameGeofiles"] is Bool,
          back?.count == 1, back?[0]["routingDigest"] as? String == mine.digest, back?[0]["preferredIP"] as? String == "ipv4" else {
      throw Failure(message: "the plan does not name the rules its backup runs under: \(String(describing: members)), " +
        "and the backup's: \(String(describing: back))")
    }
    // The backup's rules change: the running tunnel takes the plan that names them, by a live switch.
    try store.routing.importProvider(rules("Other rules", site: "full:example.net"), subscriptionID: other.subscription)
    do { try await controller.reconcileCorePlan() }
    catch { throw Failure(message: "a change of the backup's rules did not reach the tunnel: \(error)") }
    let renewed = try store.routing.runtimeRevision(subscriptionID: other.subscription)
    guard let renewed, renewed.digest != theirs.digest, session.switches == 2,
          (try failover(savedPlan())?["members"] as? [[String: Any]])?.first?["routingDigest"] as? String == renewed.digest else {
      throw Failure(message: "a change of the backup's rules left the running tunnel its former plan: \(session.switches) switches")
    }
    // Recovery may be set up; the app's own traffic checks stay off, and the status says so.
    let status = try await messenger.call("automationStatus")
    guard status["policySupported"] as? Bool == true, status["checksSupported"] as? Bool == false else {
      throw Failure(message: "the recovery status under routing rules: policySupported " +
        "\(String(describing: status["policySupported"])), checksSupported \(String(describing: status["checksSupported"]))")
    }
    // The core moved to the backup. The round follows it and checks nothing itself.
    session.providerState = "connected"
    session.failover = ["active": backup, "switches": 1, "exhausted": false, "members": [
      ["server": own, "state": "failed", "reason": "silent"], ["server": backup, "state": "active"]]]
    _ = controller.automation.pathChanged("path", available: true, now: controller.automationNow())
    let moved = try controller.automationContext(nodeID: other.node).plan
    do { try await controller.runAutomationCycle() }
    catch { throw Failure(message: "a recovery round under routing rules failed: \(error)") }
    guard session.adopts == 1, store.selectedNodeID() == other.node, savedPlan() == moved, session.switches == 2,
          try await messenger.call("automationStatus")["status"] as? String == "connectedUnchecked" else {
      throw Failure(message: "under routing rules the selection did not follow the core, or the round restarted the tunnel: " +
        "\(session.adopts) adoptions, \(session.switches) switches, selected \(store.selectedNodeID() ?? "-")")
    }
    // A move of the app's own is refused as before: its check of the new server would follow the rules.
    do {
      try await controller.replaceAutomatically(try controller.automationContext(nodeID: selected.node))
      throw Failure(message: "the app moved to another server by itself under routing rules")
    } catch AutomationFailure.unsupportedPolicy {}
    guard session.switches == 2, store.selectedNodeID() == other.node else {
      throw Failure(message: "a refused move of the app's own switched the tunnel")
    }
    // The user's own choice of an allowed server has no check to refuse it there. These two differ in their IP
    // preference, so the choice restarts the provider, as any such choice does: only the core's own move changes
    // rules and preference without a restart.
    session.failover = nil
    session.startable = true
    let chosen = try await messenger.call("selectNode", arguments: ["id": selected.node])
    guard chosen["state"] as? String == "connected", session.switches == 2, session.starts == 1, store.selectedNodeID() == selected.node else {
      throw Failure(message: "a manual choice under routing rules did not change the tunnel's server: \(chosen["state"] ?? "-"), " +
        "\(session.switches) switches, \(session.starts) starts")
    }
    print("PASS under a routing profile with rules recovery is accepted and the core moves between its servers; the app checks and moves nothing itself")
  }

  // With more servers than a core takes the saved plan's servers stay, so that a follow restarts nothing. An
  // order the user changed is taken as given: the server put first is one the core moves to.
  static func coreFailoverOrderCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-core-order-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, _) = try await twoSubscriptions(directory)
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let group = try store.registerProfiles((0..<17).map { "socks://127.0.0.1:\(1100 + $0)#More\($0)" }.joined(separator: "\n"))
    _ = try await store.refresh(id: group)
    let listed = (store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == group }!["nodes"] as! [[String: Any]]
    let others = listed.compactMap { $0["id"] as? String }.filter { $0 != selected.node }
    guard others.count == 17 else { throw Failure(message: "the fixture has \(others.count) other servers") }
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { manager.system() })
    defer { withExtendedLifetime(controller) {} }
    func configure(_ policy: String, _ nodes: [String]) async throws {
      _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
        "policy": policy, "subscriptionID": selected.subscription, "nodeIDs": nodes,
        "targets": [["id": "one", "url": "https://one.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
    }
    func servers(_ plan: Data?) throws -> [String] {
      let object = try plan.flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: Any] }
      return (object?["failover"] as? [String: Any])?["servers"] as? [String] ?? []
    }
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration?["planPayload"] as? Data
    }
    try await configure("fixed", [selected.node])
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration =
      ["planPayload": try controller.automationContext(nodeID: selected.node).plan]
    let references = try others.map(store.outboundRef(nodeID:))
    try await configure("orderedFallback", [selected.node] + others)
    guard try servers(savedPlan()) == Array(references.prefix(16)), session.switches == 1 else {
      throw Failure(message: "the plan does not name the first servers a core takes: \(try servers(savedPlan()))")
    }
    // The last server is put right behind the selected one.
    try await configure("orderedFallback", [selected.node, others[16]] + others.prefix(16))
    let reordered = try servers(savedPlan())
    guard reordered == [references[16]] + references.prefix(15), session.switches == 2 else {
      throw Failure(message: "the server the user put first is not in the plan: \(reordered)")
    }
    // The plan of a server the core moves to names the servers of the plan that runs, and the same
    // order asked for again changes nothing.
    let moved = try servers(try controller.automationContext(nodeID: others[0]).plan)
    guard Set(moved + [references[0]]) == Set(reordered + [try store.outboundRef(nodeID: selected.node)]) else {
      throw Failure(message: "the plan of the server a core moves to does not name the running plan's servers")
    }
    try await configure("orderedFallback", [selected.node, others[16]] + others.prefix(16))
    guard session.switches == 2 else { throw Failure(message: "an unchanged order restarted the core") }
    print("PASS an order the user changed decides the servers of a plan that cannot name them all")
  }

  // Deleting the selected server's subscription stops the tunnel, but only once the deletion is written:
  // one that fails leaves the subscription, so the connection, its saved plan and the wish to stay
  // connected must be left too.
  static func failedDeletionCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-failed-deletion-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, _) = try await twoSubscriptions(directory)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    defer { try? TunnelCommandCoordinator(defaults: defaults).persist(.disconnected) }
    let plan = Data("{}".utf8)
    let manager = SwitchManager(plan: plan)
    var removals = 0
    manager.removed = { removals += 1 }
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    // The deletion's journal cannot be written while a folder that is not empty has its name.
    let journal = directory.appendingPathComponent("refresh-transaction-v1.json")
    try FileManager.default.createDirectory(at: journal, withIntermediateDirectories: false)
    try Data().write(to: journal.appendingPathComponent("held"))
    do {
      _ = try await messenger.call("deleteSubscription", arguments: ["id": selected.subscription])
      throw Failure(message: "a deletion without its journal was accepted")
    } catch let failure as Failure where failure.message.hasPrefix("deleteSubscription: ") {}
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    }
    guard store.selectedNodeID() == selected.node, manager.fixtureSession.status == .connected, removals == 0,
          savedPlan() == plan, TunnelCommandCoordinator(defaults: defaults).intent == .connected else {
      throw Failure(message: "a deletion that failed stopped the tunnel, removed its saved plan or forgot the wish to stay connected: " +
        "status \(manager.fixtureSession.status.rawValue), \(removals) removals, " +
        "intent \(String(describing: TunnelCommandCoordinator(defaults: defaults).intent))")
    }
    try FileManager.default.removeItem(at: journal)
    // A failure after the tunnel stopped: the store puts the subscription back, and the connection returns.
    manager.removeError = Failure(message: "saved plan removal fixture")
    manager.fixtureSession.startable = true
    do {
      _ = try await messenger.call("deleteSubscription", arguments: ["id": selected.subscription])
      throw Failure(message: "a deletion that could not remove the saved plan was accepted")
    } catch let failure as Failure where failure.message.hasPrefix("deleteSubscription: ") {}
    guard store.selectedNodeID() == selected.node, manager.fixtureSession.status == .connected,
          manager.fixtureSession.starts == 1, TunnelCommandCoordinator(defaults: defaults).intent == .connected else {
      throw Failure(message: "a deletion that failed after stopping the tunnel did not bring the connection back: " +
        "status \(manager.fixtureSession.status.rawValue), \(manager.fixtureSession.starts) starts, " +
        "intent \(String(describing: TunnelCommandCoordinator(defaults: defaults).intent))")
    }
    manager.removeError = nil
    removals = 0
    _ = try await messenger.call("deleteSubscription", arguments: ["id": selected.subscription])
    guard store.selectedNodeID() == nil, manager.fixtureSession.status == .disconnected, removals == 1,
          TunnelCommandCoordinator(defaults: defaults).intent == .disconnected else {
      throw Failure(message: "deleting the selected server's subscription left its tunnel, saved plan or intent")
    }
    print("PASS a deletion that fails leaves or restores the tunnel, its saved plan and intent; one that succeeds stops and removes them")
  }

  // A per-app server target names its server's keychain entry in the saved plan. A deleted one fails
  // the next Connect, not catalog changes while nothing runs, and a restore keeps the target.
  static func perAppTargetCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-targets-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, other) = try await twoSubscriptions(directory)
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    manager.fixtureSession.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    let apps = ["/Applications/A.app/", "/Applications/B.app/"]
    func update(_ targets: [String: String], mode: String = "bypass") async throws -> [String: Any] {
      try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
        "perAppMode": mode, "perAppProcesses": apps, "perAppTargets": targets])
    }
    func savedTargets() throws -> [String: String]? {
      let payload = (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as! Data
      let plan = try JSONSerialization.jsonObject(with: payload) as! [String: Any]
      return (plan["settings"] as? [String: Any])?["perAppTargets"] as? [String: String]
    }
    let socksPort = try await messenger.call("tunnelSettings")["socksPort"] as! Int
    let otherRef = try store.outboundRef(nodeID: other.node)
    let invalid: [[String: String]] = [["/Applications/C.app/": "direct"], [apps[0]: "server:\(otherRef)"], [apps[0]: "node:"],
      [apps[0]: "proxy:socks5://192.0.2.1:1080"], [apps[0]: "proxy:socks5://user:secret@127.0.0.1:1080"],
      [apps[0]: "proxy:socks5://127.0.0.1"], [apps[0]: "proxy:socks5://127.0.0.1:\(socksPort)"]]
    for targets in invalid {
      do { _ = try await update(targets); throw Failure(message: "settings accepted the per-app target \(targets)") }
      catch let failure as Failure where failure.message == "updateTunnelSettings: invalid_settings" {}
    }
    let targets = [apps[0]: "node:\(other.node)", apps[1]: "proxy:socks5://127.0.0.1:1080"]
    let reply = try await update(targets)
    guard reply["perAppTargets"] as? [String: String] == targets,
          try savedTargets() == [apps[0]: "server:\(otherRef)", apps[1]: targets[apps[1]]!] else {
      throw Failure(message: "a per-app server target did not reach the saved plan as its keychain entry: \(String(describing: try savedTargets()))")
    }
    _ = try await update(targets, mode: "off")
    guard try savedTargets() == nil,
          try await messenger.call("tunnelSettings")["perAppTargets"] as? [String: String] == targets else {
      throw Failure(message: "per-app routing off sent its targets to the provider or lost them")
    }
    _ = try await update(targets)
    _ = try await messenger.call("deleteSubscription", arguments: ["id": other.subscription])
    _ = try await messenger.call("assignRoutingProfile", arguments: ["subscriptionId": selected.subscription])
    do { _ = try await messenger.call("connect"); throw Failure(message: "Connect accepted a deleted per-app target server") }
    catch let failure as Failure where failure.message == "connect: per_app_target_missing" {}
    guard manager.fixtureSession.starts == 0 else { throw Failure(message: "a deleted per-app target server started the tunnel") }
    print("PASS per-app server targets reach the plan by keychain entry; a deleted one fails Connect, not catalog changes")

    _ = try await messenger.call("disconnect")
    _ = try await update([apps[0]: "node:\(selected.node)"])
    let password = "per-app-target-check"
    let backup = try await messenger.call("exportCatalogBackup", arguments: ["password": password, "headless": true])["text"] as! String
    _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": password, "headless": true, "content": backup])
    guard let restored = store.selectedNodeID(), restored != selected.node,
          try await messenger.call("tunnelSettings")["perAppTargets"] as? [String: String] == [apps[0]: "node:\(restored)"] else {
      throw Failure(message: "a restore did not follow the per-app target to its renumbered server")
    }
    print("PASS a catalog restore keeps per-app server targets on their renumbered servers")
  }

  // Per-app settings stay on the Mac, so a backup made on another catalog holds none of the IDs their
  // server targets name. Such a target kept its old ID, and every Connect failed, although the same
  // server came back from the backup.
  static func perAppTargetRestoreCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-restore-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, _) = try await twoSubscriptions(directory.appendingPathComponent("device"))
    // Another catalog with the same server under another ID; its hidden import stays out of its backup.
    let (elsewhere, copy, _) = try await twoSubscriptions(directory.appendingPathComponent("elsewhere"))
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    let app = "/Applications/A.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(selected.node)"]])
    let password = "per-app-restore-check"
    let document = try elsewhere.backupCatalog().document
    func sealed(_ document: [String: Any]) throws -> String {
      try TunnelMethodChannel.invokeLibXray(method: "sealCatalogBackup", payload: ["catalog": document, "password": password])["text"] as! String
    }

    // A restore that fails leaves the settings as they were: here the Mac refuses a group choice the
    // server does not offer.
    var refused = document
    var sources = refused["subscriptions"] as! [[String: Any]]
    var nodes = sources[0]["nodes"] as! [[String: Any]]
    nodes[0]["groupOverrides"] = ["Missing group": "none"]
    sources[0]["nodes"] = nodes
    refused["subscriptions"] = sources
    let before = store.snapshot() as NSDictionary
    do {
      _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": password, "headless": true,
        "content": try sealed(refused)])
      throw Failure(message: "the Mac restored a backup with a group choice its server does not offer")
    } catch let failure as Failure where failure.message.hasPrefix("restoreCatalogBackup: ") {}
    guard try await messenger.call("tunnelSettings")["perAppTargets"] as? [String: String] == [app: "node:\(selected.node)"],
          (store.snapshot() as NSDictionary).isEqual(before) else {
      throw Failure(message: "a failed restore changed the per-app targets or the catalog")
    }

    _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": password, "headless": true,
      "content": try sealed(document)])
    let groups = store.snapshot()["subscriptions"] as! [[String: Any]]
    let restoredNodes = groups.count == 1 ? groups[0]["nodes"] as? [[String: Any]] ?? [] : []
    let restored = restoredNodes.count == 1 ? restoredNodes[0]["id"] as? String : nil
    let targets = try await messenger.call("tunnelSettings")["perAppTargets"] as? [String: String]
    guard let restored, restored != selected.node, restored != copy.node, targets == [app: "node:\(restored)"] else {
      throw Failure(message: "a restore of another catalog's backup did not point the per-app target at the same server: " +
        "\(String(describing: targets))")
    }
    print("PASS a restore points a per-app target at the same server from another catalog's backup; a failed one changes nothing")
  }

  // A per-app target whose server the backup does not have, or that named none even before the restore,
  // follows the routing rules after it, as after a delete. It used to keep its ID, and every Connect
  // failed; with no target at all, Bypass would send its app around the VPN.
  static func perAppTargetRestoreFallbackCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-restore-fallback-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, other) = try await twoSubscriptions(directory.appendingPathComponent("device"))
    // The other catalog's hidden import stays out of its backup: the backup has only the shown server.
    let (elsewhere, _, _) = try await twoSubscriptions(directory.appendingPathComponent("elsewhere"))
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    let apps = ["/Applications/A.app/", "/Applications/B.app/", "/Applications/C.app/", "/Applications/D.app/"]
    // A link import joins the shown server's group: a server of this Mac that the backup does not have.
    let spareGroup = try store.registerProfiles("socks://127.0.0.1:1082#Spare")
    _ = try await store.refresh(id: spareGroup)
    let spareNodes = (store.snapshot()["subscriptions"] as! [[String: Any]])
      .first { $0["id"] as? String == spareGroup }?["nodes"] as? [[String: Any]] ?? []
    guard spareGroup == selected.subscription, spareNodes.count == 2,
          let spare = spareNodes.compactMap({ $0["id"] as? String }).first(where: { $0 != selected.node }) else {
      throw Failure(message: "the spare server did not join the shown server's group")
    }
    let targets = [apps[0]: "node:\(selected.node)", apps[1]: "node:\(spare)", apps[2]: "node:\(other.node)",
      apps[3]: "direct"]
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": apps, "perAppTargets": targets])
    // Settings refuse a target on no server; one is left so when its subscription is deleted headless.
    _ = try await messenger.call("deleteSubscription", arguments: ["id": other.subscription])
    guard try await messenger.call("tunnelSettings")["perAppTargets"] as? [String: String] == targets else {
      throw Failure(message: "a headless delete changed the per-app targets")
    }
    let password = "per-app-restore-fallback-check"
    let sealed = try TunnelMethodChannel.invokeLibXray(method: "sealCatalogBackup",
      payload: ["catalog": try elsewhere.backupCatalog().document, "password": password])["text"] as! String
    _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": password, "headless": true, "content": sealed])
    let groups = store.snapshot()["subscriptions"] as! [[String: Any]]
    let restoredNodes = groups.count == 1 ? groups[0]["nodes"] as? [[String: Any]] ?? [] : []
    let restored = restoredNodes.count == 1 ? restoredNodes[0]["id"] as? String : nil
    let settings = try await messenger.call("tunnelSettings")
    guard let restored,
          settings["perAppTargets"] as? [String: String] == [apps[0]: "node:\(restored)", apps[1]: "routing",
            apps[2]: "routing", apps[3]: "direct"],
          settings["perAppProcesses"] as? [String] == apps else {
      throw Failure(message: "a restore left per-app targets on servers it did not bring back: " +
        "\(String(describing: settings["perAppTargets"])), rules \(String(describing: settings["perAppProcesses"]))")
    }
    print("PASS a restore gives the routing target to apps whose server the backup lacks or that named none; their rules stay")
  }

  // A backup can hold a server only as hidden, as a URL subscription's deleted one. A per-app target is built
  // only from a shown server, so the app gets the routing target, which the restore message names; it used to
  // get the hidden server, and every Connect failed.
  static func perAppTargetRestoreHiddenCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-restore-hidden-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, _) = try await twoSubscriptions(directory.appendingPathComponent("device"))
    // Another catalog with the same server under another ID, and a second server in its group.
    let (elsewhere, copy, _) = try await twoSubscriptions(directory.appendingPathComponent("elsewhere"))
    let shownGroup = try elsewhere.registerProfiles("socks://127.0.0.1:1085#Shown")
    _ = try await elsewhere.refresh(id: shownGroup)
    guard shownGroup == copy.subscription else { throw Failure(message: "the shown server did not join the copy's group") }
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    let app = "/Applications/A.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(selected.node)"]])
    // The backup holds the app's server, the same configuration, only as hidden; the other server is selected.
    var document = try elsewhere.backupCatalog().document
    guard var sources = document["subscriptions"] as? [[String: Any]], sources.count == 1,
          var nodes = sources[0]["nodes"] as? [[String: Any]], nodes.count == 2,
          let index = nodes.firstIndex(where: { $0["id"] as? String == copy.node }) else {
      throw Failure(message: "the hidden-server restore fixture's backup does not hold the copy's group")
    }
    sources[0]["hiddenNodes"] = [nodes.remove(at: index)]
    sources[0]["nodes"] = nodes
    document["subscriptions"] = sources
    document["selectedNodeId"] = nodes[0]["id"]
    let password = "per-app-restore-hidden-check"
    let sealed = try TunnelMethodChannel.invokeLibXray(method: "sealCatalogBackup",
      payload: ["catalog": document, "password": password])["text"] as! String
    do {
      _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": password, "headless": true, "content": sealed])
    } catch let failure as Failure {
      throw Failure(message: "a restore of a backup with the app's server hidden: \(failure.message)")
    }
    let groups = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let hidden = groups.count == 1 ? (groups[0]["hiddenNodes"] as? [Any])?.count : nil
    let targets = try await messenger.call("tunnelSettings")["perAppTargets"] as? [String: String]
    guard hidden == 1, targets == [app: "routing"] else {
      throw Failure(message: "a restore that holds an app's server only hidden did not give the app the routing target: " +
        "\(String(describing: targets)), \(String(describing: hidden)) hidden servers")
    }
    print("PASS a restore gives the routing target to an app whose server the backup holds only hidden")
  }

  // While connected, an update that drops the server an app is routed through still publishes, as
  // on Windows, Linux and Android: the tunnel keeps its plan and that server's secret, the refresh says
  // why, and once nothing runs the next Connect names the rule.
  static func perAppTargetRefreshCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-refresh-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    var values: [String: Data] = [:]
    func key(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as! String }
    let secrets = SubscriptionSecretAccess(add: { query, _ in
      let account = key(query)
      guard values[account] == nil else { return errSecDuplicateItem }
      values[account] = (query as NSDictionary)[kSecValueData] as? Data
      return errSecSuccess
    }, copy: { query, output in
      guard let data = values[key(query)] else { return errSecItemNotFound }
      output?.pointee = data as CFData; return errSecSuccess
    }, update: { query, attributes in
      values[key(query)] = (attributes as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
    }, delete: { query in values.removeValue(forKey: key(query)); return errSecSuccess },
      accessGroup: { "TEST.com.elarni.per-app-refresh-checks" })
    let store = try SubscriptionStore(directory: directory,
      routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate); try store.finishPublication(candidate)
    }
    let id = try store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Routed")
    _ = try await store.refresh(id: id)
    let groups = store.snapshot()["subscriptions"] as! [[String: Any]]
    let nodes = groups[0]["nodes"] as! [[String: Any]]
    guard nodes.count == 2 else { throw Failure(message: "per-app refresh fixture import") }
    let selected = nodes[0]["id"] as! String, routed = nodes[1]["id"] as! String
    try store.commitSelection(nodeID: selected)
    let routedRef = try store.outboundRef(nodeID: routed)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    defer { try? TunnelCommandCoordinator(defaults: defaults).persist(.disconnected) }
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    let app = "/Applications/A.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(routed)"]])
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    }
    let running = savedPlan()
    guard let running, String(decoding: running, as: UTF8.self).contains("server:\(routedRef)") else {
      throw Failure(message: "the per-app refresh fixture's plan does not route the app through its server")
    }
    // The tunnel now runs this plan, and the provider's next list leaves out the app's server.
    manager.fixtureSession.fixtureStatus = .connected
    values["subscription.\(id).source"] = Data("socks://127.0.0.1:1080#Selected".utf8)
    let reply = try await messenger.call("refreshSubscription", arguments: ["id": id])
    let notice = "A server that an app is routed through is gone from its subscription. The connection keeps the old settings; " +
      "choose another server for that app in Per-app routing."
    guard store.names(nodeID: routed) == nil, store.selectedNodeID() == selected, reply["notice"] as? String == notice,
          !store.publicationInProgress, !store.runtimeReconciliationRequired else {
      throw Failure(message: "a refresh that dropped a per-app target's server was not published with its notice: " +
        "\(String(describing: reply["notice"]))")
    }
    guard manager.fixtureSession.status == .connected, manager.fixtureSession.switches == 0, savedPlan() == running,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected, values[routedRef] != nil else {
      throw Failure(message: "a refresh that dropped a per-app target's server changed the running tunnel, its plan " +
        "or intent, or took that server's secret: \(manager.fixtureSession.switches) switches")
    }
    // An edit is not a provider's update: it still has to reach the running tunnel, so it is refused.
    do {
      _ = try await messenger.call("setNodeIPPreference", arguments: ["nodeId": selected, "preference": "ipv4"])
      throw Failure(message: "a server edit was saved while a per-app target is missing and the tunnel runs")
    } catch let failure as Failure where failure.message == "setNodeIPPreference: per_app_target_missing" {}
    guard savedPlan() == running, manager.fixtureSession.switches == 0, !store.publicationInProgress else {
      throw Failure(message: "a refused server edit changed the running tunnel or left a publication open")
    }
    _ = try await messenger.call("disconnect")
    guard values[routedRef] == nil else { throw Failure(message: "the dropped per-app target's secret outlived the tunnel") }
    do { _ = try await messenger.call("connect"); throw Failure(message: "Connect accepted a per-app target a refresh dropped") }
    catch let failure as Failure where failure.message == "connect: per_app_target_missing" {}
    print("PASS a refresh that drops a per-app target's server publishes while connected, keeps the tunnel and says why")
  }

  // While connected, an update that drops both the selected server and the server an app is routed through
  // keeps the tunnel as when only the app's server left: the replacement is selected without reaching the
  // provider, the notice says both, and the dropped servers' secrets stay until a Stop.
  static func perAppTargetSelectionRefreshCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-selection-refresh-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    var values: [String: Data] = [:]
    func key(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as! String }
    let secrets = SubscriptionSecretAccess(add: { query, _ in
      let account = key(query)
      guard values[account] == nil else { return errSecDuplicateItem }
      values[account] = (query as NSDictionary)[kSecValueData] as? Data
      return errSecSuccess
    }, copy: { query, output in
      guard let data = values[key(query)] else { return errSecItemNotFound }
      output?.pointee = data as CFData; return errSecSuccess
    }, update: { query, attributes in
      values[key(query)] = (attributes as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
    }, delete: { query in values.removeValue(forKey: key(query)); return errSecSuccess },
      accessGroup: { "TEST.com.elarni.per-app-selection-refresh-checks" })
    let store = try SubscriptionStore(directory: directory,
      routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate); try store.finishPublication(candidate)
    }
    let id = try store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Routed\nsocks://127.0.0.1:1082#Fallback")
    _ = try await store.refresh(id: id)
    let nodes = (store.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]]
    guard nodes.count == 3 else { throw Failure(message: "per-app selection refresh fixture import") }
    let selected = nodes[0]["id"] as! String, routed = nodes[1]["id"] as! String, fallback = nodes[2]["id"] as! String
    try store.commitSelection(nodeID: selected)
    let selectedRef = try store.outboundRef(nodeID: selected), routedRef = try store.outboundRef(nodeID: routed)
    guard let previous = store.names(nodeID: selected), let next = store.names(nodeID: fallback) else {
      throw Failure(message: "per-app selection refresh fixture names")
    }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey]
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.fixtureStatus = .disconnected
    // A start would be a failure this check reports, not a crash of the fixture.
    session.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let app = "/Applications/A.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(routed)"]])
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    }
    guard let running = savedPlan(), String(decoding: running, as: UTF8.self).contains("server:\(routedRef)"),
          String(decoding: running, as: UTF8.self).contains(selectedRef) else {
      throw Failure(message: "the per-app selection refresh fixture's plan does not run the selected server and route the app")
    }
    // The tunnel now runs this plan, and the provider's next list keeps only the third server.
    session.fixtureStatus = .connected
    values["subscription.\(id).source"] = Data("socks://127.0.0.1:1082#Fallback".utf8)
    let reply: [String: Any]
    do { reply = try await messenger.call("refreshSubscription", arguments: ["id": id]) }
    catch let failure as Failure { throw Failure(message: "a refresh that dropped the selected and an app's server: \(failure.message)") }
    let notice = "\(previous.server) is gone from \(previous.subscription), and so is a server that an app is routed through. " +
      "The connection keeps the old settings; choose another server for that app in Per-app routing. \(next.server) is selected now."
    guard store.names(nodeID: selected) == nil, store.names(nodeID: routed) == nil, store.selectedNodeID() == fallback,
          reply["notice"] as? String == notice, !store.publicationInProgress, !store.runtimeReconciliationRequired else {
      throw Failure(message: "a refresh that dropped the selected and an app's server did not select the replacement " +
        "with its notice: \(String(describing: reply["notice"])), selection \(store.selectedNodeID() == fallback ? "replacement" : "other"), " +
        "\(session.stops) stops, recovery \(controller.automationStatus), " +
        "intent \(String(describing: TunnelCommandCoordinator(defaults: defaults).intent))")
    }
    guard session.stops == 0, session.starts == 0, session.switches == 0, session.fixtureStatus == .connected,
          savedPlan() == running, TunnelCommandCoordinator(defaults: defaults).intent == .connected,
          controller.automationStatus != "selectedNodeRemoved", values[selectedRef] != nil, values[routedRef] != nil else {
      throw Failure(message: "a refresh that dropped the selected and an app's server changed the running tunnel, its plan " +
        "or intent, or took the dropped servers' secrets: \(session.stops) stops, \(session.starts) starts, " +
        "\(session.switches) switches, status \(session.fixtureStatus.rawValue), recovery \(controller.automationStatus)")
    }
    // The window's next poll finds the old plan still running.
    let state = try await messenger.call("state")
    guard state["state"] as? String == "connected", session.stops == 0, session.switches == 0, savedPlan() == running else {
      throw Failure(message: "the state after the refresh changed the running tunnel: \(state["state"] ?? "none")")
    }
    _ = try await messenger.call("disconnect")
    guard values[selectedRef] == nil, values[routedRef] == nil else {
      throw Failure(message: "the dropped servers' secrets outlived the tunnel")
    }
    do { _ = try await messenger.call("connect"); throw Failure(message: "Connect accepted a per-app target a refresh dropped") }
    catch let failure as Failure where failure.message == "connect: per_app_target_missing" {}
    print("PASS a refresh that drops the selected and an app's server while connected selects the replacement, keeps the tunnel and says both")
  }

  // The error for a per-app server that no longer exists names every rule routed through one, in the order
  // of the app list, for Connect and for a refused settings change. Rules on a server that still exists, on
  // a proxy or direct are not among them.
  static func perAppTargetRulesCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-target-rules-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey]
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    let (store, _, other) = try await twoSubscriptions(directory)
    // Two more servers in a third subscription, deleted below.
    let gone = try store.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1082#Gone A\nsocks://127.0.0.1:1083#Gone B")
    _ = try await store.refresh(id: gone)
    let goneNodes = ((store.snapshot()["subscriptions"] as? [[String: Any]] ?? [])
      .first { $0["id"] as? String == gone }?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    guard goneNodes.count == 2 else { throw Failure(message: "per-app target rules fixture import: \(goneNodes.count) servers") }
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.fixtureStatus = .disconnected
    // A start would be a failure this check reports, not a crash of the fixture.
    session.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    // Not in alphabetical order, and the two rules on deleted servers are not next to each other.
    let apps = ["/Applications/Zed.app/", "/Applications/Proxy.app/", "/Applications/Kept.app/",
                "/Applications/Alpha.app/", "/Applications/Direct.app/"]
    let targets = [apps[0]: "node:\(goneNodes[1])", apps[1]: "proxy:socks5://127.0.0.1:1080",
                   apps[2]: "node:\(other.node)", apps[3]: "node:\(goneNodes[0])", apps[4]: "direct"]
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": apps, "perAppTargets": targets])
    _ = try await messenger.call("deleteSubscription", arguments: ["id": gone])
    guard goneNodes.allSatisfy({ (try? store.outboundRef(nodeID: $0)) == nil }),
          (try? store.outboundRef(nodeID: other.node)) != nil else {
      throw Failure(message: "the per-app target rules fixture did not delete exactly the two servers")
    }
    let missing = [apps[0], apps[3]]
    // nil when [method] is refused with the missing rules as its details.
    func refusal(_ method: String, _ arguments: [String: Any] = [:]) async -> String? {
      do { _ = try await messenger.call(method, arguments: arguments) }
      catch let failure as Failure where failure.message == "\(method): per_app_target_missing" {
        let details = messenger.lastError?.details
        return details as? [String] == missing ? nil : "\(method) named \(String(describing: details)), not \(missing)"
      } catch { return "\(method) failed with \(error)" }
      return "\(method) accepted per-app targets whose servers were deleted"
    }
    // The tunnel runs the plan saved before the deletion; a settings change restarts it, so it is refused.
    session.fixtureStatus = .connected
    let settingsRefusal = await refusal("updateTunnelSettings", ["muxEnabled": !controller.settingsStore.current.muxEnabled])
    let stops = session.stops
    _ = try await messenger.call("disconnect")
    let connectRefusal = await refusal("connect")
    let wrong = [settingsRefusal, connectRefusal].compactMap { $0 } +
      (stops == 0 && session.starts == 0 ? [] : ["\(stops) stops before the Stop, \(session.starts) starts"])
    guard wrong.isEmpty else {
      throw Failure(message: "the error for deleted per-app servers did not name their rules in list order: " +
        wrong.joined(separator: "; "))
    }
    print("PASS the error for deleted per-app servers names every rule routed through one, in list order, for Connect and a settings change")
  }

  final class FixtureKeychain {
    var values: [String: Data] = [:]
    /// Called with each entry the store reads, before the store gets it.
    var onRead: ((Data) -> Void)?
  }

  // A store over an in-memory keychain whose entries the check reads and replaces.
  static func keychainStore(_ directory: URL, group: String) throws -> (store: SubscriptionStore, keychain: FixtureKeychain) {
    let keychain = FixtureKeychain()
    func key(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as! String }
    let secrets = SubscriptionSecretAccess(add: { query, _ in
      let account = key(query)
      guard keychain.values[account] == nil else { return errSecDuplicateItem }
      keychain.values[account] = (query as NSDictionary)[kSecValueData] as? Data
      return errSecSuccess
    }, copy: { query, output in
      guard let data = keychain.values[key(query)] else { return errSecItemNotFound }
      keychain.onRead?(data)
      output?.pointee = data as CFData; return errSecSuccess
    }, update: { query, attributes in
      keychain.values[key(query)] = (attributes as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
    }, delete: { query in keychain.values.removeValue(forKey: key(query)); return errSecSuccess },
      accessGroup: { group })
    let store = try SubscriptionStore(directory: directory,
      routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate); try store.finishPublication(candidate)
    }
    return (store, keychain)
  }

  // A server's stored profile, its first outbound dialing through an added one tagged "hop", as a provider's
  // chained server does.
  static func chainedProfile(_ profile: [String: Any]) throws -> [String: Any] {
    guard var outbounds = profile["outbounds"] as? [[String: Any]], var outbound = outbounds.first else {
      throw Failure(message: "a stored server is not a profile")
    }
    var stream = outbound["streamSettings"] as? [String: Any] ?? [:]
    var sockopt = stream["sockopt"] as? [String: Any] ?? [:]
    sockopt["dialerProxy"] = "hop"
    stream["sockopt"] = sockopt
    outbound["streamSettings"] = stream
    outbounds[0] = outbound
    outbounds.append(["tag": "hop", "protocol": "freedom"])
    var chained = profile
    chained["outbounds"] = outbounds
    return chained
  }

  // A per-app target's outbound is built alone, so a server that dials through another one cannot be a
  // target. Connect and a settings change say so before the tunnel is touched; a deleted server among the
  // targets is still the one named.
  static func perAppTargetChainedCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-chained-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey]
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.per-app-chained-checks")
    let local = try store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Chained")
    _ = try await store.refresh(id: local)
    // A hidden import keeps a subscription of its own, deleted below.
    let gone = try store.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1082#Gone")
    _ = try await store.refresh(id: gone)
    func nodes(_ id: String) -> [String] {
      ((store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).first { $0["id"] as? String == id }?["nodes"]
        as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    }
    let ids = nodes(local), goneIDs = nodes(gone)
    guard ids.count == 2, goneIDs.count == 1 else {
      throw Failure(message: "per-app chained fixture import: \(ids.count) and \(goneIDs.count) servers")
    }
    let (selected, chained) = (ids[0], ids[1])
    try store.commitSelection(nodeID: selected)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.fixtureStatus = .disconnected
    // A start would be a failure this check reports, not a crash of the fixture.
    session.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let apps = ["/Applications/Chained.app/", "/Applications/Gone.app/"]
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": apps,
      "perAppTargets": [apps[0]: "node:\(chained)", apps[1]: "node:\(goneIDs[0])"]])
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    }
    // The tunnel runs the plan saved so far; the app's server now dials through another one.
    let chainedRef = try store.outboundRef(nodeID: chained)
    keychain.values[chainedRef] = try JSONSerialization.data(withJSONObject: chainedProfile(store.outbound(nodeID: chained)))
    session.fixtureStatus = .connected
    let running = savedPlan()
    let current = controller.settingsStore.current
    // nil when [method] is refused with [code], naming [rules].
    func refusal(_ method: String, _ arguments: [String: Any] = [:], code: String, rules: [String]) async -> String? {
      do { _ = try await messenger.call(method, arguments: arguments) }
      catch let failure as Failure where failure.message == "\(method): \(code)" {
        // The window names the apps, as for a server that is gone.
        let named = messenger.lastError?.details as? [String]
        return named == rules ? nil : "\(method) refused with \(code) named \(String(describing: named)), not \(rules)"
      }
      catch { return "\(method) failed with \(error), not \(code)" }
      return "\(method) accepted a chained per-app server"
    }
    // A settings change restarts the tunnel, so it is refused before the tunnel stops.
    if let wrong = await refusal("updateTunnelSettings", ["muxEnabled": !current.muxEnabled], code: "per_app_target_chained",
                                 rules: [apps[0]]) {
      throw Failure(message: wrong)
    }
    guard session.stops == 0, session.starts == 0, session.fixtureStatus == .connected, savedPlan() == running,
          controller.settingsStore.current == current, storedSettings(defaults) == current else {
      throw Failure(message: "a settings change refused for a chained per-app server touched the tunnel or its settings: " +
        "\(session.stops) stops, \(session.starts) starts, status \(session.fixtureStatus.rawValue)")
    }
    _ = try await messenger.call("disconnect")
    if let wrong = await refusal("connect", code: "per_app_target_chained", rules: [apps[0]]) { throw Failure(message: wrong) }
    guard session.starts == 0 else { throw Failure(message: "a chained per-app server started the tunnel") }
    // With a deleted server among the targets, that one is named.
    _ = try await messenger.call("deleteSubscription", arguments: ["id": gone])
    if let wrong = await refusal("connect", code: "per_app_target_missing", rules: [apps[1]]) { throw Failure(message: wrong) }
    guard session.starts == 0 else {
      throw Failure(message: "a deleted per-app server beside a chained one started the tunnel")
    }
    print("PASS a chained per-app server fails Connect and a settings change before the tunnel is touched, naming its app; " +
      "a deleted one is still named")
  }

  // While connected, an update that makes the server an app is routed through dial through another one
  // publishes as when that server leaves: the tunnel keeps its plan and that server's old secret, the
  // refresh says why, an edit that would reach the tunnel is refused, and the next Connect names the reason.
  static func perAppTargetChainedRefreshCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-chained-refresh-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey]
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.per-app-chained-refresh-checks")
    let id = try store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Routed")
    _ = try await store.refresh(id: id)
    func nodes() -> [String] {
      ((store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).first { $0["id"] as? String == id }?["nodes"]
        as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    }
    guard nodes().count == 2 else { throw Failure(message: "per-app chained refresh fixture import") }
    let selected = nodes()[0], routed = nodes()[1]
    try store.commitSelection(nodeID: selected)
    let routedRef = try store.outboundRef(nodeID: routed)
    // The provider's next list: the same two servers as Xray JSON, the app's one chained through a second outbound.
    var selectedProfile = try store.outbound(nodeID: selected), routedProfile = try chainedProfile(store.outbound(nodeID: routed))
    selectedProfile["remarks"] = "Selected"
    routedProfile["remarks"] = "Routed"
    let feed = try JSONSerialization.data(withJSONObject: [selectedProfile, routedProfile])
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.fixtureStatus = .disconnected
    // A start would be a failure this check reports, not a crash of the fixture.
    session.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let app = "/Applications/A.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(routed)"]])
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    }
    guard let running = savedPlan(), String(decoding: running, as: UTF8.self).contains("server:\(routedRef)") else {
      throw Failure(message: "the per-app chained refresh fixture's plan does not route the app through its server")
    }
    // The tunnel now runs this plan, and the provider's next list chains the app's server.
    session.fixtureStatus = .connected
    keychain.values["subscription.\(id).source"] = feed
    let reply: [String: Any]
    do { reply = try await messenger.call("refreshSubscription", arguments: ["id": id]) }
    catch let failure as Failure { throw Failure(message: "a refresh that chained a per-app target's server: \(failure.message)") }
    let first = ((try? store.outbound(nodeID: routed))?["outbounds"] as? [[String: Any]])?.first
    guard store.selectedNodeID() == selected, nodes() == [selected, routed],
          ((first?["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["dialerProxy"] as? String == "hop" else {
      throw Failure(message: "the per-app chained refresh fixture did not keep the app's server, now chained, under its id")
    }
    let notice = "A server that an app is routed through now connects through another server, so it cannot be an app's target. " +
      "The connection keeps the old settings; choose another server for that app in Per-app routing."
    guard reply["notice"] as? String == notice, !store.publicationInProgress, !store.runtimeReconciliationRequired else {
      throw Failure(message: "a refresh that chained a per-app target's server was not published with its notice: " +
        "\(String(describing: reply["notice"]))")
    }
    guard session.stops == 0, session.starts == 0, session.switches == 0, session.fixtureStatus == .connected,
          savedPlan() == running, TunnelCommandCoordinator(defaults: defaults).intent == .connected,
          keychain.values[routedRef] != nil else {
      throw Failure(message: "a refresh that chained a per-app target's server changed the running tunnel, its plan " +
        "or intent, or took that server's old secret: \(session.stops) stops, \(session.switches) switches")
    }
    // An edit is not a provider's update: it still has to reach the running tunnel, so it is refused.
    do {
      _ = try await messenger.call("setNodeIPPreference", arguments: ["nodeId": selected, "preference": "ipv4"])
      throw Failure(message: "a server edit was saved while a per-app target is chained and the tunnel runs")
    } catch let failure as Failure where failure.message == "setNodeIPPreference: per_app_target_chained" {}
    guard savedPlan() == running, session.switches == 0, !store.publicationInProgress else {
      throw Failure(message: "a refused server edit changed the running tunnel or left a publication open")
    }
    _ = try await messenger.call("disconnect")
    guard keychain.values[routedRef] == nil else {
      throw Failure(message: "the chained per-app server's old secret outlived the tunnel")
    }
    do { _ = try await messenger.call("connect"); throw Failure(message: "Connect accepted a per-app target a refresh chained") }
    catch let failure as Failure where failure.message == "connect: per_app_target_chained" {}
    print("PASS a refresh that chains a per-app target's server publishes while connected, keeps the tunnel and says why")
  }

  // While connected, an update that drops the selected server falls back to the app's server, now chained, so
  // the fallback would keep the old plan. When that selection cannot be saved, the tunnel stops as with no
  // fallback; the refresh used to say all the same that the connection keeps the old settings.
  static func perAppTargetChainedFallbackFailureCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-chained-fallback-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey]
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.per-app-chained-fallback-checks")
    let id = try store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Routed")
    _ = try await store.refresh(id: id)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).first { $0["id"] as? String == id }?["nodes"]
      as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    guard nodes.count == 2 else { throw Failure(message: "per-app chained fallback fixture import") }
    let selected = nodes[0], routed = nodes[1]
    try store.commitSelection(nodeID: selected)
    // The provider's next list: only the app's server, chained through a second outbound.
    var routedProfile = try chainedProfile(store.outbound(nodeID: routed))
    routedProfile["remarks"] = "Routed"
    let feed = try JSONSerialization.data(withJSONObject: [routedProfile])
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.fixtureStatus = .disconnected
    // A start would be a failure this check reports, not a crash of the fixture.
    session.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let app = "/Applications/A.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(routed)"]])
    // The tunnel now runs this plan, and the provider's next list drops the selected server.
    session.fixtureStatus = .connected
    keychain.values["subscription.\(id).source"] = feed
    // Once the publication reads the chained server, the catalog cannot be saved: a folder that is not empty
    // has its name. The publication itself is saved by then; the fallback's selection is not.
    let catalog = directory.appendingPathComponent("subscriptions-v1.json")
    var blocked = false
    keychain.onRead = { [weak store] data in
      guard !blocked, store?.publicationInProgress == true,
            String(decoding: data, as: UTF8.self).contains("dialerProxy") else { return }
      blocked = true
      try? FileManager.default.removeItem(at: catalog)
      try? FileManager.default.createDirectory(at: catalog, withIntermediateDirectories: false)
      try? Data().write(to: catalog.appendingPathComponent("held"))
    }
    let reply: [String: Any]
    do { reply = try await messenger.call("refreshSubscription", arguments: ["id": id]) }
    catch let failure as Failure {
      throw Failure(message: "a refresh whose chained fallback could not be selected: \(failure.message)")
    }
    let notice = reply["notice"] as? String
    guard blocked, store.selectedNodeID() != routed else {
      throw Failure(message: "the per-app chained fallback fixture did not fail the fallback's selection")
    }
    guard notice?.contains("keeps the old settings") != true, session.stops == 1, session.starts == 0,
          session.fixtureStatus == .disconnected, TunnelCommandCoordinator(defaults: defaults).intent == .disconnected else {
      throw Failure(message: "a refresh whose chained fallback could not be selected did not stop the tunnel, or said " +
        "it keeps the old settings: \(String(describing: notice)), \(session.stops) stops, " +
        "status \(session.fixtureStatus.rawValue)")
    }
    print("PASS a refresh whose chained fallback cannot be selected stops the tunnel and does not say it keeps the old settings")
  }

  // While connected, an update that drops the selected server and an app's server keeps the tunnel on the old
  // plan, and recovery's first allowed server, in another subscription, is selected. The dropped server's secret
  // is retired in the first subscription; deleting it took that secret from under the running tunnel. It stops
  // the tunnel first, as when the selection is in the deleted subscription.
  static func retiredSecretDeletionCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-retired-secret-deletion-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey]
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.retired-secret-deletion-checks")
    let local = try store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Routed")
    _ = try await store.refresh(id: local)
    // A hidden import keeps a subscription of its own.
    let other = try store.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1082#Fallback")
    _ = try await store.refresh(id: other)
    func nodes(_ id: String) -> [String] {
      ((store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).first { $0["id"] as? String == id }?["nodes"]
        as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    }
    let ids = nodes(local), otherIDs = nodes(other)
    guard ids.count == 2, otherIDs.count == 1 else {
      throw Failure(message: "retired-secret deletion fixture import: \(ids.count) and \(otherIDs.count) servers")
    }
    let (selected, routed, fallback) = (ids[0], ids[1], otherIDs[0])
    try store.commitSelection(nodeID: selected)
    let selectedRef = try store.outboundRef(nodeID: selected)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.fixtureStatus = .disconnected
    // A start would be a failure this check reports, not a crash of the fixture.
    session.startable = true
    // Whether the running server's secret was still there when the saved plan went.
    var removedWithSecret: Bool?
    manager.removed = { removedWithSecret = keychain.values[selectedRef] != nil }
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let app = "/Applications/A.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(routed)"]])
    // Recovery's first allowed server is the other subscription's: the refresh falls back to it.
    _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true, "policy": "fixed",
      "subscriptionID": local, "nodeIDs": [fallback, selected],
      "targets": [["id": "one", "url": "https://one.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    }
    guard let running = savedPlan(), String(decoding: running, as: UTF8.self).contains(selectedRef) else {
      throw Failure(message: "the retired-secret deletion fixture's plan does not run the selected server")
    }
    // The tunnel now runs this plan, and the provider's next list drops both servers.
    session.fixtureStatus = .connected
    keychain.values["subscription.\(local).source"] = Data("socks://127.0.0.1:1083#Kept".utf8)
    do { _ = try await messenger.call("refreshSubscription", arguments: ["id": local]) }
    catch let failure as Failure {
      throw Failure(message: "a refresh that dropped the selected and an app's server: \(failure.message)")
    }
    guard store.selectedNodeID() == fallback, session.stops == 0, session.fixtureStatus == .connected,
          savedPlan() == running, keychain.values[selectedRef] != nil else {
      throw Failure(message: "the retired-secret deletion fixture's refresh did not keep the tunnel on the dropped " +
        "server with the other subscription's server selected: \(session.stops) stops")
    }
    do { _ = try await messenger.call("deleteSubscription", arguments: ["id": local]) }
    catch let failure as Failure {
      throw Failure(message: "deleting the subscription the tunnel's retired server came from: \(failure.message)")
    }
    guard session.stops == 1, session.fixtureStatus == .disconnected, removedWithSecret == true,
          TunnelCommandCoordinator(defaults: defaults).intent == .disconnected, keychain.values[selectedRef] == nil,
          store.selectedNodeID() == fallback else {
      throw Failure(message: "deleting the subscription the tunnel's retired server came from did not stop the tunnel " +
        "before its secret went: \(session.stops) stops, status \(session.fixtureStatus.rawValue), saved plan removed " +
        "\(removedWithSecret.map { $0 ? "with the secret" : "after the secret" } ?? "never"), " +
        "intent \(String(describing: TunnelCommandCoordinator(defaults: defaults).intent))")
    }
    print("PASS deleting the subscription whose retired server the tunnel runs on stops the tunnel first, " +
      "as when the selection is in it")
  }

  // The provider's saved plan settings.
  static func planSettings(_ manager: SwitchManager) -> [String: Any]? {
    guard let payload = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data,
          let plan = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] else { return nil }
    return plan["settings"] as? [String: Any]
  }

  // The settings saved in [defaults], as the next launch reads them.
  static func storedSettings(_ defaults: UserDefaults) -> AppTunnelSettings {
    TunnelSettingsStore(defaults: defaults).current
  }

  // Connected, while the server an app is routed through was deleted: the running plan still names it.
  static func missingTargetFixture(defaults: UserDefaults, directory: URL) async throws
    -> (store: SubscriptionStore, manager: SwitchManager, messenger: ControlMessenger, controller: TunnelMethodChannel,
        app: String, selected: String) {
    let (store, selected, other) = try await twoSubscriptions(directory)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    manager.fixtureSession.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    let app = "/Applications/A.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(other.node)"]])
    let otherRef = try store.outboundRef(nodeID: other.node)
    _ = try await messenger.call("deleteSubscription", arguments: ["id": other.subscription])
    guard (planSettings(manager)?["perAppTargets"] as? [String: String]) == [app: "server:\(otherRef)"],
          (try? store.outboundRef(nodeID: other.node)) == nil else {
      throw Failure(message: "the missing per-app target fixture does not run a plan with the deleted server")
    }
    // The tunnel runs the plan saved before the deletion.
    manager.fixtureSession.fixtureStatus = .connected
    return (store, manager, messenger, controller, app, selected.node)
  }

  // A settings change restarts the tunnel on macOS. While an app's server is gone the new plan cannot be
  // built, so the change is refused before the tunnel stops: the connection runs on with its old settings.
  static func missingTargetSettingsCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-missing-target-settings-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1"].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    let fixture = try await missingTargetFixture(defaults: defaults, directory: directory)
    defer { withExtendedLifetime(fixture.controller) {} }
    let session = fixture.manager.fixtureSession
    let current = fixture.controller.settingsStore.current
    let plan = (fixture.manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as? Data
    do {
      _ = try await fixture.messenger.call("updateTunnelSettings", arguments: ["muxEnabled": !current.muxEnabled])
      throw Failure(message: "a settings change was accepted while an app's server is gone")
    } catch let failure as Failure where failure.message == "updateTunnelSettings: per_app_target_missing" {}
    let after = (fixture.manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as? Data
    guard session.stops == 0, session.starts == 0, session.fixtureStatus == .connected,
          fixture.controller.settingsStore.current == current, storedSettings(defaults) == current, after == plan else {
      throw Failure(message: "a settings change refused for an app's deleted server cut the connection or changed its settings: " +
        "\(session.stops) stops, \(session.starts) starts, status \(session.fixtureStatus.rawValue)")
    }
    print("PASS a settings change refused for an app's deleted server leaves the connection and its settings as they were")
  }

  // The way out of a missing per-app server: a change that gives the app another one restarts the tunnel once.
  static func replacedTargetSettingsCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-replaced-target-settings-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1"].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    let fixture = try await missingTargetFixture(defaults: defaults, directory: directory)
    defer { withExtendedLifetime(fixture.controller) {} }
    let session = fixture.manager.fixtureSession
    let targets = [fixture.app: "node:\(fixture.selected)"]
    let reply: [String: Any]
    do { reply = try await fixture.messenger.call("updateTunnelSettings", arguments: ["perAppTargets": targets]) }
    catch let failure as Failure { throw Failure(message: "a change that replaces an app's deleted server: \(failure.message)") }
    let selectedRef = try fixture.store.outboundRef(nodeID: fixture.selected)
    guard reply["perAppTargets"] as? [String: String] == targets, storedSettings(defaults).perAppTargets == targets,
          (planSettings(fixture.manager)?["perAppTargets"] as? [String: String]) == [fixture.app: "server:\(selectedRef)"],
          session.stops == 1, session.starts == 1, session.fixtureStatus == .connected else {
      throw Failure(message: "a change that replaces an app's deleted server did not restart the tunnel once on it: " +
        "\(session.stops) stops, \(session.starts) starts, status \(session.fixtureStatus.rawValue)")
    }
    print("PASS a change that replaces an app's deleted server restarts the tunnel once on the new plan")
  }

  // A tunnel that is reconnecting after a network change reads its plan only when it starts, so a settings
  // change restarts it on the new plan. It waits for the restart as for a connected tunnel's: a new plan that
  // fails to start used to stay saved, and the tunnel stayed down on it; now the old settings come back.
  static func reassertingSettingsCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-reasserting-settings-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1"].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    let (store, _, _) = try await twoSubscriptions(directory)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    // Each case reports on its own.
    var failures: [String] = []
    for startFails in [false, true] {
      let name = startFails ? "whose new plan fails to start" : "that connects"
      let manager = SwitchManager(plan: Data("{}".utf8))
      let session = manager.fixtureSession
      session.fixtureStatus = .reasserting
      session.startable = true
      // A started tunnel is connecting until the change waits for it.
      session.startedStatus = .connecting
      let messenger = ControlMessenger()
      let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
        makeSubscriptions: { store }, loadPreferences: { [manager] })
      defer { withExtendedLifetime(controller) {} }
      var waits = 0
      // Each wait lets a connecting tunnel settle: the first start fails when [startFails], any other connects.
      controller.automationSleep = { _ in
        waits += 1
        if session.fixtureStatus == .connecting {
          session.fixtureStatus = startFails && session.starts == 1 ? .disconnected : .connected
        }
      }
      let previous = controller.settingsStore.current
      let muxEnabled = !previous.muxEnabled
      do {
        let reply = try await messenger.call("updateTunnelSettings", arguments: ["muxEnabled": muxEnabled])
        if startFails {
          failures.append("a settings change while reconnecting was accepted although the new plan failed to start")
          continue
        }
        guard reply["muxEnabled"] as? Bool == muxEnabled, storedSettings(defaults).muxEnabled == muxEnabled,
              planSettings(manager)?["muxEnabled"] as? Bool == muxEnabled,
              session.stops == 1, session.starts == 1, session.fixtureStatus == .connected, waits > 0 else {
          failures.append("a settings change while reconnecting did not restart the tunnel on it and wait for it: " +
            "\(session.stops) stops, \(session.starts) starts, \(waits) waits, status \(session.fixtureStatus.rawValue)")
          continue
        }
      } catch let failure as Failure where startFails && failure.message == "updateTunnelSettings: connection_failed" {
        guard storedSettings(defaults) == previous, controller.settingsStore.current == previous,
              planSettings(manager)?["muxEnabled"] as? Bool == previous.muxEnabled,
              session.stops == 1, session.starts == 2, session.fixtureStatus == .connected else {
          failures.append("a settings change while reconnecting whose new plan failed to start did not restore the " +
            "old settings and the tunnel on them: \(session.stops) stops, \(session.starts) starts, " +
            "status \(session.fixtureStatus.rawValue)")
          continue
        }
      } catch let failure as Failure {
        failures.append("a settings change while reconnecting, on a tunnel \(name): \(failure.message) after \(waits) waits")
        continue
      }
    }
    guard failures.isEmpty else { throw Failure(message: failures.joined(separator: "; ")) }
    print("PASS a settings change while reconnecting restarts the tunnel on the new plan and waits for it; " +
      "one that fails to start restores the old settings")
  }

  // While the tunnel starts or stops, whether it reads a new plan depends on timing, so a change of its settings
  // is refused before anything is saved; the tunnel is left alone. The app wants to be connected: under a Stop,
  // the app finishes stopping before it takes any change. A start can go on failing, so its refusal has its own
  // code, whose text says to wait until it connects or to disconnect first.
  static func settlingSettingsCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-settling-settings-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1"].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    let (store, _, _) = try await twoSubscriptions(directory)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    // Each state reports on its own.
    var failures: [String] = []
    for status in [NEVPNStatus.connecting, .disconnecting] {
      let name = status == .connecting ? "connecting" : "disconnecting"
      let code = status == .connecting ? "settings_busy_connecting" : "busy"
      let plan = Data("{}".utf8)
      let manager = SwitchManager(plan: plan)
      let session = manager.fixtureSession
      session.fixtureStatus = status
      session.startable = true
      let messenger = ControlMessenger()
      let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
        makeSubscriptions: { store }, loadPreferences: { [manager] })
      defer { withExtendedLifetime(controller) {} }
      let current = controller.settingsStore.current
      do {
        _ = try await messenger.call("updateTunnelSettings", arguments: ["muxEnabled": !current.muxEnabled])
        failures.append("a settings change was accepted while the tunnel is \(name)")
        continue
      } catch let failure as Failure where failure.message == "updateTunnelSettings: \(code)" {
      } catch let failure as Failure {
        failures.append("a settings change while the tunnel is \(name): \(failure.message), not \(code)")
        continue
      }
      let after = (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as? Data
      guard session.stops == 0, session.starts == 0, session.fixtureStatus == status,
            controller.settingsStore.current == current, storedSettings(defaults) == current, after == plan else {
        failures.append("a settings change refused while \(name) touched the tunnel or saved: " +
          "\(session.stops) stops, \(session.starts) starts, status \(session.fixtureStatus.rawValue)")
        continue
      }
    }
    guard failures.isEmpty else { throw Failure(message: failures.joined(separator: "; ")) }
    print("PASS a settings change while the tunnel connects (settings_busy_connecting) or disconnects (busy) " +
      "is refused and changes nothing")
  }

  // On Demand is no tunnel setting: turning it on while the tunnel connects or disconnects is saved and installed
  // as before. As for a running tunnel, the plan and the listeners are left alone: a starting core may be reading
  // its plan and may already hold its port, which made the change fail as an occupied port.
  static func settlingOnDemandCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-settling-on-demand-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1"].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    let (store, _, _) = try await twoSubscriptions(directory)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    // The starting core holds the SOCKS port.
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    defer { close(listener) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    var length = socklen_t(address.sin_len)
    let listening = withUnsafeMutablePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        bind(listener, $0, length) == 0 && listen(listener, 4) == 0 && getsockname(listener, $0, &length) == 0
      }
    }
    guard listener >= 0, listening else { throw Failure(message: "On Demand fixture listener") }
    var settings = AppTunnelSettings.defaults
    settings.socksPort = Int(UInt16(bigEndian: address.sin_port))
    // Each state reports on its own.
    var failures: [String] = []
    for status in [NEVPNStatus.connecting, .disconnecting] {
      let name = status == .connecting ? "connects" : "disconnects"
      defaults.set(try JSONEncoder().encode(settings), forKey: "ElarniTunnelSettingsV1")
      let plan = Data("{}".utf8)
      let manager = SwitchManager(plan: plan)
      let session = manager.fixtureSession
      session.fixtureStatus = status
      session.startable = true
      let messenger = ControlMessenger()
      let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
        makeSubscriptions: { store }, loadPreferences: { [manager] })
      defer { withExtendedLifetime(controller) {} }
      do {
        try controller.settingsStore.current.checkListenerPorts()
        failures.append("the On Demand fixture's SOCKS port is free while the tunnel \(name)")
        continue
      } catch RunnerTunnelError.listenerUnavailable {}
      let reply: [String: Any]
      do { reply = try await messenger.call("updateTunnelSettings", arguments: ["onDemandEnabled": true]) }
      catch let failure as Failure {
        failures.append("On Demand turned on while the tunnel \(name): \(failure.message)")
        continue
      }
      let after = (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as? Data
      guard reply["onDemandEnabled"] as? Bool == true, storedSettings(defaults).onDemandEnabled == true,
            manager.isOnDemandEnabled, manager.onDemandRules?.map(\.action) == [.connect], after == plan,
            session.stops == 0, session.starts == 0, session.fixtureStatus == status else {
        failures.append("On Demand turned on while the tunnel \(name) was not saved and installed, or touched the " +
          "tunnel or its plan: \(session.stops) stops, \(session.starts) starts, status \(session.fixtureStatus.rawValue), " +
          "On Demand \(manager.isOnDemandEnabled), plan \(after == plan ? "kept" : "rewritten")")
        continue
      }
    }
    guard failures.isEmpty else { throw Failure(message: failures.joined(separator: "; ")) }
    print("PASS On Demand turned on while the tunnel connects or disconnects is saved and installed without touching " +
      "the tunnel, its plan or its port")
  }

  // Only a server that is gone makes a per-app target missing. A target whose server exists but cannot be
  // built (a Telegram proxy) fails a settings change with that server's error, before the tunnel stops and
  // naming no app; a catalog that cannot be read fails as it is; and the catalog is read once for all rules.
  static func perAppTargetStoreErrorCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-store-error-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey]
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    let (store, _) = try keychainStore(directory, group: "TEST.com.elarni.per-app-store-error-checks")
    let id = try store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Other\n" +
      "tg://proxy?server=127.0.0.1&port=1443&secret=000102030405060708090a0b0c0d0e0f")
    _ = try await store.refresh(id: id)
    let ids = ((store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).first { $0["id"] as? String == id }?["nodes"]
      as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    guard ids.count == 3 else { throw Failure(message: "per-app store error fixture import: \(ids.count) servers") }
    let (selected, other, proxy) = (ids[0], ids[1], ids[2])
    guard (try? store.outboundRef(nodeID: proxy)) == nil, (try? store.outboundRef(nodeID: other)) != nil else {
      throw Failure(message: "the per-app store error fixture's third server is not a Telegram proxy")
    }
    try store.commitSelection(nodeID: selected)
    // Saved straight away: a change to these targets would already fail on the Telegram one.
    let apps = ["/Applications/Proxy.app/", "/Applications/Other.app/"]
    let targets = [apps[0]: "node:\(proxy)", apps[1]: "node:\(other)"]
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": apps, "perAppTargets": targets]), forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.fixtureStatus = .connected
    // A start would be a failure this check reports, not a crash of the fixture.
    session.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    let current = controller.settingsStore.current
    guard current.perAppTargets == targets else {
      throw Failure(message: "the per-app store error fixture's settings were not loaded")
    }
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
    }
    let running = savedPlan()
    do {
      _ = try await messenger.call("updateTunnelSettings", arguments: ["muxEnabled": !current.muxEnabled])
      throw Failure(message: "a settings change was accepted with a Telegram proxy as an app's target")
    } catch let failure as Failure where failure.message == "updateTunnelSettings: operation_failed" {
    } catch let failure as Failure where failure.message.hasPrefix("updateTunnelSettings: ") {
      throw Failure(message: "a settings change with a Telegram proxy as an app's target failed as \(failure.message), " +
        "not operation_failed, naming \(String(describing: messenger.lastError?.details))")
    }
    guard messenger.lastError?.details == nil, session.stops == 0, session.starts == 0, session.fixtureStatus == .connected,
          savedPlan() == running, controller.settingsStore.current == current, storedSettings(defaults) == current else {
      throw Failure(message: "a settings change that failed on a Telegram target named apps, touched the tunnel or saved: " +
        "\(String(describing: messenger.lastError?.details)), \(session.stops) stops, \(session.starts) starts")
    }
    // Two servers' rules read the catalog once, and a catalog that cannot be read is no server that is gone.
    var settings = current
    settings.perAppTargets = [apps[0]: "node:\(selected)", apps[1]: "node:\(other)"]
    var reads = 0
    func counted() -> SubscriptionStore { reads += 1; return store }
    let map = try controller.connectionPlanSettings(settings, store: counted())
    guard reads == 1, (map["perAppTargets"] as? [String: String])?.count == 2 else {
      throw Failure(message: "two per-app servers read the catalog \(reads) times")
    }
    func unreadable() throws -> SubscriptionStore { throw SubscriptionError.invalidCatalog }
    do {
      _ = try controller.connectionPlanSettings(settings, store: try unreadable())
      throw Failure(message: "per-app servers were built from a catalog that cannot be read")
    } catch SubscriptionError.invalidCatalog {
    } catch RunnerTunnelError.perAppTargetMissing(let rules) {
      throw Failure(message: "an unreadable catalog reported \(rules) as routed through servers that are gone")
    }
    print("PASS a per-app target whose server exists but cannot be built, or an unreadable catalog, fails as it is " +
      "before the tunnel stops, naming no app; the catalog is read once for all rules")
  }

  // The log level reaches the extension through the shared container without a reconnect. A running
  // extension serves its lines; while it does not run, the app reads the lines it kept when it stopped.
  static func coreLogCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-core-log-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, _, _) = try await twoSubscriptions(directory)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .connected
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    let logs = directory.appendingPathComponent("Logs", isDirectory: true)
    controller.logsDirectory = { logs }
    defer { withExtendedLifetime(controller) {} }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
      try? TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    }
    guard try await messenger.call("tunnelSettings")["logLevel"] as? String == "warning" else {
      throw Failure(message: "the log level does not default to warning")
    }
    do { _ = try await messenger.call("updateTunnelSettings", arguments: ["logLevel": "loud"]); throw Failure(message: "settings accepted an unknown log level") }
    catch let failure as Failure where failure.message == "updateTunnelSettings: invalid_settings" {}
    _ = try await messenger.call("updateTunnelSettings", arguments: ["logLevel": "debug"])
    guard manager.fixtureSession.fixtureStatus == .connected, manager.fixtureSession.starts == 0,
          (try? String(contentsOf: logs.appendingPathComponent("level"), encoding: .utf8)) == "debug" else {
      throw Failure(message: "a log level change reconnected or did not reach the shared container")
    }
    let running = try await messenger.call("readLogs", arguments: ["after": 4])
    guard manager.fixtureSession.logReads == [4], running["level"] as? String == "debug",
          (running["entries"] as? [[String: Any]])?.map({ $0["seq"] as? Int }) == [5] else {
      throw Failure(message: "a running extension did not serve its log: \(running)")
    }
    manager.fixtureSession.fixtureStatus = .disconnected
    let kept: [String: Any] = ["level": "warning", "last": 3, "entries": [1, 2, 3].map {
      ["seq": $0, "time": 1_700_000_000_000, "level": "warning", "text": "line \($0)"] as [String: Any] }]
    try FileManager.default.createDirectory(at: logs, withIntermediateDirectories: true)
    try JSONSerialization.data(withJSONObject: kept).write(to: logs.appendingPathComponent("last.json"))
    let stopped = try await messenger.call("readLogs", arguments: ["after": 1])
    guard manager.fixtureSession.logReads == [4], stopped["level"] as? String == "debug", stopped["last"] as? Int == 3,
          (stopped["entries"] as? [[String: Any]])?.map({ $0["seq"] as? Int }) == [2, 3] else {
      throw Failure(message: "a stopped extension's kept log was not served: \(stopped)")
    }
    try FileManager.default.removeItem(at: logs.appendingPathComponent("last.json"))
    guard (try await messenger.call("readLogs"))["entries"] as? [Any] != nil else {
      throw Failure(message: "a missing kept log was not an empty one")
    }
    print("PASS the log level reaches the extension without a reconnect; a stopped extension's lines stay readable")
  }

  // A server of a subscription that is not selected gets its routing geofiles before its plan is saved.
  static func otherSubscriptionAssetsCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-other-assets-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, _, other) = try await twoSubscriptions(directory)
    // The synthetic geosite of SubscriptionChecks; nothing is downloaded.
    func field(_ number: UInt8, _ bytes: Data) -> Data { Data([number << 3 | 2, UInt8(bytes.count)]) + bytes }
    func site(_ code: String, _ domain: String) -> Data {
      field(1, field(1, Data(code.utf8)) + field(2, Data([8, 3]) + field(2, Data(domain.utf8))))
    }
    store.routing.fetchGeofile = { _, _, file in
      try (site("TEST", "example.com") + site("UNUSED", "unused.example")).write(to: file)
      return (true, nil)
    }
    try store.routing.importProvider(#"{"Name":"Asset fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:TEST"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#,
      subscriptionID: other.subscription)
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    _ = try await messenger.call("selectNode", arguments: ["id": other.node])
    let saved = (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as! Data
    let plan = try JSONSerialization.jsonObject(with: saved) as! [String: Any]
    guard store.selectedNodeID() == other.node, plan["routingRevision"] is String else {
      throw Failure(message: "other subscription fixture: its routing is not in the saved plan")
    }
    guard plan["assetRevision"] is String else {
      throw Failure(message: "a server of another subscription was saved without its routing geofiles")
    }
    print("PASS selecting a server of another subscription prepares its routing geofiles")
  }

  // Connect on untrusted Wi-Fi arms On Demand before any Connect; a connection it starts becomes the
  // app's, and a Stop pauses the rule until the next Connect.
  static func untrustedWiFiCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data) async throws {
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey,
                "ElarniUntrustedWiFiArmedV1"].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: plan)
    manager.fixtureSession.fixtureStatus = .disconnected
    manager.fixtureSession.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    func armed() -> Bool {
      guard manager.isOnDemandEnabled, let rules = manager.onDemandRules, rules.count == 3 else { return false }
      return rules[0].action == .ignore && rules[0].interfaceTypeMatch == .wiFi && rules[0].ssidMatch == ["Home"] &&
        rules[1].action == .connect && rules[1].interfaceTypeMatch == .wiFi && rules[1].ssidMatch == nil &&
        rules[2].action == .ignore && rules[2].interfaceTypeMatch == .any
    }
    let tooLong = try? await messenger.call("updateTunnelSettings",
      arguments: ["connectOnUntrustedWiFi": true, "trustedWiFiNetworks": [String(repeating: "x", count: 33)]])
    guard tooLong == nil, !manager.isOnDemandEnabled else {
      throw Failure(message: "a 33-byte trusted Wi-Fi name was accepted")
    }
    let saved = try await messenger.call("updateTunnelSettings",
      arguments: ["connectOnUntrustedWiFi": true, "trustedWiFiNetworks": ["Home"]])
    guard saved["connectOnUntrustedWiFi"] as? Bool == true, saved["trustedWiFiNetworks"] as? [String] == ["Home"],
          armed(), manager.fixtureSession.starts == 0, manager.fixtureSession.fixtureStatus == .disconnected else {
      throw Failure(message: "turning Connect on untrusted Wi-Fi on did not arm its On Demand rules while stopped")
    }
    let payload = (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as! Data
    let planSettings = (try JSONSerialization.jsonObject(with: payload) as! [String: Any])["settings"] as? [String: Any]
    guard planSettings?["connectOnUntrustedWiFi"] == nil, planSettings?["trustedWiFiNetworks"] == nil else {
      throw Failure(message: "the provider plan carries the Wi-Fi rule")
    }
    // The system starts the tunnel on an untrusted network; the app takes it over and keeps the rule.
    manager.fixtureSession.fixtureStatus = .connected
    let adopted = try await messenger.call("state")
    guard adopted["connectionIntent"] as? String == "connected", armed() else {
      throw Failure(message: "a connection On Demand started was not taken over: \(adopted["connectionIntent"] ?? "none")")
    }
    _ = try await messenger.call("disconnect")
    _ = try await messenger.call("state")
    guard !manager.isOnDemandEnabled, manager.fixtureSession.fixtureStatus == .disconnected else {
      throw Failure(message: "a Stop left the untrusted Wi-Fi rule armed")
    }
    _ = try await messenger.call("connect")
    guard armed(), manager.fixtureSession.starts == 1 else {
      throw Failure(message: "a Connect did not re-arm the untrusted Wi-Fi rule")
    }
    _ = try await messenger.call("disconnect")
    _ = try await messenger.call("updateTunnelSettings", arguments: ["connectOnUntrustedWiFi": false])
    _ = try await messenger.call("updateTunnelSettings", arguments: ["connectOnUntrustedWiFi": true])
    guard armed(), manager.fixtureSession.fixtureStatus == .disconnected else {
      throw Failure(message: "turning the rule off and on after a Stop did not arm it again")
    }
    _ = try await messenger.call("updateTunnelSettings", arguments: ["connectOnUntrustedWiFi": false])
    guard !manager.isOnDemandEnabled else { throw Failure(message: "turning the rule off left On Demand on") }
    print("PASS Connect on untrusted Wi-Fi arms On Demand while stopped, takes over its connection and pauses after a Stop")
  }

  // A Shortcuts action runs a connection link's code: Connect reaches the state a link's Connect reaches,
  // and Disconnect and Toggle stop without the link's confirmation, which would stall this check.
  static func shortcutConnectionCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data) async throws {
    let kept = ["ElarniConnectionIntentV1", TunnelMethodChannel.automationKey].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: plan)
    manager.fixtureSession.fixtureStatus = .disconnected
    manager.fixtureSession.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    func reached() -> [String] {
      ["\(manager.fixtureSession.fixtureStatus.rawValue)", controller.commands.intent?.rawValue ?? "none",
       "\(manager.isOnDemandEnabled)", "\(manager.onDemandRules?.map(\.action.rawValue) ?? [])"]
    }
    func stopped(_ action: String) throws {
      guard manager.fixtureSession.fixtureStatus == .disconnected, controller.commands.intent == .disconnected else {
        throw Failure(message: "a Shortcuts \(action) did not stop: \(reached())")
      }
    }
    try await controller.performConnectionAction("connect", confirm: true)
    let link = reached()
    guard manager.fixtureSession.fixtureStatus == .connected, manager.fixtureSession.starts == 1 else {
      throw Failure(message: "a link's Connect did not start the tunnel: \(link)")
    }
    try await controller.performConnectionAction("disconnect", confirm: false)
    try stopped("Disconnect")
    try await controller.performConnectionAction("connect", confirm: false)
    guard reached() == link, manager.fixtureSession.starts == 2 else {
      throw Failure(message: "a Shortcuts Connect reached \(reached()), a link's Connect \(link)")
    }
    try await controller.performConnectionAction("toggle", confirm: false)
    try stopped("Toggle")
    print("PASS a Shortcuts Connect reaches a link's state; its Disconnect and Toggle stop without the link's confirmation")
  }

  // A manual server choice while connected under a pinned automation server switches to it.
  static func fixedAutomationSelectionCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data,
                                            pinned: String, other: String) async throws {
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let subscription = try store.subscriptionID(nodeID: pinned)
    let manager = SwitchManager(plan: plan)
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
      "policy": "fixed", "subscriptionID": subscription, "nodeIDs": [pinned],
      "targets": [["id": "fixture", "url": "https://fixture.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
    do { _ = try await messenger.call("selectNode", arguments: ["id": other]) }
    catch let failure as Failure { throw Failure(message: "manual choice under a pinned server: \(failure.message)") }
    guard store.selectedNodeID() == other, manager.fixtureSession.switches == 1 else {
      throw Failure(message: "a manual choice under a pinned server did not switch the connected provider")
    }
    print("PASS a manual server choice under a pinned automation server switches the connected tunnel")
  }

  // A switch to an allowed backup that the provider refuses leaves the previous plan running, as a manual one does.
  static func refusedAutomaticSwitchCheck(store: SubscriptionStore, defaults: UserDefaults, nodes: [String]) async throws {
    guard let current = store.selectedNodeID(), let other = nodes.first(where: { $0 != current }) else {
      throw Failure(message: "automatic switch fixture")
    }
    let settings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(settings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    // Backups are checked only through a tunnel that carries all traffic.
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    func target(_ id: String) -> [String: Any] {
      ["id": id, "url": "https://\(id).invalid/", "expectedStatus": 204, "expectedBody": ""]
    }
    _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
      "policy": "orderedFallback", "subscriptionID": try store.subscriptionID(nodeID: current),
      "nodeIDs": [current, other], "targets": [target("one"), target("two")]])
    // The provider runs the plan this controller builds for the selected server, on a usable network.
    let running = try controller.automationContext(nodeID: current).plan
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": running]
    controller.automation.pathChanged("fixture", available: true, now: 0)
    for (code, expected) in [("missing_credentials", "automation_missingCredentials"),
                             ("invalid_configuration", "automation_invalidConfiguration"),
                             ("resolution_failed", "automation_indeterminate")] {
      manager.fixtureSession.switchCode = code
      let switches = manager.fixtureSession.switches
      do {
        _ = try await messenger.call("selectNode", arguments: ["id": other])
        throw Failure(message: "refused automatic \(code) switch was accepted")
      } catch let failure as Failure where failure.message == "selectNode: \(expected)" {}
      let pending = store.runtimeReconciliationRequired
      let state = try await messenger.call("state")
      let saved = (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as? Data
      guard !pending, state["state"] as? String == "connected", state["connectionIntent"] as? String == "connected",
            store.selectedNodeID() == current, manager.fixtureSession.switches == switches + 1, saved == running else {
        throw Failure(message: "refused automatic \(code) switch left reconciliation that stops the working previous plan")
      }
    }
    print("PASS refused automatic node switch keeps the previous plan connected with nothing left to reconcile")
  }
}

final class SwitchManager: NETunnelProviderManager {
  let fixtureSession = SwitchSession()
  var pauseSave = false
  var pendingSave: ((Error?) -> Void)?
  init(plan: Data) {
    super.init()
    let configuration = NETunnelProviderProtocol()
    configuration.providerBundleIdentifier = "com.elarni.mac.packet-tunnel"
    configuration.providerConfiguration = ["planPayload": plan]
    protocolConfiguration = configuration
    fixtureSession.owner = self
  }
  required init?(coder: NSCoder) { fatalError("unused fixture initializer") }
  override var connection: NEVPNConnection { fixtureSession }
  // What the system answers a save with. A refused one keeps the configuration it had, which reading the
  // preferences again shows (`system`).
  var saveError: Error?
  private var stored: NEVPNProtocol?
  func system() -> [NETunnelProviderManager] {
    if let stored { protocolConfiguration = stored }
    return [self]
  }
  override func saveToPreferences(completionHandler: ((Error?) -> Void)? = nil) {
    if let saveError { completionHandler?(saveError); return }
    stored = protocolConfiguration
    if pauseSave { pendingSave = completionHandler; pauseSave = false }
    else { completionHandler?(nil) }
  }
  func resumeSave() { let callback = pendingSave; pendingSave = nil; callback?(nil) }
  override func loadFromPreferences(completionHandler: @escaping (Error?) -> Void) { completionHandler(nil) }
  var removed: (() -> Void)?
  var removeError: Error?
  override func removeFromPreferences(completionHandler: ((Error?) -> Void)? = nil) {
    if removeError == nil { removed?() }
    completionHandler?(removeError)
  }
}

final class SwitchSession: NETunnelProviderSession {
  var fixtureStatus: NEVPNStatus = .connected
  var switches = 0
  var switchCode = "switched"
  var stopCode = "stopped"
  var startable = false
  var starts = 0
  var stops = 0
  // The status a start leaves; .connecting models a tunnel still on its way up.
  var startedStatus: NEVPNStatus = .connected
  var logReads: [Int] = []
  var instanceID = "fixture"
  // As NativeControlInfo.plist gives this check binary; nil models an extension from before the field.
  var extensionVersion: String? = "1.2.3+45"
  // The provider's lifecycle in its state answer (ProviderLifecycleState.label); nil leaves it out.
  var providerState: String?
  // Where the core's own selector stands, in the state answer (ProviderFailoverStatus.map); nil for a core without one.
  var failover: [String: Any]?
  // "lost": the adoption is taken and not answered; "dropped": neither.
  var adoptCode = "adopted"
  var adopts = 0
  // The plan the provider says it runs (its digest in the state answer), when a check sets or changes it.
  var runningPlan: Data?
  // The plan of the last adoption asked for.
  var adopted: Data?
  // The plan of the last switch asked for.
  var switched: Data?
  weak var owner: NEVPNManager?
  // As the system does, a stop under a Connect rule shows disconnected once, then the tunnel is back.
  var onDemandRestarts = 0
  private var demandPending = false
  override var status: NEVPNStatus {
    defer {
      if demandPending { demandPending = false; onDemandRestarts += 1; fixtureStatus = .connected }
    }
    return fixtureStatus
  }
  override func stopVPNTunnel() {
    stops += 1
    fixtureStatus = .disconnected
    demandPending = owner?.isOnDemandEnabled == true && owner?.onDemandRules?.contains { $0.action == .connect } == true
  }
  override func startVPNTunnel() throws {
    guard startable else { fatalError("selection recovery must not start a VPN") }
    starts += 1
    fixtureStatus = startedStatus
  }
  override func sendProviderMessage(_ messageData: Data, responseHandler: ((Data?) -> Void)? = nil) throws {
    let identity: [String: Any] = ["instanceID": instanceID, "generation": 1]
    if messageData == Data("state".utf8) {
      var state = identity
      state["extensionVersion"] = extensionVersion
      state["state"] = providerState
      state["failover"] = failover
      if let runningPlan { state["configurationDigest"] = Data(SHA256.hash(data: runningPlan)).base64EncodedString() }
      responseHandler?(try JSONSerialization.data(withJSONObject: state)); return
    }
    let request = try JSONSerialization.jsonObject(with: messageData) as! [String: Any]
    var response = identity
    switch request["operation"] as? String {
    case "switch":
      switches += 1
      switched = Data(base64Encoded: (request["envelope"] as! [String: Any])["payload"] as! String)
      response = ["code": switchCode, "digest": (request["envelope"] as! [String: Any])["digest"]!]
      // A switch out of a protected failure starts a new core behind the routes the provider kept.
      if providerState == "protectedFailure", ["switched", "restored"].contains(switchCode) {
        providerState = "connected"
        fixtureStatus = .connected
      }
    case "adopt":
      adopts += 1
      let envelope = request["envelope"] as! [String: Any]
      adopted = Data(base64Encoded: envelope["payload"] as! String)
      if ["adopted", "lost"].contains(adoptCode), runningPlan != nil { runningPlan = adopted }
      if ["lost", "dropped"].contains(adoptCode) { responseHandler?(nil); return }
      response = ["code": adoptCode, "digest": envelope["digest"]!]
    case "prepareStop": response["code"] = stopCode
    case "cancelSwitch": response = [:]
    case "logs":
      let after = request["after"] as! Int
      logReads.append(after)
      response = ["level": "warning", "last": after + 1,
                  "entries": [["seq": after + 1, "time": 1_700_000_000_000, "level": "info", "text": "fixture"]]]
    default: throw NativeControlChecks.Failure(message: "unexpected fixture provider operation")
    }
    responseHandler?(try JSONSerialization.data(withJSONObject: response))
  }
}

// Every OS preference operation is overridden; this manager has no real profile.
final class ControlManager: NETunnelProviderManager {
  let fixtureConnection = ControlConnection()
  var saved = false
  var removed = false
  var failRemoval = true
  override var connection: NEVPNConnection { fixtureConnection }
  override func saveToPreferences(completionHandler: ((Error?) -> Void)? = nil) {
    saved = true
    completionHandler?(nil)
  }
  override func loadFromPreferences(completionHandler: @escaping (Error?) -> Void) { completionHandler(nil) }
  override func removeFromPreferences(completionHandler: ((Error?) -> Void)? = nil) {
    if failRemoval { completionHandler?(NSError(domain: NEVPNErrorDomain, code: 5)) }
    else { removed = true; completionHandler?(nil) }
  }
}

final class ControlConnection: NEVPNConnection {
  var fixtureStatus: NEVPNStatus = .disconnected
  override var status: NEVPNStatus { fixtureStatus }
  override func stopVPNTunnel() { fatalError("fixture connection is already stopped") }
}

final class ControlMessenger: NSObject, FlutterBinaryMessenger {
  var handler: FlutterBinaryMessageHandler?
  /// Errors the handler showed through subscriptionsChanged.
  var notices: [String] = []
  /// The last call's error, whose details the thrown failure leaves out.
  var lastError: FlutterError?
  func send(onChannel channel: String, message: Data?) { note(message) }
  func send(onChannel channel: String, message: Data?, binaryReply callback: FlutterBinaryReply?) { note(message); callback?(nil) }
  private func note(_ message: Data?) {
    guard let message else { return }
    let call = FlutterStandardMethodCodec.sharedInstance().decodeMethodCall(message)
    if call.method == "subscriptionsChanged", let error = (call.arguments as? [String: Any])?["error"] as? String {
      notices.append(error)
    }
  }
  func setMessageHandlerOnChannel(_ channel: String, binaryMessageHandler handler: FlutterBinaryMessageHandler?) -> FlutterBinaryMessengerConnection {
    self.handler = handler
    return 1
  }
  func cleanUpConnection(_ connection: FlutterBinaryMessengerConnection) { handler = nil }

  @MainActor
  func call(_ method: String, arguments: [String: Any] = [:]) async throws -> [String: Any] {
    let codec = FlutterStandardMethodCodec.sharedInstance()
    let response: Data? = await withCheckedContinuation { continuation in
      handler?(codec.encode(FlutterMethodCall(methodName: method, arguments: arguments))) {
        continuation.resume(returning: $0)
      }
    }
    guard let response else { throw NativeControlChecks.Failure(message: "missing \(method) reply") }
    let value = codec.decodeEnvelope(response)
    lastError = value as? FlutterError
    if let error = value as? FlutterError { throw NativeControlChecks.Failure(message: "\(method): \(error.code)") }
    guard let result = value as? [String: Any] else { throw NativeControlChecks.Failure(message: "invalid \(method) reply") }
    return result
  }
}
