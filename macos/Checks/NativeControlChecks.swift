import CryptoKit
import Darwin
import FlutterMacOS
import Foundation
import Network
import NetworkExtension
import Security
import ServiceManagement
import UserNotifications

extension RoutingStore {
  /// A provider's profile behind an onadd link: its subscription uses it. Plain JSON only adds the profile.
  func importProviderOn(_ json: String, subscriptionID: String) throws {
    try importProvider("happ://routing/onadd/" + Data(json.utf8).base64EncodedString(), subscriptionID: subscriptionID)
  }
}

// Exercises the registered production handler, with no OS VPN preferences,
// subscriptions, network observers or automation timers available to the fixture.
@main
@MainActor
struct NativeControlChecks {
  struct Failure: Error { let message: String }

  // Selection checks record their failure; run() fails once at the end so each one reports.
  static var selectionFailures: [String] = []
  static func record(_ name: String, _ body: () async throws -> Void) async {
    currentCheck = name
    do { try await body() }
    catch let failure as Failure { selectionFailures.append("[\(name)] \(failure.message)") }
    catch {
      let ns = error as NSError
      selectionFailures.append("[\(name)] \(type(of: error)) (\(ns.domain)#\(ns.code))")
    }
  }

  private nonisolated static let checkLock = NSLock()
  private nonisolated(unsafe) static var activeCheck = "startup"
  private nonisolated(unsafe) static var activeSince = DispatchTime.now()
  nonisolated static var currentCheck: String {
    get { checkLock.withLock { activeCheck } }
    set { checkLock.withLock { activeCheck = newValue; activeSince = .now() } }
  }
  // Each check gets its own time, so a hung check fails however many checks ran before it on however slow a runner.
  // One time for the whole run failed on GitHub's macOS runners once the checks took 6 s on a fast Mac.
  nonisolated static let checkTimeout = 20.0

  static func main() async {
    if CommandLine.arguments.count > 1 {
      let core = URL(fileURLWithPath: CommandLine.arguments[1])
      ProbeProcess.setExecutableResolver { core }
    }
    Thread.detachNewThread {
      while true {
        Thread.sleep(forTimeInterval: 0.5)
        let (check, since) = checkLock.withLock { (activeCheck, activeSince) }
        if DispatchTime.now() > since + checkTimeout {
          fputs("FAIL [\(check)] native control check timed out after \(Int(checkTimeout)) s\n", stderr)
          exit(1)
        }
      }
    }
    do { try await run() }
    catch let failure as Failure { fputs("FAIL [\(currentCheck)] \(failure.message)\n", stderr); exit(1) }
    catch {
      let ns = error as NSError
      fputs("FAIL [\(currentCheck)] unexpected native control error: \(type(of: error)) (\(ns.domain)#\(ns.code))\n", stderr)
      exit(1)
    }
  }

  static func run() async throws {
    currentCheck = "startup"
    AppTunnelSettings.unprobedPorts = [AppTunnelSettings.defaults.socksPort]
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
        routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets.withCatalogKey())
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
    let systemInfo = try await messenger.call("systemInfo")
    guard systemInfo["appVersion"] as? String == "1.2.3+45" else {
      throw Failure(message: "systemInfo has no app version for Settings")
    }
    // This binary has no login item, so its hidden start is off.
    guard systemInfo["launchHidden"] as? Bool == false else {
      throw Failure(message: "systemInfo has no launchHidden for Settings")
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
    // Custom DNS is stored as the tunnel reads it, reaches the compiler only while chosen, and a refused draft is not saved.
    do {
      let fields: [String: Any] = ["RemoteDNSType": "DoU", "RemoteDNSIP": "203.0.113.53", "DomesticDNSType": "DoU",
                                   "DomesticDNSIP": "203.0.113.54", "FakeDNS": "false"]
      let draft = try AppTunnelSettings(arguments: ["customDNS": fields], base: .defaults)
      let chosen = try AppTunnelSettings(arguments: ["profileDNSMode": "custom"], base: draft)
      let reloaded = try JSONDecoder().decode(AppTunnelSettings.self, from: JSONEncoder().encode(chosen))
      guard (draft.channelMap["customDNS"] as? [String: Any])?["RemoteDNSIP"] as? String == "203.0.113.53",
            draft.compilerRuntime["customDns"] == nil, draft.connectionPlanMap["customDNS"] == nil,
            (chosen.compilerRuntime["customDns"] as? [String: Any])?["DomesticDNSIP"] as? String == "203.0.113.54",
            chosen.connectionPlanMap["customDNS"] != nil, reloaded == chosen,
            try JSONDecoder().decode(AppTunnelSettings.self, from: JSONEncoder().encode(AppTunnelSettings.defaults)).customDNS == nil else {
        throw Failure(message: "Custom DNS was not kept as a draft, or reached the tunnel while not chosen")
      }
      var refused = fields; refused["DomesticDNSDomains"] = ["geosite:cn"]
      // An update with fields the tunnel cannot read, or with no fields at all (text, a list), is refused.
      for update in [refused, "invalid", ["RemoteDNSIP"]] as [Any] {
        do {
          _ = try AppTunnelSettings(arguments: ["customDNS": update, "profileDNSMode": "custom"], base: chosen)
          throw Failure(message: "Custom DNS update \(update) was accepted")
        } catch RunnerTunnelError.invalidSettings {}
      }
      // A load reads the stored text, and an update without the key keeps it.
      let loaded = try AppTunnelSettings(arguments: chosen.planMap)
      guard loaded.customDNS == chosen.customDNS,
            try AppTunnelSettings(arguments: ["muxEnabled": true], base: chosen).customDNS == chosen.customDNS else {
        throw Failure(message: "saved Custom DNS was lost on load or by an unrelated update")
      }
    }
    print("PASS Custom DNS is kept as a draft and reaches the compiler only while chosen")
    // Replay the shared settings_plan.json golden fixture against live Rust settingsPlan and AppTunnelSettings.
    do {
      let fixtureURL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("native/elarni-domain/tests/fixtures/settings_plan.json")
      let fixtureData = try Data(contentsOf: fixtureURL)
      guard let fixture = try JSONSerialization.jsonObject(with: fixtureData) as? [String: Any],
            fixture["schemaVersion"] as? Int == 1,
            let cases = fixture["cases"] as? [[String: Any]], cases.count >= 50 else {
        throw Failure(message: "settings_plan.json missing or invalid")
      }
      for entry in cases {
        guard let name = entry["name"] as? String,
              let payload = entry["payload"] as? [String: Any],
              let expected = entry["response"] as? [String: Any] else {
          throw Failure(message: "malformed case in settings_plan.json")
        }
        let actual = try AppTunnelSettings.settingsPlan(payload)
        let actualBytes = try JSONSerialization.data(withJSONObject: actual, options: [.sortedKeys])
        let expectedBytes = try JSONSerialization.data(withJSONObject: expected, options: [.sortedKeys])
        guard actualBytes == expectedBytes else {
          throw Failure(message: "settingsPlan mismatch for \(name)")
        }
      }
      // macOS equal-port rule depends on httpInboundEnabled; credentials stay local; default DNS derives useDNSFromJSON false.
      let equalOff = try AppTunnelSettings(arguments: ["socksPort": 10_890, "httpPort": 10_890, "httpInboundEnabled": false], base: .defaults)
      guard equalOff.socksPort == 10_890, equalOff.httpPort == 10_890 else { throw Failure(message: "macOS equal ports off failed") }
      do {
        _ = try AppTunnelSettings(arguments: ["socksPort": 10_890, "httpPort": 10_890, "httpInboundEnabled": true], base: .defaults)
        throw Failure(message: "macOS accepted equal ports with httpInboundEnabled true")
      } catch RunnerTunnelError.invalidSettings {}
      let defaultDNS = try AppTunnelSettings(arguments: ["profileDNSMode": "default"], base: .defaults)
      guard !defaultDNS.useDNSFromJSON, defaultDNS.compilerRuntime["useDnsFromJson"] as? Bool == false else {
        throw Failure(message: "macOS default DNS did not derive useDNSFromJSON false")
      }
      var withCreds = AppTunnelSettings.defaults
      withCreds.inboundAuthEnabled = true; withCreds.allowLAN = true; withCreds.inboundCredentialRef = "inbound.1"
      try withCreds.validate()
      guard withCreds.connectionPlanMap["inboundCredentialRef"] as? String == "inbound.1" else {
        throw Failure(message: "macOS lost local inboundCredentialRef in connectionPlanMap")
      }
      // Rust rejects credential and OS-only keys if any caller attempts to send them.
      let credStatus = try RoutingDomainDecoder.requestStatus("settingsPlan", payload: [
        "op": "validate", "platform": "macos", "settings": ["inboundCredentialRef": "inbound.1"], "hasCredentials": true,
      ])
      guard credStatus.status == ELARNI_STATUS_INVALID_ARGUMENT else {
        throw Failure(message: "settingsPlan did not reject inboundCredentialRef in settings")
      }
      let osKeyStatus = try RoutingDomainDecoder.requestStatus("settingsPlan", payload: [
        "op": "runtime", "platform": "macos", "settings": ["protectOnFailure": true],
      ])
      guard osKeyStatus.status == ELARNI_STATUS_INVALID_ARGUMENT else {
        throw Failure(message: "settingsPlan did not reject OS-only key in settings")
      }
      // Outgoing portable payload stays portable-only while connectionPlanMap preserves macOS runtime fields.
      var fullMac = AppTunnelSettings.resolvedDefaults()
      fullMac.xrayTunEnabled = true; fullMac.protectOnFailure = true; fullMac.hideVPNIcon = true
      let outgoing = fullMac.portableSettingsPayload()
      for osKey in ["xrayTunEnabled", "protectOnFailure", "hideVPNIcon", "onDemandEnabled", "perAppTargets", "inboundCredentialRef"] {
        guard outgoing[osKey] == nil else {
          throw Failure(message: "macOS portableSettingsPayload leaked OS-only key \(osKey)")
        }
      }
      let plan = fullMac.connectionPlanMap
      guard plan["xrayTunEnabled"] as? Bool == true, plan["hideVPNIcon"] as? Bool == true,
            plan["protectOnFailure"] == nil,
            plan["onDemandEnabled"] == nil,
            plan["disconnectOnSleep"] == nil else {
        throw Failure(message: "macOS connectionPlanMap did not preserve local runtime fields cleanly")
      }
      // Regression: legacy saved record with useDNSFromJSON: false and no profileDNSMode must stay default/false
      // through load, runtime projection, compilerRuntime, and subsequent unrelated updates.
      do {
        let legacySuite = "elarni.settings-legacy-dns.\(UUID().uuidString)"
        let legacyDefaults = UserDefaults(suiteName: legacySuite)!
        defer { legacyDefaults.removePersistentDomain(forName: legacySuite) }
        let legacyJSON = try JSONSerialization.data(withJSONObject: ["useDNSFromJSON": false])
        legacyDefaults.set(legacyJSON, forKey: "ElarniTunnelSettingsV1")
        let legacyStore = TunnelSettingsStore(defaults: legacyDefaults)
        guard legacyStore.current.useDNSFromJSON == false,
              legacyStore.current.profileDNSMode == "default",
              legacyStore.current.connectionPlanMap["profileDNSMode"] as? String == "default",
              legacyStore.current.connectionPlanMap["useDNSFromJSON"] as? Bool == false,
              legacyStore.current.compilerRuntime["profileDnsMode"] as? String == "default" else {
          throw Failure(message: "macOS legacy useDNSFromJSON:false regressed to profile DNS")
        }
        let edited = try AppTunnelSettings(arguments: ["socksPort": 10_895], base: legacyStore.current)
        guard edited.socksPort == 10_895,
              edited.useDNSFromJSON == false,
              edited.profileDNSMode == "default",
              edited.connectionPlanMap["profileDNSMode"] as? String == "default" else {
          throw Failure(message: "macOS unrelated update reversed legacy DNS opt-out")
        }
      }
      // Regression: near-60KiB saved macOS settings (128 per-app block targets with 226-227 byte paths + UUID ref)
      // must load cleanly without exceeding maxSettingsPayloadBytes or falling back to defaults.
      do {
        let nearSuite = "elarni.settings-near-limit.\(UUID().uuidString)"
        let nearDefaults = UserDefaults(suiteName: nearSuite)!
        defer { nearDefaults.removePersistentDomain(forName: nearSuite) }
        var near = AppTunnelSettings.resolvedDefaults()
        near.xrayTunEnabled = true
        near.perAppMode = "bypass"
        near.inboundAuthEnabled = true
        let credRef = "inbound." + UUID().uuidString.lowercased()
        near.inboundCredentialRef = credRef
        let processes = (0..<128).map { i -> String in
          let prefix = String(format: "/Applications/NearLimitApp-%03d-", i)
          let suffix = ".app"
          let targetLen = (i < 104) ? 228 : 227
          return prefix + String(repeating: "a", count: max(1, targetLen - prefix.count - suffix.count)) + suffix
        }
        near.perAppProcesses = processes
        near.perAppTargets = Dictionary(uniqueKeysWithValues: processes.map { ($0, "block") })
        var sizedCheck = near.connectionPlanMap
        sizedCheck["perAppTargets"] = near.perAppTargets
        let sizedBytes = (try JSONSerialization.data(withJSONObject: sizedCheck, options: [.sortedKeys])).count
        guard sizedBytes > AppTunnelSettings.maxSettingsPayloadBytes - 50,
              sizedBytes <= AppTunnelSettings.maxSettingsPayloadBytes else {
          throw Failure(message: "near-limit fixture size \(sizedBytes) not within 50 bytes of \(AppTunnelSettings.maxSettingsPayloadBytes)")
        }
        try near.validate()
        nearDefaults.set(try JSONEncoder().encode(near), forKey: "ElarniTunnelSettingsV1")
        let nearStore = TunnelSettingsStore(defaults: nearDefaults)
        guard nearStore.current.perAppMode == "bypass",
              nearStore.current.perAppTargets.count == 128,
              nearStore.current.inboundCredentialRef == credRef else {
          throw Failure(message: "near-limit saved macOS settings fell back to defaults on load")
        }
      }
      // Changing a Rust default propagates through TunnelSettingsStore initialization and omitted-field loads.
      defer { SettingsPlanDomain.hook = nil }
      SettingsPlanDomain.hook = { payload in
        var reply = try RoutingDomainDecoder.request("settingsPlan", payload: payload)
        if payload["op"] as? String == "defaults" {
          reply["socksPort"] = 10_999
          reply["idleTimeoutSeconds"] = 900
        }
        return reply
      }
      let suiteName = "elarni.settings-defaults.\(UUID().uuidString)"
      let freshDefaults = UserDefaults(suiteName: suiteName)!
      defer { freshDefaults.removePersistentDomain(forName: suiteName) }
      let freshStore = TunnelSettingsStore(defaults: freshDefaults)
      guard freshStore.current.socksPort == 10_999, freshStore.current.idleTimeoutSeconds == 900,
            freshStore.current.onDemandEnabled == false else {
        throw Failure(message: "macOS TunnelSettingsStore did not consume injected Rust defaults")
      }
    }
    print("PASS macOS settings_plan.json golden fixture replay and AppTunnelSettings parity")
    // Regression: non-byte-aligned CIDR prefixes (e.g. 172.16.0.0/12, fc00::/7) previously trapped
    // in masked() because `0xff << (8 - remaining)` overflowed UInt8.
    let maskedRoutes = try AppTunnelSettings(arguments: [
      "includedRoutes": ["10.0.0.1/9", "198.18.0.5/15", "2001:db8:ffff::1/33"],
      "excludedRoutes": ["172.16.0.0/12", "172.31.255.255/12", "100.64.0.1/10", "fc00::1/7", "fe80::1/10"],
    ], base: .defaults)
    guard maskedRoutes.includedRoutes == ["10.0.0.0/9", "198.18.0.0/15", "2001:db8:8000::/33"],
          maskedRoutes.excludedRoutes == ["172.16.0.0/12", "100.64.0.0/10", "fc00::/7", "fe80::/10"] else {
      throw Failure(message: "non-byte-aligned CIDR routes did not canonicalize: \(maskedRoutes.includedRoutes) / \(maskedRoutes.excludedRoutes)")
    }
    for prefix in 0...32 {
      _ = try AppTunnelSettings(arguments: ["excludedRoutes": ["172.31.255.255/\(prefix)"]], base: .defaults)
    }
    for prefix in 0...128 {
      _ = try AppTunnelSettings(arguments: ["excludedRoutes": ["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/\(prefix)"]], base: .defaults)
    }
    print("PASS non-byte-aligned CIDR routes canonicalize without trapping")
    for (included, excluded) in [
      (["10.0.0.0/8"], ["10.0.0.0/8"]),
      (["10.0.0.0/8"], ["10.0.0.0/9", "10.128.0.0/9"]),
      (["0.0.0.0/0", "::/0"], ["0.0.0.0/0", "::/0"]),
    ] {
      do {
        _ = try AppTunnelSettings(arguments: ["includedRoutes": included, "excludedRoutes": excluded], base: .defaults)
        throw Failure(message: "completely excluded routes were accepted: \(included) minus \(excluded)")
      } catch RunnerTunnelError.invalidSettings {}
    }
    let partialRoutes = try AppTunnelSettings(arguments: [
      "includedRoutes": ["10.0.0.0/8"],
      "excludedRoutes": ["10.0.0.0/9"],
    ], base: .defaults)
    guard partialRoutes.includedRoutes == ["10.0.0.0/8"], partialRoutes.excludedRoutes == ["10.0.0.0/9"] else {
      throw Failure(message: "partially excluded routes were altered or rejected")
    }
    print("PASS macOS settings reject completely covered includedRoutes and accept partial cover")
    // Upgrade regression: legacy covered routes load intact, refuse connect, and allow route recovery.
    do {
      let suite = "elarni-legacy-routes-\(UUID().uuidString)"
      let legacyDefaults = UserDefaults(suiteName: suite)!
      let legacyDir = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
      defer { legacyDefaults.removePersistentDomain(forName: suite); try? FileManager.default.removeItem(at: legacyDir) }
      var legacy = AppTunnelSettings.defaults
      legacy.includeAllNetworks = true; legacy.muxEnabled = true
      legacy.includedRoutes = ["10.0.0.0/8"]; legacy.excludedRoutes = ["10.0.0.0/8"]
      legacyDefaults.set(try JSONEncoder().encode(legacy), forKey: "ElarniTunnelSettingsV1")
      let (legacyStore, legacySelected, _) = try await twoSubscriptions(legacyDir)
      let legacyManager = SwitchManager(plan: Data("{}".utf8)); legacyManager.fixtureSession.startable = true
      let (legacyMessenger, legacyController) = channel(legacyDefaults, legacyStore, legacyManager)
      defer { withExtendedLifetime(legacyController) {} }
      let loaded = legacyController.settingsStore.current
      guard loaded.includeAllNetworks, loaded.muxEnabled, loaded.includedRoutes == ["10.0.0.0/8"],
            loaded.excludedRoutes == ["10.0.0.0/8"] else { throw Failure(message: "legacy covered routes lost on load") }
      do { _ = try legacyController.connectionPlanSettings(loaded, store: legacyStore); throw Failure(message: "plan accepted covered routes") }
      catch RunnerTunnelError.invalidSettings {}
      do { _ = try await legacyMessenger.call("connect"); throw Failure(message: "connect accepted covered routes") }
      catch let failure as Failure where failure.message == "connect: invalid_settings" {}
      guard legacyManager.fixtureSession.starts == 0 else { throw Failure(message: "connect started tunnel with covered routes") }
      do { _ = try await legacyMessenger.call("updateTunnelSettings", arguments: ["muxEnabled": false]); throw Failure(message: "save kept covered routes") }
      catch let failure as Failure where failure.message == "updateTunnelSettings: invalid_settings" {}
      let fixed = try await legacyMessenger.call("updateTunnelSettings", arguments: ["excludedRoutes": ["10.0.0.0/9"]])
      guard fixed["includeAllNetworks"] as? Bool == true, fixed["muxEnabled"] as? Bool == true,
            fixed["excludedRoutes"] as? [String] == ["10.0.0.0/9"] else { throw Failure(message: "route edit lost unrelated settings") }
      _ = try legacyController.makePlan(secretRef: legacyStore.outboundRef(nodeID: legacySelected.node))
      print("PASS macOS legacy covered routes load intact, refuse connect, and allow route recovery")
    }
    // Upgrade regression: legacy IPv4-mapped IPv6 and leading-zero prefix routes never fall back to defaults.
    do {
      let suite = "elarni-legacy-syntax-\(UUID().uuidString)"
      let legacyDefaults = UserDefaults(suiteName: suite)!
      let legacyDir = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
      defer { legacyDefaults.removePersistentDomain(forName: suite); try? FileManager.default.removeItem(at: legacyDir) }
      var legacyMapped = AppTunnelSettings.defaults
      legacyMapped.includeAllNetworks = true
      legacyMapped.protectOnFailure = true
      legacyMapped.inboundAuthEnabled = true
      legacyMapped.inboundCredentialRef = "inbound.legacy"
      legacyMapped.muxEnabled = true
      legacyMapped.includedRoutes = ["::ffff:192.0.2.1/128", "::ffff:c000:201/128", "10.0.0.0/08"]
      legacyDefaults.set(try JSONEncoder().encode(legacyMapped), forKey: "ElarniTunnelSettingsV1")
      let (legacyStore, legacySelected, _) = try await twoSubscriptions(legacyDir)
      let legacyManager = SwitchManager(plan: Data("{}".utf8)); legacyManager.fixtureSession.startable = true
      let (legacyMessenger, legacyController) = channel(legacyDefaults, legacyStore, legacyManager)
      defer { withExtendedLifetime(legacyController) {} }
      let loaded = legacyController.settingsStore.current
      guard loaded.includeAllNetworks, loaded.protectOnFailure, loaded.inboundAuthEnabled, loaded.muxEnabled,
            loaded.includedRoutes == ["::ffff:192.0.2.1/128", "::ffff:c000:201/128", "10.0.0.0/8"] else {
        throw Failure(message: "legacy mapped IPv6 / leading-zero routes discarded protection or failed to load: \(loaded)")
      }
      do { _ = try await legacyMessenger.call("connect"); throw Failure(message: "connect accepted legacy mapped IPv6 route") }
      catch let failure as Failure where failure.message == "connect: invalid_settings" {}
      do { _ = try await legacyMessenger.call("updateTunnelSettings", arguments: ["includedRoutes": ["::ffff:c000:201/128"]]); throw Failure(message: "save accepted hex mapped IPv6 route") }
      catch let failure as Failure where failure.message == "updateTunnelSettings: invalid_settings" {}
      do { _ = try await legacyMessenger.call("updateTunnelSettings", arguments: ["includedRoutes": ["10.0.0.0/08"]]); throw Failure(message: "save accepted leading-zero prefix") }
      catch let failure as Failure where failure.message == "updateTunnelSettings: invalid_settings" {}
      let fixed = try await legacyMessenger.call("updateTunnelSettings", arguments: ["includedRoutes": ["10.0.0.0/8"]])
      guard fixed["includeAllNetworks"] as? Bool == true, fixed["protectOnFailure"] as? Bool == true,
            fixed["inboundAuthEnabled"] as? Bool == true, fixed["includedRoutes"] as? [String] == ["10.0.0.0/8"] else {
        throw Failure(message: "fixing legacy mapped route lost protection settings")
      }
      _ = try legacyController.makePlan(secretRef: legacyStore.outboundRef(nodeID: legacySelected.node))

      // Malformed multi-colon address is NOT treated as a legacy IPv4-mapped IPv6 route.
      var bogusMapped = AppTunnelSettings.defaults
      bogusMapped.includeAllNetworks = true
      bogusMapped.includedRoutes = [":::::192.0.2.1/128"]
      legacyDefaults.set(try JSONEncoder().encode(bogusMapped), forKey: "ElarniTunnelSettingsV1")
      let bogusStore = TunnelSettingsStore(defaults: legacyDefaults)
      var withoutBogus = AppTunnelSettings.resolvedDefaults()
      withoutBogus.includeAllNetworks = true
      guard bogusStore.current == withoutBogus else {
        throw Failure(message: "malformed :::::192.0.2.1/128 unexpectedly bypassed persisted-settings validation")
      }

      // Leading-zero prefix alone normalizes cleanly on persisted load without resetting protection.
      var legacyZero = AppTunnelSettings.defaults
      legacyZero.includeAllNetworks = true
      legacyZero.protectOnFailure = true
      legacyZero.includedRoutes = ["10.0.0.0/08"]
      legacyDefaults.set(try JSONEncoder().encode(legacyZero), forKey: "ElarniTunnelSettingsV1")
      let zeroStore = TunnelSettingsStore(defaults: legacyDefaults)
      guard zeroStore.current.includeAllNetworks, zeroStore.current.protectOnFailure,
            zeroStore.current.includedRoutes == ["10.0.0.0/8"] else {
        throw Failure(message: "leading-zero persisted route did not normalize cleanly: \(zeroStore.current)")
      }
      try zeroStore.current.validate()
      print("PASS macOS legacy mapped IPv6 and leading-zero persisted routes preserve protection settings")
    }
    // A saved setting that this version refuses is the only one lost, and the saved text stays until the next
    // save, which keeps it under another key.
    do {
      let suite = "elarni.settings-refused.\(UUID().uuidString)"
      let refusedDefaults = UserDefaults(suiteName: suite)!
      defer { refusedDefaults.removePersistentDomain(forName: suite) }
      let key = "ElarniTunnelSettingsV1"
      let dns = #"{"DomesticDNSIP":"203.0.113.54","DomesticDNSType":"DoU","RemoteDNSDomain":"https://dns.example/%zz","RemoteDNSType":"DoH"}"#
      var valid = AppTunnelSettings.resolvedDefaults()
      valid.includeAllNetworks = true
      valid.protectOnFailure = true
      valid.allowLAN = true
      valid.inboundAuthEnabled = true
      valid.inboundCredentialRef = "inbound.saved"
      valid.xrayTunEnabled = true
      valid.muxEnabled = true
      valid.httpInboundEnabled = true
      valid.socksPort = 10_891
      valid.httpPort = 10_890
      valid.excludedRoutes = ["10.0.0.0/8"]
      valid.trustedWiFiNetworks = ["Home"]
      let appRules: [String: Any] = ["perAppMode": "bypass", "perAppProcesses": ["/Applications/A.app"],
                                     "perAppTargets": ["/Applications/A.app": "direct"]]
      _ = try AppTunnelSettings(arguments: valid.planMap.merging(appRules) { $1 })
      let cases: [(String, [String: Any], [String])] = [
        ("an app rule of another system", appRules.merging(["perAppProcesses": ["C:\\a.exe", "/Applications/A.app"]]) { $1 }, ["perAppMode"]),
        ("an unused Custom DNS draft", ["customDNS": dns], ["customDNS"]),
        ("Custom DNS in use", ["customDNS": dns, "profileDNSMode": "custom"], ["customDNS"]),
        ("a limit of a wrong type", ["tcpMaxConnections": "many"], ["tcpMaxConnections"]),
        ("two refused settings", ["tcpMaxConnections": -1, "preferredIP": 7], ["preferredIP", "tcpMaxConnections"]),
        ("a refused setting and an unknown format", ["schemaVersion": "next", "preferredIP": 7], ["preferredIP"]),
      ]
      for (name, broken, names) in cases {
        let saved = try JSONSerialization.data(withJSONObject: valid.planMap.merging(broken) { $1 })
        guard (try? AppTunnelSettings(arguments: valid.planMap.merging(broken) { $1 })) == nil else {
          throw Failure(message: "\(name): the fixture is not refused")
        }
        refusedDefaults.removePersistentDomain(forName: suite)
        refusedDefaults.set(true, forKey: "ElarniSessionLimitsMigrated")
        refusedDefaults.set(saved, forKey: key)
        let store = TunnelSettingsStore(defaults: refusedDefaults)
        // The choice of Custom DNS stays without its resolvers; the app's default one stands in for them.
        var expected = valid
        if let mode = broken["profileDNSMode"] as? String { expected.profileDNSMode = mode }
        guard store.current == expected else {
          throw Failure(message: "\(name) took other settings with it: \(store.current)")
        }
        guard refusedDefaults.data(forKey: key) == saved else {
          throw Failure(message: "\(name): opening the settings changed the saved ones")
        }
        // Home names what was left out: by setting, never with its value, and after a restart too.
        guard store.reset.names == names, TunnelSettingsStore(defaults: refusedDefaults).reset.names == names else {
          throw Failure(message: "\(name): the settings left out are named \(store.reset.names ?? [])")
        }
        for port in [20_891, 20_892] {
          let before = store.current
          try store.save(try AppTunnelSettings(arguments: ["socksPort": port], base: store.current))
          store.userSet(since: before)
        }
        guard refusedDefaults.data(forKey: key + ".unreadable") == saved,
              TunnelSettingsStore(defaults: refusedDefaults).current == store.current else {
          throw Failure(message: "\(name): the next save did not keep the saved settings aside")
        }
        guard TunnelSettingsStore(defaults: refusedDefaults).reset.names == names,
              refusedDefaults.stringArray(forKey: ResetSettings.key) == names else {
          throw Failure(message: "\(name): another setting's save lost the names")
        }
        try TunnelSettingsStore(defaults: refusedDefaults).hideReset()
        guard TunnelSettingsStore(defaults: refusedDefaults).reset.names == nil,
              TunnelSettingsStore(defaults: refusedDefaults).current == store.current else {
          throw Failure(message: "\(name): the hidden notice came back or took a setting with it")
        }
      }
      // Hidden before any save: the refused text goes aside, or the next launch would name it again.
      let two = try JSONSerialization.data(withJSONObject: valid.planMap.merging(["tcpMaxConnections": -1, "customDNS": dns]) { $1 })
      refusedDefaults.removePersistentDomain(forName: suite)
      refusedDefaults.set(true, forKey: "ElarniSessionLimitsMigrated")
      refusedDefaults.set(two, forKey: key)
      try TunnelSettingsStore(defaults: refusedDefaults).hideReset()
      guard TunnelSettingsStore(defaults: refusedDefaults).reset.names == nil,
            TunnelSettingsStore(defaults: refusedDefaults).current == valid,
            refusedDefaults.data(forKey: key + ".unreadable") == two else {
        throw Failure(message: "a notice hidden before any save came back or lost the saved settings")
      }
      // Without a login for the refused choice, hiding writes nothing: the next launch still asks for one.
      let unlocked = valid.planMap.merging(["inboundAuthEnabled": "on", "inboundCredentialRef": NSNull()]) { $1 }
      refusedDefaults.set(try JSONSerialization.data(withJSONObject: unlocked), forKey: key)
      let withoutLogin = TunnelSettingsStore(defaults: refusedDefaults)
      try withoutLogin.hideReset()
      guard withoutLogin.loginUndecided, withoutLogin.reset.names == nil,
            TunnelSettingsStore(defaults: refusedDefaults).loginUndecided else {
        throw Failure(message: "hiding the notice saved a login that was never made as turned off")
      }
      // A setting that is set again is no longer named; the other one still is.
      refusedDefaults.set(two, forKey: key)
      for (change, left) in [(["tcpMaxConnections": 512], ["customDNS"]), (["profileDNSMode": "default"], nil)] as [([String: Any], [String]?)] {
        let store = TunnelSettingsStore(defaults: refusedDefaults), before = store.current
        try store.save(try AppTunnelSettings(arguments: change, base: before))
        store.userSet(since: before)
        guard store.reset.names == left, TunnelSettingsStore(defaults: refusedDefaults).reset.names == left else {
          throw Failure(message: "after \(change) the settings left out are named \(store.reset.names ?? [])")
        }
      }
      refusedDefaults.set(try JSONSerialization.data(withJSONObject: valid.planMap.merging(["inboundAuthEnabled": "on"]) { $1 }), forKey: key)
      var closed = valid
      closed.allowLAN = false
      guard TunnelSettingsStore(defaults: refusedDefaults).current == closed else {
        throw Failure(message: "a refused login choice left the saved login unused")
      }
      let unsure = valid.planMap.merging(["includeAllNetworks": "strict", "includedRoutes": ["10.0.0.0/8"], "excludedRoutes": []]) { $1 }
      refusedDefaults.set(try JSONSerialization.data(withJSONObject: unsure), forKey: key)
      var allRoutes = valid
      allRoutes.includeAllNetworks = false
      allRoutes.excludedRoutes = []
      guard TunnelSettingsStore(defaults: refusedDefaults).current == allRoutes else {
        throw Failure(message: "a refused Include all networks left a route list that it had overridden")
      }
      refusedDefaults.set(Data("{\"socksPort\"".utf8), forKey: key)
      guard TunnelSettingsStore(defaults: refusedDefaults).current == AppTunnelSettings.resolvedDefaults() else {
        throw Failure(message: "settings cut short did not open as the defaults")
      }
      guard TunnelSettingsStore(defaults: refusedDefaults).reset.names == [] else {
        throw Failure(message: "settings cut short are not said to be reset")
      }
    }
    // The interface gets the names with the settings, and hides them for good.
    do {
      let suite = "elarni-reset-names-\(UUID().uuidString)"
      let resetDefaults = UserDefaults(suiteName: suite)!
      let resetDir = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
      defer { resetDefaults.removePersistentDomain(forName: suite); try? FileManager.default.removeItem(at: resetDir) }
      resetDefaults.set(true, forKey: "ElarniSessionLimitsMigrated")
      let broken: [String: Any] = ["tcpMaxConnections": "many", "preferredIP": 7, "muxEnabled": true,
                                   "perAppMode": "bypass", "perAppProcesses": ["C:\\a.exe"], "xrayTunEnabled": true]
      // As the interface sends them: every setting, with the defaults where nothing is chosen.
      let unchosen: [String: Any] = ["muxEnabled": false, "perAppMode": "off", "perAppProcesses": [String](),
                                     "perAppTargets": [String: String](), "tlsFingerprint": "server"]
      resetDefaults.set(try JSONSerialization.data(withJSONObject: AppTunnelSettings.defaults.planMap.merging(broken) { $1 }),
                        forKey: "ElarniTunnelSettingsV1")
      let (resetStore, _, _) = try await twoSubscriptions(resetDir)
      let resetManager = SwitchManager(plan: Data("{}".utf8))
      resetManager.fixtureSession.fixtureStatus = .disconnected
      try TunnelCommandCoordinator(defaults: resetDefaults).persist(.disconnected)
      let (resetMessenger, resetController) = channel(resetDefaults, resetStore, resetManager)
      defer { withExtendedLifetime(resetController) {} }
      let steps: [(String, [String: Any], [String]?)] = [
        ("tunnelSettings", [:], ["perAppMode", "preferredIP", "tcpMaxConnections"]),
        ("updateTunnelSettings", unchosen, ["perAppMode", "preferredIP", "tcpMaxConnections"]),
        ("updateTunnelSettings", ["preferredIP": "ipv6"], ["perAppMode", "tcpMaxConnections"]),
        ("hideResetSettings", [:], nil),
        ("tunnelSettings", [:], nil),
      ]
      for (method, arguments, names) in steps {
        let reply = try await resetMessenger.call(method, arguments: arguments)
        guard reply["resetSettings"] as? [String] == names, reply["tcpMaxConnections"] as? Int == 2_048 else {
          throw Failure(message: "\(method) \(arguments) names \(reply["resetSettings"] ?? "nothing") as reset")
        }
      }
    }
    print("PASS a refused saved setting takes no other setting with it, is named and is kept aside")
    try routePlanContractChecks()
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

    currentCheck = "classifyLinkActionFixture"
    do {
      let fixtureURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("native/elarni-domain/tests/fixtures/link_actions.json")
      let cases = (try JSONSerialization.jsonObject(with: try Data(contentsOf: fixtureURL)) as? [String: Any])?["cases"] as? [[String: Any]] ?? []
      guard cases.count >= 40 else { throw Failure(message: "missing link_actions.json golden cases") }
      var seenActions = Set<String>(), nonCommands = 0
      for item in cases {
        guard let name = item["name"] as? String, item["operation"] as? String == "classifyLinkAction",
              let link = (item["payload"] as? [String: Any])?["link"] as? String,
              let response = item["response"] as? [String: Any], let kind = response["kind"] as? String,
              kind != "action" || response["action"] is String else {
          throw Failure(message: "malformed link_actions.json case \(item)")
        }
        let expected: String? = kind == "action" ? response["action"] as? String : nil
        if let expected { seenActions.insert(expected) } else { nonCommands += 1 }
        guard RoutingDomainDecoder.classifyLinkAction(link) == expected else {
          throw Failure(message: "classifyLinkAction mismatch for \(name)")
        }
      }
      guard seenActions == ["connect", "disconnect", "toggle", "status"], nonCommands >= 15 else {
        throw Failure(message: "incomplete link_actions.json coverage")
      }
      for bad: [String: Any] in [
        [:], ["schemaVersion": 2, "kind": "action", "action": "connect"], ["schemaVersion": true, "kind": "action", "action": "connect"],
        ["schemaVersion": 1.0, "kind": "action", "action": "connect"], ["schemaVersion": "1", "kind": "action", "action": "connect"],
        ["schemaVersion": 1, "kind": "other", "action": NSNull()], ["schemaVersion": 1, "kind": "action", "action": NSNull()],
        ["schemaVersion": 1, "kind": "action", "action": "open"], ["schemaVersion": 1, "kind": "action", "action": "unknown"],
        ["schemaVersion": 1, "kind": "nonCommand", "action": "connect"],
      ] where RoutingDomainDecoder.decodeLinkAction(bad) != nil {
        throw Failure(message: "decodeLinkAction accepted malformed reply \(bad)")
      }
      print("PASS macOS classifyLinkAction matches shared link_actions.json fixture and rejects malformed replies")
    }

    currentCheck = "startStopCancellation"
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
    // Files a saved plan starts from are kept for ordinary and policy plans alike; an unknown plan keeps everything.
    for version in 1...3 {
      let plan = try JSONSerialization.data(withJSONObject: ["schemaVersion": version, "routingRevision": "own", "assetRevision": "geo",
        "failover": ["members": [["routingRevision": "backup"], [:]]]])
      let files = TunnelMethodChannel.routingFiles(ofPlan: plan)
      guard version == 3 ? files == nil : files?.routes == ["own", "backup"] && files?.assets == ["geo"] else {
        throw Failure(message: "routing files of a version \(version) plan: \(String(describing: files))")
      }
    }
    guard !TunnelMethodChannel.automationMutationMethods.contains("checkUpdate") else {
      throw Failure(message: "checkUpdate must not be an automation mutation")
    }
    for badURL in [
      "http://mirror.example/feed.json",
      "https://user:pass@mirror.example/feed.json",
      "https://mirror.example/a b",
      "https://mirror.example/a\"b",
    ] {
      do {
        _ = try await damagedMessenger.call("checkUpdate", arguments: ["url": badURL])
        throw Failure(message: "bad checkUpdate URL \(badURL) was accepted")
      } catch let failure as Failure where failure.message == "checkUpdate: invalid_url" {}
    }
    do {
      _ = try await damagedMessenger.call("checkUpdate", arguments: ["url": "https://mirror.example/feed.json", "held": 7])
      throw Failure(message: "non-string checkUpdate held was accepted")
    } catch let failure as Failure where failure.message == "checkUpdate: invalid_profile" {}
    for blockedURL in [
      "https://127.0.0.1:9/feed.json",
      "https://10.0.0.1/feed.json",
      "https://169.254.169.254/latest/meta-data",
      "https://[::1]:9/feed.json",
    ] {
      do {
        _ = try await damagedMessenger.call("checkUpdate", arguments: ["url": blockedURL, "held": "0.6.0"])
        throw Failure(message: "SSRF checkUpdate feed \(blockedURL) was accepted")
      } catch let failure as Failure where failure.message == "checkUpdate: fetch_failed" {}
    }
    var forwardedURL: String?
    var forwardedHeld: String?
    damagedController.checkUpdateFetcher = { url, held in
      forwardedURL = url.absoluteString
      forwardedHeld = held
      return [
        "version": "0.8.0",
        "url": "https://mirror.example/elarni/0.8.0",
        "newer": true,
        "newerThanHeld": true,
      ]
    }
    let updateReply = try await damagedMessenger.call("checkUpdate", arguments: [
      "url": "https://mirror.example/feed.json",
      "held": "0.7.0",
    ])
    guard forwardedURL == "https://mirror.example/feed.json",
          forwardedHeld == "0.7.0",
          updateReply["version"] as? String == "0.8.0",
          updateReply["newer"] as? Bool == true,
          updateReply["newerThanHeld"] as? Bool == true else {
      throw Failure(message: "checkUpdate did not forward feed response: \(updateReply)")
    }
    print("PASS checkUpdate runs through the core without a catalog, refuses SSRF targets, and returns valid replies")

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
    currentCheck = "selectionChecks"
    try await selectionChecks(defaults: defaults)
    currentCheck = "freshInstallLoginChecks"
    try await freshInstallLoginChecks()
    await record("otherSubscriptionAssetsCheck") { try await otherSubscriptionAssetsCheck(defaults: defaults) }
    await record("connectAfterBackupRestorePreparesAssetsCheck") { try await connectAfterBackupRestorePreparesAssetsCheck(defaults: defaults) }
    await record("crossSubscriptionRecoveryCheck") { try await crossSubscriptionRecoveryCheck(defaults: defaults) }
    await record("coreFailoverCheck") { try await coreFailoverCheck(defaults: defaults) }
    await record("coreFailoverOrderCheck") { try await coreFailoverOrderCheck(defaults: defaults) }
    await record("providerReserveRefreshCheck") { try await providerReserveRefreshCheck(defaults: defaults) }
    await record("providerReserveDefaultsCheck") { try await providerReserveRefreshCheck(defaults: defaults, strict: false) }
    await record("providerReserveDirectSourcesCheck") { try await providerReserveDirectSourcesCheck(defaults: defaults) }
    await record("coreFailoverUnderRulesCheck") { try await coreFailoverUnderRulesCheck(defaults: defaults) }
    await record("perAppTargetCheck") { try await perAppTargetCheck(defaults: defaults) }
    await record("perAppTargetRestoreCheck") { try await perAppTargetRestoreCheck(defaults: defaults) }
    await record("perAppTargetRestoreFallbackCheck") { try await perAppTargetRestoreFallbackCheck(defaults: defaults) }
    await record("perAppTargetRestoreHiddenCheck") { try await perAppTargetRestoreHiddenCheck(defaults: defaults) }
    await record("connectedBackupRestoreCheck") { try await connectedBackupRestoreCheck(defaults: defaults) }
    await record("catalogBackupContractCheck") { try await catalogBackupContractCheck(defaults: defaults) }
    await record("serverUseCheck") { try await serverUseCheck(defaults: defaults) }
    await record("perAppTargetRefreshCheck") { try await perAppTargetRefreshCheck(defaults: defaults) }
    await record("missingTargetSettingsCheck") { try await missingTargetSettingsCheck(defaults: defaults) }
    await record("replacedTargetSettingsCheck") { try await replacedTargetSettingsCheck(defaults: defaults) }
    await record("reassertingSettingsCheck") { try await reassertingSettingsCheck(defaults: defaults) }
    await record("lateDisconnectCheck") { try await lateDisconnectCheck(defaults: defaults) }
    await record("settlingSettingsCheck") { try await settlingSettingsCheck(defaults: defaults) }
    await record("settlingOnDemandCheck") { try await settlingOnDemandCheck(defaults: defaults) }
    await record("protectionLevelSettingsCheck") { try await protectionLevelSettingsCheck(defaults: defaults) }
    await record("protectionLevelPolicyOnlyCheck") { try await protectionLevelPolicyOnlyCheck(defaults: defaults) }
    await record("protectionLevelStandardGuardsCheck") { try await protectionLevelStandardGuardsCheck(defaults: defaults) }
    await record("protectionLevelAutomaticReconnectCheck") { try await protectionLevelAutomaticReconnectCheck(defaults: defaults) }
    await record("protectionLevelRecoveryMatrixCheck") { try await protectionLevelRecoveryMatrixCheck(defaults: defaults) }
    await record("protectionAndWifiContractCheck") { try await protectionAndWifiContractCheck(defaults: defaults) }
    await record("perAppTargetStoreErrorCheck") { try await perAppTargetStoreErrorCheck(defaults: defaults) }
    await record("perAppTargetSelectionRefreshCheck") { try await perAppTargetSelectionRefreshCheck(defaults: defaults) }
    await record("probePolicyRefreshHandoverCheck") { try await probePolicyRefreshHandoverCheck(defaults: defaults) }
    await record("perAppTargetRulesCheck") { try await perAppTargetRulesCheck(defaults: defaults) }
    await record("perAppTargetChainedCheck") { try await perAppTargetChainedCheck(defaults: defaults) }
    await record("perAppTargetChainedRefreshCheck") { try await perAppTargetChainedRefreshCheck(defaults: defaults) }
    await record("perAppDisconnectedRefreshNoticeCheck") { try await perAppDisconnectedRefreshNoticeCheck(defaults: defaults) }
    await record("perAppDeleteCleanupCheck") { try await perAppDeleteCleanupCheck(defaults: defaults) }
    await record("perAppTargetChainedFallbackFailureCheck") { try await perAppTargetChainedFallbackFailureCheck(defaults: defaults) }
    await record("retiredSecretDeletionCheck") { try await retiredSecretDeletionCheck(defaults: defaults) }
    await record("failedDeletionCheck") { try await failedDeletionCheck(defaults: defaults) }
    await record("malformedDeleteRevisionCheck") { try await malformedDeleteRevisionCheck(defaults: defaults) }
    await record("policyRevisionHistoryCheck") { try policyRevisionHistoryCheck() }
    await record("policyDiagnosticsCheck") { try policyDiagnosticsCheck() }
    await record("livePolicyControlAndConnectionsCheck") { try await livePolicyControlAndConnectionsCheck(defaults: defaults) }
    await record("livePolicyRecoveryAdoptionAndDirectSourcesCheck") { try await livePolicyRecoveryAdoptionAndDirectSourcesCheck(defaults: defaults) }
    await record("protectedPolicyRepairPublicationCheck") { try await protectedPolicyRepairPublicationCheck(defaults: defaults) }
    await record("lostXrayTunSwitchReplyCheck") { try await lostXrayTunSwitchReplyCheck(defaults: defaults) }
    await record("headlessPolicyChannelParityCheck") { try await headlessPolicyChannelParityCheck(defaults: defaults) }
    await record("coreLogCheck") { try await coreLogCheck(defaults: defaults) }
    await record("nodeConfigCheck") { try await nodeConfigCheck(defaults: defaults) }
    await record("trojanMuxCheck") { try await trojanMuxCheck(defaults: defaults) }
    await record("mixedFeedCheck") { try await mixedFeedCheck(defaults: defaults) }
    await record("shareLinksCheck") { try await shareLinksCheck(defaults: defaults) }
    await record("versionsFolderCheck") { try await versionsFolderCheck() }
    await record("unresponsivePrepareStopDisconnectAndRepairCheck") { try await unresponsivePrepareStopDisconnectAndRepairCheck(defaults: defaults) }
    await record("duplicateManagersRepairAndInvalidCacheCheck") { try await duplicateManagersRepairAndInvalidCacheCheck(defaults: defaults) }
    await record("icmpKillSwitchGuardAndSettingsRestartCheck") { try await icmpKillSwitchGuardAndSettingsRestartCheck(defaults: defaults) }
    await record("xdnsStrictRefusalCheck") { try await xdnsStrictRefusalCheck(defaults: defaults) }
    await record("oversizedPlanCapCheck") { try await oversizedPlanCapCheck(defaults: defaults) }
    await record("routingExplainCheck") { try await routingExplainCheck(defaults: defaults) }
    await record("directSourcesCheck") { try await directSourcesCheck(defaults: defaults) }
    await record("importQuestionCheck") { try await importQuestionCheck(defaults: defaults) }
    await record("directSourcesFreshInstallCheck") { try await directSourcesFreshInstallCheck() }
    await record("idlePerformanceAndCachingCheck") { try await idlePerformanceAndCachingCheck(defaults: defaults) }
    await record("storageResetCheck") { try await storageResetCheck(defaults: defaults) }
    await record("loginStartCheck") { try await loginStartCheck() }
    await record("darwinNetworkProbeCheck") { try await darwinNetworkProbeCheck() }
    await record("probeScheduleContractCheck") { try await probeScheduleContractCheck(defaults: defaults) }
    await record("routingDeepLinkInboxCheck") { try routingDeepLinkInboxCheck() }
    await record("diagnosticLogSyntheticParityCheck") { try diagnosticLogSyntheticParityCheck() }
    await record("updateAndURLChecksFixtureCheck") { try await updateAndURLChecksFixtureCheck(defaults: defaults) }
    await record("desktopTrayAndExpiryContractCheck") { try await desktopTrayAndExpiryContractCheck() }
    await record("perAppRoutingFixtureCheck") { try await perAppRoutingFixtureCheck() }
    await record("catalogMutationContractCheck") { try await catalogMutationContractCheck() }
    await record("otherSubscriptionRefreshCheck") { try await otherSubscriptionRefreshCheck() }

    currentCheck = "icmpProbeChecks"

    // Call the actual socket probe without measureICMP, which requires an OS
    // VPN manager. Loopback exposes address-family selection without a tunnel.
    for (host, preference) in [("::1", "automatic"), ("::1", "ipv6"),
                               ("127.0.0.1", "automatic"), ("127.0.0.1", "ipv4")] {
      let delay = try await TunnelMethodChannel.checkICMPProbe(host: host, timeout: 1, preferredIP: preference)
      guard delay >= 1 && delay < 2000 else { throw Failure(message: "loopback ICMP timing") }
    }
    do {
      _ = try await TunnelMethodChannel.checkICMPProbe(host: "::1", timeout: 1, preferredIP: "ipv4")
      throw Failure(message: "IPv4 preference accepted IPv6")
    } catch RunnerTunnelError.pingFailure {}
    guard try await TunnelMethodChannel.checkICMPFallback() >= 1 else {
      throw Failure(message: "ICMP did not try the next address after socket failure")
    }
    print("PASS production ICMP probe supports Automatic IPv4/IPv6, address fallback and explicit family")
    guard keychainCalls == 0 else { throw Failure(message: "fixture unexpectedly needed credentials") }
    guard selectionFailures.isEmpty else { throw Failure(message: selectionFailures.joined(separator: "; ")) }
    print("51 native control checks passed; no VPN preferences or credentials used; ICMP uses loopback only")
  }

  private final class StallingProbeFramer: NWProtocolFramerImplementation {
    static let definition = NWProtocolFramer.Definition(implementation: StallingProbeFramer.self)
    static var label: String { "ElarniStallingProbeFramer" }
    required init(framer: NWProtocolFramer.Instance) {}
    func start(framer: NWProtocolFramer.Instance) -> NWProtocolFramer.StartResult { .willMarkReady }
    func handleInput(framer: NWProtocolFramer.Instance) -> Int { 0 }
    func handleOutput(framer: NWProtocolFramer.Instance, message: NWProtocolFramer.Message, messageLength: Int, isComplete: Bool) {}
    func wakeup(framer: NWProtocolFramer.Instance) {}
    func stop(framer: NWProtocolFramer.Instance) -> Bool { true }
    func cleanup(framer: NWProtocolFramer.Instance) {}
  }

  static func darwinNetworkProbeCheck() async throws {
    let port = try DarwinNetworkProbe.freePort()
    guard (1...65_535).contains(port) else { throw Failure(message: "freePort out of range: \(port)") }
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    guard listener >= 0 else { throw Failure(message: "socket creation failed") }
    defer { Darwin.close(listener) }
    var one: Int32 = 1; _ = setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); addr.sin_family = sa_family_t(AF_INET)
    addr.sin_addr.s_addr = inet_addr("127.0.0.1"); addr.sin_port = UInt16(port).bigEndian
    let bound = withUnsafePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 }
    }
    guard bound, listen(listener, 8) == 0 else { throw Failure(message: "freePort \(port) was not bindable") }

    guard DarwinNetworkProbe.checksum([0x00, 0x01, 0xf2, 0x03, 0xf4]) == 0x19fa,
          DarwinNetworkProbe.checksum([]) == 0xffff else { throw Failure(message: "ICMP checksum mismatch") }
    for payload in [[UInt8]([1, 2, 3, 4]), [UInt8]([1, 2, 3, 4, 5])] {
      var pkt: [UInt8] = [8, 0, 0, 0, 0x12, 0x34, 0, 7] + payload
      let sum = DarwinNetworkProbe.checksum(pkt); pkt[2] = UInt8(sum >> 8); pkt[3] = UInt8(sum & 0xff)
      guard DarwinNetworkProbe.checksum(pkt) == 0 else { throw Failure(message: "RFC 1071 verify failed") }
    }

    func ipv4Reply(ihl: UInt8 = 5, version: UInt8 = 4, proto: UInt8 = UInt8(IPPROTO_ICMP), type: UInt8 = 0, code: UInt8 = 0,
                   id: UInt16 = 0x1234, seq: UInt16 = 7, payload: [UInt8] = [1, 2, 3], badSum: Bool = false, trailing: [UInt8] = []) -> [UInt8] {
      var ip = [UInt8](repeating: 0, count: Int(ihl) * 4); ip[0] = (version << 4) | (ihl & 0x0f); ip[9] = proto
      var icmp: [UInt8] = [type, code, 0, 0, UInt8(id >> 8), UInt8(id & 0xff), UInt8(seq >> 8), UInt8(seq & 0xff)] + payload + trailing
      let sum = DarwinNetworkProbe.checksum(icmp); icmp[2] = UInt8(sum >> 8); icmp[3] = UInt8(sum & 0xff)
      if badSum { icmp[2] ^= 0xff }
      return ip + icmp
    }
    let nonce: [UInt8] = [1, 2, 3]
    guard DarwinNetworkProbe.matches(ipv4Reply(), family: AF_INET, identifier: 0x1234, sequence: 7, payload: nonce),
          DarwinNetworkProbe.matches(ipv4Reply(ihl: 6), family: AF_INET, identifier: 0x1234, sequence: 7, payload: nonce),
          DarwinNetworkProbe.matches([129, 0, 0, 0, 0x12, 0x34, 0, 7] + nonce, family: AF_INET6, identifier: 0x1234, sequence: 7, payload: nonce) else {
      throw Failure(message: "valid IPv4/IPv6 echo reply was rejected")
    }
    let badIPv4: [[UInt8]] = [
      ipv4Reply(type: 8), ipv4Reply(code: 1), ipv4Reply(id: 0x1235), ipv4Reply(seq: 8), ipv4Reply(payload: [1, 2, 4]),
      ipv4Reply(badSum: true), ipv4Reply(trailing: [0]), ipv4Reply(version: 6), ipv4Reply(proto: UInt8(IPPROTO_UDP)),
      [0x45, 0], Array(ipv4Reply().dropLast()), [0x44] + [UInt8](repeating: 0, count: 31), [0x4f] + [UInt8](repeating: 0, count: 24),
    ]
    for (i, p) in badIPv4.enumerated() where DarwinNetworkProbe.matches(p, family: AF_INET, identifier: 0x1234, sequence: 7, payload: nonce) {
      throw Failure(message: "invalid IPv4 reply #\(i) was accepted")
    }
    let badIPv6: [[UInt8]] = [
      [128, 0, 0, 0, 0x12, 0x34, 0, 7, 1, 2, 3], [129, 1, 0, 0, 0x12, 0x34, 0, 7, 1, 2, 3],
      [129, 0, 0, 0, 0x12, 0x35, 0, 7, 1, 2, 3], [129, 0, 0, 0, 0x12, 0x34, 0, 8, 1, 2, 3],
      [129, 0, 0, 0, 0x12, 0x34, 0, 7, 1, 2, 4], [129, 0, 0, 0, 0x12, 0x34, 0, 7, 1, 2, 3, 0], [129, 0, 0, 0, 0x12, 0x34, 0, 7, 1, 2],
    ]
    for (i, p) in badIPv6.enumerated() where DarwinNetworkProbe.matches(p, family: AF_INET6, identifier: 0x1234, sequence: 7, payload: nonce) {
      throw Failure(message: "invalid IPv6 reply #\(i) was accepted")
    }
    guard !DarwinNetworkProbe.matches(ipv4Reply(), family: AF_UNSPEC, identifier: 0x1234, sequence: 7, payload: nonce) else {
      throw Failure(message: "unknown family was accepted")
    }

    let tcpMs = try await DarwinNetworkProbe.tcp(host: "127.0.0.1", port: UInt16(port), timeout: 2, preference: "ipv4", prohibitedInterfaceTypes: [.other])
    // The iPhone app's arguments: no prohibited interface and no floor.
    let tcpDefault = try await DarwinNetworkProbe.tcp(host: "127.0.0.1", port: UInt16(port), timeout: 2, preference: "ipv4")
    let tcpFloored = try await DarwinNetworkProbe.tcp(host: "127.0.0.1", port: UInt16(port), timeout: 2, preference: "ipv4", prohibitedInterfaceTypes: [], minimumMilliseconds: 1)
    guard tcpMs >= 0, tcpMs < 2000, tcpDefault >= 0, tcpFloored >= 1 else { throw Failure(message: "loopback TCP timing: \(tcpMs), \(tcpDefault), \(tcpFloored)") }
    do { _ = try await DarwinNetworkProbe.tcp(host: "127.0.0.1", port: 0, timeout: 1, preference: "ipv4"); throw Failure(message: "port 0 accepted") }
    catch DarwinNetworkProbe.Failure.invalidPort {}
    let closedPort = try DarwinNetworkProbe.freePort()
    for prohibited: [NWInterface.InterfaceType] in [[.other], []] {
      do { _ = try await DarwinNetworkProbe.tcp(host: "127.0.0.1", port: UInt16(closedPort), timeout: 2, preference: "ipv4", prohibitedInterfaceTypes: prohibited); throw Failure(message: "closed port succeeded") }
      catch DarwinNetworkProbe.Failure.unavailable {}
    }
    // The Mac app's latency test beside a VPN: a connection that no route lets out ends at once, and only then does the
    // fallback interface count, so a local server that it cannot reach still answers.
    let noRoute = NWParameters.tcp
    noRoute.prohibitedInterfaceTypes = [.loopback]
    let noRouteStart = ProcessInfo.processInfo.systemUptime
    do { _ = try await DarwinNetworkProbe.runTCP(connection: NWConnection(host: .init("127.0.0.1"), port: NWEndpoint.Port(rawValue: UInt16(port))!,
                                                 using: noRoute), timeout: .seconds(10), endsWithoutRoute: true)
      throw Failure(message: "a connection without a route succeeded") } catch DarwinNetworkProbe.Failure.noRoute {}
    guard ProcessInfo.processInfo.systemUptime - noRouteStart < 5 else { throw Failure(message: "a connection without a route waited") }
    let network = NWPathMonitor()
    let interfaces = await withCheckedContinuation { (reply: CheckedContinuation<[NWInterface], Never>) in
      network.pathUpdateHandler = { network.pathUpdateHandler = nil; reply.resume(returning: $0.availableInterfaces) }
      network.start(queue: DispatchQueue(label: "elarni.checks.network"))
    }
    network.cancel()
    if let outside = interfaces.first(where: { $0.type != .loopback }) {
      _ = try await DarwinNetworkProbe.tcp(host: "127.0.0.1", port: UInt16(port), timeout: 2, preference: "ipv4",
                                           prohibitedInterfaceTypes: [.other], fallbackInterface: outside)
    }
    func stalledConn() -> NWConnection {
      let params = NWParameters.tcp
      params.defaultProtocolStack.applicationProtocols.insert(NWProtocolFramer.Options(definition: StallingProbeFramer.definition), at: 0)
      return NWConnection(host: .init("127.0.0.1"), port: NWEndpoint.Port(rawValue: UInt16(port))!, using: params)
    }
    do { _ = try await DarwinNetworkProbe.runTCP(connection: stalledConn(), timeout: .milliseconds(120)); throw Failure(message: "stalled TCP did not time out") }
    catch DarwinNetworkProbe.Failure.timedOut {}
    let cancelTCP = Task { try await DarwinNetworkProbe.runTCP(connection: stalledConn(), timeout: .seconds(10)) }
    try await Task.sleep(for: .milliseconds(50)); cancelTCP.cancel()
    do { _ = try await cancelTCP.value; throw Failure(message: "cancelled TCP did not throw CancellationError") }
    catch is CancellationError {}
    var icmpPair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &icmpPair) == 0 else { throw Failure(message: "socketpair failed") }
    defer { Darwin.close(icmpPair[0]); Darwin.close(icmpPair[1]) }
    let bogus = ipv4Reply(id: 0x9999)
    _ = bogus.withUnsafeBytes { Darwin.send(icmpPair[1], $0.baseAddress, $0.count, 0) }
    let timeoutStart = ProcessInfo.processInfo.systemUptime
    do {
      _ = try await DarwinNetworkProbe.waitICMP(socket: icmpPair[0], family: AF_INET, identifier: 0x1234, sequence: 7, payload: nonce, timeout: 0.12)
      throw Failure(message: "pending ICMP did not time out")
    } catch DarwinNetworkProbe.Failure.timedOut {
      guard ProcessInfo.processInfo.systemUptime - timeoutStart < 1.5 else { throw Failure(message: "ICMP timeout took too long") }
    }
    let (waitingStream, waitingContinuation) = AsyncStream<Void>.makeStream()
    let cancelStart = ProcessInfo.processInfo.systemUptime
    let cancelICMP = Task {
      try await DarwinNetworkProbe.waitICMP(socket: icmpPair[0], family: AF_INET, identifier: 0x1234, sequence: 7, payload: nonce, timeout: 10.0) {
        waitingContinuation.yield()
        waitingContinuation.finish()
      }
    }
    for await _ in waitingStream { break }
    cancelICMP.cancel()
    do { _ = try await cancelICMP.value; throw Failure(message: "cancelled ICMP did not throw CancellationError") }
    catch is CancellationError {
      guard ProcessInfo.processInfo.systemUptime - cancelStart < 1.5 else { throw Failure(message: "ICMP cancellation was not prompt") }
    }
    print("PASS DarwinNetworkProbe freePort, checksum, echo matching, TCP/ICMP timeout/refusal/cancellation")
  }

  static func probeScheduleContractCheck(defaults: UserDefaults) async throws {
    var cursor = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    var fixtureURL: URL?
    for _ in 0..<8 {
      let candidate = cursor.appendingPathComponent("native/elarni-domain/tests/fixtures/probe_schedule.json")
      if FileManager.default.fileExists(atPath: candidate.path) { fixtureURL = candidate; break }
      cursor.deleteLastPathComponent()
    }
    guard let fixtureURL else { throw Failure(message: "probe_schedule.json fixture not found") }
    let root = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as? [String: Any] ?? [:]
    guard root["schemaVersion"] as? Int == 1 else { throw Failure(message: "unexpected probe_schedule.json schemaVersion") }
    var spacingChecked = 0, lanesChecked = 0, budgetChecked = 0, deadlineChecked = 0
    var deadlineEntries: [[String: Any]] = []
    for testCase in root["scheduleCases"] as? [[String: Any]] ?? [] {
      let name = testCase["name"] as? String ?? "unnamed"
      switch testCase["kind"] as? String {
      case "spacing":
        spacingChecked += 1; let starts = ProbeStartSpacing()
        for (idx, step) in (testCase["steps"] as? [[String: Any]] ?? []).enumerated() {
          let now = Double((step["nowMs"] as? NSNumber)?.intValue ?? 0) / 1000.0
          let keys = Set(step["keys"] as? [String] ?? [])
          if step["op"] as? String == "check" {
            let expected = (step["expectDelayMs"] as? NSNumber)?.intValue ?? -1
            let earliest = starts.earliestStart(keys)
            let actual = earliest.isFinite ? max(0, Int(((earliest - now) * 1000.0).rounded())) : 0
            guard actual == expected else { throw Failure(message: "\(name) step \(idx): delay=\(actual), want \(expected)") }
          } else { starts.started(keys, at: now) }
        }
      case "lanes":
        lanesChecked += 1; let starts = ProbeStartSpacing()
        let items = (testCase["items"] as? [[String: Any]] ?? []).map { (id: $0["id"] as? String ?? "", keys: Set($0["keys"] as? [String] ?? [])) }
        var lanes = ProbeLanes(items, starts: starts) { $0.keys }
        for (idx, step) in (testCase["steps"] as? [[String: Any]] ?? []).enumerated() {
          let now = Double((step["nowMs"] as? NSNumber)?.intValue ?? 0) / 1000.0
          switch step["op"] as? String {
          case "externalStart": starts.started(Set(step["keys"] as? [String] ?? []), at: now)
          case "next":
            let want = step["expectId"] as? String; let got = lanes.next(at: now)?.item.id
            guard got == want else { throw Failure(message: "\(name) step \(idx): next=\(got ?? "nil"), want \(want ?? "nil")") }
          case "nextDelay":
            let want = (step["expectDelayMs"] as? NSNumber)?.intValue
            let got = lanes.nextStart().map { $0.isFinite ? max(0, Int((($0 - now) * 1000.0).rounded())) : 0 }
            guard got == want else { throw Failure(message: "\(name) step \(idx): nextDelay=\(String(describing: got)), want \(String(describing: want))") }
          case "finish": lanes.finish(Set(step["keys"] as? [String] ?? []))
          default: throw Failure(message: "unexpected lanes op in \(name)")
          }
        }
      case "budget":
        for entry in testCase["cases"] as? [[String: Any]] ?? [] {
          budgetChecked += 1
          let t = (entry["timeout"] as? NSNumber)?.intValue ?? 0, s = (entry["samples"] as? NSNumber)?.intValue ?? 0
          let want = Double((entry["expectSeconds"] as? NSNumber)?.intValue ?? 0)
          guard AutomationPolicy.probeSeconds(timeout: t, samples: s) == want else { throw Failure(message: "probeSeconds(\(t),\(s))") }
        }
      case "deadline":
        for entry in testCase["cases"] as? [[String: Any]] ?? [] {
          deadlineChecked += 1
          deadlineEntries.append(entry)
          let now = (entry["nowSec"] as? NSNumber)?.doubleValue ?? 0, dl = (entry["deadlineSec"] as? NSNumber)?.doubleValue
          let t = (entry["timeout"] as? NSNumber)?.intValue ?? 0, s = (entry["samples"] as? NSNumber)?.intValue ?? 0
          // Shared AutomationPolicy helper (used directly by iOS) applies strict admission (`<`).
          guard AutomationPolicy.probeFits(now: now, deadline: dl, timeout: t, samples: s) == (entry["fitsStrict"] as? Bool ?? false) else {
            throw Failure(message: "probeFits strict mismatch for \(entry)")
          }
        }
      default: break
      }
    }
    guard spacingChecked > 0, lanesChecked > 0, budgetChecked > 0, deadlineChecked > 0 else { throw Failure(message: "incomplete scheduleCases") }

    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer { defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1") }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-probe-limits-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let store = try makeFixtureStore(in: dir)
    let subID = try await store.registerProfiles("socks://127.0.0.1:1080#Node%20One\nsocks://127.0.0.1:1081#Node%20Two")
    _ = try await store.refresh(id: subID)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]]) ?? []
    guard nodes.count >= 2, let firstID = nodes[0]["id"] as? String, let secondID = nodes[1]["id"] as? String else {
      throw Failure(message: "missing fixture nodes")
    }
    try store.commitSelection(nodeID: firstID)
    defaults.set(try JSONSerialization.data(withJSONObject: ["includeAllNetworks": true]), forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .connected; manager.isOnDemandEnabled = true; manager.onDemandRules = [NEOnDemandRuleConnect()]
    (manager.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    let (messenger, controller) = channel(defaults, store, manager)
    controller.automationSleep = { _ in }
    defer { withExtendedLifetime(controller) {} }
    // Replay macOS inclusive deadline admission (`<=`) through production `spaceProbe` with a fake clock.
    var macDeadlineChecked = 0
    for (idx, entry) in deadlineEntries.enumerated() {
      macDeadlineChecked += 1
      let clock = (entry["nowSec"] as? NSNumber)?.doubleValue ?? 0
      let dl = (entry["deadlineSec"] as? NSNumber)?.doubleValue
      let t = (entry["timeout"] as? NSNumber)?.intValue ?? 0
      let s = (entry["samples"] as? NSNumber)?.intValue ?? 0
      let wantFits = entry["fitsInclusive"] as? Bool ?? false
      let budget = AutomationPolicy.probeSeconds(timeout: t, samples: s)
      controller.automationNow = { clock }
      var admitted = false
      do {
        try await controller.spaceProbe(firstID, keys: ["deadline-contract-\(idx)"], deadline: dl, budget: budget)
        admitted = true
      } catch AutomationFailure.deadline {
        admitted = false
      }
      guard admitted == wantFits else {
        throw Failure(message: "macOS spaceProbe inclusive deadline mismatch for \(entry): admitted=\(admitted), want \(wantFits)")
      }
    }
    guard macDeadlineChecked == deadlineChecked else { throw Failure(message: "incomplete macOS spaceProbe deadline replay") }
    let requestCases = (root["requestLimitCases"] as? [[String: Any]] ?? []).filter { $0["caller"] as? String == "macos" }
    guard !requestCases.isEmpty else { throw Failure(message: "no macos requestLimitCases") }
    for testCase in requestCases {
      let name = testCase["name"] as? String ?? "unnamed", accepted = testCase["accepted"] as? Bool ?? false
      var args: [String: Any] = ["nodeId": secondID]
      for (k, v) in testCase["request"] as? [String: Any] ?? [:] {
        if k == "expectedBodyRepeat", let n = (v as? NSNumber)?.intValue { args["expectedBody"] = String(repeating: "a", count: n) }
        else { args[k] = v }
      }
      do {
        _ = try await messenger.call("pingNode", arguments: args)
        throw Failure(message: "\(name): unexpectedly succeeded")
      } catch let failure as Failure {
        let want = accepted ? "pingNode: disconnect_to_test" : "pingNode: \(testCase["error"] as? String ?? "operation_failed")"
        guard failure.message == want else { throw Failure(message: "\(name): got '\(failure.message)', want '\(want)'") }
      }
    }
    print("PASS probe_schedule.json contract (\(spacingChecked) spacing, \(lanesChecked) lanes, \(budgetChecked) budget, \(deadlineChecked) deadline, \(requestCases.count) macOS limits)")
  }

  /// Replays every golden case of `native/elarni-domain/tests/fixtures/catalog_mutations.json` through live Rust
  /// `catalogMutation`, checks strict `schemaVersion == 1` validation, and verifies cancelled refreshes never
  /// replace a newer catalog or discard the last usable server.
  static func catalogMutationContractCheck() async throws {
    var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    var fixtureURL: URL?
    while dir.path != "/" {
      let candidate = dir.appendingPathComponent("native/elarni-domain/tests/fixtures/catalog_mutations.json")
      if FileManager.default.fileExists(atPath: candidate.path) { fixtureURL = candidate; break }
      dir.deleteLastPathComponent()
    }
    guard let fixtureURL,
          let fixture = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as? [String: Any],
          let cases = fixture["cases"] as? [[String: Any]],
          cases.count >= 40 else {
      throw Failure(message: "could not load catalog_mutations.json golden fixture")
    }
    try SubscriptionStore.validateCatalogMutationSchemaVersion(fixture)
    var seenOps = Set<String>()
    for entry in cases {
      guard let name = entry["name"] as? String,
            let payload = entry["payload"] as? [String: Any],
            let expected = entry["response"] as? [String: Any],
            let op = payload["op"] as? String else {
        throw Failure(message: "malformed fixture case in catalog_mutations.json")
      }
      seenOps.insert(op)
      let actual = try SubscriptionStore.catalogMutation(payload)
      let actualBytes = try JSONSerialization.data(withJSONObject: actual, options: [.sortedKeys])
      let expectedBytes = try JSONSerialization.data(withJSONObject: expected, options: [.sortedKeys])
      guard actualBytes == expectedBytes else {
        throw Failure(message: "catalogMutation golden mismatch for \(name): got \(String(decoding: actualBytes, as: UTF8.self)) expected \(String(decoding: expectedBytes, as: UTF8.self))")
      }
    }
    guard seenOps == Set(["refreshPlan", "deleteNodes", "showNode", "reconcileCatalog"]) else {
      throw Failure(message: "golden fixture missing ops: \(seenOps)")
    }

    // Strict schemaVersion == 1 rejection (missing, null, wrong ints, strings, booleans, floats).
    let invalidVersions: [Any?] = [nil, NSNull(), 0, 2, "1", true, false, 1.0, 1.5]
    for bad in invalidVersions {
      var reply: [String: Any] = ["action": "discardCancelled", "apply": false]
      if let bad { reply["schemaVersion"] = bad }
      var rejected = false
      do { try SubscriptionStore.validateCatalogMutationSchemaVersion(reply) }
      catch SubscriptionError.invalidFeed { rejected = true }
      guard rejected else {
        throw Failure(message: "validateCatalogMutationSchemaVersion accepted invalid version: \(String(describing: bad))")
      }
    }

    // Cancelled refresh protection: a cancelled in-flight refresh never overwrites a newer catalog
    // or discards the last usable server, and leaves status ready.
    let workDir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-catalog-mutation-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: workDir) }
    let store = try makeFixtureStore(in: workDir)
    let subID = try await store.registerProfiles("socks://127.0.0.1:1080#Last%20Usable")
    _ = try await store.refresh(id: subID, explicitImport: true)
    guard let usableID = store.selectedNodeID() else {
      throw Failure(message: "explicit local import did not select last usable server")
    }
    // Reject deleting the selected / last node via Rust catalogMutation.
    var refusedSelected = false
    do { _ = try store.deleteNode(id: usableID) } catch SubscriptionError.invalidState { refusedSelected = true }
    var refusedMissing = false
    do { _ = try store.deleteNode(id: "missing-node") } catch SubscriptionError.notFound { refusedMissing = true }
    guard refusedSelected && refusedMissing else {
      throw Failure(message: "deleteNode did not preserve Apple error codes")
    }
    // Mutating the catalog while a refresh candidate awaits publication must discard the stale candidate
    // via Rust `refreshPlan(outcome: "staleRevision")` even without calling `cancelRefreshes()`.
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      _ = try store.renameNode(id: usableID, name: "Newer Name")
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    var staleRejected = false
    do { _ = try await store.refresh(id: subID) } catch is CancellationError { staleRejected = true }
    guard staleRejected else {
      throw Failure(message: "stale refresh without cancelRefreshes() did not throw CancellationError")
    }
    var subs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    var nodes = subs.first?["nodes"] as? [[String: Any]] ?? []
    guard store.selectedNodeID() == usableID,
          subs.first?["status"] as? String == "ready",
          nodes.count == 1,
          nodes.first?["id"] as? String == usableID,
          nodes.first?["name"] as? String == "Newer Name" else {
      throw Failure(message: "stale refresh altered newer catalog or discarded last usable server: \(subs)")
    }
    // Explicit cancellation while in flight also throws CancellationError and preserves the newer catalog.
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      store.cancelRefreshes()
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    var cancelled = false
    do { _ = try await store.refresh(id: subID) } catch is CancellationError { cancelled = true }
    guard cancelled else {
      throw Failure(message: "cancelled refresh did not throw CancellationError")
    }
    subs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    nodes = subs.first?["nodes"] as? [[String: Any]] ?? []
    guard store.selectedNodeID() == usableID,
          subs.first?["status"] as? String == "ready",
          nodes.count == 1,
          nodes.first?["id"] as? String == usableID,
          nodes.first?["name"] as? String == "Newer Name" else {
      throw Failure(message: "cancelled refresh altered newer catalog or discarded last usable server: \(subs)")
    }
    print("PASS catalogMutation golden fixture (\(cases.count) cases), strict schemaVersion == 1, and stale/cancelled refresh protection")
  }

  // Start hidden in the menu bar. No login item is registered and no app defaults are written: the
  // decision is pure and the choice goes to a suite of the check's own.
  static func loginStartCheck() async throws {
    func event(_ id: AEEventID, _ property: OSType?) -> NSAppleEventDescriptor {
      let event = NSAppleEventDescriptor.appleEvent(withEventClass: AEEventClass(kCoreEventClass),
        eventID: id, targetDescriptor: nil, returnID: AEReturnID(kAutoGenerateReturnID),
        transactionID: AETransactionID(kAnyTransactionID))
      if let property {
        event.setParam(NSAppleEventDescriptor(enumCode: property), forKeyword: AEKeyword(keyAEPropData))
      }
      return event
    }
    let events: [(name: String, event: NSAppleEventDescriptor?, loginItem: Bool)] = [
      ("no event", nil, false),
      ("open documents with the login-item property", event(kAEOpenDocuments, keyAELaunchedAsLogInItem), false),
      ("open application", event(kAEOpenApplication, nil), false),
      ("open application as a service item", event(kAEOpenApplication, keyAELaunchedAsServiceItem), false),
      ("open application as the login item", event(kAEOpenApplication, keyAELaunchedAsLogInItem), true),
    ]
    let statuses: [SMAppService.Status] = [.notRegistered, .enabled, .requiresApproval, .notFound]
    for chosen in [false, true] {
      for status in statuses {
        for menuBarItem in [false, true] {
          let waits = LoginStart.waits(chosen: chosen, loginItem: status, menuBarItem: menuBarItem)
          guard waits == (chosen && status == .enabled && menuBarItem) else {
            throw Failure(message: "start waits=\(waits) with choice \(chosen), login item \(status.rawValue), menu bar item \(menuBarItem)")
          }
          for launch in events {
            // As MainFlutterWindow: a start that did not wait was shown in awakeFromNib.
            let hidden = waits && LoginStart.launchedAsLoginItem(launch.event)
            guard hidden == (chosen && status == .enabled && menuBarItem && launch.loginItem) else {
              throw Failure(message: "hidden=\(hidden) for \(launch.name), choice \(chosen), login item \(status.rawValue), menu bar item \(menuBarItem)")
            }
          }
        }
      }
    }
    print("PASS only the login item's start, with the choice on and the item enabled, keeps the window hidden")

    // A window that stays hidden never starts the engine by appearing: the hidden start runs it
    // first, then reports the window hidden, and shows the window when the engine did not start.
    for (loginItem, runs, expected) in [(true, true, ["run", "hidden"]), (true, false, ["run", "show"]),
                                        (false, true, ["show"]), (false, false, ["show"])] {
      var steps: [String] = []
      LoginStart.finish(loginItem: loginItem, run: { steps.append("run"); return runs },
        hidden: { steps.append("hidden") }, show: { steps.append("show") })
      guard steps == expected else {
        throw Failure(message: "a waiting start (login item \(loginItem), engine started \(runs)) did \(steps)")
      }
    }
    print("PASS the hidden start runs the engine before reporting the window hidden, and shows the window when it does not start")

    let suite = "com.elarni.control-checks.login-start.\(UUID())"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    struct Refused: Error {}
    func expect(_ value: Bool, _ step: String) throws {
      guard defaults.object(forKey: LoginStart.hiddenKey) as? Bool == value else {
        throw Failure(message: "stored choice is not \(value) after \(step)")
      }
      let reported = statuses.filter { LoginStart.reported(in: defaults, loginItem: $0) }
      guard reported == (value ? [.enabled, .requiresApproval] : []) else {
        throw Failure(message: "launchHidden reported for \(reported.map(\.rawValue)) after \(step)")
      }
    }
    func refused(enabled: Bool, hidden: Bool?) async throws {
      do {
        try await LoginStart.apply(enabled: enabled, hidden: hidden, in: defaults) { throw Refused() }
        throw Failure(message: "a refused change did not fail")
      } catch is Refused {}
    }
    var registrations = 0
    await LoginStart.apply(enabled: true, hidden: true, in: defaults) { registrations += 1 }
    try expect(true, "a registration with hidden")
    await LoginStart.apply(enabled: true, hidden: nil, in: defaults) { registrations += 1 }
    try expect(true, "a registration without hidden")
    try await refused(enabled: true, hidden: false)
    try expect(true, "a refused registration")
    await LoginStart.apply(enabled: true, hidden: false, in: defaults) { registrations += 1 }
    try expect(false, "a registration without the hidden start")
    await LoginStart.apply(enabled: true, hidden: true, in: defaults) { registrations += 1 }
    try await refused(enabled: false, hidden: nil)
    try expect(true, "a refused removal")
    await LoginStart.apply(enabled: false, hidden: true, in: defaults) { registrations += 1 }
    try expect(false, "a removal")
    await LoginStart.apply(enabled: true, hidden: nil, in: defaults) { registrations += 1 }
    try expect(false, "a registration without hidden after a removal")
    guard registrations == 6 else { throw Failure(message: "\(registrations) of 6 registrations ran") }
    print("PASS the hidden start is stored only after macOS took the change, and cleared with the login item")
  }

  static func routingDeepLinkInboxCheck() throws {
    _ = RoutingDeepLinkInbox.takeAll()
    defer { _ = RoutingDeepLinkInbox.takeAll() }
    var notifications = 0
    let observer = NotificationCenter.default.addObserver(
      forName: RoutingDeepLinkInbox.notification, object: nil, queue: nil
    ) { _ in notifications += 1 }
    defer { NotificationCenter.default.removeObserver(observer) }

    let maxBytes = 4 * 1024 * 1024, prefix = "vless://a#", bodyBytes = maxBytes - prefix.utf8.count
    let atLimit = prefix + String(repeating: "中", count: bodyBytes / 3) + String(repeating: "a", count: bodyBytes % 3)
    let overLimit = atLimit + "a"
    guard atLimit.utf8.count == maxBytes, atLimit.utf16.count < maxBytes,
          overLimit.utf8.count == maxBytes + 1, overLimit.utf16.count < maxBytes else {
      throw Failure(message: "unexpected UTF-8 fixture sizes")
    }
    RoutingDeepLinkInbox.push(overLimit)
    guard notifications == 0, RoutingDeepLinkInbox.takeAll().isEmpty else {
      throw Failure(message: "RoutingDeepLinkInbox accepted link exceeding 4 MiB UTF-8")
    }
    RoutingDeepLinkInbox.push(atLimit)
    guard notifications == 1, RoutingDeepLinkInbox.takeAll() == [atLimit], RoutingDeepLinkInbox.takeAll().isEmpty else {
      throw Failure(message: "RoutingDeepLinkInbox rejected 4 MiB UTF-8 link or did not drain")
    }
    notifications = 0
    let expected = (0..<16).map { "vless://127.0.0.1:443#\($0)" }
    for index in 0..<18 { RoutingDeepLinkInbox.push("vless://127.0.0.1:443#\(index)") }
    guard notifications == 16, RoutingDeepLinkInbox.takeAll() == expected else {
      throw Failure(message: "RoutingDeepLinkInbox did not enforce 16-link queue cap (notifications=\(notifications))")
    }
    RoutingDeepLinkInbox.push("elarni://connect")
    guard notifications == 17, RoutingDeepLinkInbox.takeAll() == ["elarni://connect"] else {
      throw Failure(message: "RoutingDeepLinkInbox did not accept links after draining")
    }
    print("PASS RoutingDeepLinkInbox enforces 4 MiB UTF-8 byte and 16-link queue bounds")
  }

  // Replays the shared perAppRouting golden fixture against live libelarni_domain.a and verifies
  // AppTunnelSettings validation, schemaVersion == 1 checks, target deletion and remapping.
  static func perAppRoutingFixtureCheck() async throws {
    let fixtureURL = URL(fileURLWithPath: "native/elarni-domain/tests/fixtures/per_app_routing.json")
    let fixtureData = try Data(contentsOf: fixtureURL)
    guard let root = try JSONSerialization.jsonObject(with: fixtureData) as? [String: Any],
          let cases = root["cases"] as? [[String: Any]], !cases.isEmpty else {
      throw Failure(message: "per_app_routing.json missing cases")
    }
    func canonical(_ value: [String: Any]) throws -> String {
      let data = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
      return String(decoding: data, as: UTF8.self)
    }
    var seenOps = Set<String>()
    for entry in cases {
      guard let name = entry["name"] as? String,
            let operation = entry["operation"] as? String,
            let payload = entry["payload"] as? [String: Any],
            let expected = entry["response"] as? [String: Any],
            let op = payload["op"] as? String else {
        throw Failure(message: "malformed per_app_routing.json case")
      }
      seenOps.insert(op)
      let actual = try RoutingDomainDecoder.request(operation, payload: payload)
      try AppTunnelSettings.validatePerAppSchemaVersion(actual)
      guard try canonical(actual) == canonical(expected) else {
        throw Failure(message: "perAppRouting fixture mismatch for \(name): expected \(try canonical(expected)), got \(try canonical(actual))")
      }
    }
    let expectedOps: Set<String> = ["validateProxy", "validateSettings", "encodeProfile", "decodeProfile", "deleteTargets", "remapTargets"]
    guard seenOps == expectedOps else {
      throw Failure(message: "perAppRouting fixture ops mismatch: \(seenOps)")
    }

    // Strict schemaVersion == 1 validation rejects missing, wrong, float, string and boolean values.
    try AppTunnelSettings.validatePerAppSchemaVersion(["schemaVersion": 1])
    let badReplies: [[String: Any]] = [
      [:],
      ["schemaVersion": 0],
      ["schemaVersion": 2],
      ["schemaVersion": "1"],
      ["schemaVersion": true],
      ["schemaVersion": 1.5],
    ]
    for bad in badReplies {
      do {
        try AppTunnelSettings.validatePerAppSchemaVersion(bad)
        throw Failure(message: "validatePerAppSchemaVersion accepted \(bad)")
      } catch RunnerTunnelError.invalidSettings {}
    }

    // AppTunnelSettings.validate delegates to Rust perAppRouting for macOS platform rules and ownPort.
    var validSettings = AppTunnelSettings.defaults
    validSettings.xrayTunEnabled = true
    validSettings.perAppMode = "bypass"
    validSettings.perAppProcesses = ["/Applications/Example.app/", "/usr/bin/curl"]
    validSettings.perAppTargets = ["/Applications/Example.app/": "proxy:socks5://127.0.0.1:1080", "/usr/bin/curl": "direct"]
    try validSettings.validate(requireEffectiveRoutes: false)

    for foreignRule in ["flatpak:org.mozilla.firefox", "service:BITS", #"C:\Apps\Browser.exe"#] {
      var badSettings = AppTunnelSettings.defaults
      badSettings.xrayTunEnabled = true
      badSettings.perAppMode = "bypass"
      badSettings.perAppProcesses = [foreignRule]
      do {
        try badSettings.validate(requireEffectiveRoutes: false)
        throw Failure(message: "macOS AppTunnelSettings.validate accepted foreign rule \(foreignRule)")
      } catch RunnerTunnelError.invalidSettings {}
    }

    // Legacy inactive foreign rules saved under perAppMode == "off" migrate cleanly on store load
    // without resetting unrelated settings (custom listener port, failure protection), while new
    // edits using the same rule stay strictly rejected.
    let suiteName = "elarni.check.per-app-migration.\(UUID().uuidString)"
    guard let migrationDefaults = UserDefaults(suiteName: suiteName) else {
      throw Failure(message: "could not create migration UserDefaults suite")
    }
    defer { migrationDefaults.removePersistentDomain(forName: suiteName) }
    var legacyPayload = AppTunnelSettings.defaults.planMap
    legacyPayload["socksPort"] = 10_999
    legacyPayload["protectOnFailure"] = true
    legacyPayload["perAppMode"] = "off"
    legacyPayload["perAppProcesses"] = ["service:BITS", "/Applications/Example.app/"]
    legacyPayload["perAppTargets"] = ["service:BITS": "block", "/Applications/Example.app/": "direct"]
    migrationDefaults.set(try JSONSerialization.data(withJSONObject: legacyPayload), forKey: "ElarniTunnelSettingsV1")
    let migratedStore = TunnelSettingsStore(defaults: migrationDefaults)
    guard migratedStore.current.socksPort == 10_999,
          migratedStore.current.protectOnFailure == true,
          migratedStore.current.perAppMode == "off",
          migratedStore.current.perAppProcesses == ["/Applications/Example.app/"],
          migratedStore.current.perAppTargets == ["/Applications/Example.app/": "direct"] else {
      throw Failure(message: "legacy per-app migration lost unrelated settings: \(migratedStore.current)")
    }
    do {
      _ = try AppTunnelSettings(
        arguments: ["perAppMode": "off", "perAppProcesses": ["service:BITS"], "perAppTargets": [:]],
        base: migratedStore.current
      )
      throw Failure(message: "new edit accepted foreign service:BITS rule")
    } catch RunnerTunnelError.invalidSettings {}

    var ownPortSettings = AppTunnelSettings.defaults
    ownPortSettings.xrayTunEnabled = true
    ownPortSettings.httpInboundEnabled = true
    ownPortSettings.perAppMode = "bypass"
    ownPortSettings.perAppProcesses = ["/Applications/Z.app/", "/Applications/A.app/", "/Applications/Z.app/"]
    ownPortSettings.perAppTargets = [
      "/Applications/A.app/": "proxy:http://127.0.0.1:\(ownPortSettings.httpPort)",
      "/Applications/Z.app/": "proxy:socks5://127.0.0.1:\(ownPortSettings.socksPort)",
    ]
    do {
      try ownPortSettings.validate(requireEffectiveRoutes: false)
      throw Failure(message: "macOS AppTunnelSettings.validate accepted own-port proxies")
    } catch RunnerTunnelError.perAppProxyOwnPort(let rules) {
      guard rules == ["/Applications/Z.app/", "/Applications/A.app/"] else {
        throw Failure(message: "own-port rule order mismatch: \(rules)")
      }
    }

    // deleteTargets and remapTargets rewrite deleted/missing node:* targets to "routing", never dropping keys.
    var targetSettings = AppTunnelSettings.defaults
    targetSettings.perAppProcesses = ["/Applications/A.app/", "/Applications/B.app/", "/Applications/C.app/"]
    targetSettings.perAppTargets = [
      "/Applications/A.app/": "node:old-1",
      "/Applications/B.app/": "node:old-2",
      "/Applications/C.app/": "block",
    ]
    let deleted = targetSettings.routingPerAppServersInstead(["old-1"])
    guard deleted.perAppTargets == [
      "/Applications/A.app/": "routing",
      "/Applications/B.app/": "node:old-2",
      "/Applications/C.app/": "block",
    ] else {
      throw Failure(message: "routingPerAppServersInstead mismatch: \(deleted.perAppTargets)")
    }
    let remapped = targetSettings.remappingPerAppServers(["old-1": "new-1"])
    guard remapped.perAppTargets == [
      "/Applications/A.app/": "node:new-1",
      "/Applications/B.app/": "routing",
      "/Applications/C.app/": "block",
    ] else {
      throw Failure(message: "remappingPerAppServers mismatch: \(remapped.perAppTargets)")
    }
    print("PASS perAppRouting golden fixture (\(cases.count) cases) and macOS AppTunnelSettings parity checks passed")
  }

  // Claude Code as the Claude app installs it, claude-code/<version>/<build>/claude.app, gets a new
  // version folder with each update. Its rule is the folder of versions, when that holds nothing else.
  static func versionsFolderCheck() async throws {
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
    // Exercise the actual com.elarni/desktop routingApplicationRule channel handler end-to-end.
    let desktopMessenger = ControlMessenger()
    let window = MainFlutterWindow()
    window.installDesktopChannel(messenger: desktopMessenger)
    let channelSuggested = try await desktopMessenger.callAny("routingApplicationRule",
      arguments: ["path": claude.path + "/2.1.300/0f1e2d3c4b5a/claude.app/"]) as? String
    let channelExact = try await desktopMessenger.callAny("routingApplicationRule",
      arguments: ["path": claude.path + "/"])
    let channelRelative = try await desktopMessenger.callAny("routingApplicationRule",
      arguments: ["path": "relative/2.1.300/claude.app"])
    let channelMissingKey = try await desktopMessenger.callAny("routingApplicationRule",
      arguments: ["wrong": claude.path + "/2.1.300/0f1e2d3c4b5a/claude.app/"])
    guard channelSuggested == claude.path + "/",
          channelExact == nil, channelRelative == nil, channelMissingKey == nil
    else { throw Failure(message: "routingApplicationRule channel handler returned unexpected result: \(String(describing: channelSuggested))") }
    // A copied secret pastes as any text and carries the mark of a confidential one. The pasteboard
    // is the check's own: the user's keeps what it holds.
    let secrets = NSPasteboard.withUniqueName()
    defer { secrets.releaseGlobally() }
    window.pasteboard = secrets
    secrets.setString("copied before", forType: .string)
    let secret = "vless://fixture@server.example:443#Сервер\nsecond line"
    let secretCopied = try await desktopMessenger.callAny("copySecret", arguments: ["text": secret]) as? Bool
    guard secretCopied == true, secrets.string(forType: .string) == secret, secrets.pasteboardItems?.count == 1,
          secrets.types?.contains(NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")) == true
    else { throw Failure(message: "a secret was copied as \(String(describing: secrets.types))") }
    let changes = secrets.changeCount
    guard (try? await desktopMessenger.callAny("copySecret")) == nil, desktopMessenger.lastError?.code == "copy_failed",
          secrets.changeCount == changes
    else { throw Failure(message: "a copy without a text was not refused") }
    // Replay the shared canonical fixture against live RoutingApplicationRule (versionFolderRule FFI).
    let relativeFixture = "native/elarni-domain/tests/fixtures/version_folder_cases.json"
    let fixtureURL = manager.fileExists(atPath: relativeFixture)
      ? URL(fileURLWithPath: relativeFixture)
      : URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
          .deletingLastPathComponent().appendingPathComponent(relativeFixture)
    let fixtureData = try Data(contentsOf: fixtureURL)
    guard let fixture = try JSONSerialization.jsonObject(with: fixtureData) as? [String: Any],
          let nameCases = fixture["versionNameCases"] as? [[String: Any]], nameCases.count >= 20,
          let folderCases = fixture["folderRuleCases"] as? [[String: Any]] else {
      throw Failure(message: "version_folder_cases.json had unexpected shape")
    }
    for item in nameCases {
      guard let name = item["name"] as? String, let expected = item["expected"] as? Bool else {
        throw Failure(message: "malformed versionNameCases entry: \(item)")
      }
      let actual = RoutingApplicationRule.isVersion(name)
      guard actual == expected else {
        throw Failure(message: "isVersion(\(name.debugDescription)) = \(actual), expected \(expected)")
      }
    }
    final class FixtureLister: FileManager {
      let expectedRoot: String?
      let status: String
      let entries: [String]
      var unexpectedRoot: String?
      init(expectedRoot: String?, status: String, entries: [String]) {
        self.expectedRoot = expectedRoot; self.status = status; self.entries = entries
      }
      override func contentsOfDirectory(atPath path: String) throws -> [String] {
        if path != expectedRoot { unexpectedRoot = path }
        switch status {
        case "entries": return entries
        case "permissionDenied": throw CocoaError(.fileReadNoPermission)
        default: throw CocoaError(.fileReadNoSuchFile)
        }
      }
    }
    var macCases = 0
    for item in folderCases where (item["platform"] as? String) == "macos" {
      macCases += 1
      guard let caseName = item["name"] as? String,
            let path = item["path"] as? String,
            let dir = item["directory"] as? [String: Any],
            let status = dir["status"] as? String else {
        throw Failure(message: "malformed folderRuleCases entry: \(item)")
      }
      let expectedRoot = item["expectedCandidateRoot"] as? String
      let expectedFolder = item["expectedFolder"] as? String
      let caseHome = item["home"] as? String ?? ""
      let lister = FixtureLister(expectedRoot: expectedRoot, status: status, entries: dir["entries"] as? [String] ?? [])
      let actual = RoutingApplicationRule.versionsFolder(of: path, fileManager: lister, home: caseHome)
      guard lister.unexpectedRoot == nil else {
        throw Failure(message: "\(caseName): listed unexpected root \(lister.unexpectedRoot!), expected \(String(describing: expectedRoot))")
      }
      guard actual == expectedFolder else {
        throw Failure(message: "\(caseName): versionsFolder = \(String(describing: actual)), expected \(String(describing: expectedFolder))")
      }
      let expectedSuggestion = (path.hasPrefix("/") && expectedFolder != path) ? expectedFolder : nil
      let actualSuggestion = RoutingApplicationRule.suggestion(forSaved: path, fileManager: lister, home: caseHome)
      guard actualSuggestion == expectedSuggestion else {
        throw Failure(message: "\(caseName): suggestion = \(String(describing: actualSuggestion)), expected \(String(describing: expectedSuggestion))")
      }
      if let folder = expectedFolder {
        guard RoutingApplicationRule.suggestion(forSaved: folder, fileManager: lister, home: caseHome) == nil else {
          throw Failure(message: "\(caseName): already-widened rule \(folder) produced a suggestion")
        }
      }
    }
    guard macCases > 0 else { throw Failure(message: "version_folder_cases.json had no macos cases") }
    print("PASS apps in version folders, such as Claude Code, match every version")
  }

  static func updateAndURLChecksFixtureCheck(defaults: UserDefaults) async throws {
    let fromFile = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent("native/elarni-domain/tests/fixtures/update_and_url_checks.json")
    let fixtureURL = FileManager.default.fileExists(atPath: fromFile.path)
      ? fromFile
      : URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
          .appendingPathComponent("native/elarni-domain/tests/fixtures/update_and_url_checks.json")
    let data = try Data(contentsOf: fixtureURL)
    guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
          let cases = root["urlCases"] as? [[String: Any]], !cases.isEmpty else {
      throw Failure(message: "failed to parse update_and_url_checks.json")
    }
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-url-fixture-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let store = try makeFixtureStore(in: dir)
    let (messenger, controller) = channel(defaults, store)
    defer { withExtendedLifetime(controller) {} }
    var fetchedURLs: [String] = []
    var openedURLs: [String] = []
    controller.checkUpdateFetcher = { url, _ in
      fetchedURLs.append(url.absoluteString)
      return ["version": "0.8.0", "url": "https://mirror.example/0.8.0", "newer": true]
    }
    controller.openExternalURL = { url in
      openedURLs.append(url.absoluteString)
      return true
    }

    for tc in cases {
      guard let name = tc["name"] as? String,
            let wantFeed = tc["updateFeed"] as? Bool,
            let wantOpenMac = tc["browserOpenUpdateMac"] as? Bool else {
        throw Failure(message: "malformed urlCase: \(tc)")
      }
      let rawURL: String
      if let spec = tc["urlSpec"] as? [String: Any],
         let prefix = spec["prefix"] as? String,
         let unit = spec["repeat"] as? String,
         let count = spec["count"] as? Int {
        rawURL = prefix + String(repeating: unit, count: count)
      } else if let direct = tc["url"] as? String {
        rawURL = direct
      } else {
        throw Failure(message: "missing url in case \(name)")
      }

      guard (TunnelMethodChannel.validUpdateFeedURL(rawURL) != nil) == wantFeed else {
        throw Failure(message: "validUpdateFeedURL mismatch for \(name)")
      }
      fetchedURLs.removeAll()
      if wantFeed {
        _ = try await messenger.call("checkUpdate", arguments: ["url": rawURL])
        guard fetchedURLs.count == 1 else { throw Failure(message: "checkUpdate did not invoke fetcher for \(name)") }
      } else {
        do {
          _ = try await messenger.call("checkUpdate", arguments: ["url": rawURL])
          throw Failure(message: "checkUpdate unexpectedly accepted \(name)")
        } catch let failure as Failure where failure.message == "checkUpdate: invalid_url" {}
        guard fetchedURLs.isEmpty else { throw Failure(message: "checkUpdate invoked fetcher for rejected \(name)") }
      }

      guard (TunnelMethodChannel.validUpdateOpenURL(rawURL) != nil) == wantOpenMac else {
        throw Failure(message: "validUpdateOpenURL mismatch for \(name)")
      }
      openedURLs.removeAll()
      if wantOpenMac {
        let reply = try await messenger.call("openUpdateLink", arguments: ["url": rawURL])
        guard reply["opened"] as? Bool == true, openedURLs.count == 1 else {
          throw Failure(message: "openUpdateLink did not open \(name)")
        }
      } else {
        do {
          _ = try await messenger.call("openUpdateLink", arguments: ["url": rawURL])
          throw Failure(message: "openUpdateLink unexpectedly accepted \(name)")
        } catch let failure as Failure where failure.message == "openUpdateLink: invalid_url" {}
        guard openedURLs.isEmpty else { throw Failure(message: "openUpdateLink invoked opener for rejected \(name)") }
      }

      if let wantProvider = tc["browserOpenProvider"] as? Bool {
        guard (ProviderLinks.safeURL(rawURL) != nil) == wantProvider else {
          throw Failure(message: "ProviderLinks.safeURL mismatch for \(name)")
        }
      }
      if rawURL.hasPrefix("tg://"), let wantTelegram = tc["browserOpenTelegram"] as? Bool {
        let parsed = (try? store.parseImport(Data(rawURL.utf8)).nodes) ?? []
        let accepted = parsed.count == 1 && parsed[0].format == "telegram" && URL(string: rawURL) != nil
        guard accepted == wantTelegram else {
          throw Failure(message: "SubscriptionStore telegram parseImport mismatch for \(name)")
        }
      }
    }
    for (bad, label) in [
      ("https:/\\mirror.example:65536/feed?next=https://host/", "backslash authority"),
      ("https://mirror.example\\@evil.example/feed", "backslash before at"),
      ("https://mirror.example:000000/feed", "zero-padded port 0"),
      ("https://mirror.example:00065536/feed", "zero-padded overflow port"),
    ] {
      guard TunnelMethodChannel.validUpdateFeedURL(bad) == nil else {
        throw Failure(message: "validUpdateFeedURL unexpectedly accepted \(label)")
      }
    }
    for (good, label) in [
      ("https://mirror.example:000443/feed", "zero-padded port 443"),
      ("https://mirror.example:00065535/feed", "zero-padded port 65535"),
    ] {
      guard TunnelMethodChannel.validUpdateFeedURL(good) != nil else {
        throw Failure(message: "validUpdateFeedURL rejected \(label)")
      }
    }
    print("PASS shared update_and_url_checks.json urlCases replay against macOS checkUpdate, openUpdateLink, ProviderLinks, and telegramURL")
  }

  static func desktopTrayAndExpiryContractCheck() async throws {
    let messenger = ControlMessenger()
    let window = MainFlutterWindow()
    var posted: [UNNotificationRequest] = []
    window.postNotification = { request, completion in
      posted.append(request)
      completion(nil)
    }
    window.installDesktopChannel(messenger: messenger)

    // Pre-startup native fallback titles are present before Flutter sends any status.
    guard window.statusLabel.title == "Elarni",
          window.showItem.title == String(localized: "Show Elarni"),
          window.connectItem.title == String(localized: "Connect"),
          window.disconnectItem.title == String(localized: "Disconnect"),
          window.quitItem.title == String(localized: "Quit Elarni") else {
      throw Failure(message: "pre-startup menu labels changed unexpectedly")
    }

    // Backward-compatible setStatus without stateLabel/labels preserves native fallback.
    _ = try await messenger.callAny("setStatus", arguments: [
      "state": "connected, no traffic",
      "icon": "warning",
      "canConnect": false,
      "canDisconnect": true,
      "language": "en",
    ])
    guard window.statusLabel.title == "Elarni — \(String(localized: "connected, no traffic"))",
          !window.connectItem.isEnabled, window.disconnectItem.isEnabled,
          window.showItem.title == String(localized: "Show Elarni") else {
      throw Failure(message: "setStatus fallback behavior mismatch: \(window.statusLabel.title)")
    }

    // Flutter-localized stateLabel and labels override native menu titles cleanly.
    _ = try await messenger.callAny("setStatus", arguments: [
      "state": "connected, transfers cut off",
      "icon": "warning",
      "canConnect": true,
      "canDisconnect": false,
      "language": "ru",
      "stateLabel": "подключено, передача обрывается",
      "labels": [
        "open": "Показать Elarni",
        "connect": "Подключить",
        "disconnect": "Отключить",
        "quit": "Выйти из Elarni",
      ],
    ])
    guard window.statusLabel.title == "Elarni — подключено, передача обрывается",
          window.connectItem.isEnabled, !window.disconnectItem.isEnabled,
          window.showItem.title == "Показать Elarni",
          window.connectItem.title == "Подключить",
          window.disconnectItem.title == "Отключить",
          window.quitItem.title == "Выйти из Elarni" else {
      throw Failure(message: "setStatus localized labels were not applied")
    }

    // Embedded NUL is rejected directly by validLocalizedText (StandardMethodCodec truncates UTF8String at NUL).
    guard MainFlutterWindow.validLocalizedText("bad\u{0000}label", maxBytes: 64) == nil else {
      throw Failure(message: "validLocalizedText accepted embedded NUL")
    }
    // Malformed stateLabel/labels (empty, control chars, oversized) fall back safely without error.
    _ = try await messenger.callAny("setStatus", arguments: [
      "state": "disconnected",
      "icon": "off",
      "canConnect": true,
      "canDisconnect": false,
      "stateLabel": "bad\nline",
      "labels": [
        "open": "",
        "connect": "bad\tlabel",
        "disconnect": String(repeating: "x", count: 65),
        "quit": "bad\u{007f}quit",
      ],
    ])
    guard window.statusLabel.title == "Elarni — \(String(localized: "disconnected"))",
          window.showItem.title == String(localized: "Show Elarni"),
          window.connectItem.title == String(localized: "Connect"),
          window.disconnectItem.title == String(localized: "Disconnect"),
          window.quitItem.title == String(localized: "Quit Elarni") else {
      throw Failure(message: "invalid localized tray overrides did not fall back to native labels")
    }

    // Invalid state codes and missing/unknown tray icons are rejected with invalid_request.
    for badState in ["", "Connected", "connected;rm", String(repeating: "a", count: 33)] {
      do {
        _ = try await messenger.callAny("setStatus", arguments: ["state": badState, "icon": "off"])
        throw Failure(message: "setStatus accepted invalid state \(badState)")
      } catch let failure as Failure where failure.message == "setStatus: invalid_request" {}
    }
    for badIcon: [String: Any] in [["state": "disconnected"], ["state": "disconnected", "icon": "unknown"]] {
      do {
        _ = try await messenger.callAny("setStatus", arguments: badIcon)
        throw Failure(message: "setStatus accepted invalid icon args \(badIcon)")
      } catch let failure as Failure where failure.message == "setStatus: invalid_request" {}
    }

    // showExpiryReminder validates count 1...1024 and rejects invalid counts.
    for badArgs: [String: Any] in [[:], ["count": 0], ["count": -1], ["count": 1025], ["count": true], ["count": "1"]] {
      do {
        _ = try await messenger.callAny("showExpiryReminder", arguments: badArgs)
        throw Failure(message: "showExpiryReminder accepted invalid args \(badArgs)")
      } catch let failure as Failure where failure.message == "showExpiryReminder: invalid_request" {}
    }

    // Omitted or invalid title/body falls back to native wording at boundary counts 1 and 1024.
    for count in [1, 1024] {
      _ = try await messenger.callAny("showExpiryReminder", arguments: [
        "count": count,
        "title": "bad\ntitle",
        "body": String(repeating: "b", count: 513),
      ])
      guard let last = posted.last?.content,
            last.title == String(localized: "Subscription expires soon"),
            last.body == String(localized: "\(count) subscription(s) expire within three days. Open Elarni for details.") else {
        throw Failure(message: "showExpiryReminder fallback mismatch for count \(count)")
      }
    }

    // Flutter-localized English and Russian plural strings pass through unchanged for 1, 2, 5, 11, 21, 22, 25.
    for count in [1, 2, 5, 11, 21, 22, 25] {
      let enBody = count == 1
        ? "1 subscription expires within three days. Open Elarni for details."
        : "\(count) subscriptions expire within three days. Open Elarni for details."
      _ = try await messenger.callAny("showExpiryReminder", arguments: [
        "count": count,
        "title": "Subscription expires soon",
        "body": enBody,
      ])
      guard posted.last?.content.title == "Subscription expires soon",
            posted.last?.content.body == enBody else {
        throw Failure(message: "showExpiryReminder EN plural mismatch for \(count)")
      }
      let ruWord = (count == 1 || count == 21) ? "подписка заканчивается"
        : (count == 2 || count == 22) ? "подписки заканчиваются" : "подписок заканчиваются"
      let ruBody = "\(count) \(ruWord) в ближайшие три дня. Откройте Elarni, чтобы узнать подробности."
      _ = try await messenger.callAny("showExpiryReminder", arguments: [
        "count": count,
        "title": "Подписка скоро закончится",
        "body": ruBody,
      ])
      guard posted.last?.content.title == "Подписка скоро закончится",
            posted.last?.content.body == ruBody else {
        throw Failure(message: "showExpiryReminder RU plural mismatch for \(count)")
      }
    }
    print("PASS MainFlutterWindow setStatus and showExpiryReminder contracts preserve native fallbacks and accept localized labels/plurals")
  }

  // What another subscription stores while a refresh waits for its publication does not discard that refresh, and
  // is still there after it. An edit of the refreshed subscription's own server discards it.
  static func otherSubscriptionRefreshCheck() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-other-refresh-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, mine, other) = try await twoSubscriptions(directory)
    let two = try await store.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1082#Stays\nsocks://127.0.0.1:1083#Leaves")
    _ = try await store.refresh(id: two)
    func group(_ id: String) -> [String: Any] {
      (store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).first { $0["id"] as? String == id } ?? [:]
    }
    let leaving = (group(two)["nodes"] as? [[String: Any]])?.last?["id"] as? String ?? ""
    func node(_ id: String) -> [String: Any] { (group(id)["nodes"] as? [[String: Any]])?.first ?? [:] }
    var meanwhile: (() async throws -> Void)?
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      if candidate.subscriptionID == mine.subscription, let work = meanwhile { meanwhile = nil; try await work() }
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    let edits: [(String, () async throws -> Void, () -> Bool)] = [
      ("published a refresh", { _ = try await store.refresh(id: other.subscription) }, { group(other.subscription)["status"] as? String == "ready" }),
      ("recorded a success", { try store.recordSuccess(nodeID: other.node, revision: store.configurationRevision(nodeID: other.node), session: "s") },
        { node(other.subscription)["lastSuccessAt"] != nil }),
      ("renamed a server", { _ = try store.renameNode(id: other.node, name: "Meanwhile") },
        { node(other.subscription)["name"] as? String == "Meanwhile" }),
      ("lost a server", { _ = try store.deleteNodes(ids: [leaving]) }, { !store.nodeIDs(subscriptionID: two).contains(leaving) }),
    ]
    var failures: [String] = []
    for (name, edit, survives) in edits {
      meanwhile = edit
      do {
        _ = try await store.refresh(id: mine.subscription)
        if !survives() { failures.append("what another subscription wrote was lost when it \(name)") }
        if store.selectedNodeID() != mine.node { failures.append("the selection was lost when another subscription \(name)") }
      } catch { failures.append("a refresh was discarded because another subscription \(name): \(error)") }
    }
    meanwhile = { try store.recordSuccess(nodeID: mine.node, revision: store.configurationRevision(nodeID: mine.node), session: "own") }
    do {
      _ = try await store.refresh(id: mine.subscription)
      failures.append("a success recorded for the subscription's own server did not discard its older refresh")
    } catch is CancellationError {}
    guard failures.isEmpty else { throw Failure(message: failures.joined(separator: "; ")) }
    print("PASS a refresh is discarded for an edit of its own subscription only")
  }

  private static func makeFixtureStore(in directory: URL) throws -> SubscriptionStore {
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
      accessGroup: { "TEST.com.elarni.audit-checks" })
    let store = try SubscriptionStore(directory: directory,
      routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets.withCatalogKey())
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    return store
  }

  // P0-5.1: Explicit Disconnect and Repair must proceed past unresponsive, nil, or rejected
  // prepareStop IPC to disable On Demand and stop the OS tunnel.
  static func unresponsivePrepareStopDisconnectAndRepairCheck(defaults: UserDefaults) async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-p0-5-1-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let store = try makeFixtureStore(in: dir)
    let plan = Data("{}".utf8)

    for (label, configure) in [
      ("rejected prepareStop", { (s: SwitchSession) in s.stopCode = "rejected" }),
      ("nil prepareStop", { (s: SwitchSession) in s.dropPrepareStop = true }),
      ("nil state", { (s: SwitchSession) in s.dropState = true }),
    ] {
      try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
      let manager = SwitchManager(plan: plan)
      manager.onDemandRules = [NEOnDemandRuleConnect()]
      manager.isOnDemandEnabled = true
      configure(manager.fixtureSession)
      let (messenger, controller) = channel(defaults, store, manager)
      controller.automationSleep = { _ in }
      defer { withExtendedLifetime(controller) {} }
      let reply = try await messenger.call("disconnect")
      guard reply["state"] as? String == "disconnected",
            manager.fixtureSession.status == .disconnected,
            manager.fixtureSession.stops == 1,
            !manager.isOnDemandEnabled else {
        throw Failure(message: "disconnect failed under \(label): status=\(manager.fixtureSession.status.rawValue), onDemand=\(manager.isOnDemandEnabled)")
      }
    }

    // Repair also proceeds past a wedged provider IPC and removes the profile.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let wedged = SwitchManager(plan: plan)
    wedged.onDemandRules = [NEOnDemandRuleConnect()]
    wedged.isOnDemandEnabled = true
    wedged.fixtureSession.dropPrepareStop = true
    var profiles: [NETunnelProviderManager] = [wedged]
    wedged.removed = { profiles.removeAll { $0 === wedged } }
    let repairMessenger = ControlMessenger()
    let repairController = TunnelMethodChannel(messenger: repairMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { store }, loadPreferences: { profiles })
    repairController.automationSleep = { _ in }
    defer { withExtendedLifetime(repairController) {} }
    let repairReply = try await repairMessenger.call("repairTunnel")
    guard repairReply["state"] as? String == "disconnected",
          profiles.isEmpty,
          wedged.fixtureSession.status == .disconnected,
          !wedged.isOnDemandEnabled else {
      throw Failure(message: "repairTunnel did not clear wedged provider profile")
    }
    print("PASS explicit Disconnect and Repair proceed past unresponsive or rejected prepareStop IPC")
  }

  // 5.11: Duplicate NETunnelProviderManagers must not brick repairTunnel, repair must verify
  // count == 0 afterwards, and a cached .invalid manager must be invalidated on reload.
  static func duplicateManagersRepairAndInvalidCacheCheck(defaults: UserDefaults) async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-5-11-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let store = try makeFixtureStore(in: dir)
    let plan = Data("{}".utf8)

    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let first = SwitchManager(plan: plan)
    first.onDemandRules = [NEOnDemandRuleConnect()]
    first.isOnDemandEnabled = true
    let second = SwitchManager(plan: plan)
    second.fixtureSession.fixtureStatus = .disconnected
    second.onDemandRules = [NEOnDemandRuleConnect()]
    second.isOnDemandEnabled = true
    var profiles: [NETunnelProviderManager] = [first, second]
    first.removed = { profiles.removeAll { $0 === first } }
    second.removed = { profiles.removeAll { $0 === second } }

    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { store }, loadPreferences: { profiles })
    controller.automationSleep = { _ in }
    controller.coreFailover = ["active": "fixture", "exhausted": false]
    controller.observedProviderStatus = .connected
    defer { withExtendedLifetime(controller) {} }
    let reply = try await messenger.call("repairTunnel")
    guard reply["state"] as? String == "disconnected",
          profiles.isEmpty,
          controller.coreFailover == nil,
          controller.observedProviderStatus == .disconnected,
          first.fixtureSession.status == .disconnected, !first.isOnDemandEnabled,
          second.fixtureSession.status == .disconnected, !second.isOnDemandEnabled else {
      throw Failure(message: "repairTunnel did not remove all duplicate VPN profiles or clear stale provider state")
    }

    // Even if disconnectAndWait times out on a stuck tunnel, repairTunnel succeeds when the profile is removed.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let stuck = SwitchManager(plan: plan)
    stuck.fixtureSession.ignoreStop = true
    var stuckProfiles: [NETunnelProviderManager] = [stuck]
    stuck.removed = { stuckProfiles.removeAll { $0 === stuck } }
    let stuckMessenger = ControlMessenger()
    let stuckController = TunnelMethodChannel(messenger: stuckMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { store }, loadPreferences: { stuckProfiles })
    stuckController.automationSleep = { _ in }
    defer { withExtendedLifetime(stuckController) {} }
    let stuckReply = try await stuckMessenger.call("repairTunnel")
    guard stuckReply["state"] as? String == "disconnected", stuckProfiles.isEmpty else {
      throw Failure(message: "repairTunnel failed despite removing a stuck-disconnect profile")
    }

    // If a duplicate remains after removeFromPreferences reports nil, repair must fail rather than report success.
    let sticky = SwitchManager(plan: plan)
    sticky.fixtureSession.fixtureStatus = .disconnected
    let (stickyMessenger, stickyController) = channel(defaults, store, sticky)
    defer { withExtendedLifetime(stickyController) {} }
    do {
      _ = try await stickyMessenger.call("repairTunnel")
      throw Failure(message: "repairTunnel reported success while a profile still remained")
    } catch let failure as Failure where failure.message == "repairTunnel: connection_failed" {}

    // Cached .invalid manager must be reloaded from loadPreferences rather than served stale.
    let stale = SwitchManager(plan: plan)
    stale.fixtureSession.fixtureStatus = .disconnected
    let replacement = SwitchManager(plan: plan)
    replacement.fixtureSession.fixtureStatus = .disconnected
    var activeProfiles: [NETunnelProviderManager] = [stale]
    let cacheMessenger = ControlMessenger()
    let cacheController = TunnelMethodChannel(messenger: cacheMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { store }, loadPreferences: { activeProfiles })
    defer { withExtendedLifetime(cacheController) {} }
    let initial = try await cacheController.loadManager()
    guard initial === stale else { throw Failure(message: "did not cache initial manager") }
    stale.fixtureSession.fixtureStatus = .invalid
    activeProfiles = [replacement]
    let reloaded = try await cacheController.loadManager()
    guard reloaded === replacement else { throw Failure(message: "cached .invalid manager was not invalidated") }
    print("PASS repairTunnel removes duplicate profiles, verifies empty result, and loadManager invalidates .invalid cache")
  }

  // 5.5: ICMP probe refuses under includeAllNetworks without stopping; apply(settings:) checks
  // newly chosen occupied listener ports before stopping and increments providerRestartDepth
  // around intentional restarts so status notifications do not invalidate automation.
  static func icmpKillSwitchGuardAndSettingsRestartCheck(defaults: UserDefaults) async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-5-5-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let store = try makeFixtureStore(in: dir)
    let subID = try await store.registerProfiles("socks://127.0.0.1:1080#Node%20One")
    _ = try await store.refresh(id: subID)
    let nodeID = ((store.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]])?.first?["id"] as? String ?? ""
    guard !nodeID.isEmpty else { throw Failure(message: "missing node in ICMP check fixture") }
    try store.commitSelection(nodeID: nodeID)

    defaults.set(try JSONEncoder().encode(AppTunnelSettings.defaults), forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .connected
    manager.fixtureSession.startable = true
    manager.isOnDemandEnabled = true
    manager.onDemandRules = [NEOnDemandRuleConnect()]
    (manager.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true

    let (messenger, controller) = channel(defaults, store, manager)
    controller.automationSleep = { _ in }
    defer { withExtendedLifetime(controller) {} }

    // 1. ICMP probe while connected under includeAllNetworks must throw disconnect_to_test without stopping.
    do {
      _ = try await messenger.call("pingNode", arguments: [
        "nodeId": nodeID, "protocol": "icmp", "method": "GET", "mode": "default",
        "timeout": 5, "url": "https://www.gstatic.com/generate_204",
      ])
      throw Failure(message: "ICMP probe bypassed includeAllNetworks kill switch")
    } catch let failure as Failure where failure.message == "pingNode: disconnect_to_test" {}
    guard manager.fixtureSession.stops == 0, manager.fixtureSession.status == .connected, manager.isOnDemandEnabled else {
      throw Failure(message: "ICMP probe stopped kill-switch-protected tunnel or disabled On Demand")
    }

    // 2. Changing socksPort to an occupied TCP port while connected must fail BEFORE stopping the tunnel.
    let occupiedSocket = socket(AF_INET, SOCK_STREAM, 0)
    guard occupiedSocket >= 0 else { throw Failure(message: "could not create probe socket") }
    defer { close(occupiedSocket) }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    addr.sin_port = 0
    let bound = withUnsafePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(occupiedSocket, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    guard bound == 0, listen(occupiedSocket, 1) == 0 else { throw Failure(message: "could not bind occupied port") }
    var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(occupiedSocket, $0, &boundLen) }
    }
    let occupiedPort = Int(UInt16(bigEndian: addr.sin_port))
    do {
      _ = try await messenger.call("updateTunnelSettings", arguments: ["socksPort": occupiedPort])
      throw Failure(message: "updateTunnelSettings accepted occupied listener port")
    } catch let failure as Failure where failure.message == "updateTunnelSettings: listener_unavailable" {}
    guard manager.fixtureSession.stops == 0, manager.fixtureSession.status == .connected else {
      throw Failure(message: "updateTunnelSettings stopped tunnel before rejecting occupied new listener port")
    }

    // 3. Intentional settings restart invalidates automation and clears stale coreFailover before stopping,
    // keeps providerRestartDepth raised during the stop so handleProviderStatusChange suppresses spurious
    // recovery, and invalidates/clears/reschedules once the restart completes.
    var depthDuringStop = -1
    var failoverClearedDuringStop = false
    var epochAdvancedBeforeStop = false
    var epochUnchangedByHandlerDuringStop = false
    let epochBeforeSettings = controller.automation.epoch
    controller.coreFailover = ["active": "fixture", "exhausted": false]
    manager.fixtureSession.onStop = {
      depthDuringStop = controller.providerRestartDepth
      epochAdvancedBeforeStop = controller.automation.epoch > epochBeforeSettings
      let epochBeforeHandler = controller.automation.epoch
      controller.handleProviderStatusChange(manager.connection)
      epochUnchangedByHandlerDuringStop = controller.automation.epoch == epochBeforeHandler
      failoverClearedDuringStop = controller.coreFailover == nil
    }
    _ = try await messenger.call("updateTunnelSettings", arguments: ["muxEnabled": true])
    guard depthDuringStop > 0, controller.providerRestartDepth == 0,
          epochAdvancedBeforeStop, epochUnchangedByHandlerDuringStop,
          failoverClearedDuringStop, controller.coreFailover == nil,
          controller.automation.epoch > epochBeforeSettings + 1 else {
      throw Failure(message: "apply(settings:) restart automation/failover handling broken (depth=\(depthDuringStop), final=\(controller.providerRestartDepth), epochBefore=\(epochBeforeSettings), epochAfter=\(controller.automation.epoch))")
    }
    print("PASS ICMP enforces kill switch, occupied new ports fail before stop, and settings restart tracks providerRestartDepth")
  }

  // The extension does not start a server reached through XDNS resolvers under the Strict kill switch
  // (unsupportedProtection): a user's switch or Connect to one is refused with that reason before anything is sent,
  // and Strict stays on. Under Standard the same switch goes ahead.
  static func xdnsStrictRefusalCheck(defaults: UserDefaults) async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-xdns-strict-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let savedSettings = defaults.object(forKey: "ElarniTunnelSettingsV1")
    let savedIntent = defaults.object(forKey: "ElarniConnectionIntentV1")
    defer {
      try? FileManager.default.removeItem(at: dir)
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.set(savedIntent, forKey: "ElarniConnectionIntentV1")
    }
    var values: [String: Data] = [:]
    func key(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as! String }
    func open() throws -> SubscriptionStore {
      let secrets = SubscriptionSecretAccess(add: { query, _ in
        values[key(query)] = (query as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
      }, copy: { query, output in
        guard let data = values[key(query)] else { return errSecItemNotFound }
        output?.pointee = data as CFData; return errSecSuccess
      }, update: { query, attributes in
        values[key(query)] = (attributes as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
      }, delete: { query in values.removeValue(forKey: key(query)); return errSecSuccess },
        accessGroup: { "TEST.com.elarni.xdns-strict-checks" })
      let store = try SubscriptionStore(directory: dir,
        routing: RoutingStore(directory: dir.appendingPathComponent("routing")), secretAccess: secrets.withCatalogKey())
      store.publishRefresh = { [weak store] candidate in
        guard let store else { throw SubscriptionError.invalidState }
        _ = try store.beginPublication(candidate); try store.finishPublication(candidate)
      }
      return store
    }
    let imported = try open()
    func importNode(_ link: String) async throws -> String {
      let id = try await imported.registerProfiles(link)
      _ = try await imported.refresh(id: id)
      let groups = imported.snapshot()["subscriptions"] as! [[String: Any]]
      return (groups.first(where: { $0["id"] as? String == id })!["nodes"] as! [[String: Any]])[0]["id"] as! String
    }
    let plain = try await importNode("socks://127.0.0.1:1080#Plain")
    let tunnel = try await importNode("#hide-url: yes\nsocks://127.0.0.1:1081#Tunnel")
    try imported.commitSelection(nodeID: plain)
    // The app still refuses XDNS profiles at import, so the stored fact is written as an import would store it.
    let catalogURL = dir.appendingPathComponent("subscriptions-v1.json")
    var catalog = try JSONSerialization.jsonObject(with: savedCatalog(catalogURL)) as! [String: Any]
    catalog["subscriptions"] = (catalog["subscriptions"] as! [[String: Any]]).map { record in
      var record = record
      record["nodes"] = (record["nodes"] as! [[String: Any]]).map { node in
        var node = node
        if node["id"] as? String == tunnel { node["xdns"] = true }
        return node
      }
      return record
    }
    try JSONSerialization.data(withJSONObject: catalog).write(to: catalogURL, options: .atomic)
    let store = try open()
    guard store.xdns(nodeID: tunnel), !store.xdns(nodeID: plain) else { throw Failure(message: "XDNS fixture not stored") }
    let plan = try JSONSerialization.data(withJSONObject: ["secretRef": store.outboundRef(nodeID: plain)])
    func controller(strict: Bool, intent: TunnelCommandCoordinator.Intent = .connected,
                    observesSystem: Bool = false) throws -> (TunnelMethodChannel, ControlMessenger, SwitchManager) {
      var settings = AppTunnelSettings.defaults
      settings.includeAllNetworks = strict
      defaults.set(try JSONEncoder().encode(settings), forKey: "ElarniTunnelSettingsV1")
      try TunnelCommandCoordinator(defaults: defaults).persist(intent)
      let manager = SwitchManager(plan: plan)
      let messenger = ControlMessenger()
      return (TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: observesSystem,
                                  makeSubscriptions: { store }, loadPreferences: { [manager] }), messenger, manager)
    }
    let (strict, strictMessenger, strictManager) = try controller(strict: true)
    defer { withExtendedLifetime(strict) {} }
    do {
      _ = try await strictMessenger.call("selectNode", arguments: ["id": tunnel])
      throw Failure(message: "a switch to an XDNS server under Strict was made")
    } catch let failure as Failure where failure.message == "selectNode: unsupported_protection" {}
    guard strictManager.fixtureSession.switches == 0, store.selectedNodeID() == plain,
          strict.settingsStore.current.includeAllNetworks else {
      throw Failure(message: "a refused XDNS switch changed the tunnel, the selection or Strict")
    }
    // A refused Connect, from the window, a link or Shortcuts, says why and changes nothing: the intent keeps its
    // revision, recovery its retry, episode and pause, the tunnel its state and On Demand rules. From disconnected with
    // fixed recovery on, recovery then schedules nothing through a retry interval; a running connection stays.
    try store.commitSelection(nodeID: tunnel)
    let reason = "This server cannot run while the Strict kill switch is on. The kill switch stays on; choose another server."
    let keptRecovery = [TunnelMethodChannel.automationKey, "ElarniRecoveryEpisodeV1", "ElarniUntrustedWiFiArmedV1"].map { ($0, defaults.object(forKey: $0)) }
    defer {
      if store.runtimeReconciliationRequired { try? store.finishRuntimeReconciliation() }
      for (key, value) in keptRecovery { defaults.set(value, forKey: key) }
      TunnelMethodChannel.shared = nil
    }
    var refusals: [String] = []
    for (prior, pending) in [(TunnelCommandCoordinator.Intent.disconnected, false), (.connected, false), (.connected, true)] {
      let tag = pending ? "pending " : ""
      for entry in ["window", "link", "Shortcuts"] {
        for (key, _) in keptRecovery { defaults.removeObject(forKey: key) }
        try store.commitSelection(nodeID: tunnel)
        if pending && !store.runtimeReconciliationRequired {
          try store.beginSelectionPublication(); try store.rollbackPublication(recoveringAfterInterruption: true)
        }
        // Recovery's scheduler runs only where the app observes the system; a connected app would then check for real.
        let (refused, messenger, manager) = try controller(strict: true, intent: prior, observesSystem: prior == .disconnected)
        defer { withExtendedLifetime(refused) {} }
        let session = manager.fixtureSession; session.fixtureStatus = prior == .connected ? .connected : .disconnected; session.startable = true
        manager.isOnDemandEnabled = prior == .connected; manager.onDemandRules = prior == .connected ? [NEOnDemandRuleConnect()] : nil
        var clock = 1_000.0; refused.automationNow = { clock }; refused.automationJitter = { 0 }
        refused.automationSleep = { if $0 > 30 { try await Task.sleep(for: .seconds($0)) } else { clock += $0 } }
        refused.automationConfiguration = AutomationConfiguration(enabled: true, policy: .fixed,
          subscriptionID: try store.subscriptionID(nodeID: tunnel), nodeIDs: [tunnel],
          targets: [.init(id: "check", url: "https://check.invalid/204", expectedStatus: 204, expectedBody: "")])
        if refused.observesSystem {
          for _ in 0..<400 where refused.physicalPaths.count < refused.pathMonitors.count { try await Task.sleep(for: .milliseconds(5)) }
          refused.pathMonitors.forEach { $0.cancel() }
        }
        refused.automation.pathChanged("fixture", available: true, now: clock); _ = refused.automation.scheduleRetry(now: clock, jitter: 0)
        refused.automationPaused = prior == .connected; refused.confirmLinkAction = { _, _ in true }; TunnelMethodChannel.shared = refused
        let encoder = JSONEncoder(); encoder.outputFormatting = .sortedKeys
        func state() -> String {
          let episode = (try? encoder.encode(refused.automation.episode)).map { String(decoding: $0, as: UTF8.self) }
          return "intent \(defaults.data(forKey: "ElarniConnectionIntentV1")?.base64EncodedString() ?? "none"), retry " +
            "\(refused.automation.retryAt.map { "\($0)" } ?? "none"), episode \(episode ?? ""), paused \(refused.automationPaused), " +
            "status \(refused.automationStatus), timer \(refused.automationTimer != nil || refused.automationWork != nil), " +
            "\(session.fixtureStatus.rawValue) after \(session.starts) starts \(session.stops) stops \(session.switches) switches, " +
            "On Demand \(manager.isOnDemandEnabled) \(TunnelCommandCoordinator.sameRules(manager.onDemandRules ?? [], prior == .connected ? [NEOnDemandRuleConnect()] : [])), " +
            "strict \(refused.settingsStore.current.includeAllNetworks), pending \(store.runtimeReconciliationRequired)"
        }
        let before = state()
        let said: String
        switch entry {
        case "window":
          do { _ = try await messenger.call("connect"); said = "nothing" }
          catch let failure as Failure { said = failure.message == "connect: unsupported_protection" ? reason : failure.message }
        case "link": await refused.processDeepLinks(["elarni://connect"]); said = messenger.notices.last ?? "nothing"
        default:
          do { try await ConnectionIntents.perform("connect"); said = "nothing" }
          catch ConnectionIntentError.unsupportedProtection { said = ConnectionIntentError.unsupportedProtection.localizedStringResource.key }
          catch { said = "\(error)" }
        }
        if refused.observesSystem { clock += 5; refused.scheduleAutomation(immediate: true) }
        if said != reason { refusals.append("\(tag)\(entry) Connect from \(prior.rawValue) said \(said)") }
        if state() != before { refusals.append("\(tag)\(entry) Connect from \(prior.rawValue) changed \(before) to \(state())") }
        if prior == .connected && entry == "window" {
          // Queued Connect refused in turn by `admit` must not mutate recovery or tear down before its turn, nor reverse a concurrent Stop.
          try store.commitSelection(nodeID: plain)
          var release: CheckedContinuation<Void, Never>?
          let held = Task { try await refused.commands.perform { await withCheckedContinuation { release = $0 } } }
          while release == nil { await Task.yield() }
          let queued = Task { try await messenger.call("connect") }
          for _ in 0..<5 { await Task.yield() }
          try store.commitSelection(nodeID: tunnel); release?.resume(); try await held.value
          do { _ = try await queued.value; refusals.append("\(tag)queued Connect was made") }
          catch let failure as Failure where failure.message == "connect: unsupported_protection" {}
          if state() != before { refusals.append("\(tag)queued Connect changed \(before) to \(state())") }
          manager.pauseSave = true; let stop = Task { try await messenger.call("disconnect") }
          while manager.pendingSave == nil { await Task.yield() }
          let stoppedIntent = defaults.data(forKey: "ElarniConnectionIntentV1")
          do { _ = try await messenger.call("connect"); refusals.append("\(tag)Connect during Stop was made") }
          catch let failure as Failure where failure.message == "connect: unsupported_protection" {}
          let afterConnect = defaults.data(forKey: "ElarniConnectionIntentV1")
          manager.resumeSave(); _ = try await stop.value
          if afterConnect != stoppedIntent || refused.commands.intent != .disconnected ||
             (!pending && defaults.data(forKey: "ElarniConnectionIntentV1") != stoppedIntent) ||
             TunnelCommandCoordinator(defaults: defaults).intent != .disconnected ||
             session.starts != 0 || session.fixtureStatus != .disconnected || manager.isOnDemandEnabled ||
             store.runtimeReconciliationRequired || !refused.settingsStore.current.includeAllNetworks {
            refusals.append("\(tag)Connect during Stop changed intent/Strict or left pending marker")
          }
        }
      }
    }
    if store.runtimeReconciliationRequired { try store.finishRuntimeReconciliation() }
    // While Strict On Demand or untrusted Wi-Fi restart is armed in disconnected state, manual selection refuses
    // XDNS before replacing the saved plan; fully offline selection stays allowed.
    for mode in ["strictOnDemand", "untrustedWiFi", "offline"] {
      for (key, _) in keptRecovery { defaults.removeObject(forKey: key) }
      try store.commitSelection(nodeID: plain)
      let armed = mode != "offline"
      let (sel, messenger, manager) = try controller(strict: true, intent: mode == "strictOnDemand" ? .connected : .disconnected)
      defer { withExtendedLifetime(sel) {} }
      var settings = sel.settingsStore.current
      settings.onDemandEnabled = mode != "untrustedWiFi"
      settings.connectOnUntrustedWiFi = mode == "untrustedWiFi"
      settings.trustedWiFiNetworks = mode == "untrustedWiFi" ? ["Home"] : []
      try sel.settingsStore.save(settings)
      if mode == "untrustedWiFi" { sel.commands.armUntrustedWiFi() }
      let expectedRules: [NEOnDemandRule] = mode == "strictOnDemand" ? [NEOnDemandRuleConnect()]
        : mode == "untrustedWiFi" ? TunnelCommandCoordinator.untrustedWiFiRules(trusted: ["Home"]) : []
      manager.fixtureSession.fixtureStatus = .disconnected
      manager.isOnDemandEnabled = armed; manager.onDemandRules = armed ? expectedRules : nil
      var saves = 0; manager.onSave = { saves += 1 }
      let recovery = AutomationConfiguration(enabled: true, policy: .orderedFallback,
        subscriptionID: try store.subscriptionID(nodeID: plain), nodeIDs: [plain, tunnel],
        targets: [.init(id: "check", url: "https://check.invalid/204", expectedStatus: 204, expectedBody: "")])
      sel.automationConfiguration = recovery
      let encodedRecovery = try JSONEncoder().encode(recovery)
      defaults.set(encodedRecovery, forKey: TunnelMethodChannel.automationKey)
      sel.automation.pathChanged("fixture", available: true, now: 1_000)
      let retryBefore = sel.automation.scheduleRetry(now: 1_000, jitter: 0); sel.automationPaused = true
      if armed {
        do { _ = try await messenger.call("selectNode", arguments: ["id": tunnel]); refusals.append("\(mode) selectNode allowed XDNS") }
        catch let failure as Failure where failure.message == "selectNode: unsupported_protection" {}
        let savedPlan = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
        if savedPlan != plan || saves != 0 || !manager.isOnDemandEnabled ||
           !TunnelCommandCoordinator.sameRules(manager.onDemandRules ?? [], expectedRules) ||
           store.selectedNodeID() != plain || sel.automationConfiguration.nodeIDs != [plain, tunnel] ||
           defaults.data(forKey: TunnelMethodChannel.automationKey) != encodedRecovery ||
           sel.automation.retryAt != retryBefore || !sel.automationPaused || !sel.settingsStore.current.includeAllNetworks {
          refusals.append("\(mode) refused selectNode mutated saved plan, rules, selection or recovery")
        }
      } else {
        let reply = try await messenger.call("selectNode", arguments: ["id": tunnel])
        let savedPlan = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data
        if reply["state"] as? String != "prepared" || store.selectedNodeID() != tunnel ||
           manager.isOnDemandEnabled || !(manager.onDemandRules ?? []).isEmpty || savedPlan == plan {
          refusals.append("offline Strict selectNode failed or armed On Demand")
        }
      }
    }
    guard refusals.isEmpty else { throw Failure(message: refusals.joined(separator: "; ")) }
    try store.commitSelection(nodeID: plain)
    let (standard, standardMessenger, standardManager) = try controller(strict: false)
    defer { withExtendedLifetime(standard) {} }
    _ = try await standardMessenger.call("selectNode", arguments: ["id": tunnel])
    guard standardManager.fixtureSession.switches == 1, store.selectedNodeID() == tunnel else {
      throw Failure(message: "a switch to an XDNS server under Standard was refused")
    }
    print("PASS a switch or Connect to an XDNS server under Strict is refused as unsupported_protection, from a link or " +
      "Shortcuts with its words, keeping the intent and recovery; Standard switches")
  }

  // 5.10: Settings and makePlan enforce the provider's 64 KiB TunnelPlanEnvelope cap before saving.
  static func oversizedPlanCapCheck(defaults: UserDefaults) async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-5-10-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let store = try makeFixtureStore(in: dir)
    let subID = try await store.registerProfiles("socks://127.0.0.1:1080#Node%20One")
    _ = try await store.refresh(id: subID)
    let nodeID = ((store.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]])?.first?["id"] as? String ?? ""
    let secretRef = try store.outboundRef(nodeID: nodeID)

    defaults.set(try JSONEncoder().encode(AppTunnelSettings.defaults), forKey: "ElarniTunnelSettingsV1")
    let (messenger, controller) = channel(defaults, store)
    defer { withExtendedLifetime(controller) {} }

    // 80 entries * ~900 bytes = ~72 KiB (under individual count/length bounds, over 64 KiB envelope).
    let oversizedApps = (0..<80).map { "/Applications/App-\($0)-" + String(repeating: "x", count: 880) + ".app/" }
    do {
      _ = try await messenger.call("updateTunnelSettings", arguments: [
        "xrayTunEnabled": true, "perAppMode": "bypass", "perAppProcesses": oversizedApps,
      ])
      throw Failure(message: "oversized per-app settings bypassed 64 KiB plan envelope validation")
    } catch let failure as Failure where failure.message == "updateTunnelSettings: invalid_settings" {}

    // Also verify makePlan itself rejects a plan whose encoded JSON exceeds 64 KiB.
    var huge = AppTunnelSettings.defaults
    huge.xrayTunEnabled = true
    huge.perAppMode = "bypass"
    huge.perAppProcesses = (0..<80).map { "/Applications/P-\($0)-" + String(repeating: "y", count: 880) + ".app/" }
    do {
      _ = try controller.makePlan(secretRef: secretRef, settings: huge)
      throw Failure(message: "makePlan emitted payload exceeding 64 KiB envelope cap")
    } catch RunnerTunnelError.invalidSettings {}

    // Verify makePlan(settings:) passes overrideSettings into coreFailover (both recoverySettingsHold
    // and profilePreferredIP) so pre-stop checks build the exact failover plan that apply(settings:) uses.
    let sub2 = try await store.registerProfiles("socks://127.0.0.1:1080#Primary%20F\nsocks://127.0.0.1:1081#Backup%20F")
    _ = try await store.refresh(id: sub2)
    let sub2Nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first { $0["id"] as? String == sub2 }?["nodes"] as? [[String: Any]]) ?? []
    let primaryID = sub2Nodes.first?["id"] as? String ?? ""
    let backupID = sub2Nodes.last?["id"] as? String ?? ""
    guard !primaryID.isEmpty, !backupID.isEmpty, primaryID != backupID else {
      throw Failure(message: "missing failover fixture nodes")
    }
    let primaryRef = try store.outboundRef(nodeID: primaryID)
    var restricted = AppTunnelSettings.defaults
    restricted.includeAllNetworks = true
    restricted.xrayTunEnabled = false
    restricted.excludedRoutes = ["10.0.0.0/8"]
    restricted.profilePreferredIP = "ipv4"
    try controller.settingsStore.save(restricted)
    controller.automationConfiguration = AutomationConfiguration(
      enabled: true, policy: .orderedFallback, subscriptionID: sub2,
      nodeIDs: [primaryID, backupID],
      targets: [AutomationConfiguration.Target(id: "t1", url: "https://probe.invalid/204", expectedStatus: 204, expectedBody: "")]
    )
    let currentPlanObj = try JSONSerialization.jsonObject(with: try controller.makePlan(secretRef: primaryRef)) as? [String: Any]
    guard currentPlanObj?["failover"] == nil else {
      throw Failure(message: "expected no failover block when current settings have excludedRoutes")
    }
    var enabling = restricted
    enabling.excludedRoutes = []
    enabling.profilePreferredIP = "ipv6"
    let overridePlanObj = try JSONSerialization.jsonObject(with: try controller.makePlan(secretRef: primaryRef, settings: enabling)) as? [String: Any]
    let overrideFailover = overridePlanObj?["failover"] as? [String: Any]
    let overrideMembers = overrideFailover?["members"] as? [[String: Any]]
    guard overrideFailover != nil, overrideMembers?.first?["preferredIP"] as? String == "ipv6" else {
      throw Failure(message: "makePlan(settings:) did not apply override settings to coreFailover: \(String(describing: overrideFailover))")
    }
    print("PASS oversized per-app settings and TunnelPlan payloads over 64 KiB are rejected before save/connect")
  }

  static func routingExplainCheck(defaults: UserDefaults) async throws {
    func varint(_ value: Int) -> [UInt8] {
      var n = value, out: [UInt8] = []
      while n >= 0x80 { out.append(UInt8((n & 0x7f) | 0x80)); n >>= 7 }
      out.append(UInt8(n))
      return out
    }
    func bytesField(_ field: Int, _ body: [UInt8]) -> [UInt8] { varint(field << 3 | 2) + varint(body.count) + body }
    func intField(_ field: Int, _ value: Int) -> [UInt8] { varint(field << 3) + varint(value) }
    let sitesData = Data(bytesField(1,
      bytesField(1, Array("YOUTUBE".utf8)) +
      bytesField(2, intField(1, 3) + bytesField(2, Array("yt.be".utf8))) +
      bytesField(2, intField(1, 2) + bytesField(2, Array("youtube.ru".utf8))) +
      bytesField(2, intField(1, 2) + bytesField(2, Array("youtube.com".utf8)))))
    let networksData = Data(bytesField(1,
      bytesField(1, Array("DIRECT".utf8)) +
      bytesField(2, bytesField(1, [77, 88, 0, 0]) + intField(2, 18))))
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-explain-\(UUID())")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let sitesURL = dir.appendingPathComponent("geosite.original.dat")
    let networksURL = dir.appendingPathComponent("geoip.original.dat")
    try sitesData.write(to: sitesURL)
    try networksData.write(to: networksURL)

    // Catalog and OS VPN preferences are unavailable; explain must still answer (Invariant I4).
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { throw SubscriptionError.invalidCatalog },
      loadPreferences: { throw NSError(domain: NEVPNErrorDomain, code: 5) })
    defer { withExtendedLifetime(controller) {} }

    let files: [String: Any] = ["sites": sitesURL.path, "networks": networksURL.path]
    let profileObject: [String: Any] = [
      "Name": "Explain Check",
      "RouteOrder": "block-direct-proxy",
      "DirectSites": ["domain:ru", "lkfl2.nalog.ru"],
      "DirectIp": ["geoip:direct"],
      "ProxySites": ["geosite:youtube"],
      "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
      "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8",
    ]
    let profile = String(data: try JSONSerialization.data(withJSONObject: profileObject), encoding: .utf8)!

    let overview = try await messenger.call("routingOverview",
      arguments: ["profile": profile, "files": files, "serverCarriesUdp": true])
    let groups = overview["groups"] as? [[String: Any]] ?? []
    let directRules = groups.first?["rules"] as? [[String: Any]] ?? []
    let overlaps = overview["overlaps"] as? [[String: Any]] ?? []
    guard overview["schemaVersion"] as? Int == 1,
          groups.count == 2,
          directRules.count == 3,
          directRules[1]["plain"] as? Bool == true,
          overlaps.count == 1, overlaps[0]["rule"] as? String == "geosite:youtube" else {
      throw Failure(message: "routingOverview reply mismatch: \(overview)")
    }

    let check = try await messenger.call("routingCheck", arguments: [
      "profile": profile, "files": files, "target": "youtube.ru",
      "routes": ["included": ["0.0.0.0/0", "::/0"], "excluded": ["192.168.0.0/16"], "includeAll": false],
    ])
    guard check["schemaVersion"] as? Int == 1,
          (check["target"] as? [String: Any])?["name"] as? String == "youtube.ru",
          (check["hit"] as? [String: Any])?["rule"] as? String == "domain:ru",
          ((check["alsoMatch"] as? [[String: Any]])?.first?["rule"] as? String) == "geosite:youtube" else {
      throw Failure(message: "routingCheck reply mismatch: \(check)")
    }

    let lists = try await messenger.call("routingLists", arguments: ["files": files])
    guard ((lists["sites"] as? [[String: Any]])?.first?["rule"] as? String) == "geosite:youtube",
          ((lists["networks"] as? [[String: Any]])?.first?["rule"] as? String) == "geoip:direct" else {
      throw Failure(message: "routingLists reply mismatch: \(lists)")
    }

    let entries = try await messenger.call("routingEntries",
      arguments: ["files": files, "rule": "geosite:youtube", "limit": 2])
    guard entries["count"] as? Int == 3,
          entries["examples"] as? [String] == ["yt.be", "youtube.ru"] else {
      throw Failure(message: "routingEntries reply mismatch: \(entries)")
    }

    let described = try await messenger.call("routingDescribe",
      arguments: ["rule": "ext-ip:custom.dat:ru", "files": files])
    guard described["form"] as? String == "extFile",
          described["file"] as? String == "custom.dat",
          described["kind"] as? String == "networks" else {
      throw Failure(message: "routingDescribe reply mismatch: \(described)")
    }

    let plan = try await messenger.call("routePlan", arguments: [
      "platform": "macos",
      "includedRoutes": ["0.0.0.0/0", "::/0"],
      "excludedRoutes": [],
    ])
    guard plan["schemaVersion"] as? Int == 1,
          plan["ok"] as? Bool == true,
          (plan["preview"] as? [String: Any])?["includeAll"] as? Bool == true else {
      throw Failure(message: "routePlan reply mismatch: \(plan)")
    }

    let dnsDraft = try await messenger.call("dnsDraft", arguments: ["profile": profileObject])
    guard dnsDraft["schemaVersion"] as? Int == 1,
          let draftRows = dnsDraft["rows"] as? [[String: Any]], draftRows.count == 2,
          draftRows[0]["ip"] as? String == "1.1.1.1",
          draftRows[1]["ip"] as? String == "8.8.8.8" else {
      throw Failure(message: "dnsDraft reply mismatch: \(dnsDraft)")
    }

    let dnsCompose = try await messenger.call("dnsCompose", arguments: [
      "original": profileObject,
      "rows": [
        ["id": "r0", "type": "DoU", "ip": "1.1.1.1"],
        ["id": "r1", "type": "DoU", "ip": "8.8.8.8"],
      ],
      "system": ["*.internal.lan", "*.Internal.LAN."],
      "deduplicateSystem": true,
      "previewPatch": true,
    ])
    guard dnsCompose["schemaVersion"] as? Int == 1,
          dnsCompose["ok"] as? Bool == true,
          dnsCompose["normalizedSystem"] as? [String] == ["*.internal.lan"],
          let composeSet = dnsCompose["set"] as? [String: Any],
          let lookups = composeSet["DnsLookups"] as? [String: Any],
          lookups["SystemDomains"] as? [String] == ["*.internal.lan"] else {
      throw Failure(message: "dnsCompose reply mismatch: \(dnsCompose)")
    }

    let presetsReply = try await messenger.call("routingPresets", arguments: [:])
    let presets = presetsReply["presets"] as? [String: Any]
    let russianSites = presets?["russianSites"] as? [String] ?? []
    let presetDefaults = presetsReply["defaults"] as? [String: Any]
    let customDnsFields = presetDefaults?["customDnsFields"] as? [String] ?? []
    guard presetsReply["schemaVersion"] as? Int == 1,
          russianSites.count == 38,
          Array(russianSites.prefix(3)) == ["domain:ru", "domain:xn--p1ai", "domain:su"],
          customDnsFields.count == 10,
          (presetDefaults?["profile"] as? [String: Any])?["Name"] as? String == "My routing",
          (presetDefaults?["customDns"] as? [String: Any])?["FakeDNS"] as? String == "false" else {
      throw Failure(message: "routingPresets reply mismatch: \(presetsReply)")
    }

    let draftNormalized = try await messenger.call("routingDraft", arguments: [
      "op": "normalize",
      "profile": ["RouteOrder": "DIRECT-BLOCK-PROXY", "GlobalProxy": "false", "DirectSites": [" domain:ru ", "domain:ru"]],
    ])
    guard draftNormalized["schemaVersion"] as? Int == 1,
          draftNormalized["routeOrder"] as? [String] == ["direct", "block", "proxy"],
          draftNormalized["proxyFallback"] as? Bool == false,
          (draftNormalized["profile"] as? [String: Any])?["DirectSites"] as? [String] == ["domain:ru"] else {
      throw Failure(message: "routingDraft normalize reply mismatch: \(draftNormalized)")
    }

    let draftBefore: [String: Any] = ["Name": "Before", "DirectSites": ["domain:ru"]]
    let draftAfter: [String: Any] = ["Name": "After", "DirectSites": ["domain:ru", "domain:example.org"]]
    let draftDescribed = try await messenger.call("routingDraft", arguments: [
      "op": "describe", "before": draftBefore, "after": draftAfter,
    ])
    let draftChanges = draftDescribed["changes"] as? [[String: Any]] ?? []
    guard draftDescribed["schemaVersion"] as? Int == 1,
          draftChanges.count == 2,
          draftChanges[0]["id"] as? String == "rule:add:DirectSites:domain:example.org",
          draftChanges[1]["id"] as? String == "setting:profileName" else {
      throw Failure(message: "routingDraft describe reply mismatch: \(draftDescribed)")
    }

    let draftUndone = try await messenger.call("routingDraft", arguments: [
      "op": "undo", "before": draftBefore, "after": draftAfter,
      "changeId": "rule:add:DirectSites:domain:example.org",
    ])
    guard draftUndone["schemaVersion"] as? Int == 1,
          (draftUndone["profile"] as? [String: Any])?["DirectSites"] as? [String] == ["domain:ru"],
          (draftUndone["profile"] as? [String: Any])?["Name"] as? String == "After" else {
      throw Failure(message: "routingDraft undo reply mismatch: \(draftUndone)")
    }

    let draftMatched = try await messenger.call("routingDraft", arguments: [
      "op": "matchPending",
      "previous": [["type": "DoU", "ip": "127.0.0.2", "url": "", "domains": [], "lists": ["l1"]],
                   ["type": "DoU", "ip": "127.0.0.2", "url": "", "domains": [], "lists": ["l2"]]],
      "next": [["type": "DoU", "ip": "127.0.0.2", "url": "", "domains": [], "lists": ["l2"]],
               ["type": "DoU", "ip": "127.0.0.2", "url": "", "domains": [], "lists": ["l1"]]],
    ])
    guard draftMatched["schemaVersion"] as? Int == 1,
          draftMatched["matches"] as? [Int] == [1, 0] else {
      throw Failure(message: "routingDraft matchPending reply mismatch: \(draftMatched)")
    }

    for (method, args, expectedCode) in [
      ("routingOverview", ["profile": "{bad"] as [String: Any], "invalid_routing"),
      ("routingCheck", ["profile": "{bad", "target": "example.com"] as [String: Any], "invalid_routing"),
      ("routingEntries", ["rule": "domain:ru"] as [String: Any], "not_a_list_rule"),
      ("routingOverview", ["policyVersion": 2] as [String: Any], "policy_runtime_unsupported"),
      ("routingCheck", ["policyVersion": 2] as [String: Any], "policy_runtime_unsupported"),
      ("routingOverview", ["unknownField": 1] as [String: Any], "native_unavailable"),
      ("routingLists", ["unknownField": 1] as [String: Any], "native_unavailable"),
      ("routePlan", ["unknownField": 1] as [String: Any], "native_unavailable"),
      ("dnsDraft", ["profile": "not-an-object"] as [String: Any], "native_unavailable"),
      ("dnsCompose", ["original": profileObject] as [String: Any], "native_unavailable"),
      ("routingPresets", ["unknownField": 1] as [String: Any], "native_unavailable"),
      ("routingDraft", ["op": "unknown"] as [String: Any], "native_unavailable"),
      ("routingDraft", ["op": "undo", "before": [:], "after": [:], "changeId": "missing"] as [String: Any], "native_unavailable"),
    ] {
      do {
        _ = try await messenger.call(method, arguments: args)
        throw Failure(message: "\(method) unexpectedly succeeded for error case \(expectedCode)")
      } catch let failure as Failure where failure.message == "\(method): \(expectedCode)" {}
    }
    print("PASS macOS routing explain channel runs all nine elarni-domain operations without catalog and maps errors")
  }

  // A link is asked about by what it adds and from where; Cancel adds nothing, Add adds it once, and a link that adds
  // nothing is refused without a question.
  static func importQuestionCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-import-question-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.import-question-checks")
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime((controller, keychain)) {} }
    var asked: [(message: String, action: String)] = [], answer = false
    controller.confirmLinkAction = { message, action in asked.append((message, action)); return answer }
    func names() -> [String] {
      (store.snapshot()["subscriptions"] as! [[String: Any]]).flatMap { $0["nodes"] as! [[String: Any]] }.map { $0["name"] as! String }
    }
    let link = "socks://127.0.0.1:1080#Asked"
    await controller.processDeepLinks([link])
    guard asked.count == 1, asked[0].action == "Add",
          asked[0].message == "127.0.0.1\nSOCKS · Asked" else {
      throw Failure(message: "a server's link was asked about as \(asked)")
    }
    guard (store.snapshot()["subscriptions"] as! [[String: Any]]).isEmpty else { throw Failure(message: "Cancel added \(names())") }
    answer = true
    await controller.processDeepLinks([link])
    guard asked.count == 2, names() == ["Asked"] else { throw Failure(message: "Add added \(names()) after \(asked.count) questions") }
    // A routing profile in another link comes in as the one the question names, not as servers.
    await controller.processDeepLinks(["incy://import/" + Data(#"{"Name":"Asked routing","GlobalProxy":"true"}"#.utf8).base64EncodedString()])
    let profiles = (store.routing.snapshot()["profiles"] as? [[String: Any]] ?? []).compactMap { $0["name"] as? String }
    guard asked.count == 3, asked[2].message == "Asked routing", asked[2].action == "Import", profiles == ["Asked routing"], names() == ["Asked"] else {
      throw Failure(message: "a routing profile in another link gave \(profiles) after \(asked), \(messenger.notices)")
    }
    await controller.processDeepLinks(["elarni://connect?x=1"])
    guard asked.count == 3, messenger.notices.last?.hasPrefix("One or more client links could not be handled.") == true else {
      throw Failure(message: "a link that adds nothing was asked about, or not reported: \(asked), \(messenger.notices)")
    }
    print("PASS a link is asked about by what it adds and from where, and adds it once")
  }

  // directSources answers for the selected server under the saved settings and the routing of its subscription,
  // compiled as the extension compiles it; "not known" is nil, never an empty list, and one answer is kept.
  static func directSourcesCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-direct-sources-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer { defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1") }
    defaults.set(try JSONEncoder().encode(AppTunnelSettings.defaults), forKey: "ElarniTunnelSettingsV1")
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.direct-sources-checks")
    func importNode(_ link: String) async throws -> (subscription: String, node: String) {
      let id = try await store.registerProfiles(link)
      _ = try await store.refresh(id: id)
      let group = (store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == id }!
      return (id, (group["nodes"] as! [[String: Any]])[0]["id"] as! String)
    }
    let selected = try await importNode("socks://127.0.0.1:1080#Selected")
    let other = try await importNode("#hide-url: yes\nsocks://127.0.0.1:1081#Other")
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    func ids() async throws -> [String]? {
      guard let answer = try await messenger.callAny("directSources") as? [String: Any] else { return nil }
      return (answer["sources"] as? [[String: Any]])?.compactMap { $0["id"] as? String }
    }
    func sorted(_ value: Any?) throws -> Data { try JSONSerialization.data(withJSONObject: value ?? NSNull(), options: [.sortedKeys, .fragmentsAllowed]) }
    _ = try controller.subscriptionStore()
    guard try await ids() == nil else { throw Failure(message: "directSources answered without a selected server") }
    try store.commitSelection(nodeID: selected.node)

    func routing(_ name: String) throws -> String {
      let snapshot = try store.routing.importContent(#"{"Name":"\#(name)","DirectSites":["domain:example.com"],"# +
        #""RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#, selectedSubscriptionID: nil)
      return ((snapshot["profiles"] as? [[String: Any]])?.first { $0["name"] as? String == name }?["id"] as? String)!
    }
    _ = try store.routing.assign(subscriptionID: selected.subscription, profileID: try routing("Direct Fixture"))
    // The preview compiles what it compiled before it shared its payload with directSources.
    let outbound = try store.outbound(nodeID: selected.node)
    let routes = try store.routing.previewRoutes(subscriptionID: selected.subscription)
    let settings = AppTunnelSettings.defaults.applyingIPPreference("ipv6")
    // A stored server is a profile.
    let old: [String: Any] = ["profile": outbound, "socksPort": settings.socksPort, "runtime": settings.compilerRuntime,
      "packetBackend": "nativeTun2Proxy", "tunMtu": 1500, "routes": routes!, "preferredIp": "ipv6"]
    let compiled = try RoutingDomainDecoder.requestStatus("compileProfile", payload: old)
    guard let text = compiled.response?["configUtf8"] as? String else {
      throw Failure(message: "the fixture does not compile: \(String(describing: compiled.response))")
    }
    let expected = try JSONSerialization.jsonObject(with: Data(text.utf8))
    guard try sorted(store.compilePreview?()(outbound, routes, "ipv6")()) == sorted(expected) else {
      throw Failure(message: "the preview compile changed with the shared payload")
    }
    let request = try controller.directSourcesRequest(store: store)
    guard (request?["runtime"] as? [String: Any])?["udpSocketFlows"] as? Bool == true, request?["files"] is [String: Any] else {
      throw Failure(message: "the directSources request lacks the native backend's UDP socket flows or the files: \(String(describing: request))")
    }

    // A Direct rule of the selected server's routing; another server's routing has none. One request per state.
    let before = controller.directSourcesRequests
    let first = try await ids()
    guard first?.contains("rules") == true, try await ids() == first, controller.directSourcesRequests == before + 1 else {
      throw Failure(message: "the selected server's Direct rule: \(String(describing: first)), \(controller.directSourcesRequests - before) requests")
    }
    try store.commitSelection(nodeID: other.node)
    let plain = try await ids()
    guard let plain, !plain.contains("rules"), !plain.contains("perApp"), controller.directSourcesRequests == before + 2 else {
      throw Failure(message: "another server reused the answer or asked again: \(String(describing: plain))")
    }
    // A profile not assigned to the selected server's subscription changes nothing.
    _ = try routing("Unassigned Direct")
    guard try await ids() == plain, controller.directSourcesRequests == before + 2 else {
      throw Failure(message: "an unassigned routing profile changed the answer")
    }

    // Per-app routing: a direct target is perApp; server and proxy targets reach the compiler as the extension passes them.
    let apps = ["/Applications/A.app/", "/Applications/B.app/", "/Applications/C.app/"]
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": apps,
      "perAppTargets": [apps[0]: "node:\(selected.node)", apps[1]: "proxy:socks5://127.0.0.1:1080", apps[2]: "direct"]])
    guard try await ids()?.contains("perApp") == true else { throw Failure(message: "a direct per-app target is not perApp") }
    let runtime = try controller.directSourcesRequest(store: store)?["runtime"] as? [String: Any]
    let targets: [[String: Any]] = [["process": apps[0], "target": "server", "server": outbound],
      ["process": apps[1], "target": "proxy", "proxy": "socks5://127.0.0.1:1080"], ["process": apps[2], "target": "direct"]]
    guard try sorted(runtime?["perAppTargets"]) == sorted(targets), runtime?["udpSocketFlows"] == nil else {
      throw Failure(message: "per-app targets differ from the extension's: \(String(describing: runtime?["perAppTargets"]))")
    }

    // A compile the domain refuses, and a server whose keychain entry cannot be read: not known, and not kept.
    let reference = try store.outboundRef(nodeID: other.node)
    let saved = keychain.values[reference]
    keychain.values[reference] = Data(#"{"protocol":"unknown-fixture"}"#.utf8)
    let asked = controller.directSourcesRequests
    guard try await ids() == nil, try await ids() == nil, controller.directSourcesRequests == asked + 2 else {
      throw Failure(message: "a refused compile was not \"not known\" or was kept")
    }
    keychain.values.removeValue(forKey: reference)
    guard try await ids() == nil else { throw Failure(message: "an unreadable server was not \"not known\"") }
    keychain.values[reference] = saved
    guard try await ids()?.contains("perApp") == true else { throw Failure(message: "the answer did not come back") }
    // An answer this version does not read (another schema, an unknown certainty) is not known, and not kept.
    let unread: [[String: Any]] = [["schemaVersion": 2, "sources": [Any]()],
      ["schemaVersion": 1, "sources": [["id": "later", "certainty": "likely"]]]]
    for answer in unread {
      controller.directSourcesAnswer = nil
      controller.directSourcesDomain = { _ in answer }
      let asked = controller.directSourcesRequests
      guard try await messenger.callAny("directSources") == nil, try await messenger.callAny("directSources") == nil,
            controller.directSourcesRequests == asked + 2 else {
        throw Failure(message: "an answer this version does not read was given or kept: \(answer)")
      }
    }
    print("PASS directSources answers for the selected server's routing and per-app targets, keeps one answer, and says not known")
  }

  // Asking is advisory: before the catalog is open the answer is not known, and asking does not open it, since the
  // first open gives a fresh install its listener login and saves the settings.
  static func directSourcesFreshInstallCheck() async throws {
    let suite = "com.elarni.direct-sources-checks.\(UUID())"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-direct-sources-fresh-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.direct-sources-fresh-checks")
    let (messenger, controller) = channel(defaults, store)
    defer { withExtendedLifetime(controller) {} }
    guard try await messenger.callAny("directSources") == nil, controller.subscriptions == nil,
          defaults.data(forKey: "ElarniTunnelSettingsV1") == nil, keychain.values.isEmpty else {
      throw Failure(message: "directSources opened the catalog of a fresh install: settings saved " +
        "\(defaults.data(forKey: "ElarniTunnelSettingsV1") != nil), \(keychain.values.count) keychain entries")
    }
    print("PASS directSources does not open the catalog or set a fresh install up")
  }

  static func idlePerformanceAndCachingCheck(defaults: UserDefaults) async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-idle-\(UUID())")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    // 1. Unscheduled/never-fetched remote subscriptions omit moving `now` from snapshot()
    //    while remaining immediately due; scheduled subscriptions keep bit-identical nextRefreshAt.
    let store = try makeFixtureStore(in: dir)
    var clock = Date(timeIntervalSince1970: 1_767_225_600.123456)
    store.now = { clock }
    let unscheduledID = try store.register(urlText: "https://provider.example/feed")
    let snap1 = (store.snapshot()["subscriptions"] as? [[String: Any]])?.first { $0["id"] as? String == unscheduledID }
    guard snap1?["nextRefreshAt"] is NSNull else {
      throw Failure(message: "unscheduled subscription emitted non-null nextRefreshAt: \(String(describing: snap1?["nextRefreshAt"]))")
    }
    clock = clock.addingTimeInterval(15.75)
    let snap2 = (store.snapshot()["subscriptions"] as? [[String: Any]])?.first { $0["id"] as? String == unscheduledID }
    guard snap2?["nextRefreshAt"] is NSNull else {
      throw Failure(message: "unscheduled subscription emitted moving nextRefreshAt after clock advance")
    }
    guard store.dueSubscriptions().contains(unscheduledID), store.nextRefreshDate() == clock else {
      throw Failure(message: "unscheduled subscription lost immediate refresh scheduling")
    }

    let scheduledDir = dir.appendingPathComponent("scheduled")
    try FileManager.default.createDirectory(at: scheduledDir, withIntermediateDirectories: true)
    let wallNow = Date()
    let last = wallNow.addingTimeInterval(-600)
    let storedNext = wallNow.addingTimeInterval(3600)
    try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1,
      "subscriptions": [[
        "id": "sched",
        "providerName": "Scheduled",
        "sourceRef": "synthetic",
        "nodes": [],
        "status": "ready",
        "isLocal": false,
        "lastSuccessfulFetch": last.timeIntervalSinceReferenceDate,
        "refreshInterval": 4 * 3600,
        "refreshSchedule": [
          "nextRefreshAt": storedNext.timeIntervalSinceReferenceDate,
          "retryIndex": 0,
          "paused": false,
        ],
      ]],
    ]).write(to: scheduledDir.appendingPathComponent("subscriptions-v1.json"))
    let scheduledStore = try makeFixtureStore(in: scheduledDir)
    var scheduledClock = wallNow.addingTimeInterval(0.111111)
    scheduledStore.now = { scheduledClock }
    let firstNext = ((scheduledStore.snapshot()["subscriptions"] as? [[String: Any]])?.first)?["nextRefreshAt"] as? Double
    scheduledClock = scheduledClock.addingTimeInterval(5.123456)
    let secondNext = ((scheduledStore.snapshot()["subscriptions"] as? [[String: Any]])?.first)?["nextRefreshAt"] as? Double
    scheduledClock = scheduledClock.addingTimeInterval(37.987654)
    let thirdNext = ((scheduledStore.snapshot()["subscriptions"] as? [[String: Any]])?.first)?["nextRefreshAt"] as? Double
    guard let firstNext, firstNext == secondNext, firstNext == thirdNext else {
      throw Failure(message: "scheduled nextRefreshAt drifted across snapshots: \(String(describing: firstNext)), \(String(describing: secondNext)), \(String(describing: thirdNext))")
    }

    // 2. readOnlyMethods do not invoke scheduleMaintenance(), while startup and mutations do.
    let maintMessenger = ControlMessenger()
    let maintController = TunnelMethodChannel(messenger: maintMessenger, defaults: defaults,
      observesSystem: true, makeSubscriptions: { scheduledStore }, loadPreferences: { [] })
    defer { withExtendedLifetime(maintController) {} }
    for _ in 0..<200 where maintController.maintenanceScheduleCount == 0 {
      try await Task.sleep(for: .milliseconds(5))
    }
    maintController.pathMonitors.forEach { $0.cancel() }
    // Allow any already-enqueued path update Task to settle on MainActor before snapshotting count.
    try await Task.sleep(for: .milliseconds(25))
    guard maintController.maintenanceScheduleCount >= 1 else {
      throw Failure(message: "startup did not evaluate scheduleMaintenance()")
    }
    let beforeReadOnly = maintController.maintenanceScheduleCount
    for method in ["state", "subscriptions", "automationStatus", "tunnelSettings", "routingProfiles"] {
      _ = try await maintMessenger.call(method)
    }
    await Task.yield()
    guard maintController.maintenanceScheduleCount == beforeReadOnly else {
      throw Failure(message: "readOnlyMethods triggered scheduleMaintenance() (\(beforeReadOnly) -> \(maintController.maintenanceScheduleCount))")
    }
    _ = try await maintMessenger.call("renameSubscription", arguments: ["id": "sched", "name": "Renamed"])
    for _ in 0..<50 where maintController.maintenanceScheduleCount == beforeReadOnly {
      await Task.yield()
    }
    guard maintController.maintenanceScheduleCount == beforeReadOnly + 1 else {
      throw Failure(message: "mutation did not trigger scheduleMaintenance()")
    }

    // 3. loadManager() negative-caches notPrepared, does not cache transient errors,
    //    and invalidates on NEVPNConfigurationChange and mutations.
    var loadCalls = 0
    var failLoad = true
    var profiles: [NETunnelProviderManager] = []
    let cacheMessenger = ControlMessenger()
    let cacheController = TunnelMethodChannel(messenger: cacheMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { scheduledStore }, loadPreferences: {
        loadCalls += 1
        if failLoad { throw NSError(domain: NEVPNErrorDomain, code: 5) }
        return profiles
      })
    defer { withExtendedLifetime(cacheController) {} }
    do {
      _ = try await cacheMessenger.call("state")
      throw Failure(message: "transient preferences error was ignored")
    } catch let failure as Failure where failure.message == "state: vpn_configuration_failed" {}
    guard loadCalls == 1, !cacheController.managerMissing else {
      throw Failure(message: "transient load error polluted negative cache")
    }

    failLoad = false
    for _ in 0..<3 {
      let reply = try await cacheMessenger.call("state")
      guard reply["state"] as? String == "disconnected" else {
        throw Failure(message: "unexpected state without VPN profile: \(reply)")
      }
    }
    guard loadCalls == 2, cacheController.managerMissing else {
      throw Failure(message: "loadManager did not negative-cache notPrepared (loadCalls=\(loadCalls))")
    }

    let created = SwitchManager(plan: Data("{}".utf8))
    created.fixtureSession.fixtureStatus = .disconnected
    profiles = [created]
    cacheController.handleConfigurationChange()
    let afterChange = try await cacheMessenger.call("state")
    guard afterChange["state"] as? String == "disconnected", loadCalls == 3, cacheController.manager === created else {
      throw Failure(message: "handleConfigurationChange did not invalidate negative cache")
    }

    // Mutation also invalidates the negative cache without needing a configuration change notification.
    cacheController.manager = nil
    profiles = []
    _ = try await cacheMessenger.call("state")
    guard loadCalls == 4, cacheController.managerMissing else {
      throw Failure(message: "did not re-establish negative cache after clearing manager")
    }
    profiles = [created]
    _ = try await cacheMessenger.call("disconnect")
    guard loadCalls == 5, cacheController.manager === created, !cacheController.managerMissing else {
      throw Failure(message: "mutation did not invalidate negative cache (loadCalls=\(loadCalls))")
    }

    // 4. An in-flight empty preferences read must not overwrite a concurrent configuration-change invalidation.
    var suspendLoad = false
    var pendingReply: CheckedContinuation<[NETunnelProviderManager], Error>?
    var raceCalls = 0
    var raceProfiles: [NETunnelProviderManager] = []
    let raceMessenger = ControlMessenger()
    let raceController = TunnelMethodChannel(messenger: raceMessenger, defaults: defaults,
      observesSystem: false, makeSubscriptions: { scheduledStore }, loadPreferences: {
        raceCalls += 1
        if suspendLoad {
          suspendLoad = false
          return try await withCheckedThrowingContinuation { continuation in
            pendingReply = continuation
          }
        }
        return raceProfiles
      })
    defer { withExtendedLifetime(raceController) {} }
    suspendLoad = true
    let inflightState = Task { try await raceMessenger.call("state") }
    for _ in 0..<200 where pendingReply == nil {
      try await Task.sleep(for: .milliseconds(5))
    }
    guard let releaseEmpty = pendingReply else {
      throw Failure(message: "suspended preferences read did not start")
    }
    pendingReply = nil
    raceProfiles = [created]
    raceController.handleConfigurationChange()
    releaseEmpty.resume(returning: [])
    _ = try await inflightState.value
    guard !raceController.managerMissing else {
      throw Failure(message: "stale empty preferences read overwrote concurrent configuration change invalidation")
    }
    let discovered = try await raceMessenger.call("state")
    guard discovered["state"] as? String == "disconnected", raceCalls == 2, raceController.manager === created else {
      throw Failure(message: "next state poll after concurrent invalidation did not discover manager (raceCalls=\(raceCalls))")
    }

    // 5. Catalog recovery: if makeSubscriptions fails during startup, a later read-only poll that
    //    succeeds in opening the catalog must arm maintenance so due subscriptions still refresh.
    let recoverDir = dir.appendingPathComponent("recover")
    try FileManager.default.createDirectory(at: recoverDir, withIntermediateDirectories: true)
    let recoverStore = try makeFixtureStore(in: recoverDir)
    let recoverDueID = try recoverStore.register(urlText: "https://127.0.0.1:1/feed")
    var catalogReadable = false
    let recoverMessenger = ControlMessenger()
    let recoverController = TunnelMethodChannel(messenger: recoverMessenger, defaults: defaults,
      observesSystem: true, makeSubscriptions: {
        if !catalogReadable { throw SubscriptionError.invalidState }
        return recoverStore
      }, loadPreferences: { [] })
    defer { withExtendedLifetime(recoverController) {} }
    recoverController.automationSleep = { _ in }
    for _ in 0..<200 where recoverController.maintenanceScheduleCount == 0 {
      try await Task.sleep(for: .milliseconds(5))
    }
    recoverController.pathMonitors.forEach { $0.cancel() }
    try await Task.sleep(for: .milliseconds(25))
    let beforeRecoverChanged = recoverMessenger.subscriptionsChangedCount
    guard recoverStore.dueSubscriptions().contains(recoverDueID) else {
      throw Failure(message: "maintenance ran before catalog became readable")
    }
    catalogReadable = true
    _ = try await recoverMessenger.call("subscriptions")
    for _ in 0..<200 where recoverMessenger.subscriptionsChangedCount == beforeRecoverChanged {
      try await Task.sleep(for: .milliseconds(5))
    }
    guard recoverMessenger.subscriptionsChangedCount > beforeRecoverChanged, !recoverStore.dueSubscriptions().contains(recoverDueID) else {
      throw Failure(message: "recovered catalog did not arm maintenance refresh")
    }

    // 6. Clock correction: NSSystemClockDidChange replaces an already-armed future sleep with an immediate refresh.
    let clockDir = dir.appendingPathComponent("clock")
    try FileManager.default.createDirectory(at: clockDir, withIntermediateDirectories: true)
    var testClock = Date(timeIntervalSince1970: 1_800_000_000)
    try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1,
      "subscriptions": [[
        "id": "clock-sub",
        "providerName": "Clock",
        "sourceRef": "clock-ref",
        "nodes": [],
        "status": "ready",
        "isLocal": false,
        "lastSuccessfulFetch": testClock.addingTimeInterval(-600).timeIntervalSinceReferenceDate,
        "refreshInterval": 4 * 3600,
        "refreshSchedule": [
          "nextRefreshAt": testClock.addingTimeInterval(3600).timeIntervalSinceReferenceDate,
          "retryIndex": 0,
          "paused": false,
        ],
      ]],
    ]).write(to: clockDir.appendingPathComponent("subscriptions-v1.json"))
    var clockSecrets: [String: Data] = ["clock-ref": Data("https://127.0.0.1:1/feed".utf8)]
    func clockKey(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as! String }
    let clockAccess = SubscriptionSecretAccess(add: { query, _ in
      clockSecrets[clockKey(query)] = (query as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
    }, copy: { query, output in
      guard let data = clockSecrets[clockKey(query)] else { return errSecItemNotFound }
      output?.pointee = data as CFData; return errSecSuccess
    }, update: { query, attributes in
      clockSecrets[clockKey(query)] = (attributes as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
    }, delete: { query in clockSecrets.removeValue(forKey: clockKey(query)); return errSecSuccess },
      accessGroup: { "TEST.com.elarni.clock-checks" })
    let clockStore = try SubscriptionStore(directory: clockDir,
      routing: RoutingStore(directory: clockDir.appendingPathComponent("routing")), secretAccess: clockAccess.withCatalogKey())
    clockStore.now = { testClock }
    var sleepDelays: [Double] = []
    let clockMessenger = ControlMessenger()
    let clockController = TunnelMethodChannel(messenger: clockMessenger, defaults: defaults,
      observesSystem: true, makeSubscriptions: { clockStore }, loadPreferences: { [] })
    defer { withExtendedLifetime(clockController) {} }
    clockController.maintenanceNow = { testClock }
    clockController.automationSleep = { delay in
      sleepDelays.append(delay)
      if delay > 1 {
        try await Task.sleep(for: .seconds(60))
      }
    }
    for _ in 0..<200 where sleepDelays.isEmpty {
      try await Task.sleep(for: .milliseconds(5))
    }
    clockController.pathMonitors.forEach { $0.cancel() }
    try await Task.sleep(for: .milliseconds(25))
    let beforeClockChanged = clockMessenger.subscriptionsChangedCount
    guard sleepDelays.last.map({ $0 > 1800 }) == true, clockStore.dueSubscriptions().isEmpty else {
      throw Failure(message: "clock test did not arm future maintenance timer (delays=\(sleepDelays))")
    }
    // Jump clock backward 30 days so the ahead-of-clock schedule is immediately due.
    testClock = testClock.addingTimeInterval(-30 * 86400)
    clockController.handleSystemClockChange()
    for _ in 0..<200 where clockMessenger.subscriptionsChangedCount == beforeClockChanged {
      try await Task.sleep(for: .milliseconds(5))
    }
    guard sleepDelays.contains(where: { $0 == 0 }), clockMessenger.subscriptionsChangedCount > beforeClockChanged else {
      throw Failure(message: "clock correction did not replace future timer with immediate refresh (delays=\(sleepDelays))")
    }
    print("PASS idle maintenance guard, loadManager negative cache, clock/catalog recovery, and stable nextRefreshAt snapshots")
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
    // The saved settings of an install, and whether its listeners ask for a login once it has opened.
    let installs: [(String, String?, Bool)] = [
      ("a fresh install", nil, true),
      ("an upgraded install", #"{"xrayTunEnabled":false}"#, false),
      ("an install that turned the login off", #"{"inboundAuthEnabled":false,"tcpMaxConnections":"many"}"#, false),
      ("an install whose choice is refused", #"{"inboundAuthEnabled":"on","socksPort":20891}"#, true),
      ("an install whose settings are cut short", #"{"inboundAuthEnabled":fal"#, true),
    ]
    for (name, text, expected) in installs {
      let suite = "com.elarni.login-checks.\(UUID())"
      let defaults = UserDefaults(suiteName: suite)!
      defer { defaults.removePersistentDomain(forName: suite) }
      let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-login-control-\(UUID())")
      defer { try? FileManager.default.removeItem(at: directory) }
      if let text { defaults.set(Data(text.utf8), forKey: "ElarniTunnelSettingsV1") }
      let store = try SubscriptionStore(directory: directory,
        routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets.withCatalogKey())
      let (messenger, controller) = channel(defaults, store)
      defer { withExtendedLifetime(controller) {} }
      let settings = try await messenger.call("tunnelSettings")
      let required = settings["inboundAuthEnabled"] as? Bool == true && settings["inboundCredentialsConfigured"] as? Bool == true
      guard required == expected else {
        throw Failure(message: "the listeners of \(name) \(expected ? "take no login" : "changed")")
      }
      if expected {
        let login = try store.inboundCredentials(ref: try requiredRef(controller.settingsStore.current.inboundCredentialRef))
        guard [login["username"], login["password"]].allSatisfy({ $0?.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil }) else {
          throw Failure(message: "the generated login of \(name)")
        }
      }
      // Settings shows the saved login so apps can be set up with it.
      let shown = try await messenger.call("inboundCredentials")
      let saved = try controller.settingsStore.current.inboundCredentialRef.map { try store.inboundCredentials(ref: $0) } ?? [:]
      guard shown as NSDictionary == saved as NSDictionary else {
        throw Failure(message: "the app shows a login other than the saved one")
      }
    }
    print("PASS listeners require a generated login on a fresh install and where that choice was refused; others stay as they were")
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
        routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets.withCatalogKey())
    }
    let store = try open(directory)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate); try store.finishPublication(candidate)
    }
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#First\nsocks://127.0.0.1:1081#Second")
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
    let (messenger, controller) = channel(defaults, store, manager)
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
    let (recoveredMessenger, recoveredController) = channel(defaults, recovered, recoveredManager)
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
    let (quarantinedMessenger, quarantinedController) = channel(defaults, store, quarantined)
    defer { withExtendedLifetime(quarantinedController) {} }
    _ = try await quarantinedMessenger.call("disconnect")
    guard quarantined.fixtureSession.status == .disconnected, !quarantined.isOnDemandEnabled else {
      throw Failure(message: "Stop failed while the provider was quarantined")
    }
    print("PASS Stop disables On Demand and stops a quarantined provider")

    // These replies mean the provider kept the previous plan running.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let refused = SwitchManager(plan: candidate)
    let (refusedMessenger, refusedController) = channel(defaults, store, refused)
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
    let (restartingMessenger, restartingController) = channel(defaults, store, restarting)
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
    let (demandingMessenger, demandingController) = channel(defaults, store, demanding)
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
    await record("untrustedWiFiCheck") { try await untrustedWiFiCheck(store: store, defaults: defaults, plan: candidate) }
    await record("shortcutConnectionCheck") { try await shortcutConnectionCheck(store: store, defaults: defaults, plan: candidate) }
    // Back on the second server's plan, clearing the first server's preference changes no running plan,
    // which this fixture could not validate without the core helper.
    try store.commitSelection(nodeID: second)
    let resetting = SwitchManager(plan: candidate)
    let (resettingMessenger, resettingController) = channel(defaults, store, resetting)
    defer { withExtendedLifetime(resettingController) {} }
    _ = try await resettingMessenger.call("state")
    _ = try await store.setNodeIPPreference(nodeID: first, preference: nil)
    currentCheck = "pingChecks"
    try await pingChecks(store: store, defaults: defaults)
    await record("fixedAutomationSelectionCheck") { try await fixedAutomationSelectionCheck(store: store, defaults: defaults, plan: candidate, pinned: second, other: first) }
    await record("refusedAutomaticSwitchCheck") { try await refusedAutomaticSwitchCheck(store: store, defaults: defaults, nodes: [first, second]) }
    await record("failedSampleCheck") { try await failedSampleCheck(store: store, defaults: defaults, nodes: [first, second]) }
    await record("probeSpacingCheck") { try await probeSpacingCheck(store: store, defaults: defaults, nodes: [first, second]) }
    await record("restoringSwitchCheck") { try await restoringSwitchCheck(store: store, defaults: defaults, nodes: [first, second]) }
    await record("restoringSwitchEdgeCasesCheck") { try await restoringSwitchEdgeCasesCheck(store: store, defaults: defaults, nodes: [first, second]) }
    await record("extensionVersionCheck") { try await extensionVersionCheck(store: store, defaults: defaults, plan: candidate) }
    await record("perAppTargetUnresolvedCheck") { try await perAppTargetUnresolvedCheck(store: store, defaults: defaults, plan: candidate) }
    await record("stateDuringAutomaticWorkCheck") { try await stateDuringAutomaticWorkCheck(store: store, defaults: defaults, plan: candidate) }
    await record("waitingChangeCheck") { try await waitingChangeCheck(store: store, defaults: defaults, plan: candidate) }
    await record("stoppedCoreCheck") { try await stoppedCoreCheck(store: store, defaults: defaults, plan: candidate) }
    await record("lostBridgeRecoveryCheck") { try await lostBridgeRecoveryCheck(store: store, defaults: defaults, plan: candidate) }
    await record("bridgeLostSwitchCheck") { try await bridgeLostSwitchCheck(store: store, defaults: defaults, nodes: [first, second]) }
  }

  // A recovery round measures servers for up to a minute; the window reads its state every second.
  static func stateDuringAutomaticWorkCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data) async throws {
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: plan)
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    var measuring = false, finish: CheckedContinuation<Void, Never>?
    let round = Task { @MainActor in
      try await controller.commands.perform(automatic: true) {
        measuring = true
        await withCheckedContinuation { finish = $0 }
      }
    }
    while !measuring { await Task.yield() }
    var answer: String?
    let read = Task { @MainActor in answer = try await messenger.call("state")["state"] as? String }
    for _ in 0..<200 where answer == nil { try await Task.sleep(for: .milliseconds(5)) }
    let early = answer
    finish?.resume()
    try await round.value
    try await read.value
    guard early == "connected" else { throw Failure(message: "a state read waited for automatic work: \(early ?? "no answer")") }
    print("PASS the window's state read does not wait for a recovery round")
  }

  // The window is told of a change that waits behind a recovery round, and of nothing else.
  static func waitingChangeCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data) async throws {
    guard let node = store.selectedNodeID() else { throw Failure(message: "waiting change fixture") }
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: plan)
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    func favorite(_ value: Bool) async throws {
      _ = try await messenger.call("setNodeFavorite", arguments: ["nodeId": node, "favorite": value])
    }
    // Holds the command queue as a round that measures servers does, while `during` runs.
    func round(_ during: () async throws -> Void) async throws {
      var measuring = false, finish: CheckedContinuation<Void, Never>?
      let round = Task { @MainActor in
        try await controller.commands.perform(automatic: true) {
          measuring = true
          await withCheckedContinuation { finish = $0 }
        }
      }
      while !measuring { await Task.yield() }
      let outcome: Result<Void, Error>
      do { outcome = .success(try await during()) } catch { outcome = .failure(error) }
      finish?.resume()
      try await round.value
      try outcome.get()
    }

    try await favorite(true)
    guard messenger.waits.isEmpty else { throw Failure(message: "a change that applied at once waited: \(messenger.waits)") }
    var change: Task<Void, Error>?
    try await round {
      _ = try await messenger.call("state")
      guard messenger.waits.isEmpty else { throw Failure(message: "a state read or the round itself waited: \(messenger.waits)") }
      change = Task { @MainActor in try await favorite(false) }
      for _ in 0..<200 where messenger.waits.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
      guard messenger.waits == [true] else { throw Failure(message: "a waiting change was not told: \(messenger.waits)") }
    }
    try await change?.value
    guard messenger.waits == [true, false] else { throw Failure(message: "the wait did not end: \(messenger.waits)") }
    print("PASS the window hears of a change that waits behind a recovery round, and of its turn")
  }

  // A server whose sample failed is out of the round, so its other samples would only hold the round up.
  static func failedSampleCheck(store: SubscriptionStore, defaults: UserDefaults, nodes: [String]) async throws {
    guard let current = store.selectedNodeID(), let other = nodes.first(where: { $0 != current }) else {
      throw Failure(message: "failed sample fixture")
    }
    let settings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(settings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
      "policy": "lowestLatency", "subscriptionID": try store.subscriptionID(nodeID: current), "nodeIDs": [current, other],
      "targets": [["id": "one", "url": "https://one.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
    var clock = 0.0
    controller.automationNow = { clock }
    controller.automationSleep = { clock += $0 }
    controller.automation.pathChanged("fixture", available: true, now: clock)
    var samples = 0
    controller.automationProbe = { _ in
      samples += 1
      throw AutomationFailure.endpointFailure
    }
    do { try await controller.selectAutomatically(current: try controller.automationContext(nodeID: current), healthy: true) }
    catch AutomationFailure.exhaustedCandidates {}
    guard controller.automationCandidateFailures[other] == AutomationFailure.endpointFailure.rawValue else {
      throw Failure(message: "the round did not measure the other server: \(controller.automationCandidateFailures)")
    }
    guard samples == 2 else { throw Failure(message: "a server was sampled again after a failed sample: \(samples) samples of 2 servers") }
    print("PASS a failed sample ends that server's measurement in a recovery round")
  }

  // Shared ProbeStartSpacing spaces activeHealth targets and carries into selectAutomatically and manual probes.
  static func probeSpacingCheck(store: SubscriptionStore, defaults: UserDefaults, nodes: [String]) async throws {
    guard let current = store.selectedNodeID(), let other = nodes.first(where: { $0 != current }) else {
      throw Failure(message: "probe spacing fixture")
    }
    let settings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(settings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data()), messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
      "policy": "lowestLatency", "subscriptionID": try store.subscriptionID(nodeID: current), "nodeIDs": [current, other],
      "targets": [["id": "one", "url": "https://one.invalid/", "expectedStatus": 204, "expectedBody": ""],
                  ["id": "two", "url": "https://two.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
    try await controller.commands.perform {}
    await Task.yield()
    var clock = 10.0, starts: [Double] = []
    controller.automationNow = { clock }
    controller.automationSleep = { seconds in
      try Task.checkCancellation()
      if seconds > 1 { try await Task.sleep(for: .seconds(seconds)); return }
      clock += seconds
    }
    controller.automation.pathChanged("fixture", available: true, now: clock)
    let ctx = try controller.automationContext(nodeID: current)
    manager.fixtureSession.providerState = "connected"
    manager.fixtureSession.configurationDigest = Data(SHA256.hash(data: ctx.plan)).base64EncodedString()
    controller.automationProbe = { _ in
      starts.append(clock)
      throw RunnerProbeFailure(details: ["code": "timeout", "stage": "target_request"])
    }
    do { _ = try await controller.activeHealth(ctx) } catch AutomationFailure.endpointFailure {}
    guard starts.count == 2, starts[1] - starts[0] >= 0.5 - 1e-6 else {
      throw Failure(message: "activeHealth targets were not spaced by 0.5 s: \(starts)")
    }
    do { try await controller.selectAutomatically(current: try controller.automationContext(nodeID: current), healthy: true) }
    catch AutomationFailure.exhaustedCandidates {}
    guard starts.count >= 3, starts[2] - starts[1] >= 0.5 - 1e-6 else {
      throw Failure(message: "selectAutomatically did not inherit activeHealth probeStarts spacing: \(starts)")
    }
    let beforeManual = clock
    try await controller.spaceProbe(current)
    guard clock - starts[2] >= 0.5 - 1e-6, clock > beforeManual else {
      throw Failure(message: "shared probeStarts did not space follow-up probe: before=\(beforeManual) after=\(clock)")
    }
    // Fast health success followed by two transfer attempts on the same candidate must space all three starts.
    let previous = try controller.automationContext(nodeID: current)
    let candidate = try controller.automationContext(nodeID: other)
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": previous.plan]
    manager.fixtureSession.configurationDigest = Data(SHA256.hash(data: candidate.plan)).base64EncodedString()
    var transferStarts: [Double] = []
    clock = 20.0
    controller.automationProbe = { _ in
      transferStarts.append(clock)
      return (12.0, [], [:])
    }
    controller.automationTransferProbe = { _ in
      transferStarts.append(clock)
      return ["verdict": transferStarts.count == 2 ? "stalled" : "ok"]
    }
    defer { try? store.commitSelection(nodeID: current) }
    try await controller.commands.perform(automatic: true) {
      try await controller.replaceAutomatically(candidate, previousHealthy: false, checkTransfer: true)
    }
    guard transferStarts.count == 3,
          transferStarts[1] - transferStarts[0] >= 0.5 - 1e-6,
          transferStarts[2] - transferStarts[1] >= 0.5 - 1e-6 else {
      throw Failure(message: "automaticTransfer did not space after activeHealth and across targets: \(transferStarts)")
    }
    print("PASS shared ProbeStartSpacing spaces activeHealth targets, selectAutomatically, automaticTransfer, and manual probes")
  }

  // A failed switch puts the previous server back under the mark that an interrupted switch leaves
  // in the catalog. A call that arrives meanwhile, as the window's state read every second, must
  // not take it for an interruption: that stops the tunnel and saves a Stop nobody gave.
  static func restoringSwitchCheck(store: SubscriptionStore, defaults: UserDefaults, nodes: [String]) async throws {
    guard let current = store.selectedNodeID(), let other = nodes.first(where: { $0 != current }) else {
      throw Failure(message: "restoring switch fixture")
    }
    // Holds the way back at its last step, the save of the previous plan, and sends a state read.
    func readDuringWayBack(_ label: String, manager: SwitchManager, controller: TunnelMethodChannel, messenger: ControlMessenger,
                           expected: String, work: @escaping @MainActor () async throws -> Void) async throws {
      let session = manager.fixtureSession
      let stops = session.stops, switches = session.switches
      manager.pauseSave = true
      var outcome: String?
      let switching = Task { @MainActor in
        do { try await work(); outcome = "no failure" }
        catch { outcome = (error as? Failure)?.message ?? String(describing: error) }
      }
      for _ in 0..<400 where manager.pendingSave == nil && outcome == nil { try await Task.sleep(for: .milliseconds(5)) }
      guard manager.pendingSave != nil, store.runtimeReconciliationRequired else {
        let reached = "\(outcome ?? "no end"), \(session.switches - switches) switches, " +
          "\(manager.pendingSave == nil ? "no save held" : "a save held"), mark \(store.runtimeReconciliationRequired)"
        manager.pauseSave = false
        manager.resumeSave()
        await switching.value
        throw Failure(message: "\(label) fixture: the way back did not reach its save: \(reached)")
      }
      var reply: [String: Any]?, refused: Error?
      let read = Task { @MainActor in
        do { reply = try await messenger.call("state") } catch { refused = error }
      }
      for _ in 0..<50 { await Task.yield() }
      let held = (controller.commands.intent == .connected ? "" : "the saved intent became Stop; ") +
        (session.stops == stops ? "" : "the tunnel was stopped; ")
      manager.resumeSave()
      await switching.value
      await read.value
      let after = try await messenger.call("state")
      guard held.isEmpty, outcome == expected, refused == nil,
            reply?["state"] as? String == "connected", after["state"] as? String == "connected",
            after["connectionIntent"] as? String == "connected", session.stops == stops, session.fixtureStatus == .connected,
            !store.runtimeReconciliationRequired, store.selectedNodeID() == current else {
        throw Failure(message: "a call during the way back of \(label) did not leave the tunnel alone: \(held)" +
          "the switch ended with \(outcome ?? "no end"), the read with \(reply?["state"] ?? String(describing: refused)), " +
          "then state \(after["state"] ?? "nil"), intent \(after["connectionIntent"] ?? "nil"), " +
          "\(session.stops - stops) stops, mark \(store.runtimeReconciliationRequired)")
      }
    }

    // A switch the user asked for: the provider takes the new plan, the system refuses to save it.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let asked = SwitchManager(plan: Data("{}".utf8))
    asked.saveError = NSError(domain: NEVPNErrorDomain, code: 5)
    let (askedMessenger, askedController) = channel(defaults, store, asked)
    defer { withExtendedLifetime(askedController) {} }
    // The provider runs the selected server's plan, so the other server's is another plan to save.
    (asked.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload":
      try askedController.makePlan(secretRef: store.outboundRef(nodeID: current),
        routingRevision: store.routing.runtimeRevision(subscriptionID: store.subscriptionID(nodeID: current)))]
    try await readDuringWayBack("a switch the user asked for", manager: asked, controller: askedController,
      messenger: askedMessenger, expected: "selectNode: node_switch_failed_restored") {
      _ = try await askedMessenger.call("selectNode", arguments: ["id": other])
    }

    // An automatic switch: the fixture provider takes the plan and then reports no running core,
    // so the new server fails its check after it took the traffic.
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
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
      "policy": "orderedFallback", "subscriptionID": try store.subscriptionID(nodeID: current), "nodeIDs": [current, other],
      "targets": [["id": "one", "url": "https://one.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
    let running = try controller.automationContext(nodeID: current).plan
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": running]
    controller.automation.pathChanged("fixture", available: true, now: 0)
    try await readDuringWayBack("an automatic switch", manager: manager, controller: controller, messenger: messenger,
      expected: String(describing: AutomationFailure.replacementRestored)) {
      try await controller.commands.perform(automatic: true) {
        try await controller.replaceAutomatically(controller.automationContext(nodeID: other), previousHealthy: false)
      }
    }
    print("PASS a call while a failed switch puts the previous server back leaves the tunnel alone")
  }

  // Edge cases while a switch is restoring or publishing:
  // 1. A state read waiting on a failed automatic switch's rollback returns once rollback ends,
  //    without waiting for the rest of the recovery round.
  // 2. A Disconnect arriving while a state read waits on a rollback is not cancelled by the waking read.
  // 3. A state read during an open selection publication does not attribute the candidate's stall to the old server.
  // The window hears that a change waits from the rollback on, and until the round is over.
  static func restoringSwitchEdgeCasesCheck(store: SubscriptionStore, defaults: UserDefaults, nodes: [String]) async throws {
    guard let current = store.selectedNodeID(), let other = nodes.first(where: { $0 != current }) else {
      throw Failure(message: "restoring edge case fixture")
    }
    let keptIntent = defaults.object(forKey: "ElarniConnectionIntentV1")
    let keptSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(keptIntent, forKey: "ElarniConnectionIntentV1")
      defaults.set(keptSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }

    // 1. Rollback finishes while the rest of the automatic round keeps running.
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let roundManager = SwitchManager(plan: Data("{}".utf8))
    let (roundMessenger, roundController) = channel(defaults, store, roundManager)
    defer { withExtendedLifetime(roundController) {} }
    _ = try await roundMessenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
      "policy": "orderedFallback", "subscriptionID": try store.subscriptionID(nodeID: current), "nodeIDs": [current, other],
      "targets": [["id": "one", "url": "https://one.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
    let running = try roundController.automationContext(nodeID: current).plan
    (roundManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": running]
    roundController.automation.pathChanged("fixture", available: true, now: 0)
    roundManager.pauseSave = true
    var holdRound: CheckedContinuation<Void, Never>?
    var roundStillRunning = false
    let round = Task { @MainActor in
      try await roundController.commands.perform(automatic: true) {
        do { try await roundController.replaceAutomatically(roundController.automationContext(nodeID: other), previousHealthy: false) }
        catch AutomationFailure.replacementRestored {}
        roundStillRunning = true
        await withCheckedContinuation { holdRound = $0 }
        roundStillRunning = false
      }
    }
    for _ in 0..<400 where roundManager.pendingSave == nil { try await Task.sleep(for: .milliseconds(5)) }
    guard roundManager.pendingSave != nil, store.runtimeReconciliationRequired else {
      roundManager.resumeSave(); holdRound?.resume(); _ = try? await round.value
      throw Failure(message: "automatic rollback did not reach its save")
    }
    var stateReply: String?
    let readDuringRound = Task { @MainActor in stateReply = try await roundMessenger.call("state")["state"] as? String }
    for _ in 0..<50 { await Task.yield() }
    let waitsOfRead = roundMessenger.waits
    let changeDuringRound = Task { @MainActor in
      _ = try await roundMessenger.call("setNodeFavorite", arguments: ["nodeId": current, "favorite": false])
    }
    for _ in 0..<50 { await Task.yield() }
    let waitsOfRollback = roundMessenger.waits
    roundManager.resumeSave()
    for _ in 0..<400 where stateReply == nil { try await Task.sleep(for: .milliseconds(5)) }
    let answeredWhileRoundHeld = stateReply == "connected" && roundStillRunning
    for _ in 0..<50 { await Task.yield() }
    let waitsOfRound = roundMessenger.waits
    holdRound?.resume()
    try await round.value
    try await readDuringRound.value
    try await changeDuringRound.value
    guard waitsOfRead.isEmpty, waitsOfRollback == [true], waitsOfRound == [true], roundMessenger.waits == [true, false] else {
      throw Failure(message: "a change during a rollback: \(waitsOfRead) for a read, \(waitsOfRollback) in the rollback, " +
        "\(waitsOfRound) in the rest of the round, \(roundMessenger.waits) after it")
    }
    guard answeredWhileRoundHeld else {
      throw Failure(message: "state read after rollback waited for the rest of the recovery round: state=\(stateReply ?? "nil"), held=\(roundStillRunning)")
    }

    // 2. Disconnect arriving while a state read waits on a rollback must not be cancelled by the waking read.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let stopManager = SwitchManager(plan: Data("{}".utf8))
    stopManager.saveError = NSError(domain: NEVPNErrorDomain, code: 5)
    stopManager.pauseSave = true
    let (stopMessenger, stopController) = channel(defaults, store, stopManager)
    defer { withExtendedLifetime(stopController) {} }
    (stopManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": running]
    let failingSwitch = Task { @MainActor in
      _ = try? await stopMessenger.call("selectNode", arguments: ["id": other])
    }
    for _ in 0..<400 where stopManager.pendingSave == nil { try await Task.sleep(for: .milliseconds(5)) }
    guard stopManager.pendingSave != nil, store.runtimeReconciliationRequired else {
      stopManager.resumeSave(); await failingSwitch.value
      throw Failure(message: "manual rollback did not reach its save")
    }
    var readError: Error?
    let waitingRead = Task { @MainActor in
      do { _ = try await stopMessenger.call("state") } catch { readError = error }
    }
    for _ in 0..<50 { await Task.yield() }
    var stopError: Error?
    let stopCall = Task { @MainActor in
      do { _ = try await stopMessenger.call("disconnect") } catch { stopError = error }
    }
    for _ in 0..<50 { await Task.yield() }
    stopManager.resumeSave()
    await failingSwitch.value
    await stopCall.value
    await waitingRead.value
    let afterStop = try await stopMessenger.call("state")
    // Stop supersedes pending tasks (so the waiting state read may either succeed or be cancelled),
    // but the waking state read must never cancel Stop's own reconciliation.
    let readOk = readError == nil || (readError as? Failure)?.message == "state: operation_cancelled"
    guard stopError == nil, readOk, !store.runtimeReconciliationRequired,
          afterStop["state"] as? String == "disconnected",
          stopManager.fixtureSession.fixtureStatus == .disconnected,
          stopController.commands.intent == .disconnected else {
      throw Failure(message: "disconnect during rollback was disrupted: stopError=\(String(describing: stopError)), readError=\(String(describing: readError)), mark=\(store.runtimeReconciliationRequired)")
    }

    // 3. A state read while a selection publication is open must not attribute provider stall to the old node.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let pubManager = SwitchManager(plan: running)
    pubManager.fixtureSession.providerState = "connected"
    pubManager.fixtureSession.transferStalled = true
    pubManager.fixtureSession.configurationDigest = Data(SHA256.hash(data: running)).base64EncodedString()
    let (pubMessenger, pubController) = channel(defaults, store, pubManager)
    defer { withExtendedLifetime(pubController) {} }
    try store.beginSelectionPublication()
    defer { if store.publicationInProgress { try? store.rollbackPublication() } }
    let beforeHealthAt = pubController.automation.healthAt
    _ = try await pubMessenger.call("state")
    guard pubController.automation.healthAt == beforeHealthAt else {
      throw Failure(message: "state read during an open publication attributed transferStalled to the old server")
    }
    try store.rollbackPublication()

    // 4. An in-flight metrics reply carrying a rolled-back candidate's digest arriving AFTER rollback
    //    must not apply transferPassed/transferStalled to the restored previous server, whereas a
    //    reply from the restored server, a legitimately divergent kept plan, or an empty digest must.
    let candidatePlan = try pubController.makePlan(secretRef: store.outboundRef(nodeID: other),
      routingRevision: store.routing.runtimeRevision(subscriptionID: store.subscriptionID(nodeID: other)))
    let currentDigest = Data(SHA256.hash(data: running)).base64EncodedString()
    let candidateDigest = Data(SHA256.hash(data: candidatePlan)).base64EncodedString()
    guard currentDigest != candidateDigest else { throw Failure(message: "distinct digests fixture") }
    // Run an actual failed switch to `other` that rolls back to `current`.
    pubManager.saveError = NSError(domain: NEVPNErrorDomain, code: 5)
    var rollbackFixtureFailed = false
    do { _ = try await pubMessenger.call("selectNode", arguments: ["id": other]) } catch { rollbackFixtureFailed = true }
    guard rollbackFixtureFailed else { throw Failure(message: "expected selectNode rollback fixture to fail") }
    guard store.selectedNodeID() == current, !store.runtimeReconciliationRequired else {
      throw Failure(message: "rollback fixture did not restore selected node cleanly")
    }
    let serverKey = pubController.stallServer(current)
    // Establish a stall hold on the current server (one restart already spent on this stall).
    _ = pubController.automation.transferRead(server: serverKey, session: "fixture:1", stalled: true, passed: false, now: 10)
    guard pubController.automation.restartForStall(server: serverKey) else { throw Failure(message: "first stall restart expected") }
    guard !pubController.automation.restartForStall(server: serverKey) else { throw Failure(message: "hold expected after first stall restart") }
    // A late reply from rolled-back candidate B with transferPassed=true arrives after rollback restored A.
    pubManager.fixtureSession.transferStalled = false
    pubManager.fixtureSession.transferPassed = true
    pubManager.fixtureSession.configurationDigest = candidateDigest
    _ = try await pubMessenger.call("state")
    guard !pubController.automation.restartForStall(server: serverKey) else {
      throw Failure(message: "a late reply from a rolled-back candidate cleared the restored server's stall hold")
    }
    // A reply whose digest diverges for a legitimate reason (e.g. a kept plan after refresh or a moved
    // routing revision, NOT a rolled-back candidate) MUST still apply transferRead.
    pubManager.fixtureSession.configurationDigest = Data(SHA256.hash(data: Data("kept-running-plan".utf8))).base64EncodedString()
    _ = try await pubMessenger.call("state")
    guard pubController.automation.restartForStall(server: serverKey) else {
      throw Failure(message: "a reply from a legitimately divergent kept plan did not clear the stall hold")
    }
    // Re-arm the stall hold and verify an omitted/empty configurationDigest still applies transferRead.
    _ = pubController.automation.transferRead(server: serverKey, session: "fixture:1", stalled: true, passed: false, now: 20)
    guard !pubController.automation.restartForStall(server: serverKey) else { throw Failure(message: "hold expected before empty-digest check") }
    pubManager.fixtureSession.configurationDigest = nil
    _ = try await pubMessenger.call("state")
    guard pubController.automation.restartForStall(server: serverKey) else {
      throw Failure(message: "a reply with no configurationDigest did not clear the stall hold")
    }
    // Re-arm and verify a matching reply from server A itself clears the hold as well.
    _ = pubController.automation.transferRead(server: serverKey, session: "fixture:1", stalled: true, passed: false, now: 30)
    guard !pubController.automation.restartForStall(server: serverKey) else { throw Failure(message: "hold expected before matching-digest check") }
    pubManager.fixtureSession.configurationDigest = currentDigest
    _ = try await pubMessenger.call("state")
    guard pubController.automation.restartForStall(server: serverKey) else {
      throw Failure(message: "a matching reply from the selected server did not clear its stall hold")
    }

    // 5. Connect arriving during a rollback followed by Disconnect must be superseded by Disconnect,
    //    never queueing behind Disconnect to bring the VPN back up after Stop.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let raceManager = SwitchManager(plan: Data("{}".utf8))
    raceManager.fixtureSession.startable = true
    raceManager.saveError = NSError(domain: NEVPNErrorDomain, code: 5)
    raceManager.pauseSave = true
    let (raceMessenger, raceController) = channel(defaults, store, raceManager)
    defer { withExtendedLifetime(raceController) {} }
    (raceManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": running]
    let rollingSwitch = Task { @MainActor in
      _ = try? await raceMessenger.call("selectNode", arguments: ["id": other])
    }
    for _ in 0..<400 where raceManager.pendingSave == nil { try await Task.sleep(for: .milliseconds(5)) }
    guard raceManager.pendingSave != nil, store.runtimeReconciliationRequired else {
      raceManager.resumeSave(); await rollingSwitch.value
      throw Failure(message: "connect-vs-stop rollback did not reach its save")
    }
    var connectError: Error?
    let queuedConnect = Task { @MainActor in
      do { _ = try await raceMessenger.call("connect") } catch { connectError = error }
    }
    for _ in 0..<50 { await Task.yield() }
    var disconnectError: Error?
    let laterDisconnect = Task { @MainActor in
      do { _ = try await raceMessenger.call("disconnect") } catch { disconnectError = error }
    }
    for _ in 0..<50 { await Task.yield() }
    raceManager.resumeSave()
    await rollingSwitch.value
    await laterDisconnect.value
    await queuedConnect.value
    guard disconnectError == nil,
          (connectError as? Failure)?.message == "connect: operation_cancelled",
          raceManager.fixtureSession.starts == 0,
          raceManager.fixtureSession.fixtureStatus == .disconnected,
          raceController.commands.intent == .disconnected,
          !store.runtimeReconciliationRequired else {
      throw Failure(message: "older Connect superseded later Disconnect during rollback: disconnectError=\(String(describing: disconnectError)), connectError=\(String(describing: connectError)), starts=\(raceManager.fixtureSession.starts), status=\(raceManager.fixtureSession.fixtureStatus.rawValue), intent=\(String(describing: raceController.commands.intent))")
    }
    print("PASS rollback waiters, Connect-vs-Stop ordering, and digest-bound transfer verdicts stay consistent")
  }

  // The provider keeps its routes when its core stops by itself and the system says reasserting,
  // as during a server switch. The app reads the provider to tell them apart.
  static func stoppedCoreCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data) async throws {
    let kept = defaults.object(forKey: "ElarniConnectionIntentV1")
    defer { defaults.set(kept, forKey: "ElarniConnectionIntentV1") }
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: plan)
    let session = manager.fixtureSession
    let (messenger, controller) = channel(defaults, store, manager)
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

  // A lost packet bridge cannot be replaced by a live switch; with intent connected and kill switch
  // off, the app does a bounded full provider restart (at most twice in ten minutes, persisted
  // across relaunches) with recovery on or off, survives its own `.disconnected` status
  // notification, and keeps kill-switch (`includeAllNetworks`) and quarantine tunnels blocking.
  static func lostBridgeRecoveryCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data) async throws {
    let kept = defaults.object(forKey: "ElarniConnectionIntentV1")
    let keptSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(kept, forKey: "ElarniConnectionIntentV1")
      defaults.set(keptSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: CoreRestartBudget.bridgeRestartsKey)
    }
    defaults.removeObject(forKey: CoreRestartBudget.bridgeRestartsKey)
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": false]),
      forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: plan)
    let session = manager.fixtureSession
    session.startable = true
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    var clock = 10_000.0
    controller.bridgeRestartNow = { clock }
    // Fire the status-change handler synchronously on every `.disconnected` transition during restart
    // to verify an intentional restart is not cancelled by its own stop notification.
    session.onStop = { [weak controller, weak session] in
      Task { @MainActor in
        guard let controller, let session else { return }
        controller.handleProviderStatusChange(session)
      }
    }
    func state() async throws -> String { try await messenger.call("state")["state"] as? String ?? "" }
    func loseBridge() {
      session.fixtureStatus = .reasserting
      session.providerState = "protectedFailure"
      session.bridgeLost = true
    }
    func waitForRestart(_ expectedStarts: Int) async throws {
      while session.starts < expectedStarts || controller.bridgeRestartWork != nil { await Task.yield() }
      guard try await state() == "connected", !session.bridgeLost else {
        throw Failure(message: "bridge restart \(expectedStarts) did not restore connected state")
      }
    }
    // Kill switch (`includeAllNetworks`) enabled: must NOT stop the failed provider or drop routes.
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    let ksController = TunnelMethodChannel(messenger: ControlMessenger(), defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(ksController) {} }
    loseBridge()
    ksController.restartLostBridge(manager)
    guard ksController.bridgeRestartWork == nil, session.stops == 0, session.starts == 0, session.bridgeLost else {
      throw Failure(message: "automatic bridge restart tore down a tunnel with includeAllNetworks enabled")
    }
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": false]),
      forKey: "ElarniTunnelSettingsV1")

    // Recovery off: bounded to two full restarts in ten minutes, surviving `.disconnected` status.
    let epochBefore = controller.automation.epoch
    loseBridge()
    guard try await state() == "failed" else { throw Failure(message: "lost bridge did not report failed") }
    try await waitForRestart(1)
    guard session.stops == 1, session.switches == 0, controller.automation.epoch == epochBefore else {
      throw Failure(message: "first bridge restart failed or was invalidated by its own disconnect notification")
    }
    clock += 60
    loseBridge()
    guard try await state() == "failed" else { throw Failure(message: "second bridge loss did not report failed") }
    try await waitForRestart(2)
    guard session.stops == 2, session.switches == 0 else {
      throw Failure(message: "second bridge restart did not stop and start the provider cleanly")
    }
    clock += 60
    loseBridge()
    guard try await state() == "failed", controller.bridgeRestartWork == nil,
          session.starts == 2, session.stops == 2 else {
      throw Failure(message: "lost bridge restarted more than twice in ten minutes")
    }
    // App relaunch retains the persisted ten-minute budget and still refuses a third restart.
    let (relaunchedMessenger, relaunched) = channel(defaults, store, manager)
    defer { withExtendedLifetime(relaunched) {} }
    relaunched.bridgeRestartNow = { clock }
    // Reload with the synthetic clock to verify persisted entries survive relaunch.
    relaunched.bridgeRestarts = CoreRestartBudget(defaults: defaults, now: clock)
    guard try await relaunchedMessenger.call("state")["state"] as? String == "failed",
          relaunched.bridgeRestartWork == nil, session.starts == 2 else {
      throw Failure(message: "app relaunch forgot the persisted bridge-restart budget")
    }

    // Explicit Connect still recovers past the automatic bound.
    _ = try await messenger.call("connect")
    guard session.starts == 3, session.stops == 3, session.switches == 0, try await state() == "connected" else {
      throw Failure(message: "Connect did not full-restart a lost bridge")
    }
    // Recovery on (without kill switch): still performs bounded full restarts and does not pause automation.
    controller.resetBridgeRestarts()
    controller.automationConfiguration.enabled = true
    controller.automationPaused = false
    loseBridge()
    guard try await state() == "failed" else { throw Failure(message: "lost bridge with recovery on did not report failed") }
    try await waitForRestart(4)
    guard !controller.automationPaused else { throw Failure(message: "lost bridge paused automation") }
    loseBridge()
    _ = try await state()
    try await waitForRestart(5)
    loseBridge()
    guard try await state() == "failed", controller.bridgeRestartWork == nil,
          session.starts == 5, !controller.automationPaused else {
      throw Failure(message: "lost bridge with recovery on ignored the two-in-ten-minutes bound or paused automation")
    }
    // Unconfirmed cleanup quarantine must never trigger an automatic bridge restart.
    controller.resetBridgeRestarts()
    session.fixtureStatus = .reasserting
    session.providerState = "quarantinedFailClosed"
    session.bridgeLost = true
    guard try await state() == "failed", controller.bridgeRestartWork == nil, controller.coreRestartWork == nil,
          session.starts == 5 else {
      throw Failure(message: "quarantinedFailClosed triggered an automatic restart")
    }
    controller.automationConfiguration.enabled = false

    // Failed fullRestartProvider after stopForRestart must NOT swallow the error or leave On Demand off:
    // restore On Demand, report "failed" while disconnected with connected intent, and allow the next
    // poll to retry within the restart budget.
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": false, "onDemandEnabled": true]),
      forKey: "ElarniTunnelSettingsV1")
    let (failMessenger, failController) = channel(defaults, store, manager)
    defer { withExtendedLifetime(failController) {} }
    failController.resetBridgeRestarts()
    failController.bridgeRestartNow = { clock }
    failController.automationSleep = { _ in }
    manager.isOnDemandEnabled = true
    manager.onDemandRules = [NEOnDemandRuleConnect()]
    loseBridge()
    session.failStarts = 2 // both fullRestartProvider's connect() and the immediate fallback connect() fail
    guard try await failMessenger.call("state")["state"] as? String == "failed" else {
      throw Failure(message: "lost bridge before failed restart did not report failed")
    }
    while failController.bridgeRestartWork != nil { await Task.yield() }
    guard session.fixtureStatus == .disconnected,
          manager.isOnDemandEnabled,
          failController.bridgeRestartFailed,
          failController.commands.intent == .connected else {
      throw Failure(message: "failed bridge restart dropped On Demand or failed to mark bridgeRestartFailed")
    }
    // Next state poll still reports "failed" (never silently "disconnected") and triggers bounded retry,
    // which now succeeds and restores connected state.
    guard try await failMessenger.call("state")["state"] as? String == "failed" else {
      throw Failure(message: "state after failed bridge restart reported disconnected instead of failed")
    }
    while failController.bridgeRestartWork != nil { await Task.yield() }
    guard try await failMessenger.call("state")["state"] as? String == "connected",
          !failController.bridgeRestartFailed else {
      throw Failure(message: "retry after failed bridge restart did not recover connected state")
    }
    // With recovery enabled, a failed bridge restart after stopForRestart invalidates and reschedules automation.
    failController.resetBridgeRestarts()
    failController.automationConfiguration.enabled = true
    failController.automationPaused = false
    let epochBeforeFailRestart = failController.automation.epoch
    loseBridge()
    session.failStarts = 2
    _ = try await failMessenger.call("state")
    while failController.bridgeRestartWork != nil { await Task.yield() }
    guard failController.bridgeRestartFailed,
          failController.automationStatus == "providerFailure",
          !failController.automationPaused,
          failController.automation.epoch != epochBeforeFailRestart else {
      throw Failure(message: "failed bridge restart with recovery on left automation stalled")
    }
    failController.automationConfiguration.enabled = false
    failController.invalidateAutomation()
    failController.bridgeRestartFailed = false
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": false]),
      forKey: "ElarniTunnelSettingsV1")
    print("PASS lost packet bridge triggers bounded persisted full restart (preserving kill switch and surviving disconnect notification)")
  }

  // Plan switches and refreshes interrupted by a lost bridge:
  // - manual selectNode full-restarts without being cancelled by its own `.disconnected` status,
  // - automatic replaceAutomatically under `includeAllNetworks` keeps the failed tunnel blocking and reconciles,
  // - applyRefreshPlan restores the saved plan when a full restart fails to connect,
  // - scheduled/automatic refresh charges bridgeRestarts, while rollback still restores the previous plan
  //   even when the candidate spent the last restart slot.
  static func bridgeLostSwitchCheck(store: SubscriptionStore, defaults: UserDefaults, nodes: [String]) async throws {
    guard let current = store.selectedNodeID(), let other = nodes.first(where: { $0 != current }) else {
      throw Failure(message: "bridge-lost switch fixture")
    }
    let keptIntent = defaults.object(forKey: "ElarniConnectionIntentV1")
    let keptSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer {
      defaults.set(keptIntent, forKey: "ElarniConnectionIntentV1")
      defaults.set(keptSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
      defaults.removeObject(forKey: CoreRestartBudget.bridgeRestartsKey)
    }
    defaults.removeObject(forKey: CoreRestartBudget.bridgeRestartsKey)
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": false]),
      forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)

    // 1. Manual selectNode interrupted by bridge loss restarts the provider with the intended plan
    // and survives its own `.disconnected` status notification.
    let manualManager = SwitchManager(plan: Data("{}".utf8))
    manualManager.fixtureSession.startable = true
    let (manualMessenger, manualController) = channel(defaults, store, manualManager)
    defer { withExtendedLifetime(manualController) {} }
    let currentPlan = try manualController.makePlan(secretRef: try store.outboundRef(nodeID: current))
    let otherPlan = try manualController.makePlan(secretRef: try store.outboundRef(nodeID: other))
    (manualManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": currentPlan]
    manualManager.fixtureSession.onStop = { [weak manualController, weak session = manualManager.fixtureSession] in
      Task { @MainActor in
        guard let manualController, let session else { return }
        manualController.handleProviderStatusChange(session)
      }
    }
    manualManager.fixtureSession.switchBridgeLost = true
    let manualEpoch = manualController.automation.epoch
    _ = try await manualMessenger.call("selectNode", arguments: ["id": other])
    // `selectNode` invalidates automation once on entry; `.disconnected` during the bridge restart must not add a second invalidation.
    guard store.selectedNodeID() == other, !store.runtimeReconciliationRequired,
          manualController.automation.epoch == manualEpoch + 1,
          manualManager.fixtureSession.switches == 1, manualManager.fixtureSession.stops == 1,
          manualManager.fixtureSession.starts == 1, manualManager.fixtureSession.fixtureStatus == .connected else {
      throw Failure(message: "manual selectNode did not recover from bridge loss with a full restart")
    }
    _ = try await manualMessenger.call("selectNode", arguments: ["id": current])

    // 2. applyRefreshPlan:
    // (a) When full restart persists the refreshed plan and then fails to connect, rollback restores
    //     the previous OS-saved plan and running tunnel.
    // (b) Scheduled/automatic refresh charges `bridgeRestarts`; even when the candidate spends the
    //     last restart slot (2 of 2), rollback still restores the previous plan; a subsequent
    //     automatic refresh is refused by the spent budget.
    let refreshManager = SwitchManager(plan: currentPlan)
    refreshManager.fixtureSession.startable = true
    let (_, refreshController) = channel(defaults, store, refreshManager)
    defer { withExtendedLifetime(refreshController) {} }
    refreshController.validateRefresh = { _ in }
    refreshController.resetBridgeRestarts()
    // Pre-consume 1 of 2 automatic slots so the candidate below spends the last slot.
    guard refreshController.takeAutoBridgeRestart() else { throw Failure(message: "first budget slot") }
    refreshManager.fixtureSession.switchBridgeLost = true
    refreshManager.fixtureSession.failNextStart = true
    var refreshFailed = false
    do {
      try await refreshController.applyRefreshPlan(otherPlan, previous: currentPlan, selected: refreshManager,
                                                   health: nil, automatic: true)
    } catch { refreshFailed = true }
    guard refreshFailed else { throw Failure(message: "refresh with failed candidate start succeeded") }
    let restoredSaved = (refreshManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as? Data
    guard restoredSaved == currentPlan, refreshManager.fixtureSession.fixtureStatus == .connected,
          !refreshController.canAutoRestartBridge() else {
      throw Failure(message: "applyRefreshPlan failed to restore saved plan or did not charge automatic budget")
    }
    // Budget is now full (2/2): another automatic refresh hitting bridge loss must not restart.
    let startsAfterBudgetSpent = refreshManager.fixtureSession.starts
    refreshManager.fixtureSession.switchBridgeLost = true
    do {
      try await refreshController.applyRefreshPlan(otherPlan, previous: currentPlan, selected: refreshManager,
                                                   health: nil, automatic: true)
      throw Failure(message: "automatic refresh restarted past spent bridge budget")
    } catch RunnerTunnelError.bridgeLost {}
    guard refreshManager.fixtureSession.starts == startsAfterBudgetSpent else {
      throw Failure(message: "automatic refresh bypassed spent bridge-restart budget")
    }

    // 3. Automatic replaceAutomatically with `includeAllNetworks: true` (kill switch) must NOT tear
    // down the failed provider on bridge loss; it keeps routes blocking and clears reconciliation.
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    let autoManager = SwitchManager(plan: Data("{}".utf8))
    autoManager.fixtureSession.startable = true
    let (autoMessenger, autoController) = channel(defaults, store, autoManager)
    defer { withExtendedLifetime(autoController) {} }
    autoController.resetBridgeRestarts()
    func target(_ id: String) -> [String: Any] {
      ["id": id, "url": "https://\(id).invalid/", "expectedStatus": 204, "expectedBody": ""]
    }
    _ = try await autoMessenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
      "policy": "orderedFallback", "subscriptionID": try store.subscriptionID(nodeID: current),
      "nodeIDs": [current, other], "targets": [target("one"), target("two")]])
    let running = try autoController.automationContext(nodeID: current).plan
    (autoManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": running]
    autoController.automation.pathChanged("fixture", available: true, now: 0)
    autoManager.fixtureSession.switchBridgeLost = true
    do {
      try await autoController.replaceAutomatically(try autoController.automationContext(nodeID: other), previousHealthy: false)
      throw Failure(message: "bridge-lost candidate under kill switch succeeded")
    } catch AutomationFailure.providerFailure {}
    let saved = (autoManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as? Data
    guard !store.runtimeReconciliationRequired, store.selectedNodeID() == current,
          saved == running, autoManager.fixtureSession.starts == 0, autoManager.fixtureSession.stops == 0,
          autoManager.fixtureSession.fixtureStatus == .reasserting else {
      throw Failure(message: "replaceAutomatically dropped kill switch or left reconciliation pending on bridge loss")
    }

    // 4. True quarantinedFailClosed is NOT treated as bridge loss and does not full-restart.
    autoController.resetBridgeRestarts()
    autoManager.fixtureSession.alwaysSwitchBridgeLost = false
    autoManager.fixtureSession.switchBridgeLost = false
    autoManager.fixtureSession.switchCode = "quarantined"
    autoManager.fixtureSession.providerState = "quarantinedFailClosed"
    autoManager.fixtureSession.bridgeLost = true
    do {
      try await autoController.replaceAutomatically(try autoController.automationContext(nodeID: other), previousHealthy: false)
      throw Failure(message: "quarantined switch succeeded")
    } catch AutomationFailure.quarantine {}
    guard autoManager.fixtureSession.starts == 0, store.runtimeReconciliationRequired else {
      throw Failure(message: "quarantinedFailClosed restarted the provider or cleared reconciliation")
    }
    try store.finishRuntimeReconciliation()

    // 5. Non-live automatic switchProvider under kill switch checks bridge-loss and kill-switch
    // policy BEFORE stopping the VPN (both with bridgeLost == true and bridgeLost == false).
    var nonLiveObject = try JSONSerialization.jsonObject(with: otherPlan) as! [String: Any]
    nonLiveObject["mtu"] = 1400
    let nonLivePlan = try JSONSerialization.data(withJSONObject: nonLiveObject)
    autoManager.fixtureSession.switchCode = "switched"
    autoManager.fixtureSession.providerState = "protectedFailure"
    autoManager.fixtureSession.bridgeLost = true
    autoManager.fixtureSession.fixtureStatus = .reasserting
    do {
      try await autoController.switchProvider(plan: nonLivePlan, selected: autoManager, automatic: true)
      throw Failure(message: "non-live automatic switch bypassed kill switch with bridgeLost")
    } catch RunnerTunnelError.bridgeLost {}
    guard autoManager.fixtureSession.stops == 0, autoManager.fixtureSession.starts == 0 else {
      throw Failure(message: "non-live automatic switch stopped VPN on bridgeLost under kill switch")
    }
    autoManager.fixtureSession.bridgeLost = false
    autoManager.fixtureSession.providerState = "connected"
    autoManager.fixtureSession.fixtureStatus = .connected
    do {
      try await autoController.switchProvider(plan: nonLivePlan, selected: autoManager, automatic: true)
      throw Failure(message: "non-live automatic switch bypassed kill switch when healthy")
    } catch RunnerTunnelError.protectedRestartForbidden {}
    guard autoManager.fixtureSession.stops == 0, autoManager.fixtureSession.starts == 0 else {
      throw Failure(message: "non-live automatic switch stopped VPN under kill switch")
    }

    // 6-9. Isolated store checks for scheduled refresh fallback under kill switch, durable
    // reconciliation on failed publish/routing restoration, and automatic routing publication.
    let pubDir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-bridge-pub-\(UUID())")
    defer { try? FileManager.default.removeItem(at: pubDir) }
    var pubValues: [String: Data] = [:]
    func pubKey(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as! String }
    let pubSecrets = SubscriptionSecretAccess(add: { query, _ in
      let account = pubKey(query)
      guard pubValues[account] == nil else { return errSecDuplicateItem }
      pubValues[account] = (query as NSDictionary)[kSecValueData] as? Data
      return errSecSuccess
    }, copy: { query, output in
      guard let data = pubValues[pubKey(query)] else { return errSecItemNotFound }
      output?.pointee = data as CFData; return errSecSuccess
    }, update: { query, attributes in
      pubValues[pubKey(query)] = (attributes as NSDictionary)[kSecValueData] as? Data; return errSecSuccess
    }, delete: { query in pubValues.removeValue(forKey: pubKey(query)); return errSecSuccess },
      accessGroup: { "TEST.com.elarni.bridge-pub-checks" })
    let pubStore = try SubscriptionStore(directory: pubDir,
      routing: RoutingStore(directory: pubDir.appendingPathComponent("routing")), secretAccess: pubSecrets.withCatalogKey())
    pubStore.publishRefresh = { candidate in
      _ = try pubStore.beginPublication(candidate); try pubStore.finishPublication(candidate)
    }
    let pubSubID = try await pubStore.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Backup")
    _ = try await pubStore.refresh(id: pubSubID)
    let pubNodes = (pubStore.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]]
    let pubSelected = pubNodes[0]["id"] as! String
    try pubStore.commitSelection(nodeID: pubSelected)
    let pubRoutingContent = #"{"Name":"Bridge routing","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:direct.example"]}"#
    let pubProfileID = try pubStore.routing.importContent(pubRoutingContent, selectedSubscriptionID: nil)["profiles"]
      .flatMap { ($0 as? [[String: Any]])?.first?["id"] as? String } ?? ""
    guard !pubProfileID.isEmpty else { throw Failure(message: "bridge routing fixture profile") }
    let pubManager = SwitchManager(plan: Data("{}".utf8))
    pubManager.fixtureSession.startable = true
    let (pubMessenger, pubController) = channel(defaults, pubStore, pubManager)
    defer { withExtendedLifetime(pubController) {} }
    pubController.validateRefresh = { _ in }
    _ = try await pubMessenger.call("state")
    let pubSelectedPlan = try pubController.makePlan(secretRef: try pubStore.outboundRef(nodeID: pubSelected))
    (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": pubSelectedPlan]

    // 6. Scheduled refresh removing the selected node under kill switch + bridgeLost must rethrow
    // bridgeLost and NOT call disconnect() (kill switch preserved).
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    pubManager.fixtureSession.fixtureStatus = .connected
    pubManager.fixtureSession.bridgeLost = false
    pubManager.fixtureSession.switchBridgeLost = true
    pubValues["subscription.\(pubSubID).source"] = Data("socks://127.0.0.1:1081#Backup".utf8)
    do {
      _ = try await pubStore.refresh(id: pubSubID, interactive: false)
      throw Failure(message: "scheduled refresh removing selected server bypassed kill switch on bridgeLost")
    } catch RunnerTunnelError.bridgeLost {}
    guard pubManager.fixtureSession.stops == 0, pubManager.fixtureSession.starts == 0,
          pubManager.fixtureSession.fixtureStatus == .reasserting,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected,
          pubStore.selectedNodeID() == pubSelected, pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "scheduled refresh dropped kill switch or cleared reconciliation on live bridgeLost")
    }
    try pubStore.finishRuntimeReconciliation()

    // 7. Scheduled routing/geofile publication (`automaticPublication == true`) obeys kill switch
    // and keeps reconciliation pending after a live bridge-loss switch failure.
    pubManager.fixtureSession.fixtureStatus = .connected
    pubManager.fixtureSession.bridgeLost = false
    pubManager.fixtureSession.providerState = "connected"
    pubManager.fixtureSession.switchBridgeLost = true
    var routingKillSwitchBlocked = false
    do {
      _ = try await TunnelMethodChannel.$automaticPublication.withValue(true) {
        try await pubMessenger.call("assignRoutingProfile", arguments: ["subscriptionId": pubSubID, "profileId": pubProfileID])
      }
    } catch { routingKillSwitchBlocked = true }
    guard routingKillSwitchBlocked else { throw Failure(message: "automatic routing publication bypassed kill switch on bridgeLost") }
    guard pubManager.fixtureSession.stops == 0, pubManager.fixtureSession.starts == 0,
          pubManager.fixtureSession.fixtureStatus == .reasserting,
          (pubStore.routing.snapshot()["assignments"] as? [String: String])?[pubSubID] == nil,
          pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "automatic routing publication dropped kill switch or cleared reconciliation")
    }
    try pubStore.finishRuntimeReconciliation()

    // 8. publishSubscription keeps runtimeReconciliationRequired pending when restoration fails
    // after mutating the provider/saved plan.
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": false]),
      forKey: "ElarniTunnelSettingsV1")
    let (openMessenger, openController) = channel(defaults, pubStore, pubManager)
    defer { withExtendedLifetime(openController) {} }
    openController.validateRefresh = { _ in }
    _ = try await openMessenger.call("state")
    openController.resetBridgeRestarts()
    let openSelectedPlan = try openController.makePlan(secretRef: try pubStore.outboundRef(nodeID: pubSelected))
    (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": openSelectedPlan]
    pubManager.fixtureSession.fixtureStatus = .connected
    pubManager.fixtureSession.bridgeLost = false
    pubManager.fixtureSession.providerState = "connected"
    pubManager.fixtureSession.switchBridgeLost = true
    pubManager.fixtureSession.failStarts = 2
    pubValues["subscription.\(pubSubID).source"] = Data("socks://127.0.0.1:1082#Selected\nsocks://127.0.0.1:1081#Backup".utf8)
    do {
      _ = try await pubStore.refresh(id: pubSubID, interactive: false)
      throw Failure(message: "publishSubscription with failed restore succeeded")
    } catch RunnerTunnelError.nodeSwitchRestoreFailed {}
    guard pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "publishSubscription cleared runtimeReconciliationRequired when restore failed")
    }
    try pubStore.finishRuntimeReconciliation()

    // 9. performRoutingMutation journals durable reconciliation when applyRefreshPlan fails to
    // restore after mutating the provider/saved plan.
    openController.resetBridgeRestarts()
    (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": openSelectedPlan]
    pubManager.fixtureSession.fixtureStatus = .connected
    pubManager.fixtureSession.bridgeLost = false
    pubManager.fixtureSession.providerState = "connected"
    pubManager.fixtureSession.switchBridgeLost = true
    pubManager.fixtureSession.failStarts = 2
    var routingRestoreFailed = false
    do {
      _ = try await openMessenger.call("assignRoutingProfile", arguments: ["subscriptionId": pubSubID, "profileId": pubProfileID])
    } catch { routingRestoreFailed = true }
    guard routingRestoreFailed else { throw Failure(message: "routing mutation with failed restore succeeded") }
    guard (pubStore.routing.snapshot()["assignments"] as? [String: String])?[pubSubID] == nil,
          pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "performRoutingMutation did not keep runtimeReconciliationRequired pending on failed restore")
    }
    try pubStore.finishRuntimeReconciliation()

    // 10. Scheduled refresh removing selected server on a healthy non-live (Xray TUN) kill-switch
    // tunnel must propagate RunnerTunnelError.protectedRestartForbidden instead of falling through to disconnect().
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": true, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    let (xrayMessenger, xrayController) = channel(defaults, pubStore, pubManager)
    defer { withExtendedLifetime(xrayController) {} }
    xrayController.validateRefresh = { _ in }
    _ = try await xrayMessenger.call("state")
    let xraySelectedPlan = try xrayController.makePlan(secretRef: try pubStore.outboundRef(nodeID: pubSelected))
    (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": xraySelectedPlan]
    pubManager.fixtureSession.fixtureStatus = .connected
    pubManager.fixtureSession.bridgeLost = false
    pubManager.fixtureSession.switchBridgeLost = false
    pubManager.fixtureSession.providerState = "connected"
    let stopsBeforeXray = pubManager.fixtureSession.stops
    let startsBeforeXray = pubManager.fixtureSession.starts
    pubValues["subscription.\(pubSubID).source"] = Data("socks://127.0.0.1:1081#Backup".utf8)
    do {
      _ = try await pubStore.refresh(id: pubSubID, interactive: false)
      throw Failure(message: "scheduled refresh removing selected server on healthy Xray TUN kill-switch bypassed protectedRestartForbidden")
    } catch RunnerTunnelError.protectedRestartForbidden {}
    guard pubManager.fixtureSession.stops == stopsBeforeXray, pubManager.fixtureSession.starts == startsBeforeXray,
          pubManager.fixtureSession.fixtureStatus == .connected,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected,
          pubStore.selectedNodeID() == pubSelected, !pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "scheduled refresh disconnected healthy kill-switch tunnel on protectedRestartForbidden")
    }

    // 10b. Scheduled refresh removing the selected server with NO eligible replacement (Telegram-only feed)
    // must refuse teardown under kill switch both when connected and while On Demand waits, rolling back cleanly.
    pubManager.isOnDemandEnabled = true
    pubManager.onDemandRules = [NEOnDemandRuleConnect()]
    let stopsBeforeNoReplacement = pubManager.fixtureSession.stops
    pubValues["subscription.\(pubSubID).source"] = Data("tg://proxy?server=198.51.100.1&port=443&secret=00000000000000000000000000000000".utf8)
    do {
      _ = try await pubStore.refresh(id: pubSubID, interactive: false)
      throw Failure(message: "scheduled refresh with no replacement disconnected active kill-switch tunnel")
    } catch RunnerTunnelError.protectedRestartForbidden {}
    guard pubManager.fixtureSession.stops == stopsBeforeNoReplacement,
          pubManager.fixtureSession.fixtureStatus == .connected,
          pubManager.isOnDemandEnabled,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected,
          pubStore.selectedNodeID() == pubSelected, !pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "scheduled refresh with no replacement dropped active macOS kill switch")
    }
    pubManager.fixtureSession.fixtureStatus = .disconnected
    let stopsBeforeWaitingNoReplacement = pubManager.fixtureSession.stops
    do {
      _ = try await pubStore.refresh(id: pubSubID, interactive: false)
      throw Failure(message: "scheduled refresh with no replacement disarmed waiting On Demand kill switch")
    } catch RunnerTunnelError.protectedRestartForbidden {}
    guard pubManager.fixtureSession.stops == stopsBeforeWaitingNoReplacement,
          pubManager.isOnDemandEnabled,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected,
          pubStore.selectedNodeID() == pubSelected, !pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "scheduled refresh with no replacement dropped waiting On Demand macOS kill switch")
    }

    // 10c. Disconnected intent with armed untrusted-Wi-Fi On Demand rules under kill switch:
    // scheduled refresh removal and startup reconciliation must preserve armed rules and saved plan.
    defaults.set(try JSONSerialization.data(withJSONObject: [
      "xrayTunEnabled": true, "includeAllNetworks": true,
      "connectOnUntrustedWiFi": true, "trustedWiFiNetworks": ["Home"],
    ]), forKey: "ElarniTunnelSettingsV1")
    let wifiCommands = TunnelCommandCoordinator(defaults: defaults)
    try wifiCommands.persist(.disconnected)
    wifiCommands.armUntrustedWiFi()
    pubManager.isOnDemandEnabled = true
    pubManager.onDemandRules = TunnelCommandCoordinator.untrustedWiFiRules(trusted: ["Home"])
    let stopsBeforeWifi = pubManager.fixtureSession.stops
    do {
      _ = try await pubStore.refresh(id: pubSubID, interactive: false)
      throw Failure(message: "scheduled refresh disarmed untrusted-Wi-Fi kill-switch profile with disconnected intent")
    } catch RunnerTunnelError.protectedRestartForbidden {}
    guard pubManager.fixtureSession.stops == stopsBeforeWifi, pubManager.isOnDemandEnabled,
          (pubManager.onDemandRules ?? []).map(\.action) == [.ignore, .connect, .ignore],
          (pubManager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data == xraySelectedPlan,
          pubStore.selectedNodeID() == pubSelected, !pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "scheduled refresh with disconnected intent dropped untrusted-Wi-Fi macOS kill switch")
    }
    let pubCatalogURL = pubDir.appendingPathComponent("subscriptions-v1.json")
    var pubCatalogJSON = try JSONSerialization.jsonObject(with: savedCatalog(pubCatalogURL)) as! [String: Any]
    pubCatalogJSON["runtimeReconciliationRequired"] = true
    try JSONSerialization.data(withJSONObject: pubCatalogJSON).write(to: pubCatalogURL, options: [.atomic])
    let reconciledStore = try SubscriptionStore(directory: pubDir,
      routing: RoutingStore(directory: pubDir.appendingPathComponent("routing")), secretAccess: pubSecrets.withCatalogKey())
    let (reconcileMessenger, reconcileController) = channel(defaults, reconciledStore, pubManager)
    defer { withExtendedLifetime(reconcileController) {} }
    _ = try await reconcileMessenger.call("state")
    guard pubManager.fixtureSession.stops == stopsBeforeWifi, pubManager.isOnDemandEnabled,
          (pubManager.onDemandRules ?? []).map(\.action) == [.ignore, .connect, .ignore],
          (pubManager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data == xraySelectedPlan,
          reconciledStore.selectedNodeID() == pubSelected, reconciledStore.runtimeReconciliationRequired else {
      throw Failure(message: "startup reconciliation with disconnected intent disarmed untrusted-Wi-Fi macOS kill switch")
    }
    try reconciledStore.finishRuntimeReconciliation()
    try wifiCommands.persist(.connected)
    pubValues["subscription.\(pubSubID).source"] = Data("socks://127.0.0.1:1081#Backup".utf8)

    // 11. Live switchProvider returning restore_failed in performRoutingMutation keeps
    // runtimeReconciliationRequired pending because onMutated() runs before sending the request.
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": false]),
      forKey: "ElarniTunnelSettingsV1")
    let (liveMessenger, liveController) = channel(defaults, pubStore, pubManager)
    defer { withExtendedLifetime(liveController) {} }
    liveController.validateRefresh = { _ in }
    _ = try await liveMessenger.call("state")
    (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": openSelectedPlan]
    pubManager.fixtureSession.fixtureStatus = .connected
    pubManager.fixtureSession.bridgeLost = false
    pubManager.fixtureSession.switchBridgeLost = false
    pubManager.fixtureSession.providerState = "connected"
    pubManager.fixtureSession.switchCode = "restore_failed"
    var liveRestoreFailed = false
    do {
      _ = try await liveMessenger.call("assignRoutingProfile", arguments: ["subscriptionId": pubSubID, "profileId": pubProfileID])
    } catch { liveRestoreFailed = true }
    guard liveRestoreFailed else { throw Failure(message: "routing mutation with live restore_failed succeeded") }
    pubManager.fixtureSession.switchCode = "switched"
    guard (pubStore.routing.snapshot()["assignments"] as? [String: String])?[pubSubID] == nil,
          pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "live restore_failed in performRoutingMutation did not keep runtimeReconciliationRequired pending")
    }
    try pubStore.finishRuntimeReconciliation()

    // 12. Passive `state` poll and non-connection queries (`subscriptionDeviceID`) must NOT tear
    // down a kill-switch-blocking tunnel or run `restartStoppedCore` while runtimeReconciliationRequired
    // is pending; explicit `disconnect` reconciles and clears it.
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    let (ksMessenger, ksController) = channel(defaults, pubStore, pubManager)
    defer { withExtendedLifetime(ksController) {} }
    _ = try await ksMessenger.call("state")
    try pubStore.beginRoutingPublication()
    try pubStore.rollbackPublication(recoveringAfterInterruption: true)
    pubManager.fixtureSession.fixtureStatus = .reasserting
    pubManager.fixtureSession.bridgeLost = false
    pubManager.fixtureSession.providerState = "protectedFailure"
    let stopsBeforePoll = pubManager.fixtureSession.stops
    let switchesBeforePoll = pubManager.fixtureSession.switches
    _ = try await ksMessenger.call("state")
    _ = try? await ksMessenger.call("subscriptionDeviceID", arguments: ["id": pubSubID])
    ksController.restartStoppedCore(pubManager)
    for _ in 0..<5 { await Task.yield() }
    guard pubManager.fixtureSession.stops == stopsBeforePoll,
          pubManager.fixtureSession.switches == switchesBeforePoll,
          pubManager.fixtureSession.fixtureStatus == .reasserting,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected,
          pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "state/subscriptionDeviceID/restartStoppedCore tore down or restarted kill-switch tunnel during pending reconciliation")
    }
    _ = try await ksMessenger.call("disconnect")
    guard pubManager.fixtureSession.stops == stopsBeforePoll + 1,
          pubManager.fixtureSession.fixtureStatus == .disconnected,
          TunnelCommandCoordinator(defaults: defaults).intent == .disconnected,
          !pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "explicit disconnect did not reconcile pending kill-switch tunnel")
    }

    // 13. Passive `state` poll arriving while a rollback is restoring the previous plan must NOT
    // cancel the rollback via commands.perform(intent: .disconnected).
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": false]),
      forKey: "ElarniTunnelSettingsV1")
    let (raceMessenger, raceController) = channel(defaults, pubStore, pubManager)
    defer { withExtendedLifetime(raceController) {} }
    raceController.validateRefresh = { _ in }
    _ = try await raceMessenger.call("state")
    (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": openSelectedPlan]
    pubManager.fixtureSession.fixtureStatus = .connected
    pubManager.fixtureSession.bridgeLost = false
    pubManager.fixtureSession.providerState = "connected"
    let pubBackup = pubNodes[1]["id"] as! String
    let stopsBeforeRace = pubManager.fixtureSession.stops
    // Fail candidate persistPlan so selectNode enters rollback, then pause rollback's persistPlan.
    pubManager.failNextSave = true
    pubManager.pauseSave = true
    let failingSwitch = Task { try await raceMessenger.call("selectNode", arguments: ["id": pubBackup]) }
    while pubManager.pendingSave == nil { await Task.yield() }
    guard pubStore.runtimeReconciliationRequired, raceController.activeRollbackDepth == 1 else {
      throw Failure(message: "rollback did not pause with activeRollbackDepth and runtimeReconciliationRequired")
    }
    let statePoll = Task { try await raceMessenger.call("state") }
    for _ in 0..<5 { await Task.yield() }
    guard TunnelCommandCoordinator(defaults: defaults).intent == .connected,
          pubManager.fixtureSession.stops == stopsBeforeRace else {
      throw Failure(message: "state poll cancelled in-progress rollback or stopped the tunnel")
    }
    pubManager.resumeSave()
    var failedSaveThrew = false
    do { _ = try await failingSwitch.value } catch { failedSaveThrew = true }
    guard failedSaveThrew else { throw Failure(message: "failed save selectNode succeeded") }
    let pollReply = try await statePoll.value
    guard pollReply["state"] as? String == "connected",
          pubManager.fixtureSession.stops == stopsBeforeRace,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected,
          !pubStore.runtimeReconciliationRequired,
          pubStore.selectedNodeID() == pubSelected else {
      throw Failure(message: "state poll interfered with active rollback completion")
    }

    // 14. Interrupted performRoutingMutation restores the pre-edit routing checkpoint on relaunch,
    // and SubscriptionStore.delete synchronizing shared routes reuses the deletion transaction.
    let interruptedRoutingDir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-interrupted-routing-\(UUID())")
    defer { try? FileManager.default.removeItem(at: interruptedRoutingDir) }
    pubManager.pauseSave = true
    let routingEdit = Task {
      try await raceMessenger.call("assignRoutingProfile", arguments: ["subscriptionId": pubSubID, "profileId": pubProfileID])
    }
    while pubManager.pendingSave == nil { await Task.yield() }
    try FileManager.default.copyItem(at: pubDir, to: interruptedRoutingDir)
    let reopenedRouting = try SubscriptionStore(directory: interruptedRoutingDir,
      routing: RoutingStore(directory: interruptedRoutingDir.appendingPathComponent("routing")), secretAccess: pubSecrets.withCatalogKey())
    guard (reopenedRouting.routing.snapshot()["assignments"] as? [String: String])?[pubSubID] == nil,
          reopenedRouting.runtimeReconciliationRequired else {
      throw Failure(message: "interrupted routing edit did not restore pre-edit routing checkpoint on relaunch")
    }
    pubManager.resumeSave()
    _ = try await routingEdit.value
    // Register another subscription with a provider-owned routing profile, assign it to pubSubID,
    // and delete the provider subscription while connected: performRoutingMutation must reuse the
    // outer deletion transaction instead of throwing invalidState.
    pubStore.publishRefresh = { candidate in
      _ = try pubStore.beginPublication(candidate); try pubStore.finishPublication(candidate)
    }
    let providerSubID = try await pubStore.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1089#ProviderOnly")
    guard providerSubID != pubSubID else { throw Failure(message: "provider routing fixture did not create a distinct subscription") }
    _ = try await pubStore.refresh(id: providerSubID)
    // Re-bind publishRefresh to raceController cleanly (raceController already owns pubStore).
    _ = try await raceMessenger.call("state")
    try pubStore.routing.importProviderOn(pubRoutingContent, subscriptionID: providerSubID)
    let providerProfileID = (pubStore.routing.snapshot()["assignments"] as? [String: String])?[providerSubID] ?? ""
    guard !providerProfileID.isEmpty else { throw Failure(message: "provider routing fixture") }
    _ = try await raceMessenger.call("assignRoutingProfile", arguments: ["subscriptionId": pubSubID, "profileId": providerProfileID])
    let planWithProviderRoute = (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration?["planPayload"] as? Data
    _ = try await raceMessenger.call("deleteSubscription", arguments: ["id": providerSubID])
    let planAfterDelete = (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration?["planPayload"] as? Data
    guard !pubStore.publicationInProgress, !pubStore.runtimeReconciliationRequired,
          pubStore.selectedNodeID() == pubSelected,
          planAfterDelete != planWithProviderRoute,
          (pubStore.routing.snapshot()["assignments"] as? [String: String])?[pubSubID] == nil else {
      throw Failure(message: "deleteSubscription failed to synchronize shared provider routing")
    }

    // 15. Provider quarantine during refresh fallback propagates AutomationFailure.quarantine
    // without calling disconnect(), leaves no reconciliation obligation (neither provider nor
    // saved plan changed), and a subsequent passive `state` poll does not disconnect the tunnel.
    let (quarantineMessenger, quarantineController) = channel(defaults, pubStore, pubManager)
    defer { withExtendedLifetime(quarantineController) {} }
    quarantineController.validateRefresh = { _ in }
    _ = try await quarantineMessenger.call("state")
    (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": openSelectedPlan]
    pubManager.fixtureSession.fixtureStatus = .connected
    pubManager.fixtureSession.bridgeLost = false
    pubManager.fixtureSession.switchBridgeLost = false
    pubManager.fixtureSession.switchCode = "quarantined"
    pubManager.fixtureSession.providerState = "quarantinedFailClosed"
    let stopsBeforeQuarantine = pubManager.fixtureSession.stops
    pubValues["subscription.\(pubSubID).source"] = Data("socks://127.0.0.1:1081#Backup".utf8)
    do {
      _ = try await pubStore.refresh(id: pubSubID, interactive: false)
      throw Failure(message: "scheduled refresh bypassed quarantinedFailClosed provider")
    } catch AutomationFailure.quarantine {}
    guard pubManager.fixtureSession.stops == stopsBeforeQuarantine,
          pubStore.selectedNodeID() == pubSelected,
          !pubStore.runtimeReconciliationRequired else {
      throw Failure(message: "quarantined refresh fallback stopped the provider or left stale reconciliation pending")
    }
    // A passive state poll with kill switch off must NOT disconnect or clear connected intent.
    _ = try await quarantineMessenger.call("state")
    guard pubManager.fixtureSession.stops == stopsBeforeQuarantine,
          quarantineController.commands.intent == .connected else {
      throw Failure(message: "passive state poll after quarantined refresh tore down the connection")
    }
    pubManager.fixtureSession.switchCode = "switched"
    pubManager.fixtureSession.providerState = "connected"

    // 16. applyRefreshPlan: activeHealth throwing a keptPreviousPlan error (unsupportedPolicy)
    // AFTER a live switch succeeded MUST roll back the provider instead of calling onRestored().
    let backupRef = try pubStore.outboundRef(nodeID: pubBackup)
    let backupPlan = try raceController.makePlan(secretRef: backupRef)
    let backupContext = AutomationContext(
      epoch: raceController.automation.epoch, intentRevision: 0,
      nodeID: pubBackup, reference: backupRef, plan: backupPlan)
    (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": openSelectedPlan]
    pubManager.fixtureSession.fixtureStatus = .connected
    pubManager.fixtureSession.bridgeLost = false
    pubManager.fixtureSession.switchBridgeLost = false
    pubManager.fixtureSession.switchCode = "switched"
    pubManager.fixtureSession.providerState = "connected"
    let switchesBeforeHealthFail = pubManager.fixtureSession.switches
    var restoredAfterHealthFail = false
    do {
      try await raceController.applyRefreshPlan(backupContext.plan, previous: openSelectedPlan,
                                                selected: pubManager, health: backupContext, automatic: true,
                                                onRestored: { restoredAfterHealthFail = true })
      throw Failure(message: "applyRefreshPlan with failing activeHealth succeeded")
    } catch AutomationFailure.unsupportedPolicy {}
    let savedAfterHealthFail = (pubManager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration?["planPayload"] as? Data
    guard pubManager.fixtureSession.switches == switchesBeforeHealthFail + 2,
          restoredAfterHealthFail, savedAfterHealthFail == openSelectedPlan else {
      throw Failure(message: "applyRefreshPlan skipped rollback after live switch when activeHealth threw unsupportedPolicy")
    }
    print("PASS plan switches/refreshes handle bridge loss safely (kill switch preserved, refresh rollback, durable reconciliation)")
  }

  // A stale build can register its own extension, which macOS then runs for this app; the app says so once per instance.
  static func extensionVersionCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data) async throws {
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: plan)
    let (messenger, controller) = channel(defaults, store, manager)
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

  // A per-app target server whose address failed resolution emits per_app_target_unresolved once per
  // (instanceID, generation, configurationDigest) and resets on disconnect or resolution recovery.
  static func perAppTargetUnresolvedCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data) async throws {
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: plan)
    manager.fixtureSession.providerState = "connected"
    manager.fixtureSession.configurationDigest = "digest-a"
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    _ = try await messenger.call("state")
    guard messenger.notices.isEmpty else { throw Failure(message: "emitted notice when perAppTargetUnresolved was false: \(messenger.notices)") }
    manager.fixtureSession.perAppTargetUnresolved = true
    manager.fixtureSession.providerState = "reasserting"
    _ = try await messenger.call("state")
    guard messenger.notices.isEmpty else { throw Failure(message: "emitted notice while provider was reasserting: \(messenger.notices)") }
    manager.fixtureSession.providerState = "connected"
    _ = try await messenger.call("state")
    _ = try await messenger.call("state")
    _ = try await messenger.call("runtimeMetrics")
    guard messenger.notices == ["per_app_target_unresolved"] else {
      throw Failure(message: "notice was not emitted once per session digest: \(messenger.notices)")
    }
    // A transient IPC drop while connected must not cause a duplicate notice on the next poll.
    manager.fixtureSession.dropState = true
    _ = try await messenger.call("state")
    manager.fixtureSession.dropState = false
    _ = try await messenger.call("state")
    guard messenger.notices.count == 1 else { throw Failure(message: "transient state drop re-emitted notice: \(messenger.notices)") }
    // A live switch (new digest) or new generation notifies once more.
    manager.fixtureSession.configurationDigest = "digest-b"
    _ = try await messenger.call("state")
    _ = try await messenger.call("state")
    guard messenger.notices.count == 2 else { throw Failure(message: "new configurationDigest did not emit once: \(messenger.notices)") }
    manager.fixtureSession.generation = 2
    _ = try await messenger.call("state")
    guard messenger.notices.count == 3 else { throw Failure(message: "new generation did not emit once: \(messenger.notices)") }
    // Disconnect resets tracking so reconnecting with the same identity notifies again.
    manager.fixtureSession.fixtureStatus = .disconnected
    _ = try await messenger.call("state")
    manager.fixtureSession.fixtureStatus = .connected
    _ = try await messenger.call("state")
    _ = try await messenger.call("state")
    guard messenger.notices.count == 4 else {
      throw Failure(message: "disconnect did not reset perAppTargetUnresolved notice tracking: \(messenger.notices)")
    }
    // Resolution recovery while connected resets tracking so a later unresolved restart notifies again.
    manager.fixtureSession.perAppTargetUnresolved = false
    _ = try await messenger.call("state")
    manager.fixtureSession.perAppTargetUnresolved = true
    _ = try await messenger.call("state")
    _ = try await messenger.call("state")
    guard messenger.notices.count == 5, messenger.notices.allSatisfy({ $0 == "per_app_target_unresolved" }) else {
      throw Failure(message: "resolution recovery did not reset perAppTargetUnresolved notice tracking: \(messenger.notices)")
    }
    print("PASS per_app_target_unresolved is emitted once per (instanceID, generation, configurationDigest) and resets on disconnect or recovery")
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
    let id = try await store.registerProfiles("socks://127.0.0.1:\(UInt16(bigEndian: address.sin_port))#Ping")
    _ = try await store.refresh(id: id)
    let subscriptions = store.snapshot()["subscriptions"] as! [[String: Any]]
    guard let nodes = subscriptions.first(where: { $0["id"] as? String == id })?["nodes"] as? [[String: Any]],
          let node = nodes.first(where: { $0["name"] as? String == "Ping" })?["id"] as? String else { throw Failure(message: "ping fixture import") }
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let (messenger, controller) = channel(defaults, store)
    defer { withExtendedLifetime(controller) {} }
    func ping(_ pingProtocol: String) async throws -> [String: Any] {
      try await messenger.call("pingNode", arguments: ["nodeId": node, "protocol": pingProtocol,
        "method": "GET", "mode": "default", "timeout": 5, "url": ""])
    }
    var pingClock = 100.0
    controller.automationNow = { pingClock }
    controller.automationSleep = { pingClock += $0 }
    let reply = try await ping("tcp")
    guard reply["status"] as? String == "success", reply["latencyMs"] is Int else {
      throw Failure(message: "TCP ping without a test URL")
    }
    _ = try await ping("tcp")
    guard pingClock >= 100.5 - 1e-6 else {
      throw Failure(message: "manual pingNode did not space consecutive probes via shared probeStarts: \(pingClock)")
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
    let store = try keychainStore(directory, group: "TEST.com.elarni.other-assets-checks").store
    func importNode(_ link: String) async throws -> (subscription: String, node: String) {
      let id = try await store.registerProfiles(link)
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

  // A feed that carries a routing link is servers, whichever comes first. A link alone is routing, also when it cannot be read.
  static func mixedFeedCheck(defaults: UserDefaults) async throws {
    let link = "elarni://routing/add/" + Data(#"{"Name":"In a feed","DirectSites":["full:example.com"]}"#.utf8).base64EncodedString()
    let server = "socks://127.0.0.1:1091#Beside"
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    for (content, refusal) in [(link + "\n" + server, nil), (server + "\n" + link, nil), ("happ://routing/add/broken", "operation_failed")] {
      let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-mixed-feed-\(UUID())")
      defer { try? FileManager.default.removeItem(at: directory) }
      let (store, _, _) = try await twoSubscriptions(directory, selecting: false)
      // The first imported server becomes the selected one, so its plan is saved.
      let manager = SwitchManager(plan: Data("{}".utf8))
      manager.fixtureSession.fixtureStatus = .disconnected
      let (messenger, controller) = channel(defaults, store, manager)
      defer { withExtendedLifetime(controller) {} }
      controller.validateRefresh = { _ in }
      var failed: String?
      do { _ = try await messenger.call("importClientProfiles", arguments: ["content": content]) }
      catch let failure as Failure { failed = failure.message }
      let nodes = (store.snapshot()["subscriptions"] as! [[String: Any]]).flatMap { $0["nodes"] as! [[String: Any]] }
      guard failed == refusal.map({ "importClientProfiles: \($0)" }),
            nodes.contains(where: { $0["name"] as? String == "Beside" }) == (refusal == nil) else {
        throw Failure(message: "importing \(content) gave \(failed ?? "no error") and \(nodes.count) servers")
      }
    }
    print("PASS a feed with a routing link imports its servers, and an unreadable link alone is a routing error")
  }

  // A Trojan server with Mux on is named only while it is in use and nothing passes. Turning its Mux off changes
  // that one field and reaches the running tunnel; a provider that hides the configuration keeps it.
  static func trojanMuxCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-trojan-mux-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.trojan-mux-checks")
    let config: [String: Any] = ["outbounds": [["tag": "proxy", "protocol": "trojan",
      "settings": ["servers": [["address": "127.0.0.1", "port": 1080, "password": "fixture"]]],
      "streamSettings": ["network": "tcp", "security": "tls", "tlsSettings": ["serverName": "fixture.example"]],
      "mux": ["enabled": true, "concurrency": 8, "xudpConcurrency": 16]]]]
    let id = try await store.registerProfiles(String(decoding: JSONSerialization.data(withJSONObject: config), as: UTF8.self))
    _ = try await store.refresh(id: id)
    let node = ((store.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]])[0]["id"] as! String
    try store.commitSelection(nodeID: node)
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    defaults.removeObject(forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let ref = try store.outboundRef(nodeID: node)
    func plan(_ secretRef: String) throws -> Data { try JSONSerialization.data(withJSONObject: ["secretRef": secretRef]) }
    let manager = SwitchManager(plan: try plan(ref)), session = manager.fixtureSession
    session.providerState = "connected"
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    controller.validateRefresh = { _ in }
    _ = try await messenger.call("subscriptions")
    func named(_ messenger: ControlMessenger) async throws -> NSDictionary? {
      try await messenger.call("state")["trojanMux"] as? NSDictionary
    }
    for liveness in ["ok", "stalled", nil] {
      session.liveness = liveness
      guard try await named(messenger) == nil else { throw Failure(message: "Mux was blamed while the state is \(liveness ?? "unchecked")") }
    }
    session.liveness = "noTraffic"
    guard try await named(messenger) == ["nodeId": node, "hidden": false] else { throw Failure(message: "a Trojan server with Mux was not named") }
    session.fixtureStatus = .disconnected
    guard try await named(messenger) == nil else { throw Failure(message: "Mux was blamed while disconnected") }
    session.fixtureStatus = .connected
    // Not while the tunnel runs a configuration from before a change, or a server that the app no longer has.
    controller.policyRepairStatus.usingPreviousConfig = true
    guard try await named(messenger) == nil else { throw Failure(message: "Mux was blamed for a configuration that the tunnel does not run") }
    controller.policyRepairStatus.usingPreviousConfig = false
    session.failover = ["active": "retired", "switches": 1, "exhausted": false]
    guard try await named(messenger) == nil else { throw Failure(message: "the selected server was blamed for one that the app no longer has") }
    session.failover = nil
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": try plan("retired")]
    guard try await named(messenger) == nil else { throw Failure(message: "Mux was blamed for a tunnel kept from before a change of its server") }
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": try plan(ref)]
    guard try await named(messenger) != nil else { throw Failure(message: "the server in use was not named again") }
    var expected = try store.nodeConfig(nodeID: node)
    var outbounds = expected["outbounds"] as! [[String: Any]], mux = outbounds[0]["mux"] as! [String: Any]
    mux["enabled"] = false; outbounds[0]["mux"] = mux; expected["outbounds"] = outbounds
    let catalogURL = directory.appendingPathComponent("subscriptions-v1.json"), before = try savedCatalog(catalogURL)
    let kept = keychain.values
    _ = try await messenger.call("turnTrojanMuxOff", arguments: ["nodeId": node])
    guard try store.nodeConfig(nodeID: node) as NSDictionary == expected as NSDictionary else {
      throw Failure(message: "turning Mux off changed something else: \(try store.nodeConfig(nodeID: node))")
    }
    guard session.switches == 1, try await named(messenger) == nil else {
      throw Failure(message: "the running tunnel kept Mux: \(session.switches) switches")
    }
    // The same server as a provider that hides it gives it.
    var hidden = try JSONSerialization.jsonObject(with: before) as! [String: Any]
    var groups = hidden["subscriptions"] as! [[String: Any]]
    groups[0]["metadata"] = (groups[0]["metadata"] as? [String: Any] ?? [:]).merging(["hideURL": true]) { $1 }
    hidden["subscriptions"] = groups
    let hiddenDirectory = directory.appendingPathComponent("hidden")
    try FileManager.default.createDirectory(at: hiddenDirectory, withIntermediateDirectories: true)
    try JSONSerialization.data(withJSONObject: hidden).write(to: hiddenDirectory.appendingPathComponent("subscriptions-v1.json"))
    // The edit's cleanup may have removed the secret that the saved copy names.
    keychain.values.merge(kept) { current, _ in current }
    let (hiddenStore, _) = try keychainStore(hiddenDirectory, group: "TEST.com.elarni.trojan-mux-checks", keychain: keychain)
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": try plan(ref)]
    let (hiddenMessenger, hiddenController) = channel(defaults, hiddenStore, manager)
    defer { withExtendedLifetime(hiddenController) {} }
    _ = try await hiddenMessenger.call("subscriptions")
    guard try await named(hiddenMessenger) == ["nodeId": node, "hidden": true] else { throw Failure(message: "a hidden Trojan server with Mux was not named as hidden") }
    do {
      _ = try await hiddenMessenger.call("turnTrojanMuxOff", arguments: ["nodeId": node])
      throw Failure(message: "Mux was turned off in a hidden configuration")
    } catch let failure as Failure where failure.message == "turnTrojanMuxOff: sharing_disabled" {}
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    print("PASS a Trojan server with Mux is named while nothing passes, and only its Mux is turned off")
  }

  // A server's Xray JSON shows and takes a hand edit under the rules sharing follows, with the
  // Windows and Linux codes. No server is selected: a selected one's new plan needs the core helper.
  static func nodeConfigCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-node-config-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, local, hidden) = try await twoSubscriptions(directory, selecting: false)
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let (messenger, controller) = channel(defaults, store)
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
    let catalog = try JSONSerialization.jsonObject(with: savedCatalog(directory.appendingPathComponent("subscriptions-v1.json"))) as? [String: Any]
    let persisted = (catalog?["subscriptions"] as? [[String: Any]])?.flatMap { $0["nodes"] as? [[String: Any]] ?? [] }
      .first { $0["id"] as? String == local.node }
    let newRef = try store.outboundRef(nodeID: local.node)
    guard reply["subscriptions"] is [[String: Any]], saved.contains("1090"), !saved.contains("1080"),
          newRef != ref, persisted?["outboundRef"] as? String == newRef,
          try store.configurationRevision(nodeID: local.node) != revision else {
      throw Failure(message: "a valid edit was not saved as the server's config with a new revision: \(saved)")
    }
    var remoteValues: [String: Data] = [:]
    let remoteSecrets = SubscriptionSecretAccess(
      add: { q, _ in let k = (q as NSDictionary)[kSecAttrAccount] as! String; guard remoteValues[k] == nil else { return errSecDuplicateItem }; remoteValues[k] = (q as NSDictionary)[kSecValueData] as? Data; return errSecSuccess },
      copy: { q, out in guard let d = remoteValues[(q as NSDictionary)[kSecAttrAccount] as! String] else { return errSecItemNotFound }; out?.pointee = d as CFData; return errSecSuccess },
      update: { q, a in remoteValues[(q as NSDictionary)[kSecAttrAccount] as! String] = (a as NSDictionary)[kSecValueData] as? Data; return errSecSuccess },
      delete: { q in remoteValues.removeValue(forKey: (q as NSDictionary)[kSecAttrAccount] as! String); return errSecSuccess },
      accessGroup: { "TEST.com.elarni.other-assets-checks" })
    let remoteDir = directory.appendingPathComponent("remote")
    func openRemote() throws -> SubscriptionStore {
      let s = try SubscriptionStore(directory: remoteDir, routing: RoutingStore(directory: remoteDir.appendingPathComponent("routing")), secretAccess: remoteSecrets.withCatalogKey())
      s.publishRefresh = { _ = try s.beginPublication($0); try s.finishPublication($0) }
      return s
    }
    let remoteStore = try openRemote()
    let remoteConfig: [String: Any] = ["outbounds": [["protocol": "socks", "settings": ["servers": [["address": "127.0.0.1", "port": 1080]]], "tag": "proxy"]]]
    _ = try await remoteStore.beginBackupRestore(["version": 1, "routes": [], "assignments": [:], "subscriptions": [[
      "id": "fresh", "name": "Never updated", "url": "https://fresh.example/sub", "fallbackHosts": [], "fetchOptions": [:],
      "nodes": [["id": "fresh-1", "name": "Fresh", "format": "xrayProfile", "config": remoteConfig, "groupOverrides": [:], "ipPreference": NSNull()]],
    ]]])
    try remoteStore.finishBackupRestore()
    let remoteNode = ((remoteStore.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]])[0]["id"] as! String
    do { _ = try await remoteStore.replaceNodeConfig(nodeID: remoteNode, content: edit); throw Failure(message: "replaceNodeConfig allowed an unrefreshed remote subscription") }
    catch NodeConfigRefusal.refreshRequired {}
    let remoteCatalogURL = remoteDir.appendingPathComponent("subscriptions-v1.json")
    var remoteCatalog = try JSONSerialization.jsonObject(with: savedCatalog(remoteCatalogURL)) as! [String: Any]
    var remoteSubs = remoteCatalog["subscriptions"] as! [[String: Any]]
    var remoteMeta = remoteSubs[0]["metadata"] as? [String: Any] ?? [:]
    remoteMeta["hideURL"] = false
    remoteSubs[0]["metadata"] = remoteMeta
    remoteCatalog["subscriptions"] = remoteSubs
    try JSONSerialization.data(withJSONObject: remoteCatalog).write(to: remoteCatalogURL)
    let refreshedRemote = try openRemote()
    _ = try await refreshedRemote.replaceNodeConfig(nodeID: remoteNode, content: edit)
    let refreshedConfig = String(decoding: try JSONSerialization.data(withJSONObject: try refreshedRemote.nodeConfig(nodeID: remoteNode)), as: UTF8.self)
    guard refreshedConfig.contains("1090") else { throw Failure(message: "remote subscription with hideURL == false did not store edit") }
    print("PASS a server's config shows and takes one Xray server; hidden, unrefreshed remote and other edits are refused")

    guard try await messenger.call("qrCode", arguments: ["text": "elarni-check"])["png"] is String else {
      throw Failure(message: "qrCode returned no image")
    }
    do {
      _ = try await messenger.call("saveFile", arguments: ["kind": "zip", "bytes": FlutterStandardTypedData(bytes: Data([1]))])
      throw Failure(message: "saveFile accepted a kind the app never saves")
    } catch let failure as Failure where failure.message == "saveFile: invalid_request" {}
    print("PASS qrCode draws any text, and saveFile refuses an unknown kind before a panel opens")

    // New server: the core makes the typed server's link, or names what it cannot use; nothing is stored or fetched.
    let servers = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let composed = try await messenger.call("composeServer", arguments: [
      "fields": ["protocol": "socks", "name": "Typed", "host": "127.0.0.1", "port": 1080, "username": "user", "password": "p@ss"],
    ])
    guard composed["text"] as? String == "socks://user:p%40ss@127.0.0.1:1080#Typed", composed["field"] == nil else {
      throw Failure(message: "composeServer made \(composed)")
    }
    for (arguments, field) in [(["fields": ["protocol": "socks", "host": "127.0.0.1", "port": 0]], "port"),
                               (["text": "https://provider.example/sub"], "config")] as [([String: Any], String)] {
      let refused = try await messenger.call("composeServer", arguments: arguments)
      guard refused["field"] as? String == field, refused["text"] == nil else {
        throw Failure(message: "composeServer answered \(refused) for \(field)")
      }
    }
    guard (store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).count == servers.count else {
      throw Failure(message: "composeServer stored a subscription")
    }
    print("PASS composeServer makes a typed server's link and names the field it cannot use, storing nothing")
  }

  // A local group's servers share as the store's links. A server without one is refused by name and a
  // hidden import's group not at all, with the Windows and Linux codes the Flutter side words.
  static func shareLinksCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-share-links-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, local, hidden) = try await twoSubscriptions(directory, selecting: false)
    // HTTP proxies now export as http:// links; libXray writes no link for WireGuard.
    let wireKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
    let wireLink = "wireguard://\(wireKey)@127.0.0.1:51820?publickey=\(wireKey.replacingOccurrences(of: "=", with: "%3D"))&address=10.0.0.2%2F32#WG"
    _ = try await store.refresh(id: try await store.registerProfiles("http://127.0.0.1:8080#Web\n\(wireLink)"))
    let groups = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let nodes = groups.first { $0["id"] as? String == local.subscription }?["nodes"] as? [[String: Any]] ?? []
    guard let web = nodes.first(where: { $0["name"] as? String == "Web" })?["id"] as? String,
          let wg = nodes.first(where: { $0["name"] as? String == "WG" })?["id"] as? String else {
      throw Failure(message: "the HTTP or WireGuard server did not join the local group")
    }
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let (messenger, controller) = channel(defaults, store)
    defer { withExtendedLifetime(controller) {} }
    let text = try await messenger.call("shareLinks",
      arguments: ["subscriptionId": local.subscription, "nodeIds": [local.node]])["text"] as? String
    guard let text, text == (try await store.shareLinks(subscriptionID: local.subscription, nodeIDs: [local.node])),
          text.hasPrefix("socks://"), text.hasSuffix("#Selected") else {
      throw Failure(message: "shareLinks did not return the store's link of a local group's server: \(text ?? "none")")
    }
    let httpText = try await messenger.call("shareLinks",
      arguments: ["subscriptionId": local.subscription, "nodeIds": [web]])["text"] as? String
    guard let httpText, httpText.hasPrefix("http://"), httpText.hasSuffix("#Web") else {
      throw Failure(message: "shareLinks did not return an http:// link for an HTTP proxy: \(httpText ?? "none")")
    }
    // Bulk sharing converts in one helper launch off the main actor, so another callback completes while it waits.
    let originalCore = store.invokeCore
    defer { store.invokeCore = originalCore }
    final class ShareGate: @unchecked Sendable {
      let lock = NSLock()
      var entered = false
      var continuation: CheckedContinuation<Void, Never>?
      func waitIfFirst() async {
        let shouldWait: Bool = lock.withLock {
          if entered { return false }
          entered = true
          return true
        }
        if shouldWait {
          await withCheckedContinuation { cont in
            lock.withLock { continuation = cont }
          }
        }
      }
      func isWaiting() -> Bool { lock.withLock { continuation != nil } }
      func release() {
        let cont = lock.withLock { let c = continuation; continuation = nil; return c }
        cont?.resume()
      }
    }
    let gate = ShareGate()
    defer { gate.release() }
    store.invokeCore = { requests in
      await gate.waitIfFirst()
      return try await originalCore(requests)
    }
    let launches = ProbeProcess.launchCount
    let bulkShare = Task {
      try await messenger.call("shareLinks",
        arguments: ["subscriptionId": local.subscription, "nodeIds": [web, local.node]])["text"] as? String
    }
    for _ in 0..<200 where !gate.isWaiting() {
      try await Task.sleep(for: .milliseconds(5))
    }
    guard gate.isWaiting() else {
      throw Failure(message: "bulk shareLinks did not enter off-actor conversion")
    }
    // Service another main-actor callback while bulk share conversion is suspended.
    let concurrentState = try await messenger.call("state")
    guard concurrentState["state"] as? String == "disconnected" else {
      gate.release()
      throw Failure(message: "main actor could not service state callback while bulk shareLinks was pending")
    }
    gate.release()
    let bulkLines = (try await bulkShare.value)?.components(separatedBy: "\n") ?? []
    guard bulkLines.count == 2, bulkLines[0].hasPrefix("socks://"), bulkLines[1].hasPrefix("http://") else {
      throw Failure(message: "bulk shareLinks did not preserve group order off-actor: \(bulkLines)")
    }
    guard ProbeProcess.launchCount - launches == 1 else {
      throw Failure(message: "bulk shareLinks started \(ProbeProcess.launchCount - launches) helpers, not one")
    }
    let refusals: [(arguments: [String: Any], code: String, details: String?)] = [
      (["subscriptionId": local.subscription, "nodeIds": [local.node, wg]], "no_share_link", "WG"),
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
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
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

  // A running tunnel on a provider's reserve group takes each refresh that changes what its core is asked: a policy that
  // only moves a server between the tiers, a new automatic entry the selection follows, and a server whose configuration
  // changed under the same ID. The same feed again changes nothing. `strict`: under the Strict kill switch, or else as a
  // fresh install has it, with no saved settings: a group asks for no level and no routes of the tunnel.
  static func providerReserveRefreshCheck(defaults: UserDefaults, strict: Bool = true) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-reserve-refresh-\(UUID())")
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
      accessGroup: { "TEST.com.elarni.reserve-refresh-checks" })
    let store = try SubscriptionStore(directory: directory,
      routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets.withCatalogKey())
    // The local HTTP fixture supplies the body. Simulate the metadata from a final HTTPS response
    // at the fetch/import boundary. The Go fetch tests exercise the transport restriction.
    let invoke = store.invokeCore
    store.invokeCore = { requests in
      try await invoke(requests.map { request in
        let prefix = "#elarni-reserve: "
        guard request.method == "importClientProfiles", let body = request.payload["text"] as? String,
              let line = body.split(separator: "\n").first(where: { $0.hasPrefix(prefix) }) else { return request }
        var payload = request.payload
        var headers = payload["headers"] as? [String: String] ?? [:]
        headers["elarni-reserve"] = String(line.dropFirst(prefix.count))
        payload["headers"] = headers
        payload["sourceURL"] = "https://127.0.0.1/feed"
        return SubscriptionFeedFetcher.CoreRequest(method: request.method, payload: payload)
      })
    }
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate); try store.finishPublication(candidate)
    }
    func feed(primary: [String], reserve: [String], ports: [String: Int] = [:]) throws -> String {
      let policy = try JSONSerialization.data(withJSONObject: ["v": 1, "primary": primary, "reserve": reserve], options: [.sortedKeys])
      let encoded = policy.base64EncodedString().replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
      return "#elarni-reserve: \(encoded)\n" + ["Auto": 1080, "NL": 1081, "Mobile": 1082].sorted { $0.value < $1.value }
        .map { "socks://127.0.0.1:\(ports[$0.key] ?? $0.value)#\($0.key)" }.joined(separator: "\n")
    }
    // A provider's policy comes only with a fetched feed: a loopback one serves the text the check sets.
    let server = try LoopbackFeed(body: try feed(primary: ["Auto", "NL"], reserve: ["Mobile"]))
    defer { server.close() }
    let id = try store.register(urlText: "http://127.0.0.1:\(server.port)/feed")
    func refresh(interactive: Bool = true) async throws {
      var result = try await store.refresh(id: id, interactive: interactive)
      for _ in 0..<8 {
        guard let challenge = result.warning?.challenge else { break }
        result = try await store.refresh(id: id, interactive: interactive, challenge: challenge)
      }
      guard result.warning == nil else { throw Failure(message: "the feed's refresh was not approved: \(String(describing: result.warning))") }
    }
    try await refresh()
    func node(_ name: String) throws -> String {
      let nodes = (store.snapshot()["subscriptions"] as! [[String: Any]]).flatMap { $0["nodes"] as! [[String: Any]] }
      guard let id = nodes.first(where: { $0["name"] as? String == name })?["id"] as? String else {
        throw Failure(message: "no server \(name)")
      }
      return id
    }
    let auto = try node("Auto"), nl = try node("NL"), mobile = try node("Mobile")
    try store.commitSelection(nodeID: auto)
    guard store.providerGroup(nodeID: auto)?.reserve == [mobile] else {
      throw Failure(message: "the feed's reserve policy was not kept: \(String(describing: store.providerGroup(nodeID: auto)))")
    }
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    if strict {
      defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
        forKey: "ElarniTunnelSettingsV1")
    } else {
      defaults.removeObject(forKey: "ElarniTunnelSettingsV1")
    }
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.providerState = "connected"
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { manager.system() })
    defer { withExtendedLifetime(controller) {} }
    controller.validateRefresh = { _ in }
    _ = try await messenger.call("state")
    func plan(_ data: Data?) throws -> [String: Any] {
      try data.flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
    }
    func savedPlan() -> Data? {
      (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration?["planPayload"] as? Data
    }
    func ref(_ node: String) throws -> String { try store.outboundRef(nodeID: node) }
    func group(_ data: Data?) throws -> (own: String?, servers: [String], reserve: [String]) {
      let object = try plan(data), failover = object["failover"] as? [String: Any]
      return (object["secretRef"] as? String, failover?["servers"] as? [String] ?? [], failover?["reserve"] as? [String] ?? [])
    }
    let running = try controller.makePlan(secretRef: try ref(auto))
    guard try group(running) == (try ref(auto), [try ref(nl), try ref(mobile)], [try ref(mobile)]) else {
      throw Failure(message: "the group's plan: \(try group(running))")
    }
    // The same two tiers at each kill switch level and under the user's own routes, which the plan keeps. The core's
    // checks go through the member they check; what the app itself checks by, and Xray's own TUN, keep their limits.
    var standard = AppTunnelSettings(), all = AppTunnelSettings(), routed = AppTunnelSettings(), ownTUN = AppTunnelSettings()
    standard.protectOnFailure = true
    all.includeAllNetworks = true
    routed.includedRoutes = ["0.0.0.0/0"]
    routed.excludedRoutes = ["192.168.0.0/16"]
    ownTUN.xrayTunEnabled = true
    for (name, settings) in [("defaults", AppTunnelSettings()), ("Standard", standard), ("Strict", all), ("own routes", routed)] {
      let made = try controller.makePlan(secretRef: try ref(auto), settings: settings)
      guard try group(made) == (try ref(auto), [try ref(nl), try ref(mobile)], [try ref(mobile)]) else {
        throw Failure(message: "the group's plan under \(name): \(try group(made))")
      }
      let kept = try plan(made)["settings"] as? [String: Any]
      guard kept?["includedRoutes"] as? [String] == settings.includedRoutes,
            kept?["excludedRoutes"] as? [String] == settings.excludedRoutes else {
        throw Failure(message: "the group's plan changed the routes under \(name)")
      }
    }
    guard try group(controller.makePlan(secretRef: try ref(auto), settings: ownTUN)).servers.isEmpty else {
      throw Failure(message: "a group reached Xray's own TUN, whose core holds one server")
    }
    // The user's own recovery and a server picked by hand keep their rules: recovery moves only under Strict with
    // the whole device in the tunnel, and names no reserve; a pick is that server alone.
    var own = AutomationConfiguration()
    own.enabled = true
    own.policy = .orderedFallback
    own.subscriptionID = id
    own.nodeIDs = [auto, nl]
    own.targets = AutomationConfiguration.builtInTargets
    for settings in [AppTunnelSettings(), standard, routed] {
      guard try group(controller.makePlan(secretRef: try ref(auto), automation: own, settings: settings)).servers.isEmpty else {
        throw Failure(message: "the user's recovery moved servers without Strict")
      }
    }
    guard try group(controller.makePlan(secretRef: try ref(auto), automation: own, settings: all)) == (try ref(auto), [try ref(nl)], []),
          try group(controller.makePlan(secretRef: try ref(nl), settings: AppTunnelSettings())) == (try ref(nl), [], []),
          try group(controller.makePlan(secretRef: try ref(nl), settings: all)) == (try ref(nl), [], []) else {
      throw Failure(message: "the user's recovery or a picked server took the group's plan")
    }
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": running]
    func refresh(_ text: String) async throws {
      server.body = text
      try await refresh(interactive: false)
    }
    // The same feed: nothing reaches the provider.
    try await refresh(try feed(primary: ["Auto", "NL"], reserve: ["Mobile"]))
    guard session.switches == 0, savedPlan() == running else {
      throw Failure(message: "an unchanged feed switched the running tunnel")
    }
    // Only the tiers move, with the same servers: the running tunnel takes the new plan.
    try await refresh(try feed(primary: ["Auto"], reserve: ["NL", "Mobile"]))
    guard session.switches == 1, try group(session.switched) == (try ref(auto), [try ref(nl), try ref(mobile)], [try ref(nl), try ref(mobile)]),
          savedPlan() == session.switched, store.selectedNodeID() == auto else {
      throw Failure(message: "a policy-only refresh did not reach the running tunnel: \(session.switches), \(try group(session.switched))")
    }
    // The provider names another automatic entry: the selection follows it, and so does the running tunnel.
    try await refresh(try feed(primary: ["NL", "Auto"], reserve: ["Mobile"]))
    guard store.selectedNodeID() == nl, session.switches == 2,
          try group(session.switched) == (try ref(nl), [try ref(auto), try ref(mobile)], [try ref(mobile)]),
          savedPlan() == session.switched, store.providerGroup(nodeID: nl)?.primary == [nl, auto] else {
      throw Failure(message: "the running tunnel did not follow the new entry: \(String(describing: store.selectedNodeID())), \(try group(session.switched))")
    }
    // A member's configuration changed under the same ID: the plan names its new secret.
    let staleMobile = try ref(mobile)
    try await refresh(try feed(primary: ["NL", "Auto"], reserve: ["Mobile"], ports: ["Mobile": 1083]))
    guard try node("Mobile") == mobile, try ref(mobile) != staleMobile, session.switches == 3,
          try group(session.switched) == (try ref(nl), [try ref(auto), try ref(mobile)], [try ref(mobile)]), savedPlan() == session.switched else {
      throw Failure(message: "a member's new configuration did not reach the running tunnel: \(try group(session.switched))")
    }
    // On the reserve, what goes through the tunnel is the reserve's: no check or session counts for the entry.
    session.runningPlan = savedPlan()
    session.failover = ["active": try ref(mobile), "switches": 1, "exhausted": false, "members": [[String: Any]]()]
    func succeeded() -> Double? {
      (store.snapshot()["subscriptions"] as! [[String: Any]]).flatMap { $0["nodes"] as! [[String: Any]] }
        .first { $0["id"] as? String == nl }?["lastSuccessAt"] as? Double
    }
    // A new session of the provider, on the reserve.
    session.generation += 1
    let earlier = succeeded()
    _ = try await messenger.call("state")
    guard succeeded() == earlier else { throw Failure(message: "the reserve's session counted as the entry's success") }
    do {
      _ = try await messenger.call("pingNode", arguments: ["nodeId": nl, "protocol": "activeProxy", "method": "GET",
        "mode": "default", "timeout": 5, "url": "https://127.0.0.1:9/generate_204"])
      throw Failure(message: "the entry's check went through the reserve")
    // Without Strict the app checks no server through the tunnel, a group's included (requireProbePolicy).
    } catch let failure as Failure where failure.message == (strict ? "pingNode: disconnect_to_test" : "pingNode: automation_unsupportedPolicy") {}
    session.failover?["reserveGroup"] = true
    session.failover?["exhausted"] = true
    let spent = try await messenger.call("state")
    guard spent["state"] as? String == "connected", spent["liveness"] as? String == "exhausted" else {
      throw Failure(message: "exhaustion lost the live tunnel or its failed verdict")
    }
    session.dropState = true
    let missed = try await messenger.call("state")
    session.dropState = false
    guard missed["liveness"] as? String == "exhausted" else {
      throw Failure(message: "a missing reply cleared the exhausted verdict")
    }
    session.failover?["exhausted"] = false
    session.failover?["active"] = try ref(nl)
    _ = try await messenger.call("state")
    guard let later = succeeded(), later > earlier ?? 0 else {
      throw Failure(message: "the entry's own session was not counted once the core was back")
    }
    session.failover = nil
    // A hidden member leaves the running group, or it is not hidden: no recovery round offers the plan again for a
    // group. A tunnel that refuses the plan without it keeps the server shown and the plan as it was.
    let grouped = savedPlan()
    session.switchCode = "rejected"
    do {
      _ = try await messenger.call("deleteNode", arguments: ["nodeId": mobile])
      throw Failure(message: "a reserve was hidden though the running tunnel kept it")
    } catch let failure as Failure where failure.message.hasPrefix("deleteNode: ") {}
    guard store.providerGroup(nodeID: nl)?.reserve == [mobile], savedPlan() == grouped, !controller.corePlanStale else {
      throw Failure(message: "a refused plan left the hide or a stale plan: \(String(describing: store.providerGroup(nodeID: nl)))")
    }
    // A tunnel that is down starts from its saved plan, which loses the hidden server with the hide.
    session.switchCode = "switched"
    session.fixtureStatus = .disconnected
    let switches = session.switches
    _ = try await messenger.call("deleteNode", arguments: ["nodeId": mobile])
    guard store.providerGroup(nodeID: nl) == nil, session.switches == switches,
          try group(savedPlan()) == (try ref(nl), [], []) else {
      throw Failure(message: "a hidden reserve stayed in the saved plan: \(try group(savedPlan()))")
    }
    print("PASS a running provider group takes a policy-only refresh, a new automatic entry and a member's new configuration\(strict ? "" : " (no saved settings)")")
  }

  // A tunnel that recovery may move names the other allowed servers in its plan, for its core to move to by
  // itself (TunnelPlan.failover). When the core has moved, the selection follows it with nothing restarted;
  // a provider that refuses leaves the selection and the plan as they were.
  static func coreFailoverCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-core-failover-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, other) = try await twoSubscriptions(directory)
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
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
    let group = try await store.registerProfiles("socks://127.0.0.1:1082#Extra")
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
    try store.routing.importProviderOn(rules("Core rules"), subscriptionID: selected.subscription)
    // The other subscription has a routing profile of its own that says something else, and its server another IP
    // preference than the settings give the selected one: a tunnel of its own, which the core holds behind the
    // selected server's and moves to with its rules.
    try store.routing.importProviderOn(rules("Other rules", site: "full:example.org"), subscriptionID: other.subscription)
    _ = try await store.setNodeIPPreference(nodeID: other.node, preference: "ipv6")
    guard Set((store.routing.snapshot()["assignments"] as! [String: String]).values).count == 2 else {
      throw Failure(message: "rules fixture: the two subscriptions share one routing profile")
    }
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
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
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
    defaults.set(try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "includeAllNetworks": true]),
      forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let group = try await store.registerProfiles((0..<17).map { "socks://127.0.0.1:\(1100 + $0)#More\($0)" }.joined(separator: "\n"))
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
    let (messenger, controller) = channel(defaults, store, manager)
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
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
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
    let httpPort = try await messenger.call("tunnelSettings")["httpPort"] as! Int
    let otherRef = try store.outboundRef(nodeID: other.node)
    let invalid: [[String: String]] = [["/Applications/C.app/": "direct"], [apps[0]: "server:\(otherRef)"], [apps[0]: "node:"],
      [apps[0]: "proxy:socks5://192.0.2.1:1080"], [apps[0]: "proxy:socks5://user:secret@127.0.0.1:1080"],
      [apps[0]: "proxy:socks5://127.0.0.1"]]
    for targets in invalid {
      do { _ = try await update(targets); throw Failure(message: "settings accepted the per-app target \(targets)") }
      catch let failure as Failure where failure.message == "updateTunnelSettings: invalid_settings" {}
    }
    // Own-port conflicts report per_app_proxy_own_port with conflicting rules in list order.
    do {
      _ = try await update([apps[0]: "proxy:socks5://127.0.0.1:\(socksPort)", apps[1]: "proxy:http://127.0.0.1:\(socksPort)"])
      throw Failure(message: "settings accepted per-app proxies on socksPort")
    } catch let failure as Failure where failure.message == "updateTunnelSettings: per_app_proxy_own_port" {
      guard messenger.lastError?.details as? [String] == apps else {
        throw Failure(message: "own-port SOCKS error details: \(String(describing: messenger.lastError?.details))")
      }
    }
    // HTTP port conflicts only when httpInboundEnabled is true.
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "httpInboundEnabled": false, "perAppMode": "bypass", "perAppProcesses": apps,
      "perAppTargets": [apps[1]: "proxy:http://127.0.0.1:\(httpPort)"]])
    do {
      _ = try await messenger.call("updateTunnelSettings", arguments: ["httpInboundEnabled": true])
      throw Failure(message: "enabling HTTP inbound accepted conflicting per-app proxy")
    } catch let failure as Failure where failure.message == "updateTunnelSettings: per_app_proxy_own_port" {
      guard messenger.lastError?.details as? [String] == [apps[1]] else {
        throw Failure(message: "own-port HTTP error details: \(String(describing: messenger.lastError?.details))")
      }
    }
    do {
      _ = try AppTunnelSettings(arguments: ["xrayTunEnabled": true, "perAppMode": "bypass", "perAppProcesses": [apps[0]],
        "perAppTargets": [apps[0]: "proxy:socks5://127.0.0.1:\(socksPort)"]], base: .defaults)
      throw Failure(message: "AppTunnelSettings.validate accepted own socksPort")
    } catch RunnerTunnelError.perAppProxyOwnPort(let rules) where rules == [apps[0]] {}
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
    _ = try await store.delete(id: other.subscription)
    _ = try await messenger.call("assignRoutingProfile", arguments: ["subscriptionId": selected.subscription])
    do { _ = try await messenger.call("connect"); throw Failure(message: "Connect accepted a deleted per-app target server") }
    catch let failure as Failure where failure.message == "connect: per_app_target_missing" {}
    guard manager.fixtureSession.starts == 0 else { throw Failure(message: "a deleted per-app target server started the tunnel") }
    print("PASS per-app server targets reach the plan by keychain entry; a deleted one fails Connect, not catalog changes")

    // Assigning a disabled routing profile with enable: true to a deleted/unknown subscription must fail without enabling it.
    let importedRoute = try await messenger.call("importRouting", arguments: [
      "content": #"{"Name":"Stale Sub Fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#,
    ])
    let routeId = ((importedRoute["profiles"] as? [[String: Any]])?.first { $0["name"] as? String == "Stale Sub Fixture" }?["id"] as? String)!
    _ = try await messenger.call("setRoutingProfileEnabled", arguments: ["id": routeId, "enabled": false])
    do {
      _ = try await messenger.call("assignRoutingProfile", arguments: [
        "subscriptionId": other.subscription, "profileId": routeId, "enable": true,
      ])
      throw Failure(message: "assignRoutingProfile accepted a deleted subscription ID")
    } catch let failure as Failure where failure.message.hasPrefix("assignRoutingProfile:") {}
    let routingAfter = try await messenger.call("routingProfiles")
    let routeAfter = (routingAfter["profiles"] as? [[String: Any]])?.first { $0["id"] as? String == routeId }
    guard routeAfter?["enabled"] as? Bool == false else {
      throw Failure(message: "failed assignRoutingProfile with stale subscription ID enabled the profile")
    }
    print("PASS macOS assignRoutingProfile validates subscriptionID before enabling a disabled profile")

    // The editor names this revision when it saves the first rule with a server of its own: no policy is stored yet.
    guard store.routing.snapshot()["revision"] == nil else { throw Failure(message: "the fixture already has a policy") }
    let duplicated = try await messenger.call("duplicateRoutingProfile", arguments: ["id": routeId])
    let revisionOfCopy = store.coordinatedRevision
    let deleted = try await messenger.call("deleteRoutingProfile", arguments: ["id": duplicated["duplicatedId"] as! String])
    let revisions = [duplicated, deleted, try await messenger.call("routingProfiles")].map { ($0["revision"] as? NSNumber)?.uint64Value }
    guard revisions == [revisionOfCopy, store.coordinatedRevision, store.coordinatedRevision], revisionOfCopy > 0 else {
      throw Failure(message: "routing replies named the revisions \(revisions), not \(revisionOfCopy) and \(store.coordinatedRevision)")
    }
    print("PASS a routing reply names the revision before the first policy is stored")

    _ = try await messenger.call("disconnect")
    _ = try await update([apps[0]: "node:\(selected.node)"])
    let password = "per-app-target-check"
    let backup = try await messenger.call("exportCatalogBackup", arguments: ["password": password, "headless": true])["text"] as! String
    do {
      _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": "another-password", "headless": true, "content": backup])
      throw Failure(message: "a backup opened with a wrong password")
    } catch let failure as Failure where failure.message == "restoreCatalogBackup: invalid_backup" {}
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
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
    let app = "/Applications/A.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(selected.node)"]])
    let password = "per-app-restore-check"
    let document = try elsewhere.backupCatalog().document
    func sealed(_ document: [String: Any]) async throws -> String {
      try await TunnelMethodChannel.invokeCore(method: "sealCatalogBackup", payload: ["catalog": document, "password": password])["text"] as! String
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
        "content": try await sealed(refused)])
      throw Failure(message: "the Mac restored a backup with a group choice its server does not offer")
    } catch let failure as Failure where failure.message.hasPrefix("restoreCatalogBackup: ") {}
    guard try await messenger.call("tunnelSettings")["perAppTargets"] as? [String: String] == [app: "node:\(selected.node)"],
          (store.snapshot() as NSDictionary).isEqual(before) else {
      throw Failure(message: "a failed restore changed the per-app targets or the catalog")
    }

    _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": password, "headless": true,
      "content": try await sealed(document)])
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
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
    let apps = ["/Applications/A.app/", "/Applications/B.app/", "/Applications/C.app/", "/Applications/D.app/"]
    // A link import joins the shown server's group: a server of this Mac that the backup does not have.
    let spareGroup = try await store.registerProfiles("socks://127.0.0.1:1082#Spare")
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
    // Leave apps[2] pointing at a gone server (as after a refresh) so restoreCatalogBackup exercises remapping it.
    _ = try await store.delete(id: other.subscription)
    guard try await messenger.call("tunnelSettings")["perAppTargets"] as? [String: String] == targets else {
      throw Failure(message: "store.delete changed the per-app targets")
    }
    let password = "per-app-restore-fallback-check"
    let sealed = try await TunnelMethodChannel.invokeCore(method: "sealCatalogBackup",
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
    let shownGroup = try await elsewhere.registerProfiles("socks://127.0.0.1:1085#Shown")
    _ = try await elsewhere.refresh(id: shownGroup)
    guard shownGroup == copy.subscription else { throw Failure(message: "the shown server did not join the copy's group") }
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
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
    let sealed = try await TunnelMethodChannel.invokeCore(method: "sealCatalogBackup",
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

  /// Shared Rust `catalogBackup` golden fixtures over live FFI, strict `schemaVersion == 1` validation
  /// (including CFBoolean `true`), the hidden-direct-ID -> shown-identity fallback regression, and cross-writer restore.
  static func catalogBackupContractCheck(defaults: UserDefaults) async throws {
    let fixtureURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().appendingPathComponent("native/elarni-domain/tests/fixtures/catalog_backup.json")
    guard let fixture = try JSONSerialization.jsonObject(with: try Data(contentsOf: fixtureURL)) as? [String: Any],
          fixture["schemaVersion"] as? Int == 1, let cases = fixture["cases"] as? [[String: Any]], cases.count >= 30 else {
      throw Failure(message: "invalid catalog_backup.json fixture")
    }
    guard let validExport = cases.first(where: { ($0["payload"] as? [String: Any])?["op"] as? String == "exportPlan" && ($0["response"] as? [String: Any])?["ok"] as? Bool == true })?["response"] as? [String: Any],
          let validRestore = cases.first(where: { ($0["payload"] as? [String: Any])?["op"] as? String == "restorePlan" && ($0["response"] as? [String: Any])?["ok"] as? Bool == true })?["response"] as? [String: Any] else {
      throw Failure(message: "missing valid golden export/restore cases in catalog_backup.json")
    }
    for bad: Any? in [nil, NSNull(), 0, 2, "1", true, 1.5] {
      var badExport = validExport
      var badRestore = validRestore
      if let value = bad {
        badExport["schemaVersion"] = value
        badRestore["schemaVersion"] = value
      } else {
        badExport.removeValue(forKey: "schemaVersion")
        badRestore.removeValue(forKey: "schemaVersion")
      }
      do { _ = try RoutingDomainDecoder.decodeCatalogBackupExportPlan(badExport); throw Failure(message: "export accepted \(String(describing: bad))") } catch is RoutingStoreError {}
      do { _ = try RoutingDomainDecoder.decodeCatalogBackupRestorePlan(badRestore); throw Failure(message: "restore accepted \(String(describing: bad))") } catch is RoutingStoreError {}
    }
    for entry in cases {
      guard let name = entry["name"] as? String, let payload = entry["payload"] as? [String: Any],
            let expected = entry["response"] as? [String: Any], let op = payload["op"] as? String else {
        throw Failure(message: "malformed catalog_backup.json case")
      }
      if op == "exportPlan" {
        guard try RoutingDomainDecoder.catalogBackupExportPlan(payload) == RoutingDomainDecoder.decodeCatalogBackupExportPlan(expected) else {
          throw Failure(message: "catalogBackup exportPlan mismatch on \(name)")
        }
      } else {
        guard try RoutingDomainDecoder.catalogBackupRestorePlan(payload) == RoutingDomainDecoder.decodeCatalogBackupRestorePlan(expected) else {
          throw Failure(message: "catalogBackup restorePlan mismatch on \(name)")
        }
      }
    }
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-backup-contract-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, _) = try await twoSubscriptions(directory.appendingPathComponent("device"))
    let selectedConfig = try store.outbound(nodeID: selected.node)
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data("{}".utf8)); manager.fixtureSession.fixtureStatus = .disconnected
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer { defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1"); defaults.removeObject(forKey: TunnelMethodChannel.automationKey) }
    let app = "/Applications/Regression.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(selected.node)"]])
    let diffCfg: [String: Any] = ["outbounds": [["protocol": "socks", "tag": "proxy", "settings": ["servers": [["address": "127.0.0.1", "port": 1086]]]]]]
    let groupCfg: [String: Any] = [
      "outbounds": [
        ["tag": "one", "protocol": "socks", "settings": ["servers": [["address": "127.0.0.1", "port": 1081]]]],
        ["tag": "two", "protocol": "socks", "settings": ["servers": [["address": "127.0.0.1", "port": 1082]]]],
        ["tag": "PROXY", "protocol": "blackhole"],
      ],
      "elarniGroups": [["name": "PROXY", "type": "select", "options": ["one", "two"], "selected": "one"]],
      "routing": ["rules": [["type": "field", "network": "tcp,udp", "outboundTag": "PROXY"]]],
    ]
    let tgCfg: [String: Any] = ["url": "tg://proxy?server=proxy.example&port=443&secret=000102030405060708090a0b0c0d0e0f"]
    let routeProfile: [String: Any] = ["Name": "Shared Rules", "GlobalProxy": true, "BlockSites": ["example.invalid"],
      "RemoteDNSType": "DoU", "DomesticDNSType": "DoU", "RemoteDNSIP": "1.1.1.1", "DomesticDNSIP": "1.1.1.1"]
    let hiddenDoc: [String: Any] = [
      "version": 1, "selectedNodeId": "shown-match",
      "subscriptions": [
        ["id": "sub-1", "name": "Local One", "nodes": [["id": "other-shown", "name": "Other", "format": "xrayProfile", "config": diffCfg]],
         "hiddenNodes": [["id": selected.node, "name": "Hidden Same ID", "format": "xrayProfile", "config": diffCfg]]],
        ["id": "sub-2", "name": "Remote Two", "url": "https://provider.invalid/feed", "manualRouting": true,
         "nodes": [
           ["id": "shown-match", "name": "My Renamed Server", "providerName": "Provider Server",
            "format": "xrayProfile", "config": selectedConfig, "favorite": true, "ipPreference": "ipv6"],
           ["id": "tg-1", "name": "TG", "format": "telegram", "config": tgCfg],
         ],
         "hiddenNodes": [["id": "hid-2", "name": "Hidden Two", "format": "xrayProfile", "config": diffCfg]]],
      ],
      "routes": [["id": "r-prov", "profile": routeProfile, "providerProfile": routeProfile,
                  "providerSubscriptionId": "sub-2", "enabled": true, "edited": true]],
      "assignments": ["sub-2": "r-prov"],
    ]
    let password = "cross-writer-backup-password"
    let sealed = try await TunnelMethodChannel.invokeCore(method: "sealCatalogBackup", payload: ["catalog": hiddenDoc, "password": password])["text"] as! String
    let beforeSnapshot = store.snapshot() as NSDictionary
    do {
      _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": "wrong-backup-password", "headless": true, "content": sealed])
      throw Failure(message: "wrong backup password was accepted")
    } catch let failure as Failure where failure.message.hasPrefix("restoreCatalogBackup: ") {}
    guard (store.snapshot() as NSDictionary).isEqual(beforeSnapshot),
          try await messenger.call("tunnelSettings")["perAppTargets"] as? [String: String] == [app: "node:\(selected.node)"] else {
      throw Failure(message: "wrong password modified catalog or per-app targets")
    }
    _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": password, "headless": true, "content": sealed])
    let subs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    guard subs.count == 2, let sub2ID = subs[1]["id"] as? String,
          let sub2Nodes = subs[1]["nodes"] as? [[String: Any]], sub2Nodes.count == 2,
          let shownMatchID = sub2Nodes[0]["id"] as? String, shownMatchID != selected.node,
          sub2Nodes[0]["name"] as? String == "My Renamed Server", sub2Nodes[0]["favorite"] as? Bool == true,
          sub2Nodes[0]["ipPreference"] as? String == "ipv6", (subs[1]["hiddenNodes"] as? [Any])?.count == 1,
          store.routing.isManual(subscriptionID: sub2ID), store.selectedNodeID() == shownMatchID else {
      throw Failure(message: "hidden fallback backup restore lost expected fields: \(subs)")
    }
    let targetsAfter = try await messenger.call("tunnelSettings")["perAppTargets"] as? [String: String]
    guard targetsAfter == [app: "node:\(shownMatchID)"] else {
      throw Failure(message: "hidden direct ID regression failed: expected node:\(shownMatchID), got \(String(describing: targetsAfter))")
    }

    // Cross-writer round-trip: seal and restore Desktop, Android, and Apple writer documents through the real Go core & Rust compiler.
    let writerCases: [(name: String, doc: [String: Any], wantName: String, wantSelected: Bool, wantIP: String?, wantNodes: Int, wantRoutes: Int)] = [
      ("desktop", [
        "version": 1, "selectedNodeId": "desk-n1",
        "subscriptions": [[
          "id": "desk-local", "name": "My servers", "manualRouting": true,
          "nodes": [
            ["id": "desk-n1", "name": "Custom NL", "providerName": "NL-1", "format": "xrayProfile", "config": groupCfg, "groupOverrides": ["PROXY": "two"], "ipPreference": "ipv6", "favorite": true],
            ["id": "desk-tg", "name": "TG", "format": "telegram", "config": tgCfg],
          ],
          "hiddenNodes": [["id": "desk-h1", "name": "Hidden NL", "format": "xrayProfile", "config": groupCfg]],
        ]],
        "routes": [["id": "desk-r1", "profile": routeProfile, "providerProfile": routeProfile, "providerSubscriptionId": "desk-local", "enabled": true, "edited": true]],
        "assignments": ["desk-local": "desk-r1"],
      ], "Custom NL", true, "ipv6", 2, 1),
      ("android", [
        "version": 1, "selectedNodeId": NSNull(),
        "subscriptions": [[
          "id": "and-remote", "name": "Provider", "url": "https://provider.invalid/sub", "shareLink": "https://provider.invalid/sub",
          "fallbackHosts": ["fallback.invalid"], "fetchOptions": ["userAgent": "Elarni/1.0", "refreshHours": "12"], "manualRouting": true,
          "nodes": [
            ["id": "and-n1", "name": "Renamed", "providerName": "Orig", "format": "xrayProfile", "config": groupCfg, "groupOverrides": ["PROXY": "two"], "ipPreference": "ipv4", "favorite": true],
          ],
          "hiddenNodes": [["id": "and-h1", "name": "Hidden", "format": "xrayProfile", "config": groupCfg]],
        ]],
        "routes": [
          ["id": "and-r1", "profile": routeProfile, "providerProfile": routeProfile, "providerSubscriptionId": "and-remote", "enabled": true, "edited": false],
          ["id": "and-r2", "profile": routeProfile, "enabled": false, "edited": true],
        ],
        "assignments": ["and-remote": "and-r1"],
      ], "Renamed", false, "ipv4", 1, 2),
      ("apple", [
        "version": 1, "selectedNodeId": "app-n1",
        "subscriptions": [[
          "id": "app-sub", "name": "Apple Sub", "url": "https://provider.invalid/feed", "fallbackHosts": [String](), "fetchOptions": [String: String](), "manualRouting": true,
          "nodes": [
            ["id": "app-n1", "name": "My Apple Node", "providerName": "NL-Apple", "format": "xrayProfile", "config": groupCfg, "groupOverrides": ["PROXY": "two"], "ipPreference": NSNull(), "favorite": true],
            ["id": "app-tg", "name": "TG", "format": "telegram", "config": tgCfg, "groupOverrides": [String: String](), "ipPreference": NSNull()],
          ],
          "hiddenNodes": [["id": "app-h1", "name": "Hidden Apple", "format": "xrayProfile", "config": groupCfg, "groupOverrides": [String: String](), "ipPreference": NSNull()]],
        ]],
        "routes": [["id": "app-r1", "profile": routeProfile, "providerProfile": routeProfile, "providerSubscriptionId": "app-sub", "enabled": true, "edited": true]],
        "assignments": ["app-sub": "app-r1"],
      ], "My Apple Node", true, nil, 2, 1),
    ]
    for w in writerCases {
      let writerSealed = try await TunnelMethodChannel.invokeCore(method: "sealCatalogBackup", payload: ["catalog": w.doc, "password": password])["text"] as! String
      _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": password, "headless": true, "content": writerSealed])
      let wSubs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
      guard wSubs.count == 1, let subID = wSubs[0]["id"] as? String,
            let wNodes = wSubs[0]["nodes"] as? [[String: Any]], wNodes.count == w.wantNodes,
            let nodeID = wNodes[0]["id"] as? String,
            wNodes[0]["name"] as? String == w.wantName,
            wNodes[0]["favorite"] as? Bool == true,
            (wNodes[0]["ipPreference"] as? String) == w.wantIP,
            let groups = wNodes[0]["groups"] as? [[String: Any]],
            groups.first?["selected"] as? String == "two",
            (wSubs[0]["hiddenNodes"] as? [Any])?.count == 1,
            store.routing.isManual(subscriptionID: subID),
            (store.selectedNodeID() == (w.wantSelected ? nodeID : nil)),
            let rSnap = store.routing.snapshot()["profiles"] as? [[String: Any]], rSnap.count == w.wantRoutes,
            let rBackup = (try store.routing.backupCatalog()["routes"] as? [[String: Any]]), rBackup.count == w.wantRoutes,
            rBackup[0]["providerProfile"] != nil, rBackup[0]["providerSubscriptionId"] as? String == subID,
            let assigns = store.routing.snapshot()["assignments"] as? [String: String], assigns[subID] == rBackup[0]["id"] as? String else {
        throw Failure(message: "macOS cross-writer \(w.name) restore mismatch: \(wSubs)")
      }
      if w.name == "desktop" {
        let reExport = try store.backupCatalog()
        let reNode = (((reExport.document["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]])?.first)
        guard reNode?["name"] as? String == "Custom NL", reNode?["providerName"] as? String == "NL-1" else {
          throw Failure(message: "macOS cross-writer desktop rename/providerName did not survive re-export")
        }
      }
      _ = try controller.makePlan(secretRef: try store.outboundRef(nodeID: nodeID))
    }
    print("PASS catalogBackup contract fixtures, schemaVersion==1 guard, hidden-ID shown-identity fallback, and Desktop/Android/Apple cross-writer compile & restore")
  }

  // The window hears whether the running tunnel uses a server, and where a server's own configuration sends the rest;
  // the plan tells the extension what of its routing the user chose.
  static func serverUseCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-server-use-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = try makeFixtureStore(in: directory)
    func imported(_ text: String) async throws -> String {
      let known = Set(nodes().map { $0["id"] as! String })
      _ = try await store.refresh(id: try await store.registerProfiles(text), explicitImport: true)
      guard let id = nodes().map({ $0["id"] as! String }).first(where: { !known.contains($0) }) else {
        throw Failure(message: "server use fixture import")
      }
      return id
    }
    func nodes() -> [[String: Any]] {
      (store.snapshot()["subscriptions"] as! [[String: Any]]).flatMap { $0["nodes"] as! [[String: Any]] }
    }
    let server = #"{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}"#
    let free = #"{"tag":"direct","protocol":"freedom"}"#
    let direct = try await imported(#"{"remarks":"Direct","outbounds":[\#(free),\#(server)]}"#)
    let proxied = try await imported(#"{"remarks":"Proxied","outbounds":[\#(server),\#(free)]}"#)
    try store.commitSelection(nodeID: direct)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    defer { try? TunnelCommandCoordinator(defaults: defaults).persist(.disconnected) }
    let manager = SwitchManager(plan: Data("{}".utf8)), session = manager.fixtureSession
    session.providerState = "connected"
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    _ = try controller.subscriptionStore()
    for (id, expected) in [(direct, true), (proxied, false), ("missing", false)] {
      guard try await messenger.call("serverDefault", arguments: ["id": id])["direct"] as? Bool == expected else {
        throw Failure(message: "serverDefault of \(id == direct ? "Direct" : id == proxied ? "Proxied" : id) is not \(expected)")
      }
    }
    for use in ["unused", "chosen", nil] {
      session.serverUse = use
      let reply = try await messenger.call("state")
      guard reply["state"] as? String == "connected", reply["serverUse"] as? String == use else {
        throw Failure(message: "the state does not say serverUse \(use ?? "none"): \(reply)")
      }
    }
    func routing() throws -> Bool? {
      let plan = try controller.makePlan(secretRef: store.outboundRef(nodeID: direct))
      let choices = try JSONDecoder().decode(TunnelPlan.self, from: plan).choices
      guard choices?.groups == [:] else { throw Failure(message: "the plan names group choices nobody made") }
      return choices?.routing
    }
    let subscription = try store.subscriptionID(nodeID: direct)
    guard try routing() == false else { throw Failure(message: "a plan without a routing profile calls its routing chosen") }
    let profile = try store.routing.create(#"{"Name":"Mine","GlobalProxy":"false"}"#)
    _ = try store.routing.assign(subscriptionID: subscription, profileID: profile)
    guard try routing() == true else { throw Failure(message: "the plan does not say the user assigned the routing profile") }
    _ = try store.routing.assign(subscriptionID: subscription, profileID: nil)
    guard try routing() == false else { throw Failure(message: "choosing no profile was called a routing choice") }
    // A refresh rewrites the provider's own profile, also one the user assigned by hand: when it turns Direct, that is
    // not the user's choice until they edit it.
    let owner = try store.subscriptionID(nodeID: proxied)
    func use() throws -> String? {
      let plan = try controller.makePlan(secretRef: store.outboundRef(nodeID: proxied))
      guard let choices = try JSONDecoder().decode(TunnelPlan.self, from: plan).choices else { throw Failure(message: "the plan has no choices") }
      var payload: [String: Any] = ["profile": try store.outbound(nodeID: proxied), "socksPort": 10890,
        "choices": ["routing": choices.routing, "groups": choices.groups] as [String: Any]]
      payload["routes"] = try store.routing.previewRoutes(subscriptionID: owner)
      return try RoutingDomainDecoder.request("compileProfile", payload: payload)["serverUse"] as? String
    }
    func theirs(proxy: Bool) -> String { #"{"Name":"Theirs","GlobalProxy":"\#(proxy)"}"# }
    try store.routing.importProvider(theirs(proxy: true), subscriptionID: owner)
    guard let profiles = store.routing.snapshot()["profiles"] as? [[String: Any]],
          let provided = profiles.first(where: { $0["providerSubscriptionId"] as? String == owner })?["id"] as? String else {
      throw Failure(message: "the provider's profile is missing")
    }
    _ = try store.routing.assign(subscriptionID: owner, profileID: provided)
    guard try use() == nil else { throw Failure(message: "a profile that uses the server was called Direct") }
    try store.routing.importProvider(theirs(proxy: false), subscriptionID: owner)
    guard try use() == "unused" else { throw Failure(message: "the provider's profile that turned Direct is not said: \(try use() ?? "none")") }
    _ = try store.routing.update(id: provided, content: theirs(proxy: false))
    guard try use() == "chosen" else { throw Failure(message: "the user's own edit is called the provider's: \(try use() ?? "none")") }
    _ = try await messenger.call("hideSubscriptionMove", arguments: ["id": subscription])
    print("PASS the window hears whether a server is used, and the plan carries the user's own choices")
  }

  // While connected, an update that drops the server an app is routed through still publishes, as
  // on Windows, Linux and Android: the tunnel keeps its plan and that server's secret, the refresh says
  // why, and once nothing runs the next Connect names the rule.
  static func perAppTargetRefreshCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-refresh-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.per-app-refresh-checks")
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Routed")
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
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    let restoreSettings = settingsRestorer(defaults)
    defer { restoreSettings() }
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
    keychain.values["subscription.\(id).source"] = Data("socks://127.0.0.1:1080#Selected".utf8)
    let reply = try await messenger.call("refreshSubscription", arguments: ["id": id])
    let notice = "A server that an app is routed through is gone from its subscription. The connection keeps the old settings; " +
      "choose another server for that app in Per-app routing."
    guard store.names(nodeID: routed) == nil, store.selectedNodeID() == selected, reply["notice"] as? String == notice,
          !store.publicationInProgress, !store.runtimeReconciliationRequired else {
      throw Failure(message: "a refresh that dropped a per-app target's server was not published with its notice: " +
        "\(String(describing: reply["notice"]))")
    }
    guard manager.fixtureSession.status == .connected, manager.fixtureSession.switches == 0, savedPlan() == running,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected, keychain.values[routedRef] != nil else {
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
    guard keychain.values[routedRef] == nil else { throw Failure(message: "the dropped per-app target's secret outlived the tunnel") }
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
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.per-app-selection-refresh-checks")
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Routed\nsocks://127.0.0.1:1082#Fallback")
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
    let (messenger, controller) = channel(defaults, store, manager)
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
    keychain.values["subscription.\(id).source"] = Data("socks://127.0.0.1:1082#Fallback".utf8)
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
          controller.automationStatus != "selectedNodeRemoved", keychain.values[selectedRef] != nil, keychain.values[routedRef] != nil else {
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
    guard keychain.values[selectedRef] == nil, keychain.values[routedRef] == nil else {
      throw Failure(message: "the dropped servers' secrets outlived the tunnel")
    }
    do { _ = try await messenger.call("connect"); throw Failure(message: "Connect accepted a per-app target a refresh dropped") }
    catch let failure as Failure where failure.message == "connect: per_app_target_missing" {}
    print("PASS a refresh that drops the selected and an app's server while connected selects the replacement, keeps the tunnel and says both")
  }

  // When a refresh removes the connected server and recovery is enabled, but the active policy forbids nested
  // probes (e.g. includeAllNetworks off or split routing), handover must fall through to the normal refreshPlan
  // switch without probing instead of skipping the server and disconnecting.
  static func probePolicyRefreshHandoverCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-probe-policy-handover-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.probe-policy-handover-checks")
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1082#Fallback")
    _ = try await store.refresh(id: id)
    let nodes = (store.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]]
    guard nodes.count == 2 else { throw Failure(message: "probe policy handover fixture import") }
    let selected = nodes[0]["id"] as! String, fallback = nodes[1]["id"] as! String
    try store.commitSelection(nodeID: selected)
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey]
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.fixtureStatus = .disconnected
    session.startable = true
    let (messenger, controller) = channel(defaults, store, manager)
    controller.validatePlanOverride = { _ in }
    defer { withExtendedLifetime(controller) {} }
    // includeAllNetworks: false makes requireProbePolicy throw AutomationFailure.unsupportedPolicy.
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": false, "includeAllNetworks": false])
    controller.automationConfiguration = AutomationConfiguration(
      schemaVersion: 1,
      enabled: true,
      policy: .orderedFallback,
      subscriptionID: id,
      nodeIDs: [selected, fallback],
      targets: [AutomationConfiguration.Target(id: "probe", url: "https://probe.example/", expectedStatus: 204, expectedBody: "")]
    )
    session.fixtureStatus = .connected
    keychain.values["subscription.\(id).source"] = Data("socks://127.0.0.1:1082#Fallback".utf8)
    _ = try await messenger.call("refreshSubscription", arguments: ["id": id])
    guard store.selectedNodeID() == fallback, session.stops == 0, session.switches == 1,
          session.fixtureStatus == .connected, controller.automationStatus != "selectedNodeRemoved",
          controller.automationCandidateFailures[fallback] == nil,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected else {
      throw Failure(message: "unsupported probe policy disconnected instead of handing over: " +
        "selected \(store.selectedNodeID() == fallback ? "fallback" : "other"), stops \(session.stops), " +
        "switches \(session.switches), status \(session.fixtureStatus.rawValue), automation \(controller.automationStatus)")
    }
    print("PASS unsupported probe policy during refresh handover switches via normal plan without disconnecting")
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
    let gone = try await store.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1082#Gone A\nsocks://127.0.0.1:1083#Gone B")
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
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    // Not in alphabetical order, and the two rules on deleted servers are not next to each other.
    let apps = ["/Applications/Zed.app/", "/Applications/Proxy.app/", "/Applications/Kept.app/",
                "/Applications/Alpha.app/", "/Applications/Direct.app/"]
    let targets = [apps[0]: "node:\(goneNodes[1])", apps[1]: "proxy:socks5://127.0.0.1:1080",
                   apps[2]: "node:\(other.node)", apps[3]: "node:\(goneNodes[0])", apps[4]: "direct"]
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": apps, "perAppTargets": targets])
    _ = try await store.delete(id: gone)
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

  // Saved data that can never be read again (storage_corrupt) fails every call with the desktop core's code;
  // resetStorage renames only what does not open, in its folder and never over another file, then starts
  // empty. A read that fails otherwise (storage_unavailable) or a catalog that opens is never reset.
  static func storageResetCheck(defaults: UserDefaults) async throws {
    let files = FileManager.default
    let root = files.temporaryDirectory.appendingPathComponent("elarni-storage-reset-\(UUID())")
    defer { try? files.removeItem(at: root) }
    let intentKey = "ElarniConnectionIntentV1"
    let kept = [intentKey, TunnelMethodChannel.automationKey].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    func storage(_ name: String, now: Date? = nil) -> CatalogStorage {
      let directory = root.appendingPathComponent(name, isDirectory: true)
      var storage = CatalogStorage(directory: directory,
        routingDirectory: directory.appendingPathComponent("routing", isDirectory: true), secretAccess: .catalogKeyOnly)
      if let now { storage.now = { now } }
      return storage
    }
    // keychainStore keeps the routing store in "routing" beside the catalog, as storage(_:) names it.
    func open(_ storage: CatalogStorage) throws -> SubscriptionStore {
      try keychainStore(storage.directory, group: "TEST.com.elarni.storage-reset-checks").store
    }
    func channel(_ storage: CatalogStorage) -> (ControlMessenger, TunnelMethodChannel) {
      let messenger = ControlMessenger()
      return (messenger, TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
        makeSubscriptions: { try open(storage) }, storageFolders: { storage }, loadPreferences: { [] }))
    }
    func failure(_ messenger: ControlMessenger, _ method: String) async -> String {
      do { _ = try await messenger.callAny(method); return "none" } catch { return messenger.lastError?.code ?? "\(error)" }
    }
    func status(_ messenger: ControlMessenger) async throws -> String {
      let value = try await messenger.call("storageStatus")
      return "\(value["code"] as? String ?? "null") \(value["resettable"] as? Bool == true)"
    }
    func listing(_ storage: CatalogStorage) -> [String] {
      [storage.directory, storage.routingDirectory].flatMap { folder in
        ((try? files.contentsOfDirectory(atPath: folder.path)) ?? []).sorted()
      }
    }
    func aside(_ folder: URL, _ stem: String) -> [String] {
      ((try? files.contentsOfDirectory(atPath: folder.path)) ?? []).filter { $0.hasPrefix(stem + ".unreadable-") }.sorted()
    }
    func stamped(_ name: String, _ stem: String) -> Bool {
      name.range(of: "^\(stem)\\.unreadable-[0-9]{8}T[0-9]{6}Z\\.json$", options: .regularExpression) != nil
    }
    func intent() -> TunnelCommandCoordinator.Intent? { TunnelCommandCoordinator(defaults: defaults).intent }

    // 1. A damaged catalog and journal: Reset keeps both, byte for byte, under new names and starts empty.
    let damaged = storage("damaged")
    try files.createDirectory(at: damaged.directory, withIntermediateDirectories: true)
    let catalogBytes = Data(#"{"schemaVersion":1,"subscriptions":["#.utf8)
    let journalBytes = Data("not a journal".utf8)
    try catalogBytes.write(to: damaged.directory.appendingPathComponent("subscriptions-v1.json"))
    try journalBytes.write(to: damaged.directory.appendingPathComponent("refresh-transaction-v1.json"))
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    do {
      let (messenger, controller) = channel(damaged)
      defer { withExtendedLifetime(controller) {} }
      for method in ["state", "subscriptions", "routingProfiles"] {
        let code = await failure(messenger, method)
        guard code == "storage_corrupt" else { throw Failure(message: "\(method) on a damaged catalog: \(code)") }
      }
      let before = listing(damaged)
      guard try await status(messenger) == "storage_corrupt true", listing(damaged) == before else {
        throw Failure(message: "storageStatus did not offer to reset a damaged catalog, or changed its files")
      }
      let reset = try await messenger.call("resetStorage")
      let name = reset["name"] as? String ?? ""
      let journal = aside(damaged.directory, "refresh-transaction-v1")
      guard reset["setAside"] as? Bool == true, reset["state"] as? String == "disconnected",
            stamped(name, "subscriptions-v1"),
            try savedCatalog(damaged.directory.appendingPathComponent(name)) == catalogBytes,
            journal.count == 1, stamped(journal[0], "refresh-transaction-v1"),
            try savedCatalog(damaged.directory.appendingPathComponent(journal[0])) == journalBytes else {
        throw Failure(message: "resetStorage did not keep the damaged catalog and journal: \(reset), \(listing(damaged))")
      }
      let listed = try await messenger.call("subscriptions")["subscriptions"] as? [Any]
      guard listed?.isEmpty == true, try await status(messenger) == "null false", intent() == .disconnected else {
        throw Failure(message: "after a reset the catalog did not open empty, or the reset did not take Stop's intent")
      }
      let again = await failure(messenger, "resetStorage")
      guard again == "busy" else { throw Failure(message: "a catalog that opens was reset again: \(again)") }
    }

    // 2. A damaged routing file alone: only it is set aside; the subscriptions stay as they were.
    let routing = storage("routing")
    let content = try open(routing)
    let id = try await content.registerProfiles("socks://127.0.0.1:1080#Kept")
    _ = try await content.refresh(id: id)
    let catalogURL = routing.directory.appendingPathComponent("subscriptions-v1.json")
    let catalogBefore = try Data(contentsOf: catalogURL)
    let routingBytes = Data("{ damaged routing".utf8)
    try routingBytes.write(to: routing.routingDirectory.appendingPathComponent("routing-v1.json"))
    do {
      let (messenger, controller) = channel(routing)
      defer { withExtendedLifetime(controller) {} }
      let code = await failure(messenger, "subscriptions")
      guard code == "storage_corrupt", try await status(messenger) == "storage_corrupt true" else {
        throw Failure(message: "a damaged routing file was not reported as storage_corrupt: \(code)")
      }
      let reset = try await messenger.call("resetStorage")
      let name = reset["name"] as? String ?? ""
      let listed = (try await messenger.call("subscriptions")["subscriptions"] as? [[String: Any]] ?? [])
        .compactMap { $0["id"] as? String }
      guard reset["setAside"] as? Bool == true, stamped(name, "routing-v1"),
            try savedCatalog(routing.routingDirectory.appendingPathComponent(name)) == routingBytes,
            try Data(contentsOf: routing.routingDirectory.appendingPathComponent(name)) != routingBytes,
            aside(routing.directory, "subscriptions-v1").isEmpty, aside(routing.directory, "refresh-transaction-v1").isEmpty,
            try Data(contentsOf: catalogURL) == catalogBefore, listed == [id] else {
        throw Failure(message: "a reset of the routing file touched the subscriptions: \(reset), \(listed), \(listing(routing))")
      }
    }

    // 3. A set-aside name already taken gets the next number, as the desktop core counts; nothing is replaced.
    let stamp = "20231114T221320Z"
    let collision = storage("collision", now: Date(timeIntervalSince1970: 1_700_000_000))
    try files.createDirectory(at: collision.directory, withIntermediateDirectories: true)
    let earlier = collision.directory.appendingPathComponent("subscriptions-v1.unreadable-\(stamp).json")
    try Data("earlier".utf8).write(to: earlier)
    var names: [String?] = []
    for round in 1...2 {
      try Data("damaged \(round)".utf8).write(to: collision.directory.appendingPathComponent("subscriptions-v1.json"))
      names.append(try collision.reset { _ = try open(collision) })
    }
    guard names == ["subscriptions-v1.unreadable-\(stamp)-2.json", "subscriptions-v1.unreadable-\(stamp)-3.json"],
          try savedCatalog(earlier) == Data("earlier".utf8),
          try savedCatalog(collision.directory.appendingPathComponent(names[0] ?? "")) == Data("damaged 1".utf8) else {
      throw Failure(message: "set-aside names collided or replaced a file: \(names), \(listing(collision))")
    }

    // 4. A folder in the catalog's place cannot be read but is not damaged: no Reset, and a refused one
    // takes no Stop intent (which would stop a running tunnel).
    let blocked = storage("blocked")
    try files.createDirectory(at: blocked.directory.appendingPathComponent("subscriptions-v1.json"), withIntermediateDirectories: true)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    do {
      let (messenger, controller) = channel(blocked)
      defer { withExtendedLifetime(controller) {} }
      let code = await failure(messenger, "subscriptions")
      let before = listing(blocked)
      let refused = await failure(messenger, "resetStorage")
      guard code == "storage_unavailable", try await status(messenger) == "storage_unavailable false",
            refused == "busy", listing(blocked) == before, intent() == .connected else {
        throw Failure(message: "an unreadable, undamaged catalog: \(code), reset \(refused), \(intent().map { "\($0)" } ?? "nil")")
      }
    }
    do {
      _ = try blocked.reset { _ = try open(blocked) }
      throw Failure(message: "CatalogStorage reset a catalog that is not damaged")
    } catch let failure as StorageFailure where failure.code == "storage_unavailable" {}

    // 5. A catalog that opens: no code, no Reset, no change.
    let healthy = storage("healthy")
    do {
      let (messenger, controller) = channel(healthy)
      defer { withExtendedLifetime(controller) {} }
      _ = try await messenger.call("subscriptions")
      let before = listing(healthy)
      let refused = await failure(messenger, "resetStorage")
      guard try await status(messenger) == "null false", refused == "busy", listing(healthy) == before,
            intent() == .connected else {
        throw Failure(message: "a catalog that opens was offered or given a reset: \(refused)")
      }
    }

    // 6. A routing edit was interrupted, which leaves its journal, and the routing file is damaged. Reset
    // sets aside only the routing file: the journal still reads, so the open that follows replays it as
    // any start does, and the subscriptions and profiles of before that edit are there, now and reopened.
    let interrupted = storage("interrupted")
    let edited = try open(interrupted)
    let editedID = try await edited.registerProfiles("socks://127.0.0.1:1080#Kept")
    _ = try await edited.refresh(id: editedID)
    _ = try edited.routing.importContent(
      #"{"Name":"Before","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#,
      selectedSubscriptionID: nil)
    try edited.beginRoutingPublication()
    let journalURL = interrupted.directory.appendingPathComponent("refresh-transaction-v1.json")
    guard files.fileExists(atPath: journalURL.path) else { throw Failure(message: "the routing edit left no journal") }
    try routingBytes.write(to: interrupted.routingDirectory.appendingPathComponent("routing-v1.json"))
    for round in ["reset", "reopened"] {
      let (messenger, controller) = channel(interrupted)
      defer { withExtendedLifetime(controller) {} }
      if round == "reset" {
        let code = await failure(messenger, "subscriptions")
        guard code == "storage_corrupt" else { throw Failure(message: "a damaged routing file beside a journal: \(code)") }
        let reset = try await messenger.call("resetStorage")
        guard stamped(reset["name"] as? String ?? "", "routing-v1"), aside(interrupted.directory, "subscriptions-v1").isEmpty,
              aside(interrupted.directory, "refresh-transaction-v1").isEmpty else {
          throw Failure(message: "a reset beside a journal set aside more than the routing file: \(reset), \(listing(interrupted))")
        }
      }
      let listed = (try await messenger.call("subscriptions")["subscriptions"] as? [[String: Any]] ?? [])
        .compactMap { $0["id"] as? String }
      let profiles = (try await messenger.call("routingProfiles")["profiles"] as? [[String: Any]] ?? [])
        .compactMap { $0["name"] as? String }
      guard listed == [editedID], profiles == ["Before"], !files.fileExists(atPath: journalURL.path),
            try await status(messenger) == "null false" else {
        throw Failure(message: "\(round) after an interrupted routing edit: subscriptions \(listed), profiles \(profiles), \(listing(interrupted))")
      }
    }

    // 7. A malformed journal beside a populated valid catalog: Reset sets aside only the journal,
    // keeping subscriptions-v1.json and its subscriptions intact.
    let badJournal = storage("bad-journal")
    let validStore = try open(badJournal)
    let keptID = try await validStore.registerProfiles("socks://127.0.0.1:1080#Kept")
    _ = try await validStore.refresh(id: keptID)
    let validCatalogURL = badJournal.directory.appendingPathComponent("subscriptions-v1.json")
    let validCatalogBytes = try Data(contentsOf: validCatalogURL)
    try journalBytes.write(to: badJournal.directory.appendingPathComponent("refresh-transaction-v1.json"))
    for round in ["reset", "reopened"] {
      let (messenger, controller) = channel(badJournal)
      defer { withExtendedLifetime(controller) {} }
      if round == "reset" {
        let code = await failure(messenger, "subscriptions")
        guard code == "storage_corrupt", try await status(messenger) == "storage_corrupt true" else {
          throw Failure(message: "a malformed journal beside a valid catalog: \(code)")
        }
        let reset = try await messenger.call("resetStorage")
        let name = reset["name"] as? String ?? ""
        guard reset["setAside"] as? Bool == true, stamped(name, "refresh-transaction-v1"),
              try savedCatalog(badJournal.directory.appendingPathComponent(name)) == journalBytes,
              aside(badJournal.directory, "subscriptions-v1").isEmpty,
              try Data(contentsOf: validCatalogURL) == validCatalogBytes else {
          throw Failure(message: "a malformed journal reset touched the valid catalog: \(reset), \(listing(badJournal))")
        }
      }
      let listed = (try await messenger.call("subscriptions")["subscriptions"] as? [[String: Any]] ?? [])
        .compactMap { $0["id"] as? String }
      guard listed == [keptID], try await status(messenger) == "null false" else {
        throw Failure(message: "\(round) after a malformed journal reset: subscriptions \(listed), \(listing(badJournal))")
      }
    }

    // 8. An unreadable saved connection intent beside a corrupt catalog: Reset fails with
    // connection_intent_unreadable and leaves the catalog file untouched.
    let badIntent = storage("bad-intent")
    try files.createDirectory(at: badIntent.directory, withIntermediateDirectories: true)
    let badIntentCatalog = badIntent.directory.appendingPathComponent("subscriptions-v1.json")
    try catalogBytes.write(to: badIntentCatalog)
    defaults.set(Data("corrupt intent".utf8), forKey: intentKey)
    do {
      let (messenger, controller) = channel(badIntent)
      defer { withExtendedLifetime(controller) {} }
      let code = await failure(messenger, "subscriptions")
      let resetCode = await failure(messenger, "resetStorage")
      guard code == "storage_corrupt", resetCode == "connection_intent_unreadable",
            try await status(messenger) == "storage_corrupt true",
            aside(badIntent.directory, "subscriptions-v1").isEmpty,
            try Data(contentsOf: badIntentCatalog) == catalogBytes else {
        throw Failure(message: "unreadable intent reset: open \(code), reset \(resetCode), \(listing(badIntent))")
      }
    }
    print("PASS storage_corrupt offers Reset, which keeps only what does not open under a new name and starts empty")

    // 9. The files came from another Mac, whose key stayed there: the catalog starts empty without an error or a
    // Reset, recovery no longer names the servers that are gone, and the other Mac's files stay under new names. So
    // it is too when the app ended (`cut`) between the first start's renames and its change of recovery.
    for cut in [false, true] {
      let moved = storage("moved-\(cut)")
      let (old, new) = (FixtureKeychain(), FixtureKeychain())
      func open(_ keychain: FixtureKeychain) throws -> SubscriptionStore {
        try keychainStore(moved.directory, group: "TEST.com.elarni.storage-reset-checks", keychain: keychain, ownCatalogKey: true).store
      }
      let source = try open(old)
      let movedID = try await source.registerProfiles("socks://127.0.0.1:1080#Old")
      _ = try await source.refresh(id: movedID)
      let node = ((source.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]])?.first?["id"] as? String ?? ""
      let movedBytes = try Data(contentsOf: moved.directory.appendingPathComponent("subscriptions-v1.json"))
      let recovery = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: movedID, nodeIDs: [node],
        targets: AutomationConfiguration.builtInTargets)
      defaults.set(try JSONEncoder().encode(recovery), forKey: TunnelMethodChannel.automationKey)
      defaults.removeObject(forKey: intentKey)
      if cut { _ = try open(new) }
      for round in ["first", "second"] {
        let messenger = ControlMessenger()
        let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
          makeSubscriptions: { try open(new) }, storageFolders: { moved }, loadPreferences: { [] })
        defer { withExtendedLifetime(controller) {} }
        let listed = try await messenger.call("subscriptions")["subscriptions"] as? [Any]
        // What the next start loads, not only what this one holds.
        let saved = try defaults.data(forKey: TunnelMethodChannel.automationKey)
          .map { try JSONDecoder().decode(AutomationConfiguration.self, from: $0) }
        let kept = aside(moved.directory, "subscriptions-v1")
        guard listed?.isEmpty == true, try await status(messenger) == "null false", saved == AutomationConfiguration(),
              kept.count == 1, try Data(contentsOf: moved.directory.appendingPathComponent(kept[0])) == movedBytes else {
          throw Failure(message: "\(round) start with another Mac's files (cut: \(cut)): \(listed?.count ?? -1) subscriptions, " +
            "saved recovery \(saved?.enabled == true ? "on" : "off"), \(listing(moved))")
        }
      }
    }
    print("PASS a catalog of another Mac starts empty, without an error, and turns recovery off")
  }

  final class FixtureKeychain {
    var values: [String: Data] = [:]
    /// Called with each entry the store reads, before the store gets it.
    var onRead: ((Data) -> Void)?
  }

  // A store over an in-memory keychain whose entries the check reads and replaces.
  static func keychainStore(_ directory: URL, group: String, keychain: FixtureKeychain = FixtureKeychain(),
                            ownCatalogKey: Bool = false, policyGroupsEnabled: Bool = false,
                            restorePerAppTargets: (([String: String]) throws -> Void)? = nil) throws -> (store: SubscriptionStore, keychain: FixtureKeychain) {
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
    let access = ownCatalogKey ? secrets : secrets.withCatalogKey()
    let store = try SubscriptionStore(directory: directory,
      routing: RoutingStore(directory: directory.appendingPathComponent("routing"), secretAccess: access), secretAccess: access,
      restorePerAppTargets: restorePerAppTargets, policyGroupsEnabled: policyGroupsEnabled)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate); try store.finishPublication(candidate)
    }
    return (store, keychain)
  }

  // A control channel over [store] whose saved VPN configurations are [managers].
  static func channel(_ defaults: UserDefaults, _ store: SubscriptionStore,
                      _ managers: NETunnelProviderManager...) -> (ControlMessenger, TunnelMethodChannel) {
    let messenger = ControlMessenger()
    return (messenger, TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { managers }))
  }

  // Puts the saved tunnel settings back and drops the automation state when called.
  static func settingsRestorer(_ defaults: UserDefaults) -> () -> Void {
    let saved = defaults.data(forKey: "ElarniTunnelSettingsV1")
    return {
      defaults.set(saved, forKey: "ElarniTunnelSettingsV1")
      defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    }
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
    let local = try await store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Chained")
    _ = try await store.refresh(id: local)
    // A hidden import keeps a subscription of its own, deleted below.
    let gone = try await store.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1082#Gone")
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
    let (messenger, controller) = channel(defaults, store, manager)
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
    let baseChained = try store.outbound(nodeID: chained)
    func withStream(_ stream: [String: Any]) throws -> [String: Any] {
      var copy = baseChained
      var outbounds = copy["outbounds"] as? [[String: Any]] ?? []
      outbounds[0]["streamSettings"] = stream
      copy["outbounds"] = outbounds
      return copy
    }
    // Empty dialerProxy ("") and downloadSettings.sockopt under penetrate: true are unchained.
    for (label, stream) in [
      ("empty", ["sockopt": ["dialerProxy": ""]] as [String: Any]),
      ("penetrate-download-sockopt", [
        "network": "xhttp", "sockopt": ["penetrate": true],
        "xhttpSettings": ["extra": ["downloadSettings": ["sockopt": ["dialerProxy": "hop"]]]],
      ]),
    ] {
      let candidate = try withStream(stream)
      keychain.values[chainedRef] = try JSONSerialization.data(withJSONObject: candidate)
      _ = try controller.connectionPlanSettings(controller.settingsStore.current, store: store)
      let eligibility = try RoutingDomainDecoder.perAppTargetEligibility(
        servers: ["candidate": candidate],
        rules: [(id: apps[0], serverID: "candidate")]
      )
      guard eligibility.chained.isEmpty else {
        throw Failure(message: "\(label) was flagged as chained: \(eligibility.chained)")
      }
    }
    // echSockopt and downloadSettings.tlsSettings.echSockopt (even with penetrate: true) are chained.
    for stream in [
      ["tlsSettings": ["echSockopt": ["dialerProxy": "hop"]]] as [String: Any],
      ["network": "xhttp", "sockopt": ["penetrate": true],
       "xhttpSettings": ["extra": ["downloadSettings": ["tlsSettings": ["echSockopt": ["dialerProxy": "hop"]]]]]],
    ] {
      let candidate = try withStream(stream)
      keychain.values[chainedRef] = try JSONSerialization.data(withJSONObject: candidate)
      if let wrong = await refusal("connect", code: "per_app_target_chained", rules: [apps[0]]) { throw Failure(message: wrong) }
      let eligibility = try RoutingDomainDecoder.perAppTargetEligibility(
        servers: ["candidate": candidate],
        rules: [(id: apps[0], serverID: "candidate")]
      )
      guard eligibility.chained == [apps[0]] else {
        throw Failure(message: "live perAppTargetEligibility did not flag chained stream: \(eligibility)")
      }
    }
    // Replay the full Rust-pinned golden fixture against live RoutingDomainDecoder.perAppTargetEligibility.
    let fixtureURL = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .appendingPathComponent("native/elarni-domain/tests/fixtures/per_app_target_eligibility.json")
    let fixtureData = try Data(contentsOf: fixtureURL)
    guard let fixtureRoot = try JSONSerialization.jsonObject(with: fixtureData) as? [String: Any],
          let fixtureCases = fixtureRoot["cases"] as? [[String: Any]],
          fixtureCases.count >= 14 else {
      throw Failure(message: "invalid per_app_target_eligibility.json fixture at \(fixtureURL.path)")
    }
    for entry in fixtureCases {
      guard let name = entry["name"] as? String,
            let payload = entry["payload"] as? [String: Any],
            let servers = payload["servers"] as? [String: Any],
            let rawRules = payload["rules"] as? [[String: Any]],
            let expected = entry["response"] as? [String: Any] else {
        throw Failure(message: "malformed fixture case in per_app_target_eligibility.json")
      }
      let expectedDecoded = try RoutingDomainDecoder.decodePerAppTargetEligibility(expected)
      let rules = try rawRules.map { rule -> (id: String, serverID: String) in
        guard let id = rule["id"] as? String, let serverID = rule["serverId"] as? String else {
          throw Failure(message: "malformed rule in fixture case \(name)")
        }
        return (id: id, serverID: serverID)
      }
      let actual = try RoutingDomainDecoder.perAppTargetEligibility(servers: servers, rules: rules)
      guard actual == expectedDecoded else {
        throw Failure(message: "fixture mismatch in \(name): got \(actual), expected \(expectedDecoded)")
      }
      let rawReply = try RoutingDomainDecoder.request("perAppTargetEligibility", payload: payload)
      let rawDecoded = try RoutingDomainDecoder.decodePerAppTargetEligibility(rawReply)
      guard rawDecoded == expectedDecoded else {
        throw Failure(message: "raw FFI mismatch in \(name): got \(rawDecoded), expected \(expectedDecoded)")
      }
    }
    // Reject bad schemaVersion and invalid FFI payloads.
    for badResponse in [
      ["chained": [], "missing": [], "chainedServers": []] as [String: Any],
      ["schemaVersion": 2, "chained": [], "missing": [], "chainedServers": []],
      ["schemaVersion": true, "chained": [], "missing": [], "chainedServers": []],
      ["schemaVersion": 1, "chained": [1], "missing": [], "chainedServers": []],
    ] {
      if (try? RoutingDomainDecoder.decodePerAppTargetEligibility(badResponse)) != nil {
        throw Failure(message: "decodePerAppTargetEligibility accepted malformed response: \(badResponse)")
      }
    }
    let badStatus = try RoutingDomainDecoder.requestStatus("perAppTargetEligibility", payload: [
      "servers": [:],
      "rules": [],
      "unknownField": true,
    ])
    guard badStatus.status == ELARNI_STATUS_INVALID_ARGUMENT else {
      throw Failure(message: "unknown field returned status \(badStatus.status), expected INVALID_ARGUMENT")
    }
    // Non-string dialerProxy is left to the compiler as unsupported_profile, not per_app_target_chained.
    let nonString = try withStream(["sockopt": ["dialerProxy": 1]])
    keychain.values[chainedRef] = try JSONSerialization.data(withJSONObject: nonString)
    _ = try controller.connectionPlanSettings(controller.settingsStore.current, store: store)
    let compileReply = try RoutingDomainDecoder.requestStatus("compileProfile", payload: [
      "profile": try store.outbound(nodeID: selected), "socksPort": 1080,
      "runtime": ["perAppMode": "bypass", "perAppProcesses": [apps[0]],
                  "perAppTargets": [["process": apps[0], "target": "server", "server": nonString]]],
    ])
    guard compileReply.status == ELARNI_STATUS_COMPILE_ERROR else {
      throw Failure(message: "non-string dialerProxy compiled with status \(compileReply.status), expected compile error")
    }
    keychain.values[chainedRef] = try JSONSerialization.data(withJSONObject: baseChained)
    // With a deleted server among the targets, that one is named.
    _ = try await store.delete(id: gone)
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
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Routed")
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
    let (messenger, controller) = channel(defaults, store, manager)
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

  // While disconnected, a refresh that drops or chains a per-app target sets a disconnected notice once,
  // without claiming the connection keeps old settings, and does not re-notify on an unchanged refresh.
  static func perAppDisconnectedRefreshNoticeCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-disc-notice-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey]
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.per-app-disc-notice")
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#RoutedA\nsocks://127.0.0.1:1082#RoutedB")
    _ = try await store.refresh(id: id)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).first { $0["id"] as? String == id }?["nodes"]
      as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    guard nodes.count == 3 else { throw Failure(message: "disconnected refresh fixture import") }
    let selected = nodes[0], routedA = nodes[1], routedB = nodes[2]
    try store.commitSelection(nodeID: selected)
    var selProfile = try store.outbound(nodeID: selected), aProfile = try store.outbound(nodeID: routedA),
        bChained = try chainedProfile(store.outbound(nodeID: routedB))
    selProfile["remarks"] = "Selected"; aProfile["remarks"] = "RoutedA"; bChained["remarks"] = "RoutedB"
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    let appA = "/Applications/A.app/", appB = "/Applications/B.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [appA, appB],
      "perAppTargets": [appA: "node:\(routedA)", appB: "node:\(routedB)"]])
    // 1. Chain RoutedB while disconnected: notice once, no "keeps the old settings".
    let chainedFeed = try JSONSerialization.data(withJSONObject: [selProfile, aProfile, bChained])
    keychain.values["subscription.\(id).source"] = chainedFeed
    let r1 = try await messenger.call("refreshSubscription", arguments: ["id": id])
    let chainedNotice = "A server that an app is routed through now connects through another server, so it cannot be an app's target. Choose another server for that app in Per-app routing."
    guard r1["notice"] as? String == chainedNotice else {
      throw Failure(message: "disconnected chained refresh notice: \(String(describing: r1["notice"]))")
    }
    let r2 = try await messenger.call("refreshSubscription", arguments: ["id": id])
    guard r2["notice"] == nil else { throw Failure(message: "unchanged chained refresh re-notified: \(String(describing: r2["notice"]))") }
    // 2. Drop RoutedA while disconnected: gone notice once, not re-notified on repeat.
    keychain.values["subscription.\(id).source"] = try JSONSerialization.data(withJSONObject: [selProfile, bChained])
    let r3 = try await messenger.call("refreshSubscription", arguments: ["id": id])
    let goneNotice = "A server that an app is routed through is gone from its subscription. Choose another server for that app in Per-app routing."
    guard r3["notice"] as? String == goneNotice else {
      throw Failure(message: "disconnected gone refresh notice: \(String(describing: r3["notice"]))")
    }
    let r4 = try await messenger.call("refreshSubscription", arguments: ["id": id])
    guard r4["notice"] == nil else { throw Failure(message: "unchanged gone refresh re-notified: \(String(describing: r4["notice"]))") }
    print("PASS disconnected refresh notifies once for newly missing or chained per-app targets")
  }

  // Direct deleteNode, deleteNodes and deleteSubscription calls rewrite per-app targets to "routing",
  // roll back on refusal, and keep a connected tunnel reconciled.
  static func perAppDeleteCleanupCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-per-app-delete-cleanup-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey]
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.per-app-delete-cleanup")
    let subA = try await store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#N1\nsocks://127.0.0.1:1082#N2\nsocks://127.0.0.1:1083#N3\nsocks://127.0.0.1:1084#N4")
    _ = try await store.refresh(id: subA)
    let otherSub = try await store.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1085#Other")
    _ = try await store.refresh(id: otherSub)
    let groups = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let aNodes = (groups.first { $0["id"] as? String == subA }?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    let otherNodes = (groups.first { $0["id"] as? String == otherSub }?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    guard aNodes.count == 5, otherNodes.count == 1 else { throw Failure(message: "delete cleanup fixture import") }
    let selected = (subscription: subA, node: aNodes[0]), other = (subscription: otherSub, node: otherNodes[0]), subNodes = Array(aNodes.dropFirst())
    try store.commitSelection(nodeID: selected.node)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    manager.fixtureSession.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { manager.system() })
    defer { withExtendedLifetime(controller) {} }
    let apps = ["/Applications/One.app/", "/Applications/Two.app/", "/Applications/Three.app/",
                "/Applications/Four.app/", "/Applications/Sub.app/"]
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": apps, "perAppTargets": [
        apps[0]: "node:\(subNodes[0])", apps[1]: "node:\(subNodes[1])", apps[2]: "node:\(subNodes[2])",
        apps[3]: "node:\(selected.node)", apps[4]: "node:\(other.node)"]])
    manager.fixtureSession.fixtureStatus = .connected
    // Refused deleteNode (selected server) rolls back settings.
    do {
      _ = try await messenger.call("deleteNode", arguments: ["nodeId": selected.node])
      throw Failure(message: "deleteNode accepted selected server")
    } catch let failure as Failure where failure.message.hasPrefix("deleteNode: ") {}
    guard storedSettings(defaults).perAppTargets[apps[3]] == "node:\(selected.node)" else {
      throw Failure(message: "refused deleteNode did not roll back perAppTargets")
    }
    // Restored startup failure (recovery disabled) rolls back catalog+settings; interrupted delete recovers both on reopen.
    func verifyFailureAndCrash(_ method: String, _ args: [String: Any], app: String, node: String) async throws {
      let ref = try store.outboundRef(nodeID: node)
      manager.fixtureSession.failNextStart = true
      do { _ = try await messenger.call(method, arguments: args); throw Failure(message: "\(method) succeeded after restored failure") }
      catch let failure as Failure where failure.message == "\(method): node_switch_failed_restored" {}
      guard (try? store.outboundRef(nodeID: node)) == ref, storedSettings(defaults).perAppTargets[app] == "node:\(node)",
            (planSettings(manager)?["perAppTargets"] as? [String: String])?[app] == "server:\(ref)",
            manager.fixtureSession.fixtureStatus == .connected, !store.runtimeReconciliationRequired else {
        throw Failure(message: "restored startup failure did not roll back \(method) catalog and settings")
      }
      let crashDir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-crash-\(UUID())")
      let crashSuite = "com.elarni.crash-check.\(UUID())"
      defer { try? FileManager.default.removeItem(at: crashDir); UserDefaults(suiteName: crashSuite)?.removePersistentDomain(forName: crashSuite) }
      var captured = false
      manager.fixtureSession.onStop = {
        guard !captured else { return }; captured = true
        try? FileManager.default.copyItem(at: directory, to: crashDir)
        UserDefaults(suiteName: crashSuite)?.set(defaults.data(forKey: "ElarniTunnelSettingsV1"), forKey: "ElarniTunnelSettingsV1")
      }
      defer { manager.fixtureSession.onStop = nil }
      _ = try await messenger.call(method, arguments: args)
      let crashedDefaults = UserDefaults(suiteName: crashSuite)!, journal = crashDir.appendingPathComponent("refresh-transaction-v1.json").path
      guard captured, FileManager.default.fileExists(atPath: journal), storedSettings(crashedDefaults).perAppTargets[app] == "routing" else {
        throw Failure(message: "\(method) crash fixture did not capture post-settings journal")
      }
      let reopenedSettings = TunnelSettingsStore(defaults: crashedDefaults)
      let (reopenedStore, _) = try keychainStore(crashDir, group: "TEST.com.elarni.per-app-delete-cleanup",
        keychain: keychain, restorePerAppTargets: { try reopenedSettings.restorePerAppTargets($0) })
      guard !FileManager.default.fileExists(atPath: journal), (try? reopenedStore.outboundRef(nodeID: node)) != nil,
            reopenedSettings.current.perAppTargets[app] == "node:\(node)", storedSettings(crashedDefaults).perAppTargets[app] == "node:\(node)" else {
        throw Failure(message: "interrupted \(method) did not restore server and original perAppTargets together")
      }
    }
    try await verifyFailureAndCrash("deleteNode", ["nodeId": subNodes[0]], app: apps[0], node: subNodes[0])
    guard storedSettings(defaults).perAppTargets[apps[0]] == "routing",
          (planSettings(manager)?["perAppTargets"] as? [String: String])?[apps[0]] == "routing" else {
      throw Failure(message: "deleteNode did not rewrite perAppTargets or reconcile plan")
    }
    // deleteNodes rewrites both targets atomically.
    _ = try await messenger.call("deleteNodes", arguments: ["nodeIds": [subNodes[1], subNodes[2]]])
    guard storedSettings(defaults).perAppTargets[apps[1]] == "routing",
          storedSettings(defaults).perAppTargets[apps[2]] == "routing",
          storedSettings(defaults).perAppTargets[apps[4]] == "node:\(other.node)" else {
      throw Failure(message: "deleteNodes did not rewrite targets cleanly")
    }
    try await verifyFailureAndCrash("deleteSubscription", ["id": other.subscription], app: apps[4], node: other.node)
    guard storedSettings(defaults).perAppTargets[apps[4]] == "routing",
          (planSettings(manager)?["perAppTargets"] as? [String: String])?[apps[4]] == "routing" else {
      throw Failure(message: "deleteSubscription did not rewrite perAppTargets or reconcile plan")
    }
    // Disconnected deleteNode must reconcile the saved plan inside the journaled transaction: a save error rolls back both.
    let sub3Ref = try store.outboundRef(nodeID: subNodes[3])
    manager.fixtureSession.fixtureStatus = .disconnected
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": true,
      "perAppMode": "bypass", "perAppProcesses": [apps[0]], "perAppTargets": [apps[0]: "node:\(subNodes[3])"]])
    _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true, "policy": "fixed",
      "subscriptionID": selected.subscription, "nodeIDs": [selected.node],
      "targets": [["id": "one", "url": "https://one.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
    manager.saveError = NSError(domain: NEVPNErrorDomain, code: 5)
    do {
      _ = try await messenger.call("deleteNode", arguments: ["nodeId": subNodes[3]])
      throw Failure(message: "disconnected deleteNode succeeded after saved-plan write failure")
    } catch let failure as Failure where failure.message.hasPrefix("deleteNode: ") {}
    _ = try await controller.loadManager()
    guard !controller.corePlanStale, (try? store.outboundRef(nodeID: subNodes[3])) == sub3Ref,
          storedSettings(defaults).perAppTargets[apps[0]] == "node:\(subNodes[3])",
          (planSettings(manager)?["perAppTargets"] as? [String: String])?[apps[0]] == "server:\(sub3Ref)" else {
      throw Failure(message: "disconnected deleteNode save failure did not roll back node and perAppTargets")
    }
    // Fixed recovery + Include All Networks: an automatic cycle must not stop the tunnel for a pending target rewrite.
    let stalePlan = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"]
    manager.saveError = nil
    _ = try await messenger.call("deleteNode", arguments: ["nodeId": subNodes[3]])
    guard storedSettings(defaults).perAppTargets[apps[0]] == "routing",
          (planSettings(manager)?["perAppTargets"] as? [String: String])?[apps[0]] == "routing" else {
      throw Failure(message: "disconnected deleteNode did not update saved plan after saveError cleared")
    }
    if let proto = manager.protocolConfiguration as? NETunnelProviderProtocol {
      var config = proto.providerConfiguration ?? [:]; config["planPayload"] = stalePlan; proto.providerConfiguration = config
    }
    controller.corePlanStale = true
    let stopsBefore = manager.fixtureSession.stops, startsBefore = manager.fixtureSession.starts
    manager.fixtureSession.fixtureStatus = .connected; manager.fixtureSession.providerState = "connected"
    _ = controller.automation.pathChanged("path", available: true, now: controller.automationNow())
    try await controller.runAutomationCycle()
    guard manager.fixtureSession.stops == stopsBefore, manager.fixtureSession.starts == startsBefore,
          controller.corePlanStale, manager.fixtureSession.fixtureStatus == .connected,
          (planSettings(manager)?["perAppTargets"] as? [String: String])?[apps[0]] == "server:\(sub3Ref)" else {
      throw Failure(message: "automatic cycle stopped kill-switch tunnel or cleared pending target rewrite")
    }
    print("PASS direct deleteNode, deleteNodes and deleteSubscription rewrite per-app targets to routing")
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
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Routed")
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
    let (messenger, controller) = channel(defaults, store, manager)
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
    let local = try await store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Routed")
    _ = try await store.refresh(id: local)
    // A hidden import keeps a subscription of its own.
    let other = try await store.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1082#Fallback")
    _ = try await store.refresh(id: other)
    let third = try await store.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1084#ThirdA\nsocks://127.0.0.1:1085#ThirdB")
    _ = try await store.refresh(id: third)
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
    let thirdTarget = nodes(third)[0], thirdRef = try store.outboundRef(nodeID: thirdTarget)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.fixtureStatus = .disconnected
    // A start would be a failure this check reports, not a crash of the fixture.
    session.startable = true
    // Whether the running server's secret was still there when the saved plan went.
    var removedWithSecret: Bool?
    manager.removed = { removedWithSecret = keychain.values[selectedRef] != nil }
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    let app = "/Applications/A.app/"
    let app3 = "/Applications/Third.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app, app3], "perAppTargets": [app: "node:\(routed)", app3: "node:\(thirdTarget)"]])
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
    // Deleting a targeted server or subscription from a third subscription while the retained plan runs
    // cannot reconcile onto the mismatched primary, so both catalog and settings roll back.
    for (method, args) in [("deleteNode", ["nodeId": thirdTarget]), ("deleteSubscription", ["id": third])] {
      do { _ = try await messenger.call(method, arguments: args); throw Failure(message: "\(method) succeeded against retained plan") }
      catch let failure as Failure where failure.message == "\(method): connection_failed" {}
      guard (try? store.outboundRef(nodeID: thirdTarget)) == thirdRef, keychain.values[thirdRef] != nil,
            storedSettings(defaults).perAppTargets[app3] == "node:\(thirdTarget)", savedPlan() == running, session.stops == 0 else {
        throw Failure(message: "\(method) against refresh-retained plan did not roll back catalog and settings")
      }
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
    let (messenger, controller) = channel(defaults, store, manager)
    let app = "/Applications/A.app/"
    _ = try await messenger.call("updateTunnelSettings", arguments: ["xrayTunEnabled": true, "includeAllNetworks": false,
      "perAppMode": "bypass", "perAppProcesses": [app], "perAppTargets": [app: "node:\(other.node)"]])
    let otherRef = try store.outboundRef(nodeID: other.node)
    _ = try await store.delete(id: other.subscription)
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

  // A tunnel the system stops later than the app first waits for has lost its Connect rule, so what stopped it
  // starts it again: a settings change and an ICMP test on what ran before, a restart of the provider and a switch
  // to another server as asked. A deletion of the server it runs on goes on without it.
  static func lateDisconnectCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-late-disconnect-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1"].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    let (store, selected, other) = try await twoSubscriptions(directory)
    var settings = AppTunnelSettings.defaults
    settings.includeAllNetworks = false
    settings.protectOnFailure = false
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    var failures: [String] = []
    for (name, code) in [("settings", "updateTunnelSettings: disconnect_timed_out"), ("icmp", "pingNode: icmp_failed_restored"),
                         ("restart", nil), ("connect", nil), ("switch", nil), ("delete", nil)] as [(String, String?)] {
      defaults.set(try JSONEncoder().encode(settings), forKey: "ElarniTunnelSettingsV1")
      let before = storedSettings(defaults)
      // Another MTU than the running plan's needs a restart to switch servers.
      let manager = SwitchManager(plan: Data((name == "switch" ? #"{"mtu":1}"# : "{}").utf8))
      let session = manager.fixtureSession
      session.startable = true
      session.ignoreStop = true
      let (messenger, controller) = channel(defaults, store, manager)
      defer { withExtendedLifetime(controller) {} }
      var waits = 0
      controller.automationSleep = { _ in
        guard session.stops > 0, session.starts == 0 else { return }
        waits += 1
        if waits == 150 { session.fixtureStatus = .disconnected }
      }
      var answer: String?
      do {
        switch name {
        case "settings":
          _ = try await messenger.call("updateTunnelSettings", arguments: ["muxEnabled": !before.muxEnabled])
        case "icmp":
          _ = try await messenger.call("pingNode", arguments: [
            "nodeId": selected.node, "protocol": "icmp", "method": "GET", "mode": "default",
            "timeout": 5, "url": "https://probe.invalid/",
          ])
        case "restart": try await controller.fullRestartProvider(manager)
        case "switch":
          _ = try await messenger.call("selectNode", arguments: ["id": other.node])
          if store.selectedNodeID() != other.node { failures.append("switch: the other server is not selected") }
        case "delete":
          _ = try await messenger.call("deleteSubscription", arguments: ["id": other.subscription])
          if (try? store.outboundRef(nodeID: other.node)) != nil { failures.append("delete: the subscription is still there") }
        default:
          session.fixtureStatus = .reasserting
          session.providerState = "protectedFailure"
          session.bridgeLost = true
          try await controller.connect(automatic: false)
        }
      } catch let failure as Failure { answer = failure.message } catch { answer = "\(error)" }
      let starts = name == "delete" ? 0 : 1
      if answer != code || session.starts != starts || session.fixtureStatus != (starts == 1 ? .connected : .disconnected) ||
          storedSettings(defaults) != before {
        failures.append("\(name): \(answer ?? "no error"), \(session.starts) starts, status \(session.fixtureStatus.rawValue)" +
          (storedSettings(defaults) == before ? "" : ", new settings kept"))
      }
    }
    guard failures.isEmpty else { throw Failure(message: "a tunnel that stopped late: " + failures.joined(separator: "; ")) }
    print("PASS a tunnel that stops later than the app first waits for does not end what stopped it half way")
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
      let (messenger, controller) = channel(defaults, store, manager)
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
      let (messenger, controller) = channel(defaults, store, manager)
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
      let (messenger, controller) = channel(defaults, store, manager)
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
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#Selected\nsocks://127.0.0.1:1081#Other\n" +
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
    let (messenger, controller) = channel(defaults, store, manager)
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
    let (messenger, controller) = channel(defaults, store, manager)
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
    let seedHex = String(repeating: "0", count: 64)
    let seedDir = directory.appendingPathComponent("routing/Assets/\(seedHex)", isDirectory: true)
    try FileManager.default.createDirectory(at: seedDir, withIntermediateDirectories: true)
    try (site("TEST", "example.com") + site("UNUSED", "unused.example"))
      .write(to: seedDir.appendingPathComponent("geosite.original.dat"))
    store.routing.prepareRoutingAssets = { request in
      var seeded = request
      seeded["previous"] = seedHex
      seeded["refresh"] = false
      return try await RoutingResourceFetcher.prepareRoutingAssets(seeded)
    }
    try store.routing.importProviderOn(#"{"Name":"Asset fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:TEST"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#,
      subscriptionID: other.subscription)
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let (messenger, controller) = channel(defaults, store, manager)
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

  // Connecting right after restoring a backup prepares pending routing geofiles before saving the plan,
  // including when a background maintenance refresh is already downloading the same profile.
  static func connectAfterBackupRestorePreparesAssetsCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-restore-connect-assets-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, _) = try await twoSubscriptions(directory.appendingPathComponent("device"))
    func field(_ number: UInt8, _ bytes: Data) -> Data { Data([number << 3 | 2, UInt8(bytes.count)]) + bytes }
    func site(_ code: String, _ domain: String) -> Data {
      field(1, field(1, Data(code.utf8)) + field(2, Data([8, 3]) + field(2, Data(domain.utf8))))
    }
    let seedHex = String(repeating: "0", count: 64)
    let seedDir = directory.appendingPathComponent("device/routing/Assets/\(seedHex)", isDirectory: true)
    try FileManager.default.createDirectory(at: seedDir, withIntermediateDirectories: true)
    try (site("TEST", "example.com") + site("UNUSED", "unused.example"))
      .write(to: seedDir.appendingPathComponent("geosite.original.dat"))
    var prepareCalls = 0
    var gate: CheckedContinuation<Void, Error>?
    var waitForGate = false
    store.routing.prepareRoutingAssets = { request in
      prepareCalls += 1
      if waitForGate {
        try await withCheckedThrowingContinuation { gate = $0 }
      }
      var seeded = request
      seeded["previous"] = seedHex
      seeded["refresh"] = false
      return try await RoutingResourceFetcher.prepareRoutingAssets(seeded)
    }
    try store.routing.importProviderOn(
      #"{"Name":"Backup asset fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:TEST"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#,
      subscriptionID: selected.subscription
    )
    let password = "restore-connect-assets-check"
    let sealed = try await TunnelMethodChannel.invokeCore(
      method: "sealCatalogBackup",
      payload: ["catalog": try store.backupCatalog().document, "password": password]
    )["text"] as! String
    try TunnelCommandCoordinator(defaults: defaults).persist(.disconnected)
    let manager = SwitchManager(plan: Data(#"{"outboundFormat":"xrayProfile"}"#.utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    manager.fixtureSession.startable = true
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }

    // 1. Direct Connect after restoreCatalogBackup (without selectNode) prepares pending geofiles.
    _ = try await messenger.call("restoreCatalogBackup", arguments: [
      "password": password, "headless": true, "content": sealed,
    ])
    // Restore removed old assets; re-seed the synthetic source dir so prepareRoutingAssets works offline.
    try FileManager.default.createDirectory(at: seedDir, withIntermediateDirectories: true)
    try (site("TEST", "example.com") + site("UNUSED", "unused.example"))
      .write(to: seedDir.appendingPathComponent("geosite.original.dat"))
    _ = try await messenger.call("connect")
    var saved = (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as! Data
    var plan = try JSONSerialization.jsonObject(with: saved) as! [String: Any]
    guard plan["routingRevision"] is String, plan["assetRevision"] is String, prepareCalls == 1 else {
      throw Failure(message: "connect after restoreCatalogBackup saved plan without assetRevision: \(plan)")
    }
    _ = try await messenger.call("disconnect")

    // 2. Connect while background refreshGeofiles is already downloading joins the same job without deadlock.
    _ = try await messenger.call("restoreCatalogBackup", arguments: [
      "password": password, "headless": true, "content": sealed,
    ])
    try FileManager.default.createDirectory(at: seedDir, withIntermediateDirectories: true)
    try (site("TEST", "example.com") + site("UNUSED", "unused.example"))
      .write(to: seedDir.appendingPathComponent("geosite.original.dat"))
    let restoredRouteID = ((store.routing.snapshot()["profiles"] as! [[String: Any]]).first!["id"] as! String)
    gate = nil
    waitForGate = true
    let bgRefresh = Task { @MainActor in try await store.routing.refreshGeofiles(id: restoredRouteID) }
    let deadline = Date().addingTimeInterval(2)
    while gate == nil && Date() < deadline { await Task.yield() }
    guard let resumed = gate else { bgRefresh.cancel(); throw Failure(message: "background refresh did not start") }
    let connectTask = Task { @MainActor in try await messenger.call("connect") }
    let joinDeadline = Date().addingTimeInterval(2)
    while TunnelCommandCoordinator(defaults: defaults).intent != .connected && Date() < joinDeadline {
      await Task.yield()
    }
    for _ in 0..<5 { await Task.yield() }
    resumed.resume(returning: ())
    _ = try await connectTask.value
    _ = try await bgRefresh.value
    saved = (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration!["planPayload"] as! Data
    plan = try JSONSerialization.jsonObject(with: saved) as! [String: Any]
    guard plan["routingRevision"] is String, plan["assetRevision"] is String, prepareCalls == 2 else {
      throw Failure(message: "connect joining in-flight refresh did not reuse its assetRevision: calls=\(prepareCalls) plan=\(plan)")
    }
    _ = try await messenger.call("disconnect")
    print("PASS connecting after backup restore prepares pending geofiles and joins an in-flight refresh")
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
    let (messenger, controller) = channel(defaults, store, manager)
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
    // Under failure protection the takeover installs the unconditional Connect rule. A save the system refuses
    // leaves the connection to be taken over again, so the next reconciliation installs it.
    _ = try await messenger.call("updateTunnelSettings", arguments: ["protectOnFailure": true])
    guard armed() else { throw Failure(message: "protectOnFailure changed the armed untrusted Wi-Fi rule while stopped") }
    let wifiRules = manager.onDemandRules
    manager.fixtureSession.fixtureStatus = .connected
    // Two reads overlap one save the system then refuses: the second sees the rule on the cached manager before
    // the system confirms it, and must not take the connection over on it.
    manager.pauseSave = true
    let saving = Task { try await messenger.call("state") }
    while manager.pendingSave == nil { await Task.yield() }
    _ = try await messenger.call("state")
    manager.resumeSave(NSError(domain: NEVPNErrorDomain, code: 5))
    _ = try? await saving.value
    manager.onDemandRules = wifiRules; manager.isOnDemandEnabled = true
    guard TunnelCommandCoordinator(defaults: defaults).intent != .connected else {
      throw Failure(message: "a read that overlapped a refused takeover save took the connection over without its Connect rule")
    }
    manager.failNextSave = true
    _ = try? await messenger.call("state")
    // The system kept the rules it had.
    manager.onDemandRules = wifiRules; manager.isOnDemandEnabled = true
    let retried = try await messenger.call("state")
    guard retried["connectionIntent"] as? String == "connected", connectRuleOnly(manager) else {
      throw Failure(message: "a takeover whose first save was refused kept the Wi-Fi rule under protectOnFailure: intent \(retried["connectionIntent"] ?? "none"), rules \(manager.onDemandRules?.map(\.action.rawValue) ?? [])")
    }
    _ = try await messenger.call("disconnect")
    _ = try await messenger.call("state")
    _ = try await messenger.call("updateTunnelSettings", arguments: ["protectOnFailure": false])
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
    let (_, controller) = channel(defaults, store, manager)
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
    var confirmedActions: [String] = []
    var allowLinkAction = false
    controller.confirmLinkAction = { _, action in
      confirmedActions.append(action)
      return allowLinkAction
    }
    // Unconfirmed external links (connect / toggle) must not start the tunnel when declined.
    try await controller.performConnectionAction("connect", confirm: true)
    try await controller.performConnectionAction("toggle", confirm: true)
    guard manager.fixtureSession.fixtureStatus == .disconnected, manager.fixtureSession.starts == 0,
          confirmedActions == ["Connect", "Connect"] else {
      throw Failure(message: "declined link Connect/Toggle started the tunnel or skipped confirmation: \(confirmedActions)")
    }
    allowLinkAction = true
    try await controller.performConnectionAction("connect", confirm: true)
    let link = reached()
    guard manager.fixtureSession.fixtureStatus == .connected, manager.fixtureSession.starts == 1,
          confirmedActions == ["Connect", "Connect", "Connect"] else {
      throw Failure(message: "confirmed link Connect did not start the tunnel: \(link)")
    }
    // Declined link Disconnect leaves the tunnel connected.
    allowLinkAction = false
    try await controller.performConnectionAction("disconnect", confirm: true)
    guard manager.fixtureSession.fixtureStatus == .connected, confirmedActions.last == "Disconnect" else {
      throw Failure(message: "declined link Disconnect stopped the tunnel")
    }
    // Authenticated Shortcuts (confirm: false) bypass link confirmation prompts.
    let promptsBeforeShortcuts = confirmedActions.count
    try await controller.performConnectionAction("disconnect", confirm: false)
    try stopped("Disconnect")
    try await controller.performConnectionAction("connect", confirm: false)
    guard reached() == link, manager.fixtureSession.starts == 2 else {
      throw Failure(message: "a Shortcuts Connect reached \(reached()), a link's Connect \(link)")
    }
    try await controller.performConnectionAction("toggle", confirm: false)
    try stopped("Toggle")
    guard confirmedActions.count == promptsBeforeShortcuts else {
      throw Failure(message: "Shortcuts actions triggered link confirmation")
    }
    // Bounded file read rejects oversized routing imports before reading past limit + 1.
    let importFile = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-import-limit-\(UUID()).txt")
    defer { try? FileManager.default.removeItem(at: importFile) }
    try Data(repeating: 0x61, count: 65).write(to: importFile)
    var oversizedRejected = false
    do { _ = try RoutingImportReader.readFile(at: importFile, limit: 64) } catch RoutingStoreError.invalidImport { oversizedRejected = true }
    guard oversizedRejected, try RoutingImportReader.readFile(at: importFile, limit: 65).count == 65 else {
      throw Failure(message: "RoutingImportReader.readFile did not enforce size limit")
    }
    print("PASS external links confirm Connect/Disconnect/Toggle; Shortcuts stay direct; import reads are bounded")
  }

  // A manual server choice while connected under a pinned automation server switches to it.
  static func fixedAutomationSelectionCheck(store: SubscriptionStore, defaults: UserDefaults, plan: Data,
                                            pinned: String, other: String) async throws {
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let subscription = try store.subscriptionID(nodeID: pinned)
    let manager = SwitchManager(plan: plan)
    let (messenger, controller) = channel(defaults, store, manager)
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
    let (messenger, controller) = channel(defaults, store, manager)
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

  // Failure protection levels: Off; Standard, protectOnFailure alone; Strict, Include all networks.
  static func protectionSettings(_ level: String) throws -> Data {
    try JSONSerialization.data(withJSONObject: ["xrayTunEnabled": false, "onDemandEnabled": false,
      "includeAllNetworks": level == "strict", "protectOnFailure": level == "standard"])
  }

  // The one unconditional Connect rule protection keeps while the app wants to be connected.
  static func connectRuleOnly(_ manager: NETunnelProviderManager) -> Bool {
    guard manager.isOnDemandEnabled, let rules = manager.onDemandRules, rules.count == 1 else { return false }
    return rules[0].action == .connect && rules[0].interfaceTypeMatch == .any && rules[0].ssidMatch == nil
  }

  // Standard is protectOnFailure alone, Strict is Include all networks whatever protectOnFailure says. Neither the
  // plan nor the installed profile depends on it, what an older build saved loads as Off, and an update that leaves
  // the key out keeps the stored value.
  static func protectionLevelSettingsCheck(defaults: UserDefaults) async throws {
    let kept = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer { defaults.set(kept, forKey: "ElarniTunnelSettingsV1") }
    guard !AppTunnelSettings.defaults.protectOnFailure, !AppTunnelSettings.defaults.retainsProtection else {
      throw Failure(message: "a new install starts with failure protection")
    }
    func load(_ values: [String: Any]) throws -> AppTunnelSettings {
      defaults.set(try JSONSerialization.data(withJSONObject: values), forKey: "ElarniTunnelSettingsV1")
      return TunnelSettingsStore(defaults: defaults).current
    }
    func profile(_ settings: AppTunnelSettings) -> [Bool] {
      let installed = NETunnelProviderProtocol()
      settings.apply(to: installed)
      return [installed.includeAllNetworks, installed.enforceRoutes, installed.disconnectOnSleep]
    }
    func plan(_ settings: AppTunnelSettings) throws -> Data {
      try JSONSerialization.data(withJSONObject: settings.connectionPlanMap, options: [.sortedKeys])
    }
    let strict = try [nil, false, true].map { (value: Bool?) -> AppTunnelSettings in
      var values: [String: Any] = ["includeAllNetworks": true]
      if let value { values["protectOnFailure"] = value }
      return try load(values)
    }
    guard strict.allSatisfy({ $0.includeAllNetworks && $0.retainsProtection }),
          strict.map(\.protectOnFailure) == [false, false, true], Set(strict.map(profile)).count == 1,
          profile(strict[0])[0], Set(try strict.map(plan)).count == 1 else {
      throw Failure(message: "a legacy Strict record with protectOnFailure absent, false or true did not stay Strict " +
        "with one installed profile and plan")
    }
    let standard = try load(["protectOnFailure": true]), off = try load([:])
    guard standard.retainsProtection, !standard.includeAllNetworks, !profile(standard)[0],
          !off.protectOnFailure, !off.retainsProtection, standard.connectionPlanMap["protectOnFailure"] == nil,
          try plan(standard) == plan(off), standard.channelMap["protectOnFailure"] as? Bool == true else {
      throw Failure(message: "Standard is not protectOnFailure alone, or its plan or profile depends on it")
    }
    // An older build drops the key it does not know and saves without it: the next read is Off, not a failure.
    var oldWrite = try JSONSerialization.jsonObject(with: JSONEncoder().encode(standard)) as! [String: Any]
    oldWrite.removeValue(forKey: "protectOnFailure")
    let downgraded = try load(oldWrite)
    guard !downgraded.protectOnFailure, !downgraded.retainsProtection else {
      throw Failure(message: "settings an older build saved over Standard did not load as Off")
    }
    guard try AppTunnelSettings(arguments: ["muxEnabled": true], base: standard).protectOnFailure,
          try !AppTunnelSettings(arguments: ["protectOnFailure": false], base: standard).protectOnFailure,
          try AppTunnelSettings(arguments: ["protectOnFailure": true], base: off).protectOnFailure else {
      throw Failure(message: "a settings update without protectOnFailure did not keep the stored value, or one with it did not set it")
    }
    print("PASS Strict stays Strict whatever protectOnFailure says; Standard changes no plan or profile; an older " +
      "build's save reads as Off; an update without the key keeps it")
  }

  // Replays native/elarni-domain/tests/fixtures/protection_and_wifi.json against AppleProtectionPolicy,
  // AppTunnelSettings, and TunnelCommandCoordinator across kill switch levels, On Demand, Wi-Fi trust,
  // manual Stop, relaunch, and downgrade.
  static func protectionAndWifiContractCheck(defaults: UserDefaults) async throws {
    var cursor = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    var fixtureURL: URL?
    for _ in 0..<8 {
      let candidate = cursor.appendingPathComponent("native/elarni-domain/tests/fixtures/protection_and_wifi.json")
      if FileManager.default.fileExists(atPath: candidate.path) { fixtureURL = candidate; break }
      cursor.deleteLastPathComponent()
    }
    guard let fixtureURL else { throw Failure(message: "protection_and_wifi.json fixture not found") }
    let root = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as? [String: Any] ?? [:]
    guard root["schemaVersion"] as? Int == 1 else {
      throw Failure(message: "unexpected protection_and_wifi.json schemaVersion")
    }

    func parseLevel(_ value: Any?) throws -> AppleKillSwitchLevel {
      guard let raw = value as? String, let level = AppleKillSwitchLevel(rawValue: raw) else {
        throw Failure(message: "invalid kill switch level: \(value ?? "nil")")
      }
      return level
    }
    func optionalBool(_ value: Any?) -> Bool? {
      if value == nil || value is NSNull { return nil }
      return value as? Bool
    }
    func expectedRule(_ raw: [String: Any]) throws -> NEOnDemandRule {
      let action = raw["action"] as? String ?? ""
      let rule: NEOnDemandRule
      switch action {
      case "connect": rule = NEOnDemandRuleConnect()
      case "ignore": rule = NEOnDemandRuleIgnore()
      default: throw Failure(message: "unexpected rule action: \(action)")
      }
      switch raw["interfaceType"] as? String {
      case "any": rule.interfaceTypeMatch = .any
      case "wifi": rule.interfaceTypeMatch = .wiFi
      default: throw Failure(message: "unexpected rule interfaceType: \(raw["interfaceType"] ?? "nil")")
      }
      if let ssids = raw["ssidMatch"] as? [String] { rule.ssidMatch = ssids }
      return rule
    }
    func evaluate(_ rules: [NEOnDemandRule], onWiFi: Bool, ssid: String?) -> NEOnDemandRuleAction {
      for rule in rules {
        let interfaceOK: Bool
        switch rule.interfaceTypeMatch {
        case .any: interfaceOK = true
        case .wiFi: interfaceOK = onWiFi
        default: interfaceOK = false
        }
        guard interfaceOK else { continue }
        if let allowed = rule.ssidMatch {
          guard onWiFi, let ssid, allowed.contains(ssid) else { continue }
        }
        return rule.action
      }
      return .ignore
    }

    var killSwitchChecked = 0
    for testCase in root["killSwitchCases"] as? [[String: Any]] ?? [] {
      killSwitchChecked += 1
      let name = testCase["name"] as? String ?? "unnamed"
      let kind = testCase["kind"] as? String ?? ""
      let expect = testCase["expect"] as? [String: Any] ?? [:]
      let expectedLevel = try parseLevel(expect["level"])
      let expectedRetains = expect["retainsProtection"] as? Bool == true
      switch kind {
      case "derive":
        let includeAll = testCase["includeAllNetworks"] as? Bool == true
        let protect = optionalBool(testCase["protectOnFailure"])
        let derived = AppleKillSwitchLevel.level(includeAllNetworks: includeAll, protectOnFailure: protect)
        let retains = AppleKillSwitchLevel.retainsProtection(includeAllNetworks: includeAll, protectOnFailure: protect)
        guard derived == expectedLevel, retains == expectedRetains else {
          throw Failure(message: "\(name): got (\(derived.rawValue), \(retains))")
        }
        var args: [String: Any] = ["includeAllNetworks": includeAll]
        if let protect { args["protectOnFailure"] = protect }
        let appSettings = try AppTunnelSettings(arguments: args)
        guard appSettings.killSwitchLevel == expectedLevel, appSettings.retainsProtection == expectedRetains else {
          throw Failure(message: "\(name): AppTunnelSettings mismatch (\(appSettings.killSwitchLevel.rawValue), \(appSettings.retainsProtection))")
        }
      case "transition":
        let initial = testCase["initial"] as? [String: Any] ?? [:]
        var includeAll = initial["includeAllNetworks"] as? Bool == true
        var protect = optionalBool(initial["protectOnFailure"])
        for rawStep in testCase["steps"] as? [String] ?? [] {
          let flags = AppleKillSwitchLevel.flags(for: try parseLevel(rawStep))
          includeAll = flags.includeAllNetworks
          protect = flags.protectOnFailure
        }
        let expectedIncludeAll = expect["includeAllNetworks"] as? Bool == true
        let expectedProtect = optionalBool(expect["protectOnFailure"])
        guard AppleProtectionPolicy.level(includeAllNetworks: includeAll, protectOnFailure: protect) == expectedLevel,
              includeAll == expectedIncludeAll, protect == expectedProtect,
              AppleProtectionPolicy.retainsProtection(includeAllNetworks: includeAll, protectOnFailure: protect) == expectedRetains else {
          throw Failure(message: "\(name): transition flags mismatch (\(includeAll), \(String(describing: protect)))")
        }
        let appSettings = try AppTunnelSettings(arguments: [
          "includeAllNetworks": includeAll, "protectOnFailure": protect == true,
        ])
        guard appSettings.killSwitchLevel == expectedLevel, appSettings.retainsProtection == expectedRetains else {
          throw Failure(message: "\(name): AppTunnelSettings transition mismatch")
        }
      case "versionDowngrade":
        let flags = AppleKillSwitchLevel.flags(for: try parseLevel(testCase["chosenLevel"]))
        let saved = try AppTunnelSettings(arguments: [
          "includeAllNetworks": flags.includeAllNetworks, "protectOnFailure": flags.protectOnFailure == true,
        ])
        var oldWrite = try JSONSerialization.jsonObject(with: JSONEncoder().encode(saved)) as! [String: Any]
        oldWrite.removeValue(forKey: "protectOnFailure")
        let downgraded = try AppTunnelSettings(arguments: oldWrite)
        guard downgraded.killSwitchLevel == expectedLevel,
              downgraded.includeAllNetworks == (expect["includeAllNetworks"] as? Bool == true),
              !downgraded.protectOnFailure,
              downgraded.retainsProtection == expectedRetains else {
          throw Failure(message: "\(name): downgraded AppTunnelSettings mismatch")
        }
      default:
        throw Failure(message: "unknown killSwitchCases kind: \(kind)")
      }
    }

    var onDemandChecked = 0
    for testCase in root["onDemandCases"] as? [[String: Any]] ?? [] {
      onDemandChecked += 1
      let name = testCase["name"] as? String ?? "unnamed"
      let input = testCase["input"] as? [String: Any] ?? [:]
      let expect = testCase["expect"] as? [String: Any] ?? [:]
      let settings = AppleProtectionSettings(
        includeAllNetworks: input["includeAllNetworks"] as? Bool == true,
        protectOnFailure: optionalBool(input["protectOnFailure"]),
        enforceRoutes: input["enforceRoutes"] as? Bool == true,
        disconnectOnSleep: input["disconnectOnSleep"] as? Bool == true,
        onDemandEnabled: input["onDemandEnabled"] as? Bool == true,
        connectOnUntrustedWiFi: input["connectOnUntrustedWiFi"] as? Bool == true,
        trustedWiFiNetworks: input["trustedWiFiNetworks"] as? [String] ?? []
      )
      let armed = AppleProtectionPolicy.isUntrustedWiFiArmed(
        connectOnUntrustedWiFi: settings.connectOnUntrustedWiFi,
        coordinatorArmed: input["coordinatorArmed"] as? Bool == true,
        intentConnected: input["intentConnected"] as? Bool == true,
        recoveryEnabled: input["recoveryEnabled"] as? Bool == true
      )
      let rules = AppleProtectionPolicy.onDemandRules(
        allowOnDemand: input["allowOnDemand"] as? Bool == true,
        settings: settings,
        untrustedWiFiArmed: armed
      )
      let expectedRules = try (expect["rules"] as? [[String: Any]] ?? []).map(expectedRule)
      let proto = NETunnelProviderProtocol()
      settings.apply(to: proto)
      let expectedProto = expect["protocol"] as? [String: Any] ?? [:]
      let restartAllowed = AppleProtectionPolicy.allowsAutomaticProviderRestart(
        includeAllNetworks: settings.includeAllNetworks,
        protectOnFailure: settings.protectOnFailure,
        installedIncludeAllNetworks: input["installedIncludeAllNetworks"] as? Bool == true
      )
      guard settings.killSwitchLevel == (try parseLevel(expect["level"])),
            settings.retainsProtection == (expect["retainsProtection"] as? Bool == true),
            restartAllowed == (expect["allowsAutomaticProviderRestart"] as? Bool == true),
            armed == (expect["untrustedWiFiArmed"] as? Bool == true),
            !rules.isEmpty == (expect["onDemandEnabled"] as? Bool == true),
            TunnelCommandCoordinator.sameRules(rules, expectedRules),
            settings.matches(proto),
            proto.includeAllNetworks == (expectedProto["includeAllNetworks"] as? Bool == true),
            proto.enforceRoutes == (expectedProto["enforceRoutes"] as? Bool == true),
            proto.disconnectOnSleep == (expectedProto["disconnectOnSleep"] as? Bool == true) else {
        throw Failure(message: "\(name): On Demand/protection contract mismatch")
      }
    }

    var wifiTrustChecked = 0
    for testCase in root["wifiTrustCases"] as? [[String: Any]] ?? [] {
      wifiTrustChecked += 1
      let name = testCase["name"] as? String ?? "unnamed"
      let trusted = testCase["trusted"] as? [String] ?? []
      let onWiFi = testCase["onWiFi"] as? Bool == true
      let ssid = (testCase["ssid"] is NSNull) ? nil : testCase["ssid"] as? String
      let expectConnect = testCase["expectConnect"] as? Bool == true
      let rules = TunnelCommandCoordinator.untrustedWiFiRules(trusted: trusted)
      let action = evaluate(rules, onWiFi: onWiFi, ssid: ssid)
      guard (action == .connect) == expectConnect else {
        throw Failure(message: "\(name): untrustedWiFiRules evaluated to \(action.rawValue), expected connect=\(expectConnect)")
      }
    }

    // End-to-end manual Stop + relaunch persistence through TunnelCommandCoordinator + AppleProtectionPolicy.
    let isolatedSuite = "com.elarni.protection-wifi-contract.\(UUID())"
    let isolatedDefaults = UserDefaults(suiteName: isolatedSuite)!
    defer { isolatedDefaults.removePersistentDomain(forName: isolatedSuite) }
    let firstLaunch = TunnelCommandCoordinator(defaults: isolatedDefaults)
    firstLaunch.armUntrustedWiFi()
    let relaunchedArmed = TunnelCommandCoordinator(defaults: isolatedDefaults)
    guard AppleProtectionPolicy.isUntrustedWiFiArmed(
      connectOnUntrustedWiFi: true, coordinatorArmed: relaunchedArmed.untrustedWiFiArmed,
      intentConnected: relaunchedArmed.intent == .connected, recoveryEnabled: false
    ) else {
      throw Failure(message: "armed untrusted Wi-Fi did not survive relaunch")
    }
    try relaunchedArmed.persist(.disconnected)
    let relaunchedStopped = TunnelCommandCoordinator(defaults: isolatedDefaults)
    guard !AppleProtectionPolicy.isUntrustedWiFiArmed(
      connectOnUntrustedWiFi: true, coordinatorArmed: relaunchedStopped.untrustedWiFiArmed,
      intentConnected: relaunchedStopped.intent == .connected, recoveryEnabled: false
    ) else {
      throw Failure(message: "manual Stop did not pause untrusted Wi-Fi across relaunch")
    }
    let stoppedRules = AppleProtectionPolicy.onDemandRules(
      allowOnDemand: false, onDemandEnabled: true, retainsProtection: true,
      connectOnUntrustedWiFi: true, untrustedWiFiArmed: false, trustedWiFiNetworks: ["Home"]
    )
    guard stoppedRules.isEmpty else {
      throw Failure(message: "manual Stop produced non-empty On Demand rules")
    }
    guard killSwitchChecked >= 15, onDemandChecked >= 15, wifiTrustChecked >= 10 else {
      throw Failure(message: "incomplete fixture replay (\(killSwitchChecked), \(onDemandChecked), \(wifiTrustChecked))")
    }
    print("PASS protection_and_wifi.json contract (\(killSwitchChecked) kill switch, \(onDemandChecked) On Demand, \(wifiTrustChecked) Wi-Fi trust)")
  }

  // Off <-> Standard is a policy-only change: while the tunnel is connected, reconnecting or still connecting, with
  // the user's On Demand off, it neither stops nor starts the provider and leaves its plan and digest as they were;
  // only the unconditional Connect rule comes and goes. A preference save that fails puts the previous rule back.
  static func protectionLevelPolicyOnlyCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-protection-policy-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1"].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    let (store, selected, _) = try await twoSubscriptions(directory)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    var failures: [String] = []
    for status in [NEVPNStatus.connected, .reasserting, .connecting] {
      let name = status == .connected ? "connected" : status == .reasserting ? "reconnecting" : "connecting"
      defaults.set(try protectionSettings("off"), forKey: "ElarniTunnelSettingsV1")
      let manager = SwitchManager(plan: Data("{}".utf8))
      let session = manager.fixtureSession
      session.fixtureStatus = status
      session.startable = true
      let (messenger, controller) = channel(defaults, store, manager)
      defer { withExtendedLifetime(controller) {} }
      let reference = try store.outboundRef(nodeID: selected.node)
      var standard = controller.settingsStore.current
      standard.protectOnFailure = true
      let plan = try controller.makePlan(secretRef: reference)
      guard try controller.makePlan(secretRef: reference, settings: standard) == plan else {
        failures.append("the plan depends on protectOnFailure")
        break
      }
      let configuration = manager.protocolConfiguration as! NETunnelProviderProtocol
      configuration.providerConfiguration = ["planPayload": plan, "planDigest": Data(SHA256.hash(data: plan))]
      let installed = configuration.providerConfiguration! as NSDictionary
      func untouched() -> Bool {
        session.stops == 0 && session.starts == 0 && session.switches == 0 && session.fixtureStatus == status &&
          (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration as NSDictionary? == installed
      }
      // (protectOnFailure asked for, whether the preference save fails, the level that must result)
      for (value, failing, expected) in [(true, false, true), (false, false, false), (true, true, false),
                                         (true, false, true), (false, true, true)] {
        let step = "\(failing ? "a failed save of " : "")\(value ? "Off -> Standard" : "Standard -> Off") while \(name)"
        manager.failNextSave = failing
        var problem: String?
        do {
          let reply = try await messenger.call("updateTunnelSettings", arguments: ["protectOnFailure": value])
          if failing { problem = "accepted although the preference save failed" }
          else if reply["protectOnFailure"] as? Bool != value { problem = "replied \(reply["protectOnFailure"] ?? "nothing")" }
        } catch let failure as Failure {
          if !failing { problem = failure.message }
        }
        let rule = expected ? connectRuleOnly(manager) : !manager.isOnDemandEnabled && (manager.onDemandRules ?? []).isEmpty
        if problem == nil, storedSettings(defaults).protectOnFailure != expected ||
            controller.settingsStore.current.protectOnFailure != expected || !rule || !untouched() {
          problem = "left \(session.stops) stops, \(session.starts) starts, \(session.switches) switches, status " +
            "\(session.fixtureStatus.rawValue), On Demand \(manager.isOnDemandEnabled) " +
            "\(manager.onDemandRules?.map(\.action.rawValue) ?? []), stored \(storedSettings(defaults).protectOnFailure), " +
            "plan \(untouched() ? "kept" : "changed")"
        }
        if let problem {
          failures.append("\(step): \(problem)")
          break
        }
      }
    }
    guard failures.isEmpty else { throw Failure(message: failures.joined(separator: "; ")) }
    print("PASS Off <-> Standard while connected, reconnecting or connecting changes only the Connect rule, keeps the " +
      "plan and digest, and a failed preference save restores the previous rule")
  }

  // Standard installed, so the system's Include all networks is off: the ICMP test still refuses to stop the
  // tunnel, the Direct TCP test runs (only Strict sends the app's own sockets into the tunnel), and a lost bridge,
  // an automatic refresh, a non-live automatic switch and an interrupted publication's reconciliation keep the
  // provider and its Connect rule.
  static func protectionLevelStandardGuardsCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-protection-guards-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1"].map { ($0, defaults.object(forKey: $0)) }
    defer {
      for (key, value) in kept { defaults.set(value, forKey: key) }
      defaults.removeObject(forKey: CoreRestartBudget.bridgeRestartsKey)
    }
    defaults.removeObject(forKey: CoreRestartBudget.bridgeRestartsKey)
    let (store, selected, other) = try await twoSubscriptions(directory)
    // A listening socket completes the TCP test's handshake without accept().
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
    guard listener >= 0, listening else { throw Failure(message: "TCP test fixture listener") }
    let tcpSubscription = try await store.registerProfiles("socks://127.0.0.1:\(UInt16(bigEndian: address.sin_port))#Direct")
    _ = try await store.refresh(id: tcpSubscription)
    guard let tcpNode = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == tcpSubscription })?["nodes"] as? [[String: Any]])?
      .first(where: { $0["name"] as? String == "Direct" })?["id"] as? String else {
      throw Failure(message: "TCP test fixture import")
    }
    defaults.set(try protectionSettings("standard"), forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.startable = true
    var failLoad = false
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: {
        if failLoad { throw NSError(domain: NEVPNErrorDomain, code: 1) }
        return [manager]
      })
    defer { withExtendedLifetime(controller) {} }
    controller.validateRefresh = { _ in }
    var clock = 100.0
    controller.automationNow = { clock }
    controller.automationSleep = { clock += $0 }
    let running = try controller.makePlan(secretRef: try store.outboundRef(nodeID: selected.node))
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": running]
    manager.isOnDemandEnabled = true
    manager.onDemandRules = [NEOnDemandRuleConnect()]
    func healthy() { session.fixtureStatus = .connected; session.providerState = "connected"; session.bridgeLost = false }
    func providerKept(_ what: String, _ status: NEVPNStatus) throws {
      guard session.stops == 0, session.starts == 0, session.fixtureStatus == status, connectRuleOnly(manager),
            controller.commands.intent == .connected else {
        throw Failure(message: "\(what) under Standard stopped the provider or dropped its Connect rule: " +
          "\(session.stops) stops, \(session.starts) starts, status \(session.fixtureStatus.rawValue), On Demand " +
          "\(manager.isOnDemandEnabled), intent \(controller.commands.intent?.rawValue ?? "none")")
      }
    }
    healthy()
    guard (manager.protocolConfiguration as! NETunnelProviderProtocol).includeAllNetworks == false else {
      throw Failure(message: "the Standard fixture installed Include all networks")
    }
    // 1. ICMP stops the tunnel to test, which Standard refuses; the Direct TCP test runs.
    do {
      _ = try await messenger.call("pingNode", arguments: ["nodeId": selected.node, "protocol": "icmp",
        "method": "GET", "mode": "default", "timeout": 5, "url": ""])
      throw Failure(message: "the ICMP test ran on a connected Standard tunnel")
    } catch let failure as Failure where failure.message == "pingNode: disconnect_to_test" {}
    try providerKept("the ICMP test", .connected)
    let tcp = try await messenger.call("pingNode", arguments: ["nodeId": tcpNode, "protocol": "tcp",
      "method": "GET", "mode": "default", "timeout": 5, "url": ""])
    guard tcp["status"] as? String == "success" else { throw Failure(message: "the Direct TCP test failed under Standard") }
    try providerKept("the Direct TCP test", .connected)
    // 2. A lost bridge stays failed: no automatic full restart.
    session.fixtureStatus = .reasserting
    session.providerState = "protectedFailure"
    session.bridgeLost = true
    guard try await messenger.call("state")["state"] as? String == "failed" else {
      throw Failure(message: "a lost bridge under Standard did not report failed")
    }
    while controller.bridgeRestartWork != nil { await Task.yield() }
    try providerKept("a lost bridge", .reasserting)
    // 3. An automatic refresh whose live switch loses the bridge, and a non-live automatic switch.
    healthy()
    let otherPlan = try controller.makePlan(secretRef: try store.outboundRef(nodeID: other.node))
    session.switchBridgeLost = true
    do {
      try await controller.applyRefreshPlan(otherPlan, previous: running, selected: manager, health: nil, automatic: true)
      throw Failure(message: "an automatic refresh that lost the bridge succeeded under Standard")
    } catch RunnerTunnelError.bridgeLost {}
    try providerKept("an automatic refresh that lost the bridge", .reasserting)
    healthy()
    var nonLive = try JSONSerialization.jsonObject(with: otherPlan) as! [String: Any]
    nonLive["mtu"] = 1400
    do {
      try await controller.switchProvider(plan: try JSONSerialization.data(withJSONObject: nonLive), selected: manager,
                                          automatic: true)
      throw Failure(message: "a non-live automatic switch ran under Standard")
    } catch RunnerTunnelError.protectedRestartForbidden {}
    try providerKept("a non-live automatic switch", .connected)
    // 4. An interrupted publication's reconciliation leaves the tunnel to the user's Stop or Connect, also when the
    // profile cannot be read.
    try store.beginSelectionPublication()
    try store.rollbackPublication(recoveringAfterInterruption: true)
    try await controller.reconcileInterruptedIfNeeded(stopping: false, allowProtectedTeardown: false)
    try providerKept("reconciling an interrupted publication", .connected)
    guard store.runtimeReconciliationRequired else {
      throw Failure(message: "reconciliation under Standard was dropped without the user")
    }
    controller.manager = nil
    failLoad = true
    var unreadable = false
    do { try await controller.reconcileInterruptedIfNeeded(stopping: false, allowProtectedTeardown: false) }
    catch { unreadable = true }
    failLoad = false
    guard unreadable, controller.commands.intent == .connected,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected else {
      throw Failure(message: "reconciling with an unreadable profile under Standard gave up the connected intent")
    }
    try store.finishRuntimeReconciliation()
    print("PASS Standard without the system's Include all networks: ICMP refuses, Direct TCP runs, and a lost bridge, " +
      "an automatic refresh or switch and an interrupted publication keep the provider and its Connect rule")
  }

  // An automatic reconnect finds the tunnel down and installs its plan with the Connect rule; On Demand starts the
  // provider meanwhile and its core fails behind the routes. Under Standard and Strict the reconnect leaves that
  // provider failed (a live core restart may still be tried, a full restart may not); the user's Connect in the
  // same race still stops and starts it.
  static func protectionLevelAutomaticReconnectCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-protection-race-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    // Each case starts without the last one's recovery episode and bridge restart budget.
    let episodeKeys = ["ElarniRecoveryEpisodeV1", CoreRestartBudget.bridgeRestartsKey]
    let kept = (["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1", TunnelMethodChannel.automationKey] + episodeKeys)
      .map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    var failures: [String] = []
    for (level, automatic, bridgeLost) in [("standard", true, true), ("standard", true, false), ("strict", true, true),
                                           ("strict", true, false), ("standard", false, true), ("strict", false, true)] {
      let name = "\(automatic ? "automatic" : "user's") reconnect under \(level) with a \(bridgeLost ? "lost bridge" : "stopped core")"
      defaults.set(try protectionSettings(level), forKey: "ElarniTunnelSettingsV1")
      for key in [TunnelMethodChannel.automationKey] + episodeKeys { defaults.removeObject(forKey: key) }
      let (store, selected, _) = try await twoSubscriptions(directory.appendingPathComponent(UUID().uuidString))
      let reference = try store.outboundRef(nodeID: selected.node)
      try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
      let manager = SwitchManager(plan: Data("{}".utf8))
      let session = manager.fixtureSession
      session.fixtureStatus = .disconnected
      session.startable = true
      // A live restart of a stopped core fails too; the provider keeps its routes.
      session.switchCode = "rejected"
      var race = false
      manager.onSave = {
        guard race else { return }
        race = false
        session.fixtureStatus = .reasserting
        session.providerState = "protectedFailure"
        session.bridgeLost = bridgeLost
      }
      let (messenger, controller) = channel(defaults, store, manager)
      defer { withExtendedLifetime(controller) {} }
      (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration =
        ["planPayload": try controller.makePlan(secretRef: reference)]
      var reply = "no error"
      if automatic {
        controller.automationNow = { 1_000 }
        // Short polls return at once; the round's episode deadline waits until the round cancels it.
        controller.automationSleep = { seconds in if seconds >= 1 { try await Task.sleep(for: .seconds(seconds)) } }
        _ = try await messenger.call("configureAutomation", arguments: ["schemaVersion": 1, "enabled": true,
          "policy": "fixed", "subscriptionID": selected.subscription, "nodeIDs": [selected.node],
          "targets": [["id": "fixture", "url": "https://fixture.invalid/", "expectedStatus": 204, "expectedBody": ""]]])
        _ = controller.automation.pathChanged("fixture", available: true, now: 940)
        _ = controller.automation.scheduleRetry(now: 940, jitter: 0)
        race = true
        do { try await controller.runAutomationCycle() } catch { reply = "\(error)" }
      } else {
        race = true
        _ = try await messenger.call("connect")
      }
      let outcome = "\(reply), \(session.stops) stops, \(session.starts) starts, \(session.switches) switches, status " +
        "\(session.fixtureStatus.rawValue), On Demand \(manager.isOnDemandEnabled) \(manager.onDemandRules?.map(\.action.rawValue) ?? [])"
      if race {
        failures.append("\(name): the reconnect saved nothing, so On Demand never raced it")
      } else if automatic, reply != "\(AutomationFailure.providerFailure)" || session.stops != 0 || session.starts != 0 ||
                  session.switches != (bridgeLost ? 0 : 1) || session.fixtureStatus != .reasserting ||
                  !connectRuleOnly(manager) || controller.commands.intent != .connected {
        failures.append("\(name) did not leave the failed provider, its routes and its Connect rule: \(outcome)")
      } else if !automatic, session.stops != 1 || session.starts != 1 || session.fixtureStatus != .connected ||
                  !connectRuleOnly(manager) {
        failures.append("\(name) did not stop and start the failed provider: \(outcome)")
      }
    }
    guard failures.isEmpty else { throw Failure(message: failures.joined(separator: "; ")) }
    print("PASS under Standard and Strict an automatic reconnect that On Demand races into a failed provider leaves " +
      "it failed with its routes and Connect rule; the user's Connect restarts it")
  }

  // The recovery matrix under Standard, as under Off: with recovery off a stopped core restarts live on the native
  // backend; with recovery on, or on Xray's own TUN, the tunnel stays failed behind its routes with its Connect rule
  // until the user reconnects. Recovery's moves between servers stay Strict's alone and are not tried here.
  static func protectionLevelRecoveryMatrixCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-protection-matrix-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let kept = ["ElarniTunnelSettingsV1", "ElarniConnectionIntentV1"].map { ($0, defaults.object(forKey: $0)) }
    defer { for (key, value) in kept { defaults.set(value, forKey: key) } }
    let (store, selected, _) = try await twoSubscriptions(directory)
    defaults.set(try protectionSettings("standard"), forKey: "ElarniTunnelSettingsV1")
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    let session = manager.fixtureSession
    session.startable = true
    manager.isOnDemandEnabled = true
    manager.onDemandRules = [NEOnDemandRuleConnect()]
    let (messenger, controller) = channel(defaults, store, manager)
    defer { withExtendedLifetime(controller) {} }
    let plan = try controller.makePlan(secretRef: try store.outboundRef(nodeID: selected.node))
    let configuration = manager.protocolConfiguration as! NETunnelProviderProtocol
    configuration.providerConfiguration = ["planPayload": plan]
    func state() async throws -> String { try await messenger.call("state")["state"] as? String ?? "" }
    func stop() { session.fixtureStatus = .reasserting; session.providerState = "protectedFailure" }
    func held(_ what: String) async throws {
      guard try await state() == "failed", controller.coreRestartWork == nil, session.switches == 1, session.stops == 0,
            session.starts == 0, session.fixtureStatus == .reasserting, connectRuleOnly(manager) else {
        throw Failure(message: "a stopped core \(what) under Standard did not stay failed behind its routes and Connect " +
          "rule: \(session.switches) switches, \(session.stops) stops, \(session.starts) starts")
      }
    }
    stop()
    guard try await state() == "failed" else { throw Failure(message: "a stopped core under Standard did not report failed") }
    while session.switches < 1 || controller.coreRestartWork != nil { await Task.yield() }
    guard try await state() == "connected", session.stops == 0, session.starts == 0, connectRuleOnly(manager) else {
      throw Failure(message: "a stopped core under Standard with recovery off did not restart live")
    }
    controller.automationConfiguration.enabled = true
    stop()
    try await held("with recovery on")
    controller.automationConfiguration.enabled = false
    var xray = try JSONSerialization.jsonObject(with: plan) as! [String: Any]
    xray["backend"] = "xrayTun"
    configuration.providerConfiguration = ["planPayload": try JSONSerialization.data(withJSONObject: xray)]
    try await held("on Xray's TUN")
    _ = try await messenger.call("connect")
    guard session.stops == 1, session.starts == 1, try await state() == "connected", connectRuleOnly(manager) else {
      throw Failure(message: "the user's Connect did not restart a failed Standard tunnel on Xray's TUN: " +
        "\(session.stops) stops, \(session.starts) starts")
    }
    print("PASS under Standard a stopped core restarts live only on the native backend with recovery off; " +
      "otherwise it stays failed with its routes and Connect rule until the user reconnects")
  }

  // Synthetic parity check: macOS GUI HostRecorder matches Go flightrecorder's schema, token rules,
  // rotation, retention pruning, symlink/O_NOFOLLOW safety, and non-diagnostics idle/build restrictions.
  static func diagnosticLogSyntheticParityCheck() throws {
    guard !DiagnosticLog.always, !DiagnosticLog.isCollecting else {
      throw Failure(message: "non-diagnostics build must keep DiagnosticLog.always == false and start idle")
    }
    DiagnosticLog.record("app_state", ["build": 1])
    let expectedKinds: Set<String> = [
      "app_state", "network_path", "path_restart", "path_restart_done", "provider_boundary", "provider_start",
      "provider_stop", "sleep", "wake", "runtime_metrics", "settings", "subscription_refresh",
    ]
    guard DiagnosticLog.fileBytes == 8 << 20, DiagnosticLog.retainedBytes == 256 << 20,
          DiagnosticLog.retentionSeconds == 72 * 3600, DiagnosticLog.allowedKinds == expectedKinds else {
      throw Failure(message: "DiagnosticLog constants or allowedKinds drifted from flightrecorder")
    }
    guard DiagnosticLog.validToken("a"), DiagnosticLog.validToken("valid_key_09"),
          DiagnosticLog.validToken(String(repeating: "k", count: 64)), !DiagnosticLog.validToken(""),
          !DiagnosticLog.validToken(String(repeating: "k", count: 65)), !DiagnosticLog.validToken("Upper"),
          !DiagnosticLog.validToken("has-dash"), !DiagnosticLog.validToken("has space") else {
      throw Failure(message: "DiagnosticLog.validToken rules drifted")
    }
    let maxValues = Dictionary(uniqueKeysWithValues: (0..<32).map { ("k_\($0)", Int64($0)) })
    var tooMany = maxValues; tooMany["k_32"] = 32
    guard expectedKinds.allSatisfy({ DiagnosticLog.acceptsEvent($0, values: maxValues) }),
          !DiagnosticLog.acceptsEvent("unknown_kind", values: [:]),
          !DiagnosticLog.acceptsEvent("collector_started", values: [:]),
          !DiagnosticLog.acceptsEvent("app_state", values: tooMany),
          !DiagnosticLog.acceptsEvent("app_state", values: ["Bad-Key": 1]) else {
      throw Failure(message: "DiagnosticLog.acceptsEvent rules drifted")
    }

    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent("elarni-diag-parity-\(UUID())")
    try fm.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: root) }

    // 1. Common JSONL schema & collector_started fields with production retention defaults.
    let schemaDir = root.appendingPathComponent("schema", isDirectory: true)
    try fm.createDirectory(at: schemaDir, withIntermediateDirectories: true)
    let recorder = DiagnosticLog.HostRecorder(directory: schemaDir, role: "host")
    let t0 = Date(timeIntervalSince1970: 1_700_000_000.123)
    recorder.writeStartEvent(at: t0)
    recorder.write(name: "app_state", values: ["build": 45, "generation": 2], at: t0.addingTimeInterval(0.5))
    recorder.write(name: "sleep", values: [:], at: t0.addingTimeInterval(1.0))
    recorder.close()
    let segmentName = recorder.currentFile
    guard !recorder.writeFailed, segmentName.hasPrefix("rvdiag-host-\(getpid())-"),
          segmentName.hasSuffix("-000001.jsonl") else {
      throw Failure(message: "unexpected segment state or filename: \(segmentName)")
    }
    let lines = try String(contentsOf: schemaDir.appendingPathComponent(segmentName), encoding: .utf8)
      .split(separator: "\n", omittingEmptySubsequences: true)
    guard lines.count == 3 else { throw Failure(message: "expected 3 JSONL lines, got \(lines.count)") }
    let iso = ISO8601DateFormatter(); iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let parsed = try lines.map { try JSONSerialization.jsonObject(with: Data($0.utf8)) as! [String: Any] }
    let startEntry = parsed[0]
    guard Set(startEntry.keys) == ["event", "time", "monotonicMs", "pid", "role", "values"],
          startEntry["event"] as? String == "collector_started", startEntry["role"] as? String == "host",
          startEntry["pid"] as? Int == Int(getpid()), (startEntry["monotonicMs"] as? Int64 ?? -1) >= 0,
          let ts = startEntry["time"] as? String, ts.hasSuffix("Z"), iso.date(from: ts) != nil,
          (startEntry["values"] as? [String: Int64]) == ["schema": 2, "retention_hours": 72, "retained_bytes": 256 << 20],
          parsed[1]["event"] as? String == "app_state",
          (parsed[1]["values"] as? [String: Int64]) == ["build": 45, "generation": 2],
          parsed[2]["event"] as? String == "sleep", parsed[2]["values"] == nil else {
      throw Failure(message: "synthetic JSONL entries drifted from flightrecorder schema: \(parsed)")
    }

    // 2. Rotation, byte-cap + age pruning, and symlink/unrelated-file preservation.
    let rotDir = root.appendingPathComponent("rotation", isDirectory: true)
    let secretDir = root.appendingPathComponent("secret", isDirectory: true)
    try fm.createDirectory(at: rotDir, withIntermediateDirectories: true)
    try fm.createDirectory(at: secretDir, withIntermediateDirectories: true)
    let secretFile = secretDir.appendingPathComponent("private.json")
    try Data("private-secret".utf8).write(to: secretFile)
    let unrelated = rotDir.appendingPathComponent("profile.json")
    try Data("unrelated".utf8).write(to: unrelated)
    let symlinkSeg = rotDir.appendingPathComponent("rvdiag-symlink-000001.jsonl")
    try fm.createSymbolicLink(at: symlinkSeg, withDestinationURL: secretFile)
    let expiredSeg = rotDir.appendingPathComponent("rvdiag-expired-000001.jsonl")
    try Data("{\"event\":\"old\"}\n".utf8).write(to: expiredSeg)
    let now = Date()
    try fm.setAttributes([.modificationDate: now.addingTimeInterval(-120)], ofItemAtPath: expiredSeg.path)

    let rot = DiagnosticLog.HostRecorder(
      directory: rotDir, role: "host", fileBytes: 256, retainedBytes: 1024, retentionSeconds: 60, prefix: "rvdiag-rot"
    )
    // First rotation removes the expired segment by age alone (total 16 B <= retainedBytes - fileBytes = 768 B).
    rot.write(name: "runtime_metrics", values: ["seq": 0, "heap": 0], at: now)
    guard !rot.writeFailed, !fm.fileExists(atPath: expiredSeg.path),
          fm.fileExists(atPath: unrelated.path), (try? fm.destinationOfSymbolicLink(atPath: symlinkSeg.path)) != nil else {
      throw Failure(message: "age pruning did not remove expired segment on first rotation")
    }
    for i in 1..<24 { rot.write(name: "runtime_metrics", values: ["seq": Int64(i), "heap": Int64(i * 1024)], at: now) }
    rot.close()
    let rotSegs = try fm.contentsOfDirectory(atPath: rotDir.path)
      .filter { $0.hasPrefix("rvdiag-rot-") && $0.hasSuffix(".jsonl") }.sorted()
    let totalBytes = try rotSegs.reduce(Int64(0)) { sum, name in
      sum + ((try fm.attributesOfItem(atPath: rotDir.appendingPathComponent(name).path)[.size] as? NSNumber)?.int64Value ?? 0)
    }
    guard !rot.writeFailed, rotSegs.count >= 2, !rotSegs.contains("rvdiag-rot-000001.jsonl"),
          totalBytes <= 1024 + 256, !fm.fileExists(atPath: expiredSeg.path),
          fm.fileExists(atPath: unrelated.path), (try? fm.destinationOfSymbolicLink(atPath: symlinkSeg.path)) != nil,
          try String(contentsOf: secretFile, encoding: .utf8) == "private-secret" else {
      throw Failure(message: "rotation/pruning parity failed: segs=\(rotSegs) bytes=\(totalBytes)")
    }

    // 3. O_CREAT | O_EXCL | O_NOFOLLOW refuses planted regular files and symlinks without modifying them.
    let planted = rotDir.appendingPathComponent("rvdiag-planted-000001.jsonl")
    try Data("planted\n".utf8).write(to: planted)
    let plantedRec = DiagnosticLog.HostRecorder(directory: rotDir, role: "host", prefix: "rvdiag-planted")
    plantedRec.write(name: "app_state", values: ["build": 1], at: now); plantedRec.close()
    let symlinkRec = DiagnosticLog.HostRecorder(directory: rotDir, role: "host", prefix: "rvdiag-symlink")
    symlinkRec.write(name: "app_state", values: ["build": 1], at: now); symlinkRec.close()
    guard plantedRec.writeFailed, try String(contentsOf: planted, encoding: .utf8) == "planted\n",
          symlinkRec.writeFailed, try String(contentsOf: secretFile, encoding: .utf8) == "private-secret" else {
      throw Failure(message: "HostRecorder appended to planted file or followed symlink")
    }
    print("PASS macOS DiagnosticLog matches flightrecorder schema, token rules, rotation, retention pruning, and symlink safety")
  }

  /// Replays `native/elarni-domain/tests/fixtures/route_plans.json` against live Rust FFI
  /// (`RoutingDomainDecoder.request("routePlan", ...)`) and macOS `AppTunnelSettings`.
  static func routePlanContractChecks() throws {
    let url = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent() // Checks
      .deletingLastPathComponent() // macos
      .deletingLastPathComponent() // repo root
      .appendingPathComponent("native/elarni-domain/tests/fixtures/route_plans.json")
    let data = try Data(contentsOf: url)
    guard let fixture = try JSONSerialization.jsonObject(with: data) as? [String: Any],
          let cidrChecks = fixture["cidrChecks"] as? [[String: Any]],
          let cases = fixture["cases"] as? [[String: Any]] else {
      throw Failure(message: "failed to parse route_plans.json fixture")
    }
    guard cidrChecks.count >= 20, cases.count >= 55 else {
      throw Failure(message: "expected >= 20 cidrChecks and >= 55 cases, saw \(cidrChecks.count) and \(cases.count)")
    }

    // After cutover onto Rust routePlan, macOS AppTunnelSettings matches every strict Rust cidrCheck
    // with zero permissive divergences (rejecting IPv4-mapped IPv6, zone IDs, signed/+leading-zero masks).
    for item in cidrChecks {
      guard let input = item["input"] as? String else { throw Failure(message: "missing cidrCheck input") }
      let expected = item["canonical"] as? String
      let parsed = try? AppTunnelSettings(arguments: ["excludedRoutes": [input]], base: .defaults).excludedRoutes.first
      guard parsed == expected else {
        throw Failure(message: "macOS AppTunnelSettings cidrCheck '\(input)': got \(String(describing: parsed)), want \(String(describing: expected))")
      }
    }

    // enforceRoutes rejects non-canonical /0 masks (canonicalized to /0 by Rust routePlan).
    do {
      let nonCanonicalZero = try AppTunnelSettings(
        arguments: ["includedRoutes": ["255.255.255.255/0"], "enforceRoutes": true],
        base: .defaults
      )
      guard nonCanonicalZero.includedRoutes == ["0.0.0.0/0"] else {
        throw Failure(message: "255.255.255.255/0 did not canonicalize to 0.0.0.0/0")
      }
      try nonCanonicalZero.validateRoutePolicy()
      throw Failure(message: "enforceRoutes accepted non-canonical 255.255.255.255/0")
    } catch RunnerTunnelError.invalidRouteEnforcement {}

    // Live FFI replay across all 5 platforms + macOS AppTunnelSettings parity.
    // With includeAllNetworks=true and IPv4-only includedRoutes, Rust routePlan expands baseIncluded
    // to dual-stack (routesIpv6: true), while AppTunnelSettings.routesIPv6 matches TunnelSettingsFactory
    // (which keeps includedRoutes as configured and passes keepDiscovery: includeAllNetworks).
    let appleIncludeAllV4OnlyCase = "macos: includeAllNetworks with ipv4-only include captures ipv6"
    var macCases = 0
    for entry in cases {
      guard let name = entry["name"] as? String,
            let payload = entry["payload"] as? [String: Any],
            let want = entry["response"] as? [String: Any],
            let platform = payload["platform"] as? String else {
        throw Failure(message: "malformed route_plans.json case")
      }
      let got = try RoutingDomainDecoder.request("routePlan", payload: payload)
      let gotData = try JSONSerialization.data(withJSONObject: got, options: [.sortedKeys])
      let wantData = try JSONSerialization.data(withJSONObject: want, options: [.sortedKeys])
      guard gotData == wantData else {
        throw Failure(message: "live FFI routePlan mismatch for \(name)")
      }
      guard platform == "macos" else { continue }
      macCases += 1

      let ok = (want["ok"] as? Bool) ?? false
      let args: [String: Any] = [
        "includedRoutes": payload["includedRoutes"] ?? [],
        "excludedRoutes": payload["excludedRoutes"] ?? [],
        "includeAllNetworks": (payload["includeAllNetworks"] as? Bool) ?? false,
        "hideVPNIcon": (payload["hideVpnIcon"] as? Bool) ?? false,
        "enforceRoutes": (payload["enforceRoutes"] as? Bool) ?? false,
      ]
      if !ok {
        let error = want["error"] as? String
        do {
          let settings = try AppTunnelSettings(arguments: args, base: .defaults)
          try settings.validateRoutePolicy()
          throw Failure(message: "macOS AppTunnelSettings accepted invalid case \(name)")
        } catch RunnerTunnelError.invalidRouteEnforcement where error == "invalidRouteEnforcement" {
        } catch RunnerTunnelError.invalidSettings where error != "invalidRouteEnforcement" {
        }
        continue
      }

      let settings = try AppTunnelSettings(arguments: args, base: .defaults)
      try settings.validateRoutePolicy()
      guard settings.includedRoutes == (want["canonicalIncluded"] as? [String]),
            settings.excludedRoutes == (want["canonicalExcluded"] as? [String]) else {
        throw Failure(message: "macOS canonical routes mismatch for \(name)")
      }
      let wantIPv6 = (want["routesIpv6"] as? Bool) ?? false
      if name == appleIncludeAllV4OnlyCase {
        guard wantIPv6 && !settings.routesIPv6 else {
          throw Failure(message: "expected TunnelPlan routesIPv6 semantics for \(name)")
        }
      } else {
        guard settings.routesIPv6 == wantIPv6 else {
          throw Failure(message: "macOS routesIPv6 mismatch for \(name): got \(settings.routesIPv6), want \(wantIPv6)")
        }
      }
    }
    guard macCases >= 8 else { throw Failure(message: "expected >= 8 macos cases, saw \(macCases)") }
    print("PASS routePlan v1 FFI (\(cases.count) cases) and macOS AppTunnelSettings parity (\(cidrChecks.count) strict CIDR checks, \(macCases) macOS cases)")
  }

  static func malformedDeleteRevisionCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-malformed-rev-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, selected, other) = try await twoSubscriptions(directory)
    // Add a distinct 2-node local subscription so deleting one node via deleteNode is permitted.
    let pairSubID = try await store.registerProfiles("#hide-url: yes\nsocks://127.0.0.1:1091#PairOne\nsocks://127.0.0.1:1092#PairTwo")
    _ = try await store.refresh(id: pairSubID)
    let pairNodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == pairSubID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    guard pairNodes.count == 2 else { throw Failure(message: "expected 2 nodes in pair subscription") }
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [] })
    defer { withExtendedLifetime(controller) {} }
    let badRevisions: [Any] = ["1", true, -1, 1.5, 1.0, ["rev": 1]]
    for bad in badRevisions {
      do {
        _ = try await messenger.call("deleteNode", arguments: ["nodeId": pairNodes[0], "expectedRevision": bad])
        throw Failure(message: "deleteNode accepted malformed expectedRevision \(bad)")
      } catch {
        guard messenger.lastError?.code == "policy_invalid" else {
          throw Failure(message: "deleteNode malformed expectedRevision \(bad) gave \(messenger.lastError?.code ?? "nil")")
        }
      }
      do {
        _ = try await messenger.call("deleteNodes", arguments: ["nodeIds": [pairNodes[0]], "expectedRevision": bad])
        throw Failure(message: "deleteNodes accepted malformed expectedRevision \(bad)")
      } catch {
        guard messenger.lastError?.code == "policy_invalid" else {
          throw Failure(message: "deleteNodes malformed expectedRevision \(bad) gave \(messenger.lastError?.code ?? "nil")")
        }
      }
      do {
        _ = try await messenger.call("deleteSubscription", arguments: ["id": other.subscription, "expectedRevision": bad])
        throw Failure(message: "deleteSubscription accepted malformed expectedRevision \(bad)")
      } catch {
        guard messenger.lastError?.code == "policy_invalid" else {
          throw Failure(message: "deleteSubscription malformed expectedRevision \(bad) gave \(messenger.lastError?.code ?? "nil")")
        }
      }
    }
    // Verify neither unimpacted node nor subscription was deleted by any malformed call,
    // and that omitting expectedRevision (or passing NSNull()) still succeeds cleanly.
    let beforeSubs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let beforePairCount = (beforeSubs.first(where: { $0["id"] as? String == pairSubID })?["nodes"] as? [[String: Any]] ?? []).count
    guard beforeSubs.count == 3, beforePairCount == 2 else {
      throw Failure(message: "malformed expectedRevision deleted an unimpacted server or subscription")
    }
    _ = try await messenger.call("deleteNode", arguments: ["nodeId": pairNodes[0], "expectedRevision": NSNull()])
    _ = try await messenger.call("deleteSubscription", arguments: ["id": other.subscription])
    let afterSubs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let afterPairCount = (afterSubs.first(where: { $0["id"] as? String == pairSubID })?["nodes"] as? [[String: Any]] ?? []).count
    guard afterSubs.count == 2, afterPairCount == 1,
          afterSubs.contains(where: { $0["id"] as? String == selected.subscription }) else {
      throw Failure(message: "valid delete after malformed revision checks failed")
    }
    print("PASS deleteNode, deleteNodes, and deleteSubscription reject non-null malformed expectedRevision with policy_invalid")
  }

  /// A connection keeps the names its revision had: a later revision neither renames it nor stands in for one that is gone.
  static func policyRevisionHistoryCheck() throws {
    func expect(_ holds: Bool, _ message: String) throws { if !holds { throw Failure(message: message) } }
    var history = PolicyRevisionHistory()
    let rev1 = PolicyRevisionMapping(
      policyRevision: 1,
      groupsBySlot: [0: PolicyRevisionMapping.GroupMapping(
        slot: 0, groupID: "g1", name: "Old Group", strategy: "select",
        membersBySlot: [0: PolicyRevisionMapping.MemberMapping(slot: 0, memberID: "m1", subscriptionID: "s1", nodeID: "n1", serverLabel: "Old Exit")]
      )],
      serversBySlot: [:],
      rulesBySlot: [0: PolicyRevisionMapping.RuleMapping(slot: 0, ruleID: "rule-old", label: "Old Rule")]
    )
    let rev1Overwrite = PolicyRevisionMapping(
      policyRevision: 1,
      groupsBySlot: [0: PolicyRevisionMapping.GroupMapping(
        slot: 0, groupID: "g1", name: "Mutated Group", strategy: "select",
        membersBySlot: [0: PolicyRevisionMapping.MemberMapping(slot: 0, memberID: "m1", subscriptionID: "s1", nodeID: "n1", serverLabel: "Mutated Exit")]
      )],
      serversBySlot: [:],
      rulesBySlot: [0: PolicyRevisionMapping.RuleMapping(slot: 0, ruleID: "rule-mutated", label: "Mutated Rule")]
    )
    let rev2 = PolicyRevisionMapping(
      policyRevision: 2,
      groupsBySlot: [0: PolicyRevisionMapping.GroupMapping(
        slot: 0, groupID: "g1", name: "New Group", strategy: "select",
        membersBySlot: [0: PolicyRevisionMapping.MemberMapping(slot: 0, memberID: "m1", subscriptionID: "s1", nodeID: "n1", serverLabel: "New Exit")]
      )],
      serversBySlot: [:],
      rulesBySlot: [0: PolicyRevisionMapping.RuleMapping(slot: 0, ruleID: "rule-new", label: "New Rule")]
    )
    history.record(rev1)
    history.record(rev1Overwrite) // Must NOT overwrite immutable revision 1.
    history.record(rev2)
    let enriched = history.enrichConnections([
      "epoch": 1, "seq": 2,
      "connections": [
        ["seq": 1, "policyRevision": 1, "policyGroupSlot": 0, "policyMemberSlot": 0, "policyRuleSlot": 0],
        ["seq": 2, "policyRevision": 999, "policyGroupSlot": 0, "policyMemberSlot": 0, "policyRuleSlot": 0],
      ],
    ])
    let entries = enriched["connections"] as? [[String: Any]] ?? []
    try expect(entries.count == 2
               && entries[0]["policyGroupName"] as? String == "Old Group"
               && entries[0]["policyMemberLabel"] as? String == "Old Exit"
               && entries[0]["policyRuleId"] as? String == "rule-old"
               && entries[0]["policyLabelUnavailable"] == nil,
               "historical revision 1 label was overwritten or lost: \(entries)")
    try expect(entries[1]["policyLabelUnavailable"] as? Bool == true
               && entries[1]["policyGroupName"] == nil,
               "unknown revision fell back to newer catalog instead of marking unavailable: \(entries)")
    for r in UInt64(3)...UInt64(70) {
      history.record(PolicyRevisionMapping(policyRevision: r, groupsBySlot: [:], serversBySlot: [:], rulesBySlot: [:]))
    }
    try expect(history.mapping(for: 1) == nil && history.mapping(for: 70) != nil,
               "revision history did not enforce 64 FIFO bound")
    print("PASS connections keep the names of the revision they were opened under")
  }

  /// Live macOS host policy control over BOTH `nativeTun2Proxy` and `xrayTun`:
  /// `policyCapabilities`, `policyGroups`, `readPolicyGroups`/`policyGroupStatus` (strict + malformed/unknown-version),
  /// `selectPolicyMember` (zero bridge/settings/provider replacement, repeated request, lost reply, persistence rollback),
  /// `checkPolicyGroup` (rejects url/target and a changed group), and `readConnections` immutable dispatch-time labels.
  static func policyDiagnosticsCheck() throws {
    let secret = "synthetic-private-secret"
    func group(_ reason: String) -> PolicyLiveSnapshot.Group {
      .init(slot: 0, groupId: secret, name: secret, generation: 1, strategy: "fallback", state: "blocked", active: nil,
            activeMemberId: secret, activeMemberLabel: secret, reason: reason, members: [])
    }
    var repair = PolicyRepairStatus()
    repair.usingPreviousConfig = true
    repair.blockedGroups = 2
    var live = LivePolicyState()
    live.accept(PolicyLiveSnapshot(policyVersion: 1, session: secret, revision: 1, policySequence: 1,
                                   groups: [group("no_available_members"), group(secret)]))
    let known = ConnectionSupportSnapshot.policy(live, connected: true, repair: repair)
    let groups = known["activeGroups"] as? [[String: Any]] ?? []
    guard groups.count == 2, groups[0]["state"] as? String == "blocked", known["liveUnknown"] as? Bool == false,
          groups[0]["reason"] as? String == "no_available_members", groups[1]["reason"] == nil else {
      throw Failure(message: "diagnostics do not say why a server group is blocked: \(known)")
    }
    guard known["usingPreviousConfig"] as? Bool == true,
          (known["repairCounts"] as? [String: Any])?["blockedGroups"] as? Int == 2 else {
      throw Failure(message: "diagnostics lost the repair state: \(known)")
    }
    live.fail(secret)
    let unknown = ConnectionSupportSnapshot.policy(live, connected: true, repair: repair)
    guard unknown["liveErrorCode"] as? String == "policy_invalid", unknown["liveUnknown"] as? Bool == true else {
      throw Failure(message: "an unknown error code was not replaced: \(unknown)")
    }
    for summary in [known, unknown] where String(decoding: try JSONSerialization.data(withJSONObject: summary), as: UTF8.self).contains(secret) {
      throw Failure(message: "the policy summary of diagnostics exposed a secret")
    }
    print("PASS diagnostics name why a server group is blocked, without its names")
  }

  static func livePolicyControlAndConnectionsCheck(defaults: UserDefaults) async throws {
    guard ApplePolicyCapabilities.releasePolicyGroupImportVersion == 0,
          ApplePolicyCapabilities.releasePolicyGroupsEnabled == false else {
      throw Failure(message: "release capability gates must remain 0 / false")
    }
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-pr31-live-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer { defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1") }

    let (store, _) = try keychainStore(directory, group: "TEST.com.elarni.pr31-live", policyGroupsEnabled: true)
    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#ExitA"
    let vlessB = "vless://11111111-1111-4000-8000-000000000002@198.51.100.12:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#ExitB"
    let vlessC = "vless://11111111-1111-4000-8000-000000000003@198.51.100.13:443?encryption=none&security=tls&sni=c.example.invalid&type=tcp#ExitC"
    let subID = try await store.registerProfiles("\(vlessA)\n\(vlessB)\n\(vlessC)")
    _ = try await store.refresh(id: subID)
    let subNodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
    let nodeA = subNodes[0]["id"] as! String
    let nodeB = subNodes[1]["id"] as! String
    let nodeC = subNodes[2]["id"] as! String
    try store.commitSelection(nodeID: nodeA)

    let g1 = PolicyGroup(
      id: "grp-g1", name: "G1 Manual", strategy: .select,
      members: [
        PolicyGroupMember(id: "m-a", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeA)),
        PolicyGroupMember(id: "m-b", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeB)),
      ],
      selectedMemberId: "m-a"
    )
    let g2 = PolicyGroup(
      id: "grp-g2", name: "G2 Auto", strategy: .fallback,
      members: [PolicyGroupMember(id: "m-c", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeC))]
    )
    _ = try store.savePolicyGroup(g1, expectedRevision: store.coordinatedRevision)
    _ = try store.savePolicyGroup(g2, expectedRevision: store.coordinatedRevision)
    let profID = try store.routing.create(#"{"Name":"LiveV2","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        // Finding 6 pinning: Direct rule BEFORE G1 and fixed server rule BEFORE G2 must NOT consume
        // PolicyRuleManifest rule slots (compiler.rs assigns slots 0, 1, ... exclusively to group rules).
        .custom(id: "rule-direct-first", domains: ["domain:direct-first.example.invalid"], ips: [], target: .direct),
        .custom(id: "rule-g1", domains: ["domain:g1.example.invalid"], ips: [], target: .group("grp-g1")),
        .custom(id: "rule-server-mid", domains: ["domain:server-mid.example.invalid"], ips: [],
                target: .server(PolicyServerRef(subscriptionId: subID, nodeId: nodeC))),
        .custom(id: "rule-g2", domains: ["domain:g2.example.invalid"], ips: [], target: .group("grp-g2")),
        .custom(id: "rule-direct", domains: ["domain:direct.example.invalid"], ips: [], target: .direct),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )

    for xrayTun in [false, true] {
      let installedRev = store.coordinatedRevision
      defaults.set(try JSONSerialization.data(withJSONObject: [
        "xrayTunEnabled": xrayTun, "includeAllNetworks": false,
      ]), forKey: "ElarniTunnelSettingsV1")
      try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
      let manager = SwitchManager(plan: Data("{}".utf8))
      let session = manager.fixtureSession
      session.startable = true
      let messenger = ControlMessenger()
      let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
        makeSubscriptions: { store }, loadPreferences: { [manager] })
      defer { withExtendedLifetime(controller) {} }

      let plan = try controller.makePlan(secretRef: try store.outboundRef(nodeID: nodeA))
      (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": plan]
      controller.runningPolicyPlanData = plan
      session.runningPlan = plan

      let sessionToken = xrayTun ? "sess-xraytun" : "sess-packet"
      let core = RunningGroupsFake(session: sessionToken, revision: installedRev, groups: [
        .init(), .init(strategy: "fallback", members: 1),
      ])
      core.connections = [
        ["seq": 1, "policyRevision": installedRev, "policyGroupSlot": 0, "policyMemberSlot": 1, "policyRuleSlot": 0],
        ["seq": 2, "policyRevision": installedRev, "policyGroupSlot": 1, "policyMemberSlot": 0, "policyRuleSlot": 1],
        ["seq": 3, "policyRevision": 99999, "policyGroupSlot": 0, "policyMemberSlot": 0, "policyRuleSlot": 0],
      ]
      session.livePolicyHandler = { core.reply($0) }
      func saved() -> String? {
        store.routing.policyGroupsSnapshot().first(where: { $0.id == "grp-g1" })?.selectedMemberId
      }
      func select(_ member: String, generation: UInt64, request: String) async throws -> [String: Any] {
        try await messenger.call("selectPolicyMember", arguments: [
          "id": "grp-g1", "memberId": member, "session": sessionToken,
          "expectedRevision": installedRev, "expectedGroupGeneration": generation, "requestId": request,
        ])
      }
      func refused(_ code: String, _ what: String, _ call: () async throws -> [String: Any]) async throws {
        do { _ = try await call() } catch {
          guard messenger.lastError?.code == code else {
            throw Failure(message: "\(what) gave \(messenger.lastError?.code ?? "nil"), not \(code)")
          }
          return
        }
        throw Failure(message: "\(what) was accepted")
      }

      // 1. policyGroups returns both "groups" and "policyGroups"; policyCapabilities keeps clashGroupImport == 0.
      let pg = try await messenger.call("policyGroups")
      guard (pg["groups"] as? [[String: Any]])?.count == 2,
            (pg["policyGroups"] as? [[String: Any]])?.count == 2 else {
        throw Failure(message: "policyGroups missing groups/policyGroups keys")
      }
      let caps = try await messenger.call("policyCapabilities")
      guard caps["manifest"] as? Int == 1, caps["clashGroupImport"] as? Int == 0 else {
        throw Failure(message: "unexpected policyCapabilities: \(caps)")
      }

      // 2. A status names the installed groups; one that does not fit them, or of another version, is shown as unknown.
      let live = try await messenger.call("readPolicyGroups")
      let liveGroups = live["groups"] as? [[String: Any]] ?? []
      guard live["unknown"] as? Bool == false, live["session"] as? String == sessionToken,
            liveGroups.count == 2, liveGroups[0]["groupId"] as? String == "grp-g1",
            liveGroups[0]["activeMemberId"] as? String == "m-a" else {
        throw Failure(message: "readPolicyGroups translation mismatch: \(live)")
      }
      for (method, error, change) in [
        ("policyGroupStatus", "policy_invalid", { (reply: inout [String: Any]) in
          var snapshot = core.snapshot
          snapshot["groups"] = Array((snapshot["groups"] as! [[String: Any]]).prefix(1))
          reply["snapshot"] = snapshot
        }),
        ("readPolicyGroups", "policy_runtime_unsupported", { (reply: inout [String: Any]) in reply["schemaVersion"] = 2 }),
      ] {
        session.livePolicyHandler = { request in
          var reply = core.reply(request)!
          change(&reply)
          return reply
        }
        let unknown = try await messenger.call(method)
        guard unknown["unknown"] as? Bool == true, unknown["error"] as? String == error else {
          throw Failure(message: "a status that does not fit was not shown as unknown (\(error)): \(unknown)")
        }
      }
      session.livePolicyHandler = { core.reply($0) }

      // 3. Live selectPolicyMember (A -> B): no switch, start or stop; the same request again confirms it, and its ID
      // names no other choice.
      let first = core.groups[0].generation
      let selected = try await select("m-b", generation: first, request: "req-live-1")
      let shown = (selected["live"] as? [String: Any])?["groups"] as? [[String: Any]]
      guard (selected["group"] as? [String: Any])?["selectedMemberId"] as? String == "m-b", saved() == "m-b",
            shown?.first?["activeMemberId"] as? String == "m-b", core.groups[0].active == 1,
            session.switches == 0, session.starts == 0, session.stops == 0 else {
        throw Failure(message: "live selectPolicyMember failed or restarted provider (xrayTun=\(xrayTun)): \(selected)")
      }
      _ = try await select("m-b", generation: first, request: "req-live-1")
      guard core.count["select"] == 1, core.groups[0].generation == first + 1, saved() == "m-b" else {
        throw Failure(message: "a repeated request switched the group again")
      }
      try await refused("policy_invalid", "a requestId of another choice") {
        try await select("m-a", generation: first, request: "req-live-1")
      }

      // 4. A lost answer (B -> A): the request is sent again and confirmed. Lost twice, the status tells whether the core
      // made the choice. Without a status too, nothing is known or saved.
      core.lostSelections = 1
      _ = try await select("m-a", generation: core.groups[0].generation, request: "req-lost-1")
      guard saved() == "m-a", core.groups[0].active == 0, core.count["select"] == 2 else {
        throw Failure(message: "a selection with a lost answer failed")
      }
      core.lostSelections = 2
      _ = try await select("m-b", generation: core.groups[0].generation, request: "req-lost-2")
      guard saved() == "m-b", core.groups[0].active == 1, core.count["select"] == 3 else {
        throw Failure(message: "a selection known only from the status was not saved")
      }
      func losing(_ operation: String) -> ([String: Any]) -> [String: Any]? {
        { $0["operation"] as? String == operation ? nil : core.reply($0) }
      }
      core.lostSelections = 2
      session.livePolicyHandler = losing("readPolicyGroups")
      try await refused("policy_session_changed", "a selection without an answer") {
        try await select("m-a", generation: core.groups[0].generation, request: "req-lost-3")
      }
      guard saved() == "m-b", controller.livePolicy.error == "policy_session_changed" else {
        throw Failure(message: "a selection without an answer was saved or its groups stayed known")
      }
      session.livePolicyHandler = { core.reply($0) }
      _ = try await select("m-a", generation: core.groups[0].generation, request: "req-lost-4")
      session.livePolicyHandler = losing("selectPolicyMember")
      try await refused("policy_session_changed", "a selection that never arrived") {
        try await select("m-b", generation: core.groups[0].generation, request: "req-lost-5")
      }
      guard saved() == "m-a", core.groups[0].active == 0, controller.livePolicy.snapshot?.groups[0].active == 0 else {
        throw Failure(message: "a selection that never arrived was saved or left the groups unknown")
      }
      session.livePolicyHandler = { core.reply($0) }

      // 5. A choice that cannot be saved goes back to the server before it, and its request is not confirmed later.
      controller.liveSelectPersistenceFailure = { throw SubscriptionError.invalidState }
      let failed = core.groups[0].generation
      try await refused("operation_failed", "a selection that cannot be saved") {
        try await select("m-b", generation: failed, request: "req-rollback-1")
      }
      controller.liveSelectPersistenceFailure = nil
      guard core.groups[0].active == 0, core.groups[0].generation == failed + 2, saved() == "m-a" else {
        throw Failure(message: "a selection that was not saved stayed in the tunnel: \(core.groups[0])")
      }
      for known in [true, false] {
        if !known { controller.livePolicy.clear() }
        try await refused("policy_revision_conflict", "a request taken back (status known: \(known))") {
          try await select("m-b", generation: failed, request: "req-rollback-1")
        }
        guard core.groups[0].active == 0, saved() == "m-a" else {
          throw Failure(message: "a request taken back changed the choice")
        }
      }

      // 6. checkPolicyGroup takes no address to check, and the core refuses a check of a group that changed.
      func check(_ more: [String: Any] = [:]) async throws -> [String: Any] {
        try await messenger.call("checkPolicyGroup", arguments: [
          "id": "grp-g2", "session": sessionToken, "expectedRevision": installedRev, "expectedGroupGeneration": 1,
        ].merging(more) { $1 })
      }
      let messages = core.count["message"]
      for forbidden in ["url", "target"] {
        try await refused("policy_invalid", "checkPolicyGroup with \(forbidden)") {
          try await check([forbidden: "https://evil.invalid/"])
        }
      }
      try await refused("policy_reference_missing", "a check of a group that is not installed") { try await check(["id": "grp-none"]) }
      guard core.count["message"] == messages else { throw Failure(message: "a check with an address reached the core") }
      core.groups[1].generation = 2
      try await refused("policy_revision_conflict", "a check of a group that changed") { try await check() }
      guard core.count["check"] == nil else { throw Failure(message: "a refused check checked servers") }
      let checked = try await check(["expectedGroupGeneration": 2])
      guard core.count["check"] == 1, checked["session"] as? String == sessionToken else {
        throw Failure(message: "valid checkPolicyGroup failed: \(checked)")
      }

      // 7. readConnections preserves immutable dispatch-time revision labels even after a newer catalog rename.
      if !xrayTun {
        var renamed = g1; renamed.name = "G1 Renamed Later"
        _ = try store.savePolicyGroup(renamed, expectedRevision: store.coordinatedRevision)
        let conns = try await messenger.call("readConnections", arguments: ["epoch": 0, "after": 0])
        let entries = conns["connections"] as? [[String: Any]] ?? []
        guard entries.count == 3,
              entries[0]["policyGroupLabel"] as? String == "G1 Manual",
              entries[0]["policyGroupName"] as? String == "G1 Manual",
              entries[0]["policyMemberLabel"] as? String == "ExitB",
              entries[0]["policyRuleId"] as? String == "rule-g1",
              entries[1]["policyGroupLabel"] as? String == "G2 Auto",
              entries[1]["policyGroupName"] as? String == "G2 Auto",
              entries[1]["policyRuleId"] as? String == "rule-g2",
              entries[2]["policyLabelUnavailable"] as? Bool == true,
              entries[2]["policyGroupLabel"] == nil,
              entries[2]["policyGroupName"] == nil else {
          throw Failure(message: "readConnections did not preserve immutable dispatch-time manifest group rule slots: \(entries)")
        }
        // Restore original name for xrayTun iteration.
        var restored = g1; restored.name = "G1 Manual"
        _ = try store.savePolicyGroup(restored, expectedRevision: store.coordinatedRevision)
      }
    }
    print("PASS macOS live policy control (nativeTun2Proxy & xrayTun), repeated and lost selections, guarded checkPolicyGroup, and immutable readConnections labels")
  }

  /// Independent Recovery adoption (`followCore`, lost reply, Standard & Strict kill switch, On Demand)
  /// alongside live policy selection + Rust v2 `directSources` warnings on both `nativeTun2Proxy` and `xrayTun`.
  static func livePolicyRecoveryAdoptionAndDirectSourcesCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-pr31-adopt-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer { defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1") }

    let (store, _) = try keychainStore(directory, group: "TEST.com.elarni.pr31-adopt", policyGroupsEnabled: true)
    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.21:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#PrimaryA"
    let vlessB = "vless://11111111-1111-4000-8000-000000000002@198.51.100.22:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#BackupB"
    let subID = try await store.registerProfiles("\(vlessA)\n\(vlessB)")
    _ = try await store.refresh(id: subID)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    let nodeA = nodes[0], nodeB = nodes[1]
    try store.commitSelection(nodeID: nodeA)

    let group = PolicyGroup(
      id: "grp-sel", name: "Select Group", strategy: .select,
      members: [
        PolicyGroupMember(id: "ma", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeA)),
        PolicyGroupMember(id: "mb", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeB)),
      ],
      selectedMemberId: "ma"
    )
    _ = try store.savePolicyGroup(group, expectedRevision: store.coordinatedRevision)
    let profID = try store.routing.create(#"{"Name":"DirectAndGroup","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-sel", domains: ["domain:sel.example.invalid"], ips: [], target: .group("grp-sel")),
        .custom(id: "r-dir", domains: ["domain:direct-warn.example.invalid"], ips: [], target: .direct),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )

    // 1. Direct warnings v2 across both nativeTun2Proxy and xrayTun, Standard vs Strict kill switch.
    for (xrayTun, strict) in [(false, false), (false, true), (true, false), (true, true)] {
      defaults.set(try JSONSerialization.data(withJSONObject: [
        "xrayTunEnabled": xrayTun,
        "includeAllNetworks": strict,
        "onDemandEnabled": true,
      ]), forKey: "ElarniTunnelSettingsV1")
      let messenger = ControlMessenger()
      let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
        makeSubscriptions: { store }, loadPreferences: { [] })
      defer { withExtendedLifetime(controller) {} }
      _ = try controller.subscriptionStore()
      let req = try controller.directSourcesRequest(store: store)
      guard req?["policyVersion"] as? Int == 1,
            req?["strictKillSwitch"] as? Bool == strict,
            req?["systemDnsUnavailable"] as? Bool == strict,
            req?["routesV2"] is [String: Any],
            (req?["runtime"] as? [String: Any])?["policyRouting"] is [String: Any] else {
        throw Failure(message: "directSourcesRequest missing v2 policy/kill-switch context (xrayTun=\(xrayTun), strict=\(strict))")
      }
      guard let answer = try await messenger.callAny("directSources") as? [String: Any],
            answer["policyVersion"] as? Int == 1,
            let sources = answer["sources"] as? [[String: Any]],
            sources.contains(where: { $0["id"] as? String == "rules" }) else {
        throw Failure(message: "Rust v2 directSources did not report Direct rule warning (xrayTun=\(xrayTun), strict=\(strict))")
      }
      // Missing policyVersion marker in a v2 reply must fail closed (nil).
      controller.directSourcesAnswer = nil
      controller.directSourcesDomain = { _ in ["schemaVersion": 1, "sources": [["id": "rules", "certainty": "certain"]]] }
      guard try await messenger.callAny("directSources") == nil else {
        throw Failure(message: "directSources accepted v2 answer without policyVersion marker")
      }
    }

    // 2. Independent Recovery adoption (`followCore`) under Standard and Strict with On Demand and lost adopt reply.
    for strict in [false, true] {
      defaults.set(try JSONSerialization.data(withJSONObject: [
        "xrayTunEnabled": false, "includeAllNetworks": strict, "protectOnFailure": !strict, "onDemandEnabled": false,
      ]), forKey: "ElarniTunnelSettingsV1")
      try store.commitSelection(nodeID: nodeA)
      try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
      let manager = SwitchManager(plan: Data("{}".utf8))
      manager.isOnDemandEnabled = true
      manager.onDemandRules = [NEOnDemandRuleConnect()]
      let session = manager.fixtureSession
      session.startable = true
      let messenger = ControlMessenger()
      let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
        makeSubscriptions: { store }, loadPreferences: { [manager] })
      defer { withExtendedLifetime(controller) {} }
      controller.automationConfiguration.enabled = true
      controller.automationConfiguration.policy = .orderedFallback
      controller.automationConfiguration.nodeIDs = [nodeA, nodeB]
      session.providerState = "connected"
      let planA = try controller.makePlan(secretRef: try store.outboundRef(nodeID: nodeA))
      (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": planA]
      controller.runningPolicyPlanData = planA
      session.runningPlan = planA
      let refB = try store.outboundRef(nodeID: nodeB)

      // providerMatchesPlan accepts same topology with live-selected member difference.
      let updatedSelect = try store.selectPolicyMember(groupID: "grp-sel", memberID: "mb", expectedRevision: nil)
      let planAMovedSelect = try controller.makePlan(secretRef: try store.outboundRef(nodeID: nodeA))
      guard updatedSelect.group.selectedMemberId == "mb",
            controller.providerMatchesPlan(Data(SHA256.hash(data: planA)).base64EncodedString(), plan: planAMovedSelect) else {
        throw Failure(message: "providerMatchesPlan failed to match topology across live select change")
      }
      _ = try store.selectPolicyMember(groupID: "grp-sel", memberID: "ma", expectedRevision: nil)

      // Lost-reply Recovery adoption: provider adopts backup B and drops reply; host reconciles via digest without restart.
      session.adoptCode = "lost"
      session.failover = ["active": refB, "switches": 1, "exhausted": false,
                          "members": [["server": try store.outboundRef(nodeID: nodeA), "state": "failed"],
                                      ["server": refB, "state": "active"]]]
      _ = try await messenger.call("runtimeMetrics")
      let followed = try await controller.followCore()
      guard followed, store.selectedNodeID() == nodeB, session.adopts == 1,
            session.switches == 0, session.starts == 0, session.stops == 0,
            manager.isOnDemandEnabled, connectRuleOnly(manager) else {
        throw Failure(message: "independent Recovery lost-reply adoption failed (strict=\(strict), followed=\(followed), " +
          "matched=\(store.selectedNodeID() == nodeB), adopts=\(session.adopts), switches=\(session.switches), " +
          "starts=\(session.starts), stops=\(session.stops), onDemand=\(manager.isOnDemandEnabled), connectOnly=\(connectRuleOnly(manager)))")
      }
    }
    print("PASS independent Recovery adoption (Standard/Strict, On Demand, lost reply) and Rust v2 directSources warnings (nativeTun2Proxy & xrayTun)")
  }

  /// Provider reserve-group standbys MUST be included in `directSourcesRequest` (via `AutomationConfiguration.core(..., group:)`)
  /// even while user Recovery is off (`automationConfiguration.enabled == false`).
  static func providerReserveDirectSourcesCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-reserve-direct-sources-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    let savedAuto = defaults.data(forKey: TunnelMethodChannel.automationKey)
    defer {
      defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1")
      defaults.set(savedAuto, forKey: TunnelMethodChannel.automationKey)
    }
    defaults.removeObject(forKey: TunnelMethodChannel.automationKey)
    defaults.set(try JSONSerialization.data(withJSONObject: [
      "xrayTunEnabled": false,
      "includeAllNetworks": false,
    ]), forKey: "ElarniTunnelSettingsV1")

    let (store, _) = try keychainStore(directory, group: "TEST.com.elarni.reserve-direct-sources", policyGroupsEnabled: true)
    let invoke = store.invokeCore
    store.invokeCore = { requests in
      try await invoke(requests.map { request in
        let prefix = "#elarni-reserve: "
        guard request.method == "importClientProfiles", let body = request.payload["text"] as? String,
              let line = body.split(separator: "\n").first(where: { $0.hasPrefix(prefix) }) else { return request }
        var payload = request.payload
        var headers = payload["headers"] as? [String: String] ?? [:]
        headers["elarni-reserve"] = String(line.dropFirst(prefix.count))
        payload["headers"] = headers
        payload["sourceURL"] = "https://127.0.0.1/feed"
        return SubscriptionFeedFetcher.CoreRequest(method: request.method, payload: payload)
      })
    }
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate); try store.finishPublication(candidate)
    }
    let policyHeader = try JSONSerialization.data(
      withJSONObject: ["v": 1, "primary": ["Auto", "NL"], "reserve": ["Mobile"]],
      options: [.sortedKeys]
    ).base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
    let body = """
      #elarni-reserve: \(policyHeader)
      vless://11111111-1111-4000-8000-000000000011@198.51.100.31:443?encryption=none&security=tls&sni=auto.example.invalid&type=tcp#Auto
      vless://11111111-1111-4000-8000-000000000012@198.51.100.32:443?encryption=none&security=tls&sni=nl.example.invalid&type=tcp#NL
      vless://11111111-1111-4000-8000-000000000013@198.51.100.33:443?encryption=none&security=tls&sni=mobile.example.invalid&type=tcp#Mobile
      """
    let server = try LoopbackFeed(body: body)
    defer { server.close() }
    let subID = try store.register(urlText: "http://127.0.0.1:\(server.port)/feed")
    var result = try await store.refresh(id: subID, interactive: true)
    for _ in 0..<8 {
      guard let challenge = result.warning?.challenge else { break }
      result = try await store.refresh(id: subID, interactive: true, challenge: challenge)
    }
    guard result.warning == nil else {
      throw Failure(message: "reserve feed refresh not approved: \(String(describing: result.warning))")
    }
    let nodes = (store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).flatMap { $0["nodes"] as? [[String: Any]] ?? [] }
    guard let autoID = nodes.first(where: { $0["name"] as? String == "Auto" })?["id"] as? String,
          let mobileID = nodes.first(where: { $0["name"] as? String == "Mobile" })?["id"] as? String else {
      throw Failure(message: "missing Auto/Mobile nodes from reserve feed")
    }
    try store.commitSelection(nodeID: autoID)
    guard store.providerGroup(nodeID: autoID)?.reserve == [mobileID] else {
      throw Failure(message: "provider reserve group not loaded: \(String(describing: store.providerGroup(nodeID: autoID)))")
    }
    let profID = try store.routing.create(#"{"Name":"ReservePolicy","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-dir", domains: ["domain:direct.example.invalid"], ips: [], target: .direct),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )

    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [] })
    defer { withExtendedLifetime(controller) {} }
    guard !controller.automationConfiguration.enabled else {
      throw Failure(message: "expected user recovery to be off")
    }
    let req = try controller.directSourcesRequest(store: store)
    let runtime = req?["runtime"] as? [String: Any]
    let candidates = runtime?["failoverCandidates"] as? [[String: Any]] ?? []
    guard candidates.count == 2 else {
      throw Failure(message: "directSourcesRequest omitted provider reserve-group standbys while user recovery is off: count=\(candidates.count)")
    }
    // Verify both NL (198.51.100.32) and Mobile (198.51.100.33) standbys are present in failoverCandidates.
    let candidateText = String(decoding: try JSONSerialization.data(withJSONObject: candidates, options: [.sortedKeys]), as: UTF8.self)
    guard candidateText.contains("198.51.100.32") && candidateText.contains("198.51.100.33") else {
      throw Failure(message: "directSourcesRequest failoverCandidates missing expected reserve-group standby addresses: \(candidateText)")
    }
    print("PASS directSourcesRequest includes provider reserve-group standbys when user recovery is off")
  }

  /// Protected repair publication: when a connected refresh introduces pending policy repairs (target removed/changed),
  /// the running tunnel stays safely on its previous configuration with previous secrets retained, commits pending repairs,
  /// and surfaces divergence + repair counts in `state`, `policyRepairState`, and `subscriptionsChanged` notice.
  static func protectedPolicyRepairPublicationCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-pr31-repair-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer { defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1") }
    defaults.set(try JSONSerialization.data(withJSONObject: [
      "xrayTunEnabled": false, "includeAllNetworks": true, "onDemandEnabled": true,
    ]), forKey: "ElarniTunnelSettingsV1")

    let (store, keychain) = try keychainStore(directory, group: "TEST.com.elarni.pr31-repair", policyGroupsEnabled: true)
    let vlessPrimary = "vless://11111111-1111-4000-8000-000000000001@198.51.100.31:443?encryption=none&security=tls&sni=p.example.invalid&type=tcp#Primary"
    let vlessTarget = "vless://11111111-1111-4000-8000-000000000002@198.51.100.32:443?encryption=none&security=tls&sni=t.example.invalid&type=tcp#PolicyTarget"
    let subID = try await store.registerProfiles("\(vlessPrimary)\n\(vlessTarget)")
    _ = try await store.refresh(id: subID)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
    let primaryID = nodes[0]["id"] as! String
    let targetID = nodes[1]["id"] as! String
    let targetRef = try store.outboundRef(nodeID: targetID)
    try store.commitSelection(nodeID: primaryID)

    let profID = try store.routing.create(#"{"Name":"RepairV2","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-target", domains: ["domain:repair.example.invalid"], ips: [],
                target: .server(PolicyServerRef(subscriptionId: subID, nodeId: targetID))),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )

    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.isOnDemandEnabled = true
    manager.onDemandRules = [NEOnDemandRuleConnect()]
    let session = manager.fixtureSession
    session.startable = true
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    controller.validateRefresh = { _ in }
    _ = try await messenger.call("state")

    let initialPlan = try controller.makePlan(secretRef: try store.outboundRef(nodeID: primaryID))
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": initialPlan]
    controller.runningPolicyPlanData = initialPlan
    session.runningPlan = initialPlan

    // Refresh drops the policy target server while connected under Strict kill switch!
    keychain.values["subscription.\(subID).source"] = Data(vlessPrimary.utf8)
    let subscriptionsChangedBeforeRefresh = messenger.subscriptionsChangedCount
    let refreshReply = try await messenger.call("refreshSubscription", arguments: ["id": subID])

    let repairState = try await messenger.call("policyRepairState")
    let stateReply = try await messenger.call("state")
    guard session.switches == 0, session.starts == 0, session.stops == 0,
          keychain.values[targetRef] != nil,
          messenger.subscriptionsChangedCount > subscriptionsChangedBeforeRefresh,
          repairState["usingPreviousConfig"] as? Bool == true,
          repairState["runningSnapshotDiverged"] as? Bool == true,
          repairState["divergenceReason"] as? String == "policy_repair_required",
          (repairState["unavailableRules"] as? Int ?? 0) >= 1,
          stateReply["usingPreviousConfig"] as? Bool == true,
          stateReply["runningSnapshotDiverged"] as? Bool == true,
          (stateReply["policyRepairCount"] as? Int ?? 0) >= 1,
          (refreshReply["notice"] as? String)?.isEmpty == false else {
      throw Failure(message: "protected repair publication did not preserve live config or publish divergence: " +
        "switches=\(session.switches), stops=\(session.stops), secretKept=\(keychain.values[targetRef] != nil), " +
        "repair=\(repairState), state=\(stateReply), notice=\(String(describing: refreshReply["notice"]))")
    }
    // Finding 4 pinning: a SECOND consecutive connected refresh with the same unresolved target
    // (equal repair counts) MUST keep the running tunnel protected instead of replacing the preserved config!
    let vlessPrimaryUpdated = vlessPrimary.replacingOccurrences(of: "#Primary", with: "#PrimaryV2")
    keychain.values["subscription.\(subID).source"] = Data(vlessPrimaryUpdated.utf8)
    let refreshReply2 = try await messenger.call("refreshSubscription", arguments: ["id": subID])
    let repairState2 = try await messenger.call("policyRepairState")
    let savedPlanAfterSecondRefresh = (manager.protocolConfiguration as! NETunnelProviderProtocol)
      .providerConfiguration?["planPayload"] as? Data
    try await controller.reconcileCorePlan()
    guard session.switches == 0, session.starts == 0, session.stops == 0,
          savedPlanAfterSecondRefresh == initialPlan,
          keychain.values[targetRef] != nil,
          repairState2["usingPreviousConfig"] as? Bool == true,
          repairState2["runningSnapshotDiverged"] as? Bool == true,
          (repairState2["unavailableRules"] as? Int ?? 0) >= 1,
          (refreshReply2["notice"] as? String)?.isEmpty == false else {
      throw Failure(message: "second consecutive refresh replaced protected running config: " +
        "switches=\(session.switches), stops=\(session.stops), planKept=\(savedPlanAfterSecondRefresh == initialPlan), " +
        "secretKept=\(keychain.values[targetRef] != nil), repair2=\(repairState2)")
    }
    // Diagnostics count what waits for repair now, also when no screen asked since the last edit.
    func unavailableInDiagnostics() async throws -> Int? {
      let policy = try await messenger.call("exportEvidence", arguments: ["headless": true])["policy"] as? [String: Any]
      return (policy?["repairCounts"] as? [String: Any])?["unavailableRules"] as? Int
    }
    let waiting = try await unavailableInDiagnostics()
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [.builtin(action: "block"), .builtin(action: "proxy"), .builtin(action: "direct")]),
      expectedRevision: store.coordinatedRevision
    )
    let repaired = try await unavailableInDiagnostics()
    guard waiting == 1, repaired == 0 else {
      throw Failure(message: "diagnostics count \(String(describing: waiting)) rules to repair, then \(String(describing: repaired))")
    }
    print("PASS protected policy repair publication keeps live tunnel and secrets intact across consecutive refreshes")
  }

  /// Finding 5 pinning: lost Xray TUN atomic switch replies MUST NOT be treated as harmless refusals
  /// (`protectedRestartForbidden` with `planMutated == false`). Reconcile against provider state when
  /// reachable; fail closed as ambiguous mutation (`nodeSwitchRestoreFailed` + `onMutated`) when unconfirmed.
  static func lostXrayTunSwitchReplyCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-pr31-lost-xraytun-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let savedSettings = defaults.data(forKey: "ElarniTunnelSettingsV1")
    defer { defaults.set(savedSettings, forKey: "ElarniTunnelSettingsV1") }
    defaults.set(try JSONSerialization.data(withJSONObject: [
      "xrayTunEnabled": true, "includeAllNetworks": true, "onDemandEnabled": true,
    ]), forKey: "ElarniTunnelSettingsV1")

    let (store, _) = try keychainStore(directory, group: "TEST.com.elarni.pr31-lost-xraytun", policyGroupsEnabled: true)
    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.61:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#XrayA"
    let vlessB = "vless://11111111-1111-4000-8000-000000000002@198.51.100.62:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#XrayB"
    let subID = try await store.registerProfiles("\(vlessA)\n\(vlessB)")
    _ = try await store.refresh(id: subID)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    let nodeA = nodes[0], nodeB = nodes[1]
    try store.commitSelection(nodeID: nodeA)

    let grp = PolicyGroup(
      id: "grp-xt", name: "XT Group", strategy: .select,
      members: [PolicyGroupMember(id: "ma", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeA))],
      selectedMemberId: "ma"
    )
    _ = try store.savePolicyGroup(grp, expectedRevision: store.coordinatedRevision)
    let profID = try store.routing.create(#"{"Name":"XrayTunV2","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-xt", domains: ["domain:xt.example.invalid"], ips: [], target: .group("grp-xt")),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )

    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.isOnDemandEnabled = true
    manager.onDemandRules = [NEOnDemandRuleConnect()]
    let session = manager.fixtureSession
    session.startable = true
    session.providerState = "connected"
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }
    controller.validateRefresh = { _ in }

    let planA = try controller.makePlan(secretRef: try store.outboundRef(nodeID: nodeA))
    let planB = try controller.makePlan(secretRef: try store.outboundRef(nodeID: nodeB))
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": planA]
    controller.runningPolicyPlanData = planA
    session.runningPlan = planA

    // Case A: Lost Xray TUN switch reply where provider ALREADY committed candidate -> reconciled cleanly via digest!
    session.switchCode = "lost"
    var mutatedA = false
    var restoredA = false
    try await controller.applyRefreshPlan(
      planB, previous: planA, selected: manager, health: nil, automatic: true,
      onMutated: { mutatedA = true }, onRestored: { restoredA = true }
    )
    guard mutatedA, !restoredA, session.switches == 1, session.stops == 0, session.starts == 0,
          controller.runningPolicyPlanData == planB else {
      throw Failure(message: "Case A lost committed Xray TUN switch reply failed to reconcile: " +
        "mutated=\(mutatedA), restored=\(restoredA), switches=\(session.switches), stops=\(session.stops)")
    }

    // Reset to planA for Case B.
    (manager.protocolConfiguration as! NETunnelProviderProtocol).providerConfiguration = ["planPayload": planA]
    controller.runningPolicyPlanData = planA
    session.runningPlan = planA
    session.switches = 0

    // Case B: Lost Xray TUN switch reply where provider state is ALSO unreachable (ambiguous) ->
    // MUST mark mutated, MUST NOT report restored, MUST throw nodeSwitchRestoreFailed (NOT protectedRestartForbidden),
    // and MUST NOT disconnect the Strict kill-switch tunnel.
    session.switchCode = "lost"
    session.dropState = true
    var mutatedB = false
    var restoredB = false
    do {
      try await controller.applyRefreshPlan(
        planB, previous: planA, selected: manager, health: nil, automatic: true,
        onMutated: { mutatedB = true }, onRestored: { restoredB = true }
      )
      throw Failure(message: "Case B ambiguous lost Xray TUN switch reply unexpectedly succeeded")
    } catch RunnerTunnelError.nodeSwitchRestoreFailed {
      guard mutatedB, !restoredB, session.stops == 0, session.starts == 0 else {
        throw Failure(message: "Case B violated ambiguous-mutation invariants: mutated=\(mutatedB), restored=\(restoredB), stops=\(session.stops)")
      }
    } catch {
      throw Failure(message: "Case B threw \(error) instead of nodeSwitchRestoreFailed (must not be treated as refusal)")
    }

    // Case C: Explicit provider refusal ("rejected") with healthy state still throws protectedRestartForbidden
    // with mutated == false and restored == true (old plan genuinely untouched).
    session.dropState = false
    session.runningPlan = planA
    session.switchCode = "rejected"
    var mutatedC = false
    var restoredC = false
    do {
      try await controller.applyRefreshPlan(
        planB, previous: planA, selected: manager, health: nil, automatic: true,
        onMutated: { mutatedC = true }, onRestored: { restoredC = true }
      )
      throw Failure(message: "Case C explicit refusal unexpectedly succeeded")
    } catch RunnerTunnelError.protectedRestartForbidden {
      guard !mutatedC, restoredC, session.stops == 0, session.starts == 0 else {
        throw Failure(message: "Case C explicit refusal invariants violated: mutated=\(mutatedC), restored=\(restoredC)")
      }
    } catch {
      throw Failure(message: "Case C threw \(error) instead of protectedRestartForbidden")
    }
    print("PASS lost Xray TUN switch replies reconcile committed switches and fail closed on ambiguous mutation")
  }

  /// What the routing editor and the deletion dialogs send: a profile saved with its rules in one call, and what the
  /// rules naming a removed group, server or subscription get.
  static func editorSaveAndDeletionChecks(store: SubscriptionStore, messenger: ControlMessenger) async throws {
    let subID = try await store.registerProfiles((1...4).map {
      "vless://11111111-1111-4000-8000-00000000005\($0)@198.51.100.\(110 + $0):443?encryption=none&security=tls&sni=e\($0).example.invalid&type=tcp#Editor\($0)"
    }.joined(separator: "\n") + ["a1", "b2"].map {
      "\nvless://11111111-1111-4000-8000-000000000056@198.51.100.116:443?encryption=none&security=reality&sni=twin.example.invalid&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=\($0)&type=tcp#Twin \($0)"
    }.joined())
    _ = try await store.refresh(id: subID)
    // The local list has the servers of other checks, too.
    let stored = (store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? []
    let nodes = try ["Editor1", "Editor2", "Editor3", "Editor4", "Twin a1", "Twin b2"].map { name in
      guard let id = stored.first(where: { $0["name"] as? String == name })?["id"] as? String else { throw Failure(message: "no \(name)") }
      return id
    }
    // The selected server cannot be deleted: the import selected the first one.
    try store.commitSelection(nodeID: nodes[3])
    func server(_ index: Int) -> [String: Any] {
      ["kind": "server", "server": ["subscriptionId": subID, "nodeId": nodes[index]]]
    }
    func content(_ name: String, list: String? = nil) -> String {
      let sources = list.map { #"[{"id":"list","url":"https://lists.example.invalid/\#($0).txt","destination":"block","matchMode":"subdomains"}]"# } ?? "[]"
      return #"{"Name":"\#(name)","GlobalProxy":"true","RouteOrder":"block-proxy-direct","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ManagedSources":\#(sources)}"#
    }
    func policy(_ rules: [[String: Any]]) -> [String: Any] {
      ["version": 1, "rules": ["block", "proxy", "direct"].map { ["kind": "builtin", "action": $0] } + rules]
    }
    func custom(_ id: String, _ target: [String: Any]) -> [String: Any] {
      ["kind": "custom", "id": id, "domains": ["domain:\(id).example.invalid"], "ips": [String](), "target": target]
    }
    func list(_ target: [String: Any]) -> [String: Any] { ["kind": "managed", "sourceId": "list", "target": target] }
    func expect(_ condition: Bool, _ what: String) throws {
      guard condition else {
        throw Failure(message: "\(what): last error \(messenger.lastError?.code ?? "none") \(messenger.lastError?.message ?? "")")
      }
    }
    func refused(_ code: String, _ method: String, _ arguments: [String: Any]) async throws {
      let revision = store.coordinatedRevision
      do {
        _ = try await messenger.call(method, arguments: arguments)
      } catch {
        return try expect(messenger.lastError?.code == code && store.coordinatedRevision == revision, "\(method) was not refused with \(code)")
      }
      throw Failure(message: "\(method) was not refused with \(code)")
    }
    func rules(_ id: String) -> [PolicyRule] { store.routing.profilePolicy(id: id)?.rules ?? [] }
    func target(_ rule: String, of id: String) -> PolicyTarget? {
      rules(id).lazy.compactMap { if case .custom(rule, _, _, let target) = $0 { return target } else { return nil } }.first
    }
    func destination(_ id: String) throws -> String? {
      let profile = try JSONSerialization.jsonObject(with: Data(store.routing.profileWorkingJSON(id: id).utf8)) as? [String: Any]
      return (profile?["ManagedSources"] as? [[String: Any]])?.first?["destination"] as? String
    }

    // A new profile comes with its rules, or not at all.
    let count = (store.routing.snapshot()["profiles"] as? [Any])?.count
    try await refused("policy_reference_missing", "createRoutingProfile", [
      "content": content("Editor"), "expectedRevision": store.coordinatedRevision,
      "policy": policy([list(["kind": "block"])]),
    ])
    try expect((store.routing.snapshot()["profiles"] as? [Any])?.count == count, "a refused profile was stored")
    let created = try await messenger.call("createRoutingProfile", arguments: [
      "content": content("Editor", list: "a"), "expectedRevision": store.coordinatedRevision,
      "policy": policy([custom("one", server(0)), list(server(0))]),
    ])
    guard let id = created["createdId"] as? String else { throw Failure(message: "no createdId: \(created)") }
    try expect(rules(id).count == 5 && (created["revision"] as? NSNumber)?.uint64Value == store.coordinatedRevision,
      "a new profile lost its rules or its revision")

    // So does an edit, against the revision it was opened at: the list goes with its rule, although a server had it.
    let opened = store.coordinatedRevision
    let saved = try await messenger.call("updateRoutingProfile", arguments: [
      "id": id, "content": content("Editor 2"), "expectedRevision": opened, "policy": policy([custom("two", server(1))]),
    ])
    let profile = (saved["profiles"] as? [[String: Any]])?.first { $0["id"] as? String == id }
    try expect(profile?["name"] as? String == "Editor 2" && rules(id).count == 4 && target("two", of: id) != nil &&
      (saved["revision"] as? NSNumber)?.uint64Value == store.coordinatedRevision && store.coordinatedRevision > opened,
      "an edit did not store the profile with its rules")
    try await refused("policy_revision_conflict", "updateRoutingProfile", [
      "id": id, "content": content("Stale"), "expectedRevision": opened, "policy": policy([]),
    ])
    try await refused("policy_revision_conflict", "updateRoutingProfile", [
      "id": id, "content": content("Stale"), "expectedRevision": opened,
    ])

    // The question the editor asks about rules the new JSON leaves without a list: "discard the local rules" drops them all.
    _ = try await messenger.call("updateRoutingProfile", arguments: [
      "id": id, "content": content("Listed", list: "a"), "expectedRevision": store.coordinatedRevision,
      "policy": policy([custom("one", server(0)), list(server(0))]),
    ])
    try await refused("policy_reference_missing", "updateRoutingProfile", [
      "id": id, "content": content("Unlisted"), "expectedRevision": store.coordinatedRevision,
    ])
    _ = try await messenger.call("updateRoutingProfile", arguments: [
      "id": id, "content": content("Unlisted"), "expectedRevision": store.coordinatedRevision, "discardPolicy": true,
    ])
    try expect(store.routing.profilePolicy(id: id) == nil, "a confirmed discard kept local rules")

    // 128 rules are the most: a list may take the place of one, not come on top.
    let full = (0..<125).map { custom("c\($0)", ["kind": "direct"]) }
    _ = try await messenger.call("updateRoutingProfile", arguments: [
      "id": id, "content": content("Full"), "expectedRevision": store.coordinatedRevision, "policy": policy(full),
    ])
    try await refused("policy_budget_exceeded", "updateRoutingProfile", [
      "id": id, "content": content("Full", list: "b"), "expectedRevision": store.coordinatedRevision,
      "policy": policy(full + [list(["kind": "block"])]),
    ])
    _ = try await messenger.call("updateRoutingProfile", arguments: [
      "id": id, "content": content("Full", list: "b"), "expectedRevision": store.coordinatedRevision,
      "policy": policy(full.dropLast() + [list(["kind": "block"])]),
    ])
    try expect(rules(id).count == 128, "a list did not take the place of a rule")

    // A group replaced by Direct, Proxy or Block: its list goes there in the profile that is shared, too.
    func group(_ name: String, _ members: [Int], selected: Int? = nil) async throws -> String {
      let reply = try await messenger.call("createPolicyGroup", arguments: [
        "name": name, "strategy": "select", "expectedRevision": store.coordinatedRevision,
        "selectedMemberId": "m\(selected ?? members[0])",
        "members": members.map { ["id": "m\($0)", "server": ["subscriptionId": subID, "nodeId": nodes[$0]]] },
      ])
      guard let id = (reply["group"] as? [String: Any])?["id"] as? String else { throw Failure(message: "no group: \(reply)") }
      return id
    }
    func setRules(_ rules: [[String: Any]]) async throws {
      _ = try await messenger.call("updateRoutingProfile", arguments: [
        "id": id, "content": content("Targets", list: "b"), "expectedRevision": store.coordinatedRevision, "policy": policy(rules),
      ])
    }
    for kind in ["direct", "proxy", "block"] {
      let groupID = try await group("To \(kind)", [0, 1])
      try await setRules([custom("by-group", ["kind": "group", "groupId": groupID]), list(["kind": "group", "groupId": groupID])])
      try expect(try destination(id) == "block", "a list of a group is not Block in the profile")
      _ = try await messenger.call("deletePolicyGroup", arguments: [
        "id": groupID, "expectedRevision": store.coordinatedRevision,
        "policyResolution": ["action": "replaceWith", "target": ["kind": kind]],
      ])
      try expect(try destination(id) == kind, "a list of a group replaced by \(kind) stayed \(try destination(id) ?? "nil")")
    }

    // Servers and subscriptions: a resolution approves the deletion and says what the rules get.
    let pool = try await group("Pool", [0, 1, 2])
    try await setRules([custom("one", server(0)), custom("two", server(1)), custom("three", server(2)), list(["kind": "block"])])
    try await refused("policy_revision_conflict", "deleteNode", ["nodeId": nodes[0], "expectedRevision": store.coordinatedRevision])
    try await refused("policy_invalid", "deleteNode", [
      "nodeId": nodes[0], "expectedRevision": store.coordinatedRevision, "policyResolution": "block",
    ])
    _ = try await messenger.call("deleteNode", arguments: [
      "nodeId": nodes[0], "expectedRevision": store.coordinatedRevision,
      "policyResolution": ["action": "replaceWith", "target": server(3)],
    ])
    try expect(target("one", of: id) == .server(PolicyServerRef(subscriptionId: subID, nodeId: nodes[3])),
      "a deleted server was not replaced by the chosen one")
    _ = try await messenger.call("deleteNodes", arguments: [
      "nodeIds": [nodes[1]], "expectedRevision": store.coordinatedRevision, "policyResolution": ["action": "block"],
    ])
    try expect(target("two", of: id) == .block, "a deleted server's rule was not blocked")
    // A group that keeps a member asks for nothing.
    try await setRules([list(["kind": "block"])])
    _ = try await messenger.call("deleteNode", arguments: ["nodeId": nodes[2], "expectedRevision": store.coordinatedRevision])
    let left = store.routing.policyGroupsSnapshot().first { $0.id == pool }?.members.map(\.server.nodeId)
    try expect(left == [nodes[3]], "the pool kept \(String(describing: left))")
    // Its twin, the same server with another short id, stays itself.
    let twins = try await group("Twins", [4, 5], selected: 5)
    _ = try await messenger.call("deleteNode", arguments: ["nodeId": nodes[4], "expectedRevision": store.coordinatedRevision])
    let twin = store.routing.policyGroupsSnapshot().first { $0.id == twins }
    try expect(twin?.members.map(\.server.nodeId) == [nodes[5]] && twin?.selectedMemberId == "m5" && twin?.blockedReason == nil,
      "deleting a server took its twin's place: \(String(describing: twin))")
    try await setRules([custom("one", server(3)), list(["kind": "block"])])
    _ = try await messenger.call("deleteSubscription", arguments: [
      "id": subID, "expectedRevision": store.coordinatedRevision, "policyResolution": ["action": "block"],
    ])
    try expect(target("one", of: id) == .block, "a deleted subscription's rule was not blocked")
    _ = try await messenger.call("deleteRoutingProfile", arguments: ["id": id])
  }

  // A restore while connected is refused before it takes Stop's intent, whatever its password.
  static func connectedBackupRestoreCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-connected-restore-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let intent = defaults.object(forKey: "ElarniConnectionIntentV1")
    defer { defaults.set(intent, forKey: "ElarniConnectionIntentV1") }
    let (store, _, _) = try await twoSubscriptions(directory)
    // The last is a tunnel whose core stopped: the window calls it failed and lets the user restore.
    for (status, state, refused) in [(.connected, nil, true), (.connecting, nil, true), (.disconnecting, nil, true),
                                     (.reasserting, "connected", true), (.disconnected, nil, false),
                                     (.reasserting, "protectedFailure", false)] as [(NEVPNStatus, String?, Bool)] {
      try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
      let manager = SwitchManager(plan: Data("{}".utf8)), session = manager.fixtureSession
      session.fixtureStatus = status
      session.providerState = state
      let (messenger, controller) = channel(defaults, store, manager)
      defer { withExtendedLifetime(controller) {} }
      let backup = try await messenger.call("exportCatalogBackup", arguments: ["password": "fixture password", "headless": true])
      guard let text = backup["text"] as? String else { throw Failure(message: "no backup text: \(backup.keys.sorted())") }
      var answer: String?
      do {
        _ = try await messenger.call("restoreCatalogBackup", arguments: ["password": "wrong password", "content": text, "headless": true])
      } catch let failure as Failure { answer = failure.message }
      guard let answer, (answer == "restoreCatalogBackup: busy") == refused else {
        throw Failure(message: "a restore with status \(status.rawValue) \(state ?? "") gave \(answer ?? "no error")")
      }
      if refused {
        guard session.stops == 0, session.fixtureStatus == status, TunnelCommandCoordinator(defaults: defaults).intent == .connected else {
          throw Failure(message: "a refused restore with status \(status.rawValue) \(state ?? "") left \(session.stops) stops, " +
            "status \(session.fixtureStatus.rawValue) and intent \(String(describing: TunnelCommandCoordinator(defaults: defaults).intent))")
        }
      }
    }
    // A failed switch that puts its plan back reconnects while the restore waits for it.
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let manager = SwitchManager(plan: Data("{}".utf8)), session = manager.fixtureSession
    session.fixtureStatus = .disconnected
    let (messenger, controller) = channel(defaults, store, manager)
    controller.beginPublicationRestoration()
    let restore = Task { try await messenger.call("restoreCatalogBackup", arguments: ["password": "x", "content": "", "headless": true]) }
    for _ in 0..<50 { await Task.yield() }
    session.fixtureStatus = .connected
    controller.endPublicationRestoration()
    var answer: String?
    do { _ = try await restore.value } catch let failure as Failure { answer = failure.message }
    guard answer == "restoreCatalogBackup: busy", session.stops == 0, session.fixtureStatus == .connected,
          TunnelCommandCoordinator(defaults: defaults).intent == .connected else {
      throw Failure(message: "a restore that waited for a reconnect gave \(answer ?? "no error") and \(session.stops) stops")
    }
    print("PASS a restore while connected is refused and leaves the tunnel and its intent")
  }

  /// PR 35E macOS channel parity check: flat & nested policyGroup CRUD, filtered show/list,
  /// in-use delete impact details, validateRoutingPolicy, catalog-resolved routingOverview/routingCheck
  /// with headless path rejection, profile & batch routingPolicyImpact, and safe exportRoutingProfile consent.
  static func headlessPolicyChannelParityCheck(defaults: UserDefaults) async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-pr35e-channel-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let (store, _) = try keychainStore(directory, group: "TEST.com.elarni.pr35e-channel", policyGroupsEnabled: true)
    let vlessA = "vless://11111111-1111-4000-8000-000000000011@198.51.100.71:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#HeadlessA"
    let vlessB = "vless://11111111-1111-4000-8000-000000000012@198.51.100.72:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#HeadlessB"
    let subID = try await store.registerProfiles("\(vlessA)\n\(vlessB)")
    _ = try await store.refresh(id: subID)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    let nodeA = nodes[0], nodeB = nodes[1]
    try store.commitSelection(nodeID: nodeA)

    let manager = SwitchManager(plan: Data("{}".utf8))
    manager.fixtureSession.fixtureStatus = .disconnected
    let messenger = ControlMessenger()
    let controller = TunnelMethodChannel(messenger: messenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { store }, loadPreferences: { [manager] })
    defer { withExtendedLifetime(controller) {} }

    // 1. Flat-argument createPolicyGroup + filtered policyGroups show + revision conflict on update.
    let initialGroups = try await messenger.call("policyGroups")
    let rev0 = (initialGroups["revision"] as? NSNumber)?.uint64Value ?? 0
    let created = try await messenger.call("createPolicyGroup", arguments: [
      "name": "Office",
      "strategy": "select",
      "members": [
        ["id": "m-a", "server": ["subscriptionId": subID, "nodeId": nodeA]],
        ["id": "m-b", "server": ["subscriptionId": subID, "nodeId": nodeB]],
      ],
      "expectedRevision": rev0,
    ])
    guard let groupMap = created["group"] as? [String: Any],
          let groupID = groupMap["id"] as? String, !groupID.isEmpty,
          let rev1 = (created["revision"] as? NSNumber)?.uint64Value, rev1 > rev0 else {
      throw Failure(message: "flat createPolicyGroup returned unexpected payload: \(created)")
    }
    let shown = try await messenger.call("policyGroups", arguments: ["id": groupID])
    guard (shown["group"] as? [String: Any])?["id"] as? String == groupID,
          (shown["groups"] as? [[String: Any]])?.count == 1 else {
      throw Failure(message: "filtered policyGroups failed: \(shown)")
    }
    do {
      _ = try await messenger.call("updatePolicyGroup", arguments: [
        "id": groupID, "name": "StaleRace", "expectedRevision": rev0,
      ])
      throw Failure(message: "stale updatePolicyGroup unexpectedly succeeded")
    } catch {
      guard messenger.lastError?.code == "policy_revision_conflict" else {
        throw Failure(message: "stale updatePolicyGroup gave \(messenger.lastError?.code ?? "nil")")
      }
    }
    let updated = try await messenger.call("updatePolicyGroup", arguments: [
      "id": groupID, "name": "Office HQ", "expectedRevision": rev1,
    ])
    guard (updated["group"] as? [String: Any])?["name"] as? String == "Office HQ" else {
      throw Failure(message: "flat updatePolicyGroup failed: \(updated)")
    }

    // 2. Routing profile + updateRoutingPolicy + validateRoutingPolicy + routingOverview/routingCheck by ID.
    let createdProfile = try await messenger.call("createRoutingProfile", arguments: [
      "content": #"{"Name":"HeadlessRoute","GlobalProxy":"true","RouteOrder":"block-proxy-direct","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#,
    ])
    guard let profileID = createdProfile["createdId"] as? String else {
      throw Failure(message: "createRoutingProfile missing createdId")
    }
    _ = try await messenger.call("assignRoutingProfile", arguments: ["subscriptionId": subID, "profileId": profileID])
    let policyBefore = try await messenger.call("routingPolicy", arguments: ["id": profileID])
    let revPol = (policyBefore["revision"] as? NSNumber)?.uint64Value ?? 0
    _ = try await messenger.call("updateRoutingPolicy", arguments: [
      "id": profileID,
      "expectedRevision": revPol,
      "policy": [
        "version": 1,
        "rules": [
          ["kind": "builtin", "action": "block"],
          ["kind": "custom", "id": "r-office", "domains": ["domain:office.example.invalid"], "ips": [String](), "target": ["kind": "group", "groupId": groupID]],
          ["kind": "builtin", "action": "proxy"],
          ["kind": "builtin", "action": "direct"],
        ],
      ],
    ])
    for (method, arguments) in [("routingPolicy", ["id": "missing"]), ("deleteRoutingProfile", ["id": "missing"]),
                                ("selectNode", ["id": "missing"])] {
      do {
        _ = try await messenger.call(method, arguments: arguments)
        throw Failure(message: "\(method) accepted an unknown id")
      } catch let failure as Failure where failure.message == "\(method): not_found" {}
    }
    // A subscription's own profile can be reset; the user is told first what goes.
    try store.routing.importProvider(#"{"Name":"Provided","GlobalProxy":"true","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#, subscriptionID: subID)
    guard let provided = (store.routing.snapshot()["profiles"] as? [[String: Any]])?
      .first(where: { $0["name"] as? String == "Provided" })?["id"] as? String else { throw Failure(message: "no provided profile") }
    let clean = try await messenger.call("resetRoutingProfilePreview", arguments: ["id": provided])
    guard clean as NSDictionary == ["id": provided, "hasPolicy": false, "removedCustomRuleCount": 0,
                                    "removedManagedBindingCount": 0, "referencedGroupIds": [String]()] as NSDictionary else {
      throw Failure(message: "resetRoutingProfilePreview without rules: \(clean)")
    }
    let revProvided = (try await messenger.call("routingPolicy", arguments: ["id": provided])["revision"] as? NSNumber)?.uint64Value ?? 0
    _ = try await messenger.call("updateRoutingPolicy", arguments: [
      "id": provided, "expectedRevision": revProvided,
      "policy": ["version": 1, "rules": ["block", "proxy", "direct"].map { ["kind": "builtin", "action": $0] as [String: Any] } + [
        ["kind": "custom", "id": "r-reset", "domains": ["domain:reset.example.invalid"], "ips": [String](),
         "target": ["kind": "group", "groupId": groupID]],
      ]] as [String: Any],
    ])
    let ruled = try await messenger.call("resetRoutingProfilePreview", arguments: ["id": provided])
    guard ruled as NSDictionary == ["id": provided, "hasPolicy": true, "removedCustomRuleCount": 1,
                                    "removedManagedBindingCount": 0, "referencedGroupIds": [groupID]] as NSDictionary else {
      throw Failure(message: "resetRoutingProfilePreview with a rule: \(ruled)")
    }
    _ = try await messenger.call("resetRoutingProfile", arguments: ["id": provided])
    _ = try await messenger.call("assignRoutingProfile", arguments: ["subscriptionId": subID, "profileId": profileID])
    guard store.routing.profilePolicy(id: provided) == nil else { throw Failure(message: "a reset kept the local rules") }
    let validated = try await messenger.call("validateRoutingPolicy", arguments: ["id": profileID])
    guard validated["valid"] as? Bool == true, validated["id"] as? String == profileID else {
      throw Failure(message: "validateRoutingPolicy stored failed: \(validated)")
    }
    let overview = try await messenger.call("routingOverview", arguments: ["id": profileID, "headless": true])
    guard overview["id"] as? String == profileID, overview["policyVersion"] as? Int == 1 else {
      throw Failure(message: "catalog-resolved routingOverview failed: \(overview)")
    }
    let checked = try await messenger.call("routingCheck", arguments: [
      "id": profileID, "target": "office.example.invalid", "headless": true,
    ])
    guard checked["policyVersion"] as? Int == 1,
          (checked["hit"] as? [String: Any])?["ruleId"] as? String == "r-office" else {
      throw Failure(message: "catalog-resolved routingCheck failed: \(checked)")
    }
    do {
      _ = try await messenger.call("routingCheck", arguments: [
        "id": profileID, "target": "office.example.invalid", "headless": true,
        "files": ["sites": "/etc/passwd"],
      ])
      throw Failure(message: "headless routingCheck accepted arbitrary files path")
    } catch {
      guard messenger.lastError?.code == "policy_invalid" else {
        throw Failure(message: "headless routingCheck path error gave \(messenger.lastError?.code ?? "nil")")
      }
    }

    // 3. In-use deletePolicyGroup returns policy_group_in_use WITH structured impact preview in details.
    do {
      _ = try await messenger.call("deletePolicyGroup", arguments: [
        "id": groupID, "expectedRevision": store.coordinatedRevision,
      ])
      throw Failure(message: "in-use deletePolicyGroup succeeded")
    } catch {
      let details = messenger.lastError?.details as? [String: Any]
      guard messenger.lastError?.code == "policy_group_in_use",
            details?["hasImpact"] as? Bool == true,
            (details?["affectedProfiles"] as? [[String: Any]])?.isEmpty == false else {
        throw Failure(message: "in-use deletePolicyGroup missing impact details: code=\(messenger.lastError?.code ?? "nil"), details=\(String(describing: messenger.lastError?.details))")
      }
    }

    // 4. Profile & batch routingPolicyImpact.
    let profImpact = try await messenger.call("routingPolicyImpact", arguments: ["id": profileID])
    guard profImpact["profileId"] as? String == profileID,
          (profImpact["referencedGroups"] as? [String]) == [groupID],
          (profImpact["affectedAssignments"] as? [[String: Any]])?.count == 1 else {
      throw Failure(message: "profile routingPolicyImpact mismatch: \(profImpact)")
    }
    let batchImpact = try await messenger.call("routingPolicyImpact", arguments: [
      "mutations": [["kind": "deleteGroup", "groupId": groupID]],
    ])
    guard batchImpact["hasImpact"] as? Bool == true else {
      throw Failure(message: "batch routingPolicyImpact failed: \(batchImpact)")
    }

    // 5. Safe exportRoutingProfile: lossy export without acceptLoss returns preview without bytes; acceptLoss: true exports safely.
    let previewExport = try await messenger.call("exportRoutingProfile", arguments: [
      "id": profileID, "mode": "export", "acceptLoss": false,
    ])
    guard previewExport["status"] as? String == "consentRequired",
          previewExport["exported"] == nil || previewExport["exported"] is NSNull else {
      throw Failure(message: "lossy export without consent emitted bytes: \(previewExport)")
    }
    let acceptedExport = try await messenger.call("exportRoutingProfile", arguments: [
      "id": profileID, "mode": "export", "acceptLoss": true,
    ])
    guard acceptedExport["status"] as? String == "exported",
          let exportedContent = (acceptedExport["exported"] as? [String: Any])?["content"] as? String,
          exportedContent.contains("office.example.invalid"),
          !exportedContent.contains(groupID) else {
      throw Failure(message: "accepted lossy export failed or leaked local group ID: \(acceptedExport)")
    }

    // 6. Offline selectPolicyMember, checkPolicyGroup url rejection, and stale confirmRoutingTarget rejection.
    let selectedOffline = try await messenger.call("selectPolicyMember", arguments: [
      "id": groupID, "memberId": "m-b", "expectedRevision": store.coordinatedRevision,
    ])
    guard (selectedOffline["group"] as? [String: Any])?["selectedMemberId"] as? String == "m-b" else {
      throw Failure(message: "offline selectPolicyMember failed: \(selectedOffline)")
    }
    do {
      _ = try await messenger.call("checkPolicyGroup", arguments: [
        "id": groupID, "url": "https://evil.example/",
      ])
      throw Failure(message: "checkPolicyGroup accepted caller url")
    } catch {
      guard messenger.lastError?.code == "policy_invalid" else {
        throw Failure(message: "checkPolicyGroup url rejection gave \(messenger.lastError?.code ?? "nil")")
      }
    }
    do {
      _ = try await messenger.call("confirmRoutingTarget", arguments: [
        "locator": ["kind": "groupMember", "groupId": groupID, "memberId": "m-a"],
        "candidateServer": ["subscriptionId": subID, "nodeId": nodeA],
        "candidateIdentityDigest": String(repeating: "a", count: 64),
        "expectedRevision": 0,
        "decision": ["kind": "acceptCandidate"],
      ])
      throw Failure(message: "stale confirmRoutingTarget succeeded")
    } catch {
      guard messenger.lastError?.code == "policy_revision_conflict" else {
        throw Failure(message: "stale confirmRoutingTarget gave \(messenger.lastError?.code ?? "nil")")
      }
    }

    // 7. Finding 2: Omitted/null expectedRevision rejected with policy_revision_conflict on policy mutations.
    for (method, badArgs) in [
      ("createPolicyGroup", ["name": "NoRev", "strategy": "select", "members": [["id": "m1", "server": ["subscriptionId": subID, "nodeId": nodeA]]]]),
      ("updatePolicyGroup", ["id": groupID, "name": "NoRev"]),
      ("deletePolicyGroup", ["id": groupID]),
      ("updateRoutingPolicy", ["id": profileID, "policy": ["version": 1, "rules": [["kind": "builtin", "action": "block"], ["kind": "builtin", "action": "proxy"], ["kind": "builtin", "action": "direct"]]]]),
      ("selectPolicyMember", ["id": groupID, "memberId": "m-a", "headless": true]),
      ("selectPolicyMember", ["id": groupID, "memberId": "m-a", "revision": store.coordinatedRevision, "headless": true]),
      ("selectPolicyMember", ["id": groupID, "memberId": "m-a", "expectedRevision": NSNull(), "revision": store.coordinatedRevision, "headless": true]),
      ("confirmRoutingTarget", ["locator": ["kind": "groupMember", "groupId": groupID, "memberId": "m-a"], "candidateServer": ["subscriptionId": subID, "nodeId": nodeA], "candidateIdentityDigest": String(repeating: "a", count: 64), "decision": ["kind": "acceptCandidate"]]),
    ] as [(String, [String: Any])] {
      do {
        _ = try await messenger.call(method, arguments: badArgs)
        throw Failure(message: "\(method) accepted omitted expectedRevision")
      } catch {
        guard messenger.lastError?.code == "policy_revision_conflict" else {
          throw Failure(message: "\(method) without expectedRevision gave \(messenger.lastError?.code ?? "nil")")
        }
      }
    }
    // Mismatched `revision` alias alongside valid `expectedRevision` must fail with policy_invalid
    // and leave both coordinatedRevision and selectedMemberId ("m-b") unchanged.
    let revBeforeMismatch = store.coordinatedRevision
    let selectedBeforeMismatch = store.routing.policyGroupsSnapshot().first(where: { $0.id == groupID })?.selectedMemberId
    guard selectedBeforeMismatch == "m-b" else {
      throw Failure(message: "expected selectedMemberId m-b before mismatch check, got \(selectedBeforeMismatch ?? "nil")")
    }
    do {
      _ = try await messenger.call("selectPolicyMember", arguments: [
        "id": groupID,
        "memberId": "m-a",
        "expectedRevision": revBeforeMismatch,
        "revision": revBeforeMismatch + 1,
        "headless": true,
      ])
      throw Failure(message: "selectPolicyMember accepted mismatched revision alias")
    } catch {
      guard messenger.lastError?.code == "policy_invalid",
            store.coordinatedRevision == revBeforeMismatch,
            store.routing.policyGroupsSnapshot().first(where: { $0.id == groupID })?.selectedMemberId == selectedBeforeMismatch else {
        throw Failure(message: "selectPolicyMember mismatched revision alias gave \(messenger.lastError?.code ?? "nil") or mutated state")
      }
    }

    // 8. Finding 3: Flat & nested createPolicyGroup never overwrite an existing ID; flat & nested updatePolicyGroup reject missing IDs.
    let dupFlat = try await messenger.call("createPolicyGroup", arguments: [
      "id": groupID,
      "name": "Duplicate Flat",
      "strategy": "select",
      "members": [["id": "m-dup", "server": ["subscriptionId": subID, "nodeId": nodeA]]],
      "expectedRevision": store.coordinatedRevision,
    ])
    guard let dupFlatID = (dupFlat["group"] as? [String: Any])?["id"] as? String,
          dupFlatID != groupID else {
      throw Failure(message: "flat createPolicyGroup overwrote existing group ID: \(dupFlat)")
    }
    let dupNested = try await messenger.call("createPolicyGroup", arguments: [
      "expectedRevision": store.coordinatedRevision,
      "group": [
        "id": groupID,
        "name": "Duplicate Nested",
        "strategy": "fallback",
        "members": [
          ["id": "fb-a", "server": ["subscriptionId": subID, "nodeId": nodeA]],
          ["id": "fb-b", "server": ["subscriptionId": subID, "nodeId": nodeB]],
        ],
      ],
    ])
    guard let fbGroupID = (dupNested["group"] as? [String: Any])?["id"] as? String,
          fbGroupID != groupID else {
      throw Failure(message: "nested createPolicyGroup overwrote existing group ID: \(dupNested)")
    }
    let originalStillIntact = try await messenger.call("policyGroups", arguments: ["id": groupID])
    guard (originalStillIntact["group"] as? [String: Any])?["name"] as? String == "Office HQ" else {
      throw Failure(message: "existing group was modified by duplicate-ID create: \(originalStillIntact)")
    }
    for (label, missingArgs) in [
      ("flat", ["id": "nonexistent-group", "name": "Ghost", "expectedRevision": store.coordinatedRevision] as [String: Any]),
      ("nested", ["expectedRevision": store.coordinatedRevision, "group": ["id": "nonexistent-group", "name": "Ghost", "strategy": "select", "members": [["id": "m1", "server": ["subscriptionId": subID, "nodeId": nodeA]]], "selectedMemberId": "m1"]] as [String: Any]),
    ] {
      let countBefore = store.routing.policyGroupsSnapshot().count
      do {
        _ = try await messenger.call("updatePolicyGroup", arguments: missingArgs)
        throw Failure(message: "\(label) updatePolicyGroup created a missing group")
      } catch {
        guard messenger.lastError?.code == "policy_reference_missing",
              store.routing.policyGroupsSnapshot().count == countBefore else {
          throw Failure(message: "\(label) updatePolicyGroup missing ID gave \(messenger.lastError?.code ?? "nil")")
        }
      }
    }

    // 9. Finding 5: Non-explanation RPCs reject nested prohibited path/destination/files keys.
    for (method, pathArgs, expectedCode) in [
      ("routingProfiles", ["files": ["sites": "/etc/passwd"]], "invalid_request"),
      ("routingPolicy", ["id": profileID, "options": ["destination": "/tmp/escape.zip"]], "policy_invalid"),
      ("policyGroups", ["path": "/etc/passwd"], "policy_invalid"),
      ("subscriptions", ["headless": true, "files": ["sites": "/etc/passwd"]], "invalid_request"),
    ] as [(String, [String: Any], String)] {
      do {
        _ = try await messenger.call(method, arguments: pathArgs)
        throw Failure(message: "\(method) accepted prohibited path argument \(pathArgs)")
      } catch {
        guard messenger.lastError?.code == expectedCode else {
          throw Failure(message: "\(method) path rejection gave \(messenger.lastError?.code ?? "nil"), expected \(expectedCode)")
        }
      }
    }

    // 10. Finding 6: Cumulative batch routingPolicyImpact reports becomesEmptyBlocked when deleting both members of a 2-member fallback group.
    let combinedImpact = try await messenger.call("routingPolicyImpact", arguments: [
      "mutations": [
        ["kind": "deleteServer", "server": ["subscriptionId": subID, "nodeId": nodeA]],
        ["kind": "deleteServer", "server": ["subscriptionId": subID, "nodeId": nodeB]],
      ],
    ])
    let affectedGroups = combinedImpact["affectedGroups"] as? [[String: Any]] ?? []
    guard let fbImpact = affectedGroups.first(where: { ($0["groupId"] as? String) == fbGroupID }),
          fbImpact["consequence"] as? String == "becomesEmptyBlocked",
          fbImpact["wouldEmptyGroup"] as? Bool == true,
          fbImpact["wouldBlockGroup"] as? Bool == true,
          (fbImpact["remainingMemberCount"] as? NSNumber)?.intValue == 0,
          combinedImpact["requiresResolution"] as? Bool == true else {
      throw Failure(message: "cumulative batch routingPolicyImpact understated combined deletion: \(combinedImpact)")
    }

    // 11. Finding 7: deletePolicyGroup honors explicit policyResolution (replaceWith -> group, then block).
    let replacedDelete = try await messenger.call("deletePolicyGroup", arguments: [
      "id": groupID,
      "expectedRevision": store.coordinatedRevision,
      "policyResolution": ["action": "replaceWith", "target": ["kind": "group", "groupId": dupFlatID]],
    ])
    guard (replacedDelete["groups"] as? [[String: Any]])?.contains(where: { ($0["id"] as? String) == groupID }) == false else {
      throw Failure(message: "deletePolicyGroup with replaceWith did not remove group: \(replacedDelete)")
    }
    let policyAfterReplace = store.routing.profilePolicy(id: profileID)
    guard case .custom(_, _, _, .group(let replacedTarget))? = policyAfterReplace?.rules.first(where: {
      if case .custom(let rid, _, _, _) = $0 { return rid == "r-office" }
      return false
    }), replacedTarget == dupFlatID else {
      throw Failure(message: "deletePolicyGroup replaceWith did not rewrite profile rule target")
    }
    _ = try await messenger.call("deletePolicyGroup", arguments: [
      "id": dupFlatID,
      "expectedRevision": store.coordinatedRevision,
      "policyResolution": ["action": "block"],
    ])
    let policyAfterBlock = store.routing.profilePolicy(id: profileID)
    guard case .custom(_, _, _, .block)? = policyAfterBlock?.rules.first(where: {
      if case .custom(let rid, _, _, _) = $0 { return rid == "r-office" }
      return false
    }) else {
      throw Failure(message: "deletePolicyGroup block resolution did not rewrite profile rule to block")
    }

    try await editorSaveAndDeletionChecks(store: store, messenger: messenger)

    // 12. Finding 4: Atomic confirmRoutingTarget batch leaves zero partial persistence on duplicate locator or mismatched digest.
    let (batchStore, batchKeychain) = try keychainStore(
      directory.appendingPathComponent("atomic-batch"),
      group: "TEST.com.elarni.pr35e-atomic-batch",
      policyGroupsEnabled: true
    )
    let rotSub = try await batchStore.registerProfiles(
      "vless://11111111-1111-4000-8000-000000000031@198.51.100.81:443?encryption=none&security=tls&sni=r1.example.invalid&type=tcp#RotA\n" +
      "vless://11111111-1111-4000-8000-000000000032@198.51.100.82:443?encryption=none&security=tls&sni=r2.example.invalid&type=tcp#RotB"
    )
    _ = try await batchStore.refresh(id: rotSub)
    let rotNodes = ((batchStore.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == rotSub })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    let batchManager = SwitchManager(plan: Data("{}".utf8))
    batchManager.fixtureSession.fixtureStatus = .disconnected
    let batchMessenger = ControlMessenger()
    let batchController = TunnelMethodChannel(messenger: batchMessenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { batchStore }, loadPreferences: { [batchManager] })
    defer { withExtendedLifetime(batchController) {} }
    let batchProf = try await batchMessenger.call("createRoutingProfile", arguments: [
      "content": #"{"Name":"BatchConfirm","GlobalProxy":"true","RouteOrder":"block-proxy-direct","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#,
    ])
    let batchProfID = batchProf["createdId"] as! String
    _ = try await batchMessenger.call("updateRoutingPolicy", arguments: [
      "id": batchProfID,
      "expectedRevision": batchStore.coordinatedRevision,
      "policy": [
        "version": 1,
        "rules": [
          ["kind": "builtin", "action": "block"],
          ["kind": "custom", "id": "r1", "domains": ["domain:r1.example.invalid"], "ips": [String](), "target": ["kind": "server", "server": ["subscriptionId": rotSub, "nodeId": rotNodes[0]]]],
          ["kind": "custom", "id": "r2", "domains": ["domain:r2.example.invalid"], "ips": [String](), "target": ["kind": "server", "server": ["subscriptionId": rotSub, "nodeId": rotNodes[1]]]],
          ["kind": "builtin", "action": "proxy"],
          ["kind": "builtin", "action": "direct"],
        ],
      ],
    ])
    // Rotate both endpoints under the same names/IDs so both rules become pendingConfirmation.
    batchKeychain.values["subscription.\(rotSub).source"] = Data((
      "vless://11111111-1111-4000-8000-000000000031@203.0.113.81:443?encryption=none&security=tls&sni=r1.example.invalid&type=tcp#RotA\n" +
      "vless://11111111-1111-4000-8000-000000000032@203.0.113.82:443?encryption=none&security=tls&sni=r2.example.invalid&type=tcp#RotB"
    ).utf8)
    _ = try await batchStore.refresh(id: rotSub)
    let pendingItems = batchStore.routing.pendingIdentityChangeDetails(forProfileID: batchProfID)
    guard pendingItems.count == 2 else {
      throw Failure(message: "expected 2 pending identity confirmations after rotation, got \(pendingItems.count)")
    }
    let revBeforeBatch = batchStore.coordinatedRevision
    let validItem1: [String: Any] = [
      "locator": pendingItems[0]["locator"]!,
      "candidateServer": pendingItems[0]["candidateServer"]!,
      "candidateIdentityDigest": pendingItems[0]["candidateIdentityDigest"]!,
      "expectedRevision": revBeforeBatch,
      "decision": ["kind": "acceptCandidate"],
    ]
    let validItem2: [String: Any] = [
      "locator": pendingItems[1]["locator"]!,
      "candidateServer": pendingItems[1]["candidateServer"]!,
      "candidateIdentityDigest": pendingItems[1]["candidateIdentityDigest"]!,
      "expectedRevision": revBeforeBatch,
      "decision": ["kind": "acceptCandidate"],
    ]
    let badDigestItem2: [String: Any] = [
      "locator": pendingItems[1]["locator"]!,
      "candidateServer": pendingItems[1]["candidateServer"]!,
      "candidateIdentityDigest": String(repeating: "f", count: 64),
      "expectedRevision": revBeforeBatch,
      "decision": ["kind": "acceptCandidate"],
    ]
    // Duplicate locator batch must fail atomically with zero partial commit.
    do {
      _ = try await batchMessenger.call("confirmRoutingTarget", arguments: [
        "expectedRevision": revBeforeBatch,
        "confirmations": [validItem1, validItem1],
      ])
      throw Failure(message: "duplicate-locator confirmRoutingTarget batch succeeded")
    } catch {
      guard batchStore.coordinatedRevision == revBeforeBatch,
            batchStore.routing.pendingIdentityChangeDetails(forProfileID: batchProfID).count == 2 else {
        throw Failure(message: "duplicate-locator batch partially committed")
      }
    }
    // Mismatched candidate digest on item #2 must fail atomically with zero partial commit of item #1.
    do {
      _ = try await batchMessenger.call("confirmRoutingTarget", arguments: [
        "expectedRevision": revBeforeBatch,
        "confirmations": [validItem1, badDigestItem2],
      ])
      throw Failure(message: "mismatched-digest confirmRoutingTarget batch succeeded")
    } catch {
      guard batchStore.coordinatedRevision == revBeforeBatch,
            batchStore.routing.pendingIdentityChangeDetails(forProfileID: batchProfID).count == 2 else {
        throw Failure(message: "mismatched-digest batch partially committed item 1")
      }
    }
    // Valid 2-item batch commits atomically in one revision bump.
    let batchConfirmed = try await batchMessenger.call("confirmRoutingTarget", arguments: [
      "expectedRevision": revBeforeBatch,
      "confirmations": [validItem1, validItem2],
    ])
    guard (batchConfirmed["pendingIdentityChanges"] as? NSNumber)?.intValue == 0,
          batchStore.coordinatedRevision == revBeforeBatch + 1,
          batchStore.routing.pendingIdentityChangeDetails(forProfileID: batchProfID).isEmpty else {
      throw Failure(message: "valid atomic confirmRoutingTarget batch failed: \(batchConfirmed)")
    }
    // 13. R2 #1 sibling: Reopening an existing v2 catalog with release-default policyGroupsEnabled=false
    // must reject selectPolicyMember on existing groups with policy_runtime_unsupported.
    let disabledDir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-pr35e-disabled-sel-\(UUID())")
    defer { try? FileManager.default.removeItem(at: disabledDir) }
    let (seedStore, seedKeychain) = try keychainStore(disabledDir, group: "TEST.com.elarni.pr35e-disabled-sel", policyGroupsEnabled: true)
    let seedSub = try await seedStore.registerProfiles(
      "vless://11111111-1111-4000-8000-000000000041@198.51.100.91:443?encryption=none&security=tls&sni=d1.example.invalid&type=tcp#DisA\n" +
      "vless://11111111-1111-4000-8000-000000000042@198.51.100.92:443?encryption=none&security=tls&sni=d2.example.invalid&type=tcp#DisB"
    )
    _ = try await seedStore.refresh(id: seedSub)
    let seedNodes = ((seedStore.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == seedSub })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    _ = try seedStore.savePolicyGroup(
      PolicyGroup(
        id: "g-disabled-sel",
        name: "DisabledSelect",
        strategy: .select,
        members: [
          PolicyGroupMember(id: "m1", server: PolicyServerRef(subscriptionId: seedSub, nodeId: seedNodes[0])),
          PolicyGroupMember(id: "m2", server: PolicyServerRef(subscriptionId: seedSub, nodeId: seedNodes[1])),
        ],
        selectedMemberId: "m1"
      ),
      expectedRevision: seedStore.coordinatedRevision
    )
    let revBeforeDisabledSelect = seedStore.coordinatedRevision
    let (disabledStore, _) = try keychainStore(
      disabledDir,
      group: "TEST.com.elarni.pr35e-disabled-sel",
      keychain: seedKeychain,
      policyGroupsEnabled: false
    )
    let disabledMessenger = ControlMessenger()
    let disabledController = TunnelMethodChannel(messenger: disabledMessenger, defaults: defaults, observesSystem: false,
      makeSubscriptions: { disabledStore }, loadPreferences: { [] })
    defer { withExtendedLifetime(disabledController) {} }
    do {
      _ = try await disabledMessenger.call("selectPolicyMember", arguments: [
        "id": "g-disabled-sel",
        "memberId": "m2",
        "expectedRevision": revBeforeDisabledSelect,
        "headless": true,
      ])
      throw Failure(message: "disabled policyGroupsEnabled accepted selectPolicyMember on existing v2 group")
    } catch {
      guard disabledMessenger.lastError?.code == "policy_runtime_unsupported",
            disabledStore.coordinatedRevision == revBeforeDisabledSelect,
            disabledStore.routing.policyGroupsSnapshot().first(where: { $0.id == "g-disabled-sel" })?.selectedMemberId == "m1" else {
        throw Failure(message: "disabled selectPolicyMember gave \(disabledMessenger.lastError?.code ?? "nil")")
      }
    }
    print("PASS macOS PR 35E channel parity: groups CRUD/show/impact, validate, catalog explain/path guard, safe export, resolution, atomic confirm, and live guards")
  }
}

final class SwitchManager: NETunnelProviderManager {
  let fixtureSession = SwitchSession()
  var failNextSave = false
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
  // What the system answers a save with, once. A refused one keeps the configuration it had, which
  // reading the preferences again shows (`system`).
  var saveError: Error?
  private var stored: NEVPNProtocol?
  func system() -> [NETunnelProviderManager] {
    if let stored { protocolConfiguration = stored }
    return [self]
  }
  // Runs after each save the system accepts, as the system acts on what was saved (an On Demand start).
  var onSave: (() -> Void)?
  override func saveToPreferences(completionHandler: ((Error?) -> Void)? = nil) {
    if failNextSave { failNextSave = false; completionHandler?(NSError(domain: NEVPNErrorDomain, code: 5)); return }
    if let error = saveError { saveError = nil; completionHandler?(error); return }
    stored = protocolConfiguration
    onSave?()
    if pauseSave { pendingSave = completionHandler; pauseSave = false }
    else { completionHandler?(nil) }
  }
  func resumeSave(_ error: Error? = nil) { let callback = pendingSave; pendingSave = nil; callback?(error) }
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
  var generation: UInt64 = 1
  // As NativeControlInfo.plist gives this check binary; nil models an extension from before the field.
  var extensionVersion: String? = "1.2.3+45"
  var perAppTargetUnresolved = false
  var serverUse: String?
  // The provider's lifecycle in its state answer (ProviderLifecycleState.label); nil leaves it out.
  var providerState: String?
  var bridgeLost = false
  var switchBridgeLost = false
  var alwaysSwitchBridgeLost = false
  var dropState = false
  var dropPrepareStop = false
  var ignoreStop = false
  var failNextStart = false
  var failStarts = 0
  var onStop: (() -> Void)?
  var transferStalled = false
  var transferPassed = false
  var liveness: String?
  var configurationDigest: String?
  // Where the core's own selector stands, in the state answer (ProviderFailoverStatus.map); nil for a core without one.
  var failover: [String: Any]?
  // "lost": the adoption is taken and not answered; "dropped": neither.
  var adoptCode = "adopted"
  var adopts = 0
  var livePolicyHandler: (([String: Any]) throws -> [String: Any]?)?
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
    if !ignoreStop {
      fixtureStatus = .disconnected
      demandPending = owner?.isOnDemandEnabled == true && owner?.onDemandRules?.contains { $0.action == .connect } == true
    }
    onStop?()
  }
  override func startVPNTunnel() throws {
    guard startable else { fatalError("selection recovery must not start a VPN") }
    if failNextStart {
      failNextStart = false
      throw RunnerTunnelError.invalidState
    }
    if failStarts > 0 {
      failStarts -= 1
      throw RunnerTunnelError.invalidState
    }
    starts += 1
    bridgeLost = false
    if providerState == "protectedFailure" { providerState = "connected" }
    fixtureStatus = startedStatus
  }
  override func sendProviderMessage(_ messageData: Data, responseHandler: ((Data?) -> Void)? = nil) throws {
    let identity: [String: Any] = ["instanceID": instanceID, "generation": generation]
    if messageData == Data("state".utf8) {
      if dropState { responseHandler?(nil); return }
      var state = identity
      state["extensionVersion"] = extensionVersion
      state["state"] = providerState
      state["bridgeLost"] = bridgeLost
      state["resourceRecoveryRequired"] = bridgeLost
      state["perAppTargetUnresolved"] = perAppTargetUnresolved
      state["serverUse"] = serverUse
      if transferStalled { state["transferStalled"] = true }
      if transferPassed { state["transferPassed"] = true }
      state["liveness"] = liveness
      state["failover"] = failover
      if let runningPlan { state["configurationDigest"] = Data(SHA256.hash(data: runningPlan)).base64EncodedString() }
      else if let configurationDigest { state["configurationDigest"] = configurationDigest }
      responseHandler?(try JSONSerialization.data(withJSONObject: state)); return
    }
    let request = try JSONSerialization.jsonObject(with: messageData) as! [String: Any]
    var response = identity
    switch request["operation"] as? String {
    case "switch":
      switches += 1
      if switchBridgeLost || alwaysSwitchBridgeLost {
        switchBridgeLost = false
        bridgeLost = true
        providerState = "protectedFailure"
        fixtureStatus = .reasserting
        response = ["code": "quarantined"]
      } else {
        switched = Data(base64Encoded: (request["envelope"] as! [String: Any])["payload"] as! String)
        if switchCode == "lost" {
          if runningPlan != nil { runningPlan = switched }
          responseHandler?(nil)
          return
        }
        if switchCode == "dropped" {
          responseHandler?(nil)
          return
        }
        response = ["code": switchCode, "digest": (request["envelope"] as! [String: Any])["digest"]!]
        // A switch out of a protected failure starts a new core behind the routes the provider kept.
        if providerState == "protectedFailure", ["switched", "restored"].contains(switchCode) {
          providerState = "connected"
          fixtureStatus = .connected
        }
      }
    case "adopt":
      adopts += 1
      let envelope = request["envelope"] as! [String: Any]
      adopted = Data(base64Encoded: envelope["payload"] as! String)
      if ["adopted", "lost"].contains(adoptCode), runningPlan != nil { runningPlan = adopted }
      if ["lost", "dropped"].contains(adoptCode) { responseHandler?(nil); return }
      response = ["code": adoptCode, "digest": envelope["digest"]!]
    case "prepareStop":
      if dropPrepareStop { responseHandler?(nil); return }
      response["code"] = stopCode
    case "cancelSwitch": response = [:]
    case "logs":
      let after = request["after"] as! Int
      logReads.append(after)
      response = ["level": "warning", "last": after + 1,
                  "entries": [["seq": after + 1, "time": 1_700_000_000_000, "level": "info", "text": "fixture"]]]
    case "policyCapabilities", "readPolicyGroups", "policyGroups",
         "selectPolicyMember", "checkPolicyGroup", "connections":
      if let handler = livePolicyHandler {
        if let reply = try handler(request) {
          response = reply
        } else {
          responseHandler?(nil)
          return
        }
      } else {
        throw NativeControlChecks.Failure(message: "unexpected fixture provider operation")
      }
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
  var subscriptionsChangedCount = 0
  /// What the handler said about changes that wait for their turn.
  var waits: [Bool] = []
  /// The last call's error, whose details the thrown failure leaves out.
  var lastError: FlutterError?
  func send(onChannel channel: String, message: Data?) { note(message) }
  func send(onChannel channel: String, message: Data?, binaryReply callback: FlutterBinaryReply?) { note(message); callback?(nil) }
  private func note(_ message: Data?) {
    guard let message else { return }
    let call = FlutterStandardMethodCodec.sharedInstance().decodeMethodCall(message)
    if call.method == "waitingChanged", let waiting = call.arguments as? Bool { waits.append(waiting) }
    if call.method == "subscriptionsChanged" {
      subscriptionsChangedCount += 1
      if let error = (call.arguments as? [String: Any])?["error"] as? String {
        notices.append(error)
      }
    }
  }
  func setMessageHandlerOnChannel(_ channel: String, binaryMessageHandler handler: FlutterBinaryMessageHandler?) -> FlutterBinaryMessengerConnection {
    self.handler = handler
    return 1
  }
  func cleanUpConnection(_ connection: FlutterBinaryMessengerConnection) { handler = nil }

  @MainActor
  func callAny(_ method: String, arguments: [String: Any] = [:]) async throws -> Any? {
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
    return value is NSNull ? nil : value
  }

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

/// A feed on loopback that answers every request with `body`, for checks of a provider's own lines.
final class LoopbackFeed: @unchecked Sendable {
  private let lock = NSLock()
  private var text: String
  private let socket: Int32
  let port: UInt16
  var body: String {
    get { lock.withLock { text } }
    set { lock.withLock { text = newValue } }
  }

  init(body: String) throws {
    text = body
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw NativeControlChecks.Failure(message: "feed socket") }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let bound = withUnsafeMutablePointer(to: &address) { pointer in
      pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        Darwin.bind(fd, $0, length) == 0 && listen(fd, 8) == 0 && getsockname(fd, $0, &length) == 0
      }
    }
    guard bound else { Darwin.close(fd); throw NativeControlChecks.Failure(message: "feed bind") }
    socket = fd
    port = UInt16(bigEndian: address.sin_port)
    let listening = fd
    Thread.detachNewThread { [weak self] in
      while true {
        let client = accept(listening, nil, nil)
        guard client >= 0 else { return }
        var request = Data(), buffer = [UInt8](repeating: 0, count: 4096)
        while !request.contains(Data("\r\n\r\n".utf8)) {
          let count = read(client, &buffer, buffer.count)
          guard count > 0 else { break }
          request.append(contentsOf: buffer[0..<count])
        }
        let body = Data((self?.body ?? "").utf8)
        var reply = Data("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n".utf8)
        reply.append(body)
        _ = reply.withUnsafeBytes { write(client, $0.baseAddress, $0.count) }
        Darwin.close(client)
      }
    }
  }

  func close() {
    Darwin.shutdown(socket, SHUT_RDWR)
    Darwin.close(socket)
  }
}
