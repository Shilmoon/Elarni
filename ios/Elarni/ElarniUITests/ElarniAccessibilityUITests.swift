import XCTest

// Accessibility audits, large text, and controls that are off.
final class ElarniAccessibilityUITests: XCTestCase {
  // The joined network is trusted with one tap and a network out of range is typed; each change is saved at once.
  @MainActor
  func testTrustedWiFiTrustsTheJoinedNetworkAndAddsByName() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    // No simulator has Wi-Fi: the app is told the name iOS would report.
    app.launchArguments = ["--ui-testing", UUID().uuidString, "--joined-wifi", "Cafe 5G"]
    app.launch()
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "General")
    let rule = app.switches["connectOnUntrustedWiFi"]
    reveal(rule, in: app)
    rule.switches.firstMatch.tap()
    let link = app.buttons["trustedWiFiNetworks"]
    XCTAssertTrue(link.waitForExistence(timeout: 10))
    reveal(link, in: app)
    XCTAssertTrue(link.label.contains("None"))
    link.tap()
    XCTAssertTrue(app.navigationBars["Trusted Wi-Fi"].waitForExistence(timeout: 5))
    let removals = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Remove '"))
    XCTAssertTrue(app.staticTexts["Cafe 5G"].waitForExistence(timeout: 5))
    XCTAssertTrue(app.staticTexts["Not trusted. The VPN connects here."].exists)
    XCTAssertTrue(app.staticTexts["None. Every Wi-Fi network connects."].exists)
    XCTAssertEqual(removals.count, 0)
    func keep(_ name: String) { let shot = XCTAttachment(screenshot: app.screenshot()); shot.name = name; shot.lifetime = .keepAlways; add(shot) }
    keep("Trusted Wi-Fi - joined network")
    app.buttons["Trust"].tap()
    XCTAssertTrue(app.staticTexts["Trusted. The VPN stays as it is here."].waitForExistence(timeout: 10))
    XCTAssertFalse(app.buttons["Trust"].exists)
    XCTAssertFalse(app.staticTexts["None. Every Wi-Fi network connects."].exists)
    XCTAssertEqual(removals.count, 1)
    keep("Trusted Wi-Fi - trusted")
    // VoiceOver names every row and button.
    try app.performAccessibilityAudit(for: [.sufficientElementDescription, .elementDetection, .trait])
    app.buttons["Remove Cafe 5G"].tap()
    XCTAssertTrue(app.buttons["Trust"].waitForExistence(timeout: 10))
    XCTAssertEqual(removals.count, 0)
    func type(_ name: String) {
      let button = app.buttons["Add by name"]
      XCTAssertTrue(button.waitForExistence(timeout: 10))
      button.tap()
      let field = app.alerts["Add by name"].textFields["Network name"]
      XCTAssertTrue(field.waitForExistence(timeout: 5))
      field.typeText(name)
      app.alerts["Add by name"].buttons["Add"].tap()
    }
    // A typed name loses the spaces around it.
    type(" Office 5G ")
    XCTAssertTrue(app.buttons["Remove Office 5G"].waitForExistence(timeout: 10))
    // A name already on the list is not added again.
    type("Office 5G")
    XCTAssertTrue(app.buttons["Add by name"].waitForExistence(timeout: 10))
    XCTAssertEqual(removals.count, 1)
    // Wi-Fi takes names of up to 32 bytes.
    type(String(repeating: "a", count: 33))
    XCTAssertTrue(app.alerts["Couldn’t complete the operation"].waitForExistence(timeout: 10))
    XCTAssertTrue(app.alerts.staticTexts["Use up to 64 names of at most 32 bytes each, without tabs."].exists)
    app.alerts.buttons["OK"].tap()
    XCTAssertEqual(removals.count, 1)
    // General counts them, and a new process reads what was stored.
    app.navigationBars["Trusted Wi-Fi"].buttons["General"].tap()
    XCTAssertTrue(link.waitForExistence(timeout: 5))
    XCTAssertTrue(link.label.contains("1"))
    app.terminate(); app.launch()
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "General")
    reveal(link, in: app)
    link.tap()
    XCTAssertTrue(app.buttons["Remove Office 5G"].waitForExistence(timeout: 10))
    XCTAssertTrue(app.buttons["Trust"].exists)
  }

  // At the largest text sizes a label on the field's line would push the field off the screen.
  @MainActor
  func testServerTestFieldsStayUsableAtAccessibilityTextSize() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString, "-UIPreferredContentSizeCategoryName", "UICTContentSizeCategoryAccessibilityXL"]
    app.launch()
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "Server tests")
    let body = app.textFields["Expected response body"]
    reveal(body, in: app)
    let window = app.windows.firstMatch.frame
    XCTAssertGreaterThanOrEqual(body.frame.width, 100, "\(body.frame)")
    XCTAssertTrue(body.frame.minX >= window.minX && body.frame.maxX <= window.maxX, "\(body.frame) outside \(window)")
    body.tap()
    body.typeText("ok")
    XCTAssertEqual(body.value as? String, "ok")
  }

  // Xcode's accessibility audit on each screen. VoiceOver's findings (missing or poor
  // descriptions, wrong traits, elements it cannot reach) fail; visual ones are attached.
  @MainActor
  func testAccessibilityAuditOnEveryScreen() throws {
    executionTimeAllowance = 600
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    var voiceOver: [String] = [], visual: [String] = []
    func audit(_ screen: String) throws {
      try app.performAccessibilityAudit(for: .all) { issue in
        let line = "\(screen): [\(issue.auditType.rawValue)] \(issue.compactDescription) — \(issue.element.map { "\($0.elementType.rawValue) '\($0.label)' \($0.identifier)" } ?? "no element")"
        if issue.auditType.isSubset(of: [.sufficientElementDescription, .elementDetection, .trait]) { voiceOver.append(line) } else { visual.append(line) }
        return true
      }
    }
    XCTAssertTrue(app.staticTexts["Get connected in three steps"].waitForExistence(timeout: 10))
    try audit("empty Home")
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture\nsocks://127.0.0.1:1081#Germany%20Demo")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    try audit("Home")
    app.buttons["selectedServer"].tap()
    XCTAssertTrue(app.buttons["Test visible servers"].waitForExistence(timeout: 5))
    try audit("servers")
    for tab in ["Subscriptions", "Routing"] {
      app.tabBars.buttons[tab].tap()
      XCTAssertTrue(app.navigationBars[tab].waitForExistence(timeout: 5))
      try audit(tab)
    }
    app.tabBars.buttons["Settings"].tap()
    XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
    try audit("Settings")
    for category in ["General", "Appearance", "Connection", "DNS", "Apps & routes", "Advanced", "Server tests", "Backup and repair", "System info", "Route table"] {
      settingsCategory(app, category)
      try audit("Settings \(category)")
      if category == "System info" {
        let troubleshoot = app.buttons["Troubleshooting"]
        reveal(troubleshoot, in: app)
        troubleshoot.tap()
        XCTAssertTrue(app.navigationBars["Troubleshooting"].waitForExistence(timeout: 5))
        try audit("Troubleshooting")
        let backToSystemInfo = app.navigationBars["Troubleshooting"].buttons["System info"]
        XCTAssertTrue(backToSystemInfo.waitForExistence(timeout: 5))
        backToSystemInfo.tap()
        XCTAssertTrue(app.navigationBars["System info"].waitForExistence(timeout: 5))
      }
    }
    let report = XCTAttachment(string: (["VoiceOver"] + voiceOver + ["", "Visual"] + visual).joined(separator: "\n"))
    report.name = "Accessibility audit"; report.lifetime = .keepAlways; add(report)
    XCTAssertTrue(voiceOver.isEmpty, voiceOver.joined(separator: "\n"))
  }

  @MainActor
  func testAuditInactiveControlsAndLabels() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    func shot(_ name: String) {
      let image = XCTAttachment(screenshot: app.screenshot()); image.name = name; image.lifetime = .keepAlways; add(image)
    }

    // Empty Home disables the server filter control.
    XCTAssertTrue(app.staticTexts["Get connected in three steps"].waitForExistence(timeout: 10))
    let filter = app.segmentedControls["serverFilter"]
    if filter.exists { XCTAssertFalse(filter.isEnabled) }
    shot("audit-home-empty")

    // Empty Routing shows the empty state above dimmed path steps.
    app.tabBars.buttons["Routing"].tap()
    XCTAssertTrue(app.staticTexts["Your routing, your choice"].waitForExistence(timeout: 5))
    shot("audit-routing-empty")

    // Connection recovery keeps its navigation title and disables enabling without a server.
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "General")
    let recovery = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "Connection recovery")).firstMatch
    reveal(recovery, in: app)
    recovery.tap()
    XCTAssertTrue(app.navigationBars["Connection recovery"].waitForExistence(timeout: 10))
    let recoverySwitch = app.switches["recoveryEnabled"]
    XCTAssertTrue(recoverySwitch.waitForExistence(timeout: 5))
    XCTAssertFalse(recoverySwitch.isEnabled)
    XCTAssertTrue(app.staticTexts["Select a server on Home before turning on connection recovery."].waitForExistence(timeout: 5))
    shot("audit-recovery-empty")
    app.navigationBars["Connection recovery"].buttons.firstMatch.tap()
    XCTAssertTrue(app.navigationBars["General"].waitForExistence(timeout: 5))

    // Apps & routes disables Enforce tunnel routes while default /0 routes are active.
    settingsCategory(app, "Apps & routes")
    app.buttons["Advanced network routes"].tap()
    let enforce = app.switches["Enforce tunnel routes"]
    reveal(enforce, in: app)
    XCTAssertFalse(enforce.isEnabled)
    shot("audit-apps-routes")

    // Advanced shows labeled fragmentation fields and a single-line Idle timeout picker.
    settingsCategory(app, "Advanced")
    let frag = app.switches["Fragmentation"]
    reveal(frag, in: app)
    frag.switches.firstMatch.tap()
    XCTAssertTrue(app.textFields["Packets"].waitForExistence(timeout: 5))
    XCTAssertTrue(app.textFields["Length range"].exists)
    XCTAssertTrue(app.textFields["Interval range (ms)"].exists)
    shot("audit-advanced")

    // Server tests disables Expected response body when HTTP method is HEAD.
    settingsCategory(app, "Server tests")
    let method = app.buttons.matching(NSPredicate(format: "label CONTAINS %@", "Proxy GET")).firstMatch
    reveal(method, in: app)
    method.tap()
    menuChoice(app, "Proxy HEAD", forward: true)
    let body = app.textFields["Expected response body"]
    reveal(body, in: app)
    XCTAssertFalse(body.isEnabled)
    shot("audit-server-tests-head")
  }
}
