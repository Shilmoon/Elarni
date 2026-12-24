import XCTest

// The Settings categories and how they save.
final class ElarniSettingsUITests: XCTestCase {
  // Switches save themselves after a short pause. What is picked or typed is saved by leaving the page as well as by Save;
  // Cancel drops it.
  @MainActor
  func testSwitchesSaveThemselvesAndLeavingSavesTheDraft() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "Advanced")
    let mux = app.switches["Default VLESS mux"]
    reveal(mux, in: app)
    XCTAssertEqual(mux.value as? String, "0")
    mux.switches.firstMatch.tap()
    // The page title says so: "Saving…", then "Saved" for a moment.
    XCTAssertTrue(app.navigationBars["Advanced"].staticTexts["saveStatus"].waitForExistence(timeout: 10))
    XCTAssertEqual(mux.value as? String, "1")
    // The kill switch's level is a menu that saves itself, as a switch does; the footnote follows the level.
    settingsCategory(app, "Apps & routes")
    let killSwitch = app.buttons["killSwitch"]
    let offNote = app.staticTexts["If the VPN fails, traffic goes outside the tunnel."]
    let standardNote = app.staticTexts["If the VPN fails, traffic the tunnel’s routes cover is blocked. Direct rules work."]
    XCTAssertTrue(killSwitch.waitForExistence(timeout: 5))
    XCTAssertTrue(killSwitch.label.contains("Off"), killSwitch.label)
    XCTAssertTrue(offNote.exists)
    killSwitch.tap()
    menuChoice(app, "Standard", forward: true)
    XCTAssertTrue(app.navigationBars["Apps & routes"].staticTexts["saveStatus"].waitForExistence(timeout: 10))
    XCTAssertTrue(standardNote.waitForExistence(timeout: 5))
    XCTAssertFalse(offNote.exists)
    // Back saves a picked value and a typed field.
    settingsCategory(app, "Server tests")
    app.buttons["probeTimeout"].tap()
    menuChoice(app, "15 s", forward: true)
    let testURL = app.textFields["Test URL"]
    reveal(testURL, in: app)
    replace(testURL, text: "https://example.com/204")
    settingsCategory(app, "Appearance")
    // So does another tab.
    app.buttons["themePicker"].tap()
    app.buttons["Dark"].tap()
    app.tabBars.buttons["Home"].tap()
    app.tabBars.buttons["Settings"].tap()
    // Cancel drops a typed value and leaves the page.
    settingsCategory(app, "Connection")
    let port = app.textFields["SOCKS port"]
    XCTAssertTrue(port.waitForExistence(timeout: 5))
    port.coordinate(withNormalizedOffset: CGVector(dx: 0.95, dy: 0.5)).tap()
    port.typeText(XCUIKeyboardKey.delete.rawValue + "5")
    XCTAssertEqual(port.value as? String, "10895")
    app.navigationBars["Connection"].buttons["Cancel"].tap()
    XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
    // A new process reads what was stored.
    app.terminate(); app.launch()
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "Advanced")
    reveal(mux, in: app)
    XCTAssertEqual(mux.value as? String, "1")
    settingsCategory(app, "Server tests")
    XCTAssertTrue(app.buttons["probeTimeout"].label.contains("15 s"))
    reveal(testURL, in: app)
    XCTAssertEqual(testURL.value as? String, "https://example.com/204")
    settingsCategory(app, "Appearance")
    XCTAssertTrue(app.buttons["themePicker"].label.contains("Dark"))
    settingsCategory(app, "Connection")
    XCTAssertEqual(port.value as? String, "10890")
    settingsCategory(app, "Apps & routes")
    XCTAssertTrue(killSwitch.waitForExistence(timeout: 5))
    XCTAssertTrue(killSwitch.label.contains("Standard"), killSwitch.label)
    XCTAssertTrue(standardNote.exists)
  }

  @MainActor
  func testDesktopSettingsCategoriesAndQRImagePlacement() throws {
    executionTimeAllowance = 600
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1080#DEU%20Berlin\nsocks://127.0.0.1:1081#SWE%20Stockholm")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    app.buttons["selectedServer"].tap()
    XCTAssertTrue(app.staticTexts["countryFlag.DE"].firstMatch.waitForExistence(timeout: 5))
    let countryImage = XCTAttachment(screenshot: app.screenshot()); countryImage.name = "Country groups - current text size"; countryImage.lifetime = .keepAlways; add(countryImage)
    app.tabBars.buttons["Settings"].tap()
    XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
    XCTAssertFalse(app.buttons["settingsCategory"].exists)
    let categoriesTopImage = XCTAttachment(screenshot: app.screenshot()); categoriesTopImage.name = "Settings category list - top"; categoriesTopImage.lifetime = .keepAlways; add(categoriesTopImage)
    for group in ["Preferences", "Network", "Support"] {
      reveal(app.staticTexts[group].firstMatch, in: app)
    }
    let categoriesImage = XCTAttachment(screenshot: app.screenshot()); categoriesImage.name = "Settings category list"; categoriesImage.lifetime = .keepAlways; add(categoriesImage)
    for (category, content) in [
      ("General", "Connection recovery"), ("Appearance", "themePicker"),
      ("Connection", "SOCKS port"), ("DNS", "DNS settings"),
      ("Apps & routes", "killSwitch"), ("Advanced", "Fragmentation"),
      ("Server tests", "Test type"), ("Backup and repair", "Create encrypted backup"),
      ("System info", "Operating system"), ("Route table", "Configured included routes")
    ] {
      settingsCategory(app, category)
      let enforceNote = app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Enforce routes is for specific networks")).firstMatch
      if category == "Apps & routes" {
        XCTAssertFalse(enforceNote.exists)
        app.buttons["Advanced network routes"].tap()
      }
      let field = app.descendants(matching: .any).matching(identifier: content).firstMatch
      for _ in 0..<12 where !field.exists {
        let list = app.collectionViews.firstMatch
        list.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.8))
          .press(forDuration: 0.05, thenDragTo: list.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.35)), withVelocity: .slow, thenHoldForDuration: 0.2)
      }
      XCTAssertTrue(field.waitForExistence(timeout: 5), "Missing \(content) in \(category)")
      let image = XCTAttachment(screenshot: app.screenshot()); image.name = "Settings - \(category)"; image.lifetime = .keepAlways; add(image)
      if category == "Apps & routes" {
        reveal(enforceNote, in: app)
        XCTAssertTrue(enforceNote.waitForExistence(timeout: 5))
      }
    }
    settingsCategory(app, "General")
    XCTAssertFalse(app.switches["Launch app at login"].exists)
    XCTAssertFalse(app.buttons["Automatic recovery"].exists)
    // Recovery is now nested under General. Saving General afterward must not
    // overwrite preferences committed by that nested editor.
    let recovery = app.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "Connection recovery,")).firstMatch
    XCTAssertTrue(recovery.waitForExistence(timeout: 5), "Connection recovery row missing in General")
    recovery.tap()
    XCTAssertTrue(app.navigationBars["Connection recovery"].waitForExistence(timeout: 10), "Connection recovery did not open")
    let recoveryEnabled = app.switches["recoveryEnabled"]
    XCTAssertTrue(recoveryEnabled.waitForExistence(timeout: 5), "recoveryEnabled switch missing")
    recoveryEnabled.switches.firstMatch.tap()
    let addBackup = app.buttons["recoveryAddBackup"]
    XCTAssertTrue(addBackup.waitForExistence(timeout: 5), "recoveryAddBackup menu missing")
    reveal(addBackup, in: app)
    addBackup.tap()
    menuChoice(app, "SWE Stockholm", forward: true)
    let backupRow = app.staticTexts["Then try SWE Stockholm"]
    XCTAssertTrue(backupRow.waitForExistence(timeout: 5), "Backup row did not appear")
    app.buttons["Save"].tap()
    XCTAssertTrue(app.navigationBars["General"].waitForExistence(timeout: 10), "Connection recovery Save did not return to General")
    app.buttons["Save"].tap()
    XCTAssertTrue(recovery.waitForExistence(timeout: 5), "Connection recovery row missing after General Save")
    recovery.tap()
    XCTAssertTrue(app.navigationBars["Connection recovery"].waitForExistence(timeout: 10), "Connection recovery did not reopen")
    XCTAssertTrue(backupRow.waitForExistence(timeout: 10), "Backup row did not persist after reopen")
    app.navigationBars.buttons.firstMatch.tap()
    XCTAssertTrue(app.navigationBars["General"].waitForExistence(timeout: 10), "Back from Connection recovery did not return to General")
    settingsCategory(app, "Server tests")
    let probeTimeout = app.buttons["probeTimeout"]
    XCTAssertTrue(probeTimeout.waitForExistence(timeout: 5), "probeTimeout picker missing")
    probeTimeout.tap()
    menuChoice(app, "15 s", forward: true)
    app.buttons["Save"].tap()
    settingsCategory(app, "General")
    settingsCategory(app, "Server tests")
    XCTAssertTrue(probeTimeout.waitForExistence(timeout: 5), "probeTimeout picker missing after reopen")
    XCTAssertTrue(probeTimeout.label.contains("15 s"), "probeTimeout did not persist 15 s: \(probeTimeout.label)")
    app.tabBars.buttons["Home"].tap()
    app.buttons["import"].tap()
    XCTAssertFalse(app.buttons["QR image"].exists)
    XCTAssertFalse(app.buttons["Paste or type"].exists)
    app.buttons["Scan QR code"].tap()
    XCTAssertTrue(app.buttons["qrImage"].waitForExistence(timeout: 10), "qrImage button did not appear")
    let image = XCTAttachment(screenshot: app.screenshot()); image.name = "Scan QR image action"; image.lifetime = .keepAlways; add(image)
    app.buttons["qrImage"].tap()
    let photos = app.navigationBars["Photos"]
    XCTAssertTrue(photos.waitForExistence(timeout: 15), "Photos picker did not appear")
    photos.buttons["Cancel"].tap()
    XCTAssertTrue(photos.waitForNonExistence(timeout: 10), "Photos picker did not dismiss")
    XCTAssertTrue(app.buttons["qrImage"].waitForExistence(timeout: 10), "qrImage button did not return after Photos picker")
    app.navigationBars["Scan QR code"].buttons["Cancel"].tap()
    assertBrandHeader(app)
  }
}
