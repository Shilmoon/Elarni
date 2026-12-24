import XCTest

// Xcode's parallel testing gives each simulator clone whole classes, so the UI tests are six classes of about equal
// run time (about 4 minutes each on the self-hosted Mac), one per file and topic; the helpers they share are in
// UITestSupport.swift. Keep them even when you add a test: a clone cannot take part of a class.
//
// The app as a whole: servers and settings across a restart, orientation, the lock screen, the device language.
final class ElarniUITests: XCTestCase {
  @MainActor
  func testImportSelectionPersistenceAndSettings() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    let isolation = UUID().uuidString
    app.launchArguments = ["--ui-testing", isolation]
    app.launch()
    assertBrandHeader(app)
    XCTAssertFalse(app.buttons["Check connection"].exists)
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture\nsocks://127.0.0.1:1081#Germany%20Demo\nsocks://127.0.0.1:1082#Netherlands%20Demo\nsocks://127.0.0.1:1083#Germany%20Backup")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    XCTAssertEqual(app.buttons["selectedServer"].label, "Fixture")
    importClipboard(app, text: "socks://127.0.0.1:1084#Germany%20Second%20provider\nsocks://127.0.0.1:1085#Germany%20Netherlands%20chain")
    XCTAssertFalse(app.tabBars.buttons["Servers"].exists)
    XCTAssertLessThan(app.buttons["connect"].frame.maxY, app.buttons["Test visible servers"].frame.minY)
    // Home has no search field or server options menu; a subscription's server list keeps its search.
    XCTAssertFalse(app.textFields["serverSearch"].exists)
    XCTAssertFalse(app.buttons["Server options"].exists)
    app.buttons["selectedServer"].tap()
    // Every subscription and country starts open: a server shows without opening its group.
    let germany = app.buttons["server.Germany Demo"]
    XCTAssertTrue(germany.waitForExistence(timeout: 5))
    XCTAssertTrue(app.staticTexts["source.Local profiles"].exists)
    XCTAssertTrue(app.staticTexts["countryFlag.DE"].firstMatch.exists)
    // Touch and hold on a subscription offers the actions of its page; a local group has no feed to refresh.
    app.staticTexts["source.Local profiles"].press(forDuration: 1)
    XCTAssertTrue(app.buttons["Pin"].waitForExistence(timeout: 5), "Home's subscription has no touch-and-hold menu")
    for action in ["Rename", "Share", "Delete group"] { XCTAssertTrue(app.buttons[action].exists, action) }
    XCTAssertFalse(app.buttons["Refresh"].exists)
    app.buttons["Pin"].tap()
    XCTAssertTrue(germany.waitForExistence(timeout: 5), "the touch and hold folded the subscription")
    app.staticTexts["source.Local profiles"].press(forDuration: 1)
    XCTAssertTrue(app.buttons["Unpin"].waitForExistence(timeout: 5))
    app.buttons["Unpin"].tap()
    // By country gathers the servers of every subscription, one group per country.
    serverFilter(app, "By country")
    XCTAssertTrue(germany.waitForExistence(timeout: 5))
    XCTAssertFalse(app.staticTexts["source.Local profiles"].exists)
    XCTAssertEqual(app.staticTexts.matching(identifier: "country.DE").count, 1)
    XCTAssertTrue(app.buttons.containing(.staticText, identifier: "country.DE").firstMatch.label.contains("3 servers"))
    XCTAssertTrue(app.buttons["server.Germany Second provider"].exists)
    let netherlands = app.buttons["server.Netherlands Demo"]
    reveal(netherlands, in: app)
    // A closed country hides its servers, and stays closed after a restart (below).
    app.buttons.containing(.staticText, identifier: "country.NL").firstMatch.tap()
    XCTAssertTrue(netherlands.waitForNonExistence(timeout: 5))
    reveal(app.buttons["server.Germany Netherlands chain"], in: app)
    XCTAssertTrue(app.staticTexts["country.other"].exists)
    serverFilter(app, "All")
    reveal(germany, in: app)
    germany.tap()
    germany.press(forDuration: 1)
    app.buttons["Favorite"].tap()
    serverFilter(app, "Favorites")
    XCTAssertTrue(germany.waitForExistence(timeout: 5))
    XCTAssertFalse(app.buttons["server.Fixture"].exists)
    // Favorites are one list: no subscription or country above them.
    XCTAssertFalse(app.staticTexts["source.Local profiles"].exists)
    XCTAssertFalse(app.staticTexts["country.DE"].exists)
    germany.press(forDuration: 1)
    XCTAssertTrue(app.buttons["Share"].exists)
    XCTAssertTrue(app.buttons["Test server"].exists)
    app.buttons["Details"].tap()
    XCTAssertTrue(app.navigationBars["Germany Demo"].waitForExistence(timeout: 5))
    XCTAssertEqual(app.switches["Favorite"].value as? String, "1")
    app.buttons["Done"].tap()
    // The info button opens the same details without a long press.
    app.buttons["details.Germany Demo"].tap()
    XCTAssertTrue(app.navigationBars["Germany Demo"].waitForExistence(timeout: 5))
    let useServer = app.buttons["Use server"], testServer = app.buttons["Test server"], rename = app.buttons["Rename"]
    reveal(useServer, in: app)
    XCTAssertTrue(testServer.exists)
    reveal(rename, in: app)
    rename.tap()
    XCTAssertTrue(app.alerts["Rename server"].waitForExistence(timeout: 5))
    app.alerts["Rename server"].buttons["Cancel"].tap()
    XCTAssertTrue(app.alerts["Rename server"].waitForNonExistence(timeout: 5))
    useServer.tap()
    XCTAssertTrue(app.navigationBars["Germany Demo"].waitForNonExistence(timeout: 5))
    serverFilter(app, "All")
    reveal(app.buttons["server.Fixture"], in: app)
    XCTAssertTrue(app.buttons["server.Fixture"].waitForExistence(timeout: 5))
    app.terminate()
    app.launch()
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 10))
    XCTAssertEqual(app.buttons["selectedServer"].label, "Germany Demo")
    app.buttons["selectedServer"].tap()
    serverFilter(app, "By country")
    XCTAssertTrue(app.staticTexts["country.NL"].waitForExistence(timeout: 5))
    XCTAssertFalse(netherlands.exists)
    XCTAssertTrue(germany.exists)
    serverFilter(app, "All")
    for tab in ["Home", "Subscriptions"] {
      app.tabBars.buttons[tab].tap()
      if tab == "Home" { app.buttons["selectedServer"].tap() }
      let image = XCTAttachment(screenshot: app.screenshot()); image.name = "Desktop style light - \(tab)"; image.lifetime = .keepAlways; add(image)
    }
    // Both clipboard imports joined one local group, which has no subscription
    // link: Share picks its servers and shares them as links.
    XCTAssertEqual(app.staticTexts.matching(NSPredicate(format: "label == %@", "Local profiles")).count, 1)
    app.staticTexts["Local profiles"].firstMatch.tap()
    let shareGroup = app.buttons["Share"]
    reveal(shareGroup, in: app)
    shareGroup.tap()
    XCTAssertTrue(app.navigationBars["Share servers"].waitForExistence(timeout: 5))
    app.buttons["shareServer.Fixture"].tap()
    app.buttons["shareServer.Germany Demo"].tap()
    let picker = XCTAttachment(screenshot: app.screenshot()); picker.name = "Share servers picker"; picker.lifetime = .keepAlways; add(picker)
    app.buttons["Share 2 links"].tap()
    XCTAssertTrue(app.buttons["Copy"].waitForExistence(timeout: 5))
    let links = XCTAttachment(screenshot: app.screenshot()); links.name = "Shared server links"; links.lifetime = .keepAlways; add(links)
    app.buttons["Done"].tap()
    app.navigationBars["Share servers"].buttons["Cancel"].tap()
    app.navigationBars.buttons["Subscriptions"].tap()
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "Appearance")
    XCTAssertTrue(app.buttons["themePicker"].waitForExistence(timeout: 5))
    app.buttons["themePicker"].tap()
    app.buttons["Dark"].tap()
    XCTAssertTrue(app.buttons["accentPicker"].label.contains("Evergreen"))
    app.buttons["accentPicker"].tap()
    app.buttons["Blue"].tap()
    app.buttons["Save"].tap()
    settingsCategory(app, "General")
    settingsCategory(app, "Appearance")
    XCTAssertTrue(app.buttons["themePicker"].label.contains("Dark"))
    XCTAssertTrue(app.buttons["accentPicker"].label.contains("Blue"))
    let attachment = XCTAttachment(screenshot: app.screenshot())
    attachment.name = "Native iPhone settings"
    attachment.lifetime = .keepAlways
    add(attachment)
    app.navigationBars["Appearance"].buttons["Settings"].tap()
    XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5))
    let settingsList = XCTAttachment(screenshot: app.screenshot()); settingsList.name = "Dark Settings category list"; settingsList.lifetime = .keepAlways; add(settingsList)
    for tab in ["Home", "Subscriptions"] {
      app.tabBars.buttons[tab].tap()
      if tab == "Home" {
        let selected = app.buttons["selectedServer"]
        if selected.isHittable { selected.tap() }
      }
      let image = XCTAttachment(screenshot: app.screenshot()); image.name = "Desktop style dark - \(tab)"; image.lifetime = .keepAlways; add(image)
    }
    app.open(URL(string: "elarni://status")!)
    assertBrandHeader(app)
    XCTAssertFalse(app.textViews["importText"].exists)
  }

  // A lock sends the app to the background and an unlock brings back the same Home. The Simulator has no
  // tunnel, so this covers the app's side; the VPN across a lock needs a signed iPhone build.
  @MainActor
  func testLockAndUnlockReturnToTheSameHome() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1080#Lock%20fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    // XCUIDevice has no public lock button.
    XCUIDevice.shared.perform(NSSelectorFromString("pressLockButton"))
    let locked = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in app.state != .runningForeground }, object: nil)
    XCTAssertEqual(XCTWaiter().wait(for: [locked], timeout: 10), .completed, "The lock left the app in the foreground")
    // The first press wakes the lock screen, the second unlocks it (the Simulator has no passcode).
    XCUIDevice.shared.press(.home)
    XCUIDevice.shared.press(.home)
    XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10), "The unlock did not return to the app")
    XCTAssertEqual(app.buttons["selectedServer"].label, "Lock fixture")
    XCTAssertTrue(app.buttons["connect"].isEnabled)
    XCTAssertFalse(app.alerts.firstMatch.exists)
  }

  // The interface follows the device language, including titles the app names at run time.
  @MainActor
  func testRussianInterfaceFollowsTheDeviceLanguage() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString, "-AppleLanguages", "(ru)", "-AppleLocale", "ru_RU"]
    app.launch()
    XCTAssertTrue(app.staticTexts["Подключитесь в три шага"].waitForExistence(timeout: 10))
    for button in ["Вставить из буфера обмена", "Сканировать QR-код", "Открыть файл"] {
      XCTAssertTrue(app.buttons[button].exists, button)
    }
    for tab in ["Главная", "Подписки", "Маршрутизация"] {
      XCTAssertTrue(app.tabBars.buttons[tab].exists, tab)
    }
    app.tabBars.buttons["Настройки"].tap()
    XCTAssertTrue(app.navigationBars["Настройки"].waitForExistence(timeout: 5))
    let general = app.buttons["settingsCategory.General"]
    XCTAssertTrue(general.waitForExistence(timeout: 5))
    XCTAssertTrue(general.label.contains("Общие"), general.label)
    general.tap()
    XCTAssertTrue(app.navigationBars["Общие"].waitForExistence(timeout: 5))
    let image = XCTAttachment(screenshot: app.screenshot()); image.name = "Russian - General settings"; image.lifetime = .keepAlways; add(image)
  }

  @MainActor
  func testHomeSupportNavigationAndLandscape() throws {
    // Home keeps its first screen for servers in both orientations;
    // Troubleshooting is in Settings > System info and recovery in General.
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    XCUIDevice.shared.orientation = .portrait
    defer { XCUIDevice.shared.orientation = .portrait }
    app.launch()
    for landscape in [false, true] {
      XCUIDevice.shared.orientation = landscape ? .landscapeLeft : .portrait
      let layout = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in
        let frame = app.windows.firstMatch.frame
        return landscape ? frame.width > frame.height : frame.height > frame.width
      }, object: nil)
      wait(for: [layout], timeout: 5)
      assertBrandHeader(app)
      XCTAssertFalse(app.buttons["Check connection"].exists)
      let attachment = XCTAttachment(screenshot: app.screenshot())
      attachment.name = landscape ? "Home landscape" : "Home portrait"
      attachment.lifetime = .keepAlways
      add(attachment)
      XCTAssertTrue(app.buttons["connect"].exists)
      XCTAssertFalse(app.buttons["Troubleshoot"].exists)
      XCTAssertFalse(app.buttons["Recovery settings"].exists)
    }
    XCUIDevice.shared.orientation = .portrait
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "System info")
    let troubleshoot = app.buttons["Troubleshooting"]
    reveal(troubleshoot, in: app)
    troubleshoot.tap()
    XCTAssertTrue(app.navigationBars["Troubleshooting"].waitForExistence(timeout: 5))
    XCTAssertTrue(app.staticTexts["Connection recovery"].waitForExistence(timeout: 5))
    let logs = app.buttons["Logs"]
    reveal(logs, in: app)
    logs.tap()
    XCTAssertTrue(app.navigationBars["Logs"].waitForExistence(timeout: 5))
    XCTAssertTrue(app.staticTexts["No log lines yet. The core records them while it runs."].waitForExistence(timeout: 5))
  }

  @MainActor
  func testSettingsRejectInvalidPortAndRetainSavedValue() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "Connection")
    let port = app.textFields["SOCKS port"]
    XCTAssertTrue(port.waitForExistence(timeout: 5))
    // The number-pad field takes neither the hardware Select All command nor, since iOS 26, the
    // edit menu's Select All after a long press: put the cursor after the value and delete it.
    port.coordinate(withNormalizedOffset: CGVector(dx: 0.95, dy: 0.5)).tap()
    let saved = port.value as? String ?? ""
    XCTAssertEqual(saved, "10890")
    port.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: saved.count) + "0")
    XCTAssertEqual(port.value as? String, "0")
    app.buttons["Save"].tap()
    XCTAssertTrue(app.alerts.firstMatch.waitForExistence(timeout: 10))
    app.alerts.buttons["OK"].tap()
    // Leaving would save the draft, so a value the app refuses takes Back away: Cancel is the way out without it.
    XCTAssertFalse(app.navigationBars["Connection"].buttons["Settings"].exists)
    app.navigationBars["Connection"].buttons["Cancel"].tap()
    settingsCategory(app, "Connection")
    XCTAssertEqual(port.value as? String, "10890")
    for tab in ["Home", "Subscriptions", "Routing", "Settings"] {
      app.tabBars.buttons[tab].tap()
      let attachment = XCTAttachment(screenshot: app.screenshot()); attachment.name = "Light - \(tab)"; attachment.lifetime = .keepAlways; add(attachment)
    }
  }

  @MainActor
  // An iPhone on its side: the tabs sit in a rail at the leading edge and Home shows the connection beside the servers.
  func testLandscapeShowsARailAndSplitsHome() {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1080#Rail%20Server")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    defer { XCUIDevice.shared.orientation = .portrait }
    XCUIDevice.shared.orientation = .landscapeLeft
    let home = app.buttons["rail.0"], connect = app.buttons["connect"], server = app.buttons["server.Rail Server"]
    XCTAssertTrue(home.waitForExistence(timeout: 5), "landscape shows no rail")
    XCTAssertTrue(home.isSelected)
    XCTAssertFalse(app.tabBars.buttons["Subscriptions"].isHittable, "the tab bar stayed beside the rail")
    XCTAssertTrue(server.waitForExistence(timeout: 5))
    XCTAssertLessThan(home.frame.maxX, connect.frame.minX, "the rail is not at the leading edge")
    XCTAssertLessThan(connect.frame.maxX, server.frame.minX, "the connection is not beside the server list")
    XCTAssertLessThan(server.frame.minY, connect.frame.maxY + 200, "the server list starts below the connection")
    XCTAssertTrue(app.buttons["Test visible servers"].isHittable)
    app.buttons["rail.2"].tap()
    XCTAssertTrue(app.navigationBars["Subscriptions"].waitForExistence(timeout: 5))
    XCTAssertTrue(app.buttons["rail.2"].isSelected)
    XCUIDevice.shared.orientation = .portrait
    XCTAssertTrue(app.tabBars.buttons["Subscriptions"].waitForExistence(timeout: 5), "portrait lost the tab bar")
    XCTAssertTrue(app.tabBars.buttons["Subscriptions"].isSelected)
    XCTAssertFalse(app.buttons["rail.0"].exists)
  }
}
