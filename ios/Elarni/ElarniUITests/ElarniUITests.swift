import XCTest
import UIKit
import Network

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

  @MainActor
  func testMalformedImportKeepsAppUsable() throws {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "not a configuration")
    XCTAssertTrue(app.alerts.firstMatch.waitForExistence(timeout: 10))
    app.alerts.buttons["OK"].tap()
    XCTAssertFalse(app.textViews["importText"].exists)
    importClipboard(app, text: "  \n ")
    XCTAssertTrue(app.alerts.firstMatch.waitForExistence(timeout: 5))
    XCTAssertTrue(app.alerts.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "clipboard is empty")).firstMatch.exists)
    app.alerts.buttons["OK"].tap()
    importClipboard(app, text: "socks://127.0.0.1:1080#Recovered")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 10))
    XCTAssertEqual(app.buttons["selectedServer"].label, "Recovered")
  }

  // App Review 5.4: the data notice covers the app before any use, and Continue dismisses it for good.
  @MainActor
  func testPrivacyNoticeShowsOnceBeforeUse() throws {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString, "--privacy-notice"]
    app.launch()
    XCTAssertTrue(app.staticTexts["privacy.title"].waitForExistence(timeout: 10))
    XCTAssertTrue(app.descendants(matching: .any)["privacy.policy"].exists)
    XCTAssertFalse(app.buttons["import"].isHittable)
    app.buttons["privacy.continue"].tap()
    XCTAssertTrue(app.buttons["import"].waitForExistence(timeout: 5))
    XCTAssertTrue(app.buttons["import"].isHittable)
    app.terminate()
    app.launch()
    XCTAssertTrue(app.buttons["import"].waitForExistence(timeout: 10))
    XCTAssertFalse(app.staticTexts["privacy.title"].exists)
  }

  // A subscription link can be what opens Elarni for the first time: its import question waits for Continue.
  @MainActor
  func testLinkOpenedUnderThePrivacyNoticeAsksAfterContinue() throws {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString, "--privacy-notice"]
    app.launch()
    XCTAssertTrue(app.staticTexts["privacy.title"].waitForExistence(timeout: 10))
    app.open(URL(string: "incy://import/https://127.0.0.1:9/sub")!)
    XCTAssertTrue(app.buttons["privacy.continue"].waitForExistence(timeout: 10))
    sleep(2)
    XCTAssertFalse(app.alerts.firstMatch.exists)
    app.buttons["privacy.continue"].tap()
    XCTAssertTrue(app.alerts["Add this subscription?"].waitForExistence(timeout: 10))
  }

  // A link is asked about by what it adds and from where, with both answers in sight; Cancel adds nothing, Add adds it once.
  @MainActor
  func testALinkIsAskedAboutBeforeItAddsAnything() throws {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    XCTAssertTrue(app.buttons["import"].waitForExistence(timeout: 10))
    let link = URL(string: "incy://import/socks://127.0.0.1:1080#Asked")!
    let alert = app.alerts["Add this server?"]
    app.open(link)
    XCTAssertTrue(alert.waitForExistence(timeout: 10))
    XCTAssertTrue(alert.staticTexts["127.0.0.1\nSOCKS · Asked"].exists, alert.debugDescription)
    XCTAssertTrue(alert.buttons["Cancel"].isHittable)
    alert.buttons["Cancel"].tap()
    XCTAssertTrue(alert.waitForNonExistence(timeout: 5))
    XCTAssertFalse(app.buttons["selectedServer"].waitForExistence(timeout: 2))
    app.open(link)
    XCTAssertTrue(alert.waitForExistence(timeout: 10))
    alert.buttons["Add"].tap()
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 10))
    XCTAssertEqual(app.buttons["selectedServer"].label, "Asked")
    XCTAssertFalse(app.alerts.firstMatch.exists)
  }

  // Home's toolbar refreshes every subscription with a link, beside Import; the user's own servers have none to refresh.
  @MainActor
  func testHomeToolbarRefreshesEverySubscription() throws {
    let feed = try FeedFixture(body: "socks://127.0.0.1:1080#Feed%20First\n")
    defer { feed.stop() }
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1081#Own%20server")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 10))
    let refresh = app.buttons["refreshAllSubscriptions"]
    XCTAssertFalse(refresh.exists, "a list of the user's own servers offers a refresh")
    importClipboard(app, text: "http://127.0.0.1:\(feed.port)/feed")
    let approval = app.alerts["Subscription approval"]
    while approval.waitForExistence(timeout: 5) {
      approval.buttons["Continue"].tap()
      XCTAssertTrue(approval.waitForNonExistence(timeout: 5))
    }
    XCTAssertTrue(app.buttons["server.Feed First"].waitForExistence(timeout: 10))
    XCTAssertTrue(refresh.waitForExistence(timeout: 5))
    XCTAssertEqual(refresh.label, "Refresh all subscriptions")
    XCTAssertLessThan(refresh.frame.maxX, app.buttons["import"].frame.minX)
    // The import's own work ends before the button takes a tap.
    wait(for: [expectation(for: NSPredicate(format: "isEnabled == true"), evaluatedWith: refresh)], timeout: 10)
    let shot = XCTAttachment(screenshot: app.screenshot()); shot.name = "home-refresh-all"; shot.lifetime = .keepAlways; add(shot)
    let downloads = feed.requests
    feed.body = "socks://127.0.0.1:1080#Feed%20First\nsocks://127.0.0.1:1082#Feed%20Second\n"
    refresh.tap()
    // The list is lazy and the new server is last, below the screen.
    let second = app.buttons["server.Feed Second"]
    let deadline = Date().addingTimeInterval(15)
    while !second.exists && Date() < deadline { app.swipeUp() }
    XCTAssertTrue(second.exists, "the button did not refresh the subscription (downloads \(feed.requests - downloads))")
    XCTAssertEqual(feed.requests, downloads + 1)
    XCTAssertFalse(approval.exists, "an approved subscription asked again")
  }

  // A pasted or file import that left servers out says so on its own page, as a subscription does.
  @MainActor
  func testALocalImportNamesTheServersItLeftOut() throws {
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1080#Kept\nunknown://broken")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    app.tabBars.buttons["Subscriptions"].tap()
    // The same menu on Subscriptions; Rename asks for the name.
    app.staticTexts["Local profiles"].firstMatch.press(forDuration: 1)
    XCTAssertTrue(app.buttons["Rename"].waitForExistence(timeout: 5), "Subscriptions has no touch-and-hold menu")
    app.buttons["Rename"].tap()
    XCTAssertTrue(app.alerts["Rename group"].waitForExistence(timeout: 5))
    app.alerts.buttons["Cancel"].tap()
    // Deleting it asks about a group, and names no provider routing: a pasted group has none.
    app.staticTexts["Local profiles"].firstMatch.press(forDuration: 1)
    XCTAssertTrue(app.buttons["Delete group"].waitForExistence(timeout: 5))
    app.buttons["Delete group"].tap()
    let asking = app.staticTexts["Delete this group and its servers?"]
    XCTAssertTrue(asking.waitForExistence(timeout: 5))
    XCTAssertTrue(app.staticTexts["If it contains the selected server, the VPN will disconnect."].exists)
    // As a popover the dialog has no Cancel: a tap outside it keeps the group.
    if app.buttons["Cancel"].exists { app.buttons["Cancel"].tap() } else { app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.75)).tap() }
    XCTAssertTrue(asking.waitForNonExistence(timeout: 5))
    app.staticTexts["Local profiles"].firstMatch.tap()
    let notice = app.staticTexts["Servers not added"]
    XCTAssertTrue(notice.waitForExistence(timeout: 5), "a local import hides the servers it left out")
    XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "1 (unknown)")).firstMatch.exists)
    XCTAssertFalse(app.staticTexts["Device ID"].exists, "a local import shows a provider device ID")
  }

  // Elarni ships no servers, so an empty Home says where one comes from and adds it from there.
  @MainActor
  func testEmptyHomeWalksThroughTheFirstServer() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    let steps = app.staticTexts["Get connected in three steps"]
    XCTAssertTrue(steps.waitForExistence(timeout: 10))
    for text in ["Elarni has no servers of its own", "iOS asks once to allow the VPN configuration"] {
      XCTAssertTrue(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", text)).firstMatch.exists, text)
    }
    XCTAssertTrue(app.buttons["Open file"].exists)
    XCTAssertTrue(app.buttons["Scan QR code"].exists)
    let monitor = addUIInterruptionMonitor(withDescription: "Clipboard permission") { alert in
      let allow = alert.buttons["Allow Paste"]
      guard allow.exists else { return false }
      allow.tap(); return true
    }
    defer { removeUIInterruptionMonitor(monitor) }
    UIPasteboard.general.string = "socks://127.0.0.1:1080#Onboarding"
    let paste = app.buttons["Paste from clipboard"]
    XCTAssertTrue(paste.exists)
    XCTAssertLessThan(paste.frame.height, 60)
    paste.tap()
    let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Allow Paste"]
    if allow.waitForExistence(timeout: 2) { allow.tap() }
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    XCTAssertEqual(app.buttons["selectedServer"].label, "Onboarding")
    XCTAssertFalse(steps.exists)
  }

  // Enter subscription URL takes only a subscription's link: a refused one stays in the field with the reason, Cancel
  // adds nothing, and a subscription whose first download fails stays in Subscriptions to retry.
  @MainActor
  func testEnterSubscriptionURLKeepsTheDraftAndAddsOnlyASubscription() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    let enter = app.buttons.matching(NSPredicate(format: "label == 'Enter subscription URL'")).firstMatch
    XCTAssertTrue(enter.waitForExistence(timeout: 10))
    enter.tap()
    let field = app.textFields["subscriptionURL.field"], add = app.buttons["subscriptionURL.add"]
    XCTAssertTrue(field.waitForExistence(timeout: 5))
    XCTAssertFalse(add.isEnabled)
    field.tap()
    field.typeText("http://127.0.0.1:8080")
    add.tap()
    let error = app.staticTexts["subscriptionURL.error"]
    XCTAssertTrue(error.waitForExistence(timeout: 5))
    XCTAssertTrue(error.label.contains("not a subscription link"), error.label)
    XCTAssertEqual(field.value as? String, "http://127.0.0.1:8080")
    app.buttons["Cancel"].tap()
    XCTAssertTrue(field.waitForNonExistence(timeout: 5))
    XCTAssertTrue(app.staticTexts["Get connected in three steps"].exists)

    // From the Import menu.
    app.buttons["import"].tap()
    let item = app.buttons.matching(NSPredicate(format: "identifier == 'link' AND label == 'Enter subscription URL'")).firstMatch
    XCTAssertTrue(item.waitForExistence(timeout: 5))
    item.tap()
    XCTAssertTrue(field.waitForExistence(timeout: 5))
    XCTAssertFalse(add.isEnabled, "the last draft came back")
    field.tap()
    field.typeText("https://typed-link.invalid/feed")
    add.tap()
    XCTAssertTrue(field.waitForNonExistence(timeout: 10))
    let alert = app.alerts["Couldn’t complete the operation"]
    XCTAssertTrue(alert.waitForExistence(timeout: 15))
    alert.buttons["OK"].tap()
    app.tabBars.buttons["Subscriptions"].tap()
    // iPhone names a subscription that never downloaded by its place in the list.
    let kept = app.buttons.matching(NSPredicate(format: "label CONTAINS '0 servers' AND label CONTAINS 'Last update failed'"))
    XCTAssertTrue(kept.firstMatch.waitForExistence(timeout: 5))
    XCTAssertEqual(kept.count, 1)
  }

  // New server adds the one server typed into its form, with nothing downloaded: a field the core refuses stays named
  // with the draft, and Add stores the server as a pasted link would.
  @MainActor
  func testNewServerAddsOneTypedServer() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    let start = app.buttons.matching(NSPredicate(format: "label == 'New server'")).firstMatch
    XCTAssertTrue(start.waitForExistence(timeout: 10))
    start.tap()
    let add = app.buttons["newServer.add"], host = app.textFields["newServer.host"]
    XCTAssertTrue(add.waitForExistence(timeout: 5))
    add.tap()
    let error = app.staticTexts["newServer.error"]
    XCTAssertTrue(error.waitForExistence(timeout: 5))
    XCTAssertTrue(error.label.contains("Address") && error.label.contains("Required"), error.label)
    // The UUID is a secret: it is typed into a masked field.
    XCTAssertTrue(app.secureTextFields["newServer.id"].exists)
    app.textFields["newServer.name"].tap()
    app.textFields["newServer.name"].typeText("Typed server")
    host.tap()
    host.typeText("127.0.0.1")
    XCTAssertFalse(error.exists, "editing clears the reason")
    app.textFields["newServer.port"].tap()
    app.textFields["newServer.port"].typeText("8443")
    app.secureTextFields["newServer.id"].tap()
    app.secureTextFields["newServer.id"].typeText("00000000-0000-4000-8000-000000000001")
    add.tap()
    XCTAssertTrue(add.waitForNonExistence(timeout: 10))
    // It is the selected server on Home, in the local group a pasted link joins.
    XCTAssertTrue(app.staticTexts["Typed server"].firstMatch.waitForExistence(timeout: 10))
    app.tabBars.buttons["Subscriptions"].tap()
    let local = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Local profiles' AND label CONTAINS '1 server'"))
    XCTAssertTrue(local.firstMatch.waitForExistence(timeout: 5))
  }

  // With no routing profile yet, a subscription's routing choice offers New profile, which asks only for a name; its
  // Create adds one profile that the choice then lists, without assigning it.
  @MainActor
  func testEmptyRoutingChoiceOffersNewProfile() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    XCTAssertTrue(app.buttons["import"].waitForExistence(timeout: 10))
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    app.tabBars.buttons["Subscriptions"].tap()
    let group = app.buttons.matching(NSPredicate(format: "label CONTAINS %@", "Local profiles")).firstMatch
    XCTAssertTrue(group.waitForExistence(timeout: 5))
    group.tap()
    let create = app.buttons["subscription.newRoutingProfile"]
    reveal(create, in: app)
    create.tap()
    let confirm = app.alerts["New profile"].buttons["Create"]
    XCTAssertTrue(confirm.waitForExistence(timeout: 5))
    confirm.tap()
    XCTAssertTrue(create.waitForNonExistence(timeout: 10), "the new profile did not replace New profile")
    // The choice now offers it and still says the subscription uses none.
    let choice = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Routing profile'")).firstMatch
    waitUntilEnabled(choice)
    XCTAssertTrue(choice.label.contains("App default"), choice.label)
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
  func testRoutingStructuredAndJSONEditorsPreserveRules() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    app.tabBars.buttons["Routing"].tap()
    app.buttons["New profile"].tap()
    // New profile asks only for a name; nothing is created without one.
    let alert = app.alerts["New profile"]
    let name = alert.textFields["Profile name"]
    XCTAssertTrue(name.waitForExistence(timeout: 5))
    XCTAssertEqual(name.value as? String, "My routing")
    name.coordinate(withNormalizedOffset: CGVector(dx: 0.98, dy: 0.5)).tap()
    name.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: "My routing".count))
    XCTAssertFalse(alert.buttons["Create"].isEnabled)
    name.typeText("Acceptance rules")
    alert.buttons["Create"].tap()
    // The Routing page stays and shows the new profile; its rules are not opened.
    let picker = app.buttons["routing.picker"]
    XCTAssertTrue(picker.waitForExistence(timeout: 10))
    XCTAssertFalse(app.buttons["Advanced"].exists)
    XCTAssertTrue(picker.label.contains("Acceptance rules"), picker.label)
    routingAction(app, "Edit JSON")
    let json = app.textViews["Routing JSON"]
    XCTAssertTrue(json.waitForExistence(timeout: 5))
    let source = "{\"Name\":\"Acceptance rules\",\"GlobalProxy\":true,\"RemoteDNSType\":\"DoU\",\"RemoteDNSIP\":\"1.1.1.1\",\"DomesticDNSType\":\"DoU\",\"DomesticDNSIP\":\"1.1.1.1\",\"BlockSites\":[\"example.invalid\"],\"DnsHosts\":{\"fixture.test\":\"192.0.2.10\"}}"
    replace(json, text: source)
    app.buttons["Save"].tap()
    XCTAssertTrue(app.descendants(matching: .any)["routing.chip.example.invalid"].waitForExistence(timeout: 10), "the path does not show the saved rule")
    routingAction(app, "Edit routing and DNS")
    // The page's DNS card is under the sheet: the editor's segment.
    app.segmentedControls.buttons["DNS"].tap()
    let host = app.textFields["Hostname"]
    for _ in 0..<6 where !host.isHittable { app.swipeUp() }
    XCTAssertTrue(host.isHittable)
    XCTAssertEqual(host.value as? String, "fixture.test")
    XCTAssertEqual(app.textFields["Address"].value as? String, "192.0.2.10")
    app.buttons["Save"].tap()
    routingAction(app, "Edit JSON")
    XCTAssertTrue(json.waitForExistence(timeout: 5))
    let saved = try XCTUnwrap((json.value as? String)?.data(using: .utf8))
    let object = try XCTUnwrap(JSONSerialization.jsonObject(with: saved) as? [String: Any])
    XCTAssertEqual(object["BlockSites"] as? [String], ["example.invalid"])
    XCTAssertEqual(object["DnsHosts"] as? [String: String], ["fixture.test": "192.0.2.10"])
    app.buttons["Cancel"].tap()
    app.terminate(); app.launch()
    app.tabBars.buttons["Routing"].tap()
    // No server runs it, so after a restart the picker offers it.
    XCTAssertTrue(picker.waitForExistence(timeout: 10))
    picker.tap()
    let profile = app.buttons.matching(NSPredicate(format: "label CONTAINS %@", "Acceptance rules")).firstMatch
    XCTAssertTrue(profile.waitForExistence(timeout: 10))
    profile.tap()
    XCTAssertTrue(app.descendants(matching: .any)["routing.chip.example.invalid"].waitForExistence(timeout: 10))
    let attachment = XCTAttachment(screenshot: app.screenshot()); attachment.name = "Routing profiles"; attachment.lifetime = .keepAlways; add(attachment)
  }

  /// A routing profile with site rules, in the order the groups run (Block, Direct, Proxy). Lists are not read.
  private static let pathProfile = "{\"Name\":\"Path rules\",\"RouteOrder\":\"block-direct-proxy\",\"GlobalProxy\":true,\"RemoteDNSType\":\"DoU\",\"RemoteDNSIP\":\"1.1.1.1\",\"DomesticDNSType\":\"DoU\",\"DomesticDNSIP\":\"1.1.1.1\",\"BlockSites\":[\"geosite:category-ads-all\",\"keyword:tracker\"],\"DirectSites\":[\"domain:ru\",\"geosite:category-ru\",\"full:intranet.example\"],\"ProxySites\":[\"geosite:youtube\",\"geosite:telegram\",\"domain:example.com\"]}"

  // The Routing tab is the path a connection takes: the steps in order, each group's chips in order; a checked
  // site gives one answer, marks its rule and dims the rest; clearing the check restores the path.
  @MainActor
  func testRoutingPathShowsStepsAndChecksASite() throws {
    try routingPath(language: nil, words: RoutingWords(answer: "May stop at step 2:", rule: "All .ru sites", duplicate: "Duplicate", turnedOff: "is turned off"))
  }

  @MainActor
  func testRoutingPathInRussian() throws {
    try routingPath(language: "ru", words: RoutingWords(answer: "Может остановиться на шаге 2:", rule: "Все сайты .ru", duplicate: "Дублировать", turnedOff: "выключен"))
  }

  private struct RoutingWords { let answer, rule, duplicate, turnedOff: String }

  @MainActor
  private func routingPath(language: String?, words: RoutingWords) throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString] + (language.map { ["-AppleLanguages", "(\($0))", "-AppleLocale", "\($0)_RU"] } ?? [])
    app.launch()
    let suffix = language ?? "en"
    func shot(_ name: String) {
      let image = XCTAttachment(screenshot: app.screenshot()); image.name = "routing-\(name)-\(suffix)"; image.lifetime = .keepAlways; add(image)
    }
    func element(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id] }
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture", importLabel: language == "ru" ? "Вставить из буфера обмена" : "Paste from clipboard")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    // The tab opens on an imported profile; the subscription runs none until it is used for it.
    importClipboard(app, text: Self.pathProfile, importLabel: language == "ru" ? "Вставить из буфера обмена" : "Paste from clipboard")
    let picker = app.buttons["routing.picker"]
    XCTAssertTrue(picker.waitForExistence(timeout: 15))
    XCTAssertTrue(picker.label.contains("Path rules"), picker.label)
    let viewing = element("routing.viewing")
    XCTAssertTrue(viewing.waitForExistence(timeout: 5), "the strip does not say the subscription runs another profile")
    tapWhenEnabled(app.buttons["routing.use"])
    XCTAssertTrue(viewing.waitForNonExistence(timeout: 10))
    // The bar's icons draw in Import's color, not the accent.
    let refresh = app.buttons["routing.refresh"]
    expectation(for: NSPredicate(format: "isEnabled == true"), evaluatedWith: refresh)
    waitForExpectations(timeout: 10)
    let screen = app.screenshot().image
    let ink = [app.buttons["import"], refresh, app.buttons["routing.actions"]].map { darkestPixel(in: $0.frame, of: screen) }
    for color in ink.dropFirst() {
      XCTAssertLessThan(zip(color, ink[0]).map { abs($0 - $1) }.max() ?? 0, 6, "toolbar ink differs: \(ink)")
    }
    let network = element("routing.step.network"), rules = element("routing.step.rules"), other = element("routing.step.other")
    XCTAssertTrue(element("routing.chip.domain:ru").waitForExistence(timeout: 10), "the rules show no chips")
    // Steps in order, then DNS.
    XCTAssertLessThan(network.frame.minY, rules.frame.minY)
    XCTAssertLessThan(rules.frame.minY, other.frame.minY)
    XCTAssertLessThan(other.frame.minY, element("routing.dns").frame.minY)
    // Groups in the order they run, and chips in their order: named lists and labels before single sites.
    let block = element("routing.lane.block"), direct = element("routing.lane.direct"), proxy = element("routing.lane.proxy")
    XCTAssertLessThan(block.frame.minY, direct.frame.minY)
    XCTAssertLessThan(direct.frame.minY, proxy.frame.minY)
    let tld = element("routing.chip.domain:ru"), list = element("routing.chip.geosite:category-ru"), site = element("routing.chip.full:intranet.example")
    XCTAssertTrue(tld.label.contains(words.rule), tld.label)
    XCTAssertTrue(list.exists)
    XCTAssertTrue(tld.frame.minY < list.frame.minY || tld.frame.minX < list.frame.minX, "chips out of order")
    if site.exists {
      XCTAssertTrue(list.frame.minY < site.frame.minY || list.frame.minX < site.frame.minX, "a single site comes before a list")
    } else {
      // Longer words fill two rows sooner: the last chip folds into "N more".
      XCTAssertTrue(direct.descendants(matching: .any)["routing.more"].exists, "a chip is missing without \"N more\"")
    }
    XCTAssertTrue(direct.frame.contains(CGPoint(x: tld.frame.midX, y: tld.frame.midY)), "domain:ru is not in Direct")
    shot("path")

    // A site: one answer, its rule ringed, the other steps, groups and chips dimmed.
    let search = app.searchFields.firstMatch
    XCTAssertTrue(search.waitForExistence(timeout: 5))
    search.tap()
    search.typeText("www.example.ru")
    let answer = element("routing.check.answer")
    waitForAnswer(answer, words.answer, words.rule)
    XCTAssertEqual(app.descendants(matching: .any).matching(identifier: "routing.check.answer").count, 1, "more than one answer")
    for id in ["routing.step.rules.stop", "routing.step.network.dim", "routing.step.other.dim", "routing.lane.block.dim",
               "routing.lane.proxy.dim", "routing.lane.direct", "routing.chip.domain:ru.ring", "routing.chip.geosite:category-ru.dim"] {
      XCTAssertTrue(element(id).waitForExistence(timeout: 5), id)
    }
    // Hide the keyboard for the picture; the check stays.
    search.typeText("\n")
    XCTAssertTrue(answer.exists)
    shot("check")
    // Clearing the check restores the path.
    // The field's own clear button.
    search.buttons.firstMatch.tap()
    XCTAssertEqual(search.value as? String ?? "", search.placeholderValue ?? "")
    XCTAssertTrue(answer.waitForNonExistence(timeout: 5))
    for id in ["routing.step.rules", "routing.step.network", "routing.lane.block", "routing.chip.domain:ru", "routing.chip.geosite:category-ru"] {
      XCTAssertTrue(element(id).waitForExistence(timeout: 5), id)
    }
    XCTAssertFalse(element("routing.step.rules.stop").exists)
    // Leave the search, so the toolbar is back.
    let close = app.buttons.matching(NSPredicate(format: "label IN %@", ["Close", "Cancel", "Закрыть", "Отменить", "Отмена"])).firstMatch
    XCTAssertTrue(close.waitForExistence(timeout: 5))
    close.tap()

    // The picker lists the profile, and the menu its actions.
    picker.tap()
    let item = app.collectionViews.buttons.matching(NSPredicate(format: "label BEGINSWITH %@", "Path rules")).firstMatch
    XCTAssertTrue(item.waitForExistence(timeout: 5), "the picker does not list the profile")
    shot("picker")
    item.tap()
    app.buttons["routing.actions"].tap()
    let duplicate = app.buttons[words.duplicate]
    XCTAssertTrue(duplicate.waitForExistence(timeout: 5))
    shot("menu")
    // The copy is shown, but the subscription still runs the original: the page says so.
    duplicate.tap()
    XCTAssertTrue(viewing.waitForExistence(timeout: 10))
    XCTAssertTrue(picker.label.contains("Path rules Copy"), picker.label)
    XCTAssertTrue(app.buttons["routing.use"].exists && app.buttons["routing.back"].exists)
    shot("viewing")
    // Turned off, its rules apply nowhere and the path shows none.
    let enabled = app.switches["routing.enabled"]
    XCTAssertTrue(enabled.waitForExistence(timeout: 5))
    // A toggle's label takes a tap at its centre; the switch is at the trailing edge.
    enabled.coordinate(withNormalizedOffset: CGVector(dx: 0.95, dy: 0.5)).tap()
    let off = app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", words.turnedOff)).firstMatch
    XCTAssertTrue(off.waitForExistence(timeout: 10))
    XCTAssertFalse(element("routing.chip.domain:ru").exists)
    shot("off")
    app.buttons["routing.back"].tap()
    XCTAssertTrue(viewing.waitForNonExistence(timeout: 5))
    XCTAssertTrue(element("routing.chip.domain:ru").waitForExistence(timeout: 10))
  }

  // The rules editor, pushed from the Rules card: "+ Add" explains a typed rule and adds it to its group, the change
  // bar counts it and undoes it line by line, a chip's sheet moves its rule to another group, Back with changes
  // asks first, and Save puts the rules on the path.
  @MainActor
  func testRoutingEditorAddsUndoesMovesAndSaves() throws {
    try routingEditor(language: nil, words: EditorWords(explain: "example.org and its subdomains.", oneChange: "1 change", twoChanges: "2 changes",
      proxy: "Proxy", direct: "Direct", discard: "Discard", answer: "May stop at step 2:", dns: "DNS", advanced: "Advanced", rules: "Rules"))
  }

  @MainActor
  func testRoutingEditorInRussian() throws {
    try routingEditor(language: "ru", words: EditorWords(explain: "example.org и его поддомены.", oneChange: "1 изменение", twoChanges: "2 изменения",
      proxy: "Прокси", direct: "Напрямую", discard: "Не сохранять", answer: "Может остановиться на шаге 2:", dns: "DNS", advanced: "Дополнительно", rules: "Правила"))
  }

  private struct EditorWords { let explain, oneChange, twoChanges, proxy, direct, discard, answer, dns, advanced, rules: String }

  @MainActor
  private func routingEditor(language: String?, words: EditorWords) throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString] + (language.map { ["-AppleLanguages", "(\($0))", "-AppleLocale", "\($0)_RU"] } ?? [])
    app.launch()
    let suffix = language ?? "en"
    func shot(_ name: String) {
      let image = XCTAttachment(screenshot: app.screenshot()); image.name = "routing-editor-\(name)-\(suffix)"; image.lifetime = .keepAlways; add(image)
    }
    func element(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id] }
    func reach(_ item: XCUIElement) {
      XCTAssertTrue(item.waitForExistence(timeout: 10), item.description)
      for _ in 0..<6 where !item.isHittable { app.swipeUp() }
      XCTAssertTrue(item.isHittable, item.description)
    }
    let importLabel = language == "ru" ? "Вставить из буфера обмена" : "Paste from clipboard"
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture", importLabel: importLabel)
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    importClipboard(app, text: Self.pathProfile, importLabel: importLabel)
    XCTAssertTrue(app.buttons["routing.use"].waitForExistence(timeout: 15))
    tapWhenEnabled(app.buttons["routing.use"])
    XCTAssertTrue(element("routing.chip.domain:ru").waitForExistence(timeout: 10))

    // The Rules card opens the editor on its Rules tab.
    element("routing.step.rules.open").tap()
    let addDirect = app.buttons["routing.editor.add.direct"]
    func addToDirect() {
      reach(addDirect)
      // A row that does something has its title translated.
      if language == "ru" { XCTAssertEqual(addDirect.label, "Добавить") }
      addDirect.tap()
      let field = element("routing.add.field")
      XCTAssertTrue(field.waitForExistence(timeout: 5))
      field.tap()
      field.typeText("domain:example.org")
      let explain = element("routing.add.explain")
      XCTAssertTrue(explain.waitForExistence(timeout: 5), "the typed rule is not explained")
      XCTAssertEqual(explain.label, words.explain)
    }
    addToDirect()
    shot("add")
    app.buttons["routing.add.confirm"].tap()
    let added = app.buttons["routing.editor.chip.direct.domain:example.org"]
    XCTAssertTrue(added.waitForExistence(timeout: 5), "the rule is not in Direct")
    let bar = app.buttons["routing.changes"]
    XCTAssertTrue(bar.waitForExistence(timeout: 5))
    XCTAssertTrue(bar.label.contains(words.oneChange), bar.label)

    // The change list undoes the line; with nothing left the bar goes.
    bar.tap()
    let undo = app.buttons["routing.change.0.undo"]
    XCTAssertTrue(undo.waitForExistence(timeout: 5))
    undo.tap()
    XCTAssertTrue(bar.waitForNonExistence(timeout: 5), "the change was not undone")
    XCTAssertFalse(added.exists)

    addToDirect()
    app.buttons["routing.add.confirm"].tap()
    XCTAssertTrue(added.waitForExistence(timeout: 5))
    app.swipeDown(); app.swipeDown()
    shot("rules")
    bar.tap()
    XCTAssertTrue(app.buttons["routing.change.0.undo"].waitForExistence(timeout: 5))
    shot("changes")
    app.swipeDown(velocity: .fast)
    XCTAssertTrue(bar.waitForExistence(timeout: 5))

    // A chip's sheet moves its rule to another group.
    let tracker = app.buttons["routing.editor.chip.block.keyword:tracker"]
    reach(tracker)
    tracker.tap()
    let group = app.segmentedControls["routing.chipSheet.group"]
    XCTAssertTrue(group.waitForExistence(timeout: 5))
    XCTAssertTrue(element("routing.chipSheet.words").waitForExistence(timeout: 5), "the sheet does not say what the rule matches")
    shot("chip")
    group.buttons[words.proxy].tap()
    XCTAssertTrue(app.buttons["routing.editor.chip.proxy.keyword:tracker"].waitForExistence(timeout: 5), "the rule did not move to Proxy")
    XCTAssertFalse(app.buttons["routing.editor.chip.block.keyword:tracker"].exists)
    XCTAssertTrue(bar.label.contains(words.twoChanges), bar.label)

    // The other tabs.
    app.swipeDown(); app.swipeDown()
    app.segmentedControls["routing.editor.section"].buttons[words.dns].tap()
    XCTAssertTrue(element("routing.editor.dns.0").waitForExistence(timeout: 5))
    XCTAssertTrue(element("routing.editor.dns.1").exists)
    shot("dns")
    // Add lookup › System DNS: the network's own DNS first, only for the names typed into it.
    let addLookup = element("routing.editor.dns.addLookup")
    app.swipeUp()
    reach(addLookup)
    shot("dns-add")
    let addSystem = app.buttons["routing.editor.dns.addSystem"]
    // A tap while the list still scrolls only stops it: tap again until the menu is open.
    for _ in 0..<3 where !addSystem.exists {
      addLookup.tap()
      _ = addSystem.waitForExistence(timeout: 3)
    }
    XCTAssertTrue(addSystem.exists, "Add lookup did not open its menu")
    addSystem.tap()
    let systemName = app.textFields["routing.editor.dns.system.add"]
    XCTAssertTrue(systemName.waitForExistence(timeout: 5))
    // The new row is at the top of the list: bring it out from under the bar.
    for _ in 0..<4 where systemName.frame.minY < 200 { app.swipeDown() }
    reach(systemName)
    systemName.tap()
    systemName.typeText("*.internal.lan\n")
    XCTAssertTrue(element("routing.editor.dns.system.*.internal.lan").waitForExistence(timeout: 5))
    shot("dns-system")
    for _ in 0..<4 { app.swipeDown() }
    app.segmentedControls["routing.editor.section"].buttons[words.advanced].tap()
    XCTAssertTrue(element("routing.editor.strategy").waitForExistence(timeout: 5))
    shot("advanced")
    app.segmentedControls["routing.editor.section"].buttons[words.rules].tap()

    // Back with unsaved changes asks first; keeping them stays on the page.
    app.buttons["routing.editor.back"].tap()
    let discard = app.buttons[words.discard]
    XCTAssertTrue(discard.waitForExistence(timeout: 5), "Back left without asking")
    let keep = app.buttons.matching(NSPredicate(format: "label IN %@", ["Cancel", "Отмена"])).firstMatch
    // As a popover the dialog has no Cancel: a tap outside it keeps editing.
    if keep.exists { keep.tap() } else { app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.75)).tap() }
    XCTAssertTrue(discard.waitForNonExistence(timeout: 5))
    XCTAssertTrue(bar.exists, "keeping the changes lost them")

    // Save: the path sends the site to Direct by the new rule.
    app.buttons["routing.editor.save"].tap()
    let search = app.searchFields.firstMatch
    XCTAssertTrue(search.waitForExistence(timeout: 10), "Save did not go back to the path")
    search.tap()
    search.typeText("www.example.org")
    let answer = element("routing.check.answer")
    waitForAnswer(answer, words.answer, words.direct)
    XCTAssertTrue(element("routing.chip.domain:example.org.ring").waitForExistence(timeout: 5), "the saved rule is not on the path")
  }

  /// The page answers while a name is typed, so the first answer can be to half of it: wait for the one to all of it.
  @MainActor
  private func waitForAnswer(_ answer: XCUIElement, _ step: String, _ reason: String) {
    let whole = expectation(for: NSPredicate(format: "exists == true AND label CONTAINS %@ AND label CONTAINS %@", step, reason), evaluatedWith: answer)
    XCTAssertEqual(XCTWaiter().wait(for: [whole], timeout: 10), .completed, answer.exists ? answer.label : "no answer")
  }

  @MainActor
  private func routingAction(_ app: XCUIApplication, _ action: String) {
    let menu = app.buttons["routing.actions"]
    XCTAssertTrue(menu.waitForExistence(timeout: 10))
    tapWhenEnabled(menu)
    XCTAssertTrue(app.buttons[action].waitForExistence(timeout: 5), action)
    app.buttons[action].tap()
  }

  @MainActor
  func testImportedGroupCanBeManagedWithoutRoutingProfiles() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1080#Audit%20fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    app.tabBars.buttons["Subscriptions"].tap()
    let group = app.buttons.matching(NSPredicate(format: "label CONTAINS %@", "Local profiles")).firstMatch
    XCTAssertTrue(group.waitForExistence(timeout: 5))
    group.tap()
    let rename = app.buttons["Rename"]
    reveal(rename, in: app)
    XCTAssertTrue(rename.isEnabled)
    rename.tap()
    let nameField = app.alerts.textFields["Name"]
    XCTAssertTrue(nameField.waitForExistence(timeout: 5))
    replace(nameField, text: "Renamed group")
    app.alerts.buttons["Save"].tap()
    XCTAssertTrue(app.navigationBars["Renamed group"].waitForExistence(timeout: 5))
  }
}

// Xcode's parallel testing gives each simulator clone whole classes, so the UI tests are two classes of about
// equal run time (about 9 minutes each on the self-hosted Mac); the helpers both use are at the end of this file.
final class ElarniSettingsUITests: XCTestCase {
  // A server's page opens its stored Xray JSON. Typed quotes and dashes stay plain, so the JSON stays valid,
  // and Save waits for a change.
  @MainActor
  func testServerConfigurationOpensItsJSON() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    importClipboard(app, text: "socks://127.0.0.1:1080#Config%20fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    app.buttons["selectedServer"].tap()
    let details = app.buttons["details.Config fixture"]
    XCTAssertTrue(details.waitForExistence(timeout: 5))
    reveal(details, in: app)
    details.tap()
    XCTAssertTrue(app.navigationBars["Config fixture"].waitForExistence(timeout: 5))
    let open = app.buttons["server-config"]
    reveal(open, in: app)
    open.tap()
    let editor = app.textViews["server-config-editor"]
    XCTAssertTrue(editor.waitForExistence(timeout: 5))
    let text = try XCTUnwrap(editor.value as? String)
    let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    XCTAssertEqual((object["outbounds"] as? [[String: Any]])?.first?["protocol"] as? String, "socks")
    XCTAssertTrue(text.contains("127.0.0.1"))
    let save = app.buttons["server-config-save"]
    XCTAssertFalse(save.isEnabled)
    let image = XCTAttachment(screenshot: app.screenshot()); image.name = "Server configuration"; image.lifetime = .keepAlways; add(image)
    editor.tap()
    editor.typeText("\"a--b\"")
    XCTAssertTrue((editor.value as? String)?.contains("\"a--b\"") == true, "smart punctuation changed the typed JSON")
    XCTAssertTrue(save.isEnabled)
    app.navigationBars["Configuration"].buttons["Cancel"].tap()
    let discard = app.buttons["Discard"]
    XCTAssertTrue(discard.waitForExistence(timeout: 5))
    discard.tap()
    XCTAssertTrue(editor.waitForNonExistence(timeout: 5))
    XCTAssertTrue(app.navigationBars["Config fixture"].exists)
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

  // Settings › DNS opens Custom DNS with nothing imported: its Save stores the resolvers and chooses them, and the
  // Routing tab's DNS card says which DNS is in force.
  @MainActor
  func testCustomDNSWorksWithoutAServerOrProfile() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "DNS")
    let open = app.buttons["settings.customDNS"]
    XCTAssertTrue(open.waitForExistence(timeout: 5))
    reveal(open, in: app)
    open.tap()
    XCTAssertTrue(app.navigationBars["Custom DNS"].waitForExistence(timeout: 5))
    // Its scope is said before Save, and it has no rules or other tabs.
    XCTAssertTrue(app.descendants(matching: .any)["routing.editor.customScope"].exists)
    XCTAssertFalse(app.segmentedControls["routing.editor.section"].exists)
    let remote = app.textFields["routing.editor.dns.ip.0"]
    XCTAssertTrue(remote.waitForExistence(timeout: 5))
    remote.coordinate(withNormalizedOffset: CGVector(dx: 0.95, dy: 0.5)).tap()
    let saved = remote.value as? String ?? ""
    remote.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: saved.count) + "9.9.9.9")
    app.buttons["routing.editor.save"].tap()
    XCTAssertTrue(app.navigationBars["Custom DNS"].waitForNonExistence(timeout: 10))
    XCTAssertTrue(app.staticTexts["9.9.9.9 · UDP, 1.1.1.1 · UDP"].waitForExistence(timeout: 5))
    app.tabBars.buttons["Routing"].tap()
    XCTAssertTrue(app.staticTexts["Custom DNS, chosen in Settings → DNS."].waitForExistence(timeout: 5))
    XCTAssertTrue(app.descendants(matching: .any)["routing.dns.customSummary"].exists)
    XCTAssertTrue(app.buttons["routing.dns.custom"].exists)
    XCTAssertFalse(app.buttons["routing.dns.editProfile"].exists)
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

  // Strict with a rule that goes Direct: Settings, the Routing page and Home warn. Switch to Standard on Home saves the
  // level, and the warnings go.
  @MainActor
  func testStrictWithADirectRuleWarnsAndOffersStandard() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    func element(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id] }
    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    importClipboard(app, text: #"{"Name":"Direct rules","DirectSites":["domain:example.com"],"RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#)
    XCTAssertTrue(app.buttons["routing.use"].waitForExistence(timeout: 15))
    tapWhenEnabled(app.buttons["routing.use"])
    XCTAssertTrue(element("routing.viewing").waitForNonExistence(timeout: 10))
    XCTAssertFalse(element("routing.strictWarning").exists)
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "Apps & routes")
    let killSwitch = app.buttons["killSwitch"]
    XCTAssertTrue(killSwitch.waitForExistence(timeout: 5))
    killSwitch.tap()
    menuChoice(app, "Strict", forward: true)
    XCTAssertTrue(element("strictDirectWarning").waitForExistence(timeout: 10))
    XCTAssertTrue(app.navigationBars["Apps & routes"].staticTexts["saveStatus"].waitForExistence(timeout: 10))
    app.tabBars.buttons["Routing"].tap()
    XCTAssertTrue(element("routing.strictWarning").waitForExistence(timeout: 10))
    app.tabBars.buttons["Home"].tap()
    let home = element("home.strictDirectWarning")
    XCTAssertTrue(home.waitForExistence(timeout: 10))
    let image = XCTAttachment(screenshot: app.screenshot()); image.name = "Home - Strict with Direct"; image.lifetime = .keepAlways; add(image)
    tapWhenEnabled(app.buttons["home.switchToStandard"])
    XCTAssertTrue(home.waitForNonExistence(timeout: 10))
    app.tabBars.buttons["Routing"].tap()
    XCTAssertTrue(element("routing.strictWarning").waitForNonExistence(timeout: 10))
    app.tabBars.buttons["Settings"].tap()
    XCTAssertTrue(killSwitch.waitForExistence(timeout: 5))
    XCTAssertTrue(killSwitch.label.contains("Standard"), killSwitch.label)
  }

  /// PR 35B: Standard Direct warning on Routing tab and Recent connections screen in Troubleshooting.
  @MainActor
  func testRoutingStandardDirectWarningAndRecentConnections() throws {
    continueAfterFailure = false
    let app = XCUIApplication()
    app.launchArguments = ["--ui-testing", UUID().uuidString]
    app.launch()
    func element(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id] }

    importClipboard(app, text: "socks://127.0.0.1:1080#Fixture")
    XCTAssertTrue(app.buttons["selectedServer"].waitForExistence(timeout: 15))
    importClipboard(app, text: #"{"Name":"Direct rules","DirectSites":["domain:example.com"],"RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#)
    XCTAssertTrue(app.buttons["routing.use"].waitForExistence(timeout: 15))
    tapWhenEnabled(app.buttons["routing.use"])
    XCTAssertTrue(element("routing.chip.domain:example.com").waitForExistence(timeout: 10))

    // Enable Standard kill switch in Settings › Apps & routes -> Routing shows Standard Direct warning.
    app.tabBars.buttons["Settings"].tap()
    settingsCategory(app, "Apps & routes")
    let killSwitch = app.buttons["killSwitch"]
    XCTAssertTrue(killSwitch.waitForExistence(timeout: 5))
    killSwitch.tap()
    menuChoice(app, "Standard", forward: true)
    app.tabBars.buttons["Routing"].tap()
    XCTAssertTrue(element("routing.standardDirectWarning").waitForExistence(timeout: 10))
    XCTAssertFalse(element("routing.strictWarning").exists)

    // Open Settings › System info › Troubleshooting › Recent connections.
    app.tabBars.buttons["Settings"].tap()
    app.navigationBars["Apps & routes"].buttons["Settings"].tap()
    settingsCategory(app, "System info")
    let troubleshoot = app.buttons["Troubleshooting"]
    reveal(troubleshoot, in: app)
    troubleshoot.tap()
    XCTAssertTrue(app.navigationBars["Troubleshooting"].waitForExistence(timeout: 5))
    let recent = app.buttons["support.recentConnections"]
    reveal(recent, in: app)
    recent.tap()
    XCTAssertTrue(app.navigationBars["Recent connections"].waitForExistence(timeout: 10))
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
  private func menuChoice(_ app: XCUIApplication, _ choice: String, forward: Bool) {
    // Native menus virtualize their rows at accessibility text sizes. Use a
    // swipe instead of the press-and-hold gesture used for the server list.
    for _ in 0..<12 where !app.buttons[choice].exists {
      let menu = app.collectionViews.element(boundBy: app.collectionViews.count - 1)
      if forward { menu.swipeUp() } else { menu.swipeDown() }
    }
    if !app.buttons[choice].exists {
      let hierarchy = XCTAttachment(string: app.debugDescription); hierarchy.name = "Menu lookup - \(choice)"; hierarchy.lifetime = .keepAlways; add(hierarchy)
      let screenshot = XCTAttachment(screenshot: app.screenshot()); screenshot.name = "Menu lookup - \(choice)"; screenshot.lifetime = .keepAlways; add(screenshot)
    }
    XCTAssertTrue(app.buttons[choice].exists, "Menu choice \(choice) did not appear")
    app.buttons[choice].tap()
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

// Helpers both UI test classes use.
private extension XCTestCase {
  /// For a control that is off while the app works: what a command changed is on the screen before the command ends.
  @MainActor
  func waitUntilEnabled(_ control: XCUIElement) {
    wait(for: [expectation(for: NSPredicate(format: "isEnabled == true"), evaluatedWith: control)], timeout: 10)
  }

  /// A tap on a control that is still off does nothing.
  @MainActor
  func tapWhenEnabled(_ control: XCUIElement) {
    waitUntilEnabled(control)
    control.tap()
  }

  @MainActor
  func settingsCategory(_ app: XCUIApplication, _ category: String) {
    if !app.navigationBars["Settings"].exists {
      let back = app.navigationBars.buttons["Settings"]
      XCTAssertTrue(back.waitForExistence(timeout: 5), "Missing Settings back button before \(category)")
      back.tap()
    }
    XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 5), "Settings bar missing before \(category)")
    let row = app.buttons["settingsCategory.\(category)"]
    if !row.isHittable {
      let list = app.collectionViews.firstMatch
      let firstCategory = app.buttons["settingsCategory.General"]
      let lastCategory = app.buttons["settingsCategory.Route table"]
      for _ in 0..<4 where !row.isHittable && !lastCategory.isHittable { list.swipeUp() }
      for _ in 0..<12 where !row.isHittable && !firstCategory.isHittable { list.swipeDown() }
      reveal(row, in: app)
    }
    row.tap()
    XCTAssertTrue(app.navigationBars[category].waitForExistence(timeout: 10), "Settings category \(category) did not open")
    XCTAssertTrue(app.navigationBars[category].buttons["Settings"].exists, "Settings back button missing in \(category)")
    XCTAssertTrue(app.tabBars.buttons["Settings"].isSelected, "Settings tab not selected in \(category)")
  }

  func serverFilter(_ app: XCUIApplication, _ filter: String) {
    let segment = app.segmentedControls.buttons[filter]
    if segment.exists { segment.tap() }
    else { app.buttons["serverFilter"].tap(); app.buttons[filter].tap() }
  }

  @MainActor
  func reveal(_ element: XCUIElement, in app: XCUIApplication) {
    let list = app.collectionViews.firstMatch
    for _ in 0..<12 where !element.isHittable {
      list.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.8))
        .press(forDuration: 0.05, thenDragTo: list.coordinate(withNormalizedOffset: CGVector(dx: 0.8, dy: 0.35)), withVelocity: .slow, thenHoldForDuration: 0.2)
    }
    XCTAssertTrue(element.isHittable, "Element did not become hittable: \(element.description)")
  }

  @MainActor
  func importClipboard(_ app: XCUIApplication, text: String, importLabel: String = "Paste from clipboard") {
    let monitor = addUIInterruptionMonitor(withDescription: "Clipboard permission") { alert in
      let allow = alert.buttons["Allow Paste"]
      guard allow.exists else { return false }
      allow.tap(); return true
    }
    defer { removeUIInterruptionMonitor(monitor) }
    UIPasteboard.general.string = text
    tapWhenEnabled(app.buttons["import"])
    // Empty Home also shows "Paste from clipboard" in GettingStarted; match the menu item so the query is unique.
    let item = app.buttons.matching(NSPredicate(format: "identifier == 'doc.on.clipboard' AND label == %@", importLabel)).firstMatch
    XCTAssertTrue(item.waitForExistence(timeout: 5))
    item.tap()
    let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Allow Paste"]
    if allow.waitForExistence(timeout: 2) { allow.tap() }
    XCTAssertFalse(app.textViews["importText"].exists)
  }

  @MainActor
  func assertBrandHeader(_ app: XCUIApplication) {
    let brand = app.images["brand"]
    XCTAssertTrue(brand.waitForExistence(timeout: 5))
    XCTAssertEqual(brand.label, "Elarni")
    let importButton = app.buttons["import"]
    XCTAssertTrue(importButton.exists)
    XCTAssertEqual(brand.frame.midY, importButton.frame.midY, accuracy: 1)
    // Import's visible system capsule is 44 points tall; its accessibility
    // frame excludes the outer padding. Match the artwork to the capsule.
    XCTAssertEqual(brand.frame.height, 44, accuracy: 1)
    XCTAssertLessThan(brand.frame.maxX, importButton.frame.minX)
    XCTAssertFalse(app.staticTexts["Elarni"].exists)
  }

  @MainActor
  func replace(_ field: XCUIElement, text: String) {
    field.tap()
    // Clear existing text deterministically instead of relying solely on triple-tap
    // timing, which can fall back to word selection under slow CI simulators.
    if field.elementType == .textField {
      for _ in 0..<3 {
        let current = (field.value as? String) ?? ""
        if current.isEmpty || current == field.placeholderValue { break }
        field.coordinate(withNormalizedOffset: CGVector(dx: 0.98, dy: 0.5)).tap()
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: current.count))
      }
    } else {
      field.tap(withNumberOfTaps: 3, numberOfTouches: 1)
      field.typeText(XCUIKeyboardKey.delete.rawValue)
      for _ in 0..<3 {
        let remaining = (field.value as? String) ?? ""
        if remaining.isEmpty || remaining == field.placeholderValue { break }
        field.coordinate(withNormalizedOffset: CGVector(dx: 0.98, dy: 0.95)).tap()
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: remaining.count))
      }
    }
    field.typeText(text)
    XCTAssertEqual(field.value as? String, text)
  }
}

/// The darkest pixel inside `frame` (points) of a screenshot as 0-255 RGB: an icon's or label's ink on a light bar.
func darkestPixel(in frame: CGRect, of image: UIImage) -> [Int] {
  guard let source = image.cgImage else { return [255, 255, 255] }
  let scale = CGFloat(source.width) / image.size.width
  let rect = CGRect(x: frame.minX * scale, y: frame.minY * scale, width: frame.width * scale, height: frame.height * scale).integral
  guard let crop = source.cropping(to: rect),
        let context = CGContext(data: nil, width: crop.width, height: crop.height, bitsPerComponent: 8, bytesPerRow: crop.width * 4,
                                space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
  else { return [255, 255, 255] }
  context.draw(crop, in: CGRect(x: 0, y: 0, width: crop.width, height: crop.height))
  guard let data = context.data?.assumingMemoryBound(to: UInt8.self) else { return [255, 255, 255] }
  var best = [255, 255, 255]
  for index in stride(from: 0, to: crop.width * crop.height * 4, by: 4) {
    let pixel = [Int(data[index]), Int(data[index + 1]), Int(data[index + 2])]
    if pixel.reduce(0, +) < best.reduce(0, +) { best = pixel }
  }
  return best
}

/// A subscription feed on loopback for the app under test; its body can change between downloads.
final class FeedFixture: @unchecked Sendable {
  private let listener: NWListener
  private let queue = DispatchQueue(label: "ui-feed-fixture")
  private let lock = NSLock()
  private var current: String
  private var served = 0
  var body: String {
    get { lock.withLock { current } }
    set { lock.withLock { current = newValue } }
  }
  var requests: Int { lock.withLock { served } }
  var port: UInt16 { listener.port?.rawValue ?? 0 }

  init(body: String) throws {
    current = body
    let parameters = NWParameters.tcp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    listener = try NWListener(using: parameters)
    listener.newConnectionHandler = { [self] peer in
      peer.start(queue: queue)
      peer.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [self] data, _, _, _ in
        guard data != nil else { peer.cancel(); return }
        let payload = lock.withLock { served += 1; return Data(current.utf8) }
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: \(payload.count)\r\n\r\n"
        peer.send(content: Data(head.utf8) + payload, completion: .contentProcessed { _ in peer.cancel() })
      }
    }
    let ready = DispatchSemaphore(value: 0)
    listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
    listener.start(queue: queue)
    guard ready.wait(timeout: .now() + 5) == .success else {
      listener.cancel()
      throw NSError(domain: "FeedFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "the feed did not start listening"])
    }
  }

  func stop() { listener.cancel() }
}
