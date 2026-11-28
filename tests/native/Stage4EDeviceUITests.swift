import XCTest

// Physical-device tests only. Run against the dedicated synthetic bundle, never
// the installed Cvera production app, Safari, personal accounts or device data.
final class Stage4EDeviceUITests: XCTestCase {
  let app = XCUIApplication(bundleIdentifier: "app.cvera.stage4e-acceptance")
  var nativeShareOpen = false
  override func setUpWithError() throws {
    continueAfterFailure = false
    app.launch()
    if let address = ProcessInfo.processInfo.environment["CVERA_STAGE4E_DEVICE_URL"], let url = URL(string: address) {
      if #available(iOS 16.4, *) { app.open(url) }
      else { throw XCTSkip("The physical test client requires iOS16.4 or later") }
    }
    let ready = app.staticTexts["Stage 4E · OFFLINE SYNTHETIC DEVICE TEST"].waitForExistence(timeout: 15)
    if !ready && app.state == .runningForeground {
      let shot=XCTAttachment(screenshot:app.screenshot());shot.name="Synthetic app startup diagnostic";shot.lifetime = .keepAlways;add(shot)
      print("SYNTHETIC_APP_STARTUP_DIAGNOSTIC\n" + app.debugDescription)
    }
    XCTAssertTrue(ready, "Load the validated synthetic bundle; never sign into production")
    let progressGone = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"), object: app.staticTexts["Loading from Metro…"])
    XCTAssertEqual(XCTWaiter.wait(for: [progressGone], timeout: 25), .completed, "Wait for developer progress UI before product acceptance")
  }
  override func tearDownWithError() throws {
    if (testRun?.failureCount ?? 0) > 0 && !nativeShareOpen && app.state == .runningForeground {
      print("SYNTHETIC_APP_FAILURE_HIERARCHY\n" + app.debugDescription)
      evidence("Synthetic app failure diagnostic")
    }
  }
  func control(_ name: String) {
    let button = app.buttons[name].firstMatch
    for _ in 0..<5 where !button.isHittable { app.scrollViews.element(boundBy: 0).swipeLeft() }
    for _ in 0..<10 where !button.isHittable { app.scrollViews.element(boundBy: 0).swipeRight() }
    XCTAssertTrue(button.waitForExistence(timeout: 10)); XCTAssertTrue(button.isHittable); button.tap()
  }
  func reveal(_ element: XCUIElement) {
    for _ in 0..<8 where !element.isHittable { app.swipeUp() }
    XCTAssertTrue(element.isHittable)
  }
  func openCredential() {
    control("Owner session")
    let row = app.otherElements.matching(NSPredicate(format: "label BEGINSWITH %@", "Synthetic Example Employer,")).firstMatch
    XCTAssertTrue(row.waitForExistence(timeout: 15)); row.tap()
    let entry = app.buttons["View issued credential"].firstMatch
    XCTAssertTrue(entry.waitForExistence(timeout: 10)); reveal(entry); entry.tap()
    XCTAssertTrue(app.staticTexts["Your portable credential"].waitForExistence(timeout: 15))
    XCTAssertTrue(app.buttons["Export signed credential"].waitForExistence(timeout: 15))
  }
  func evidence(_ title: String) {
    let screenshot = XCTAttachment(screenshot: app.screenshot()); screenshot.name = title; screenshot.lifetime = .keepAlways; add(screenshot)
  }
  func testNativeNavigationSessionAndErrorBoundaries() throws {
    openCredential(); evidence("Physical issued-credential inspection")
    control("Other account")
    XCTAssertTrue(app.staticTexts["No accessible issued credential is available. A simulated review does not issue a credential."].waitForExistence(timeout: 10))
    XCTAssertFalse(app.buttons["Export signed credential"].exists)
    control("Sign out")
    XCTAssertTrue(app.staticTexts["Sign in to access your credential."].waitForExistence(timeout: 10))
    openCredential()
    control("Service unavailable")
    let row = app.otherElements.matching(NSPredicate(format: "label BEGINSWITH %@", "Synthetic Example Employer,")).firstMatch
    XCTAssertTrue(row.waitForExistence(timeout: 10)); row.tap()
    let entry = app.buttons["View issued credential"].firstMatch; reveal(entry); entry.tap()
    XCTAssertTrue(app.staticTexts["No accessible issued credential is available. A simulated review does not issue a credential."].waitForExistence(timeout: 10))
    XCTAssertFalse(app.buttons["Export signed credential"].exists)
    control("Restore service"); openCredential()
    control("Share failure")
    let exportButton = app.buttons["Export signed credential"].firstMatch; reveal(exportButton); exportButton.tap()
    XCTAssertTrue(app.staticTexts["Export unavailable. Credential unchanged."].waitForExistence(timeout: 10))
    control("Restore sharing"); evidence("Physical restored credential; errors handled")
  }
  func testNativeSharingCancellation() throws {
    openCredential()
    let button = app.buttons["Export signed credential"].firstMatch; reveal(button); nativeShareOpen = true; button.tap()
    // iOS27's sheet is a popover with an outside dismissal region, not a
    // legacy Close button. Inspect only its known container, never recipients.
    nativeShareOpen = true
    XCTAssertTrue(app.otherElements["ActivityListView"].waitForExistence(timeout: 10))
    app.coordinate(withNormalizedOffset: CGVector(dx:0.5,dy:0.2)).tap()
    XCTAssertTrue(app.staticTexts["Export cancelled. Credential unchanged."].waitForExistence(timeout: 10))
    nativeShareOpen = false
    XCTAssertTrue(app.buttons["Export signed credential"].exists)
    evidence("Physical native share cancellation")
  }
  func credentialFetchCount() -> Int {
    let label = app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Local audit:")).firstMatch.label
    let json = String(label.components(separatedBy: "Local audit:").last ?? "")
    let data = json.data(using: .utf8)!
    return ((try? JSONSerialization.jsonObject(with: data)) as? [String: Int])?["credentialSuccess"] ?? -1
  }
  func testNativeRefreshRetrievesCredential() throws {
    openCredential()
    let before = credentialFetchCount()
    XCTAssertGreaterThan(before, 0)
    let refresh = app.buttons["Refresh credential"].firstMatch
    reveal(refresh); refresh.tap()
    let fetched = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in self.credentialFetchCount() == before + 1 }, object: nil)
    XCTAssertEqual(XCTWaiter.wait(for: [fetched], timeout: 10), .completed)
    XCTAssertTrue(app.buttons["Export signed credential"].waitForExistence(timeout: 10))
    evidence("Physical refresh actual credential GET")
  }
  // Operational handoff only; not an additional functional acceptance result.
  // Keep the existing signed fixture, and leave the export control visible.
  func testPrepareFilesHandoff() throws {
    openCredential()
    let button = app.buttons["Export signed credential"].firstMatch
    reveal(button)
    evidence("Physical Files-first export handoff")
  }
  func testNativeAccessibilityAudit() throws {
    openCredential()
    XCTAssertTrue(NSPredicate(format: "exists == false").evaluate(with: app.staticTexts["Loading from Metro…"]) || XCTWaiter.wait(for: [XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"), object: app.staticTexts["Loading from Metro…"])], timeout: 15) == .completed, "Audit the product after developer progress UI clears")
    if #available(iOS 17.0, *) {
      try app.performAccessibilityAudit(for: [.contrast, .hitRegion, .sufficientElementDescription, .textClipped, .dynamicType])
    } else { throw XCTSkip("Native accessibility audit requires iOS17 or later") }
    evidence("Physical accessibility audit")
    let exportButton = app.buttons["Export signed credential"].firstMatch
    reveal(exportButton)
    if #available(iOS 17.0, *) {
      try app.performAccessibilityAudit(for: [.contrast, .hitRegion, .sufficientElementDescription, .textClipped, .dynamicType])
    }
    evidence("Physical export controls accessibility audit")
  }
}
