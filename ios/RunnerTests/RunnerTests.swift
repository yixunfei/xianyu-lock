import LocalAuthentication
import XCTest
@testable import Runner

class RunnerTests: XCTestCase {

  func testInterruptedAttachmentCopyRetainsFailureAndRetriesOnlyPrivateFile() throws {
    typealias Plugin = SecureCommunicationAttachmentSourcePlugin
    let original = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let bytes = Data(repeating: 17, count: 256 * 1024 + 1)
    try bytes.write(to: original, options: .withoutOverwriting)
    defer { try? FileManager.default.removeItem(at: original) }

    for status in ["tooLarge", "cancelled"] {
      let id = UUID().uuidString
      var deletions: [URL] = []
      let sources = Plugin.Sources { target in
        deletions.append(target)
        if deletions.count == 1 { throw CocoaError(.fileWriteNoPermission) }
        try FileManager.default.removeItem(at: target)
      }
      sources.begin(id)
      var reads = 0
      let copy = Plugin.copySource(url: original, id: id, maxBytes: 256 * 1024) {
        reads += 1
        return status == "cancelled" && reads > 1
      }
      let target = try XCTUnwrap(copy.target)
      defer { try? FileManager.default.removeItem(at: target) }
      XCTAssertNotEqual(target, original)
      XCTAssertGreaterThan(try Data(contentsOf: target).count, 0)
      let reply = sources.finish(id, copy: copy, cancelled: false)
      XCTAssertEqual(reply["id"] as? String, id)
      XCTAssertEqual(reply["status"] as? String, status)
      XCTAssertEqual(reply["cleanupPending"] as? Bool, true)
      XCTAssertNil(reply["path"] as? String)
      XCTAssertNil(reply["length"] as? Int64)
      XCTAssertTrue(sources.contains(id))
      XCTAssertTrue(sources.delete("unrelated"))
      XCTAssertEqual(deletions, [target])
      XCTAssertTrue(sources.delete(id))
      XCTAssertFalse(sources.contains(id))
      XCTAssertTrue(sources.delete(id))
      XCTAssertEqual(deletions, [target, target])
      XCTAssertFalse(FileManager.default.fileExists(atPath: target.path))
      XCTAssertEqual(try Data(contentsOf: original), bytes)
    }
  }

  func testCancellationCannotConfirmCleanupBeforeLateCopyCloses() throws {
    typealias Plugin = SecureCommunicationAttachmentSourcePlugin
    let original = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try Data([42]).write(to: original, options: .withoutOverwriting)
    defer { try? FileManager.default.removeItem(at: original) }
    let sources = Plugin.Sources()
    let id = UUID().uuidString
    sources.begin(id)
    XCTAssertFalse(sources.delete(id))
    XCTAssertTrue(sources.contains(id))
    let copy = Plugin.copySource(url: original, id: id, maxBytes: 1) { false }
    let target = try XCTUnwrap(copy.target)
    defer { try? FileManager.default.removeItem(at: target) }
    XCTAssertEqual(copy.status, "selected")
    let reply = sources.finish(id, copy: copy, cancelled: true)
    XCTAssertEqual(reply["status"] as? String, "cancelled")
    XCTAssertNil(reply["cleanupPending"] as? Bool)
    XCTAssertNil(reply["path"] as? String)
    XCTAssertTrue(sources.delete(id))
    XCTAssertFalse(FileManager.default.fileExists(atPath: target.path))
    XCTAssertEqual(try Data(contentsOf: original), Data([42]))
  }

  func testDerivationIdentifiesOnlySupportedBiometry() {
    XCTAssertEqual(PasswordDerivationBiometricPlugin.methodName(.faceID), "faceID")
    XCTAssertEqual(PasswordDerivationBiometricPlugin.methodName(.touchID), "touchID")
    XCTAssertEqual(PasswordDerivationBiometricPlugin.methodName(.none), "unknown")
  }

  func testDerivationDoesNotTreatLockoutOrFallbackAsAuthentication() {
    XCTAssertEqual(PasswordDerivationBiometricPlugin.authenticationFailure(.biometryLockout), "lockedOut")
    XCTAssertEqual(PasswordDerivationBiometricPlugin.authenticationFailure(.biometryNotEnrolled), "notEnrolled")
    XCTAssertEqual(PasswordDerivationBiometricPlugin.authenticationFailure(.userFallback), "cancelled")
    XCTAssertEqual(PasswordDerivationBiometricPlugin.authenticationFailure(.userCancel), "cancelled")
    XCTAssertEqual(PasswordDerivationBiometricPlugin.authenticationFailure(nil), "unavailable")
  }
}
