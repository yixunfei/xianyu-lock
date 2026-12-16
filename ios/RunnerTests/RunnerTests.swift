import LocalAuthentication
import XCTest
@testable import Runner

class RunnerTests: XCTestCase {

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
