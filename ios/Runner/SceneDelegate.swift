import Flutter
import UIKit

class SceneDelegate: FlutterSceneDelegate {
  private var privacyCoverView: UIView?
  private var observesScreenCapture = false
  private var sceneIsActive = false

  override func sceneWillResignActive(_ scene: UIScene) {
    sceneIsActive = false
    showPrivacyCover()
    super.sceneWillResignActive(scene)
  }

  override func sceneDidEnterBackground(_ scene: UIScene) {
    sceneIsActive = false
    showPrivacyCover()
    super.sceneDidEnterBackground(scene)
  }

  override func sceneDidBecomeActive(_ scene: UIScene) {
    super.sceneDidBecomeActive(scene)
    sceneIsActive = true
    registerCaptureObserverIfNeeded()
    updatePrivacyCoverForCaptureState()
  }

  deinit {
    if observesScreenCapture {
      NotificationCenter.default.removeObserver(
        self,
        name: UIScreen.capturedDidChangeNotification,
        object: nil
      )
    }
  }

  private func showPrivacyCover() {
    guard let window = self.window else {
      return
    }
    // Hide the Flutter semantics tree while the visual cover is active. This
    // reduces exposure to ordinary assistive tooling; it is not a defense
    // against a controlled OS or jailbreak-level hook.
    window.rootViewController?.view.accessibilityElementsHidden = true
    guard privacyCoverView == nil else {
      return
    }

    let coverView = UIView(frame: window.bounds)
    coverView.backgroundColor = UIColor.systemBackground
    coverView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    coverView.isAccessibilityElement = true
    coverView.accessibilityLabel = "Sensitive content hidden"
    coverView.accessibilityViewIsModal = true
    window.addSubview(coverView)
    privacyCoverView = coverView
  }

  private func hidePrivacyCover() {
    privacyCoverView?.removeFromSuperview()
    privacyCoverView = nil
    window?.rootViewController?.view.accessibilityElementsHidden = false
  }

  private func registerCaptureObserverIfNeeded() {
    guard !observesScreenCapture else {
      return
    }
    NotificationCenter.default.addObserver(
      self,
      selector: #selector(screenCaptureDidChange),
      name: UIScreen.capturedDidChangeNotification,
      object: nil
    )
    observesScreenCapture = true
  }

  @objc private func screenCaptureDidChange(_ notification: Notification) {
    updatePrivacyCoverForCaptureState()
  }

  private func updatePrivacyCoverForCaptureState() {
    if !sceneIsActive || window?.screen.isCaptured == true {
      showPrivacyCover()
    } else {
      hidePrivacyCover()
    }
  }
}
