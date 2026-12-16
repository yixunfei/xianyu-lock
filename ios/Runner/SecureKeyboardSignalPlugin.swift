import AVFoundation
import CoreHaptics
import Flutter
import Foundation
import UIKit

final class SecureKeyboardSignalPlugin {
  private static let channelName = "cipher_vault/secure_keyboard_signal"
  private static let protocolVersion = 1
  private static let pulseGap = 0.185
  private static let repeatGap = 0.520

  private var channel: FlutterMethodChannel?
  private var engine: CHHapticEngine?
  private var player: CHHapticPatternPlayer?
  private var lifecycleObservers: [NSObjectProtocol] = []

  func register(binaryMessenger: FlutterBinaryMessenger) {
    channel?.setMethodCallHandler(nil)
    let channel = FlutterMethodChannel(
      name: Self.channelName,
      binaryMessenger: binaryMessenger
    )
    channel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call: call, result: result)
    }
    self.channel = channel
    registerLifecycleObserversIfNeeded()
  }

  deinit {
    cancelPlayback()
    channel?.setMethodCallHandler(nil)
    for observer in lifecycleObservers {
      NotificationCenter.default.removeObserver(observer)
    }
  }

  private func handle(call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "getCapabilities":
      guard hasExactProtocol(call.arguments, keys: ["protocolVersion"]) else {
        result(protocolError())
        return
      }
      result([
        "protocolVersion": Self.protocolVersion,
        "hapticAvailable": CHHapticEngine.capabilitiesForHardware().supportsHaptics,
        "amplitudeControl": CHHapticEngine.capabilitiesForHardware().supportsHaptics,
      ])
    case "playHapticCue":
      play(arguments: call.arguments, result: result)
    case "getPrivateAudioRoute":
      guard hasExactProtocol(call.arguments, keys: ["protocolVersion"]) else {
        result(protocolError())
        return
      }
      result([
        "protocolVersion": Self.protocolVersion,
        "privateAudioRoute": hasPrivateAudioRoute(),
      ])
    case "cancel":
      guard hasExactProtocol(call.arguments, keys: ["protocolVersion"]) else {
        result(protocolError())
        return
      }
      cancelPlayback()
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func play(arguments: Any?, result: @escaping FlutterResult) {
    guard let request = decodePlayRequest(arguments) else {
      result(protocolError())
      return
    }
    guard CHHapticEngine.capabilitiesForHardware().supportsHaptics else {
      result(FlutterError(code: "haptic_unavailable", message: nil, details: nil))
      return
    }
    do {
      cancelPlayback()
      let engine = try CHHapticEngine()
      engine.isAutoShutdownEnabled = true
      try engine.start()
      let pattern = try makePattern(request)
      let player = try engine.makePlayer(with: pattern.pattern)
      try player.start(atTime: CHHapticTimeImmediate)
      self.engine = engine
      self.player = player
      result([
        "protocolVersion": Self.protocolVersion,
        "accepted": true,
        "durationMs": Int((pattern.duration * 1_000).rounded(.up)),
      ])
    } catch {
      cancelPlayback()
      result(FlutterError(code: "haptic_playback_rejected", message: nil, details: nil))
    }
  }

  private func makePattern(_ request: PlayRequest) throws -> (
    pattern: CHHapticPattern,
    duration: TimeInterval
  ) {
    let pulseDuration: TimeInterval
    let intensity: Float
    switch request.strength {
    case "gentle":
      pulseDuration = 0.045
      intensity = 0.35
    case "balanced":
      pulseDuration = 0.072
      intensity = 0.62
    default:
      pulseDuration = 0.105
      intensity = 0.88
    }
    var events: [CHHapticEvent] = []
    var position: TimeInterval = 0
    for repeatIndex in 0..<request.repeats {
      for pulseIndex in 0..<request.cue {
        events.append(
          CHHapticEvent(
            eventType: .hapticContinuous,
            parameters: [
              CHHapticEventParameter(parameterID: .hapticIntensity, value: intensity),
              CHHapticEventParameter(parameterID: .hapticSharpness, value: 0.55),
            ],
            relativeTime: position,
            duration: pulseDuration
          )
        )
        position += pulseDuration
        if pulseIndex + 1 < request.cue {
          position += Self.pulseGap
        }
      }
      if repeatIndex + 1 < request.repeats {
        position += Self.repeatGap
      }
    }
    let maximumGroup = 4 * pulseDuration + 3 * Self.pulseGap
    let fixedDuration = Double(request.repeats) * maximumGroup
      + Double(request.repeats - 1) * Self.repeatGap
    let paddingDuration = fixedDuration - position
    if paddingDuration > 0.001 {
      events.append(
        CHHapticEvent(
          eventType: .hapticContinuous,
          parameters: [
            CHHapticEventParameter(parameterID: .hapticIntensity, value: 0),
            CHHapticEventParameter(parameterID: .hapticSharpness, value: 0),
          ],
          relativeTime: position,
          duration: paddingDuration
        )
      )
    }
    return (try CHHapticPattern(events: events, parameters: []), fixedDuration)
  }

  private func decodePlayRequest(_ arguments: Any?) -> PlayRequest? {
    let expected = Set(["protocolVersion", "cue", "repeats", "strength"])
    guard
      let map = arguments as? [String: Any],
      Set(map.keys) == expected,
      map["protocolVersion"] as? Int == Self.protocolVersion,
      let cue = map["cue"] as? Int,
      (1...4).contains(cue),
      let repeats = map["repeats"] as? Int,
      (1...2).contains(repeats),
      let strength = map["strength"] as? String,
      ["gentle", "balanced", "strong"].contains(strength)
    else {
      return nil
    }
    return PlayRequest(cue: cue, repeats: repeats, strength: strength)
  }

  private func hasPrivateAudioRoute() -> Bool {
    let outputs = AVAudioSession.sharedInstance().currentRoute.outputs
    guard !outputs.isEmpty else {
      return false
    }
    return outputs.allSatisfy { output in
      switch output.portType {
      case .headphones, .bluetoothA2DP, .bluetoothHFP, .bluetoothLE, .hearingAid:
        return true
      default:
        return false
      }
    }
  }

  private func hasExactProtocol(_ arguments: Any?, keys: Set<String>) -> Bool {
    guard let map = arguments as? [String: Any] else {
      return false
    }
    return Set(map.keys) == keys &&
      map["protocolVersion"] as? Int == Self.protocolVersion
  }

  private func cancelPlayback() {
    try? player?.stop(atTime: CHHapticTimeImmediate)
    engine?.stop(completionHandler: nil)
    player = nil
    engine = nil
  }

  private func registerLifecycleObserversIfNeeded() {
    guard lifecycleObservers.isEmpty else {
      return
    }
    let center = NotificationCenter.default
    for name in [
      UIApplication.willResignActiveNotification,
      UIApplication.didEnterBackgroundNotification,
      UIApplication.protectedDataWillBecomeUnavailableNotification,
    ] {
      lifecycleObservers.append(
        center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
          self?.cancelPlayback()
        }
      )
    }
  }

  private func protocolError() -> FlutterError {
    FlutterError(code: "protocol_rejected", message: nil, details: nil)
  }

  private struct PlayRequest {
    let cue: Int
    let repeats: Int
    let strength: String
  }
}
