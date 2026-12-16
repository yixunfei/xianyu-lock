import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

import '../secure_keyboard_signal/secure_keyboard_audio_cue.dart';
import 'secure_keyboard_challenge.dart';
import 'secure_keyboard_diagnostics.dart';
import 'secure_keyboard_policy.dart';
import 'secure_keyboard_private_audio_player.dart';
import 'secure_keyboard_private_audio_route.dart';
import 'secure_keyboard_signal_models.dart';

SecureKeyboardSignalEmitter createSecureKeyboardSignalEmitter() {
  return PlatformSecureKeyboardSignalEmitter();
}

final class PlatformSecureKeyboardSignalEmitter
    implements SecureKeyboardSignalEmitter {
  PlatformSecureKeyboardSignalEmitter({
    MethodChannel? channel,
    SecureKeyboardSignalHostPlatform? hostPlatform,
    Duration platformTimeout = _defaultPlatformTimeout,
    SecureKeyboardPrivateAudioRouteVerifier? privateAudioRouteVerifier,
  }) : _channel =
           channel ?? const MethodChannel(secureKeyboardSignalChannelName),
       _hostPlatform = hostPlatform ?? _currentHostPlatform(),
       _platformTimeout = platformTimeout {
    if (platformTimeout <= Duration.zero) {
      throw ArgumentError.value(platformTimeout, 'platformTimeout');
    }
    _privateAudioRouteVerifier =
        privateAudioRouteVerifier ??
        SecureKeyboardPrivateAudioRouteVerifier(
          _channel,
          protocol: _hostPlatform == SecureKeyboardSignalHostPlatform.windows
              ? SecureKeyboardPrivateAudioRouteProtocol.windowsBoundV1
              : SecureKeyboardPrivateAudioRouteProtocol.mobileV1,
          timeout: _hostPlatform == SecureKeyboardSignalHostPlatform.windows
              ? secureKeyboardPrivateAudioRuntimeRouteTimeout
              : const Duration(milliseconds: 500),
        );
  }

  static const int _protocolVersion = 1;
  static const Duration _defaultPlatformTimeout = Duration(seconds: 3);
  static PlatformSecureKeyboardSignalEmitter? _processPlaybackOwner;

  final MethodChannel _channel;
  final SecureKeyboardSignalHostPlatform _hostPlatform;
  final Duration _platformTimeout;
  late final SecureKeyboardPrivateAudioRouteVerifier _privateAudioRouteVerifier;
  SecureKeyboardPrivateAudioPlayer? _privateAudioPlayer;
  SecureKeyboardSideChannelConfig? _probedConfig;
  SecureKeyboardSignalCapability? _capability;
  Timer? _hapticCompletionTimer;
  Completer<void>? _hapticCompletion;
  bool _playbackInProgress = false;
  bool _nativeHapticActive = false;
  bool _disposed = false;

  @override
  Future<SecureKeyboardSignalCapability> probe(
    SecureKeyboardSideChannelConfig config,
  ) async {
    SecureKeyboardDiagnostics.record(
      SecureKeyboardDiagnosticEvent.signalProbeStarted,
    );
    if (_disposed) {
      const capability = SecureKeyboardSignalCapability.unavailable(
        SecureKeyboardSignalFailure.playbackRejected,
      );
      _recordCapability(capability);
      return capability;
    }
    final requested = _requestedChannel(config.signalMode, _hostPlatform);
    if (requested != SecureKeyboardSignalChannel.privateAudio &&
        _probedConfig == config &&
        _capability != null) {
      final capability = _capability!;
      _recordCapability(capability);
      return capability;
    }
    final capability = await _probeUncached(config);
    if (_disposed) {
      _invalidateCapability();
      const rejected = SecureKeyboardSignalCapability.unavailable(
        SecureKeyboardSignalFailure.playbackRejected,
      );
      _recordCapability(rejected);
      return rejected;
    }
    if (capability.available &&
        requested != SecureKeyboardSignalChannel.privateAudio) {
      _probedConfig = config;
      _capability = capability;
    } else {
      _invalidateCapability();
    }
    _recordCapability(capability);
    return capability;
  }

  Future<SecureKeyboardSignalCapability> _probeUncached(
    SecureKeyboardSideChannelConfig config,
  ) async {
    final requested = _requestedChannel(config.signalMode, _hostPlatform);
    if (requested == SecureKeyboardSignalChannel.unavailable) {
      return const SecureKeyboardSignalCapability.unavailable(
        SecureKeyboardSignalFailure.unsupportedPlatform,
      );
    }
    if (requested == SecureKeyboardSignalChannel.privateAudio) {
      if (!config.privateAudioAcknowledged) {
        return const SecureKeyboardSignalCapability.unavailable(
          SecureKeyboardSignalFailure.privateAudioNotAcknowledged,
        );
      }
      return _privateAudioRouteVerifier.probe(config);
    }
    try {
      final raw = await _channel
          .invokeMethod<Object?>('getCapabilities', <String, Object?>{
            'protocolVersion': _protocolVersion,
          })
          .timeout(_platformTimeout);
      return _decodeCapabilities(raw);
    } on TimeoutException {
      return const SecureKeyboardSignalCapability.unavailable(
        SecureKeyboardSignalFailure.capabilityTimedOut,
      );
    } on PlatformException catch (error) {
      return SecureKeyboardSignalCapability.unavailable(
        _platformSignalFailure(error, capabilityProbe: true),
      );
    } on MissingPluginException {
      return const SecureKeyboardSignalCapability.unavailable(
        SecureKeyboardSignalFailure.platformProtocolRejected,
      );
    } on Object {
      return const SecureKeyboardSignalCapability.unavailable(
        SecureKeyboardSignalFailure.platformProtocolRejected,
      );
    }
  }

  @override
  Future<void> emit(
    SecureKeyboardChallenge challenge,
    SecureKeyboardSideChannelConfig config,
  ) async {
    if (_disposed ||
        _playbackInProgress ||
        _processPlaybackOwner != null ||
        challenge.cue < 1 ||
        challenge.cue > config.layerCount) {
      throw const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.playbackRejected,
      );
    }
    _playbackInProgress = true;
    _processPlaybackOwner = this;
    try {
      final capability = await probe(config);
      if (_disposed || !capability.available) {
        throw SecureKeyboardSignalException(
          capability.failure ?? SecureKeyboardSignalFailure.playbackRejected,
        );
      }
      SecureKeyboardDiagnostics.record(
        SecureKeyboardDiagnosticEvent.signalPlaybackStarted,
        channel: capability.channel,
      );
      switch (capability.channel) {
        case SecureKeyboardSignalChannel.haptic:
          await _emitHaptic(challenge, config);
        case SecureKeyboardSignalChannel.privateAudio:
          await _emitPrivateAudio(challenge, config);
        case SecureKeyboardSignalChannel.unavailable:
          throw const SecureKeyboardSignalException(
            SecureKeyboardSignalFailure.playbackRejected,
          );
      }
      SecureKeyboardDiagnostics.record(
        SecureKeyboardDiagnosticEvent.signalPlaybackCompleted,
        channel: capability.channel,
      );
    } on SecureKeyboardSignalException catch (error) {
      _invalidateCapability();
      SecureKeyboardDiagnostics.record(
        SecureKeyboardDiagnosticEvent.signalPlaybackFailed,
        failure: error.failure,
      );
      rethrow;
    } on Object {
      _invalidateCapability();
      SecureKeyboardDiagnostics.record(
        SecureKeyboardDiagnosticEvent.signalPlaybackFailed,
        failure: SecureKeyboardSignalFailure.playbackRejected,
      );
      rethrow;
    } finally {
      _playbackInProgress = false;
      if (identical(_processPlaybackOwner, this)) {
        _processPlaybackOwner = null;
      }
    }
  }

  Future<void> _emitHaptic(
    SecureKeyboardChallenge challenge,
    SecureKeyboardSideChannelConfig config,
  ) async {
    var completed = false;
    _nativeHapticActive = true;
    try {
      final raw = await _channel
          .invokeMethod<Object?>('playHapticCue', <String, Object?>{
            'protocolVersion': _protocolVersion,
            'cue': challenge.cue,
            'repeats': config.signalRepeats,
            'strength': config.hapticStrength.name,
          })
          .timeout(_platformTimeout);
      final duration = _decodePlaybackDuration(raw);
      await _waitForHapticCompletion(duration);
      if (_disposed) {
        throw const SecureKeyboardSignalException(
          SecureKeyboardSignalFailure.playbackRejected,
        );
      }
      completed = true;
    } on SecureKeyboardSignalException {
      rethrow;
    } on TimeoutException {
      throw const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.playbackTimedOut,
      );
    } on PlatformException catch (error) {
      throw SecureKeyboardSignalException(
        _platformSignalFailure(error, capabilityProbe: false),
      );
    } on MissingPluginException {
      throw const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.platformProtocolRejected,
      );
    } on Object {
      throw const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.playbackRejected,
      );
    } finally {
      if (!completed && _nativeHapticActive) {
        await _cancelNativeHapticBestEffort();
      }
      _completeHapticWait();
      _nativeHapticActive = false;
    }
  }

  Future<void> _waitForHapticCompletion(Duration duration) {
    if (_disposed) {
      return Future<void>.value();
    }
    final completion = Completer<void>();
    _hapticCompletion = completion;
    _hapticCompletionTimer = Timer(duration, _completeHapticWait);
    return completion.future;
  }

  void _completeHapticWait() {
    _hapticCompletionTimer?.cancel();
    _hapticCompletionTimer = null;
    final completion = _hapticCompletion;
    _hapticCompletion = null;
    if (completion != null && !completion.isCompleted) {
      completion.complete();
    }
  }

  Future<void> _emitPrivateAudio(
    SecureKeyboardChallenge challenge,
    SecureKeyboardSideChannelConfig config,
  ) async {
    final cue = buildSecureKeyboardAudioCue(
      cue: challenge.cue,
      repeats: config.signalRepeats,
    );
    final player = _privateAudioPlayer ??= SecureKeyboardPrivateAudioPlayer(
      _privateAudioRouteVerifier,
    );
    await player.play(cue, config);
  }

  @override
  Future<void> dispose() async {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _invalidateCapability();
    _completeHapticWait();
    if (_nativeHapticActive) {
      await _cancelNativeHapticBestEffort();
    }
    final privateAudioPlayer = _privateAudioPlayer;
    _privateAudioPlayer = null;
    await privateAudioPlayer?.dispose();
  }

  Future<void> _cancelNativeHapticBestEffort() async {
    try {
      await _channel
          .invokeMethod<void>('cancel', <String, Object?>{
            'protocolVersion': _protocolVersion,
          })
          .timeout(_platformTimeout);
    } on Object {
      // The platform vibration also expires at its declared bounded duration.
    }
  }

  void _invalidateCapability() {
    _probedConfig = null;
    _capability = null;
  }

  void _recordCapability(SecureKeyboardSignalCapability capability) {
    SecureKeyboardDiagnostics.record(
      capability.available
          ? SecureKeyboardDiagnosticEvent.signalProbeSucceeded
          : SecureKeyboardDiagnosticEvent.signalProbeFailed,
      channel: capability.available ? capability.channel : null,
      failure: capability.failure,
    );
  }
}

SecureKeyboardSignalFailure _platformSignalFailure(
  PlatformException error, {
  required bool capabilityProbe,
}) {
  return switch (error.code) {
    'haptic_unavailable' => SecureKeyboardSignalFailure.hardwareUnavailable,
    'vibration_permission_rejected' =>
      SecureKeyboardSignalFailure.permissionRejected,
    'protocol_rejected' => SecureKeyboardSignalFailure.platformProtocolRejected,
    'haptic_playback_rejected' => SecureKeyboardSignalFailure.playbackRejected,
    _ =>
      capabilityProbe
          ? SecureKeyboardSignalFailure.platformProtocolRejected
          : SecureKeyboardSignalFailure.playbackRejected,
  };
}

enum SecureKeyboardSignalHostPlatform {
  android,
  iOS,
  windows,
  macOS,
  linux,
  unsupported,
}

SecureKeyboardSignalHostPlatform _currentHostPlatform() {
  if (Platform.isAndroid) {
    return SecureKeyboardSignalHostPlatform.android;
  }
  if (Platform.isIOS) {
    return SecureKeyboardSignalHostPlatform.iOS;
  }
  if (Platform.isWindows) {
    return SecureKeyboardSignalHostPlatform.windows;
  }
  if (Platform.isMacOS) {
    return SecureKeyboardSignalHostPlatform.macOS;
  }
  if (Platform.isLinux) {
    return SecureKeyboardSignalHostPlatform.linux;
  }
  return SecureKeyboardSignalHostPlatform.unsupported;
}

SecureKeyboardSignalChannel _requestedChannel(
  SecureKeyboardSignalMode mode,
  SecureKeyboardSignalHostPlatform platform,
) {
  final mobile =
      platform == SecureKeyboardSignalHostPlatform.android ||
      platform == SecureKeyboardSignalHostPlatform.iOS;
  final privateAudioSupported =
      mobile || platform == SecureKeyboardSignalHostPlatform.windows;
  return switch (mode) {
    SecureKeyboardSignalMode.haptic =>
      mobile
          ? SecureKeyboardSignalChannel.haptic
          : SecureKeyboardSignalChannel.unavailable,
    SecureKeyboardSignalMode.privateAudio =>
      privateAudioSupported
          ? SecureKeyboardSignalChannel.privateAudio
          : SecureKeyboardSignalChannel.unavailable,
    SecureKeyboardSignalMode.automatic =>
      mobile
          ? SecureKeyboardSignalChannel.haptic
          : platform == SecureKeyboardSignalHostPlatform.windows
          ? SecureKeyboardSignalChannel.privateAudio
          : SecureKeyboardSignalChannel.unavailable,
  };
}

SecureKeyboardSignalCapability _decodeCapabilities(Object? raw) {
  if (raw is! Map ||
      raw.length != 3 ||
      !raw.keys.toSet().containsAll(const <String>{
        'protocolVersion',
        'hapticAvailable',
        'amplitudeControl',
      }) ||
      raw['protocolVersion'] !=
          PlatformSecureKeyboardSignalEmitter._protocolVersion ||
      raw['hapticAvailable'] is! bool ||
      raw['amplitudeControl'] is! bool) {
    return const SecureKeyboardSignalCapability.unavailable(
      SecureKeyboardSignalFailure.platformProtocolRejected,
    );
  }
  if (raw['hapticAvailable'] != true) {
    return const SecureKeyboardSignalCapability.unavailable(
      SecureKeyboardSignalFailure.hardwareUnavailable,
    );
  }
  return SecureKeyboardSignalCapability(
    channel: SecureKeyboardSignalChannel.haptic,
    available: true,
    supportsAmplitudeControl: raw['amplitudeControl'] == true,
  );
}

Duration _decodePlaybackDuration(Object? raw) {
  if (raw is! Map ||
      raw.length != 3 ||
      !raw.keys.toSet().containsAll(const <String>{
        'protocolVersion',
        'accepted',
        'durationMs',
      }) ||
      raw['protocolVersion'] !=
          PlatformSecureKeyboardSignalEmitter._protocolVersion ||
      raw['accepted'] != true ||
      raw['durationMs'] is! int) {
    throw const SecureKeyboardSignalException(
      SecureKeyboardSignalFailure.platformProtocolRejected,
    );
  }
  final durationMs = raw['durationMs'] as int;
  if (durationMs < 1 || durationMs > 5000) {
    throw const SecureKeyboardSignalException(
      SecureKeyboardSignalFailure.platformProtocolRejected,
    );
  }
  return Duration(milliseconds: durationMs + 40);
}
