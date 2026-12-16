import 'dart:async';

import 'package:flutter/services.dart';

import 'secure_keyboard_audio_route_fingerprint.dart';
import 'secure_keyboard_policy.dart';
import 'secure_keyboard_signal_models.dart';

const String secureKeyboardSignalChannelName =
    'cipher_vault/secure_keyboard_signal';
const Duration secureKeyboardPrivateAudioRuntimeRouteTimeout = Duration(
  milliseconds: 150,
);

enum SecureKeyboardPrivateAudioRouteProtocol { mobileV1, windowsBoundV1 }

enum SecureKeyboardPrivateAudioRouteKind {
  recognizedPrivate,
  unverified,
  unavailable,
}

final class SecureKeyboardPrivateAudioRouteEvidence {
  const SecureKeyboardPrivateAudioRouteEvidence({
    required this.kind,
    this.endpointFingerprint,
  });

  final SecureKeyboardPrivateAudioRouteKind kind;
  final String? endpointFingerprint;
}

final class SecureKeyboardPrivateAudioRouteVerifier {
  SecureKeyboardPrivateAudioRouteVerifier(
    this._channel, {
    this.protocol = SecureKeyboardPrivateAudioRouteProtocol.mobileV1,
    Duration timeout = const Duration(milliseconds: 500),
  }) : _timeout = timeout {
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout');
    }
  }

  final MethodChannel _channel;
  final SecureKeyboardPrivateAudioRouteProtocol protocol;
  final Duration _timeout;

  Future<SecureKeyboardPrivateAudioRouteEvidence> inspect() =>
      _query(requirePlaybackSession: false);

  Future<SecureKeyboardSignalCapability> probe(
    SecureKeyboardSideChannelConfig config,
  ) async {
    try {
      final evidence = await _query(requirePlaybackSession: false);
      final failure = _authorizationFailure(evidence, config);
      return failure == null
          ? const SecureKeyboardSignalCapability(
              channel: SecureKeyboardSignalChannel.privateAudio,
              available: true,
            )
          : SecureKeyboardSignalCapability.unavailable(failure);
    } on TimeoutException {
      return const SecureKeyboardSignalCapability.unavailable(
        SecureKeyboardSignalFailure.capabilityTimedOut,
      );
    } on MissingPluginException {
      return const SecureKeyboardSignalCapability.unavailable(
        SecureKeyboardSignalFailure.unsupportedPlatform,
      );
    } on Object {
      return const SecureKeyboardSignalCapability.unavailable(
        SecureKeyboardSignalFailure.platformProtocolRejected,
      );
    }
  }

  Future<String?> requireRoute(
    SecureKeyboardSideChannelConfig config, {
    String? expectedFingerprint,
    bool requirePlaybackSession = false,
  }) async {
    try {
      final evidence = await _query(
        requirePlaybackSession: requirePlaybackSession,
      );
      final failure = _authorizationFailure(
        evidence,
        config,
        expectedFingerprint: expectedFingerprint,
      );
      if (failure != null) {
        throw SecureKeyboardSignalException(failure);
      }
      return evidence.endpointFingerprint;
    } on SecureKeyboardSignalException {
      rethrow;
    } on TimeoutException {
      throw const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.playbackTimedOut,
      );
    } on MissingPluginException {
      throw const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.unsupportedPlatform,
      );
    } on Object {
      throw const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.platformProtocolRejected,
      );
    }
  }

  SecureKeyboardSignalFailure? _authorizationFailure(
    SecureKeyboardPrivateAudioRouteEvidence evidence,
    SecureKeyboardSideChannelConfig config, {
    String? expectedFingerprint,
  }) {
    if (evidence.kind == SecureKeyboardPrivateAudioRouteKind.unavailable) {
      return SecureKeyboardSignalFailure.privateAudioRouteUnavailable;
    }
    if (protocol == SecureKeyboardPrivateAudioRouteProtocol.mobileV1) {
      return evidence.kind ==
              SecureKeyboardPrivateAudioRouteKind.recognizedPrivate
          ? null
          : SecureKeyboardSignalFailure.privateAudioRouteUnavailable;
    }
    final fingerprint = evidence.endpointFingerprint;
    final configuredFingerprint = config.privateAudioRouteFingerprint;
    if (fingerprint == null || configuredFingerprint == null) {
      return SecureKeyboardSignalFailure.privateAudioRouteConfirmationRequired;
    }
    if (fingerprint != configuredFingerprint ||
        expectedFingerprint != null && fingerprint != expectedFingerprint) {
      return SecureKeyboardSignalFailure.privateAudioRouteChanged;
    }
    if (evidence.kind == SecureKeyboardPrivateAudioRouteKind.unverified &&
        !config.privateAudioRouteManuallyConfirmed) {
      return SecureKeyboardSignalFailure.privateAudioRouteConfirmationRequired;
    }
    return null;
  }

  Future<SecureKeyboardPrivateAudioRouteEvidence> _query({
    required bool requirePlaybackSession,
  }) async {
    final arguments = switch (protocol) {
      SecureKeyboardPrivateAudioRouteProtocol.mobileV1 => <String, Object?>{
        'protocolVersion': 1,
      },
      SecureKeyboardPrivateAudioRouteProtocol.windowsBoundV1 =>
        <String, Object?>{
          'protocolVersion': 1,
          'requirePlaybackSession': requirePlaybackSession,
        },
    };
    final raw = await _channel
        .invokeMethod<Object?>('getPrivateAudioRoute', arguments)
        .timeout(_timeout);
    return decodeSecureKeyboardPrivateAudioRoute(raw, protocol: protocol);
  }
}

SecureKeyboardPrivateAudioRouteEvidence decodeSecureKeyboardPrivateAudioRoute(
  Object? raw, {
  required SecureKeyboardPrivateAudioRouteProtocol protocol,
}) {
  return switch (protocol) {
    SecureKeyboardPrivateAudioRouteProtocol.mobileV1 => _decodeMobileRoute(raw),
    SecureKeyboardPrivateAudioRouteProtocol.windowsBoundV1 =>
      _decodeWindowsRoute(raw),
  };
}

SecureKeyboardPrivateAudioRouteEvidence _decodeMobileRoute(Object? raw) {
  if (raw is! Map ||
      raw.length != 2 ||
      !raw.keys.toSet().containsAll(const <String>{
        'protocolVersion',
        'privateAudioRoute',
      }) ||
      raw['protocolVersion'] != 1 ||
      raw['privateAudioRoute'] is! bool) {
    throw const FormatException('Invalid private audio route response.');
  }
  return SecureKeyboardPrivateAudioRouteEvidence(
    kind: raw['privateAudioRoute'] == true
        ? SecureKeyboardPrivateAudioRouteKind.recognizedPrivate
        : SecureKeyboardPrivateAudioRouteKind.unavailable,
  );
}

SecureKeyboardPrivateAudioRouteEvidence _decodeWindowsRoute(Object? raw) {
  if (raw is! Map ||
      raw.length != 3 ||
      !raw.keys.toSet().containsAll(const <String>{
        'protocolVersion',
        'routeKind',
        'endpointFingerprint',
      }) ||
      raw['protocolVersion'] != 1) {
    throw const FormatException('Invalid bound audio route response.');
  }
  final kind = switch (raw['routeKind']) {
    'recognizedPrivate' =>
      SecureKeyboardPrivateAudioRouteKind.recognizedPrivate,
    'unverified' => SecureKeyboardPrivateAudioRouteKind.unverified,
    'unavailable' => SecureKeyboardPrivateAudioRouteKind.unavailable,
    _ => null,
  };
  final fingerprint = raw['endpointFingerprint'];
  final validUnavailable =
      kind == SecureKeyboardPrivateAudioRouteKind.unavailable &&
      fingerprint == null;
  final validActive =
      kind != null &&
      kind != SecureKeyboardPrivateAudioRouteKind.unavailable &&
      isValidSecureKeyboardAudioRouteFingerprint(fingerprint);
  if (!validUnavailable && !validActive) {
    throw const FormatException('Invalid bound audio route values.');
  }
  return SecureKeyboardPrivateAudioRouteEvidence(
    kind: kind!,
    endpointFingerprint: fingerprint as String?,
  );
}
