import 'dart:io';

import 'package:flutter/services.dart';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_native_prompt_interaction.dart';
import '../domain/derivation_biometry.dart';

abstract interface class PasswordDerivationBiometrics {
  Future<DerivationBiometricCapability> capabilities();
  Future<bool> enroll(
    String profileSalt,
    CryptoNativeCredentialHandle factor,
    String reason,
  );
  Future<bool> restore(
    String profileSalt,
    CryptoNativeCredentialHandle factor,
    String reason,
  );
  Future<CryptoNativeCredentialHandle?> unlock(
    String profileSalt,
    String reason,
  );
  Future<void> cancel();
}

DerivationBiometricCapability decodeDerivationCapability(
  Map<Object?, Object?> response, {
  required String platform,
}) {
  final method = switch ((platform, response['method'])) {
    ('ios', 'faceID') => DerivationBiometry.faceID,
    ('ios', 'touchID') => DerivationBiometry.touchID,
    ('android', 'androidStrong') => DerivationBiometry.androidStrong,
    _ => DerivationBiometry.system,
  };
  final mobile = platform == 'ios' || platform == 'android';
  if (mobile &&
      (response['status'] != 'completed' ||
          method == DerivationBiometry.system)) {
    return DerivationBiometricCapability.unavailable;
  }
  final supported =
      response['available'] == true &&
      response['cryptographicBinding'] == true &&
      response['issue'] == null;
  final message = response['promptMessage'];
  return DerivationBiometricCapability(
    method,
    issue: supported
        ? null
        : switch (response['issue']) {
            'notEnrolled' => BiometryIssue.notEnrolled,
            'lockedOut' => BiometryIssue.lockedOut,
            _ => BiometryIssue.unavailable,
          },
    promptMessage:
        supported &&
            method == DerivationBiometry.androidStrong &&
            message is String &&
            message.trim().isNotEmpty &&
            message.length <= 300
        ? message.trim()
        : null,
  );
}

/// A separate platform namespace: derivation factors are never vault identities.
final class PlatformPasswordDerivationBiometrics
    implements PasswordDerivationBiometrics {
  PlatformPasswordDerivationBiometrics(
    this.coordinator, {
    MethodChannel? channel,
  }) : _channel =
           channel ??
           const MethodChannel(
             'app.vocabulary.cipher_vault_toolbox/password_derivation_biometric',
           );
  final ToolboxNativePromptInteractionCoordinator coordinator;
  final MethodChannel _channel;
  int _serial = 0;
  String? _operationId;
  int _epoch = 0;

  Future<Map<Object?, Object?>> _call(
    String method,
    Map<String, Object?> fields,
  ) async {
    final request = '${DateTime.now().microsecondsSinceEpoch}-${++_serial}';
    if (method == 'enroll' || method == 'restore' || method == 'unlock') {
      _operationId = request;
    }
    final response = await _channel.invokeMethod<Object?>(method, {
      'protocolVersion': 1,
      'requestId': request,
      ...fields,
    });
    if (response is! Map ||
        response['protocolVersion'] != 1 ||
        response['requestId'] != request) {
      if (response is Map) _discard(response['handle']);
      throw const FormatException('Invalid biometric response.');
    }
    if (method != 'unlock' && response['handle'] != null) {
      _discard(response['handle']);
      throw const FormatException('Unexpected factor handle.');
    }
    return response;
  }

  @override
  Future<DerivationBiometricCapability> capabilities() async {
    try {
      final response = await _call('capabilities', {});
      return decodeDerivationCapability(
        response,
        platform: Platform.operatingSystem,
      );
    } on MissingPluginException {
      return DerivationBiometricCapability.unavailable;
    } on PlatformException {
      return DerivationBiometricCapability.unavailable;
    } on FormatException {
      return DerivationBiometricCapability.unavailable;
    }
  }

  @override
  Future<bool> enroll(
    String profileSalt,
    CryptoNativeCredentialHandle factor,
    String reason,
  ) => _bind(profileSalt, factor, reason, restoring: false);

  @override
  Future<bool> restore(
    String profileSalt,
    CryptoNativeCredentialHandle factor,
    String reason,
  ) => _bind(profileSalt, factor, reason, restoring: true);

  Future<bool> _bind(
    String profileSalt,
    CryptoNativeCredentialHandle factor,
    String reason, {
    required bool restoring,
  }) async {
    final lease = factor.duplicate();
    try {
      final response = await _prompt(restoring ? 'restore' : 'enroll', {
        'profileSalt': profileSalt,
        'handle': lease.handleForNativePlatformUse,
        'reason': reason,
      });
      return response?['status'] == 'accepted' &&
          response?['profileSalt'] == profileSalt;
    } finally {
      lease.dispose();
    }
  }

  @override
  Future<CryptoNativeCredentialHandle?> unlock(
    String profileSalt,
    String reason,
  ) async {
    final response = await _prompt('unlock', {
      'profileSalt': profileSalt,
      'reason': reason,
    });
    if (response == null) return null;
    if (response['status'] != 'accepted' ||
        response['profileSalt'] != profileSalt) {
      _discard(response['handle']);
      return null;
    }
    final handle = response['handle'];
    if (handle is! int || handle <= 0) {
      throw const FormatException('Invalid factor handle.');
    }
    final credential = CryptoNative.adoptNativeCredentialHandle(handle);
    if (credential.utf8Length != 43 ||
        Platform.isAndroid &&
            credential.protection != CryptoNativeMemoryProtection.locked) {
      credential.dispose();
      throw const FormatException('Invalid factor length.');
    }
    return credential;
  }

  Future<Map<Object?, Object?>?> _prompt(
    String method,
    Map<String, Object?> fields,
  ) async {
    if (_operationId != null) return null;
    final epoch = ++_epoch;
    final interaction = coordinator.tryBegin(
      purpose: 'password-derivation-$method',
    );
    if (interaction == null) return null;
    Map<Object?, Object?>? response;
    var accepted = false;
    try {
      response = await _call(method, fields);
      await Future<void>.delayed(Duration.zero);
      accepted =
          epoch == _epoch &&
          coordinator.markPromptReturned(interaction) &&
          await coordinator.waitUntilAdoptable(interaction) &&
          epoch == _epoch &&
          coordinator.complete(interaction);
      if (accepted && epoch == _epoch) {
        final issue = switch (response['status']) {
          'notEnrolled' => BiometryIssue.notEnrolled,
          'lockedOut' => BiometryIssue.lockedOut,
          'cancelled' => BiometryIssue.cancelled,
          'needsRecovery' => BiometryIssue.needsRecovery,
          'unavailable' => BiometryIssue.unavailable,
          _ => null,
        };
        if (issue != null) {
          _discard(response['handle']);
          throw DerivationBiometricException(issue);
        }
      }
      if (Platform.isAndroid && method != 'unlock') {
        if (!accepted ||
            response['status'] != 'prepared' ||
            response['profileSalt'] != fields['profileSalt']) {
          return null;
        }
        response = await _call('commitEnrollment', {
          'operationId': _operationId,
        });
      }
      return accepted && epoch == _epoch ? response : null;
    } finally {
      final pending = _operationId;
      _operationId = null;
      if (Platform.isAndroid &&
          pending != null &&
          method != 'unlock' &&
          response?['status'] != 'accepted') {
        await _cancelRequest(pending);
      }
      if (!accepted || epoch != _epoch) {
        _discard(response?['handle']);
        coordinator.cancel(interaction);
      }
    }
  }

  @override
  Future<void> cancel() async {
    _epoch++;
    final target = _operationId;
    if (target != null) await _cancelRequest(target);
  }

  Future<void> _cancelRequest(String target) async {
    try {
      await _call('cancel', {if (Platform.isAndroid) 'operationId': target});
    } on MissingPluginException {
      /* Platform has no binding. */
    } on PlatformException {
      /* Host teardown is best effort. */
    } on FormatException {
      /* A host being torn down may return an incomplete response. */
    }
  }

  void _discard(Object? handle) {
    if (handle is int && handle > 0) {
      try {
        CryptoNative.adoptNativeCredentialHandle(handle).dispose();
      } on Object {
        /* Adoption also disposes rejected handles. */
      }
    }
  }
}
