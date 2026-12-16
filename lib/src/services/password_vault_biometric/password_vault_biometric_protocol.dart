import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import '../../core/security/sensitive_bytes.dart';
import '../crypto_native/crypto_native.dart';
import '../crypto_native/crypto_native_random.dart';
import 'password_vault_biometric_models.dart';

final class PasswordVaultBiometricProtocolException implements Exception {
  const PasswordVaultBiometricProtocolException(this.message);

  final String message;

  @override
  String toString() => 'Password Vault biometric protocol error: $message';
}

final class PasswordVaultBiometricProtocol {
  PasswordVaultBiometricProtocol(this.channel);

  final MethodChannel channel;
  final CryptoNativeRandom _random = CryptoNativeRandom();

  String newRequestId() {
    final bytes = Uint8List(16);
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = _random.nextInt(256);
    }
    try {
      return base64UrlEncode(bytes).replaceAll('=', '');
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  Future<Map<String, Object?>> invoke(
    String method,
    Map<String, Object?> arguments,
  ) async {
    try {
      final value = await channel.invokeMethod<Object?>(method, arguments);
      return exactMap(value);
    } on PasswordVaultBiometricProtocolException {
      rethrow;
    } on MissingPluginException {
      throw const PasswordVaultBiometricProtocolException(
        'Platform binding is unavailable.',
      );
    } on PlatformException {
      throw const PasswordVaultBiometricProtocolException(
        'Platform binding operation failed.',
      );
    }
  }

  Map<String, Object?> exactMap(Object? value) {
    if (value is! Map) {
      throw const PasswordVaultBiometricProtocolException(
        'Expected a map response.',
      );
    }
    final unexpectedHandle = value['handle'];
    final result = <String, Object?>{};
    for (final entry in value.entries) {
      if (entry.key is! String) {
        discardUnexpectedHandle(unexpectedHandle);
        throw const PasswordVaultBiometricProtocolException(
          'Response contains a non-string key.',
        );
      }
      result[entry.key! as String] = entry.value;
    }
    return result;
  }

  void requireEnvelope(
    Map<String, Object?> response, {
    required String requestId,
    required Set<String> keys,
  }) {
    if (response.keys.toSet().difference(keys).isNotEmpty ||
        keys.difference(response.keys.toSet()).isNotEmpty ||
        exactInt(response['protocolVersion']) !=
            passwordVaultBiometricProtocolVersion ||
        response['requestId'] != requestId) {
      discardUnexpectedHandle(response['handle']);
      throw const PasswordVaultBiometricProtocolException(
        'Response envelope is invalid.',
      );
    }
  }

  CryptoNativeCredentialHandle adoptCredential(Map<String, Object?> response) {
    final handle = exactInt(response['handle']);
    final utf16Length = exactInt(response['utf16Length']);
    final protectionCode = exactInt(response['protection']);
    if (handle == null ||
        handle <= 0 ||
        utf16Length == null ||
        protectionCode == null) {
      discardUnexpectedHandle(handle);
      throw const PasswordVaultBiometricProtocolException(
        'Accepted credential metadata is invalid.',
      );
    }
    late CryptoNativeMemoryProtection expectedProtection;
    try {
      expectedProtection = CryptoNativeMemoryProtection.fromCode(
        protectionCode,
      );
    } on ArgumentError {
      discardUnexpectedHandle(handle);
      throw const PasswordVaultBiometricProtocolException(
        'Accepted credential protection is invalid.',
      );
    }
    late CryptoNativeCredentialHandle credential;
    try {
      credential = CryptoNative.adoptNativeCredentialHandle(handle);
    } catch (_) {
      // Native adoption destroys invalid or stale handles before throwing.
      throw const PasswordVaultBiometricProtocolException(
        'Accepted native credential handle is invalid.',
      );
    }
    if (credential.utf16Length != utf16Length ||
        credential.protection != expectedProtection ||
        Platform.isAndroid &&
            expectedProtection != CryptoNativeMemoryProtection.locked) {
      credential.dispose();
      throw const PasswordVaultBiometricProtocolException(
        'Native credential metadata mismatch.',
      );
    }
    return credential;
  }

  void discardUnexpectedHandle(Object? value) {
    final handle = exactInt(value);
    if (handle == null || handle <= 0) {
      return;
    }
    try {
      CryptoNative.adoptNativeCredentialHandle(handle).dispose();
    } catch (_) {
      // Adoption destroys malformed or incorrectly typed native handles.
    }
  }

  static int? exactInt(Object? value) =>
      value is int && value >= 0 ? value : null;

  static bool isBoundedIdentifier(String value) =>
      value.isNotEmpty && value.length <= 128 && !value.codeUnits.contains(0);
}
