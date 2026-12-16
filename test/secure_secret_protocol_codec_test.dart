import 'dart:ffi';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_protocol_codec.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  _registerMainPart1();
  _registerMainPart2();
}

Map<String, Object?> _response(
  _TransferredCredential credential, {
  int? protection,
}) => <String, Object?>{
  'protocolVersion': toolboxSecureSecretProtocolVersion,
  'status': 'accepted',
  'handle': credential.handle,
  'utf16Length': credential.utf16Length,
  'protection': protection ?? credential.protectionCode,
  'nativeCode': null,
};

_TransferredCredential _createTransferredCredential() {
  final source = createNativeTestCredential('codec-test-secret');
  final outputHandle = calloc<Uint64>();
  final outputProtection = calloc<Uint8>();
  try {
    final status = cvtCryptoProtectedSecretDuplicate(
      source.handleForNativePlatformUse,
      outputHandle,
      outputProtection,
    );
    if (status != 0 || outputHandle.value == 0) {
      throw StateError('Unable to duplicate native test credential.');
    }
    final result = _TransferredCredential(
      handle: outputHandle.value,
      utf16Length: source.utf16Length,
      protectionCode: source.protection.code,
    );
    addTearDown(() => cvtCryptoProtectedSecretDestroy(result.handle));
    return result;
  } finally {
    source.dispose();
    calloc.free(outputHandle);
    calloc.free(outputProtection);
  }
}

bool _isActive(int handle) {
  final kind = calloc<Uint8>();
  final utf8Length = calloc<IntPtr>();
  final utf16Length = calloc<IntPtr>();
  final scalarLength = calloc<IntPtr>();
  final protection = calloc<Uint8>();
  try {
    return cvtCryptoProtectedSecretMetadata(
          handle,
          kind,
          utf8Length,
          utf16Length,
          scalarLength,
          protection,
        ) ==
        0;
  } finally {
    calloc.free(kind);
    calloc.free(utf8Length);
    calloc.free(utf16Length);
    calloc.free(scalarLength);
    calloc.free(protection);
  }
}

final class _TransferredCredential {
  const _TransferredCredential({
    required this.handle,
    required this.utf16Length,
    required this.protectionCode,
  });

  final int handle;
  final int utf16Length;
  final int protectionCode;
}

void _registerMainPart1() {
  test('legacy unavailable result remains decodable without diagnostics', () {
    final result = decodeSecureSecretResult(<String, Object?>{
      'protocolVersion': toolboxSecureSecretProtocolVersion,
      'status': 'unavailable',
      'handle': null,
      'utf16Length': null,
      'protection': null,
      'nativeCode': null,
    });

    expect(result.status, ToolboxSecureSecretStatus.unavailable);
    expect(result.diagnostic, isNull);
  });

  test('sanitized diagnostic envelope is decoded', () {
    final result = decodeSecureSecretResult(<String, Object?>{
      'protocolVersion': toolboxSecureSecretProtocolVersion,
      'status': 'unavailable',
      'handle': null,
      'utf16Length': null,
      'protection': null,
      'nativeCode': -1007,
      'diagnostic': <String, Object?>{
        'reason': 'displayProtectionDenied',
        'operation': 'display_boundary_admission',
        'recoveryAction': 'restartApplication',
        'nativeCode': -1007,
      },
    });

    expect(
      result.diagnostic?.reason,
      ToolboxSecureInputFailureReason.displayProtectionDenied,
    );
    expect(result.diagnostic?.operation, 'display_boundary_admission');
    expect(result.nativeCode, -1007);
  });

  test('malformed diagnostic envelope is rejected', () {
    expect(
      () => decodeSecureSecretResult(<String, Object?>{
        'protocolVersion': toolboxSecureSecretProtocolVersion,
        'status': 'unavailable',
        'handle': null,
        'utf16Length': null,
        'protection': null,
        'nativeCode': null,
        'diagnostic': <String, Object?>{
          'reason': 'displayProtectionDenied',
          'operation': r'C:\\untrusted\\path',
          'recoveryAction': 'restartApplication',
          'nativeCode': null,
        },
      }),
      throwsA(isA<SecureSecretProtocolException>()),
    );
  });

  test('invalid accepted protection destroys the response handle', () {
    final transferred = _createTransferredCredential();
    expect(
      () => decodeSecureSecretResult(_response(transferred, protection: 0x7f)),
      throwsA(isA<SecureSecretProtocolException>()),
    );
    expect(_isActive(transferred.handle), isFalse);
  });
}

void _registerMainPart2() {
  test('accepted response diagnostics are rejected and destroy the handle', () {
    final transferred = _createTransferredCredential();
    final malformed = _response(transferred)
      ..['diagnostic'] = <String, Object?>{
        'reason': 'displayProtectionDenied',
        'operation': 'display_boundary_admission',
        'recoveryAction': 'restartApplication',
        'nativeCode': null,
      };
    expect(
      () => decodeSecureSecretResult(malformed),
      throwsA(isA<SecureSecretProtocolException>()),
    );
    expect(_isActive(transferred.handle), isFalse);
  });

  test('malformed response envelope destroys an embedded response handle', () {
    final transferred = _createTransferredCredential();
    final malformed = _response(transferred)
      ..['protocolVersion'] = toolboxSecureSecretProtocolVersion + 1;
    expect(
      () => decodeSecureSecretResult(malformed),
      throwsA(isA<SecureSecretProtocolException>()),
    );
    expect(_isActive(transferred.handle), isFalse);
  });

  test('non-string response keys destroy an embedded response handle', () {
    final transferred = _createTransferredCredential();
    final malformed = <Object?, Object?>{
      ..._response(transferred),
      1: 'unexpected',
    };
    expect(
      () => decodeSecureSecretResult(malformed),
      throwsA(isA<SecureSecretProtocolException>()),
    );
    expect(_isActive(transferred.handle), isFalse);
  });

  test('unknown status destroys an embedded response handle', () {
    final transferred = _createTransferredCredential();
    final malformed = _response(transferred)..['status'] = 'unknown';
    expect(
      () => decodeSecureSecretResult(malformed),
      throwsA(isA<SecureSecretProtocolException>()),
    );
    expect(_isActive(transferred.handle), isFalse);
  });
}
