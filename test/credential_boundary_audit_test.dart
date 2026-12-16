import 'package:flutter_test/flutter_test.dart';

import '../scripts/check_credential_boundary.dart' as boundary;

void main() {
  test('raw native handles are allowed only in audited native bridges', () {
    const source = 'final raw = credential.handleForNativePlatformUse;';
    for (final path in <String>[
      'lib/src/core/security/opaque_crypto_key.dart',
      'lib/src/features/text_steganography/infrastructure/'
          'text_steganography_native_ffi.dart',
      'lib/src/features/text_steganography/infrastructure/'
          'text_steganography_native_job_ffi.dart',
      'lib/src/services/crypto_native/crypto_native_credential_handle_ffi.dart',
      'lib/src/services/crypto_native/crypto_native_ffi.dart',
      'lib/src/services/crypto_native/crypto_native_vault_v1_ffi.dart',
      'lib/src/services/crypto_native/crypto_native_jpeg_probe_ffi.dart',
      'lib/src/services/crypto_native/crypto_native_models.dart',
      'lib/src/services/crypto_native/crypto_native_protected_key_ffi.dart',
      'lib/src/services/password_vault_biometric_binding.dart',
      'lib/src/services/toolbox_secure_secret.dart',
    ]) {
      expect(
        boundary.rawNativeHandleViolationLineIndexesForTesting(
          normalizedPath: path,
          source: source,
        ),
        isEmpty,
        reason: path,
      );
    }
  });

  test('new crypto-native files do not inherit raw handle access', () {
    expect(
      boundary.rawNativeHandleViolationLineIndexesForTesting(
        normalizedPath: 'lib/src/services/crypto_native/unsafe_business.dart',
        source: 'final raw = credential.handleForNativePlatformUse;',
      ),
      <int>[0],
    );
  });

  test('new text-steganography files do not inherit raw handle access', () {
    expect(
      boundary.rawNativeHandleViolationLineIndexesForTesting(
        normalizedPath:
            'lib/src/features/text_steganography/infrastructure/unsafe.dart',
        source: 'final raw = credential.handleForNativePlatformUse;',
      ),
      <int>[0],
    );
  });

  test('business handle access is rejected independent of its sink shape', () {
    const source = '''
throw StateError('\${credential.handleForNativePlatformUse}');
AppLogService.instance.e('tag', 'message', error: credential.handleForNativePlatformUse);
final raw = credential.handleForNativePlatformUse;
debugPrint('\${credential.handleForNativePlatformUse}');
call(value ?? throw ArgumentError('invalid'), credential.handleForNativePlatformUse);
''';
    expect(
      boundary.rawNativeHandleViolationLineIndexesForTesting(
        normalizedPath: 'lib/src/features/example/unsafe.dart',
        source: source,
      ),
      <int>[0, 1, 2, 3, 4],
    );
  });

  _registerIntegerCredentialAdoptionTests();
  _registerVaultDisplayMetadataTests();
  _registerCommunicationAdapterTests();
}

void _registerCommunicationAdapterTests() {
  test('communication adapter approval is scoped to the typed operation', () {
    const bridge =
        'lib/src/features/secure_communication/infrastructure/native/secure_communication_native_durable_job.dart';
    const source = '''
final identityHandle = identity.nativeReference.handleForNativePlatformUse;
final raw = credential.handleForNativePlatformUse;
debugPrint(identity.nativeReference.handleForNativePlatformUse);
credential = CryptoNative.adoptNativeCredentialHandle(protectedHandle);
credential = CryptoNative.adoptNativeCredentialHandle(untrusted);
''';
    expect(
      boundary.rawNativeHandleViolationLineIndexesForTesting(
        normalizedPath: bridge,
        source: source,
      ),
      [1, 2],
    );
    expect(
      boundary.rawNativeHandleViolationLineIndexesForTesting(
        normalizedPath: 'lib/src/features/secure_communication/application/identity_use_cases.dart',
        source: source,
      ),
      [0, 1, 2],
    );
    expect(
      boundary.integerCredentialHandleAdoptionViolationLineIndexesForTesting(
        normalizedPath: bridge,
        source: source,
      ),
      [4],
    );
  });
}

void _registerIntegerCredentialAdoptionTests() {
  test('integer credential adoption is allowed only in audited adapters', () {
    const source = '''
final direct = CryptoNativeCredentialHandleFfi.adopt(handle);
final public = CryptoNative.adoptNativeCredentialHandle(handle);
final adopter = CryptoNative.adoptNativeCredentialHandle;
final directAdopter = CryptoNativeCredentialHandleFfi.adopt;
final multiline = CryptoNative
    .adoptNativeCredentialHandle(handle);
''';
    for (final path in <String>[
      'lib/src/features/text_steganography/infrastructure/'
          'text_steganography_native_ffi.dart',
      'lib/src/features/text_steganography/infrastructure/'
          'text_steganography_native_job_ffi.dart',
      'lib/src/services/crypto_native/crypto_native_credential_handle_ffi.dart',
      'lib/src/services/crypto_native/crypto_native_ffi.dart',
      'lib/src/services/crypto_native/crypto_native_vault_v1_ffi.dart',
      'lib/src/services/password_vault_biometric/'
          'password_vault_biometric_protocol.dart',
      'lib/src/features/authenticator/infrastructure/otpauth/'
          'authenticator_native_otpauth_codec.dart',
      'lib/src/services/secure_input/secure_input_session_factory_ffi.dart',
      'lib/src/services/secure_secret/secure_secret_protocol_codec.dart',
    ]) {
      expect(
        boundary.integerCredentialHandleAdoptionViolationLineIndexesForTesting(
          normalizedPath: path,
          source: source,
        ),
        isEmpty,
        reason: path,
      );
    }
  });

  test('business code cannot adopt integer credential handles', () {
    const source = '''
final direct = CryptoNativeCredentialHandleFfi.adopt(handle);
final public = CryptoNative.adoptNativeCredentialHandle(handle);
final adopter = CryptoNative.adoptNativeCredentialHandle;
final directAdopter = CryptoNativeCredentialHandleFfi.adopt;
final multiline = CryptoNative
    .adoptNativeCredentialHandle(handle);
final other = OtherCryptoNative.adoptNativeCredentialHandle(handle);
final otherFfi = OtherCryptoNativeCredentialHandleFfi.adopt(handle);
''';
    expect(
      boundary.integerCredentialHandleAdoptionViolationLineIndexesForTesting(
        normalizedPath: 'lib/src/features/example/unsafe.dart',
        source: source,
      ),
      <int>[0, 1, 2, 3, 4],
    );
  });
}

void _registerVaultDisplayMetadataTests() {
  const modelsPath =
      'lib/src/services/password_vault_v1/password_vault_v1_models.dart';

  test('authenticated vault display metadata is allowed in its exact type', () {
    const source = '''
final class PasswordVaultV1RecordMetadata {
  const PasswordVaultV1RecordMetadata({
    required this.title,
    required this.username,
    required this.url,
    required this.hint,
    required this.notes,
  });

  final String title;
  final String username;
  final String url;
  final String hint;
  final String notes;
}
''';
    expect(
      boundary.vaultPlaintextDetailViolationLineIndexesForTesting(
        normalizedPath: modelsPath,
        source: source,
      ),
      isEmpty,
    );
  });

  test('secret fields remain forbidden inside the display metadata type', () {
    const source = '''
final class PasswordVaultV1RecordMetadata {
  final String title;
  final String secret;
}
''';
    expect(
      boundary.vaultPlaintextDetailViolationLineIndexesForTesting(
        normalizedPath: modelsPath,
        source: source,
      ),
      <int>[2],
    );
  });

  test('display field names remain forbidden outside the exact type', () {
    const source = '''
final class UnsafeVaultRecord {
  final String title;
}
''';
    expect(
      boundary.vaultPlaintextDetailViolationLineIndexesForTesting(
        normalizedPath: modelsPath,
        source: source,
      ),
      <int>[1],
    );
  });
}
