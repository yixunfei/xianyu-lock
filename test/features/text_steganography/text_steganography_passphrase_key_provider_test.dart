import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_failure_mapper.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_session.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_session_owner.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_passphrase_key_provider.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerFrozenPolicyTest();
  _registerDerivationFailureTest();
  _registerPromptCancellationTest();
  _registerInvalidPromptTest();
  _registerSecureInputMemoryFailureTest();
}

void _registerFrozenPolicyTest() {
  test('uses frozen KDF inputs and transfers only the final key', () async {
    final credential = _FakeCredentialHandle(utf8Length: 12);
    final rootKey = _FakeKeyHandle(length: 64);
    final finalKey = _FakeKeyHandle(length: 32);
    final derivation = _DerivationRecorder(
      rootKey: rootKey,
      finalKey: finalKey,
    );
    final provider = NativePassphraseTextSteganographyKeyProvider(
      promptPassphrase: () async =>
          ToolboxSecureSecretResult.accepted(credential),
      rootDeriver: derivation.deriveRoot,
      hkdfDeriver: derivation.deriveFinal,
    );

    final acquired = await provider.acquireKey(
      TextSteganographyProfileId.technicalStatus,
    );

    expect(acquired, same(finalKey));
    expect(derivation.credential, same(credential));
    expect(
      utf8.decode(derivation.argonSalt!),
      TextSteganographyPassphraseKeyPolicy.argon2idSaltDomain,
    );
    expect(
      utf8.decode(derivation.argonContext!),
      TextSteganographyPassphraseKeyPolicy.argon2idContextDomain,
    );
    expect(derivation.memoryKib, 64 * 1024);
    expect(derivation.iterations, 3);
    expect(derivation.parallelism, 1);
    expect(derivation.rootOutputLength, 64);
    expect(derivation.hkdfInput, same(rootKey));
    expect(
      utf8.decode(derivation.hkdfSalt!),
      TextSteganographyPassphraseKeyPolicy.hkdfSaltDomain,
    );
    expect(
      utf8.decode(derivation.hkdfInfo!),
      '${TextSteganographyPassphraseKeyPolicy.hkdfInfoDomain}'
      '\u0000${TextSteganographyProfileId.technicalStatus.profileId}'
      '\u0000${TextSteganographyProfileId.technicalStatus.policyId}'
      '\u0000${TextSteganographyProfileId.technicalStatus.resourceSha256}',
    );
    expect(derivation.finalOutputLength, 32);
    expect(credential.disposeCalls, 1);
    expect(rootKey.disposeCalls, 1);
    expect(finalKey.disposeCalls, 0);

    acquired!.dispose();
    expect(finalKey.disposeCalls, 1);
  });

  test('binds the selected profile into the HKDF info domain', () {
    final technical = TextSteganographyPassphraseKeyPolicy.hkdfInfo(
      TextSteganographyProfileId.technicalStatus,
    );
    final longform = TextSteganographyPassphraseKeyPolicy.hkdfInfo(
      TextSteganographyProfileId.chineseLongform,
    );

    expect(longform, contains('zh-longform-indent-v1'));
    expect(longform, contains('6e591f58fc85f90b'));
    expect(longform, isNot(technical));
  });
}

void _registerDerivationFailureTest() {
  test(
    'derivation failure destroys intermediates and preserves code 11',
    () async {
      final credential = _FakeCredentialHandle(utf8Length: 10);
      final rootKey = _FakeKeyHandle(length: 64);
      final provider = NativePassphraseTextSteganographyKeyProvider(
        promptPassphrase: () async =>
            ToolboxSecureSecretResult.accepted(credential),
        rootDeriver:
            ({
              required credential,
              required salt,
              required context,
              required memoryKib,
              required iterations,
              required parallelism,
              required outputLength,
            }) => CryptoNativeArgon2idKeyResult(
              key: rootKey,
              workspaceProtection: CryptoNativeMemoryProtection.locked,
            ),
        hkdfDeriver:
            ({
              required key,
              required salt,
              required info,
              required outputLength,
            }) => throw const CryptoNativeException(
              operation: 'test_hkdf',
              code: 11,
            ),
      );

      Object? captured;
      try {
        await provider.acquireKey(TextSteganographyProfileId.technicalStatus);
      } on Object catch (error) {
        captured = error;
      }

      expect(captured, isA<TextSteganographyNativeException>());
      final native = captured! as TextSteganographyNativeException;
      expect(native.code, 11);
      expect(credential.disposeCalls, 1);
      expect(rootKey.disposeCalls, 1);
      final resolution = TextSteganographyFailureMapper.operation(
        native,
        encode: true,
      );
      expect(resolution.failure, TextSteganographyFailureCode.memoryProtection);
      expect(resolution.nativeCode, 11);
    },
  );
}

void _registerPromptCancellationTest() {
  test('prompt cancellation remains a cancellation', () async {
    var derivationCalls = 0;
    final provider = NativePassphraseTextSteganographyKeyProvider(
      promptPassphrase: () async => ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.cancelled,
      ),
      rootDeriver:
          ({
            required credential,
            required salt,
            required context,
            required memoryKib,
            required iterations,
            required parallelism,
            required outputLength,
          }) {
            derivationCalls += 1;
            throw StateError('must not derive');
          },
    );

    await expectLater(
      provider.acquireKey(TextSteganographyProfileId.technicalStatus),
      throwsA(isA<TextSteganographyKeyAcquisitionCancelledException>()),
    );
    expect(derivationCalls, 0);
  });
}

void _registerInvalidPromptTest() {
  test('invalid and unavailable prompts never derive', () async {
    final invalidCredential = _FakeCredentialHandle(utf8Length: 0);
    final results = <ToolboxSecureSecretResult>[
      ToolboxSecureSecretResult.accepted(invalidCredential),
      ToolboxSecureSecretResult.outcome(ToolboxSecureSecretStatus.unavailable),
    ];
    var derivationCalls = 0;

    for (final result in results) {
      final provider = NativePassphraseTextSteganographyKeyProvider(
        promptPassphrase: () async => result,
        rootDeriver:
            ({
              required credential,
              required salt,
              required context,
              required memoryKib,
              required iterations,
              required parallelism,
              required outputLength,
            }) {
              derivationCalls += 1;
              throw StateError('must not derive');
            },
      );
      expect(
        await provider.acquireKey(TextSteganographyProfileId.technicalStatus),
        isNull,
      );
    }

    expect(derivationCalls, 0);
    expect(invalidCredential.disposeCalls, 1);
  });
}

void _registerSecureInputMemoryFailureTest() {
  test(
    'secure-input code 11 maps to memory protection without deriving',
    () async {
      var derivationCalls = 0;
      final provider = NativePassphraseTextSteganographyKeyProvider(
        promptPassphrase: () async => ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.lockUnavailable,
          nativeCode: 11,
        ),
        rootDeriver:
            ({
              required credential,
              required salt,
              required context,
              required memoryKib,
              required iterations,
              required parallelism,
              required outputLength,
            }) {
              derivationCalls += 1;
              throw StateError('must not derive');
            },
      );

      Object? captured;
      try {
        await provider.acquireKey(TextSteganographyProfileId.technicalStatus);
      } on Object catch (error) {
        captured = error;
      }

      expect(captured, isA<TextSteganographyNativeException>());
      final resolution = TextSteganographyFailureMapper.operation(
        captured! as TextSteganographyNativeException,
        encode: false,
      );
      expect(resolution.failure, TextSteganographyFailureCode.memoryProtection);
      expect(derivationCalls, 0);
    },
  );
}

final class _DerivationRecorder {
  _DerivationRecorder({required this.rootKey, required this.finalKey});

  final _FakeKeyHandle rootKey;
  final _FakeKeyHandle finalKey;
  CryptoNativeCredentialHandle? credential;
  Uint8List? argonSalt;
  Uint8List? argonContext;
  int? memoryKib;
  int? iterations;
  int? parallelism;
  int? rootOutputLength;
  CryptoNativeKeyHandle? hkdfInput;
  Uint8List? hkdfSalt;
  Uint8List? hkdfInfo;
  int? finalOutputLength;

  CryptoNativeArgon2idKeyResult deriveRoot({
    required CryptoNativeCredentialHandle credential,
    required Uint8List salt,
    required Uint8List context,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    required int outputLength,
  }) {
    this.credential = credential;
    argonSalt = salt;
    argonContext = context;
    this.memoryKib = memoryKib;
    this.iterations = iterations;
    this.parallelism = parallelism;
    rootOutputLength = outputLength;
    return CryptoNativeArgon2idKeyResult(
      key: rootKey,
      workspaceProtection: CryptoNativeMemoryProtection.locked,
    );
  }

  CryptoNativeKeyHandle deriveFinal({
    required CryptoNativeKeyHandle key,
    required Uint8List salt,
    required Uint8List info,
    required int outputLength,
  }) {
    hkdfInput = key;
    hkdfSalt = salt;
    hkdfInfo = info;
    finalOutputLength = outputLength;
    return finalKey;
  }
}

final class _FakeKeyHandle implements CryptoNativeKeyHandle {
  _FakeKeyHandle({required this.length});

  @override
  final int length;
  int disposeCalls = 0;

  @override
  int get handleForNativePlatformUse =>
      disposeCalls == 0 ? 1 : (throw StateError('disposed'));

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeKeyHandle duplicate() => _FakeKeyHandle(length: length);

  @override
  void dispose() {
    disposeCalls += 1;
  }
}

final class _FakeCredentialHandle implements CryptoNativeCredentialHandle {
  _FakeCredentialHandle({required this.utf8Length});

  @override
  final int utf8Length;
  int disposeCalls = 0;

  @override
  int get handleForNativePlatformUse =>
      disposeCalls == 0 ? 2 : (throw StateError('disposed'));

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  int get unicodeScalarLength => utf8Length;

  @override
  int get utf16Length => utf8Length;

  @override
  CryptoNativeCredentialHandle duplicate() =>
      _FakeCredentialHandle(utf8Length: utf8Length);

  @override
  bool equals(CryptoNativeCredentialHandle other) => identical(this, other);

  @override
  void dispose() {
    disposeCalls += 1;
  }
}
