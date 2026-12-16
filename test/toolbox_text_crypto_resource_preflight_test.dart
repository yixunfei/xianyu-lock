@Tags(<String>['slow'])
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

const _smallPlainLimit = 64;
const _smallEnvelopeLimit = 48;

Future<void> _invokeTextCryptoAction(WidgetTester tester) async {
  final finder = find.byKey(
    const ValueKey<String>('crypto_text_action_button'),
  );
  final callback = tester.widget<FilledButton>(finder).onPressed;
  expect(callback, isNotNull);
  callback!();
  await tester.pump();
  await tester.pumpAndSettle();
}

Future<NativeCryptoCredentialResult> _promptStrongCredential({
  required bool confirmation,
  required bool allowEmpty,
  required int minimumUnicodeScalars,
}) async => NativeCryptoCredentialResult.accepted(
  createNativeTestCredential('Bounded-Passphrase-2026!'),
);

ToolboxCryptoEncryptResult _encryptResult(Uint8List envelopeBytes) =>
    ToolboxCryptoEncryptResult(
      envelopeBytes: envelopeBytes,
      cipherBytes: Uint8List.fromList(<int>[7, 8, 9]),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      cipherPreview: '',
      plainBytes: 1,
      keyFileSha256: null,
      keyProtection: CryptoNativeMemoryProtection.locked,
      workspaceProtection: CryptoNativeMemoryProtection.locked,
    );

ToolboxCryptoDecryptResult _decryptResult(Uint8List plainBytes) =>
    ToolboxCryptoDecryptResult(
      plainBytes: plainBytes,
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      cipherPreview: '',
      keyFileSha256: null,
      keyProtection: CryptoNativeMemoryProtection.locked,
      workspaceProtection: CryptoNativeMemoryProtection.locked,
    );

void main() {
  setUpAll(() => CryptoNative.authorizeUnlockedMemoryForSession(allowed: true));

  group('text crypto UI resource preflight', () {
    _registerASCIICapPlusOneIsRejectedBeforeWorker();

    _registerMultibyteByteOverflowIsRejectedWithoutTruncatingUserInput();

    _registerNonCanonicalBase64IsRejectedBeforeDecryptWorker();

    _registerDecodedEnvelopeCapIsEnforcedBeforeDecryptWorker();

    _registerOversizedEncryptResultIsWipedBeforeBase64Expansion();

    _registerOversizedDecryptResultIsWipedBeforeUTF8Decode();

    _registerValidBoundedInputReachesWorkerExactlyOnce();
  });

  group('text crypto production resource boundaries', () {
    _registerPlaintextGuardUsesExactUTF8Bytes();

    _registerPlaintextGuardRejectsUnpairedUTF16Surrogates();

    _registerEnvelopeGuardAcceptsExactCapAndRejectsCapPlusOne();

    _registerEnvelopeGuardRequiresCanonicalStandardBase64();

    _registerAllSupportedTextConfigurationsFitTheEnvelopeCap();

    _registerTestingLimitsCannotWidenProductionResourceBoundaries();
  });
}

void _registerASCIICapPlusOneIsRejectedBeforeWorker() {
  testWidgets('ASCII cap plus one is rejected before worker', (tester) async {
    var workerInvocations = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          credentialPrompt: _promptStrongCredential,
          plainUtf8Limit: _smallPlainLimit,
          encryptWorker: () async {
            workerInvocations += 1;
            throw StateError('worker must not run');
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    final input = find.byKey(const ValueKey<String>('crypto_text_input_field'));
    final oversized = List<String>.filled(_smallPlainLimit + 1, 'a').join();
    await tester.enterText(input, oversized);
    await _invokeTextCryptoAction(tester);

    expect(workerInvocations, 0);
    expect(tester.widget<TextField>(input).controller!.text, oversized);
    expect(tester.takeException(), isNull);
  });
}

void _registerMultibyteByteOverflowIsRejectedWithoutTruncatingUserInput() {
  testWidgets(
    'multibyte byte overflow is rejected without truncating user input',
    (tester) async {
      var workerInvocations = 0;
      await tester.pumpWidget(
        MaterialApp(
          home: buildTextCryptoToolPageForTesting(
            credentialPrompt: _promptStrongCredential,
            plainUtf8Limit: _smallPlainLimit,
            encryptWorker: () async {
              workerInvocations += 1;
              throw StateError('worker must not run');
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      final input = find.byKey(
        const ValueKey<String>('crypto_text_input_field'),
      );
      final oversized = List<String>.filled(
        _smallPlainLimit ~/ 3 + 1,
        '\u754c',
      ).join();
      expect(oversized.length, lessThan(_smallPlainLimit));
      await tester.enterText(input, oversized);
      await _invokeTextCryptoAction(tester);

      expect(workerInvocations, 0);
      expect(tester.widget<TextField>(input).controller!.text, oversized);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerNonCanonicalBase64IsRejectedBeforeDecryptWorker() {
  testWidgets('non-canonical Base64 is rejected before decrypt worker', (
    tester,
  ) async {
    var workerInvocations = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          credentialPrompt: _promptStrongCredential,
          initiallyDecrypt: true,
          envelopeBytesLimit: _smallEnvelopeLimit,
          decryptWorker: () async {
            workerInvocations += 1;
            throw StateError('worker must not run');
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    final input = find.byKey(const ValueKey<String>('crypto_text_input_field'));
    await tester.enterText(input, 'AB==');
    await _invokeTextCryptoAction(tester);

    expect(workerInvocations, 0);
    expect(tester.widget<TextField>(input).controller!.text, 'AB==');
    expect(tester.takeException(), isNull);
  });
}

void _registerDecodedEnvelopeCapIsEnforcedBeforeDecryptWorker() {
  testWidgets('decoded envelope cap is enforced before decrypt worker', (
    tester,
  ) async {
    var workerInvocations = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          credentialPrompt: _promptStrongCredential,
          initiallyDecrypt: true,
          envelopeBytesLimit: _smallEnvelopeLimit,
          decryptWorker: () async {
            workerInvocations += 1;
            throw StateError('worker must not run');
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    final encoded = base64Encode(Uint8List(_smallEnvelopeLimit + 1));
    await tester.enterText(
      find.byKey(const ValueKey<String>('crypto_text_input_field')),
      encoded,
    );
    await _invokeTextCryptoAction(tester);

    expect(workerInvocations, 0);
    expect(tester.takeException(), isNull);
  });
}

void _registerOversizedEncryptResultIsWipedBeforeBase64Expansion() {
  testWidgets('oversized encrypt result is wiped before Base64 expansion', (
    tester,
  ) async {
    var workerInvocations = 0;
    final envelope = Uint8List.fromList(
      List<int>.filled(_smallEnvelopeLimit + 1, 0x5a),
    );
    final cipher = Uint8List.fromList(<int>[7, 8, 9]);
    await tester.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          credentialPrompt: _promptStrongCredential,
          plainUtf8Limit: _smallPlainLimit,
          envelopeBytesLimit: _smallEnvelopeLimit,
          encryptWorker: () async {
            workerInvocations += 1;
            return ToolboxCryptoEncryptResult(
              envelopeBytes: envelope,
              cipherBytes: cipher,
              algorithm: ToolboxCryptoAlgorithm.aesGcm,
              strength: ToolboxCryptoStrength.standard,
              cipherPreview: '',
              plainBytes: 1,
              keyFileSha256: null,
              keyProtection: CryptoNativeMemoryProtection.locked,
              workspaceProtection: CryptoNativeMemoryProtection.locked,
            );
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey<String>('crypto_text_input_field')),
      'hello',
    );
    await _invokeTextCryptoAction(tester);

    expect(workerInvocations, 1);
    expect(envelope, everyElement(0));
    expect(cipher, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerOversizedDecryptResultIsWipedBeforeUTF8Decode() {
  testWidgets('oversized decrypt result is wiped before UTF-8 decode', (
    tester,
  ) async {
    var workerInvocations = 0;
    final plain = Uint8List.fromList(
      List<int>.filled(_smallPlainLimit + 1, 0x61),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          credentialPrompt: _promptStrongCredential,
          initiallyDecrypt: true,
          plainUtf8Limit: _smallPlainLimit,
          envelopeBytesLimit: _smallEnvelopeLimit,
          decryptWorker: () async {
            workerInvocations += 1;
            return _decryptResult(plain);
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey<String>('crypto_text_input_field')),
      base64Encode(Uint8List.fromList(<int>[1, 2, 3, 4])),
    );
    await _invokeTextCryptoAction(tester);

    expect(workerInvocations, 1);
    expect(plain, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerValidBoundedInputReachesWorkerExactlyOnce() {
  testWidgets('valid bounded input reaches worker exactly once', (
    tester,
  ) async {
    var workerInvocations = 0;
    final envelope = Uint8List.fromList(<int>[1, 2, 3]);
    final result = _encryptResult(envelope);
    await tester.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          credentialPrompt: _promptStrongCredential,
          plainUtf8Limit: _smallPlainLimit,
          envelopeBytesLimit: _smallEnvelopeLimit,
          encryptWorker: () async {
            workerInvocations += 1;
            return result;
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey<String>('crypto_text_input_field')),
      'hello',
    );
    await _invokeTextCryptoAction(tester);

    expect(workerInvocations, 1);
    expect(envelope, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerPlaintextGuardUsesExactUTF8Bytes() {
  test('plaintext guard uses exact UTF-8 bytes', () {
    final exactAscii = List<String>.filled(
      textCryptoMaxPlainUtf8Bytes,
      'a',
    ).join();
    expect(
      validateTextCryptoPlainResourceForTesting(exactAscii),
      textCryptoMaxPlainUtf8Bytes,
    );
    expect(
      () => validateTextCryptoPlainResourceForTesting('${exactAscii}a'),
      throwsA(isA<ToolboxCryptoException>()),
    );

    final multibyte = List<String>.filled(
      textCryptoMaxPlainUtf8Bytes ~/ 3 + 1,
      '\u754c',
    ).join();
    expect(multibyte.length, lessThan(textCryptoMaxPlainUtf8Bytes));
    expect(
      () => validateTextCryptoPlainResourceForTesting(multibyte),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerPlaintextGuardRejectsUnpairedUTF16Surrogates() {
  test('plaintext guard rejects unpaired UTF-16 surrogates', () {
    final loneHigh = String.fromCharCode(0xd800);
    final loneLow = String.fromCharCode(0xdc00);
    final highThenAscii = '${String.fromCharCode(0xd800)}a';
    for (final malformed in <String>[loneHigh, loneLow, highThenAscii]) {
      expect(
        () => validateTextCryptoPlainResourceForTesting(malformed),
        throwsA(
          isA<ToolboxCryptoException>().having(
            (error) => error.message,
            'message',
            'Text input contains invalid Unicode.',
          ),
        ),
      );
    }
    expect(validateTextCryptoPlainResourceForTesting('\ud83d\ude00'), 4);
  });
}

void _registerEnvelopeGuardAcceptsExactCapAndRejectsCapPlusOne() {
  test('envelope guard accepts exact cap and rejects cap plus one', () {
    final exact = base64Encode(Uint8List(textCryptoMaxEnvelopeBytes));
    final oversized = base64Encode(Uint8List(textCryptoMaxEnvelopeBytes + 1));
    expect(
      validateTextCryptoEnvelopeResourceForTesting(exact),
      textCryptoMaxEnvelopeBytes,
    );
    expect(
      () => validateTextCryptoEnvelopeResourceForTesting(oversized),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerEnvelopeGuardRequiresCanonicalStandardBase64() {
  test('envelope guard requires canonical standard Base64', () {
    expect(validateTextCryptoEnvelopeResourceForTesting('AA=='), 1);
    expect(validateTextCryptoEnvelopeResourceForTesting('AAA='), 2);
    expect(validateTextCryptoEnvelopeResourceForTesting('AAAA'), 3);
    for (final invalid in <String>[
      'AB==',
      'AAB=',
      'AA=',
      'AA===',
      '=AAA',
      'AA=A',
      'AA==\n',
      'AA-_',
    ]) {
      expect(
        () => validateTextCryptoEnvelopeResourceForTesting(invalid),
        throwsA(isA<ToolboxCryptoException>()),
        reason: invalid,
      );
    }
  });
}

void _registerAllSupportedTextConfigurationsFitTheEnvelopeCap() {
  test('all supported text configurations fit the envelope cap', () {
    final service = ToolboxCryptoService();
    for (final algorithm in ToolboxCryptoAlgorithm.values) {
      for (final strength in ToolboxCryptoStrength.values) {
        for (final signatureMode in ToolboxCryptoSignatureMode.values) {
          final estimate = service.estimateEnvelopeSize(
            plainBytes: textCryptoMaxPlainUtf8Bytes,
            algorithm: algorithm,
            strength: strength,
            fileName: 'text_message.txt',
            mediaType: 'text/plain;charset=utf-8',
            cascade: algorithm == ToolboxCryptoAlgorithm.customCascade
                ? ToolboxCryptoCascadeCipher.values
                : null,
            keyBits: ToolboxCryptoKeyBits.bits256,
            macAlgorithm: ToolboxCryptoMacAlgorithm.whirlpool,
            signatureMode: signatureMode,
          );
          expect(
            estimate.recommendedBytes,
            lessThanOrEqualTo(textCryptoMaxEnvelopeBytes),
            reason: '$algorithm / $strength / $signatureMode',
          );
        }
      }
    }
  });
}

void _registerTestingLimitsCannotWidenProductionResourceBoundaries() {
  test('testing limits cannot widen production resource boundaries', () {
    expect(
      () => buildTextCryptoToolPageForTesting(
        plainUtf8Limit: textCryptoMaxPlainUtf8Bytes + 1,
      ),
      throwsArgumentError,
    );
    expect(
      () => buildTextCryptoToolPageForTesting(
        envelopeBytesLimit: textCryptoMaxEnvelopeBytes + 1,
      ),
      throwsArgumentError,
    );
  });
}
