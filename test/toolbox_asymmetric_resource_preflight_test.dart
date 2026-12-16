@Tags(<String>['slow'])
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_asymmetric_key_test_support.dart';

const String _fingerprint =
    '0000000000000000000000000000000000000000000000000000000000000000';

void main() {
  setUp(() {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'toolbox.crypto.asymmetric.verify_match': 'Signature matches',
      },
    });
  });
  tearDown(AppI18nCatalog.resetForTesting);

  group('asymmetric resource preflight', () {
    _registerUsesExactProductionUTF8AndJSONBoundaries();

    _registerTestingLimitsCanOnlyTightenProductionResourceLimits();

    _registerRejectsNonCanonicalAndOversizedEnvelopeBase64();

    _registerSignRejectsOversizedMessageBeforeItsWorker();

    _registerStructuredAsymmetricFieldsDisableIMERewriting();

    _registerVerifyRejectsMessageKeyAndSignatureBeforeWorker();

    _registerRecipientEncryptRejectsPlaintextAndKeyBeforeWorker();

    _registerRecipientDecryptRejectsCipherAndWipesResultBytes();

    _registerRecipientTextDecryptRejectsMalformedUTF8AndWipesBytes();
  });
}

void _registerUsesExactProductionUTF8AndJSONBoundaries() {
  test('uses exact production UTF-8 and JSON boundaries', () {
    final exactMessage = List<String>.filled(
      ToolboxCryptoService.maxAsymmetricTextUtf8Bytes ~/ 2,
      '\u00e9',
    ).join();
    expect(
      ToolboxCryptoService.validateAsymmetricTextResource(exactMessage),
      ToolboxCryptoService.maxAsymmetricTextUtf8Bytes,
    );
    expect(
      () => ToolboxCryptoService.validateAsymmetricTextResource(
        '$exactMessage\u0061',
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => ToolboxCryptoService.validateAsymmetricEncryptionPlainTextResource(
        'text',
        algorithm: ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    final exactJson = List<String>.filled(
      ToolboxCryptoService.maxAsymmetricJsonCharacters,
      'a',
    ).join();
    expect(
      ToolboxCryptoService.validateAsymmetricJsonResource(exactJson),
      ToolboxCryptoService.maxAsymmetricJsonCharacters,
    );
    expect(
      () => ToolboxCryptoService.validateAsymmetricJsonResource(
        '$exactJson\u0061',
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerTestingLimitsCanOnlyTightenProductionResourceLimits() {
  test('testing limits can only tighten production resource limits', () {
    expect(
      () => buildAsymmetricCryptoToolPageForTesting(
        messageUtf8Limit: ToolboxCryptoService.maxAsymmetricTextUtf8Bytes + 1,
      ),
      throwsArgumentError,
    );
    expect(
      () => buildAsymmetricCryptoToolPageForTesting(
        jsonCharacterLimit:
            ToolboxCryptoService.maxAsymmetricJsonCharacters + 1,
      ),
      throwsArgumentError,
    );
    expect(
      () => buildAsymmetricCryptoToolPageForTesting(
        startInSignVerifyMode: true,
        startInRecipientMode: true,
      ),
      throwsArgumentError,
    );
  });
}

void _registerRejectsNonCanonicalAndOversizedEnvelopeBase64() {
  test('rejects non-canonical and oversized standard-envelope Base64', () {
    final service = ToolboxCryptoService();
    final keyPair = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
    );
    addTearDown(keyPair.dispose);
    final message = Uint8List.fromList(utf8.encode('canonical input'));
    final signature = service.signBytesWithNativeKey(
      bytes: message,
      key: keyPair.key,
    );
    final signatureDocument =
        jsonDecode(signature.signatureText) as Map<String, dynamic>;
    final signatureBytes = signatureDocument['signature']! as String;
    signatureDocument['signature'] = '$signatureBytes=';
    expect(
      () => service.verifyBytes(
        bytes: message,
        publicKeyText: keyPair.publicKeyText,
        signatureText: jsonEncode(signatureDocument),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    final cipher = service.encryptBytesWithPublicKey(
      plainBytes: message,
      publicKeyText: keyPair.publicKeyText,
    );
    final cipherDocument =
        jsonDecode(cipher.cipherText) as Map<String, dynamic>;
    final cipherBytes = cipherDocument['ciphertext']! as String;
    cipherDocument['ciphertext'] = '$cipherBytes=';
    expect(
      () => service.decryptBytesWithNativeKey(
        cipherText: jsonEncode(cipherDocument),
        key: keyPair.key,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    // Standard-envelope fields are capped at 4096 characters, so this
    // canonical Base64 value is rejected before a decoder result is retained.
    cipherDocument['ciphertext'] = List<String>.filled(4100, 'A').join();
    expect(
      () => service.decryptBytesWithNativeKey(
        cipherText: jsonEncode(cipherDocument),
        key: keyPair.key,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    message.fillRange(0, message.length, 0);
  });
}

void _registerSignRejectsOversizedMessageBeforeItsWorker() {
  testWidgets('sign rejects an oversized message before its worker', (
    tester,
  ) async {
    var invocations = 0;
    Uint8List? observedBytes;
    await _pumpPage(
      tester,
      buildAsymmetricCryptoToolPageForTesting(
        startInSignVerifyMode: true,
        messageUtf8Limit: 4,
        jsonCharacterLimit: 4,
        signWorker: ({required Uint8List bytes}) async {
          invocations += 1;
          expect(utf8.decode(bytes), '\u00e9\u00e9');
          observedBytes = bytes;
          return const ToolboxCryptoAsymmetricSignatureResult(
            algorithm: ToolboxCryptoAsymmetricAlgorithm.ecP256,
            signatureText: 'ssss',
            publicKeyFingerprint: _fingerprint,
          );
        },
      ),
    );

    await _enter(tester, 'crypto_asymmetric_message_field', '\u00e9\u00e9a');
    await _tapAction(tester, 'crypto_asymmetric_sign_button');
    expect(invocations, 0);
    _expectField(tester, 'crypto_asymmetric_message_field', '\u00e9\u00e9a');

    await _enter(tester, 'crypto_asymmetric_message_field', '\u00e9\u00e9');
    await _tapAction(tester, 'crypto_asymmetric_sign_button');
    expect(invocations, 1);
    expect(observedBytes, isNotNull);
    expect(observedBytes, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerStructuredAsymmetricFieldsDisableIMERewriting() {
  testWidgets('structured asymmetric fields disable IME rewriting', (
    tester,
  ) async {
    await _pumpPage(
      tester,
      buildAsymmetricCryptoToolPageForTesting(startInSignVerifyMode: true),
    );
    for (final key in <String>[
      'crypto_asymmetric_message_field',
      'crypto_asymmetric_public_key_field',
      'crypto_asymmetric_signature_field',
    ]) {
      final field = tester.widget<TextField>(find.byKey(ValueKey<String>(key)));
      expect(field.enableIMEPersonalizedLearning, isFalse, reason: key);
      expect(field.autocorrect, isFalse, reason: key);
      expect(field.enableSuggestions, isFalse, reason: key);
      expect(field.smartDashesType, SmartDashesType.disabled, reason: key);
      expect(field.smartQuotesType, SmartQuotesType.disabled, reason: key);
    }
    expect(tester.takeException(), isNull);
  });
}

void _registerVerifyRejectsMessageKeyAndSignatureBeforeWorker() {
  testWidgets('verify rejects message, key, and signature before worker', (
    tester,
  ) async {
    var invocations = 0;
    Uint8List? observedBytes;
    await _pumpPage(
      tester,
      buildAsymmetricCryptoToolPageForTesting(
        startInSignVerifyMode: true,
        messageUtf8Limit: 4,
        jsonCharacterLimit: 4,
        verifyWorker:
            ({
              required Uint8List bytes,
              required String publicKeyText,
              required String signatureText,
            }) async {
              invocations += 1;
              expect(utf8.decode(bytes), 'mmmm');
              expect(publicKeyText, 'pppp');
              expect(signatureText, 'ssss');
              observedBytes = bytes;
              return const ToolboxCryptoAsymmetricVerifyResult(
                algorithm: ToolboxCryptoAsymmetricAlgorithm.ecP256,
                isValid: true,
                publicKeyFingerprint: _fingerprint,
              );
            },
      ),
    );

    await _tapAction(tester, 'crypto_asymmetric_open_management');
    expect(
      find
          .byKey(const ValueKey('crypto_asymmetric_key_name_field'))
          .hitTestable(),
      findsOneWidget,
    );
    await _enter(tester, 'crypto_asymmetric_message_field', 'mmmmm');
    await _enter(tester, 'crypto_asymmetric_public_key_field', 'pppp');
    await _enter(tester, 'crypto_asymmetric_signature_field', 'ssss');
    await _tapAction(tester, 'crypto_asymmetric_verify_button');
    expect(invocations, 0);

    await _enter(tester, 'crypto_asymmetric_message_field', 'mmmm');
    await _enter(tester, 'crypto_asymmetric_public_key_field', 'ppppp');
    await _tapAction(tester, 'crypto_asymmetric_verify_button');
    expect(invocations, 0);
    _expectField(tester, 'crypto_asymmetric_public_key_field', 'ppppp');

    await _enter(tester, 'crypto_asymmetric_public_key_field', 'pppp');
    await _enter(tester, 'crypto_asymmetric_signature_field', 'sssss');
    await _tapAction(tester, 'crypto_asymmetric_verify_button');
    expect(invocations, 0);
    _expectField(tester, 'crypto_asymmetric_signature_field', 'sssss');

    await _enter(tester, 'crypto_asymmetric_signature_field', 'ssss');
    await _tapAction(tester, 'crypto_asymmetric_verify_button');
    expect(invocations, 1);
    expect(observedBytes, everyElement(0));
    for (final input in {
      'message': 'mmmm',
      'public_key': 'pppp',
      'signature': 'ssss',
    }.entries) {
      expect(find.text('Signature matches'), findsOneWidget);
      final field = 'crypto_asymmetric_${input.key}_field';
      await _enter(tester, field, '${input.value}x');
      expect(find.text('Signature matches'), findsNothing);
      await _tapAction(tester, 'crypto_asymmetric_verify_button');
      expect(find.text('Signature matches'), findsNothing);
      await _enter(tester, field, input.value);
      await _tapAction(tester, 'crypto_asymmetric_verify_button');
    }
    expect(tester.takeException(), isNull);
  });
}

void _registerRecipientEncryptRejectsPlaintextAndKeyBeforeWorker() {
  testWidgets('Recipient encrypt rejects plaintext and key before worker', (
    tester,
  ) async {
    var invocations = 0;
    Uint8List? observedBytes;
    await _pumpPage(
      tester,
      buildAsymmetricCryptoToolPageForTesting(
        startInRecipientMode: true,
        messageUtf8Limit: 4,
        jsonCharacterLimit: 4,
        encryptWorker:
            ({
              required Uint8List plainBytes,
              required String publicKeyText,
            }) async {
              invocations += 1;
              expect(utf8.decode(plainBytes), 'mmmm');
              expect(publicKeyText, 'pppp');
              observedBytes = plainBytes;
              return const ToolboxCryptoAsymmetricCipherResult(
                algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
                cipherText: 'cccc',
                publicKeyFingerprint: _fingerprint,
                cipherBytes: 256,
              );
            },
      ),
    );

    await _enter(tester, 'crypto_asymmetric_message_field', 'mmmmm');
    await _enter(tester, 'crypto_asymmetric_public_key_field', 'pppp');
    await _tapAction(tester, 'crypto_asymmetric_encrypt_button');
    expect(invocations, 0);
    _expectField(tester, 'crypto_asymmetric_message_field', 'mmmmm');

    await _enter(tester, 'crypto_asymmetric_message_field', 'mmmm');
    await _enter(tester, 'crypto_asymmetric_public_key_field', 'ppppp');
    await _tapAction(tester, 'crypto_asymmetric_encrypt_button');
    expect(invocations, 0);
    _expectField(tester, 'crypto_asymmetric_public_key_field', 'ppppp');

    await _enter(tester, 'crypto_asymmetric_public_key_field', 'pppp');
    await _tapAction(tester, 'crypto_asymmetric_encrypt_button');
    expect(invocations, 1);
    expect(observedBytes, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerRecipientDecryptRejectsCipherAndWipesResultBytes() {
  testWidgets('Recipient decrypt rejects cipher and wipes result bytes', (
    tester,
  ) async {
    var invocations = 0;
    Uint8List? observedResult;
    await _pumpPage(
      tester,
      buildAsymmetricCryptoToolPageForTesting(
        startInRecipientMode: true,
        messageUtf8Limit: 4,
        jsonCharacterLimit: 4,
        decryptWorker: ({required String cipherText}) async {
          invocations += 1;
          expect(cipherText, 'cccc');
          observedResult = Uint8List.fromList(utf8.encode('ok'));
          return observedResult!;
        },
      ),
    );

    await _enter(tester, 'crypto_asymmetric_cipher_field', 'ccccc');
    await _tapAction(tester, 'crypto_asymmetric_decrypt_button');
    expect(invocations, 0);
    _expectField(tester, 'crypto_asymmetric_cipher_field', 'ccccc');

    await _enter(tester, 'crypto_asymmetric_cipher_field', 'cccc');
    await _tapAction(tester, 'crypto_asymmetric_decrypt_button');
    expect(invocations, 1);
    expect(observedResult, everyElement(0));
    expect(
      find.byKey(const ValueKey<String>('crypto_asymmetric_plain_output')),
      findsOneWidget,
    );
    await _enter(tester, 'crypto_asymmetric_cipher_field', 'ccccc');
    expect(
      find.byKey(const ValueKey('crypto_asymmetric_copy_plain_output')),
      findsNothing,
    );
    await _tapAction(tester, 'crypto_asymmetric_decrypt_button');
    expect(
      find.byKey(const ValueKey('crypto_asymmetric_plain_output')),
      findsNothing,
    );
    expect(invocations, 1);
    expect(tester.takeException(), isNull);
  });
}

void _registerRecipientTextDecryptRejectsMalformedUTF8AndWipesBytes() {
  testWidgets(
    'Recipient text decrypt rejects malformed UTF-8 and wipes bytes',
    (tester) async {
      Uint8List? observedResult;
      await _pumpPage(
        tester,
        buildAsymmetricCryptoToolPageForTesting(
          startInRecipientMode: true,
          jsonCharacterLimit: 4,
          decryptWorker: ({required String cipherText}) async {
            observedResult = Uint8List.fromList(<int>[0xc3]);
            return observedResult!;
          },
        ),
      );

      await _enter(tester, 'crypto_asymmetric_cipher_field', 'cccc');
      await _tapAction(tester, 'crypto_asymmetric_decrypt_button');

      expect(observedResult, everyElement(0));
      expect(
        find.byKey(const ValueKey<String>('crypto_asymmetric_plain_output')),
        findsNothing,
      );
      expect(tester.takeException(), isNull);
    },
  );
}

Future<void> _pumpPage(WidgetTester tester, Widget page) async {
  await tester.pumpWidget(MaterialApp(home: page));
  await tester.pumpAndSettle();
}

Future<void> _enter(WidgetTester tester, String fieldKey, String value) async {
  final field = find.byKey(ValueKey<String>(fieldKey));
  await tester.ensureVisible(field);
  await tester.enterText(field, value);
  await tester.pump();
}

Future<void> _tapAction(WidgetTester tester, String actionKey) async {
  final action = find.byKey(ValueKey<String>(actionKey));
  await tester.ensureVisible(action);
  await tester.pump();
  await tester.tap(action);
  await tester.pumpAndSettle();
}

void _expectField(WidgetTester tester, String fieldKey, String value) {
  final field = tester.widget<TextField>(
    find.byKey(ValueKey<String>(fieldKey)),
  );
  expect(field.controller!.text, value);
}
