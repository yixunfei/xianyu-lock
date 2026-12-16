import 'dart:convert';

import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/features/text_crypto/text_crypto_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_tool_handoff.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_text_crypto.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/communication_artifact_return.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/native_credential_test_support.dart';
import '../toolbox_steganography_picker_interaction/support.dart';

final _artifact = SecureCommunicationArtifact(
  kind: 'message',
  generation: Uint8List.fromList(List.filled(16, 5)),
  senderRole: 2,
  slot: 20,
  bytes: Uint8List.fromList([1, 255, 2, 254]),
);

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  testWidgets(
    'ordinary or partial tool output never offers communication return',
    (tester) async {
      for (final text in [
        'ordinary text',
        '{}',
        utf8.decode(_artifact.encode()).substring(1),
      ]) {
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: CommunicationArtifactReturn(
                text: text,
                enabled: true,
                onReturn: (_) => fail('ordinary text returned'),
              ),
            ),
          ),
        );
        expect(
          find.byKey(const ValueKey('communication_artifact_return')),
          findsNothing,
        );
      }
    },
  );
  testWidgets(
    'complete result is immutable and returned only once on repeated clicks',
    (tester) async {
      final returned = <SecureCommunicationArtifact>[];
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: CommunicationArtifactReturn(
              text: utf8.decode(_artifact.encode()),
              enabled: true,
              onReturn: returned.add,
            ),
          ),
        ),
      );
      final button = tester.widget<OutlinedButton>(find.byType(OutlinedButton));
      button.onPressed!();
      button.onPressed!();
      await tester.pump();
      expect(returned, hasLength(1));
      expect(returned.single.encode(), _artifact.encode());
      expect(
        tester.widget<OutlinedButton>(find.byType(OutlinedButton)).onPressed,
        isNull,
      );
    },
  );
  _routeTests();
  _decryptionTest();
  _realTextRoundTripTest();
}

void _realTextRoundTripTest() {
  testWidgets(
    'real text encryption and page decryption return exact communication bytes',
    (tester) async {
      final credential = createNativeTestCredential('M1-test-credential');
      final encrypted = ToolboxCryptoService().encryptBytes(
        plainBytes: _artifact.encode(),
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: credential,
      );
      credential.dispose();
      SecureCommunicationArtifact? received;
      Future<void>? reception;
      final receiver = CommunicationArtifactReceiver(
        revalidate: () async {},
        receive: (value) async => received = value,
        target: () => CommunicationArtifactTarget(
          generation: _artifact.generation,
          role: 1,
          hasSession: true,
          hasPeerInvitation: true,
          recoveryRequired: false,
        ),
      );
      await tester.pumpWidget(
        MaterialApp(
          home: buildTextCryptoToolPageForTesting(
            initiallyDecrypt: true,
            credentialPrompt: _credential,
            onCommunicationReturn: (value) =>
                reception = receiver.accept(value),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('crypto_text_input_field')),
        base64Encode(encrypted.envelopeBytes),
      );
      tester
          .widget<FilledButton>(
            find.byKey(const ValueKey('crypto_text_action_button')),
          )
          .onPressed!();
      final button = find.byKey(
        const ValueKey('communication_artifact_return'),
      );
      await steganographyPickerTestPumpUntil(
        tester,
        () => button.evaluate().isNotEmpty,
      );
      expect(received, isNull);
      tester.widget<OutlinedButton>(button).onPressed!();
      await reception;
      expect(received?.encode(), _artifact.encode());
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pumpAndSettle();
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _routeTests() {
  testWidgets('tool timeout releases route and rejects its stale callback', (
    tester,
  ) async {
    Object? error;
    SecureCommunicationArtifact? returned;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => Scaffold(
            body: TextButton(
              onPressed: () async {
                try {
                  returned = await openCommunicationTool(
                    context,
                    steganography: false,
                    timeout: const Duration(seconds: 1),
                  );
                } on Object catch (e) {
                  error = e;
                }
              },
              child: const Text('open'),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    final target = tester.widget<TextCryptoPageConfig>(
      find.byWidgetPredicate((widget) => widget is TextCryptoPageConfig),
    );
    final callback = target.onCommunicationReturn!;
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(error, CommunicationOperationIssue.handoffExpired);
    callback(_artifact);
    await tester.pumpAndSettle();
    expect(returned, isNull);
    expect(find.text('open'), findsOneWidget);
  });
  testWidgets('typed return closes only its destination and preserves source', (
    tester,
  ) async {
    SecureCommunicationArtifact? returned;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => Scaffold(
            body: TextButton(
              onPressed: () async {
                returned = await openCommunicationTool(
                  context,
                  steganography: false,
                );
              },
              child: const Text('source'),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('source'));
    await tester.pumpAndSettle();
    final target = tester.widget<TextCryptoPageConfig>(
      find.byWidgetPredicate((widget) => widget is TextCryptoPageConfig),
    );
    target.onCommunicationReturn!(_artifact);
    target.onCommunicationReturn!(_artifact);
    await tester.pumpAndSettle();
    expect(returned?.encode(), _artifact.encode());
    expect(find.text('source'), findsOneWidget);
  });
}

void _decryptionTest() {
  testWidgets(
    'text decrypt result exposes explicit typed communication return',
    (tester) async {
      SecureCommunicationArtifact? returned;
      final resultBytes = _artifact.encode();
      await tester.pumpWidget(
        MaterialApp(
          home: buildTextCryptoToolPageForTesting(
            initiallyDecrypt: true,
            onCommunicationReturn: (artifact) => returned = artifact,
            credentialPrompt: _credential,
            decryptWorker: () async => ToolboxCryptoDecryptResult(
              plainBytes: resultBytes,
              algorithm: ToolboxCryptoAlgorithm.aesGcm,
              strength: ToolboxCryptoStrength.standard,
              cipherPreview: '',
              keyFileSha256: null,
              keyProtection: CryptoNativeMemoryProtection.locked,
              workspaceProtection: CryptoNativeMemoryProtection.locked,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('crypto_text_input_field')),
        'AQIDBA==',
      );
      tester
          .widget<FilledButton>(
            find.byKey(const ValueKey('crypto_text_action_button')),
          )
          .onPressed!();
      await tester.pumpAndSettle();
      expect(resultBytes, everyElement(0));
      expect(returned, isNull);
      final button = find.byKey(
        const ValueKey('communication_artifact_return'),
      );
      expect(button, findsOneWidget);
      tester.widget<OutlinedButton>(button).onPressed!();
      await tester.pump();
      expect(returned?.encode(), _artifact.encode());
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

Future<NativeCryptoCredentialResult> _credential({
  required bool confirmation,
  required bool allowEmpty,
  required int minimumUnicodeScalars,
}) async => NativeCryptoCredentialResult.accepted(
  createNativeTestCredential('M1-test-credential'),
);
