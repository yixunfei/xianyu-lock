import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_stage_options.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/native_credential_test_support.dart';
import '../support/steganography_handle_test_facade.dart';
import '../toolbox_steganography_picker_interaction/support.dart';
import '../toolbox_steganography_service/support.dart';

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  testWidgets(
    'real PNG embedding and page extraction return the exact envelope to reception',
    (tester) async {
      final artifact = SecureCommunicationArtifact(
        kind: 'message',
        generation: Uint8List.fromList(List.filled(16, 4)),
        senderRole: 1,
        slot: 20,
        bytes: Uint8List.fromList(List.generate(512, (i) => i & 255)),
      );
      final credential = createNativeTestCredential(
        'Strong-Stego-Test-Credential-2026!',
      );
      final embedded = ToolboxSteganographyService().embedText(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: steganographyTestMakePngCarrier(width: 256, height: 256),
        text: utf8.decode(artifact.encode()),
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: credential,
        allowCarrierOverwrite: true,
      );
      credential.dispose();
      SecureCommunicationArtifact? received;
      var validations = 0;
      final receiver = CommunicationArtifactReceiver(
        revalidate: () async => validations++,
        receive: (value) async => received = value,
        target: () => CommunicationArtifactTarget(
          generation: artifact.generation,
          role: 2,
          hasSession: true,
          hasPeerInvitation: true,
          recoveryRequired: false,
        ),
      );
      Future<void>? reception;
      await steganographyPickerTestPumpPage(
        tester,
        onExchangeReturn: (value) {
          expect(value.kind, SecureCommunicationExchangeKind.artifact);
          reception = receiver.accept(value.artifact);
        },
        picker: () async => [
          PlatformFile(
            name: 'communication.png',
            size: embedded.bytes.length,
            bytes: embedded.bytes,
          ),
        ],
      );
      final state = tester.state<SteganographyPageStateBase>(
        find.byWidgetPredicate((widget) => widget is SteganographyPageConfig),
      );
      state.steganographySetStegoMode(SteganographyMode.reveal);
      await tester.pump();
      steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
      await steganographyPickerTestPumpUntil(
        tester,
        () => state.steganographySourceBytes != null,
      );
      steganographyPickerTestInvokeButton(tester, 'life_stego_run_button')();
      await steganographyPickerTestPumpUntil(
        tester,
        () =>
            state.steganographyRevealResult != null && !state.steganographyBusy,
      );
      expect(received, isNull);
      final button = find.byKey(
        const ValueKey('communication_exchange_return'),
      );
      expect(button, findsOneWidget);
      tester.widget<OutlinedButton>(button).onPressed!();
      await reception;
      expect(received?.encode(), artifact.encode());
      expect(validations, 1);
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}
