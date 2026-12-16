import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_controller.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native_payload.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/text_steganography/text_steganography_page.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'text_steganography_page_test_fakes.dart';

final _identity = SecureCommunicationPublicIdentity(
  rootPublicKey: Uint8List.fromList(List.filled(32, 1)),
  mlsLeafSignaturePublicKey: Uint8List.fromList(List.filled(32, 2)),
);

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  testWidgets('identity export chooses large bucket and skips payload prompt', (
    tester,
  ) async {
    final secrets = FakeTextSteganographySecretInteractor();
    final controller = _controller(FakeTextSteganographySession());
    await loadTextSteganographyTestCarriers(controller);
    await _pump(tester, controller, secrets, identity: _identity);
    expect(controller.state.bucket, TextSteganographyBucket.large);
    await _run(tester);
    expect(controller.state.encodedOutputAvailable, isTrue);
    expect(
      controller.encodedCarriers,
      hasLength(TextSteganographyBucket.large.requiredCarriers),
    );
    expect(secrets.lastPrompt, isNull);
    expect(tester.takeException(), isNull);
  }, timeout: const Timeout(Duration(seconds: 15)));

  for (final public in [true, false]) {
    testWidgets(
      'decoded ${public ? 'public identity returns keys' : 'ordinary secret stays opaque'}',
      (tester) async {
        final payload = NativeTextSteganographyPayloadHandle.adopt(
          CryptoNative.createDisplayCredential(
            public
                ? SecureCommunicationExchangeCodec.encodePublicIdentityToken(
                    _identity,
                  )
                : 'ordinary private payload',
          ),
        );
        final controller = _controller(
          FakeTextSteganographySession(
            decodeJob: ImmediateTextSteganographyDecodeJob(
              result: TextSteganographyDecodeResult(
                payload: payload,
                bucket: TextSteganographyBucket.large,
                requiredCarriers:
                    TextSteganographyBucket.large.requiredCarriers,
              ),
            ),
          ),
        );
        await loadTextSteganographyTestCarriers(controller);
        SecureCommunicationExchangePayload? received;
        await _pump(
          tester,
          controller,
          FakeTextSteganographySecretInteractor(),
          decode: true,
          onReturn: (value) => received = value,
        );
        await _run(tester);
        final button = find.byKey(
          const ValueKey('communication_exchange_return'),
        );
        expect(controller.state.decodedPayloadAvailable, isTrue);
        if (public) {
          expect(button, findsOneWidget);
          tester.widget<OutlinedButton>(button).onPressed!();
          await tester.pump();
          expect(
            received?.publicIdentity?.rootPublicKey,
            _identity.rootPublicKey,
          );
          expect(
            received?.publicIdentity?.mlsLeafSignaturePublicKey,
            _identity.mlsLeafSignaturePublicKey,
          );
        } else {
          expect(button, findsNothing);
          expect(received, isNull);
        }
        await tester.pumpWidget(const SizedBox.shrink());
        expect(tester.takeException(), isNull);
      },
      timeout: const Timeout(Duration(seconds: 15)),
    );
  }
}

TextSteganographyController _controller(FakeTextSteganographySession session) =>
    createTextSteganographyTestController(
      keyProvider: FakeTextSteganographyKeyProvider(),
      session: session,
      importer: FakeTextSteganographyImporter(
        textSteganographyTestCarriers(
          TextSteganographyBucket.large.requiredCarriers,
        ),
      ),
    );

Future<void> _pump(
  WidgetTester tester,
  TextSteganographyController controller,
  FakeTextSteganographySecretInteractor secrets, {
  SecureCommunicationPublicIdentity? identity,
  bool decode = false,
  ValueChanged<SecureCommunicationExchangePayload>? onReturn,
}) async {
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  await tester.pumpWidget(
    MaterialApp(
      home: TextSteganographyPage(
        controllerForTesting: controller,
        secretInteractorForTesting: secrets,
        initialPublicIdentity: identity,
        initiallyDecode: decode,
        onExchangeReturn: onReturn,
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _run(WidgetTester tester) async {
  final button = find.byKey(const ValueKey('text_steganography_run'));
  await Scrollable.ensureVisible(
    tester.element(button),
    duration: Duration.zero,
  );
  await tester.pump();
  await tester.tap(button);
  await tester.pumpAndSettle();
}
