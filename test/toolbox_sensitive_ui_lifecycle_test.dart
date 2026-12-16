@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_repository.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_content_media_codec_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_extra_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_hash_stream_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox/toolbox_ui_components.dart';
import 'package:crypto/crypto.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  tearDown(AppI18nCatalog.resetForTesting);

  _registerSensitiveTextMenusAllowOnlyPasteAndSelectAll();

  _registerSensitiveTextStaysVisibleButOptsOutOfAncestorSelection();

  _registerSensitiveInputBlocksKeyboardCopyAndCutButPreservesPaste();

  _registerContentPasteSettingsSwitch();

  _registerContentPastePreference();

  _registerSteganographyUsesNativeCredentialsAndClearsPayloads();

  _registerTextCryptoDropsTextWhenFocusIsLost();

  _registerHMACClearsAllInputsAndRejectsALateWorkerResult();

  _registerHMACRejectsHostileKeyInputBeforeWorkerInvocationWithoutTruncating();

  _registerAsymmetricPageClearsSensitiveTextInputs();

  _registerKeyFilePageKeepsCredentialsOutsideFlutter();

  _registerContentMediaDetachedCleanupDeduplicatesAndObeysOneAggregateBudget();

  _registerContentMediaCoversFirstThenReturnsWithClearedInputs();

  _registerHashPageRejectsALateDigestAfterLifecycleClear();

  _registerNativeHashPickerRejectsAWholeFileBytesFallback();

  _registerFileCryptoClearsVisibleStatusOnPause();

  _registerFileCryptoLifecycleCancellationWipesARunningWebReadBeforeRelease();

  _registerFileCryptoViewFocusCancellationWipesARunningWebReadBeforeRelease();

  _registerFileExportPickerRetainsADigestBoundOutputLease();

  _registerFileExportCancelPreservesKeySelection();

  _registerSensitiveToolActionsRemain48dpAt375dpWidth();
}

void _registerSensitiveTextMenusAllowOnlyPasteAndSelectAll() {
  test('sensitive text menus allow only paste and select all', () {
    final allItems = ContextMenuButtonType.values
        .map((type) => ContextMenuButtonItem(onPressed: () {}, type: type))
        .toList(growable: false);

    final allowed = sensitiveTextFieldContextMenuItemsForTesting(allItems);

    expect(
      allowed.map((item) => item.type),
      unorderedEquals(<ContextMenuButtonType>[
        ContextMenuButtonType.paste,
        ContextMenuButtonType.selectAll,
      ]),
    );
  });
}

void _registerSensitiveTextStaysVisibleButOptsOutOfAncestorSelection() {
  testWidgets(
    'sensitive text stays visible but opts out of ancestor selection',
    (tester) async {
      const secret = 'sensitive value must use an explicit copy action';
      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(
            body: SelectionArea(
              child: CipherVaultSensitiveText(
                secret,
                key: ValueKey<String>('sensitive_text'),
              ),
            ),
          ),
        ),
      );

      final sensitive = find.byKey(const ValueKey<String>('sensitive_text'));
      expect(sensitive, findsOneWidget);
      expect(find.text(secret), findsOneWidget);
      expect(
        find.descendant(of: sensitive, matching: find.byType(SelectableText)),
        findsNothing,
      );
      expect(
        SelectionContainer.maybeOf(tester.element(find.text(secret))),
        isNull,
      );
    },
  );
}

void _registerSensitiveInputBlocksKeyboardCopyAndCutButPreservesPaste() {
  testWidgets(
    'sensitive input blocks keyboard copy and cut but preserves paste',
    (tester) async {
      var clipboardText = 'SENTINEL';
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async {
          switch (call.method) {
            case 'Clipboard.setData':
              final arguments = call.arguments! as Map<dynamic, dynamic>;
              clipboardText = arguments['text']! as String;
              return null;
            case 'Clipboard.getData':
              return <String, Object?>{'text': clipboardText};
          }
          return null;
        },
      );
      addTearDown(() {
        tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          SystemChannels.platform,
          null,
        );
      });

      final controller = TextEditingController(text: 'TOP-SECRET');
      addTearDown(controller.dispose);
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: CipherVaultSensitiveTextInputBoundary(
              child: TextField(controller: controller, obscureText: false),
            ),
          ),
        ),
      );

      await tester.tap(find.byType(TextField));
      await tester.pump();
      final usesMeta =
          defaultTargetPlatform == TargetPlatform.macOS ||
          defaultTargetPlatform == TargetPlatform.iOS;
      final modifier = usesMeta
          ? LogicalKeyboardKey.metaLeft
          : LogicalKeyboardKey.controlLeft;

      Future<void> sendShortcut(LogicalKeyboardKey key) async {
        await tester.sendKeyDownEvent(modifier);
        await tester.sendKeyEvent(key);
        await tester.sendKeyUpEvent(modifier);
        await tester.pump();
      }

      controller.selection = TextSelection(
        baseOffset: 0,
        extentOffset: controller.text.length,
      );
      await sendShortcut(LogicalKeyboardKey.keyC);
      expect(clipboardText, 'SENTINEL');
      expect(controller.text, 'TOP-SECRET');

      await sendShortcut(LogicalKeyboardKey.keyX);
      expect(clipboardText, 'SENTINEL');
      expect(controller.text, 'TOP-SECRET');

      clipboardText = 'PASTED';
      await sendShortcut(LogicalKeyboardKey.keyV);
      await tester.pump(const Duration(milliseconds: 200));
      expect(controller.text, 'PASTED');
    },
    variant: const TargetPlatformVariant(<TargetPlatform>{
      TargetPlatform.windows,
      TargetPlatform.macOS,
      TargetPlatform.android,
      TargetPlatform.iOS,
    }),
  );
}

void _registerContentPasteSettingsSwitch() {
  testWidgets('settings switch turns content paste off and on', (tester) async {
    _installLifecycleTestTexts();
    final settings = CipherVaultSettingsController(
      settingsStore: _ContentPasteTestSettings(),
    );
    addTearDown(settings.dispose);
    await tester.pumpWidget(
      CipherVaultSettingsScope(
        controller: settings,
        child: MaterialApp(home: buildCipherVaultSettingsPage()),
      ),
    );
    await tester.pumpAndSettle();
    final toggle = find.byKey(
      const ValueKey<String>('settings_allow_content_paste'),
    );
    await tester.ensureVisible(toggle);
    await tester.pumpAndSettle();
    expect(tester.widget<SwitchListTile>(toggle).value, isTrue);

    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(settings.allowContentPaste, isFalse);
    expect(tester.widget<SwitchListTile>(toggle).value, isFalse);

    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(settings.allowContentPaste, isTrue);
  });
}

void _registerContentPastePreference() {
  for (final (fieldKey, buildPage) in <(String, Widget Function())>[
    ('life_stego_secret_field', buildSteganographyToolPageForTesting),
    (
      'life_stego_cover_secret_field',
      () => buildSteganographyToolPageForTesting(initialDualLayerEnabled: true),
    ),
    ('crypto_text_input_field', buildTextCryptoToolPageForTesting),
    ('content_media_text_field', buildContentMediaToolPageForTesting),
  ]) {
    testWidgets(
      'content paste setting controls $fieldKey',
      (tester) async {
        _installLifecycleTestTexts();
        final settings = CipherVaultSettingsController(
          settingsStore: _ContentPasteTestSettings(),
        );
        addTearDown(settings.dispose);
        var clipboardReads = 0;
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (
          call,
        ) async {
          if (call.method == 'Clipboard.getData') {
            clipboardReads++;
            return <String, Object?>{'text': '多行文本\n🔒'};
          }
          return null;
        });
        addTearDown(
          () =>
              messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );
        await tester.pumpWidget(
          CipherVaultSettingsScope(
            controller: settings,
            child: MaterialApp(home: buildPage()),
          ),
        );
        await tester.pumpAndSettle();
        final field = find.byKey(ValueKey<String>(fieldKey));
        final input = tester.widget<TextField>(field).controller!;

        Future<void> paste() async {
          await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
          await tester.sendKeyEvent(LogicalKeyboardKey.keyV);
          await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
          await tester.pump();
        }

        await tester.enterText(field, '');
        await paste();
        expect(clipboardReads, 1);
        expect(input.text, '多行文本\n🔒');

        await settings.setAllowContentPaste(false);
        await tester.pump();
        expect(
          tester.widget<TextField>(field).enableInteractiveSelection,
          isTrue,
          reason: 'Disabling paste still permits selecting text for editing.',
        );
        await tester.enterText(field, 'typed manually');
        await paste();
        expect(clipboardReads, 1);
        expect(input.text, 'typed manually');

        await settings.setAllowContentPaste(true);
        await tester.pump();
        await paste();
        expect(clipboardReads, 2);
        expect(input.text, contains('多行文本\n🔒'));
      },
      variant: const TargetPlatformVariant(<TargetPlatform>{
        TargetPlatform.windows,
      }),
    );
  }
}

class _ContentPasteTestSettings implements CipherVaultSettingsRepository {
  @override
  Future<Map<String, Object?>?> read() async => null;

  @override
  Future<void> write(Map<String, Object?> payload) async {}
}

void _registerSteganographyUsesNativeCredentialsAndClearsPayloads() {
  testWidgets('steganography uses native credentials and clears payloads', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: buildSteganographyToolPageForTesting(
          initialDualLayerEnabled: true,
        ),
      ),
    );
    await tester.pumpAndSettle();

    for (final key in <String>[
      'life_stego_secret_field',
      'life_stego_cover_secret_field',
    ]) {
      final finder = find.byKey(ValueKey<String>(key));
      final field = tester.widget<TextField>(finder);
      expect(field.enableIMEPersonalizedLearning, isFalse);
      expect(field.enableSuggestions, isFalse);
      expect(field.autocorrect, isFalse);
      expect(field.smartDashesType, SmartDashesType.disabled);
      expect(field.smartQuotesType, SmartQuotesType.disabled);
      expect(field.contextMenuBuilder, isNotNull);
      expect(
        find.ancestor(
          of: finder,
          matching: find.byType(CipherVaultSensitiveTextInputBoundary),
        ),
        findsOneWidget,
      );
    }

    final secret = find.byKey(
      const ValueKey<String>('life_stego_secret_field'),
    );
    final cover = find.byKey(
      const ValueKey<String>('life_stego_cover_secret_field'),
    );
    expect(
      find.byKey(const ValueKey<String>('life_stego_native_credential_prompt')),
      findsOneWidget,
    );
    expect(
      find.byKey(
        const ValueKey<String>(
          'life_stego_native_credential_prompt_input_button',
        ),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(
        const ValueKey<String>('life_stego_native_cover_credential_prompt'),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(const ValueKey<String>('life_stego_passphrase_field')),
      findsNothing,
    );
    expect(
      find.byKey(const ValueKey<String>('life_stego_cover_passphrase_field')),
      findsNothing,
    );
    await tester.enterText(secret, 'hidden payload');
    await tester.enterText(cover, 'cover payload');

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();

    expect(tester.widget<TextField>(secret).controller!.text, isEmpty);
    expect(tester.widget<TextField>(cover).controller!.text, isEmpty);
    await _resume(tester);
  });
}

void _registerTextCryptoDropsTextWhenFocusIsLost() {
  testWidgets('text crypto keeps credentials native and drops focused text', (
    tester,
  ) async {
    _installLifecycleTestTexts();
    await tester.pumpWidget(
      MaterialApp(home: buildTextCryptoToolPageForTesting()),
    );
    await tester.pumpAndSettle();

    final input = find.byKey(const ValueKey<String>('crypto_text_input_field'));
    expect(
      find.byKey(
        const ValueKey<String>('crypto_text_native_credential_prompt'),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(
        const ValueKey<String>(
          'crypto_text_native_credential_prompt_input_button',
        ),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(const ValueKey<String>('crypto_text_passphrase_field')),
      findsNothing,
    );
    await tester.enterText(input, 'sensitive plaintext');
    final previousEditor = tester.state<EditableTextState>(
      find.descendant(of: input, matching: find.byType(EditableText)),
    );

    tester.binding.handleViewFocusChanged(
      ui.ViewFocusEvent(
        viewId: tester.view.viewId,
        state: ui.ViewFocusState.unfocused,
        direction: ui.ViewFocusDirection.undefined,
      ),
    );
    await tester.pump();

    expect(tester.widget<TextField>(input).controller!.text, isEmpty);
    expect(
      previousEditor.mounted,
      isFalse,
      reason: 'Flutter-only blur discards undo history.',
    );
    await _refocus(tester);
  });
}

void _registerHMACClearsAllInputsAndRejectsALateWorkerResult() {
  testWidgets('HMAC clears all inputs and rejects a late worker result', (
    tester,
  ) async {
    _installLifecycleTestTexts();
    await tester.pumpWidget(MaterialApp(home: buildHmacToolPageForTesting()));
    await tester.pumpAndSettle();

    final text = find.byKey(const ValueKey<String>('crypto_hmac_text_field'));
    final secret = find.byKey(
      const ValueKey<String>('crypto_hmac_secret_field'),
    );
    final expected = find.byKey(
      const ValueKey<String>('crypto_hmac_expected_field'),
    );
    const inputText = 'epoch-sensitive payload';
    const secretText = 'epoch-sensitive secret';
    final digest = ToolboxCryptoExtraService()
        .calculateHmac(
          inputBytes: Uint8List.fromList(utf8.encode(inputText)),
          secret: secretText,
          algorithm: ToolboxCryptoHmacAlgorithm.sha256,
        )
        .hex;
    await tester.enterText(text, inputText);
    await tester.enterText(secret, secretText);
    await tester.enterText(expected, digest);
    final calculate = find.byKey(
      const ValueKey<String>('crypto_hmac_calculate_button'),
    );
    await tester.ensureVisible(calculate);
    await tester.pumpAndSettle();
    await tester.tap(calculate);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pumpAndSettle();

    expect(tester.widget<TextField>(text).controller!.text, isEmpty);
    expect(tester.widget<TextField>(secret).controller!.text, isEmpty);
    expect(tester.widget<TextField>(expected).controller!.text, isEmpty);
    expect(find.text(digest), findsNothing);
    await _resume(tester);
  });
}

void
_registerHMACRejectsHostileKeyInputBeforeWorkerInvocationWithoutTruncating() {
  testWidgets(
    'HMAC rejects hostile key input before worker invocation without truncating',
    (tester) async {
      _installLifecycleTestTexts();
      var workerInvocations = 0;
      await tester.pumpWidget(
        MaterialApp(
          home: buildHmacToolPageForTesting(
            worker:
                ({
                  required inputBytes,
                  required secret,
                  required algorithm,
                }) async {
                  workerInvocations += 1;
                  return ToolboxCryptoExtraService().calculateHmac(
                    inputBytes: inputBytes,
                    secret: secret,
                    algorithm: algorithm,
                  );
                },
          ),
        ),
      );
      await tester.pumpAndSettle();

      final text = find.byKey(const ValueKey<String>('crypto_hmac_text_field'));
      final secret = find.byKey(
        const ValueKey<String>('crypto_hmac_secret_field'),
      );
      const inputText = 'bounded HMAC payload';
      final oversizedSecret = _hmacAsciiText(
        ToolboxCryptoExtraService.maxHmacKeyBytes + 1,
      );
      await tester.enterText(text, inputText);
      await tester.enterText(secret, oversizedSecret);

      final calculate = find.byKey(
        const ValueKey<String>('crypto_hmac_calculate_button'),
      );
      await tester.ensureVisible(calculate);
      await tester.pumpAndSettle();
      await tester.tap(calculate);
      await tester.pumpAndSettle();

      expect(workerInvocations, 0);
      expect(tester.widget<TextField>(text).controller!.text, inputText);
      expect(
        tester.widget<TextField>(secret).controller!.text,
        oversizedSecret,
      );
      expect(
        tester.widget<FilledButton>(calculate).onPressed,
        isNotNull,
        reason: 'A resource rejection must settle the UI without a worker.',
      );
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerAsymmetricPageClearsSensitiveTextInputs() {
  testWidgets('asymmetric page clears sensitive text inputs', (tester) async {
    _installLifecycleTestTexts();
    await tester.pumpWidget(
      MaterialApp(home: buildAsymmetricCryptoToolPageForTesting()),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Sign and verify'));
    await tester.pumpAndSettle();

    final message = find.byKey(
      const ValueKey<String>('crypto_asymmetric_message_field'),
    );
    final publicKey = find.byKey(
      const ValueKey<String>('crypto_asymmetric_public_key_field'),
    );
    final signature = find.byKey(
      const ValueKey<String>('crypto_asymmetric_signature_field'),
    );
    await tester.enterText(message, 'message to sign');
    await tester.enterText(publicKey, 'public key material');
    await tester.enterText(signature, 'signature material');

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();

    expect(tester.widget<TextField>(message).controller!.text, isEmpty);
    expect(tester.widget<TextField>(publicKey).controller!.text, isEmpty);
    expect(tester.widget<TextField>(signature).controller!.text, isEmpty);
    await _resume(tester);
  });
}

void _registerKeyFilePageKeepsCredentialsOutsideFlutter() {
  testWidgets('key-file page keeps credentials outside Flutter', (
    tester,
  ) async {
    _installLifecycleTestTexts();
    await tester.pumpWidget(
      MaterialApp(home: buildKeyFileManagerPageForTesting()),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Passphrase-derived'));
    await tester.pumpAndSettle();

    expect(
      find.byKey(
        const ValueKey<String>('crypto_keyfile_native_credential_notice'),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(
        const ValueKey<String>(
          'crypto_keyfile_native_credential_notice_input_button',
        ),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(const ValueKey<String>('crypto_keyfile_passphrase_field')),
      findsNothing,
    );

    await _pause(tester);

    expect(
      find.byKey(const ValueKey<String>('crypto_keyfile_passphrase_field')),
      findsNothing,
    );
    await _resume(tester);
  });
}

void
_registerContentMediaDetachedCleanupDeduplicatesAndObeysOneAggregateBudget() {
  test('content media detached cleanup deduplicates and obeys one aggregate budget', () {
    const budget = ToolboxContentMediaSecureWiper.maxSynchronousZeroFillBytes;
    final first = Uint8List(64)..fillRange(0, 64, 0x11);
    final second = Uint8List(budget - first.length)
      ..fillRange(0, budget - first.length, 0x22);
    final beyondBudget = Uint8List(1)..first = 0x33;
    final oversized = Uint8List(budget + 1)..fillRange(0, budget + 1, 0x44);
    final clearedLengths = <int>[];

    final calls = clearContentMediaDetachedBuffersForTesting(
      <Uint8List?>[first, first, second, beyondBudget, oversized, null],
      zeroFillForTesting: (bytes) {
        clearedLengths.add(bytes.length);
        bytes.fillRange(0, bytes.length, 0);
      },
    );

    expect(calls, 2);
    expect(clearedLengths, <int>[first.length, second.length]);
    expect(first, everyElement(0));
    expect(second, everyElement(0));
    expect(beyondBudget.single, 0x33);
    expect(oversized.first, 0x44);
    expect(oversized.last, 0x44);
  });
}

void _registerContentMediaCoversFirstThenReturnsWithClearedInputs() {
  testWidgets('content media covers first, then returns with cleared inputs', (
    tester,
  ) async {
    _installLifecycleTestTexts();
    await tester.pumpWidget(
      MaterialApp(home: buildContentMediaToolPageForTesting()),
    );
    await tester.pumpAndSettle();

    final text = find.byKey(const ValueKey<String>('content_media_text_field'));
    expect(
      find.byKey(
        const ValueKey<String>('content_media_native_credential_prompt'),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(
        const ValueKey<String>(
          'content_media_native_credential_prompt_input_button',
        ),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(const ValueKey<String>('content_media_passphrase_field')),
      findsNothing,
    );
    await tester.enterText(text, 'content media secret');

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();

    expect(
      find.byKey(const ValueKey<String>('content_media_privacy_cover')),
      findsOneWidget,
    );
    expect(text, findsNothing);
    await _resume(tester);
    expect(
      find.byKey(const ValueKey<String>('content_media_privacy_cover')),
      findsNothing,
    );
    expect(tester.widget<TextField>(text).controller!.text, isEmpty);
    expect(
      find.byKey(
        const ValueKey<String>('content_media_native_credential_prompt'),
      ),
      findsOneWidget,
    );
  });
}

void _registerHashPageRejectsALateDigestAfterLifecycleClear() {
  testWidgets('hash page rejects a late digest after lifecycle clear', (
    tester,
  ) async {
    _installLifecycleTestTexts();
    final service = _DelayedHashStreamService();
    final admissionController = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 128 * 1024 * 1024,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    await tester.pumpWidget(
      MaterialApp(
        home: buildHashCheckToolPageForTesting(
          service: service,
          admissionController: admissionController,
        ),
      ),
    );
    await tester.pumpAndSettle();
    final input = find.byKey(const ValueKey<String>('hash_check_text_field'));
    await tester.enterText(input, 'hash secret');
    final calculate = find.byKey(
      const ValueKey<String>('hash_check_calculate_button'),
    );
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.pump();
    await tester.ensureVisible(calculate);
    await tester.pumpAndSettle();
    if (tester.getCenter(calculate).dy >=
        tester.view.physicalSize.height / tester.view.devicePixelRatio) {
      await tester.drag(find.byType(Scrollable).first, const Offset(0, -280));
      await tester.pumpAndSettle();
    }
    await tester.tap(calculate);
    await tester.pump();
    expect(service.started, isTrue);

    await _pause(tester);
    expect(tester.widget<TextField>(input).controller!.text, isEmpty);
    service.complete();
    await tester.pumpAndSettle();
    expect(find.text(_DelayedHashStreamService.digestHex), findsNothing);
    await _resume(tester);
  });
}

void _registerNativeHashPickerRejectsAWholeFileBytesFallback() {
  testWidgets('native hash picker rejects a whole-file bytes fallback', (
    tester,
  ) async {
    _installLifecycleTestTexts();
    final providerBytes = Uint8List.fromList(const <int>[1, 2, 3]);
    await tester.pumpWidget(
      MaterialApp(
        home: buildHashCheckToolPageForTesting(
          filePicker: () async => PlatformFile(
            name: 'sensitive.bin',
            size: providerBytes.length,
            bytes: providerBytes,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('File input'));
    await tester.pumpAndSettle();
    final pick = find.byKey(
      const ValueKey<String>('hash_check_pick_file_button'),
    );
    await tester.ensureVisible(pick);
    await tester.pumpAndSettle();
    await tester.tap(pick);
    await tester.pumpAndSettle();

    expect(providerBytes, everyElement(0));
    expect(find.textContaining('Source unavailable'), findsOneWidget);
    expect(find.textContaining('sensitive.bin'), findsNothing);
  });
}

void _registerFileCryptoClearsVisibleStatusOnPause() {
  testWidgets(
    'file crypto keeps credentials native and clears status on pause',
    (tester) async {
      _installLifecycleTestTexts();
      await tester.pumpWidget(
        MaterialApp(home: buildFileCryptoToolPageForTesting()),
      );
      await tester.pumpAndSettle();

      expect(
        find.byKey(
          const ValueKey<String>('file_crypto_native_credential_prompt'),
        ),
        findsOneWidget,
      );
      expect(
        find.byKey(
          const ValueKey<String>(
            'file_crypto_native_credential_prompt_input_button',
          ),
        ),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey<String>('file_crypto_passphrase_field')),
        findsNothing,
      );
      final encrypt = find.text('Encrypt file');
      await tester.ensureVisible(encrypt);
      await tester.pumpAndSettle();
      await tester.tap(encrypt);
      await tester.pump();
      expect(find.text('Choose a source first'), findsOneWidget);

      await _pause(tester);

      expect(find.text('Choose a source first'), findsNothing);
      expect(find.text('No source selected'), findsWidgets);
      expect(find.text('No result'), findsOneWidget);
      await _resume(tester);
    },
  );
}

void
_registerFileCryptoLifecycleCancellationWipesARunningWebReadBeforeRelease() {
  testWidgets(
    'file crypto lifecycle cancellation wipes a running Web read before release',
    (tester) => _expectFileCryptoWebReadBoundaryCancellation(
      tester,
      loseViewFocus: false,
    ),
  );
}

void
_registerFileCryptoViewFocusCancellationWipesARunningWebReadBeforeRelease() {
  testWidgets(
    'file crypto view-focus cancellation wipes a running Web read before release',
    (tester) => _expectFileCryptoWebReadBoundaryCancellation(
      tester,
      loseViewFocus: true,
    ),
  );
}

void _registerFileExportPickerRetainsADigestBoundOutputLease() {
  testWidgets(
    'file export picker retains a digest-bound output lease across lifecycle',
    (tester) async {
      var stage = 'setup';
      addTearDown(() => printOnFailure('stalled at stage: $stage'));
      _installLifecycleTestTexts();
      final fixture = await tester.runAsync(_createFileExportLifecycleFixture);
      final directory = fixture!.directory;
      final output = fixture.output;
      final target = fixture.target;
      final outputBytes = fixture.outputBytes;
      final outputDigest = fixture.outputDigest;
      stage = 'created temporary directory';
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      stage = 'wrote initial output';
      final pickerResult = Completer<String?>();
      addTearDown(() {
        if (!pickerResult.isCompleted) {
          pickerResult.complete(null);
        }
      });
      var pickerStarted = false;

      stage = 'pump widget';
      await tester.pumpWidget(
        MaterialApp(
          home: buildFileCryptoToolPageForTesting(
            initialOutput: FileCryptoTestingOutput(
              path: output.path,
              length: outputBytes.length,
              sha256: outputDigest,
              name: 'exported-output.bin',
            ),
            admissionController: ToolboxSecurityWorkAdmissionController(
              totalTransientBudgetBytes: 320 * 1024 * 1024,
              memoryHardLaneCount: 1,
              totalCpuSlots: 1,
            ),
            savePicker: () {
              pickerStarted = true;
              return pickerResult.future;
            },
          ),
        ),
      );
      stage = 'initial pump';
      await tester.pumpAndSettle();
      expect(
        find.byKey(
          const ValueKey<String>('file_crypto_native_credential_prompt'),
        ),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey<String>('file_crypto_passphrase_field')),
        findsNothing,
      );
      expect(
        find.byKey(
          const ValueKey<String>('file_crypto_confirm_passphrase_field'),
        ),
        findsNothing,
      );
      stage = 'scroll to export';
      await _startFileExportPicker(tester);
      expect(pickerStarted, isTrue);

      stage = 'system-picker inactive boundary';
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      expect(find.text(outputDigest), findsOneWidget);
      expect(await tester.runAsync(output.exists), isTrue);

      stage = 'resume and finish picker';
      await _completeFileExportLifecyclePicker(
        tester,
        pickerResult: pickerResult,
        target: target,
        output: output,
        outputBytes: outputBytes,
      );
      expect(tester.takeException(), isNull);

      stage = 'dispose page';
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump();
      stage = 'complete';
    },
    timeout: const Timeout(Duration(seconds: 15)),
  );
}

Future<void> _startFileExportPicker(WidgetTester tester) async {
  final export = find.byKey(
    const ValueKey<String>('file_crypto_export_button'),
  );
  FocusManager.instance.primaryFocus?.unfocus();
  await tester.pump();
  await tester.ensureVisible(export);
  await tester.pumpAndSettle();
  if (tester.getCenter(export).dy >= tester.view.physicalSize.height) {
    await tester.drag(find.byType(Scrollable).first, const Offset(0, -240));
    await tester.pumpAndSettle();
  }
  await tester.tap(export);
  await tester.pump();
}

void _registerFileExportCancelPreservesKeySelection() {
  testWidgets('cancelling a desktop save keeps the selected key files', (
    tester,
  ) async {
    _installLifecycleTestTexts();
    await _resume(tester);
    final fixture = (await tester.runAsync(_createFileExportLifecycleFixture))!;
    addTearDown(() => fixture.directory.delete(recursive: true));
    final destination = Completer<String?>();
    var pickerStarted = false;
    await tester.pumpWidget(
      MaterialApp(
        home: buildFileCryptoToolPageForTesting(
          initialOutput: FileCryptoTestingOutput(
            path: fixture.output.path,
            length: fixture.outputBytes.length,
            sha256: fixture.outputDigest,
            name: 'output.bin',
          ),
          keyFilePicker: () async => [
            PlatformFile(
              name: 'chosen.key',
              size: 32,
              readStream: Stream.value(List<int>.filled(32, 3)),
            ),
          ],
          admissionController: ToolboxSecurityWorkAdmissionController(
            totalTransientBudgetBytes: 320 * 1024 * 1024,
            memoryHardLaneCount: 1,
            totalCpuSlots: 1,
          ),
          savePicker: () {
            pickerStarted = true;
            return destination.future;
          },
        ),
      ),
    );
    final import = find.byKey(
      const ValueKey('file_crypto_import_key_files_button'),
    );
    tester.widget<OutlinedButton>(import).onPressed!();
    final selected = find.textContaining('chosen.key');
    for (
      var attempt = 0;
      attempt < 400 && selected.evaluate().isEmpty;
      attempt++
    ) {
      await tester.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 10)),
      );
      await tester.pump();
    }
    expect(selected, findsWidgets);

    await _startFileExportPicker(tester);
    expect(pickerStarted, isTrue);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    destination.complete(null);
    await _resume(tester);
    await tester.pumpAndSettle();

    expect(selected, findsWidgets);
    expect(find.text(fixture.outputDigest), findsOneWidget);
    expect(await tester.runAsync(fixture.target.exists), isFalse);
    await tester.pumpWidget(const SizedBox());
  });
}

typedef _FileExportLifecycleFixture = ({
  Directory directory,
  File output,
  File target,
  Uint8List outputBytes,
  String outputDigest,
});

Future<_FileExportLifecycleFixture> _createFileExportLifecycleFixture() async {
  final directory = await Directory.systemTemp.createTemp(
    'cvt_file_export_lifecycle_',
  );
  final output = File(
    '${directory.path}${Platform.pathSeparator}temporary-output.bin',
  );
  final target = File(
    '${directory.path}${Platform.pathSeparator}exported-output.bin',
  );
  final outputBytes = Uint8List.fromList(utf8.encode('lease-output'));
  await output.writeAsBytes(outputBytes, flush: true);
  return (
    directory: directory,
    output: output,
    target: target,
    outputBytes: outputBytes,
    outputDigest: sha256.convert(outputBytes).toString(),
  );
}

Future<void> _completeFileExportLifecyclePicker(
  WidgetTester tester, {
  required Completer<String?> pickerResult,
  required File target,
  required File output,
  required Uint8List outputBytes,
}) async {
  await _resume(tester);
  pickerResult.complete(target.path);
  for (var attempt = 0; attempt < 300; attempt++) {
    if (await tester.runAsync(target.exists) == true) {
      break;
    }
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 10)),
    );
    await tester.pump();
  }
  expect(await tester.runAsync(target.readAsBytes), outputBytes);
  expect(await tester.runAsync(output.exists), isTrue);
}

void _registerSensitiveToolActionsRemain48dpAt375dpWidth() {
  testWidgets('sensitive tool actions remain 48dp at 375dp width', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(375, 812);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    _installLifecycleTestTexts();

    await _expectActionFits(
      tester,
      page: buildTextCryptoToolPageForTesting(),
      actionKey: 'crypto_text_action_button',
    );
    await _expectActionFits(
      tester,
      page: buildHmacToolPageForTesting(),
      actionKey: 'crypto_hmac_calculate_button',
    );
    await _expectActionFits(
      tester,
      page: buildHashCheckToolPageForTesting(),
      actionKey: 'hash_check_calculate_button',
    );

    await tester.pumpWidget(
      MaterialApp(home: buildAsymmetricCryptoToolPageForTesting()),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Sign and verify'));
    await tester.pumpAndSettle();
    await _expectCurrentActionFits(tester, 'crypto_asymmetric_sign_button');
    await _expectCurrentActionFits(tester, 'crypto_asymmetric_verify_button');

    await tester.pumpWidget(
      MaterialApp(home: buildKeyFileManagerPageForTesting()),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Passphrase-derived'));
    await tester.pumpAndSettle();
    await _expectCurrentActionFits(tester, 'crypto_keyfile_derive_button');
    expect(tester.takeException(), isNull);
  });
}

String _hmacAsciiText(int length) {
  final bytes = Uint8List(length);
  bytes.fillRange(0, bytes.length, 0x61);
  return String.fromCharCodes(bytes);
}

void _installLifecycleTestTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'toolbox.crypto.asymmetric.mode_generate': 'Generate',
      'toolbox.crypto.asymmetric.mode_sign_verify': 'Sign and verify',
      'toolbox.crypto.asymmetric.mode_public_encrypt': 'Recipient encryption',
      'toolbox.crypto.keyfile.mode_random': 'Random',
      'toolbox.crypto.keyfile.mode_passphrase': 'Passphrase-derived',
      'toolbox.crypto.keyfile.mode_combine': 'Combine',
      'toolbox.crypto.file.encrypt_button': 'Encrypt file',
      'toolbox.crypto.file.passphrase_label': 'File passphrase',
      'toolbox.crypto.file.error_need_source': 'Choose a source first',
      'toolbox.crypto.file.no_source': 'No source selected',
      'toolbox.crypto.file.no_result': 'No result',
      'toolbox.crypto.hash.mode_file': 'File input',
      'toolbox.crypto.hash.pick_file': 'Choose file',
      'toolbox.crypto.hash.pick_failed': 'Pick failed: {error}',
      'toolbox.crypto.hash.error_source_unavailable': 'Source unavailable',
    },
  });
}

class _DelayedHashStreamService extends ToolboxCryptoHashStreamService {
  static const String digestHex =
      '2bb80d537b1da3e38bd30361aa855686bde0ba1d8f7d14bf0656b9b77e286e0';

  final Completer<ToolboxCryptoStreamHashResult> _result = Completer();
  bool started = false;

  @override
  Future<ToolboxCryptoStreamHashResult> hashBytes({
    required Uint8List bytes,
    required ToolboxCryptoStreamHashAlgorithm algorithm,
    ToolboxCryptoHashCancellationToken? cancellationToken,
    int maxBytes = ToolboxCryptoHashStreamService.maxWebBytesFallback,
    Duration maxDuration = ToolboxCryptoHashStreamService.defaultMaxDuration,
  }) {
    started = true;
    return _result.future;
  }

  void complete() {
    if (_result.isCompleted) {
      return;
    }
    _result.complete(
      const ToolboxCryptoStreamHashResult(
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
        hex: digestHex,
        base64: 'K7gNU3sdo+OL0wNhqoVWho3guh2PfRS/Blabu34obgA=',
        bytesRead: 11,
      ),
    );
  }
}

Future<void> _resume(WidgetTester tester) async {
  final state = tester.binding.lifecycleState;
  if (state == AppLifecycleState.paused) {
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
  } else if (state == AppLifecycleState.hidden) {
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
  }
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  await tester.pump();
}

Future<void> _pause(WidgetTester tester) async {
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
  await tester.pump();
}

Future<void> _refocus(WidgetTester tester) async {
  tester.binding.handleViewFocusChanged(
    ui.ViewFocusEvent(
      viewId: tester.view.viewId,
      state: ui.ViewFocusState.focused,
      direction: ui.ViewFocusDirection.undefined,
    ),
  );
  await tester.pump();
}

Future<void> _expectFileCryptoWebReadBoundaryCancellation(
  WidgetTester tester, {
  required bool loseViewFocus,
}) async {
  _installLifecycleTestTexts();
  final controller = ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: 320 * 1024 * 1024,
    memoryHardLaneCount: 1,
    totalCpuSlots: 1,
  );
  final providerChunk = Uint8List.fromList(const <int>[8, 9]);
  late StreamController<List<int>> stream;
  stream = StreamController<List<int>>(
    sync: true,
    onListen: () => stream.add(providerChunk),
  );
  addTearDown(stream.close);
  final ownedSeen = Completer<void>();
  Uint8List? ownedChunk;

  await tester.pumpWidget(
    MaterialApp(
      home: buildFileCryptoToolPageForTesting(
        admissionController: controller,
        sourcePicker: () async => FileCryptoTestingSource(
          name: 'boundary-secret.bin',
          declaredLength: 4,
          readStream: stream.stream,
        ),
        admissionHooks: FileCryptoAdmissionHooksForTesting(
          onWebOwnedChunk: (owned) {
            ownedChunk = owned;
            if (!ownedSeen.isCompleted) {
              ownedSeen.complete();
            }
          },
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
  final pick = find.byKey(
    const ValueKey<String>('file_crypto_pick_source_button'),
  );
  await tester.ensureVisible(pick);
  await tester.pumpAndSettle();
  await tester.tap(pick);
  for (var attempt = 0; attempt < 20 && !ownedSeen.isCompleted; attempt += 1) {
    await tester.pump();
  }
  expect(ownedSeen.isCompleted, isTrue);
  expect(ownedChunk, isNotNull);

  final successorStarted = Completer<void>();
  final successor = scheduleFileCryptoOperationForTesting<void>(
    controller: controller,
    spec: buildFileCryptoExportWorkSpecForTesting(
      operationId: loseViewFocus
          ? 'file-web-view-focus-successor'
          : 'file-web-lifecycle-successor',
    ),
    operation: () {
      expect(ownedChunk!, everyElement(0));
      successorStarted.complete();
    },
  );
  expect(controller.queuedCount, 1);

  await _triggerFileCryptoBoundaryAndWaitForSuccessor(
    tester,
    loseViewFocus: loseViewFocus,
    successorStarted: successorStarted,
  );
  expect(successorStarted.isCompleted, isTrue);
  await successor;
  expect(providerChunk, everyElement(0));
  expect(controller.runningCount, 0);
  expect(controller.cpuSlotsInUse, 0);
  expect(controller.transientBytesInUse, 0);

  if (loseViewFocus) {
    await _refocus(tester);
  } else {
    await _resume(tester);
  }
  await tester.pumpWidget(const SizedBox.shrink());
  await tester.pump();
}

Future<void> _triggerFileCryptoBoundaryAndWaitForSuccessor(
  WidgetTester tester, {
  required bool loseViewFocus,
  required Completer<void> successorStarted,
}) async {
  if (loseViewFocus) {
    tester.binding.handleViewFocusChanged(
      ui.ViewFocusEvent(
        viewId: tester.view.viewId,
        state: ui.ViewFocusState.unfocused,
        direction: ui.ViewFocusDirection.undefined,
      ),
    );
    await tester.pump();
  } else {
    await _pause(tester);
  }
  for (
    var attempt = 0;
    attempt < 20 && !successorStarted.isCompleted;
    attempt += 1
  ) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 5)),
    );
    await tester.pump();
  }
}

Future<void> _expectActionFits(
  WidgetTester tester, {
  required Widget page,
  required String actionKey,
}) async {
  await tester.pumpWidget(MaterialApp(home: page));
  await tester.pumpAndSettle();
  await _expectCurrentActionFits(tester, actionKey);
}

Future<void> _expectCurrentActionFits(
  WidgetTester tester,
  String actionKey,
) async {
  final action = find.byKey(ValueKey<String>(actionKey));
  await tester.ensureVisible(action);
  await tester.pumpAndSettle();
  expect(tester.getSize(action).height, greaterThanOrEqualTo(48));
  expect(tester.takeException(), isNull);
}
