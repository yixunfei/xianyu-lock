import 'dart:convert';

import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_dialogs.dart';
import 'package:cipher_vault_toolbox/src/ui/features/text_crypto/text_crypto_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_content_media.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_display_policy.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_text_crypto.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_shamir.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:cipher_vault_toolbox/src/app/cipher_vault_app.dart';
import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_repository.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_security_boundary.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/crypto_security_hub/hub_quick_access.dart';
import 'package:cipher_vault_toolbox/src/ui/features/crypto_security_hub/hub_sections.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_hub.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_tool_widgets.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_page_workspace.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_tool_shell.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

class Prefs implements CipherVaultSettingsRepository {
  Prefs({this.native = false});
  bool refuse = false;
  final bool native;
  Map<String, Object?>? data;
  @override
  Future<Map<String, Object?>?> read() async =>
      data ??
      {
        'language': 'zh',
        'secureInputMode': native ? 'platformNative' : 'flutterSecure',
        'retainNonSensitiveStateOnBlur': true,
        'allowContentPaste': true,
        'confirmNewEncryptionCredentials': false,
      };
  @override
  Future<void> write(Map<String, Object?> payload) async {
    if (refuse) throw StateError('simulated write refusal');
    data = Map.of(payload);
  }
}

Map<String, Object?> frame(int generation, String kind) => {
  'protocolVersion': toolboxSecureSecretProtocolVersion,
  'generation': generation,
  'sensitiveSurfaceAllowed': kind == 'none',
  'boundaryKind': kind,
  'failureReason': kind == 'none' ? 'none' : 'hostInactive',
  'nativeCode': null,
};
Future<CipherVaultSettingsController> mount(
  WidgetTester t, {
  Prefs? prefs,
  Size size = const Size(375, 812),
  double scale = 1,
  CipherVaultLanguage language = CipherVaultLanguage.zh,
}) async {
  t.view.devicePixelRatio = 1;
  t.view.physicalSize = size;
  t.platformDispatcher.textScaleFactorTestValue = scale;
  t.platformDispatcher.localeTestValue = Locale(language.code!);
  final messenger = t.binding.defaultBinaryMessenger;
  const channel = MethodChannel(toolboxSecureSecretChannelName);
  messenger.setMockMethodCallHandler(channel, (_) async => frame(0, 'none'));
  FlutterSecureStorage.setMockInitialValues(const {});
  final controller = CipherVaultSettingsController(
    settingsStore: prefs ?? Prefs(),
  );
  addTearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    SecureInputRuntime.resetForTesting();
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    t.view.resetPhysicalSize();
    t.view.resetDevicePixelRatio();
    t.platformDispatcher.clearTextScaleFactorTestValue();
    t.platformDispatcher.clearLocaleTestValue();
    controller.dispose();
  });
  await controller.load();
  await controller.setLanguage(language);
  await t.pumpWidget(CipherVaultApp(settingsController: controller));
  await t.pumpAndSettle();
  expect(AppI18nCatalog.lookup('zh', 'toolbox.crypto.file.title'), '文件加密');
  return controller;
}

Finder k(String id) => find.byKey(ValueKey(id));
Finder m(String id) => find.byWidgetPredicate(
  (w) => w is CryptoSecurityModuleCard && w.module.id == id,
);
Future<void> click(WidgetTester t, Finder f) async {
  await t.pumpAndSettle();
  await Scrollable.ensureVisible(t.element(f), alignment: 0.5);
  await t.pumpAndSettle();
  expect(f.hitTestable(), findsOneWidget);
  await t.tap(f);
  await t.pumpAndSettle();
}

Future<void> blur(WidgetTester t) async {
  await t.binding.defaultBinaryMessenger.handlePlatformMessage(
    toolboxSecureSecretChannelName,
    const StandardMethodCodec().encodeMethodCall(
      MethodCall(secureSecurityBoundaryEventMethod, frame(1, 'soft')),
    ),
    (_) {},
  );
  t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  await t.pumpAndSettle();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);
  _registerHomeTests();
  _registerSettingsAndLayoutTests();
  _registerProtectedInputTests();
  _registerPreflightTests();
  _registerTextOperationTests();
  _registerWorkspaceTests();
}

void _registerHomeTests() {
  for (final search in [false, true]) {
    testWidgets('ordinary boundary, search $search', (t) async {
      await mount(t);
      if (search) {
        await click(t, k('hub_search_tools'));
        await t.enterText(k('tool_search_field'), '文本加密');
        await t.pumpAndSettle();
      }
      await click(t, m('text_crypto'));
      final input = k('crypto_text_input_field');
      expect(input, findsOneWidget);
      await t.enterText(input, 'sample');
      await t.pumpAndSettle();
      await blur(t);
      expect(find.byType(CryptoSecurityHubPage), findsNothing);
      expect(t.widget<TextField>(input).controller!.text, isEmpty);
      expect(t.getRect(input).bottom, lessThan(812));
      await t.pumpWidget(const SizedBox());
    });
  }
  testWidgets('task words on the actual hub', (t) async {
    await mount(t);
    final cards = find.byType(CryptoSecurityModuleCard);
    expect(
      t.getSize(find.byType(CryptoInfoButton).first).shortestSide,
      greaterThanOrEqualTo(48),
    );
    final semantics = t.ensureSemantics();
    final targets = await androidTapTargetGuideline.evaluate(t);
    semantics.dispose();
    expect(targets.passed, isTrue, reason: targets.reason);
    await click(t, k('hub_search_tools'));
    for (final task in {
      '解密文件': 'decrypt_file',
      '文件解密': 'decrypt_file',
      '加密文件': 'file_crypto',
      '文本解密': 'decrypt_text',
      '找密码': 'password_vault',
      '密码库': 'password_vault',
      '生成密码': 'passwords',
      '派生密码': 'derive',
      '文件校验': 'file_hash',
      '配对': 'secure_communication',
      '验签': 'verify',
      '高容量': 'dense_text',
      '上传': 'public_space',
      '下载': 'download',
      '密钥文件': 'key_files',
      '验证码': 'otp',
      '2FA': 'otp',
      '.vsc': 'decrypt_file',
    }.entries) {
      await t.enterText(k('tool_search_field'), task.key);
      await t.pumpAndSettle();
      expect(
        t.widget<CryptoSecurityModuleCard>(cards.first).module.id,
        task.value,
        reason: task.key,
      );
    }
    await t.enterText(k('tool_search_field'), '2FA');
    await t.pumpAndSettle();
    final field = t.widget<TextField>(k('tool_search_field'));
    field.onChanged!('2FAx');
    field.onSubmitted!('2FAx');
    await t.pumpAndSettle();
    expect(k('tool_search_field'), findsOneWidget);
    await t.enterText(k('tool_search_field'), 'not-a-module');
    await t.pumpAndSettle();
    expect(find.widgetWithText(ActionChip, '解密文件'), findsOneWidget);
    await t.enterText(k('tool_search_field'), '.vsc');
    await t.pumpAndSettle();
    await click(t, m('decrypt_file'));
    expect(k('file_crypto_pick_source_button'), findsOneWidget);
    await t.binding.handlePopRoute();
    await t.pumpAndSettle();
    expect(k('hub_search_tools'), findsOneWidget);
    expect(k('tool_search_field'), findsNothing);
    await t.pumpWidget(const SizedBox());
  });
}

void _registerSettingsAndLayoutTests() {
  for (final native in [true, false]) {
    testWidgets('reset from settings native=$native', (t) async {
      final store = Prefs(native: native);
      final c = await mount(t, prefs: store);
      await c.setConfirmNewEncryptionCredentials(true);
      await c.setAllowContentPaste(false);
      await t.pumpAndSettle();
      await click(t, find.byIcon(Icons.settings_rounded));
      final mode = c.secureInputMode;
      store.refuse = !native;
      await click(t, find.text('恢复外观与首页'));
      await click(t, find.widgetWithText(FilledButton, '恢复外观与首页'));
      expect(find.text('已恢复默认外观和首页。'), native ? findsOneWidget : findsNothing);
      expect(c.secureInputMode, mode);
      expect(c.secureInputRestartRequired, isFalse);
      expect(c.confirmNewEncryptionCredentials, isTrue);
      expect(c.allowContentPaste, isFalse);
      expect(c.retainNonSensitiveStateOnBlur, isTrue);
      final memory = await store.read();
      expect(memory?['allowContentPaste'], isFalse);
      expect(memory?['confirmNewEncryptionCredentials'], isTrue);
      await t.pumpWidget(const SizedBox());
    });
  }
  testWidgets('file source location and empty action', (t) async {
    await mount(t);
    await click(t, find.byType(QuickModuleTile).at(1));
    final action = find.text('加密文件');
    expect(
      t.getRect(k('file_crypto_pick_source_button')).bottom,
      lessThan(812),
    );
    await click(t, action);
    expect(find.textContaining('选择').hitTestable(), findsWidgets);
    await t.pumpWidget(const SizedBox());
  });
  for (final (size, scale, lang) in [
    (const Size(320, 640), 1.5, CipherVaultLanguage.zh),
    (const Size(360, 800), 1.3, CipherVaultLanguage.de),
    (const Size(1280, 800), 2.0, CipherVaultLanguage.en),
    (const Size(1280, 800), 1.0, CipherVaultLanguage.zh),
  ]) {
    testWidgets('layout $size $scale $lang', (t) async {
      await mount(t, size: size, scale: scale, language: lang);
      await click(t, find.byIcon(Icons.settings_rounded));
      await t.pumpWidget(const SizedBox());
    });
  }
  testWidgets('shared progress', (t) async {
    await t.pumpWidget(
      const MaterialApp(
        home: Scaffold(body: CryptoBusyBodyOverlay(message: 'Preparing')),
      ),
    );
    expect(
      t
          .widget<LinearProgressIndicator>(find.byType(LinearProgressIndicator))
          .value,
      isNull,
    );
    await t.pumpWidget(const SizedBox());
  });
}

void _registerProtectedInputTests() {
  for (final recover in [true, false]) {
    testWidgets('masked Shamir field, recover=$recover', (t) async {
      await t.pumpWidget(
        MaterialApp(
          home: buildShamirToolPageForTesting(startInRecoverMode: recover),
        ),
      );
      await t.pumpAndSettle();
      final finder = k(
        recover ? 'crypto_shamir_shares_field' : 'crypto_shamir_secret_field',
      );
      expect(t.widget<TextField>(finder).obscureText, isTrue);
      final messenger = t.binding.defaultBinaryMessenger;
      String simulatedClipboard = '';
      messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
        if (call.method == 'Clipboard.getData') {
          return {'text': simulatedClipboard};
        }
        if (call.method == 'Clipboard.hasStrings') return {'value': true};
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );
      for (final sep in ['\n', '\r\n']) {
        final input = '中文${sep}row2$sep';
        simulatedClipboard = input;
        await t.enterText(finder, '');
        await t.pumpAndSettle();
        await t.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await t.sendKeyEvent(LogicalKeyboardKey.keyV);
        await t.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
        await t.pumpAndSettle();
        expect(t.widget<TextField>(finder).controller!.text, input);
      }
      await t.pumpWidget(const SizedBox());
    });
  }
  test('strict text import preserves UTF-8 BOM and line endings', () {
    for (final text in ['  sample\r\n', '\ufeff中文\n', '\ufeff\ufeffhello']) {
      final bytes = utf8.encode(text);
      expect(utf8.encode(decodeTextCryptoPlaintext(bytes)), bytes);
    }
    expect(
      () => decodeTextCryptoPlaintext(Uint8List.fromList([255])),
      throwsFormatException,
    );
  });
}

void _registerPreflightTests() {
  testWidgets(
    'OTP setup rejects unusable periods and keeps the user in the form',
    (t) async {
      for (final period in [1, 2, 3, 30, 60, 301]) {
        await t.pumpWidget(const MaterialApp(home: Scaffold(body: SizedBox())));
        final pending = showAuthenticatorV1AccountDialog(
          t.element(find.byType(Scaffold)),
        );
        await t.pumpAndSettle();
        final field = k('authenticator_v1_moving_factor');
        await t.enterText(field, period.toString());
        await click(t, k('authenticator_v1_account_continue'));
        if (period < 3 || period > 300) {
          expect(field, findsOneWidget);
          expect(
            find.text(
              AppI18nCatalog.lookup('en', 'toolbox.crypto.otp.display_period')!,
            ),
            findsOneWidget,
          );
          await t.binding.handlePopRoute();
          await t.pumpAndSettle();
          expect(await pending, isNull);
        } else {
          expect(field, findsNothing);
          expect((await pending)?.periodSeconds, period);
        }
      }
    },
  );
  testWidgets('empty media source skips the native credential prompt', (
    t,
  ) async {
    var prompts = 0;
    await t.pumpWidget(
      MaterialApp(
        home: buildContentMediaToolPageForTesting(
          credentialPrompt:
              ({
                required bool confirmation,
                required bool allowEmpty,
                required int minimumUnicodeScalars,
              }) async {
                prompts++;
                return const NativeCryptoCredentialResult.cancelled();
              },
        ),
      ),
    );
    await click(t, k('content_media_action_button'));
    expect(prompts, 0);
    expect(
      find.text(
        AppI18nCatalog.lookup(
          'en',
          'toolbox.crypto.content_media.error_need_content',
        )!,
      ),
      findsWidgets,
    );
    await t.pumpWidget(const SizedBox());
  });
  test('effective OTP whole seconds', () {
    for (final secs in [1, 2, 3, 30, 60]) {
      var accepted = 0;
      for (int i = 0; i < 1000 * secs; i++) {
        final v = authenticatorTotpLifetime(
          timestamp: DateTime.fromMillisecondsSinceEpoch(i, isUtc: true),
          periodSeconds: secs,
          maximum: const Duration(seconds: 30),
        );
        if (v != null) accepted++;
      }
      expect(accepted > 1, secs >= authenticatorMinimumDisplayPeriod);
    }
  });
}

void _registerTextOperationTests() {
  for (final decrypt in [true, false]) {
    testWidgets('empty text skips the credential prompt, decrypt=$decrypt', (
      t,
    ) async {
      int prompts = 0;
      await t.pumpWidget(
        MaterialApp(
          home: buildTextCryptoToolPageForTesting(
            initiallyDecrypt: decrypt,
            credentialPrompt:
                ({
                  required bool confirmation,
                  required bool allowEmpty,
                  required int minimumUnicodeScalars,
                }) async {
                  prompts++;
                  return const NativeCryptoCredentialResult.cancelled();
                },
          ),
        ),
      );
      await t.pumpAndSettle();
      await click(t, k('crypto_text_action_button'));
      expect(prompts, 0);
      await t.pumpWidget(const SizedBox());
    });
  }
  testWidgets('strength change after one synthetic text result', (t) async {
    var calls = 0;
    await t.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          initialKeyFile: ToolboxCryptoCombinedKeyFileResult(
            bytes: Uint8List(32),
            length: 32,
            sha256: 'a' * 64,
            fileName: 'sample',
            entries: const [],
          ),
          encryptWorker: () async {
            calls++;
            return ToolboxCryptoEncryptResult(
              envelopeBytes: Uint8List.fromList([1, 2, 3]),
              cipherBytes: Uint8List.fromList([4, 5, 6]),
              algorithm: ToolboxCryptoAlgorithm.aesGcm,
              strength: ToolboxCryptoStrength.standard,
              cipherPreview: '',
              plainBytes: 5,
              keyFileSha256: null,
              keyProtection: CryptoNativeMemoryProtection.locked,
              workspaceProtection: CryptoNativeMemoryProtection.locked,
            );
          },
        ),
      ),
    );
    await t.pumpAndSettle();
    await t.enterText(k('crypto_text_input_field'), 'hello');
    await click(t, k('crypto_text_action_button'));
    final copy = find.ancestor(
      of: find.text('Copy result'),
      matching: find.byWidgetPredicate((w) => w is OutlinedButton),
    );
    expect(calls, 1);
    expect(copy, findsOneWidget);
    await click(t, k('text_crypto_config_toggle'));
    final strength = find.byType(
      CryptoToolSegmentedField<ToolboxCryptoStrength>,
    );
    expect(
      t.widget<CryptoToolSegmentedField<ToolboxCryptoStrength>>(strength).value,
      ToolboxCryptoStrength.standard,
    );
    await click(
      t,
      find.descendant(of: strength, matching: find.text('Strong')),
    );
    final newSetting = t
        .widget<CryptoToolSegmentedField<ToolboxCryptoStrength>>(strength)
        .value;
    expect(newSetting, ToolboxCryptoStrength.strong);
    expect(calls, 1);
    expect(copy, findsNothing);
    await t.pumpWidget(const SizedBox());
  });
}

void _registerWorkspaceTests() {
  testWidgets('vault standalone and inside product shell at 1280', (t) async {
    t.view.devicePixelRatio = 1;
    t.view.physicalSize = const Size(1280, 800);
    addTearDown(() {
      t.view.resetPhysicalSize();
      t.view.resetDevicePixelRatio();
    });
    const workspace = PasswordVaultV1ResponsiveWorkspaceLayout(
      summary: Text('summary'),
      records: Text('records'),
    );
    await t.pumpWidget(const MaterialApp(home: Scaffold(body: workspace)));
    await t.pumpAndSettle();
    expect(k('password_vault_v1_workspace_split'), findsOneWidget);
    await t.pumpWidget(
      const MaterialApp(
        home: CipherVaultToolPage(
          contentMaxWidth: 1160,
          title: 'Vault',
          subtitle: 'Demo',
          child: workspace,
        ),
      ),
    );
    await t.pumpAndSettle();
    expect(k('password_vault_v1_workspace_split'), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });
}
