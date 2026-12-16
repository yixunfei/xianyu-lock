import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/dense_text/application/dense_text_service.dart';
import 'package:cipher_vault_toolbox/src/features/dense_text/domain/dense_text_models.dart';
import 'package:cipher_vault_toolbox/src/features/dense_text/domain/dense_text_crypto_options.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/ui/features/dense_text/dense_text_page.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';

import '../../support/secure_input_runtime_test_support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);
  setUp(() => installSecureInputModeForTesting(SecureInputMode.platformNative));
  tearDown(resetSecureInputRuntimeForTesting);
  _registerWorkflowTests();
  _registerLifecycleTests();
  _registerCipherOnlyTests();
}

void _registerWorkflowTests() {
  testWidgets('two modes, risk notice, byte statistics and full copy', (
    tester,
  ) async {
    String? copied;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        if (call.method == 'Clipboard.setData') {
          copied = (call.arguments as Map)['text'] as String;
        }
        if (call.method == 'Clipboard.getData') return {'text': copied};
        return null;
      },
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        null,
      ),
    );
    final service = _FakeService();
    await _mount(tester, service);
    expect(find.text('Invisible Unicode'), findsOneWidget);
    expect(find.text('Visible Base64url'), findsOneWidget);
    expect(
      find.textContaining('Higher capacity is easier to detect'),
      findsOneWidget,
    );
    await tester.ensureVisible(find.text('Visible Base64url'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Visible Base64url'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byType(TextField));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), '秘密');
    await _run(tester);
    expect(service.input, '秘密');
    expect(service.encoding, DenseTextEncoding.visible);
    expect(service.options!.algorithm, ToolboxCryptoAlgorithm.aesGcm);
    expect(find.textContaining('Payload: 6 bytes'), findsOneWidget);
    expect(find.byKey(const ValueKey('dense_text_preview')), findsOneWidget);
    final copy = find.text('Copy full result');
    await tester.ensureVisible(copy);
    await tester.pumpAndSettle();
    await tester.tap(copy);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(copied, isNull);
    await _confirmClipboardFallback(tester);
    expect(copied, 'CVT64:complete-result');
    await _switchAwayAndReturn(tester);
    expect(copied, 'CVT64:complete-result');
    expect(find.byKey(const ValueKey('dense_text_preview')), findsNothing);
    await tester.ensureVisible(find.text('Extract and decrypt').first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Extract and decrypt').first);
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('dense_text_preview')), findsNothing);
    expect(find.textContaining('Automatically detects'), findsOneWidget);
    expect(copied, '');
    expect(tester.takeException(), isNull);
  });

  testWidgets('empty input fails before a passphrase prompt', (tester) async {
    var prompts = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: DenseTextPage(
          service: _FakeService(),
          promptForTesting: () async {
            prompts++;
            return ToolboxSecureSecretResult.outcome(
              ToolboxSecureSecretStatus.cancelled,
            );
          },
        ),
      ),
    );
    await _run(tester);
    expect(prompts, 0);
    expect(
      find.text('Enter non-empty text, cover text or passphrase.'),
      findsOneWidget,
    );
  });
}

Future<void> _confirmClipboardFallback(WidgetTester tester) async {
  await tester.tap(
    find.byKey(const ValueKey('crypto_clipboard_risk_continue')),
  );
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 300));
  final fallback = find.byKey(
    const ValueKey('crypto_clipboard_fallback_continue'),
  );
  for (
    var attempt = 0;
    attempt < 60 && fallback.evaluate().isEmpty;
    attempt++
  ) {
    await tester.pump(const Duration(milliseconds: 100));
  }
  await tester.tap(fallback);
  await tester.pumpAndSettle();
}

Future<void> _switchAwayAndReturn(WidgetTester tester) async {
  for (final state in [
    AppLifecycleState.inactive,
    AppLifecycleState.hidden,
    AppLifecycleState.paused,
    AppLifecycleState.hidden,
    AppLifecycleState.inactive,
    AppLifecycleState.resumed,
  ]) {
    tester.binding.handleAppLifecycleStateChanged(state);
    await tester.pump();
  }
}

void _registerLifecycleTests() {
  testWidgets(
    'backgrounding invalidates delayed results and clears plaintext',
    (tester) async {
      final service = _FakeService()..pending = Completer<DenseTextResult>();
      await _mount(tester, service);
      await tester.ensureVisible(find.text('Visible Base64url'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Visible Base64url'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byType(TextField));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField), 'private input');
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const ValueKey('dense_text_run')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('dense_text_run')));
      await tester.pump();
      expect(service.input, 'private input');
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pump();
      service.pending!.complete(_FakeService.output);
      await tester.pumpAndSettle();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(find.text('private input'), findsNothing);
      expect(find.byKey(const ValueKey('dense_text_preview')), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('compact width and large input avoid oversized layout', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await _mount(tester, _FakeService());
    await tester.ensureVisible(find.text('Visible Base64url'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Visible Base64url'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byType(TextField));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), 'a' * 20000);
    await tester.pumpAndSettle();
    expect(find.textContaining('Full large text loaded'), findsOneWidget);
    expect(find.byType(TextField), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerCipherOnlyTests() {
  testWidgets('cipher-only workflows skip credentials and crypto settings', (
    tester,
  ) async {
    var prompts = 0;
    final service = _FakeService();
    await tester.pumpWidget(
      MaterialApp(
        home: DenseTextPage(
          service: service,
          promptForTesting: () async {
            prompts++;
            return ToolboxSecureSecretResult.outcome(
              ToolboxSecureSecretStatus.cancelled,
            );
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    for (final operation in [
      DenseTextOperation.hideCiphertext,
      DenseTextOperation.extractCiphertext,
    ]) {
      final label = operation == DenseTextOperation.hideCiphertext
          ? 'Hide existing ciphertext'
          : 'Extract ciphertext only';
      await tester.ensureVisible(find.text(label).first);
      await tester.pumpAndSettle();
      await tester.tap(find.text(label).first);
      await tester.pumpAndSettle();
      if (!operation.extracts) {
        await tester.ensureVisible(find.text('Visible Base64url'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Visible Base64url'));
        await tester.pumpAndSettle();
      }
      expect(
        find.byType(DropdownButtonFormField<ToolboxCryptoAlgorithm>),
        findsNothing,
      );
      await tester.ensureVisible(find.byType(TextField));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField), 'ciphertext input');
      await _run(tester);
      expect(service.operation, operation);
      expect(prompts, 0);
    }
    expect(tester.takeException(), isNull);
  });
}

Future<void> _mount(WidgetTester tester, _FakeService service) async {
  await tester.pumpWidget(
    MaterialApp(
      locale: const Locale('en'),
      home: DenseTextPage(
        service: service,
        promptForTesting: () async => ToolboxSecureSecretResult.accepted(
          CryptoNative.createDisplayCredential('page test passphrase'),
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _run(WidgetTester tester) async {
  final button = find.byKey(const ValueKey('dense_text_run'));
  await tester.pumpAndSettle();
  await tester.ensureVisible(button);
  await tester.pumpAndSettle();
  await tester.tap(button);
  await tester.pumpAndSettle();
}

final class _FakeService implements DenseTextService {
  String? input;
  DenseTextEncoding? encoding;
  DenseTextOperation? operation;
  DenseTextCryptoOptions? options;
  Completer<DenseTextResult>? pending;
  static const output = DenseTextResult(
    text: 'CVT64:complete-result',
    payloadBytes: 6,
    outputBytes: 21,
    encoding: DenseTextEncoding.visible,
  );

  @override
  Future<DenseTextResult> transform({
    required DenseTextOperation operation,
    required String input,
    required String cover,
    required DenseTextEncoding encoding,
    CryptoNativeCredentialHandle? credential,
    DenseTextCryptoOptions options = const DenseTextCryptoOptions(),
  }) async {
    this.input = input;
    this.encoding = encoding;
    this.operation = operation;
    this.options = options;
    return pending == null ? output : await pending!.future;
  }
}
