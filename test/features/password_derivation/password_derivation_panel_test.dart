import 'dart:async';
import 'dart:convert';

import 'package:cipher_vault_toolbox/src/features/password_derivation/domain/password_derivation_profile.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_generator/password_derivation_panel.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:flutter_test/flutter_test.dart';

import 'password_derivation_fakes.dart';

void main() {
  setUp(() async {
    await AppI18nCatalog.loadFromAssets();
  });
  tearDown(AppI18nCatalog.resetForTesting);
  _inputTests();
  _lifecycleTests();
  _backupTests();
  _profileUseTests();
  _enrollmentTest();
  _removalTest();
}

void _enrollmentTest() {
  testWidgets(
    'enrollment requires separately saved recovery key confirmation',
    (tester) async {
      final backend = TestDerivationBackend();
      final biometrics = TestDerivationBiometrics();
      await _pump(tester, backend, biometrics: biometrics);
      await _tapText(tester, 'Create and bind random factor');
      expect(biometrics.enrollments, 0);
      final checkbox = find.byType(CheckboxListTile);
      await tester.ensureVisible(checkbox);
      await tester.tap(checkbox);
      await tester.pump();
      await _tapText(tester, 'Confirm');
      expect(biometrics.enrollments, 1);
      expect(backend.recoveryKey.disposed, isTrue);
      expect(backend.factor.disposed, isTrue);
      expect(find.byType(AlertDialog), findsNothing);
    },
  );
}

void _removalTest() {
  testWidgets('leaving the mode disposes results without pressing clear', (
    tester,
  ) async {
    final backend = TestDerivationBackend();
    final input = TestCredential();
    await _pump(tester, backend, input: input);
    await _capture(tester);
    await _generate(tester);
    final results = backend.outputs;
    expect(results, isNotEmpty);
    await tester.pumpWidget(const SizedBox());
    expect(input.disposed, isTrue);
    expect(results.every((h) => h.disposed), isTrue);
  });
}

void _inputTests() {
  testWidgets(
    'short credential uses native control; missing master blocks derivation',
    (tester) async {
      final backend = TestDerivationBackend();
      await _pump(tester, backend, master: true);
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('derivation_short')),
          matching: find.byType(TextField),
        ),
        findsNothing,
      );
      await _capture(tester);
      await _generate(tester);
      expect(backend.calls, 0);
      await _capture(tester, master: true);
      await _generate(tester);
      expect(backend.calls, 1);
      expect(backend.outputs, hasLength(5));
      expect(tester.takeException(), isNull);
    },
  );
  testWidgets('required unavailable biometric factor never falls back', (
    tester,
  ) async {
    final backend = TestDerivationBackend();
    await _pump(tester, backend, biometric: true);
    await _capture(tester);
    await _generate(tester);
    expect(backend.calls, 0);
    expect(find.textContaining('••••••••'), findsNothing);
  });
  testWidgets('narrow form fits and invalid alphabet blocks generation', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(360, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final backend = TestDerivationBackend();
    await _pump(tester, backend);
    await _capture(tester);
    final field = find.byKey(const ValueKey('derivation_alphabet'));
    await tester.ensureVisible(field);
    await tester.enterText(field, 'aa');
    await _generate(tester);
    expect(backend.calls, 0);
    expect(tester.takeException(), isNull);
  });
}

void _lifecycleTests() {
  testWidgets('clear and widget removal dispose results and credentials', (
    tester,
  ) async {
    final backend = TestDerivationBackend();
    final input = TestCredential();
    await _pump(tester, backend, input: input);
    await _capture(tester);
    await _generate(tester);
    final produced = backend.outputs;
    expect(produced.every((h) => !h.disposed), isTrue);
    await _tapText(tester, 'Clear sensitive data');
    expect(input.disposed, isTrue);
    expect(produced.every((h) => h.disposed), isTrue);
    await tester.pumpWidget(const SizedBox());
    expect(backend.cancellations, greaterThan(0));
  });
  testWidgets('background rejects and disposes late job outputs', (
    tester,
  ) async {
    final backend = TestDerivationBackend()
      ..pending = Completer<List<CryptoNativeCredentialHandle>>();
    final input = TestCredential();
    await _pump(tester, backend, input: input);
    await _capture(tester);
    await _generate(tester);
    expect(backend.calls, 1);
    _background(tester);
    await tester.pump();
    expect(input.disposed, isTrue);
    expect(input.copies.every((h) => h.disposed), isTrue);
    final late = TestCredential();
    backend.pending!.complete([late]);
    await tester.pumpAndSettle();
    expect(late.disposed, isTrue);
    expect(find.textContaining('••••••••'), findsNothing);
    _resume(tester);
  });
}

void _profileUseTests() {
  testWidgets('first use asks for backup again after a configuration change', (
    tester,
  ) async {
    final backend = TestDerivationBackend();
    await _pump(tester, backend);
    await _capture(tester);
    await _generate(tester);
    expect(find.text('Reveal securely'), findsNothing);
    await _tapText(tester, 'I accept the risk and will skip backup');
    expect(find.text('Reveal securely'), findsNWidgets(5));
    expect(
      find.textContaining('try to clear after 30 s or on focus loss'),
      findsNWidgets(5),
    );
    final field = find.byKey(const ValueKey('derivation_revision'));
    await tester.ensureVisible(field);
    await tester.enterText(field, '2');
    await _generate(tester);
    expect(find.text('Reveal securely'), findsNothing);
    final backup = find.byKey(const ValueKey('derivation_backup_now'));
    await tester.ensureVisible(backup);
    await tester.tap(backup);
    await tester.pumpAndSettle();
    final exported = tester
        .widget<TextField>(find.byKey(const ValueKey('derivation_public_data')))
        .controller!
        .text;
    expect(backend.submittedProfile!.encode(), exported);
    await _tapText(tester, 'I saved the full profile');
    expect(find.text('Reveal securely'), findsNWidgets(5));
    await tester.pumpWidget(const SizedBox());
    final restored = TestDerivationBackend();
    await _pump(tester, restored);
    await _tapText(tester, 'Import profile / recovery package');
    await tester.enterText(
      find.byKey(const ValueKey('derivation_public_data')),
      exported,
    );
    await _tapText(tester, 'Confirm');
    await _capture(tester);
    await _generate(tester);
    expect(restored.submittedProfile!.encode(), exported);
    expect(find.text('Reveal securely'), findsNWidgets(5));
  });
  testWidgets('blur requests immediate native clipboard cleanup', (
    tester,
  ) async {
    const channel = MethodChannel(toolboxSecureSecretChannelName);
    final messenger = tester.binding.defaultBinaryMessenger;
    final methods = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      methods.add(call.method);
      return <String, Object?>{
        'protocolVersion': toolboxSecureSecretProtocolVersion,
        'status': 'completed',
        'nativeCode': null,
      };
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    await _pump(tester, TestDerivationBackend());
    methods.clear();
    _background(tester);
    await tester.pump();
    _resume(tester);
    expect(methods, contains('clearOwnedClipboard'));
  });
}

void _backupTests() {
  testWidgets('public profile export imports without secrets', (tester) async {
    await _pump(tester, TestDerivationBackend());
    await _tapText(tester, 'Export profile / backup');
    final field = find.byKey(const ValueKey('derivation_public_data'));
    expect(tester.widget<TextField>(field).enableInteractiveSelection, isFalse);
    final text = tester.widget<TextField>(field).controller!.text;
    expect(PasswordDerivationProfile.decode(text).purpose, 'example.com');
    expect(jsonDecode(text).containsKey('password'), isFalse);
    await _tapText(tester, 'I saved the full profile');
    await _tapText(tester, 'Import profile / recovery package');
    expect(tester.widget<TextField>(field).enableInteractiveSelection, isTrue);
    final saved = jsonDecode(text) as Map<String, dynamic>;
    saved['purpose'] = 'restored.example';
    await tester.enterText(field, jsonEncode(saved));
    await _tapText(tester, 'Confirm');
    expect(
      tester
          .widget<TextField>(find.byKey(const ValueKey('derivation_purpose')))
          .controller!
          .text,
      'restored.example',
    );
  });
  testWidgets(
    'background clears pending factor and recovery key before enrollment',
    (tester) async {
      final backend = TestDerivationBackend();
      final biometrics = TestDerivationBiometrics();
      await _pump(tester, backend, biometrics: biometrics);
      await _tapText(tester, 'Create and bind random factor');
      expect(find.byType(AlertDialog), findsOneWidget);
      final confirm = tester.widget<FilledButton>(
        find.widgetWithText(FilledButton, 'Confirm'),
      );
      expect(confirm.onPressed, isNull);
      _background(tester);
      await tester.pump();
      expect(backend.factor.disposed, isTrue);
      expect(backend.recoveryKey.disposed, isTrue);
      _resume(tester);
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byType(CheckboxListTile));
      await tester.tap(find.byType(CheckboxListTile));
      await tester.pump();
      await _tapText(tester, 'Confirm');
      expect(find.byType(AlertDialog), findsNothing);
      expect(biometrics.enrollments, 0);
    },
  );
}

Future<void> _pump(
  WidgetTester tester,
  TestDerivationBackend backend, {
  bool master = false,
  bool biometric = false,
  TestCredential? input,
  TestDerivationBiometrics? biometrics,
}) async {
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: SingleChildScrollView(
          child: PasswordDerivationPanel(
            backend: backend,
            biometrics: biometrics ?? TestDerivationBiometrics(),
            initialProfile: PasswordDerivationProfile(
              salt: base64Url.encode(List.filled(32, 8)).replaceAll('=', ''),
              purpose: 'example.com',
              useMaster: master,
              useBiometric: biometric,
            ),
            prompt:
                ({
                  required confirmation,
                  required allowEmpty,
                  required minimumUnicodeScalars,
                }) async => NativeCryptoCredentialResult.accepted(
                  input ?? TestCredential(),
                ),
          ),
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _capture(WidgetTester tester, {bool master = false}) async {
  final button = find.byKey(
    ValueKey(
      master
          ? 'derivation_master_input_button'
          : 'derivation_short_input_button',
    ),
  );
  await tester.ensureVisible(button);
  await tester.tap(button);
  await tester.pumpAndSettle();
}

Future<void> _generate(WidgetTester tester) async {
  final button = find.byKey(const ValueKey('derive_passwords'));
  await tester.ensureVisible(button);
  await tester.tap(button);
  await tester.pumpAndSettle();
}

Future<void> _tapText(WidgetTester tester, String text) async {
  final button = find.text(text).last;
  await tester.ensureVisible(button);
  await tester.tap(button);
  await tester.pumpAndSettle();
}

void _background(WidgetTester tester) {
  for (final state in [
    AppLifecycleState.inactive,
    AppLifecycleState.hidden,
    AppLifecycleState.paused,
  ]) {
    tester.binding.handleAppLifecycleStateChanged(state);
  }
}

void _resume(WidgetTester tester) {
  for (final state in [
    AppLifecycleState.hidden,
    AppLifecycleState.inactive,
    AppLifecycleState.resumed,
  ]) {
    tester.binding.handleAppLifecycleStateChanged(state);
  }
}
