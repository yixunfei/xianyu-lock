import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/password_derivation/domain/derivation_biometry.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/domain/password_derivation_profile.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_backend.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_native.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/features/fingerprint_mapping/fingerprint_key_export.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_generator/password_derivation_panel.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'password_derivation_fakes.dart';

PasswordDerivationProfile _profile({bool bound = true}) =>
    PasswordDerivationProfile(
      salt: base64Url.encode(List.filled(32, 9)).replaceAll('=', ''),
      purpose: 'fingerprint',
      useBiometric: bound,
    );

Finder _key(String key) => find.byKey(ValueKey(key));

Future<void> _tap(
  WidgetTester tester,
  Finder finder, {
  bool settle = true,
}) async {
  await tester.ensureVisible(finder);
  await tester.tap(finder);
  if (settle) {
    await tester.pumpAndSettle();
  } else {
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
  }
}

final class _Fixture {
  final backend = TestDerivationBackend();
  final auth = TestDerivationBiometrics();
  final prompts = <bool>[];
  final destinations = <String>[];
  final input = TestCredential();

  Future<void> open(WidgetTester tester, {bool bound = true}) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PasswordDerivationPanel(
              fingerprintMapping: true,
              initialProfile: bound ? _profile() : null,
              backend: backend,
              biometrics: auth,
              prompt:
                  ({
                    required confirmation,
                    required allowEmpty,
                    required minimumUnicodeScalars,
                  }) async {
                    prompts.add(confirmation);
                    return NativeCryptoCredentialResult.accepted(input);
                  },
              savePickerForTesting:
                  ({
                    required dialogTitle,
                    required fileName,
                    required extension,
                    required bytes,
                  }) async {
                    destinations.add(fileName);
                    return null;
                  },
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  _exportTests();
  _bindingTests();
  _faceVerificationTests();
  _androidHintTests();
  _faceOutputTests();
  testWidgets('confirmed output reaches a transactional file intact', (
    tester,
  ) async {
    await tester.pumpWidget(const MaterialApp(home: Scaffold()));
    final context = tester.element(find.byType(Scaffold));
    final completed = await tester.runAsync(() async {
      final directory = await Directory('build').createTemp('mapping_test_');
      final exporter = FingerprintKeyExport();
      final backend = NativePasswordDerivationBackend();
      CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
      final factor = backend.randomSecret();
      try {
        final expected = await backend.mapKeyFile(
          mode: FingerprintKeyMode.raw,
          profileSalt: _profile().salt,
          factor: factor,
        );
        final dest = File('${directory.path}/key.bin');
        if (!context.mounted) return false;
        final outcome = await exporter.run(
          context: context,
          mode: FingerprintKeyMode.raw,
          salt: _profile().salt,
          input: NativeCryptoCredentialCoordinator(
            promptForTesting: ({
              required confirmation,
              required allowEmpty,
              required minimumUnicodeScalars,
            }) async => throw StateError('Raw key needs no passphrase'),
          ),
          backend: backend,
          biometrics: TestDerivationBiometrics()..factor = factor.duplicate(),
          isCurrent: () => true,
          pickerForTesting: ({
            required dialogTitle,
            required fileName,
            required extension,
            required bytes,
          }) async => dest.absolute.path,
        );
        expect(outcome, ToolboxPickerSaveOutcome.committed);
        final saved = await dest.readAsBytes();
        final same = listEquals(saved, expected);
        expected.fillRange(0, expected.length, 0);
        saved.fillRange(0, saved.length, 0);
        return same;
      } finally {
        exporter.dispose();
        backend.cancel();
        factor.dispose();
        CryptoNative.authorizeUnlockedMemoryForSession(allowed: false);
        await directory.delete(recursive: true);
      }
    });
    expect(completed, isTrue);
  });
}

void _exportTests() {
  for (final mode in FingerprintKeyMode.values) {
    testWidgets(
      '${mode.name} export requires confirmation and wipes after cancellation',
      (tester) async {
        tester.view.physicalSize = const Size(360, 850);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        final fixture = _Fixture();
        final factor = TestCredential();
        fixture.auth.factor = factor;
        await fixture.open(tester);
        if (mode == FingerprintKeyMode.combined) {
          await _tap(tester, find.text('Passphrase-derived key'));
        }
        await _tap(tester, _key('mapping_save'));
        expect(fixture.backend.mapped, isEmpty);
        expect(fixture.prompts, isEmpty);
        await _tap(tester, _key('mapping_confirm'));
        expect(fixture.backend.mapped, [mode]);
        expect(fixture.prompts, mode == FingerprintKeyMode.raw ? [] : [true]);
        expect(fixture.destinations.single, startsWith('cvt-${mode.name}-'));
        expect(fixture.backend.file, everyElement(0));
        expect(factor.disposed, isTrue);
        expect(fixture.input.disposed, mode == FingerprintKeyMode.combined);
        expect(find.textContaining('Saved the 32-byte'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  }
}

void _bindingTests() {
  testWidgets('mapping exposes outputs only after backup and device binding', (
    tester,
  ) async {
    final fixture = _Fixture();
    await fixture.open(tester, bound: false);
    await _tap(tester, _key('mapping_create'));
    expect(_key('mapping_save'), findsNothing);
    expect(fixture.auth.enrollments, 0);
    final field = tester.widget<TextField>(_key('derivation_public_data'));
    final package = jsonDecode(field.controller!.text) as Map;
    expect(package.keys, unorderedEquals(['profile', 'recovery']));
    final profile = PasswordDerivationProfile.decode(
      jsonEncode(package['profile']),
    );
    expect(profile.useBiometric, isTrue);
    await _tap(tester, find.byType(CheckboxListTile));
    await _tap(tester, find.text('Confirm'));
    expect(fixture.auth.enrollments, 1);
    expect(fixture.backend.factor.disposed, isTrue);
    expect(fixture.backend.recoveryKey.disposed, isTrue);
    expect(_key('mapping_save'), findsOneWidget);
  });

  testWidgets('a cancelled unlock never saves or derives without the factor', (
    tester,
  ) async {
    final fixture = _Fixture();
    await fixture.open(tester);
    await _tap(tester, _key('mapping_save'));
    await _tap(tester, _key('mapping_confirm'));
    expect(fixture.backend.mapped, isEmpty);
    expect(fixture.destinations, isEmpty);
    await _tap(tester, find.text('Fingerprint password derivation'));
    await _tap(tester, _key('derivation_short_input_button'));
    await _tap(tester, _key('derive_passwords'));
    expect(fixture.backend.calls, 0);
    fixture.auth.factor = TestCredential();
    await _tap(tester, _key('derive_passwords'));
    expect(fixture.backend.submittedProfile!.useBiometric, isTrue);
    expect(fixture.backend.outputs, hasLength(1));
    await _tap(tester, find.text('Original key'));
    expect(fixture.backend.outputs.single.disposed, isTrue);
    expect(fixture.input.disposed, isTrue);
  });

  testWidgets(
    'unbound profiles are refused and a recovery import really rebinds',
    (tester) async {
      final fixture = _Fixture();
      fixture.auth.capability = const DerivationBiometricCapability(
        DerivationBiometry.faceID,
      );
      await fixture.open(tester, bound: false);
      Future<void> load(String data) async {
        await _tap(tester, _key('mapping_import'));
        await tester.enterText(_key('derivation_public_data'), data);
        await _tap(tester, find.text('Confirm'));
      }

      await load(_profile(bound: false).encode());
      expect(_key('mapping_save'), findsNothing);
      expect(fixture.auth.enrollments, 0);
      await load(
        jsonEncode({
          'profile': _profile().toJson(),
          'recovery': {'version': 1},
        }),
      );
      await _tap(tester, find.text('Rebind from recovery package'));
      expect(fixture.auth.enrollments, 0);
      expect(fixture.auth.restorations, 1);
      expect(find.text('Verify mapping with Face ID'), findsOneWidget);
      expect(fixture.input.disposed, isTrue);
      expect(fixture.backend.factor.disposed, isTrue);
      expect(_key('mapping_save'), findsOneWidget);
    },
  );

  testWidgets('background drops a late file and never presents a save picker', (
    tester,
  ) async {
    final fixture = _Fixture();
    final factor = TestCredential();
    fixture.auth.factor = factor;
    final pending = fixture.backend.pendingFile = Completer<Uint8List>();
    await fixture.open(tester);
    await _tap(tester, _key('mapping_save'));
    await _tap(tester, _key('mapping_confirm'), settle: false);
    expect(fixture.backend.mapped, [FingerprintKeyMode.raw]);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    expect(factor.disposed, isTrue);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    final late = Uint8List(32)..fillRange(0, 32, 1);
    pending.complete(late);
    await tester.pumpAndSettle();
    expect(late, everyElement(0));
    expect(fixture.destinations, isEmpty);
  });
}

void _faceVerificationTests() {
  const faceID = DerivationBiometricCapability(DerivationBiometry.faceID);
  testWidgets(
    'Face ID verification reads this mapping once and grants no future access',
    (tester) async {
      final fixture = _Fixture();
      fixture.auth.capability = faceID;
      final factor = TestCredential();
      fixture.auth.factor = factor;
      await fixture.open(tester);
      expect(fixture.auth.unlockedSalts, isEmpty);
      await _tap(tester, find.text('Verify mapping with Face ID'));
      expect(fixture.auth.unlockedSalts, [_profile().salt]);
      expect(factor.disposed, isTrue);
      expect(fixture.backend.mapped, isEmpty);
      expect(fixture.destinations, isEmpty);
      expect(find.textContaining('Mapping verified.'), findsOneWidget);
      fixture.auth.failure = BiometryIssue.cancelled;
      await _tap(tester, _key('mapping_save'));
      await _tap(tester, _key('mapping_confirm'));
      expect(find.textContaining('Mapping verified.'), findsNothing);
      expect(find.text('Device verification cancelled.'), findsOneWidget);
      expect(fixture.destinations, isEmpty);
      expect(fixture.backend.mapped, isEmpty);
      await _tap(tester, find.text('Derive with Face ID'));
      await _tap(tester, _key('derivation_short_input_button'));
      await _tap(tester, _key('derive_passwords'));
      expect(fixture.auth.unlockedSalts, List.filled(3, _profile().salt));
      expect(fixture.backend.calls, 0);
      final newFactor = TestCredential();
      fixture.auth.failure = null;
      fixture.auth.factor = newFactor;
      await _tap(tester, _key('derive_passwords'));
      expect(fixture.backend.submittedProfile?.useBiometric, isTrue);
      expect(newFactor.disposed, isTrue);
    },
  );

  testWidgets(
    'Face ID enrollment and lockout require a fresh capability check',
    (tester) async {
      final fixture = _Fixture();
      fixture.auth.capability = const DerivationBiometricCapability(
        DerivationBiometry.faceID,
        issue: BiometryIssue.notEnrolled,
      );
      await fixture.open(tester);
      expect(
        find.textContaining('Set up a supported biometric'),
        findsOneWidget,
      );
      expect(
        tester.widget<FilledButton>(_key('mapping_verify')).onPressed,
        isNull,
      );
      expect(
        tester.widget<FilledButton>(_key('mapping_save')).onPressed,
        isNull,
      );
      fixture.auth.capability = faceID;
      await _tap(tester, _key('biometry_retry'));
      fixture.auth.failure = BiometryIssue.lockedOut;
      await _tap(tester, _key('mapping_verify'));
      expect(find.textContaining('Biometrics are locked'), findsOneWidget);
      expect(
        tester.widget<FilledButton>(_key('mapping_save')).onPressed,
        isNull,
      );
      fixture.auth.failure = BiometryIssue.needsRecovery;
      await _tap(tester, _key('biometry_retry'));
      await _tap(tester, _key('mapping_verify'));
      expect(
        find.textContaining('A profile alone cannot replace'),
        findsOneWidget,
      );
      expect(find.textContaining('Mapping verified.'), findsNothing);
    },
  );

  testWidgets(
    'a late Face ID result is released when the app leaves the foreground',
    (tester) async {
      final fixture = _Fixture();
      fixture.auth.capability = faceID;
      final pending = fixture.auth.pendingUnlock =
          Completer<CryptoNativeCredentialHandle?>();
      await fixture.open(tester);
      await _tap(tester, _key('mapping_verify'), settle: false);
      expect(fixture.auth.unlockedSalts, [_profile().salt]);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      final late = TestCredential();
      pending.complete(late);
      await tester.pumpAndSettle();
      expect(late.disposed, isTrue);
      expect(find.textContaining('Mapping verified.'), findsNothing);
    },
  );
}

void _androidHintTests() {
  testWidgets(
    'Android displays the system hint without promising face-only authentication',
    (tester) async {
      tester.view.physicalSize = const Size(360, 810);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final fixture = _Fixture();
      fixture.auth.capability = const DerivationBiometricCapability(
        DerivationBiometry.androidStrong,
        promptMessage: 'Use face or fingerprint',
      );
      await fixture.open(tester);
      expect(find.text('Use face or fingerprint'), findsOneWidget);
      expect(find.textContaining('Class 3'), findsOneWidget);
      expect(find.textContaining('Face ID'), findsNothing);
      expect(find.text('Verify this mapping'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );
}

void _faceOutputTests() {
  testWidgets(
    'switching from Touch ID to Face ID keeps the profile but requires fresh checks',
    (tester) async {
      final fixture = _Fixture();
      fixture.auth.capability = const DerivationBiometricCapability(
        DerivationBiometry.touchID,
      );
      await fixture.open(tester);
      expect(find.textContaining('Touch ID unlocks'), findsOneWidget);
      for (final mode in FingerprintKeyMode.values) {
        final factor = TestCredential();
        fixture.auth.factor = factor;
        if (mode == FingerprintKeyMode.combined) {
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.inactive,
          );
          fixture.auth.capability = const DerivationBiometricCapability(
            DerivationBiometry.faceID,
          );
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.resumed,
          );
          await tester.pumpAndSettle();
          expect(find.text('Verify mapping with Face ID'), findsOneWidget);
          await _tap(tester, find.text('Passphrase-derived key'));
        }
        await _tap(tester, _key('mapping_save'));
        await _tap(tester, _key('mapping_confirm'));
        expect(fixture.backend.mapped.last, mode);
        expect(factor.disposed, isTrue);
      }
      expect(fixture.prompts, [true]);
      expect(fixture.destinations, hasLength(2));
      expect(fixture.auth.unlockedSalts, List.filled(2, _profile().salt));
    },
  );
}
