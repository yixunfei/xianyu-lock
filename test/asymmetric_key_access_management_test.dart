@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_access_authentication.dart';
import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_access_focus_recovery.dart';
import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_access_policy_store.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation_domain.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_asymmetric.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_tool_widgets.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:local_auth/local_auth.dart';

import 'support/asymmetric_key_access_test_support.dart';
import 'support/native_asymmetric_key_test_support.dart';
import 'support/native_credential_test_support.dart';
import 'support/secure_input_runtime_test_support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(ControlledExternalOperationRegistry.resetForTesting);
  tearDown(() {
    ControlledExternalOperationRegistry.resetForTesting();
    resetSecureInputRuntimeForTesting();
  });

  _registerWindowsFocusRecoveryTest();
  _registerAuthenticationCapabilityTest();
  _registerLifecycleLossAuthenticationTest();
  _registerSuccessfulPromptFocusLeaseTest();
  _registerMissingFocusedEventRecoveryTest();
  _registerNativeForegroundRecoveryTest();
  _registerMissingForegroundRecoveryTest();
  _registerBackgroundedPromptTest();
  _registerMobilePromptBackgroundRecoveryTest();
  _registerHighRiskMobilePromptBoundaryTest();
  _registerSharedExternalOperationDomainTest();
  _registerAccessPolicyMarkerTest();
  _registerFirstEntryAccessPageTest();
  _registerWindowsFocusAccessPageTest();
  _registerUnsupportedPlatformAccessPageTest();
  _registerManagedKeySwitchDialogTest();
  _registerDuplicatePublicKeyNameTest();
  _registerDuplicateGeneratedKeyNameTest();
  _registerExistingFingerprintSelectionTest();
  _registerCancelledExportLifecycleTest();
  _registerGeneratedKeyStorageTest();
}

void _registerWindowsFocusRecoveryTest() {
  group('managed-key access authentication', () {
    test('Windows focus recovery uses the narrow platform method', () async {
      const channel = MethodChannel('test/asymmetric-window-focus');
      MethodCall? received;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
            received = call;
            return true;
          });
      addTearDown(
        () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null),
      );
      final recovery = MethodChannelToolboxAsymmetricKeyAccessFocusRecovery(
        channelForTesting: channel,
        windowsPlatformForTesting: true,
      );

      expect(await recovery.restoreAndConfirmForeground(), isTrue);
      expect(received?.method, toolboxAsymmetricKeyAccessFocusMethodName);
      expect(received?.arguments, isNull);
    });
  });
}

void _registerAuthenticationCapabilityTest() {
  group('managed-key access authentication', () {
    test(
      'capability inspection distinguishes supported and unsupported',
      () async {
        final supported = FakeAsymmetricKeyAuthenticator(
          deviceSupported: true,
          biometrics: const <BiometricType>[BiometricType.face],
        );
        final capability = await inspectToolboxAsymmetricKeyAuthentication(
          supported,
          platformSupportedForTesting: true,
        );

        expect(
          capability.availability,
          ToolboxAsymmetricKeyAuthenticationAvailability.available,
        );
        expect(capability.biometrics, const <BiometricType>[
          BiometricType.face,
        ]);

        final unsupported = await inspectToolboxAsymmetricKeyAuthentication(
          supported,
          platformSupportedForTesting: false,
        );
        expect(
          unsupported.availability,
          ToolboxAsymmetricKeyAuthenticationAvailability.unavailable,
        );
        expect(supported.deviceSupportCalls, 1);
      },
    );
  });
}

void _registerLifecycleLossAuthenticationTest() {
  group('managed-key access authentication', () {
    test(
      'authentication guard rejects a result after lifecycle loss',
      () async {
        final completion = Completer<bool>();
        final authenticator = FakeAsymmetricKeyAuthenticator(
          authentication: () => completion.future,
        );
        var boundaries = 0;
        final focusRecovery = FakeAsymmetricAccessFocusRecovery(false);
        final guard = ToolboxAsymmetricKeyAuthenticationGuard(
          authenticator,
          () => boundaries += 1,
          focusRecovery: focusRecovery,
        );

        final authentication = guard.authenticate(
          localizedReason: 'Verify',
          accessEpoch: 7,
          isAccessEpochValid: (epoch) => epoch == 7,
        );
        await Future<void>.delayed(Duration.zero);
        expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);
        guard.handleLifecycleState(AppLifecycleState.paused);
        completion.complete(true);

        expect(
          await authentication,
          ToolboxAsymmetricKeyAuthenticationOutcome.cancelled,
        );
        expect(boundaries, 1);
        expect(authenticator.stopCalls, 1);
        expect(authenticator.lastBiometricOnly, isFalse);
        expect(authenticator.lastSensitiveTransaction, isTrue);
        expect(
          ControlledExternalOperationRegistry.hasActiveOperations,
          isFalse,
        );
        guard.dispose();
      },
    );
  });
}

void _registerSuccessfulPromptFocusLeaseTest() {
  group('managed-key access authentication', () {
    test(
      'native foreground confirmation closes a resumed focus lease',
      () async {
        final completion = Completer<bool>();
        final authenticator = FakeAsymmetricKeyAuthenticator(
          authentication: () => completion.future,
        );
        final focusRecovery = FakeAsymmetricAccessFocusRecovery(true);
        var boundaries = 0;
        final guard = ToolboxAsymmetricKeyAuthenticationGuard(
          authenticator,
          () => boundaries += 1,
          focusRecovery: focusRecovery,
        );

        final authentication = guard.authenticate(
          localizedReason: 'Verify',
          accessEpoch: 11,
          isAccessEpochValid: (epoch) => epoch == 11,
        );
        await Future<void>.delayed(Duration.zero);
        expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);
        guard.handleViewFocus(false);
        completion.complete(true);

        expect(
          await authentication,
          ToolboxAsymmetricKeyAuthenticationOutcome.authenticated,
        );
        expect(boundaries, 0);
        expect(focusRecovery.calls, 1);
        expect(authenticator.authenticationCalls, 1);
        expect(authenticator.stopCalls, 0);
        expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);
        guard.dispose();
        expect(
          ControlledExternalOperationRegistry.hasActiveOperations,
          isFalse,
        );
      },
    );
  });
}

void _registerMissingFocusedEventRecoveryTest() {
  group('managed-key access authentication', () {
    test('resumed lifecycle still waits for a real focused event', () async {
      final completion = Completer<bool>();
      final authenticator = FakeAsymmetricKeyAuthenticator(
        authentication: () => completion.future,
      );
      final focusRecovery = FakeAsymmetricAccessFocusRecovery(false);
      var boundaries = 0;
      final guard = ToolboxAsymmetricKeyAuthenticationGuard(
        authenticator,
        () => boundaries += 1,
        focusRecovery: focusRecovery,
      );

      final authentication = guard.authenticate(
        localizedReason: 'Verify',
        accessEpoch: 12,
        isAccessEpochValid: (epoch) => epoch == 12,
      );
      await Future<void>.delayed(Duration.zero);
      guard.handleLifecycleState(AppLifecycleState.inactive);
      guard.handleViewFocus(false);
      completion.complete(true);
      var completed = false;
      unawaited(authentication.then((_) => completed = true));
      for (var turn = 0; turn < 10 && focusRecovery.calls == 0; turn += 1) {
        await Future<void>.delayed(Duration.zero);
      }

      expect(completed, isFalse);
      expect(boundaries, 0);
      expect(focusRecovery.calls, 1);
      guard.handleLifecycleState(AppLifecycleState.resumed);
      await Future<void>.delayed(Duration.zero);
      expect(completed, isFalse);
      guard.handleViewFocus(true);
      expect(
        await authentication,
        ToolboxAsymmetricKeyAuthenticationOutcome.authenticated,
      );
      expect(authenticator.authenticationCalls, 1);
      expect(authenticator.stopCalls, 0);
      guard.dispose();
    });
  });
}

void _registerNativeForegroundRecoveryTest() {
  group('managed-key access authentication', () {
    test(
      'native foreground confirmation restores an inactive prompt',
      () async {
        final completion = Completer<bool>();
        final authenticator = FakeAsymmetricKeyAuthenticator(
          authentication: () => completion.future,
        );
        final focusRecovery = FakeAsymmetricAccessFocusRecovery(true);
        var boundaries = 0;
        final guard = ToolboxAsymmetricKeyAuthenticationGuard(
          authenticator,
          () => boundaries += 1,
          focusRecovery: focusRecovery,
        );

        final authentication = guard.authenticate(
          localizedReason: 'Verify',
          accessEpoch: 16,
          isAccessEpochValid: (epoch) => epoch == 16,
        );
        await Future<void>.delayed(Duration.zero);
        guard.handleLifecycleState(AppLifecycleState.inactive);
        guard.handleViewFocus(false);
        completion.complete(true);

        expect(
          await authentication,
          ToolboxAsymmetricKeyAuthenticationOutcome.authenticated,
        );
        expect(focusRecovery.calls, 1);
        expect(boundaries, 0);
        expect(authenticator.stopCalls, 0);
        guard.dispose();
      },
    );
  });
}

void _registerMissingForegroundRecoveryTest() {
  group('managed-key access authentication', () {
    test('missing foreground restoration times out and fails closed', () async {
      final completion = Completer<bool>();
      final authenticator = FakeAsymmetricKeyAuthenticator(
        authentication: () => completion.future,
      );
      var epoch = 17;
      var boundaries = 0;
      final focusRecovery = FakeAsymmetricAccessFocusRecovery(false);
      final guard = ToolboxAsymmetricKeyAuthenticationGuard(
        authenticator,
        () {
          boundaries += 1;
          epoch += 1;
        },
        focusRestoreTimeout: Duration.zero,
        focusRecovery: focusRecovery,
      );

      final authentication = guard.authenticate(
        localizedReason: 'Verify',
        accessEpoch: epoch,
        isAccessEpochValid: (candidate) => candidate == epoch,
      );
      await Future<void>.delayed(Duration.zero);
      guard.handleLifecycleState(AppLifecycleState.inactive);
      guard.handleViewFocus(false);
      completion.complete(true);

      expect(
        await authentication,
        ToolboxAsymmetricKeyAuthenticationOutcome.cancelled,
      );
      expect(boundaries, 1);
      expect(focusRecovery.calls, 1);
      expect(authenticator.stopCalls, 1);
      guard.dispose();
    });
  });
}

void _registerBackgroundedPromptTest() {
  group('managed-key access authentication', () {
    test(
      'backgrounding during a prompt focus lease still fails closed',
      () async {
        final completion = Completer<bool>();
        final authenticator = FakeAsymmetricKeyAuthenticator(
          authentication: () => completion.future,
        );
        var boundaries = 0;
        final guard = ToolboxAsymmetricKeyAuthenticationGuard(
          authenticator,
          () => boundaries += 1,
        );

        final authentication = guard.authenticate(
          localizedReason: 'Verify',
          accessEpoch: 13,
          isAccessEpochValid: (epoch) => epoch == 13,
        );
        await Future<void>.delayed(Duration.zero);
        guard.handleViewFocus(false);
        completion.complete(true);
        await Future<void>.delayed(Duration.zero);
        guard.handleLifecycleState(AppLifecycleState.paused);

        expect(
          await authentication,
          ToolboxAsymmetricKeyAuthenticationOutcome.cancelled,
        );
        expect(boundaries, 1);
        expect(authenticator.stopCalls, 1);
        guard.dispose();
      },
    );
  });
}

void _registerMobilePromptBackgroundRecoveryTest() {
  group('managed-key access authentication', () {
    test(
      'sticky mobile prompt survives hidden and paused lifecycle states',
      () async {
        final completion = Completer<bool>();
        final authenticator = FakeAsymmetricKeyAuthenticator(
          authentication: () => completion.future,
        );
        var boundaries = 0;
        final persists =
            shouldPersistToolboxAsymmetricKeyAuthenticationAcrossBackgrounding(
              highRiskMode: false,
              requested: true,
              mobilePlatformSupportedForTesting: true,
            );
        final guard = ToolboxAsymmetricKeyAuthenticationGuard(
          authenticator,
          () => boundaries += 1,
          persistPromptAcrossBackgrounding: persists,
        );

        final authentication = guard.authenticate(
          localizedReason: 'Verify',
          accessEpoch: 14,
          isAccessEpochValid: (epoch) => epoch == 14,
        );
        await Future<void>.delayed(Duration.zero);
        guard.handleLifecycleState(AppLifecycleState.hidden);
        guard.handleLifecycleState(AppLifecycleState.paused);

        expect(guard.isPromptActive, isTrue);
        expect(boundaries, 0);
        expect(authenticator.lastPersistAcrossBackgrounding, isTrue);

        // Android may deliver the native success before Flutter's resumed
        // event. The same authorized attempt must wait, not be discarded.
        completion.complete(true);
        var completed = false;
        unawaited(authentication.then((_) => completed = true));
        await Future<void>.delayed(Duration.zero);
        expect(completed, isFalse);
        expect(boundaries, 0);

        guard.handleLifecycleState(AppLifecycleState.resumed);
        expect(
          await authentication,
          ToolboxAsymmetricKeyAuthenticationOutcome.authenticated,
        );
        expect(boundaries, 0);
        guard.dispose();
      },
    );
  });
}

void _registerHighRiskMobilePromptBoundaryTest() {
  group('managed-key access authentication', () {
    for (final state in <AppLifecycleState>[
      AppLifecycleState.hidden,
      AppLifecycleState.paused,
    ]) {
      test('high-risk mode cancels authentication on $state', () async {
        final completion = Completer<bool>();
        final authenticator = FakeAsymmetricKeyAuthenticator(
          authentication: () => completion.future,
        );
        var boundaries = 0;
        final persists =
            shouldPersistToolboxAsymmetricKeyAuthenticationAcrossBackgrounding(
              highRiskMode: true,
              requested: true,
              mobilePlatformSupportedForTesting: true,
            );
        final guard = ToolboxAsymmetricKeyAuthenticationGuard(
          authenticator,
          () => boundaries += 1,
          persistPromptAcrossBackgrounding: persists,
        );

        final authentication = guard.authenticate(
          localizedReason: 'Verify',
          accessEpoch: 15,
          isAccessEpochValid: (epoch) => epoch == 15,
        );
        await Future<void>.delayed(Duration.zero);
        guard.handleLifecycleState(state);
        completion.complete(true);

        expect(persists, isFalse);
        expect(
          await authentication,
          ToolboxAsymmetricKeyAuthenticationOutcome.cancelled,
        );
        expect(authenticator.lastPersistAcrossBackgrounding, isFalse);
        expect(authenticator.stopCalls, 1);
        expect(boundaries, 1);
        guard.dispose();
      });
    }
  });
}

void _registerSharedExternalOperationDomainTest() {
  group('managed-key access authentication', () {
    test('system auth, native prompt, and picker share one owner', () async {
      final domain = ToolboxExternalOperationDomain(
        scope: 'asymmetric-test',
        allowsConcurrentOperations: false,
      );
      final prompt = ToolboxNativePromptInteractionCoordinator(
        operationDomain: domain,
      );
      final picker = ToolboxPickerInteractionCoordinator(
        operationDomain: domain,
      );
      final completion = Completer<bool>();
      final authenticator = FakeAsymmetricKeyAuthenticator(
        authentication: () => completion.future,
      );
      final guard = ToolboxAsymmetricKeyAuthenticationGuard(
        authenticator,
        () {},
        operationDomain: domain,
      );
      addTearDown(domain.dispose);
      addTearDown(guard.dispose);
      addTearDown(picker.dispose);
      addTearDown(prompt.dispose);

      final promptInteraction = prompt.tryBegin(purpose: 'credential')!;
      expect(
        await _authenticateForEpoch(guard, 21),
        ToolboxAsymmetricKeyAuthenticationOutcome.cancelled,
      );
      prompt.cancel(promptInteraction);

      final pickerInteraction = picker.begin(purpose: 'key-file');
      expect(
        await _authenticateForEpoch(guard, 22),
        ToolboxAsymmetricKeyAuthenticationOutcome.cancelled,
      );
      picker.cancel(pickerInteraction);

      final authentication = _authenticateForEpoch(guard, 23);
      await Future<void>.delayed(Duration.zero);
      expect(prompt.tryBegin(purpose: 'credential'), isNull);
      expect(() => picker.begin(purpose: 'key-file'), throwsStateError);
      completion.complete(false);
      expect(
        await authentication,
        ToolboxAsymmetricKeyAuthenticationOutcome.rejected,
      );
      expect(domain.hasActiveOperation, isFalse);
    });
  });
}

Future<ToolboxAsymmetricKeyAuthenticationOutcome> _authenticateForEpoch(
  ToolboxAsymmetricKeyAuthenticationGuard guard,
  int epoch,
) => guard.authenticate(
  localizedReason: 'Verify',
  accessEpoch: epoch,
  isAccessEpochValid: (candidate) => candidate == epoch,
);

void _registerAccessPolicyMarkerTest() {
  group('managed-key access authentication', () {
    test('first-use policy marker persists transactionally', () async {
      final directory = await Directory.systemTemp.createTemp(
        'cipher-vault-key-access-',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      final store = FileToolboxAsymmetricKeyAccessPolicyStore(
        directoryProvider: () async => directory,
      );

      expect(await store.isOnboardingComplete(), isFalse);
      await Future.wait<void>(<Future<void>>[
        store.markOnboardingComplete(),
        store.markOnboardingComplete(),
      ]);
      expect(await store.isOnboardingComplete(), isTrue);
    });
  });
}

void _registerFirstEntryAccessPageTest() {
  group('managed-key access page', () {
    testWidgets('first entry explains and enables system authentication', (
      tester,
    ) async {
      final policy = MemoryAsymmetricAccessPolicy(onboardingComplete: false);
      final authenticator = FakeAsymmetricKeyAuthenticator();
      await pumpAsymmetricAccessTestPage(
        tester,
        buildAsymmetricCryptoToolPageForTesting(
          bypassAccessGate: false,
          keyAuthenticator: authenticator,
          accessPolicyStore: policy,
          deviceAuthenticationPlatformSupported: true,
        ),
      );

      expect(find.byType(AlertDialog), findsOneWidget);
      pressAsymmetricAccessDialogPrimaryAction(tester);
      await tester.pumpAndSettle();

      expect(policy.markCalls, 1);
      expect(authenticator.authenticationCalls, 1);
      expect(
        find.byKey(const ValueKey<String>('asymmetric_access_unlock_button')),
        findsNothing,
      );
      expect(
        find.byKey(const ValueKey<String>('crypto_asymmetric_key_name_field')),
        findsOneWidget,
      );
    });

    testWidgets(
      'high-risk first setup accepts Android result-before-resume ordering',
      (tester) async {
        installSecureInputModeForTesting(SecureInputMode.flutterSecure);
        final completion = Completer<bool>();
        final policy = MemoryAsymmetricAccessPolicy(onboardingComplete: false);
        final authenticator = FakeAsymmetricKeyAuthenticator(
          authentication: () => completion.future,
        );
        await pumpAsymmetricAccessTestPage(
          tester,
          buildAsymmetricCryptoToolPageForTesting(
            bypassAccessGate: false,
            keyAuthenticator: authenticator,
            accessPolicyStore: policy,
            deviceAuthenticationPlatformSupported: true,
            persistAccessPromptAcrossBackgrounding: true,
          ),
        );

        pressAsymmetricAccessDialogPrimaryAction(tester);
        for (
          var frame = 0;
          frame < 100 && authenticator.authenticationCalls == 0;
          frame += 1
        ) {
          await tester.pump(const Duration(milliseconds: 20));
        }
        expect(authenticator.authenticationCalls, 1);
        // High-risk mode must not opt into sticky background authentication.
        expect(authenticator.lastPersistAcrossBackgrounding, isFalse);

        // Android's system biometric sheet commonly emits only inactive,
        // rather than hidden/paused, especially in high-risk input mode.
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.inactive,
        );
        await tester.pump();
        await tester.pump();
        expect(
          find.byKey(const ValueKey<String>('asymmetric_access_unlock_button')),
          findsNothing,
        );

        // A native biometric result can precede the Flutter resumed event.
        completion.complete(true);
        await tester.pump();
        expect(policy.markCalls, 0);
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        );
        await tester.pumpAndSettle();

        expect(policy.markCalls, 1);
        expect(
          find.byKey(
            const ValueKey<String>('crypto_asymmetric_key_name_field'),
          ),
          findsOneWidget,
        );
      },
    );
  });
}

void _registerWindowsFocusAccessPageTest() {
  group('managed-key access page', () {
    testWidgets(
      'first setup uses native focus recovery when Windows omits restore events',
      (tester) async {
        final completion = Completer<bool>();
        final policy = MemoryAsymmetricAccessPolicy(onboardingComplete: false);
        final focusRecovery = FakeAsymmetricAccessFocusRecovery(true);
        final authenticator = FakeAsymmetricKeyAuthenticator(
          authentication: () => completion.future,
        );
        await pumpAsymmetricAccessTestPage(
          tester,
          buildAsymmetricCryptoToolPageForTesting(
            bypassAccessGate: false,
            keyAuthenticator: authenticator,
            accessFocusRecovery: focusRecovery,
            accessPolicyStore: policy,
            deviceAuthenticationPlatformSupported: true,
          ),
        );

        pressAsymmetricAccessDialogPrimaryAction(tester);
        for (
          var frame = 0;
          frame < 100 && authenticator.authenticationCalls == 0;
          frame += 1
        ) {
          await tester.pump(const Duration(milliseconds: 20));
        }
        expect(authenticator.authenticationCalls, 1);
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.inactive,
        );
        await tester.pump();
        _setViewFocus(tester, focused: false);
        await tester.pump();
        completion.complete(true);
        await tester.pumpAndSettle();
        final keyNameField = find.byKey(
          const ValueKey<String>('crypto_asymmetric_key_name_field'),
        );
        expect(keyNameField, findsOneWidget);

        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.inactive,
        );
        _setViewFocus(tester, focused: false);
        await tester.pump();
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        );
        _setViewFocus(tester, focused: true);
        await tester.pump(const Duration(seconds: 1));

        expect(authenticator.authenticationCalls, 1);
        expect(focusRecovery.calls, 2);
        expect(policy.markCalls, 1);
        expect(find.byType(AlertDialog), findsNothing);
        expect(keyNameField, findsOneWidget);
      },
    );
  });
}

void _registerUnsupportedPlatformAccessPageTest() {
  group('managed-key access page', () {
    testWidgets('unsupported platform displays notice and allows access', (
      tester,
    ) async {
      final policy = MemoryAsymmetricAccessPolicy(onboardingComplete: false);
      final authenticator = FakeAsymmetricKeyAuthenticator();
      await pumpAsymmetricAccessTestPage(
        tester,
        buildAsymmetricCryptoToolPageForTesting(
          bypassAccessGate: false,
          keyAuthenticator: authenticator,
          accessPolicyStore: policy,
          deviceAuthenticationPlatformSupported: false,
        ),
      );

      expect(find.byType(AlertDialog), findsOneWidget);
      pressAsymmetricAccessDialogPrimaryAction(tester);
      await tester.pumpAndSettle();

      expect(policy.markCalls, 1);
      expect(authenticator.authenticationCalls, 0);
      expect(find.byIcon(Icons.info_outline_rounded), findsOneWidget);
      expect(
        find.byKey(const ValueKey<String>('crypto_asymmetric_key_name_field')),
        findsOneWidget,
      );
    });
  });
}

void _registerManagedKeySwitchDialogTest() {
  testWidgets(
    'managed key summary opens an explicit searchable switch dialog',
    (tester) async {
      final setup = (await tester.runAsync(() async {
        final fixture = await _RepositoryFixture.create();
        final alpha = NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        );
        final beta = NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.sm2,
        );
        try {
          await fixture.repository.importPublicKey(
            displayName: 'Alpha recipient',
            publicKeyPem: alpha.publicKeyText,
          );
          final betaFingerprint = beta.publicKeyFingerprint;
          await fixture.repository.importPublicKey(
            displayName: 'Beta recipient',
            publicKeyPem: beta.publicKeyText,
          );
          return (fixture: fixture, betaFingerprint: betaFingerprint);
        } finally {
          alpha.dispose();
          beta.dispose();
        }
      }))!;
      await pumpAsymmetricAccessTestPage(
        tester,
        buildAsymmetricCryptoToolPageForTesting(
          keyRepository: setup.fixture.repository,
        ),
      );

      final summary = find.byKey(
        const ValueKey<String>('asymmetric_managed_key_summary'),
      );
      await _waitForWidget(tester, summary);
      expect(
        find.descendant(of: summary, matching: find.text('Alpha recipient')),
        findsOneWidget,
      );
      expect(find.byType(DropdownButtonFormField<String>), findsNothing);

      final switchButton = find.byKey(
        const ValueKey<String>('asymmetric_managed_key_switch_button'),
      );
      await tester.ensureVisible(switchButton);
      await tester.tap(switchButton);
      await tester.pumpAndSettle();
      final dialog = find.byKey(
        const ValueKey<String>('asymmetric_managed_key_picker_dialog'),
      );
      expect(dialog, findsOneWidget);
      await tester.enterText(
        find.byKey(
          const ValueKey<String>('asymmetric_managed_key_search_field'),
        ),
        setup.betaFingerprint.substring(0, 16),
      );
      await tester.pump();
      await tester.tap(
        find.byKey(
          ValueKey<String>('asymmetric_managed_key_${setup.betaFingerprint}'),
        ),
      );
      await tester.pumpAndSettle();

      expect(
        find.descendant(of: summary, matching: find.text('Beta recipient')),
        findsOneWidget,
      );
      final nameField = tester.widget<TextField>(
        find.byKey(const ValueKey<String>('crypto_asymmetric_key_name_field')),
      );
      expect(nameField.controller?.text, 'My key');
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.runAsync(setup.fixture.dispose);
    },
  );
}

void _registerDuplicatePublicKeyNameTest() {
  testWidgets(
    'duplicate public-key name prompts for a unique name without passphrase',
    (tester) async {
      final setup = (await tester.runAsync(() async {
        final fixture = await _RepositoryFixture.create();
        final first = NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        );
        final second = NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.sm2,
        );
        try {
          await fixture.repository.importPublicKey(
            displayName: 'Recipient',
            publicKeyPem: first.publicKeyText,
          );
          return (fixture: fixture, second: second);
        } finally {
          first.dispose();
        }
      }))!;
      await pumpAsymmetricAccessTestPage(
        tester,
        buildAsymmetricCryptoToolPageForTesting(
          keyRepository: setup.fixture.repository,
        ),
      );
      await _waitForWidget(
        tester,
        find.byKey(const ValueKey<String>('asymmetric_managed_key_summary')),
      );
      await _enterVisible(
        tester,
        'crypto_asymmetric_key_name_field',
        ' recipient ',
      );
      await _enterVisible(
        tester,
        'crypto_asymmetric_import_pem_field',
        setup.second.publicKeyText,
      );
      final importButton = find.byKey(
        const ValueKey<String>('crypto_asymmetric_import_text_button'),
      );
      await tester.ensureVisible(importButton);
      await tester.tap(importButton);
      await tester.pumpAndSettle();

      expect(
        find.byKey(
          const ValueKey<String>('asymmetric_key_name_conflict_dialog'),
        ),
        findsOneWidget,
      );
      expect(
        find.byKey(
          const ValueKey<String>('asymmetric_key_conflict_passphrase_field'),
        ),
        findsNothing,
      );
      await tester.tap(
        find.byKey(
          const ValueKey<String>('asymmetric_key_conflict_continue_button'),
        ),
      );
      await _waitForWidget(
        tester,
        find.text(setup.second.publicKeyFingerprint),
      );

      final records = (await tester.runAsync(setup.fixture.repository.list))!;
      expect(
        records.map((record) => record.displayName),
        contains('recipient (2)'),
      );
      await tester.pumpWidget(const SizedBox.shrink());
      setup.second.dispose();
      await tester.runAsync(setup.fixture.dispose);
    },
  );
}

void _registerDuplicateGeneratedKeyNameTest() {
  testWidgets(
    'duplicate generated-key name reuses the native private-key credential',
    (tester) async {
      const resolvedPassphrase = 'resolved private passphrase';
      final setup = (await tester.runAsync(_createDuplicateGeneratedKeySetup))!;
      var workerCalls = 0;
      await pumpAsymmetricAccessTestPage(
        tester,
        buildAsymmetricCryptoToolPageForTesting(
          keyRepository: setup.fixture.repository,
          persistGeneratedWorkerResult: true,
          generateWorker: ({required algorithm}) async {
            workerCalls += 1;
            return setup.generated.key;
          },
          credentialPrompt: ({required bool confirmation}) async =>
              createNativeTestCredential(resolvedPassphrase),
        ),
      );
      await _waitForWidget(
        tester,
        find.byKey(const ValueKey<String>('asymmetric_managed_key_summary')),
      );
      await _selectEcAlgorithm(tester);
      await _enterVisible(
        tester,
        'crypto_asymmetric_key_name_field',
        'recipient',
      );
      expect(
        find.byKey(
          const ValueKey<String>('crypto_asymmetric_private_passphrase_field'),
        ),
        findsNothing,
      );
      final generateButton = find.byKey(
        const ValueKey<String>('crypto_asymmetric_generate_button'),
      );
      await tester.ensureVisible(generateButton);
      await tester.tap(generateButton);
      await tester.pumpAndSettle();

      expect(workerCalls, 0);
      await _enterVisible(
        tester,
        'asymmetric_key_conflict_name_field',
        'Recipient backup',
      );
      expect(
        find.byKey(
          const ValueKey<String>('asymmetric_key_conflict_passphrase_field'),
        ),
        findsNothing,
      );
      expect(
        find.byKey(
          const ValueKey<String>(
            'asymmetric_key_conflict_passphrase_confirm_field',
          ),
        ),
        findsNothing,
      );
      await tester.tap(
        find.byKey(
          const ValueKey<String>('asymmetric_key_conflict_continue_button'),
        ),
      );
      await _waitForWidget(tester, find.text('Generated actions title'));

      expect(workerCalls, 1);
      final records = (await tester.runAsync(setup.fixture.repository.list))!;
      expect(records, hasLength(2));
      expect(
        records.where((record) => record.displayName == 'Recipient backup'),
        hasLength(1),
      );
      expect(
        await _duplicateGeneratedKeyIsPrivate(
          tester,
          setup,
          resolvedPassphrase,
        ),
        isTrue,
      );
      await _finishDuplicateGeneratedKeyNameTest(tester, setup);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

Future<bool> _duplicateGeneratedKeyIsPrivate(
  WidgetTester tester,
  _DuplicateGeneratedKeySetup setup,
  String passphraseText,
) async => (await tester.runAsync(() async {
  final passphrase = createNativeTestCredential(passphraseText);
  try {
    final key = await setup.fixture.repository.loadEncryptedPrivateKeyHandle(
      fingerprint: setup.generated.publicKeyFingerprint,
      passphrase: passphrase,
    );
    try {
      return key.info.isPrivate;
    } finally {
      key.dispose();
    }
  } finally {
    passphrase.dispose();
  }
}))!;

Future<void> _finishDuplicateGeneratedKeyNameTest(
  WidgetTester tester,
  _DuplicateGeneratedKeySetup setup,
) async {
  final done = find.ancestor(
    of: find.text('Generated actions done'),
    matching: find.byType(TextButton),
  );
  tester.widget<TextButton>(done).onPressed!.call();
  await tester.pumpAndSettle();
  await tester.pumpWidget(const SizedBox.shrink());
  setup.generated.dispose();
  await tester.runAsync(setup.fixture.dispose);
}

typedef _DuplicateGeneratedKeySetup = ({
  _RepositoryFixture fixture,
  NativeAsymmetricKeyTestFixture generated,
});

Future<_DuplicateGeneratedKeySetup> _createDuplicateGeneratedKeySetup() async {
  final fixture = await _RepositoryFixture.create();
  final existing = NativeAsymmetricKeyTestFixture.generate(
    algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
  );
  final generated = NativeAsymmetricKeyTestFixture.generate(
    algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
  );
  try {
    await fixture.repository.importPublicKey(
      displayName: 'Recipient',
      publicKeyPem: existing.publicKeyText,
    );
  } finally {
    existing.dispose();
  }
  return (fixture: fixture, generated: generated);
}

void _registerExistingFingerprintSelectionTest() {
  testWidgets(
    'an already-managed public-key fingerprint is selected without duplication',
    (tester) async {
      final setup = (await tester.runAsync(() async {
        final fixture = await _RepositoryFixture.create();
        final generated = NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        );
        try {
          await fixture.repository.importPublicKey(
            displayName: 'Existing recipient',
            publicKeyPem: generated.publicKeyText,
          );
          return (fixture: fixture, publicKeyText: generated.publicKeyText);
        } finally {
          generated.dispose();
        }
      }))!;
      await pumpAsymmetricAccessTestPage(
        tester,
        buildAsymmetricCryptoToolPageForTesting(
          keyRepository: setup.fixture.repository,
        ),
      );
      await _waitForWidget(
        tester,
        find.byKey(const ValueKey<String>('asymmetric_managed_key_summary')),
      );
      await _enterVisible(
        tester,
        'crypto_asymmetric_key_name_field',
        'Different name',
      );
      await _enterVisible(
        tester,
        'crypto_asymmetric_import_pem_field',
        setup.publicKeyText,
      );
      final importButton = find.byKey(
        const ValueKey<String>('crypto_asymmetric_import_text_button'),
      );
      await tester.ensureVisible(importButton);
      await tester.tap(importButton);
      await _waitForWidget(tester, find.text('Already managed'));

      expect(
        find.byKey(
          const ValueKey<String>('asymmetric_key_name_conflict_dialog'),
        ),
        findsNothing,
      );
      final records = (await tester.runAsync(setup.fixture.repository.list))!;
      expect(records, hasLength(1));
      expect(records.single.displayName, 'Existing recipient');
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.runAsync(setup.fixture.dispose);
    },
  );
}

void _registerCancelledExportLifecycleTest() {
  testWidgets(
    'cancelled export after lifecycle focus return clears busy state',
    (tester) async {
      final fixture = (await tester.runAsync(() async {
        final created = await _RepositoryFixture.create();
        final generated = NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        );
        try {
          await created.repository.importPublicKey(
            displayName: 'Export recipient',
            publicKeyPem: generated.publicKeyText,
          );
        } finally {
          generated.dispose();
        }
        return created;
      }))!;
      Uint8List? submittedBytes;
      var pickerCalls = 0;
      final pickerResult = Completer<String?>();

      await pumpAsymmetricAccessTestPage(
        tester,
        buildAsymmetricCryptoToolPageForTesting(
          keyRepository: fixture.repository,
          platformWritesSaveBytes: true,
          savePicker:
              ({
                required dialogTitle,
                required fileName,
                required extension,
                required bytes,
              }) async {
                pickerCalls += 1;
                submittedBytes = bytes;
                return pickerResult.future;
              },
        ),
      );

      await _waitForWidget(tester, find.byIcon(Icons.download_rounded));
      final exportButton = find.ancestor(
        of: find.byIcon(Icons.download_rounded),
        matching: find.byType(OutlinedButton),
      );
      await tester.ensureVisible(exportButton);
      await tester.tap(exportButton);
      for (var attempt = 0; attempt < 100 && pickerCalls == 0; attempt += 1) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 10)),
        );
        await tester.pump();
      }
      expect(pickerCalls, 1);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      pickerResult.complete(null);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      for (var frame = 0; frame < 40; frame += 1) {
        await tester.pump(const Duration(milliseconds: 50));
        if (pickerCalls == 1 &&
            find
                .byKey(const ValueKey<String>('asymmetric_busy_overlay'))
                .evaluate()
                .isEmpty) {
          break;
        }
      }

      expect(pickerCalls, 1);
      expect(
        find.byKey(const ValueKey<String>('asymmetric_busy_overlay')),
        findsNothing,
      );
      expect(tester.widget<OutlinedButton>(exportButton).onPressed, isNotNull);
      expect(submittedBytes, isNotNull);
      expect(submittedBytes, everyElement(0));
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.runAsync(fixture.dispose);
    },
  );
}

void _registerGeneratedKeyStorageTest() {
  testWidgets('generated key is stored selected and offered for export', (
    tester,
  ) async {
    const privateKeyPassphraseText = 'generated repository passphrase';
    final setup = (await tester.runAsync(() async {
      final fixture = await _RepositoryFixture.create();
      final generated = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        curve: ToolboxCryptoEcCurve.p256,
      );
      return (fixture: fixture, generated: generated);
    }))!;
    final fixture = setup.fixture;
    await pumpAsymmetricAccessTestPage(
      tester,
      buildAsymmetricCryptoToolPageForTesting(
        keyRepository: fixture.repository,
        persistGeneratedWorkerResult: true,
        generateWorker: ({required algorithm}) async {
          expect(algorithm, ToolboxCryptoAsymmetricAlgorithm.ec);
          return setup.generated.key;
        },
        credentialPrompt: ({required bool confirmation}) async =>
            createNativeTestCredential(privateKeyPassphraseText),
      ),
    );
    final algorithmField = find.byType(
      CryptoToolSegmentedField<ToolboxCryptoAsymmetricAlgorithm>,
    );
    final algorithmOptions = find.descendant(
      of: algorithmField,
      matching: find.byType(ChoiceChip),
    );
    await tester.ensureVisible(algorithmField);
    await tester.tap(algorithmOptions.at(1));
    await tester.pump();
    await _enterVisible(
      tester,
      'crypto_asymmetric_key_name_field',
      'Generated recipient',
    );
    expect(
      find.byKey(
        const ValueKey<String>('crypto_asymmetric_private_passphrase_field'),
      ),
      findsNothing,
    );
    final generate = find.byKey(
      const ValueKey<String>('crypto_asymmetric_generate_button'),
    );
    await tester.ensureVisible(generate);
    await tester.tap(generate);
    await tester.pump();
    final selectedKey = find.byKey(
      const ValueKey<String>('asymmetric_managed_key_summary'),
    );
    await _waitForWidget(tester, selectedKey);
    final records = (await tester.runAsync(fixture.repository.list))!;
    expect(records, hasLength(1));
    expect(records.single.displayName, 'Generated recipient');
    expect(records.single.hasPrivateKey, isTrue);
    expect(selectedKey, findsOneWidget);
    expect(
      find.descendant(
        of: selectedKey,
        matching: find.text('Generated recipient'),
      ),
      findsOneWidget,
    );
    final exportPrompt = find.text('Generated actions title');
    await _waitForWidget(tester, exportPrompt);
    expect(exportPrompt, findsOneWidget);

    final doneButton = find.ancestor(
      of: find.text('Generated actions done'),
      matching: find.byType(TextButton),
    );
    tester.widget<TextButton>(doneButton).onPressed!.call();
    await tester.pumpAndSettle();
    await tester.pumpWidget(const SizedBox.shrink());
    setup.generated.dispose();
    await tester.runAsync(fixture.dispose);
  }, timeout: const Timeout(Duration(minutes: 2)));
}

void _setViewFocus(WidgetTester tester, {required bool focused}) {
  tester.binding.handleViewFocusChanged(
    ui.ViewFocusEvent(
      viewId: tester.view.viewId,
      state: focused ? ui.ViewFocusState.focused : ui.ViewFocusState.unfocused,
      direction: ui.ViewFocusDirection.undefined,
    ),
  );
}

Future<void> _selectEcAlgorithm(WidgetTester tester) async {
  final algorithmField = find.byType(
    CryptoToolSegmentedField<ToolboxCryptoAsymmetricAlgorithm>,
  );
  final algorithmOptions = find.descendant(
    of: algorithmField,
    matching: find.byType(ChoiceChip),
  );
  await tester.ensureVisible(algorithmField);
  await tester.tap(algorithmOptions.at(1));
  await tester.pump();
}

Future<void> _enterVisible(
  WidgetTester tester,
  String key,
  String value,
) async {
  final finder = find.byKey(ValueKey<String>(key));
  await tester.ensureVisible(finder);
  await tester.enterText(finder, value);
  await tester.pump();
}

Future<void> _waitForWidget(WidgetTester tester, Finder finder) async {
  for (var attempt = 0; attempt < 500; attempt += 1) {
    if (finder.evaluate().isNotEmpty) {
      return;
    }
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 10)),
    );
    await tester.pump();
  }
  fail('Timed out waiting for ${finder.describeMatch(Plurality.many)}.');
}

final class _RepositoryFixture {
  _RepositoryFixture(this.directory, this.repository);

  final Directory directory;
  final ToolboxAsymmetricKeyRepository repository;

  static Future<_RepositoryFixture> create() async {
    final directory = await Directory.systemTemp.createTemp(
      'cipher-vault-managed-key-widget-',
    );
    return _RepositoryFixture(
      directory,
      ToolboxAsymmetricKeyRepository(directoryProvider: () async => directory),
    );
  }

  Future<void> dispose() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  }
}
