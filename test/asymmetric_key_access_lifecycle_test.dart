@Tags(<String>['slow'])
library;

import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_asymmetric.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/asymmetric_key_access_test_support.dart';
import 'support/secure_input_runtime_test_support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(ControlledExternalOperationRegistry.resetForTesting);
  tearDown(() {
    ControlledExternalOperationRegistry.resetForTesting();
    resetSecureInputRuntimeForTesting();
  });

  _registerHighRiskSetupTest();
  _registerCommittedSetupResumeTest();
}

void _registerHighRiskSetupTest() {
  group('managed-key access page', () {
    testWidgets('first setup respects the high-risk lifecycle policy', (
      tester,
    ) async {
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
      expect(authenticator.lastPersistAcrossBackgrounding, isFalse);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pump();
      completion.complete(true);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();

      // Setup must not treat a background-invalidated result as successful.
      expect(policy.markCalls, 0);
      expect(authenticator.authenticationCalls, 1);
      expect(
        find.byKey(const ValueKey<String>('asymmetric_access_unlock_button')),
        findsOneWidget,
      );
      expect(find.byType(AlertDialog), findsNothing);
    });
  });
}

void _registerCommittedSetupResumeTest() {
  group('managed-key access page', () {
    testWidgets(
      'continues through a lifecycle boundary after first setup is committed',
      (tester) async {
        final markCompletion = Completer<void>();
        final policy = MemoryAsymmetricAccessPolicy(
          onboardingComplete: false,
          markCompletion: markCompletion,
        );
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

        pressAsymmetricAccessDialogPrimaryAction(tester);
        for (var frame = 0; frame < 100 && policy.markCalls == 0; frame += 1) {
          await tester.pump(const Duration(milliseconds: 20));
        }
        expect(policy.markCalls, 1);
        expect(authenticator.authenticationCalls, 1);

        // This boundary lands after authentication but before the persisted
        // onboarding marker has been committed to the page's unlocked state.
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        await tester.pump();
        markCompletion.complete();
        await tester.pump();
        tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        );
        await tester.pumpAndSettle();

        // The durable marker has been written, so resume must use the normal
        // authentication path instead of reopening the setup dialog.
        expect(authenticator.authenticationCalls, 2);
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsNothing);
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
