import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_access_authentication.dart';
import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_access_focus_recovery.dart';
import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_access_policy_store.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:local_auth/local_auth.dart';

Future<void> pumpAsymmetricAccessTestPage(
  WidgetTester tester,
  Widget page,
) async {
  tester.view.physicalSize = const Size(1200, 1800);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(MaterialApp(locale: const Locale('en'), home: page));
  await tester.pumpAndSettle();
}

void pressAsymmetricAccessDialogPrimaryAction(WidgetTester tester) {
  final button = find.descendant(
    of: find.byType(AlertDialog),
    matching: find.byType(FilledButton),
  );
  tester.widget<FilledButton>(button).onPressed!.call();
}

final class MemoryAsymmetricAccessPolicy
    implements ToolboxAsymmetricKeyAccessPolicyStore {
  MemoryAsymmetricAccessPolicy({
    required this.onboardingComplete,
    this.markCompletion,
  });

  bool onboardingComplete;
  final Completer<void>? markCompletion;
  int markCalls = 0;

  @override
  Future<bool> isOnboardingComplete() async => onboardingComplete;

  @override
  Future<void> markOnboardingComplete() async {
    markCalls += 1;
    await markCompletion?.future;
    // Mirror the file store: readers observe completion only after commit.
    onboardingComplete = true;
  }
}

final class FakeAsymmetricAccessFocusRecovery
    implements ToolboxAsymmetricKeyAccessFocusRecovery {
  FakeAsymmetricAccessFocusRecovery(this.result);

  final bool result;
  int calls = 0;

  @override
  Future<bool> restoreAndConfirmForeground() async {
    calls += 1;
    return result;
  }
}

final class FakeAsymmetricKeyAuthenticator
    implements ToolboxAsymmetricKeyAuthenticator {
  FakeAsymmetricKeyAuthenticator({
    this.deviceSupported = true,
    this.biometrics = const <BiometricType>[BiometricType.strong],
    this.authentication,
  });

  final bool deviceSupported;
  final List<BiometricType> biometrics;
  final Future<bool> Function()? authentication;
  int authenticationCalls = 0;
  int deviceSupportCalls = 0;
  int stopCalls = 0;
  bool? lastBiometricOnly;
  bool? lastSensitiveTransaction;
  bool? lastPersistAcrossBackgrounding;

  @override
  Future<bool> authenticate({
    required String localizedReason,
    required bool biometricOnly,
    required bool sensitiveTransaction,
    required bool persistAcrossBackgrounding,
  }) async {
    authenticationCalls += 1;
    lastBiometricOnly = biometricOnly;
    lastSensitiveTransaction = sensitiveTransaction;
    lastPersistAcrossBackgrounding = persistAcrossBackgrounding;
    return authentication == null ? true : authentication!();
  }

  @override
  Future<List<BiometricType>> getAvailableBiometrics() async => biometrics;

  @override
  Future<bool> isDeviceSupported() async {
    deviceSupportCalls += 1;
    return deviceSupported;
  }

  @override
  Future<bool> stopAuthentication() async {
    stopCalls += 1;
    return true;
  }
}
