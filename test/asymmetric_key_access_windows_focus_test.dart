import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_access_authentication.dart';
import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_access_focus_recovery.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:local_auth/local_auth.dart';

void main() {
  setUp(ControlledExternalOperationRegistry.resetForTesting);
  tearDown(ControlledExternalOperationRegistry.resetForTesting);

  group('managed-key Windows authentication focus', () {
    _registerLatePromptLossTest();
    _registerForegroundRejectionTest();
    _registerLeaseExpiryTest();
  });
}

void _registerLatePromptLossTest() {
  test('late prompt loss events remain in the returned focus lease', () async {
    final completion = Completer<bool>();
    final authenticator = _FakeAuthenticator(completion.future);
    final focusRecovery = _FakeFocusRecovery(true);
    var boundaries = 0;
    final guard = ToolboxAsymmetricKeyAuthenticationGuard(
      authenticator,
      () => boundaries += 1,
      focusRecovery: focusRecovery,
    );

    final authentication = _authenticate(guard, epoch: 18);
    await Future<void>.delayed(Duration.zero);
    guard.handleLifecycleState(AppLifecycleState.inactive);
    guard.handleViewFocus(false);
    completion.complete(true);
    expect(
      await authentication,
      ToolboxAsymmetricKeyAuthenticationOutcome.authenticated,
    );
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);

    guard.handleLifecycleState(AppLifecycleState.inactive);
    guard.handleViewFocus(false);
    for (var turn = 0; turn < 10 && focusRecovery.calls < 2; turn += 1) {
      await Future<void>.delayed(Duration.zero);
    }
    guard.handleLifecycleState(AppLifecycleState.resumed);
    guard.handleViewFocus(true);

    expect(focusRecovery.calls, 2);
    expect(boundaries, 0);
    expect(authenticator.authenticationCalls, 1);
    guard.dispose();
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
  });
}

void _registerForegroundRejectionTest() {
  test('returned focus lease fails closed outside the foreground', () async {
    final completion = Completer<bool>();
    final authenticator = _FakeAuthenticator(completion.future);
    final focusRecovery = _FakeFocusRecovery(false);
    var boundaries = 0;
    final guard = ToolboxAsymmetricKeyAuthenticationGuard(
      authenticator,
      () => boundaries += 1,
      focusRecovery: focusRecovery,
    );

    final authentication = _authenticate(guard, epoch: 19);
    await Future<void>.delayed(Duration.zero);
    guard.handleViewFocus(false);
    guard.handleViewFocus(true);
    completion.complete(true);
    expect(
      await authentication,
      ToolboxAsymmetricKeyAuthenticationOutcome.authenticated,
    );
    expect(guard.preservesReturnedPromptFocus, isTrue);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);

    guard.handleLifecycleState(AppLifecycleState.inactive);
    guard.handleViewFocus(false);
    for (var turn = 0; turn < 10 && boundaries == 0; turn += 1) {
      await Future<void>.delayed(Duration.zero);
    }

    expect(focusRecovery.calls, 1);
    expect(boundaries, 1);
    expect(guard.preservesReturnedPromptFocus, isFalse);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
    guard.dispose();
  });
}

void _registerLeaseExpiryTest() {
  test('returned focus lease releases its operation after expiry', () async {
    final completion = Completer<bool>();
    final guard = ToolboxAsymmetricKeyAuthenticationGuard(
      _FakeAuthenticator(completion.future),
      () {},
      focusRecovery: _FakeFocusRecovery(true),
      returnedFocusLeaseDuration: const Duration(milliseconds: 50),
    );

    final authentication = _authenticate(guard, epoch: 20);
    await Future<void>.delayed(Duration.zero);
    guard.handleViewFocus(false);
    guard.handleViewFocus(true);
    completion.complete(true);
    expect(
      await authentication,
      ToolboxAsymmetricKeyAuthenticationOutcome.authenticated,
    );
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);

    await Future<void>.delayed(const Duration(milliseconds: 100));

    expect(guard.preservesReturnedPromptFocus, isFalse);
    expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
    guard.dispose();
  });
}

Future<ToolboxAsymmetricKeyAuthenticationOutcome> _authenticate(
  ToolboxAsymmetricKeyAuthenticationGuard guard, {
  required int epoch,
}) {
  return guard.authenticate(
    localizedReason: 'Verify',
    accessEpoch: epoch,
    isAccessEpochValid: (candidate) => candidate == epoch,
  );
}

final class _FakeFocusRecovery
    implements ToolboxAsymmetricKeyAccessFocusRecovery {
  _FakeFocusRecovery(this.result);

  final bool result;
  int calls = 0;

  @override
  Future<bool> restoreAndConfirmForeground() async {
    calls += 1;
    return result;
  }
}

final class _FakeAuthenticator implements ToolboxAsymmetricKeyAuthenticator {
  _FakeAuthenticator(this.result);

  final Future<bool> result;
  int authenticationCalls = 0;

  @override
  Future<bool> authenticate({
    required String localizedReason,
    required bool biometricOnly,
    required bool sensitiveTransaction,
    required bool persistAcrossBackgrounding,
  }) async {
    authenticationCalls += 1;
    return result;
  }

  @override
  Future<List<BiometricType>> getAvailableBiometrics() async =>
      const <BiometricType>[BiometricType.strong];

  @override
  Future<bool> isDeviceSupported() async => true;

  @override
  Future<bool> stopAuthentication() async => true;
}
