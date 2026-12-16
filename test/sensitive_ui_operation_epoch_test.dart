import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:cipher_vault_toolbox/src/ui/shared/sensitive_ui_operation_epoch.dart';

void main() {
  group('SensitiveUiOperationEpoch', () {
    _registerLeaseBoundaryTests();
    _registerWaitAndLifecycleTests();
  });
}

void _registerLeaseBoundaryTests() {
  test('accepts only the current active lease', () {
    final epoch = SensitiveUiOperationEpoch();
    final first = epoch.begin();
    expect(epoch.accepts(first), isTrue);

    final second = epoch.begin();
    expect(epoch.accepts(first), isFalse);
    expect(epoch.accepts(second), isTrue);

    epoch.invalidate();
    expect(epoch.accepts(second), isFalse);
    epoch.dispose();
  });

  test('foreground transitions invalidate both exit and return leases', () {
    final epoch = SensitiveUiOperationEpoch();
    final foreground = epoch.begin();

    epoch.setLifecycleActive(false);
    expect(epoch.isActive, isFalse);
    expect(epoch.accepts(foreground), isFalse);

    final background = epoch.capture();
    epoch.setLifecycleActive(true);
    expect(epoch.isActive, isTrue);
    expect(epoch.accepts(background), isFalse);
    epoch.dispose();
  });

  test('focus transitions invalidate pending work', () {
    final epoch = SensitiveUiOperationEpoch();
    final focused = epoch.begin();

    epoch.setViewFocused(false);
    expect(epoch.isActive, isFalse);
    expect(epoch.accepts(focused), isFalse);

    final unfocused = epoch.capture();
    epoch.setViewFocused(true);
    expect(epoch.isActive, isTrue);
    expect(epoch.accepts(unfocused), isFalse);
    epoch.dispose();
  });

  test('owned native prompt suspends and restores the same lease', () {
    final epoch = SensitiveUiOperationEpoch();
    final promptOperation = epoch.begin();

    epoch.setLifecycleActive(false, preserveGeneration: true);
    epoch.setViewFocused(false, preserveGeneration: true);
    expect(epoch.isActive, isFalse);
    expect(epoch.accepts(promptOperation), isFalse);

    epoch.setLifecycleActive(true, preserveGeneration: true);
    expect(epoch.accepts(promptOperation), isFalse);
    epoch.setViewFocused(true, preserveGeneration: true);
    expect(epoch.accepts(promptOperation), isTrue);
    epoch.dispose();
  });

  test('hard boundary invalidates a suspended native prompt lease', () {
    final epoch = SensitiveUiOperationEpoch();
    final promptOperation = epoch.begin();

    epoch.setViewFocused(false, preserveGeneration: true);
    epoch.setLifecycleActive(false);
    epoch.setViewFocused(true);
    epoch.setLifecycleActive(true);

    expect(epoch.isActive, isTrue);
    expect(epoch.accepts(promptOperation), isFalse);
    epoch.dispose();
  });
}

void _registerWaitAndLifecycleTests() {
  test('waitUntilActive completes only after all boundaries recover', () async {
    final epoch = SensitiveUiOperationEpoch()..setLifecycleActive(false);
    final wait = epoch.waitUntilActive(timeout: const Duration(seconds: 1));

    epoch.setViewFocused(false);
    epoch.setLifecycleActive(true);
    await Future<void>.delayed(Duration.zero);
    expect(epoch.isActive, isFalse);

    epoch.setViewFocused(true);
    expect(await wait, isTrue);
    epoch.dispose();
  });

  test('timeout and disposal fail closed', () async {
    final epoch = SensitiveUiOperationEpoch()..setViewFocused(false);
    expect(await epoch.waitUntilActive(timeout: Duration.zero), isFalse);

    epoch.dispose();
    expect(epoch.isActive, isFalse);
    expect(await epoch.waitUntilActive(), isFalse);
    expect(epoch.accepts(epoch.capture()), isFalse);
  });

  test('lifecycle helper clears every non-resumed state', () {
    expect(
      shouldClearSensitiveUiForLifecycle(AppLifecycleState.resumed),
      isFalse,
    );
    for (final state in AppLifecycleState.values) {
      if (state != AppLifecycleState.resumed) {
        expect(shouldClearSensitiveUiForLifecycle(state), isTrue);
      }
    }
  });
}
