import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_credential_input_field.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_operation_credentials.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_private_key_credential_coordinator.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerControllerTests();
  _registerOperationCredentialTests();
  _registerWidgetTests();
}

void _registerControllerTests() {
  test(
    'controller owns, duplicates, replaces, and clears opaque handles',
    () async {
      final controller = NativeCredentialInputController();
      final first = _FakeCredentialHandle(1);
      final second = _FakeCredentialHandle(2);
      expect(controller.selectionGeneration, 0);

      expect(
        await controller.capture(
          () async => NativeCryptoCredentialResult.accepted(first),
        ),
        isTrue,
      );
      expect(controller.selectionGeneration, 1);
      final lease = controller.duplicateSelection();
      expect(lease.credential, isNot(same(first)));
      expect(first.duplicateCount, 1);
      lease.dispose();

      await controller.capture(
        () async => NativeCryptoCredentialResult.accepted(second),
      );
      expect(controller.selectionGeneration, 2);
      expect(first.disposeCount, 1);
      controller.clear();
      expect(controller.selectionGeneration, 3);
      expect(second.disposeCount, 1);
      expect(controller.configured, isFalse);
      controller.dispose();
    },
  );

  test('accepted empty native selection remains configured', () async {
    final controller = NativeCredentialInputController();
    expect(
      await controller.capture(
        () async => const NativeCryptoCredentialResult.accepted(null),
      ),
      isTrue,
    );
    expect(controller.configured, isTrue);
    expect(controller.duplicateSelection().credential, isNull);
    controller.dispose();
  });

  test('late prompt result is disposed after a boundary clear', () async {
    final controller = NativeCredentialInputController();
    final completer = Completer<NativeCryptoCredentialResult>();
    final lateHandle = _FakeCredentialHandle(3);
    final capture = controller.capture(() => completer.future);

    controller.clear();
    completer.complete(NativeCryptoCredentialResult.accepted(lateHandle));

    expect(await capture, isFalse);
    expect(lateHandle.disposeCount, 1);
    expect(controller.configured, isFalse);
    controller.dispose();
  });
}

void _registerOperationCredentialTests() {
  testWidgets('operation credentials duplicate and release native handles', (
    tester,
  ) async {
    final privateInput = NativeCredentialInputController();
    final symmetricInput = NativeCredentialInputController();
    final privateOriginal = _FakeCredentialHandle(10);
    final symmetricOriginal = _FakeCredentialHandle(20);
    await privateInput.capture(
      () async => NativeCryptoCredentialResult.accepted(privateOriginal),
    );
    await symmetricInput.capture(
      () async => NativeCryptoCredentialResult.accepted(symmetricOriginal),
    );
    final context = await _pumpOperationContext(tester);

    final credentials = await NativeOperationCredentialAcquirer.acquire(
      context: context,
      isMounted: () => context.mounted,
      privateKeyRequired: true,
      symmetricRequired: true,
      privateKeyInput: privateInput,
      privateKeyCoordinator: _privateKeyCoordinator(),
      symmetricInput: symmetricInput,
      symmetricCoordinator: _symmetricCoordinator(),
      argon2MemoryKib: 1024,
      symmetricConfirmation: false,
      allowEmptySymmetric: false,
      minimumSymmetricUnicodeScalars: 1,
    );

    expect(credentials, isNotNull);
    expect(privateOriginal.duplicates, hasLength(1));
    expect(symmetricOriginal.duplicates, hasLength(1));
    credentials!.dispose();
    expect(privateOriginal.duplicates.single.disposeCount, 1);
    expect(symmetricOriginal.duplicates.single.disposeCount, 1);
    privateInput.dispose();
    symmetricInput.dispose();
  });

  testWidgets('symmetric cancellation releases an acquired private handle', (
    tester,
  ) async {
    final privateInput = NativeCredentialInputController();
    final symmetricInput = NativeCredentialInputController();
    final privateOriginal = _FakeCredentialHandle(30);
    await privateInput.capture(
      () async => NativeCryptoCredentialResult.accepted(privateOriginal),
    );
    final context = await _pumpOperationContext(tester);

    final credentials = await NativeOperationCredentialAcquirer.acquire(
      context: context,
      isMounted: () => context.mounted,
      privateKeyRequired: true,
      symmetricRequired: true,
      privateKeyInput: privateInput,
      privateKeyCoordinator: _privateKeyCoordinator(),
      symmetricInput: symmetricInput,
      symmetricCoordinator: _symmetricCoordinator(cancelled: true),
      argon2MemoryKib: 1024,
      symmetricConfirmation: false,
      allowEmptySymmetric: false,
      minimumSymmetricUnicodeScalars: 1,
    );

    expect(credentials, isNull);
    expect(privateOriginal.duplicates.single.disposeCount, 1);
    privateInput.dispose();
    symmetricInput.dispose();
  });
}

Future<BuildContext> _pumpOperationContext(WidgetTester tester) async {
  late BuildContext operationContext;
  await tester.pumpWidget(
    MaterialApp(
      home: Builder(
        builder: (context) {
          operationContext = context;
          return const SizedBox.shrink();
        },
      ),
    ),
  );
  return operationContext;
}

NativePrivateKeyCredentialCoordinator _privateKeyCoordinator() {
  return NativePrivateKeyCredentialCoordinator(
    promptForTesting: ({required confirmation}) async =>
        _FakeCredentialHandle(100),
  );
}

NativeCryptoCredentialCoordinator _symmetricCoordinator({
  bool cancelled = false,
}) {
  return NativeCryptoCredentialCoordinator(
    promptForTesting:
        ({
          required confirmation,
          required allowEmpty,
          required minimumUnicodeScalars,
        }) async => cancelled
        ? const NativeCryptoCredentialResult.cancelled()
        : NativeCryptoCredentialResult.accepted(_FakeCredentialHandle(200)),
  );
}

void _registerWidgetTests() {
  testWidgets('field is actionable without embedding a Flutter editor', (
    tester,
  ) async {
    final controller = NativeCredentialInputController();
    var captures = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: NativeCredentialInputField(
            controlId: 'native_test_credential',
            controller: controller,
            title: 'Credential',
            helperText: 'Native input only',
            inputLabel: 'Input',
            replaceLabel: 'Replace',
            configuredLabel: 'Configured',
            clearTooltip: 'Clear',
            onCapture: () async {
              captures += 1;
              await controller.capture(
                () async => const NativeCryptoCredentialResult.accepted(null),
              );
            },
          ),
        ),
      ),
    );

    expect(find.byType(TextField), findsNothing);
    expect(find.byType(TextFormField), findsNothing);
    await tester.tap(
      find.byKey(const ValueKey<String>('native_test_credential_input_button')),
    );
    await tester.pump();
    expect(captures, 1);
    expect(find.text('Configured'), findsOneWidget);
    expect(
      find.byKey(const ValueKey<String>('native_test_credential_clear_button')),
      findsOneWidget,
    );
    controller.dispose();
  });
}

final class _FakeCredentialHandle implements CryptoNativeCredentialHandle {
  _FakeCredentialHandle(this.handleForNativePlatformUse);

  @override
  final int handleForNativePlatformUse;
  int disposeCount = 0;
  int duplicateCount = 0;
  final List<_FakeCredentialHandle> duplicates = <_FakeCredentialHandle>[];

  @override
  int get unicodeScalarLength => 16;

  @override
  int get utf16Length => 16;

  @override
  int get utf8Length => 16;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeCredentialHandle duplicate() {
    duplicateCount += 1;
    final duplicate = _FakeCredentialHandle(handleForNativePlatformUse + 1000);
    duplicates.add(duplicate);
    return duplicate;
  }

  @override
  bool equals(CryptoNativeCredentialHandle other) =>
      other.handleForNativePlatformUse == handleForNativePlatformUse;

  @override
  void dispose() {
    disposeCount += 1;
  }
}
