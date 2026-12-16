import 'dart:async';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_open_picker.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/secure_private_key_picker.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerUnownedFileTest();
  _registerPickerLifecycleTests();
}

void _registerUnownedFileTest() {
  test(
    'rejecting a non-owned key selection leaves the original intact',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'private-key-ownership-',
      );
      addTearDown(() => directory.delete(recursive: true));
      final source = File('${directory.path}/original.pem');
      await source.writeAsBytes([1, 2, 3]);
      final coordinator = ToolboxPickerInteractionCoordinator();
      addTearDown(coordinator.dispose);
      await expectLater(
        pickSecurePrivateKeyPathPurposeBound(
          interactionCoordinator: coordinator,
          purpose: 'import',
          pickerForTesting: () async => CryptoPickedPathFile(
            name: 'original.pem',
            path: source.path,
            length: 3,
            extension: 'pem',
            ownedByApp: false,
          ),
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
      expect(await source.readAsBytes(), [1, 2, 3]);
      expect(coordinator.active, isNull);
    },
  );
}

void _registerPickerLifecycleTests() {
  test('synchronous picker failure releases the page interaction', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    await expectLater(
      pickSecurePrivateKeyPathPurposeBound(
        interactionCoordinator: coordinator,
        purpose: 'private-key-import',
        pickerTimeout: const Duration(milliseconds: 20),
        pickerForTesting: () => throw StateError('picker failure'),
      ),
      throwsStateError,
    );
    expect(coordinator.active, isNull);
    expect(coordinator.operationDomain.hasActiveOperation, isFalse);
    coordinator.dispose();
  });
  test(
    'private key cancellation waits for focus without replacing selection',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      final result = Completer<CryptoPickedPathFile?>();
      final pending = pickSecurePrivateKeyPathPurposeBound(
        interactionCoordinator: coordinator,
        purpose: 'private-key-import',
        pickerTimeout: const Duration(milliseconds: 50),
        pickerForTesting: () => result.future,
      );
      coordinator.updateViewFocused(false);
      result.complete(null);
      await Future<void>.delayed(Duration.zero);
      expect(coordinator.active, isNotNull);
      coordinator.updateViewFocused(true);
      expect(await pending, isNull);
      expect(coordinator.active, isNull);
      coordinator.dispose();
    },
  );

  test(
    'picker timeout disposes an app-owned private-key result that arrives late',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'secure-private-key-picker-test-',
      );
      final file = File('${directory.path}${Platform.pathSeparator}late.pem');
      await file.writeAsBytes(<int>[1, 2, 3], flush: true);
      final picker = Completer<CryptoPickedPathFile?>();
      final coordinator = ToolboxPickerInteractionCoordinator();

      try {
        await expectLater(
          pickSecurePrivateKeyPathPurposeBound(
            interactionCoordinator: coordinator,
            purpose: 'private-key-import',
            pickerTimeout: const Duration(milliseconds: 1),
            pickerForTesting: () => picker.future,
          ),
          throwsA(isA<ToolboxCryptoException>()),
        );
        expect(
          coordinator.active,
          isNull,
          reason: 'a timed-out picker must revoke its interaction capability',
        );

        picker.complete(
          CryptoPickedPathFile(
            name: 'late.pem',
            path: file.path,
            length: 3,
            extension: 'pem',
            ownedByApp: true,
          ),
        );
        await _waitUntilMissing(file);
      } finally {
        if (!picker.isCompleted) picker.complete(null);
        await directory.delete(recursive: true);
      }
    },
  );
}

Future<void> _waitUntilMissing(File file) async {
  for (var attempt = 0; attempt < 100 && await file.exists(); attempt += 1) {
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
  expect(await file.exists(), isFalse);
}
