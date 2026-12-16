@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_crypto.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_tool_widgets.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

import 'support/native_credential_test_support.dart';

void main() {
  setUp(_installTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  _registerVeraCryptUnlockWorkerTest();
  _registerVeraCryptUnlockCancellationTest();
  _registerVeraCryptQuickLockTest();
}

void _registerVeraCryptQuickLockTest() {
  testWidgets('quick lock stays fixed and closes the unlocked session', (
    tester,
  ) async {
    final container = _temporaryContainer('quick-lock.hc');
    final session = _TrackingUnlockedSession();
    await _pumpPage(
      tester,
      container: container,
      credentialText: 'quick lock passphrase',
      openSessionWorker:
          ({
            required file,
            required credential,
            required pim,
            required keyFile,
            required unlockOptions,
            required cancellationToken,
          }) async => ToolboxVeraCryptSessionOpenResult(
            status: ToolboxVeraCryptSessionStatus.success,
            headerUnlockResult: const ToolboxVeraCryptHeaderUnlockResult(
              status: ToolboxVeraCryptHeaderUnlockStatus.success,
              headerWindowKind: ToolboxVeraCryptHeaderWindowKind.primary,
              attemptedKdfs: <ToolboxVeraCryptKdf>[
                ToolboxVeraCryptKdf.pbkdf2Sha512,
              ],
              notes: <String>[],
            ),
            session: session,
          ),
    );
    await _selectContainer(tester);
    _invokeButton(tester, 'crypto_veracrypt_unlock_header_button')();
    final quickLock = find.byKey(
      const ValueKey<String>('veracrypt_quick_lock_button'),
    );
    await _pumpUntil(tester, () => quickLock.evaluate().isNotEmpty);

    final initialPosition = tester.getTopLeft(quickLock);
    await tester.drag(find.byType(ListView), const Offset(0, -240));
    await tester.pump();
    expect(tester.getTopLeft(quickLock), initialPosition);

    tester.widget<FloatingActionButton>(quickLock).onPressed!();
    await _pumpUntil(tester, () => quickLock.evaluate().isEmpty);

    expect(session.closeCalls, 1);
    expect(session.isClosed, isTrue);
    expect(tester.takeException(), isNull);
  });
}

void _registerVeraCryptUnlockWorkerTest() {
  testWidgets('unlock passes only a native credential handle to its worker', (
    tester,
  ) async {
    final container = _temporaryContainer('unlock-worker.hc');
    final result = Completer<ToolboxVeraCryptSessionOpenResult>();
    CryptoNativeCredentialHandle? capturedCredential;
    String? capturedPath;
    ToolboxVeraCryptUnlockOptions? capturedOptions;

    await _pumpPage(
      tester,
      container: container,
      credentialText: 'wrong passphrase',
      openSessionWorker:
          ({
            required file,
            required credential,
            required pim,
            required keyFile,
            required unlockOptions,
            required cancellationToken,
          }) {
            capturedPath = file.path;
            capturedCredential = credential;
            capturedOptions = unlockOptions;
            return result.future;
          },
    );
    await _selectContainer(tester);

    _invokeButton(tester, 'crypto_veracrypt_unlock_header_button')();
    await _pumpUntil(tester, () => capturedCredential != null);
    expect(
      capturedCredential!.protection,
      anyOf(
        CryptoNativeMemoryProtection.locked,
        CryptoNativeMemoryProtection.unlockedWithSessionConsent,
      ),
    );
    expect(
      find.byKey(const ValueKey<String>('crypto_veracrypt_passphrase_field')),
      findsNothing,
    );
    expect(
      find.byKey(const ValueKey<String>('veracrypt_busy_overlay')),
      findsOneWidget,
    );

    result.complete(_failedOpenResult());
    await _pumpUntil(
      tester,
      () => find
          .byKey(const ValueKey<String>('veracrypt_busy_overlay'))
          .evaluate()
          .isEmpty,
    );

    expect(path.equals(capturedPath!, container.path), isTrue);
    expect(
      capturedOptions!.candidateKdfs,
      ToolboxVeraCryptUnlockOptions.compatible.candidateKdfs,
    );
    expect(
      () => capturedCredential!.handleForNativePlatformUse,
      throwsStateError,
    );
    expect(tester.takeException(), isNull);
  });
}

void _registerVeraCryptUnlockCancellationTest() {
  testWidgets('unlock cancellation releases UI and disposes the credential', (
    tester,
  ) async {
    final container = _temporaryContainer('unlock-cancel.hc');
    final result = Completer<ToolboxVeraCryptSessionOpenResult>();
    ToolboxVeraCryptCancellationToken? capturedCancellation;
    CryptoNativeCredentialHandle? capturedCredential;

    await _pumpPage(
      tester,
      container: container,
      credentialText: 'cancel this unlock',
      openSessionWorker:
          ({
            required file,
            required credential,
            required pim,
            required keyFile,
            required unlockOptions,
            required cancellationToken,
          }) {
            capturedCredential = credential;
            capturedCancellation = cancellationToken;
            return result.future;
          },
    );
    await _selectContainer(tester);
    _invokeButton(tester, 'crypto_veracrypt_unlock_header_button')();
    await _pumpUntil(tester, () => capturedCancellation != null);

    final overlayFinder = find.byKey(
      const ValueKey<String>('veracrypt_busy_overlay'),
    );
    final overlay = tester.widget<CryptoBusyBodyOverlay>(overlayFinder);
    overlay.onCancel!();
    await tester.pump();

    expect(capturedCancellation!.isCancelled, isTrue);
    expect(overlayFinder, findsNothing);
    expect(find.text('UNLOCK_CANCELLED'), findsOneWidget);
    // A running worker still owns the credential until it acknowledges
    // cancellation. Destroying the handle here could race a native call.
    expect(
      () => capturedCredential!.handleForNativePlatformUse,
      returnsNormally,
    );

    result.complete(_failedOpenResult());
    await _pumpUntil(tester, () {
      try {
        capturedCredential!.handleForNativePlatformUse;
        return false;
      } on StateError {
        return true;
      }
    });
    expect(
      () => capturedCredential!.handleForNativePlatformUse,
      throwsStateError,
    );
    expect(tester.takeException(), isNull);
  });
}

Future<void> _pumpPage(
  WidgetTester tester, {
  required File container,
  required String credentialText,
  required VeraCryptOpenSessionWorkerForTesting openSessionWorker,
}) async {
  tester.view.physicalSize = const Size(390, 844);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    MaterialApp(
      home: buildVeraCryptToolPageForTesting(
        openPicker: ({required purpose, required allowMultiple}) async =>
            <PlatformFile>[
              PlatformFile(
                name: container.uri.pathSegments.last,
                path: container.path,
                size: container.lengthSync(),
              ),
            ],
        openSessionWorker: openSessionWorker,
        credentialPrompt:
            ({
              required confirmation,
              required allowEmpty,
              required minimumUnicodeScalars,
            }) async => NativeCryptoCredentialResult.accepted(
              createNativeTestCredential(credentialText),
            ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _selectContainer(WidgetTester tester) async {
  _invokeButton(tester, 'crypto_veracrypt_pick_button')();
  await _pumpUntil(tester, () => find.text('CONTAINER').evaluate().isNotEmpty);
}

ToolboxVeraCryptSessionOpenResult _failedOpenResult() {
  return const ToolboxVeraCryptSessionOpenResult(
    status: ToolboxVeraCryptSessionStatus.unlockFailed,
    headerUnlockResult: ToolboxVeraCryptHeaderUnlockResult(
      status: ToolboxVeraCryptHeaderUnlockStatus.failed,
      headerWindowKind: ToolboxVeraCryptHeaderWindowKind.primary,
      attemptedKdfs: <ToolboxVeraCryptKdf>[ToolboxVeraCryptKdf.pbkdf2Sha512],
      notes: <String>[],
    ),
  );
}

File _temporaryContainer(String name) {
  final directory = Directory.systemTemp.createTempSync(
    'cvt_veracrypt_unlock_ui_',
  );
  addTearDown(() {
    if (directory.existsSync()) {
      directory.deleteSync(recursive: true);
    }
  });
  return File('${directory.path}/$name')..writeAsBytesSync(
    Uint8List(ToolboxVeraCryptService.minContainerBytes),
    flush: true,
  );
}

final class _TrackingUnlockedSession extends Fake
    implements ToolboxVeraCryptUnlockedSession {
  var closeCalls = 0;
  var _closed = false;

  @override
  bool get isClosed => _closed;

  @override
  Future<void> close() async {
    closeCalls += 1;
    _closed = true;
  }
}

VoidCallback _invokeButton(WidgetTester tester, String key) {
  final button = tester.widget<ButtonStyleButton>(
    find.byKey(ValueKey<String>(key)),
  );
  expect(button.onPressed, isNotNull);
  return button.onPressed!;
}

Future<void> _pumpUntil(WidgetTester tester, bool Function() condition) async {
  for (var frame = 0; frame < 240; frame += 1) {
    await tester.pump(const Duration(milliseconds: 5));
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 1)),
    );
    if (condition()) {
      return;
    }
  }
  expect(condition(), isTrue);
}

void _installTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'toolbox.crypto.veracrypt.title': 'VeraCrypt',
      'toolbox.crypto.veracrypt.tab.manage': 'Manage',
      'toolbox.crypto.veracrypt.tab.create': 'Create',
      'toolbox.crypto.veracrypt.selected_container': 'CONTAINER',
      'toolbox.crypto.veracrypt.advanced_unlock': 'Advanced',
      'toolbox.crypto.veracrypt.unlock_working': 'UNLOCK_WORKING',
      'toolbox.crypto.veracrypt.unlock_cancelled': 'UNLOCK_CANCELLED',
      'toolbox.crypto.veracrypt.header_unlock_error': 'UNLOCK_ERROR:{error}',
      'toolbox.crypto.veracrypt.header_unlock_status_failed': 'FAILED',
      'toolbox.crypto.veracrypt.cipher.aes': 'AES',
      'toolbox.crypto.veracrypt.quick_lock.button': 'QUICK_LOCK',
      'toolbox.crypto.veracrypt.quick_lock.working': 'LOCKING',
      'toolbox.crypto.veracrypt.quick_lock.checking': 'CHECKING',
      'toolbox.crypto.veracrypt.quick_lock.completed': 'LOCKED',
    },
  });
}
