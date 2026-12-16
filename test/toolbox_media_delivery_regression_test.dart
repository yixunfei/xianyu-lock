import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_page_output_persistence.dart';
import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_page_export.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/final_decrypt_delivery.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/public_share_panel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'last permitted decryption delivers before cleanup and refuses overwrite',
    () async {
      expect(reachesDecryptionLimit(0, 99), isFalse);
      expect(reachesDecryptionLimit(1, 0), isTrue);
      expect(reachesDecryptionLimit(2, 0), isFalse);
      expect(reachesDecryptionLimit(2, 1), isTrue);
      final dir = await Directory.systemTemp.createTemp('cvt_last_delivery_');
      addTearDown(() => dir.delete(recursive: true));
      final target = File('${dir.path}/decoded.bin');
      final messages = <String>[];
      for (final value in [42, 99]) {
        final bytes = Uint8List.fromList([value]);
        await deliverFinalDecryption(
          isCurrent: () => true,
          commit: () async {
            await ToolboxCryptoTransactionalFileWriter().writeNew(
              target: target,
              bytes: bytes,
            );
          },
          clear: (key) async {
            messages.add(key);
            bytes.fillRange(0, bytes.length, 0);
          },
        );
        expect(bytes, [0]);
        expect(await target.readAsBytes(), [42]);
      }
      expect(messages, [
        'toolbox.crypto.file.last_delivery_saved',
        'toolbox.crypto.file.last_delivery_failed',
      ]);
    },
  );
  test(
    'revoked or late delivery cannot commit or alter a fresh session',
    () async {
      var active = false;
      var writes = 0;
      Future<void> run() => deliverFinalDecryption(
        isCurrent: () => active,
        commit: () async {
          writes++;
          active = false;
        },
        clear: (_) async => fail('stale clear'),
      );
      await run();
      expect(writes, 0);
      active = true;
      await run();
      expect(writes, 1);
    },
  );

  test(
    'carrier stays saved when optional fingerprint is declined or fails',
    () async {
      for (final entry in {
        ToolboxPickerSaveOutcome.committed: 'both_saved',
        ToolboxPickerSaveOutcome.cancelledBeforeCommit: 'sidecar_cancelled',
        ToolboxPickerSaveOutcome.indeterminate: 'sidecar_unknown',
      }.entries) {
        expect(
          await stegoFingerprintAfterCarrier(() async => entry.key),
          endsWith(entry.value),
        );
      }
      expect(
        await stegoFingerprintAfterCarrier(
          () async => throw const FileSystemException(),
        ),
        endsWith('sidecar_failed'),
      );
    },
  );

  _registerExportErrors();
}

void _registerExportErrors() {
  test('export target errors stay distinct from source corruption', () {
    expect(
      veraCryptExportErrorKey(VeraCryptExportConflict()),
      endsWith('export_conflict'),
    );
    expect(
      veraCryptExportErrorKey(
        const CryptoNativeException(operation: 'write', code: 20),
      ),
      endsWith('export_space'),
    );
    expect(
      veraCryptExportErrorKey(
        const CryptoNativeException(operation: 'write', code: 12),
      ),
      endsWith('export_access'),
    );
    expect(
      veraCryptExportErrorKey(
        const CryptoNativeException(operation: 'publish', code: 17),
      ),
      endsWith('export_indeterminate'),
    );
    expect(
      veraCryptExportErrorKey(
        const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.ioFailure,
        ),
      ),
      endsWith('io_failure'),
    );
  });

  _registerUploadConfirmationTests();
  _registerUploadTests();
}

void _registerUploadConfirmationTests() {
  testWidgets('unknown, cancelled or replaced output never reaches upload', (
    tester,
  ) async {
    AppI18nCatalog.installForTesting(const {
      'en': {
        'toolbox.crypto.public_share.upload_plaintext':
            'Upload decrypted plaintext',
      },
    });
    addTearDown(AppI18nCatalog.resetForTesting);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    final page = buildFileCryptoToolPageForTesting();
    await tester.pumpWidget(MaterialApp(home: page));
    final state = tester.state<FileCryptoPageStateBase<FileCryptoPageConfig>>(
      find.byWidget(page),
    );
    var uploads = 0;
    state.fileCryptoUploadForTesting = (_) async {
      uploads++;
      throw StateError('Unexpected network request');
    };
    state.fileCryptoOutputBytes = Uint8List.fromList([9, 8, 7]);
    state.fileCryptoOutputLength = 3;
    state.fileCryptoOutputName = 'public-test.bin';
    state.fileCryptoOutputSha256 = 'sample';
    await state.fileCryptoUploadOutput();
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    for (final cancel in [true, false]) {
      state.fileCryptoOutputKind = ShareOutputKind.plaintext;
      final future = state.fileCryptoUploadOutput();
      await tester.pumpAndSettle();
      final alert = find.byType(AlertDialog);
      expect(alert, findsOneWidget);
      expect(
        find.descendant(of: alert, matching: find.text('public-test.bin')),
        findsOneWidget,
      );
      final label = AppI18nCatalog.lookup(
        'en',
        ShareOutputKind.plaintext.uploadKey,
      )!;
      expect(
        find.descendant(of: alert, matching: find.text(label)),
        findsNWidgets(2),
      );
      if (!cancel) state.fileCryptoOutputKind = ShareOutputKind.encrypted;
      await tester.tap(
        find.descendant(
          of: alert,
          matching: cancel
              ? find.byType(TextButton)
              : find.byType(FilledButton),
        ),
      );
      await tester.pumpAndSettle();
      await future;
      expect(uploads, 0);
      expect(state.fileCryptoShareResult, isNull);
    }
    await tester.pumpWidget(const SizedBox());
  });
}

void _registerUploadTests() {
  testWidgets(
    'a delayed upload owns the receipt until cleared and allows a fresh upload',
    (tester) async {
      AppI18nCatalog.installForTesting(const {
        'en': {'toolbox.crypto.public_share.warning_confirm': 'Send test'},
      });
      addTearDown(AppI18nCatalog.resetForTesting);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      final page = buildFileCryptoToolPageForTesting();
      await tester.pumpWidget(MaterialApp(home: page));
      final state = tester.state<FileCryptoPageStateBase<FileCryptoPageConfig>>(
        find.byWidget(page),
      );
      for (final cancel in [true, false]) {
        final response = Completer<ToolboxPublicShareResult>();
        state.fileCryptoOutputBytes = Uint8List.fromList([1, 2, 3]);
        state.fileCryptoOutputName = 'sample.bin';
        state.fileCryptoOutputKind = cancel
            ? ShareOutputKind.plaintext
            : ShareOutputKind.encrypted;
        state.fileCryptoOutputLength = 3;
        state.fileCryptoOutputSha256 = 'sample';
        state.fileCryptoUploadForTesting = (_) => response.future;
        final task = state.fileCryptoUploadOutput();
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.tap(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.byType(FilledButton),
          ),
        );
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        expect(state.fileCryptoUploading, isTrue);
        final epoch = state.fileCryptoOperationEpoch.capture();
        await state.fileCryptoExportOutput();
        expect(state.fileCryptoOperationEpoch.capture(), epoch);
        expect(
          tester
              .widget<OutlinedButton>(
                find.byKey(const ValueKey('file_crypto_export_button')),
              )
              .onPressed,
          isNull,
        );
        if (cancel) state.fileCryptoClearAll();
        final receipt = ToolboxPublicShareResult(
          provider: state.fileCryptoShareProvider,
          url: Uri.parse('https://example.invalid/share'),
          name: 'sample.bin',
        );
        response.complete(receipt);
        await tester.pump();
        await task;
        expect(state.fileCryptoUploading, isFalse);
        expect(state.fileCryptoUploadUnconfirmed, cancel);
        expect(state.fileCryptoShareResult, cancel ? isNull : same(receipt));
      }
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
