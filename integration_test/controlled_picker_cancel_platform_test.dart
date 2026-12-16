import 'dart:async';
import 'dart:io';
import 'dart:typed_data';
import 'dart:ui';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_security_boundary.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/features/content_media/content_media_output_export.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_source_io.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_open_picker.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_save_support.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/secure_private_key_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

// Interactive platform test: dismiss each real OS picker with Back/Escape.
// No file contents or credentials are needed. Never run unattended in a suite.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  if (Platform.isAndroid && _privateFixtureDigest.isNotEmpty) {
    _registerAndroidDocumentRoundTrip();
    return;
  }
  for (final purpose in [
    'source',
    'save',
    if (Platform.isAndroid) ...['private', 'content-media'],
  ]) {
    testWidgets('real $purpose picker cancellation releases its lease', (
      tester,
    ) async {
      final host = _PickerHost();
      WidgetsBinding.instance.addObserver(host);
      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(body: Text('Cancel the system picker')),
        ),
      );
      await tester.pumpAndSettle();
      try {
        if (purpose == 'source') {
          final file = await pickCryptoFilePurposeBound(
            interactionCoordinator: host.coordinator,
            purpose: 'platform-cancel-source',
            maxBytes: 1024,
          );
          expect(file, isNull);
        } else if (purpose == 'private') {
          final file = await pickSecurePrivateKeyPathPurposeBound(
            interactionCoordinator: host.coordinator,
            purpose: 'platform-cancel-private',
          );
          expect(file, isNull);
        } else if (purpose == 'content-media') {
          final result = await writeContentMediaExportBytes(
            bytes: Uint8List.fromList([67, 86, 84]),
            dialogTitle: 'CVT media export cancellation',
            fileName: 'cvt-media-cancel.txt',
            extension: 'txt',
            fallbackSegments: const ['cvt-cancel-test'],
            cancellationToken: ToolboxSecurityWorkCancellationToken(),
            interactionCoordinator: host.coordinator,
            purpose: 'content-media-output-export',
            isCurrent: () => true,
          );
          expect(result.cancelledByUser, isTrue);
          expect(result.indeterminate, isFalse);
        } else {
          final result = await saveCryptoBytesPurposeBound(
            interactionCoordinator: host.coordinator,
            purpose: 'platform-cancel-save',
            useAndroidDocumentSave: true,
            dialogTitle: 'CVT cancellation test',
            fileName: 'cvt-cancel-only.txt',
            extension: 'txt',
            bytes: Uint8List.fromList([67, 86, 84]),
            fallbackSegments: const ['cvt-cancel-test'],
            fallbackFileName: 'cvt-cancel-only.txt',
            isCurrent: () => true,
          );
          // iOS file_picker receives bytes before showing the target UI.
          expect(
            result.outcome,
            Platform.isIOS
                ? ToolboxPickerSaveOutcome.indeterminate
                : ToolboxPickerSaveOutcome.cancelledBeforeCommit,
          );
        }
        expect(host.coordinator.active, isNull);
        expect(
          WidgetsBinding.instance.lifecycleState,
          AppLifecycleState.resumed,
        );
      } finally {
        WidgetsBinding.instance.removeObserver(host);
        host.coordinator.dispose();
        await tester.pumpWidget(const SizedBox());
      }
    }, timeout: const Timeout(Duration(minutes: 2)));
  }
}

const _privateFixtureDigest = String.fromEnvironment(
  'CVT_PICKER_FIXTURE_SHA256',
);

void _registerAndroidDocumentRoundTrip() {
  testWidgets(
    'Android SAF success, task switch and keyguard',
    (tester) async {
      final host = _PickerHost();
      Completer<void>? lockBoundary;
      final boundary = SecureSecurityBoundaryController(
        onBoundary: (state) {
          final pending = lockBoundary;
          if (state.kind == SecureSecurityBoundaryKind.hard &&
              pending != null &&
              !pending.isCompleted) {
            pending.complete();
          }
        },
      );
      final binding = WidgetsBinding.instance;
      binding.addObserver(host);
      SecureInputRuntime.requireNativeBoundarySynchronization();
      try {
        await _showStep(tester, host, 'Android picker smoke test');
        await boundary.start(highRiskMode: true);
        expect(
          SecureInputRuntime.nativeSensitiveSurfaceAvailable,
          isTrue,
          reason: SecureInputRuntime.nativeBoundaryDiagnostic?.reason.name,
        );
        await _verifyAndroidSuccess(tester, host);
        await _showStep(tester, host, 'Cancel the Android save picker');
        final cancelled = await _saveAndroidFixture(
          host,
          name: 'cvt-n20-cancel.txt',
        );
        expect(
          cancelled.outcome,
          ToolboxPickerSaveOutcome.cancelledBeforeCommit,
        );
        expect(cancelled.platformCopyIrrevocable, isFalse);
        await _showStep(tester, host, 'Switch tasks from the source picker');
        expect(await _pickSource(host), isNull);
        expect(host.coordinator.active, isNull);
        await _showStep(
          tester,
          host,
          'Lock Android from the private key picker',
        );
        final hardBoundary = lockBoundary = Completer<void>();
        final key = await pickSecurePrivateKeyPathPurposeBound(
          interactionCoordinator: host.coordinator,
          purpose: 'platform-lock-private',
        );
        expect(key, isNull);
        await hardBoundary.future.timeout(const Duration(seconds: 5));
        expect(host.coordinator.active, isNull);
      } finally {
        boundary.dispose();
        binding.removeObserver(host);
        host.coordinator.dispose();
        SecureInputRuntime.resetForTesting();
        await tester.pumpWidget(const SizedBox());
      }
    },
    skip: !Platform.isAndroid || _privateFixtureDigest.isEmpty,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}

Future<void> _verifyAndroidSuccess(
  WidgetTester tester,
  _PickerHost host,
) async {
  await _showStep(tester, host, 'Select cvt-n20-input.txt');
  final source = await _pickSource(host);
  expect(source, isNotNull);
  try {
    expect(source!.name, 'cvt-n20-input.txt');
    expect(source.ownedTemporaryPath, isTrue);
    expect(await File(source.path!).readAsBytes(), [67, 86, 84, 10]);
  } finally {
    await source?.dispose();
  }
  await _showStep(tester, host, 'Select cvt-n20-private.pem');
  final selected = await pickSecurePrivateKeyPathPurposeBound(
    interactionCoordinator: host.coordinator,
    purpose: 'platform-success-private',
  );
  expect(selected, isNotNull);
  try {
    expect(selected!.name, 'cvt-n20-private.pem');
    expect(selected.ownedByApp, isTrue);
    final key = CryptoNative.parseAsymmetricKeyFile(
      path: selected.path,
      expectedSha256: Uint8List.fromList([
        for (var offset = 0; offset < _privateFixtureDigest.length; offset += 2)
          int.parse(
            _privateFixtureDigest.substring(offset, offset + 2),
            radix: 16,
          ),
      ]),
    );
    try {
      expect(key.info.algorithm, CryptoNativeAsymmetricAlgorithm.p384);
      expect(key.info.isPrivate, isTrue);
    } finally {
      key.dispose();
    }
  } finally {
    if (selected != null) {
      CryptoNative.secureOverwriteFile(
        selected.path,
        deleteAfterOverwrite: true,
      );
      expect(await File(selected.path).exists(), isFalse);
    }
  }
  await _showStep(tester, host, 'Save cvt-n20-output.txt');
  final result = await _saveAndroidFixture(host, name: 'cvt-n20-output.txt');
  expect(result.outcome, ToolboxPickerSaveOutcome.committed);
  expect(result.displayedName, 'cvt-n20-output.txt');
  expect(host.coordinator.active, isNull);
}

Future<ToolboxPickerSaveResult> _saveAndroidFixture(
  _PickerHost host, {
  required String name,
}) => saveCryptoBytesPurposeBound(
  interactionCoordinator: host.coordinator,
  purpose: 'platform-success-save',
  useAndroidDocumentSave: true,
  dialogTitle: 'CVT Android save',
  fileName: name,
  extension: 'txt',
  bytes: Uint8List.fromList([67, 86, 84, 10]),
  fallbackSegments: const ['cvt-document-test'],
  fallbackFileName: name,
  isCurrent: () => true,
);

Future<FileCryptoSourceDescriptor?> _pickSource(_PickerHost host) =>
    pickFileCryptoSourceDescriptor(
      maxBytes: 1024,
      allowedExtensions: const ['txt'],
      interactionCoordinator: host.coordinator,
      interaction: host.coordinator.begin(purpose: 'platform-test-source'),
    );

Future<void> _showStep(
  WidgetTester tester,
  _PickerHost host,
  String instruction,
) async {
  await tester.pumpWidget(MaterialApp(home: Scaffold(body: Text(instruction))));
  await tester.pumpAndSettle();
  final timer = Stopwatch()..start();
  while (!host.coordinator.hostReady &&
      timer.elapsed < const Duration(seconds: 10)) {
    await tester.pump(const Duration(milliseconds: 50));
  }
  expect(host.coordinator.hostReady, isTrue, reason: instruction);
  debugPrint('CVT picker test: $instruction');
}

class _PickerHost with WidgetsBindingObserver {
  final coordinator = createCryptoPickerInteractionCoordinator();
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    coordinator.updateLifecycle(
      ToolboxPickerHostLifecycle.values.byName(state.name),
    );
  }

  @override
  void didChangeViewFocus(ViewFocusEvent event) {
    coordinator.updateViewFocused(event.state == ViewFocusState.focused);
  }
}
