import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';

import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_decode_failure_tracker.dart';
import 'package:cipher_vault_toolbox/src/services/authentication_attempt_limiter.dart';
import 'package:cipher_vault_toolbox/src/services/authentication_attempt_state_repository.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_store.dart';
import 'package:image/image.dart' as img;

import 'dependencies.dart';

Future<void> steganographyPickerTestConfirmCarrierDeletion(
  WidgetTester tester,
) async {
  final dialog = find.byKey(
    const ValueKey<String>('life_stego_delete_source_dialog'),
  );
  await steganographyPickerTestPumpUntil(
    tester,
    () => dialog.evaluate().isNotEmpty,
  );
  await tester.tap(
    find.descendant(of: dialog, matching: find.byType(FilledButton)),
  );
}

Future<void> steganographyPickerTestCompletePickerAcrossSystemBoundary(
  WidgetTester tester, {
  required String buttonKey,
  required Completer<List<PlatformFile>?> picker,
  required PlatformFile file,
}) async {
  steganographyPickerTestInvokeButton(tester, buttonKey)();
  await tester.pump();
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
  steganographyPickerTestSetViewFocus(tester, focused: false);
  await tester.pump();
  picker.complete(<PlatformFile>[file]);
  await tester.pump();

  expect(find.textContaining(file.name), findsNothing);
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  await tester.pump();
  steganographyPickerTestSetViewFocus(tester, focused: true);
  await steganographyPickerTestPumpUntil(
    tester,
    () => find.textContaining(file.name).evaluate().isNotEmpty,
  );
}

Future<void> steganographyPickerTestCompleteSavePickerAcrossSystemBoundary(
  WidgetTester tester, {
  required Completer<String?> picker,
  required String? result,
  required String retainedText,
  required bool Function() completed,
}) async {
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
  await tester.pump();
  expect(find.textContaining(retainedText), findsWidgets);
  steganographyPickerTestSetViewFocus(tester, focused: false);
  await tester.pump();
  expect(find.textContaining(retainedText), findsWidgets);
  picker.complete(result);
  await tester.pump();
  expect(find.textContaining(retainedText), findsWidgets);

  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  await tester.pump();
  expect(find.textContaining(retainedText), findsWidgets);
  steganographyPickerTestSetViewFocus(tester, focused: true);
  await steganographyPickerTestPumpUntil(tester, completed);
}

Future<void> steganographyPickerTestPumpPage(
  WidgetTester tester, {
  required CryptoPlatformFilesPickerForTesting picker,
  ValueChanged<SecureCommunicationArtifact>? onCommunicationReturn,
  ValueChanged<SecureCommunicationExchangePayload>? onExchangeReturn,
  bool initialFileWorkspace = false,
  bool initialDualLayerEnabled = false,
  bool initialAdvancedExpanded = false,
  ToolboxSteganographyMediaKind initialMediaKind =
      ToolboxSteganographyMediaKind.image,
  Uint8List? initialKeyFileBytes,
  ToolboxSecurityWorkAdmissionController? admissionController,
  Duration pickerTimeout = const Duration(seconds: 60),
  CryptoSavePickerForTesting? savePicker,
  CryptoLocalSaveForTesting? localSave,
  bool? platformWritesSaveBytes,
  void Function(Object error, StackTrace stackTrace)? onFileEncryptionError,
  ToolboxSecureFileHandleProvider? secureFileHandleProvider,
  bool? localSourceDeletionSupported,
  NativeCryptoCredentialPrompt? credentialPrompt,
}) async {
  final attemptStateDirectory = Directory.systemTemp.createTempSync(
    'cvt_stego_picker_attempts_',
  );
  addTearDown(() {
    if (attemptStateDirectory.existsSync()) {
      attemptStateDirectory.deleteSync(recursive: true);
    }
  });
  final decodeFailureTracker = SteganographyDecodeFailureTracker(
    limiter: AuthenticationAttemptLimiter(
      namespace: 'steganography',
      policy: const AuthenticationAttemptPolicy(maximumRecords: 64),
      repository: AuthenticationAttemptStateRepository(
        fileStore: CipherVaultSettingsStore(
          directoryProvider: () async => attemptStateDirectory,
          slotNamePrefix: 'stego_picker_attempts',
        ),
      ),
    ),
  );
  tester.view.physicalSize = const Size(375, 812);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    MaterialApp(
      home: buildSteganographyToolPageForTesting(
        onCommunicationReturn: onCommunicationReturn,
        onExchangeReturn: onExchangeReturn,
        initialFileWorkspace: initialFileWorkspace,
        initialDualLayerEnabled: initialDualLayerEnabled,
        initialAdvancedExpanded: initialAdvancedExpanded,
        initialMediaKind: initialMediaKind,
        initialKeyFileBytes: initialKeyFileBytes,
        admissionController:
            admissionController ??
            ToolboxSecurityWorkAdmissionController(
              totalTransientBudgetBytes: 768 * 1024 * 1024,
              memoryHardLaneCount: 2,
              totalCpuSlots: 2,
            ),
        openPicker: picker,
        openPickerTimeout: pickerTimeout,
        savePicker: savePicker,
        localSave: localSave,
        platformWritesSaveBytes: platformWritesSaveBytes,
        onFileEncryptionErrorForTesting: onFileEncryptionError,
        secureFileHandleProvider: secureFileHandleProvider,
        localSourceDeletionSupported: localSourceDeletionSupported,
        decodeFailureTracker: decodeFailureTracker,
        credentialPrompt:
            credentialPrompt ?? steganographyPickerTestStrongCredentialPrompt,
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<NativeCryptoCredentialResult>
steganographyPickerTestStrongCredentialPrompt({
  required bool confirmation,
  required bool allowEmpty,
  required int minimumUnicodeScalars,
}) async => NativeCryptoCredentialResult.accepted(
  createNativeTestCredential('Strong-Stego-Test-Credential-2026!'),
);

VoidCallback steganographyPickerTestInvokeButton(
  WidgetTester tester,
  String key,
) {
  final widget = tester.widget<Widget>(find.byKey(ValueKey<String>(key)));
  final callback = switch (widget) {
    ButtonStyleButton button => button.onPressed,
    IconButton button => button.onPressed,
    _ => null,
  };
  expect(callback, isNotNull);
  return callback!;
}

void steganographyPickerTestSetViewFocus(
  WidgetTester tester, {
  required bool focused,
}) {
  tester.binding.handleViewFocusChanged(
    ui.ViewFocusEvent(
      viewId: tester.view.viewId,
      state: focused ? ui.ViewFocusState.focused : ui.ViewFocusState.unfocused,
      direction: ui.ViewFocusDirection.undefined,
    ),
  );
}

Future<void> steganographyPickerTestPumpUntil(
  WidgetTester tester,
  bool Function() condition,
) async {
  // Full-suite CPU contention can delay an admitted KDF beyond the short
  // widget-settle window used by isolated tests. Keep this bounded while
  // allowing the same UI contract to settle under the controlled runner.
  for (var frame = 0; frame < 600 && !condition(); frame += 1) {
    await tester.pump(const Duration(milliseconds: 5));
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 1)),
    );
  }
  expect(
    condition(),
    isTrue,
    reason: tester
        .widgetList<Text>(find.byType(Text))
        .map((widget) => widget.data ?? widget.textSpan?.toPlainText() ?? '')
        .join('\n'),
  );
}

final class SteganographyPickerTestDeletingSecureFileHandleProvider
    implements ToolboxSecureFileHandleProvider {
  SteganographyPickerTestDeletingSecureFileHandleProvider({
    this.unlinkOutcome = ToolboxSecureFileUnlinkOutcome.unlinkedDurable,
  });

  final ToolboxSecureFileUnlinkOutcome unlinkOutcome;
  var captureCalls = 0;
  var unlinkCalls = 0;

  @override
  Future<ToolboxSecureFileHandleSupport> support() async =>
      ToolboxSecureFileHandleSupport.supported;

  @override
  Future<ToolboxSecureFileCapture> captureExisting({
    required String absolutePath,
    required int expectedLength,
    required String expectedSha256Hex,
  }) async {
    captureCalls += 1;
    final file = File(absolutePath);
    final bytes = Uint8List.fromList(file.readAsBytesSync());
    try {
      if (bytes.length != expectedLength ||
          sha256.convert(bytes).toString() != expectedSha256Hex) {
        throw const ToolboxSecureFileHandleException(
          ToolboxSecureFileHandleError.conflict,
          'Injected source identity mismatch.',
        );
      }
      return SteganographyPickerTestDeletingSecureFileCapture(
        absolutePath: absolutePath,
        length: expectedLength,
        sha256Hex: expectedSha256Hex,
      );
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  @override
  Future<ToolboxSecureFileUnlinkOutcome> unlinkCaptured({
    required ToolboxSecureFileCapture capture,
  }) async {
    unlinkCalls += 1;
    final owned = capture as SteganographyPickerTestDeletingSecureFileCapture;
    if (owned.isClosed) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.closed,
        'Injected capture is closed.',
      );
    }
    final file = File(owned.absolutePath);
    final bytes = Uint8List.fromList(file.readAsBytesSync());
    try {
      if (bytes.length != owned.length ||
          sha256.convert(bytes).toString() != owned.sha256Hex) {
        owned.close();
        throw const ToolboxSecureFileHandleException(
          ToolboxSecureFileHandleError.conflict,
          'Injected source changed before unlink.',
        );
      }
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
    file.deleteSync();
    owned.close();
    return unlinkOutcome;
  }

  @override
  Future<void> releaseCaptured(ToolboxSecureFileCapture capture) async {
    (capture as SteganographyPickerTestDeletingSecureFileCapture).close();
  }

  @override
  Future<ToolboxSecureFileCapture> captureExistingMetadata({
    required String absolutePath,
    required int expectedLength,
  }) => throw UnimplementedError();

  @override
  Future<ToolboxSecureFileHandleWriter> createExclusive({
    required String absolutePath,
    required int maximumBytes,
  }) => throw UnimplementedError();

  @override
  Future<void> releaseFinalized(ToolboxSecureFileHandleWriter writer) =>
      throw UnimplementedError();

  @override
  Future<ToolboxSecureFileRenameOutcome> renameCapturedNoReplace({
    required ToolboxSecureFileCapture capture,
    required String targetAbsolutePath,
  }) => throw UnimplementedError();

  @override
  Future<ToolboxSecureFileRenameOutcome> renameFinalizedNoReplace({
    required ToolboxSecureFileHandleWriter writer,
    required String targetAbsolutePath,
  }) => throw UnimplementedError();
}

final class SteganographyPickerTestDeletingSecureFileCapture
    implements ToolboxSecureFileCapture {
  SteganographyPickerTestDeletingSecureFileCapture({
    required this.absolutePath,
    required this.length,
    required this.sha256Hex,
  });

  @override
  final String absolutePath;
  @override
  final int length;
  @override
  final String sha256Hex;
  @override
  bool isClosed = false;

  void close() => isClosed = true;
}

Uint8List steganographyPickerTestSamplePng({
  required int width,
  required int height,
}) {
  final image = img.Image(width: width, height: height, numChannels: 4);
  for (var y = 0; y < height; y += 1) {
    for (var x = 0; x < width; x += 1) {
      image.setPixelRgba(
        x,
        y,
        (x * 31 + 17) & 0xff,
        (y * 47 + 29) & 0xff,
        ((x + y) * 23 + 41) & 0xff,
        0xff,
      );
    }
  }
  return Uint8List.fromList(img.encodePng(image));
}
