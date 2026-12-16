import 'dart:async';
import 'dart:io';
import 'dart:typed_data';
import 'dart:ui';

import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_open_picker.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_save_support.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

// Interactive Windows test. Select the printed temporary fixture path in each
// OS dialog. Only public test bytes are written; no production data is used.
void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('real Windows source selection and committed save', (
    tester,
  ) async {
    expect(Platform.isWindows, isTrue);
    final root = await Directory.systemTemp.createTemp('cvt_picker_accept_');
    final source = File('${root.path}/source.txt');
    final target = File('${root.path}/saved.txt');
    final bytes = Uint8List.fromList([67, 86, 84]);
    await source.writeAsBytes(bytes);
    final host = _Host();
    WidgetsBinding.instance.addObserver(host);
    final start = Completer<void>();
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Center(
            child: FilledButton(
              autofocus: true,
              onPressed: () {
                if (!start.isCompleted) start.complete();
              },
              child: const Text('Start file picker'),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    var passed = false;
    try {
      binding.shouldPropagateDevicePointerEvents = true;
      debugPrint('CVT_SOURCE_PATH=${source.path}');
      await start.future;
      debugPrint('CVT_PICKER_LAUNCHED');
      final picked = await pickCryptoFilePurposeBound(
        interactionCoordinator: host.coordinator,
        purpose: 'source-selection-test',
        maxBytes: 1024,
        pickerForTesting: () async => (await FilePicker.pickFiles(
          dialogTitle: 'CVT Open Fixture',
          initialDirectory: root.path,
          lockParentWindow: true,
          withData: false,
          withReadStream: true,
        ))?.files,
      );
      expect(picked, isNotNull);
      expect(picked!.bytes, bytes);
      wipeCryptoBytes(picked.bytes);
      expect(host.coordinator.active, isNull);
      debugPrint('CVT_SAVE_PATH=${target.path}');
      final saved = await saveCryptoBytesPurposeBound(
        interactionCoordinator: host.coordinator,
        purpose: 'save-selection-test',
        dialogTitle: 'CVT save fixture',
        fileName: 'saved.txt',
        extension: 'txt',
        bytes: bytes,
        fallbackSegments: const ['cvt-picker-test'],
        fallbackFileName: 'saved.txt',
        isCurrent: () => true,
        pickerForTesting:
            ({
              required dialogTitle,
              required fileName,
              required extension,
              required bytes,
            }) => FilePicker.saveFile(
              dialogTitle: dialogTitle,
              initialDirectory: root.path,
              lockParentWindow: true,
              fileName: fileName,
              type: FileType.custom,
              allowedExtensions: [extension],
              bytes: bytes,
            ),
      );
      expect(saved.outcome, ToolboxPickerSaveOutcome.committed);
      expect(await target.readAsBytes(), bytes);
      expect(host.coordinator.active, isNull);
      passed = true;
    } finally {
      binding.shouldPropagateDevicePointerEvents = false;
      WidgetsBinding.instance.removeObserver(host);
      host.coordinator.dispose();
      await tester.pumpWidget(const SizedBox());
      await _removeFixture(root, source, target, passed: passed);
    }
  }, timeout: const Timeout(Duration(minutes: 3)));
}

Future<void> _removeFixture(
  Directory root,
  File source,
  File target, {
  required bool passed,
}) async {
  try {
    await source.delete();
    if (await target.exists()) await target.delete();
    await root.delete();
  } on FileSystemException {
    // A timed-out dialog can hold the directory until the process exits.
    if (passed) rethrow;
    debugPrint('CVT_FIXTURE_CLEANUP_PENDING=${root.path}');
  }
}

class _Host with WidgetsBindingObserver {
  final coordinator = createCryptoPickerInteractionCoordinator();
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) => coordinator
      .updateLifecycle(ToolboxPickerHostLifecycle.values.byName(state.name));
  @override
  void didChangeViewFocus(ViewFocusEvent event) =>
      coordinator.updateViewFocused(event.state == ViewFocusState.focused);
}
