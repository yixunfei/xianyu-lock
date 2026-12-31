import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_page_workspace.dart';
import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_page_dependencies.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_veracrypt.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets(
    'export releases busy ownership when the operation epoch changes',
    (tester) async {
      final picker = Completer<String?>();
      var calls = 0;
      await tester.pumpWidget(
        MaterialApp(
          home: buildVeraCryptToolPageForTesting(
            platformWritesSaveBytes: false,
            savePathPicker:
                ({
                  required dialogTitle,
                  required fileName,
                  required extension,
                }) {
                  calls++;
                  return picker.future;
                },
          ),
        ),
      );
      final state = tester.allStates.whereType<VeraCryptPageStateBase>().single;
      state.veraCryptFsVolume = _UnusedVolume();
      state.veraCryptFsSelectedEntry = _manifest().toBaselineEntry();
      state.veraCryptFsSelectedFileReady = true;
      state.veraCryptFsSelectedFileSha = '0' * 64;
      final operation = state.veraCryptExportSelected();
      await tester.pump();
      expect(state.veraCryptFsExportBusy, isTrue);
      await state.veraCryptExportSelected();
      expect(calls, 1);
      state.veraCryptBeginSensitiveOperation();
      picker.complete(null);
      await tester.pumpAndSettle();
      await operation;
      expect(state.veraCryptFsExportBusy, isFalse);
      expect(state.veraCryptExportOwner, isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('workspace binding rejects a different container or entry', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(home: buildVeraCryptToolPageForTesting()),
    );
    final state = tester.allStates.whereType<VeraCryptPageStateBase>().single;
    final manifest = _manifest();
    state.veraCryptSelectedFilePath = 'C:/one.hc';
    state.veraCryptWorkspaceBoundContainer = 'C:/one.hc';
    state.veraCryptWorkspaceManifest = manifest;
    state.veraCryptFsSelectedEntry = manifest.toBaselineEntry();
    expect(state.veraCryptWorkspaceMatchesSelection(), isTrue);
    expect(
      ToolboxVeraCryptWorkspaceCommitResult(
        status: ToolboxVeraCryptWorkspaceCommitStatus.cleanupPending,
        manifest: manifest,
      ).canAttemptCleanup,
      isFalse,
    );
    state.veraCryptSelectedFilePath = 'C:/two.hc';
    expect(state.veraCryptWorkspaceMatchesSelection(), isFalse);
    state.veraCryptSelectedFilePath = 'C:/one.hc';
    state.veraCryptFsSelectedEntry = manifest
        .copyWith(entryFirstCluster: 9)
        .toBaselineEntry();
    expect(state.veraCryptWorkspaceMatchesSelection(), isFalse);
    // The real editor action must reject stale selection before invoking a provider.
    await state.veraCryptOpenWorkspaceEditor();
    expect(state.veraCryptExternalEditorActive, isFalse);
    state.veraCryptWorkspaceManifest = null;
    await tester.pumpWidget(const SizedBox.shrink());
  });

  _registerWorkspaceRetryTest();
}

void _registerWorkspaceRetryTest() {
  testWidgets('newer workspace edits can be retried after the browser closes', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(home: buildVeraCryptToolPageForTesting()),
    );
    final state = tester.allStates.whereType<VeraCryptPageWorkspace>().single;
    final manifest = _manifest();
    state.veraCryptSelectedFilePath = 'C:/one.hc';
    state.veraCryptWorkspaceBoundContainer = 'C:/one.hc';
    state.veraCryptWorkspaceManifest = manifest;
    state.veraCryptFsSelectedEntry = manifest.toBaselineEntry();
    state.veraCryptWorkspaceBusy = true;
    await state.veraCryptCloseFilesystemForWorkspaceCommit();
    expect(state.veraCryptFsSelectedEntry, isNull);
    final result = ToolboxVeraCryptWorkspaceCommitResult(
      status: ToolboxVeraCryptWorkspaceCommitStatus.committed,
      manifest: manifest.copyWith(
        generation: 2,
        status: ToolboxVeraCryptWorkspaceStatus.dirty,
      ),
    );
    expect(result.canAttemptCleanup, isFalse);
    await state.veraCryptFinishWorkspaceCommit(result, () => true);
    expect(state.veraCryptWorkspaceManifest, same(result.manifest));
    expect(state.veraCryptWorkspaceBusy, isFalse);
    expect(
      state.veraCryptWorkspaceChangeStatus,
      ToolboxVeraCryptWorkspaceChangeStatus.dirty,
    );
    expect(state.veraCryptCanCommitWorkspace, isTrue);
    state.veraCryptSelectedFilePath = 'C:/two.hc';
    expect(state.veraCryptCanCommitWorkspace, isFalse);
    state.veraCryptSelectedFilePath = 'C:/one.hc';
    state.veraCryptFsSelectedEntry = manifest
        .copyWith(entryFirstCluster: 9)
        .toBaselineEntry();
    expect(state.veraCryptCanCommitWorkspace, isFalse);
    state.veraCryptWorkspaceManifest = null;
    await tester.pumpWidget(const SizedBox.shrink());
  });
}

final class _UnusedVolume extends Fake implements ToolboxVeraCryptFat32Volume {}

ToolboxVeraCryptWorkspaceManifest _manifest() =>
    ToolboxVeraCryptWorkspaceManifest(
      workspaceId: 'abcdefghijklmnopqrstuv',
      generation: 1,
      stageFileName: 'content.txt',
      displayName: 'content.txt',
      mimeType: 'text/plain',
      pathSegments: [],
      directoryCluster: 2,
      shortEntryOffset: 32,
      slotOffsets: [32],
      entryAttributes: 0x20,
      entryFirstCluster: 3,
      baselineSize: 4,
      baselineSha256: '0' * 64,
      containerSize: 262144,
      containerModifiedMicrosUtc: 1,
      containerHeaderFingerprint: '1' * 64,
      headerWindowKind: ToolboxVeraCryptHeaderWindowKind.primary,
      volumeTarget: ToolboxVeraCryptVolumeTarget.normal,
      createdMicrosUtc: 1,
      updatedMicrosUtc: 1,
      expiresMicrosUtc: DateTime.now()
          .add(const Duration(hours: 1))
          .microsecondsSinceEpoch,
      status: ToolboxVeraCryptWorkspaceStatus.ready,
      providerEnabled: false,
    );
