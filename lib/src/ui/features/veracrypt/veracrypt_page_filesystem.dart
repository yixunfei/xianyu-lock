import 'veracrypt_output_export.dart';
import 'veracrypt_page_base.dart';
import 'veracrypt_page_contracts.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_security_work.dart';
import 'veracrypt_session_close.dart';
import 'veracrypt_source_picker.dart';

mixin VeraCryptPageFilesystem<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  void veraCryptResetFilesystemState({bool closeSession = true}) {
    if (closeSession) {
      final session = veraCryptFsSession;
      if (session != null && !session.isClosed) {
        closeVeraCryptSessionBestEffort(session, reason: 'filesystem_reset');
      }
      veraCryptClearPreparedSession();
    }
    veraCryptFsSession = null;
    veraCryptFsVolume = null;
    veraCryptFsDirectoryIndex = null;
    veraCryptFsCurrentEntries = const <ToolboxVeraCryptFat32Entry>[];
    veraCryptFsPathSegments.clear();
    veraCryptFsClusterStack.clear();
    veraCryptFsSelectedEntry = null;
    veraCryptClearSelectedFilePreview();
    veraCryptFsSelectedFileSha = null;
    veraCryptFsSelectedTruncated = false;
    veraCryptFsBusy = false;
    veraCryptFsExportBusy = false;
    veraCryptFsStatus = null;
  }

  @override
  Future<void> veraCryptOpenFilesystem() async {
    final request = _veraCryptCaptureFilesystemOpenSnapshot();
    final filePath = request.selectedFilePath;
    if (filePath == null || request.unlockResult?.success != true) {
      return;
    }
    final preparedSession = request.preparedSession;
    final credentials = preparedSession != null && !preparedSession.isClosed
        ? null
        : await veraCryptCaptureCredentialResources();
    if ((preparedSession == null || preparedSession.isClosed) &&
        credentials == null) {
      return;
    }
    if (!_veraCryptFilesystemOpenSnapshotIsCurrent(request)) {
      credentials?.dispose();
      return;
    }
    final operationEpoch = veraCryptBeginSensitiveOperation();
    VeraCryptKdfCancellation? cancellationToken;
    try {
      if (!await _veraCryptClosePreviousFilesystemSession(operationEpoch) ||
          !_veraCryptFilesystemOpenSnapshotIsCurrent(
            request,
            expectedEpoch: operationEpoch,
          )) {
        return;
      }
      final sessionSnapshot = request.preparedSession;
      var session = sessionSnapshot == null
          ? null
          : veraCryptTakePreparedSession();
      if (sessionSnapshot != null && !identical(session, sessionSnapshot)) {
        return;
      }
      veraCryptResetFilesystemState(closeSession: false);
      setState(() {
        veraCryptFsBusy = true;
        veraCryptFsStatus = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.fs.opening',
        );
        veraCryptError = null;
      });
      if (session == null || session.isClosed) {
        final registeredCancellation = veraCryptRegisterKdfOperation();
        cancellationToken = registeredCancellation;
        session = await _veraCryptOpenFilesystemSession(
          filePath: filePath,
          credentials: credentials!,
          keyFile: request.keyFile,
          volumeTarget: request.volumeTarget,
          operationEpoch: operationEpoch,
          cancellation: registeredCancellation,
        );
        if (session == null) {
          return;
        }
      }
      await _veraCryptOpenAndAdoptFatRoot(session, operationEpoch);
    } on ToolboxVeraCryptFat32Exception catch (error) {
      _veraCryptShowFilesystemOpenError(operationEpoch, error.noteKey);
    } on Object {
      _veraCryptShowFilesystemOpenError(
        operationEpoch,
        'toolbox.crypto.veracrypt.fs.note.io_failure',
      );
    } finally {
      credentials?.dispose();
      veraCryptFinishKdfOperation(cancellationToken);
    }
  }

  Future<bool> _veraCryptClosePreviousFilesystemSession(
    int operationEpoch,
  ) async {
    // Re-entry must release the previous file handle before references are
    // cleared by veraCryptResetFilesystemState(closeSession: false).
    final previousSession = veraCryptFsSession;
    if (previousSession != null && !previousSession.isClosed) {
      await previousSession.close();
    }
    return veraCryptIsOperationCurrent(operationEpoch);
  }

  Future<ToolboxVeraCryptUnlockedSession?> _veraCryptOpenFilesystemSession({
    required String filePath,
    required VeraCryptUiCredential credentials,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required ToolboxVeraCryptVolumeTarget volumeTarget,
    required int operationEpoch,
    required VeraCryptKdfCancellation cancellation,
  }) async {
    final open = await scheduleVeraCryptSecurityWork(
      controller: veraCryptAdmissionController,
      spec: buildVeraCryptUnlockWorkSpec(
        operationId: nextVeraCryptAdmissionOperationId('open-fat'),
        pim: credentials.pim,
      ),
      cancellationToken: cancellation.admission,
      body: () => veraCryptService.openSession(
        file: File(filePath),
        credential: credentials.credential,
        pim: credentials.pim,
        keyFile: keyFile,
        volumeTarget: volumeTarget,
        cancellationToken: cancellation.service,
      ),
      disposeCancelledResult: (result) async {
        final cancelledSession = result.session;
        if (cancelledSession != null && !cancelledSession.isClosed) {
          await cancelledSession.close();
        }
      },
    );
    if (!veraCryptIsOperationCurrent(operationEpoch)) {
      await open.session?.close();
      return null;
    }
    if (!open.success) {
      setState(() {
        veraCryptFsBusy = false;
        veraCryptFsStatus = cryptoToolText(context, open.status.labelKey);
      });
      return null;
    }
    return open.session!;
  }

  _VeraCryptFilesystemOpenSnapshot _veraCryptCaptureFilesystemOpenSnapshot() {
    return _VeraCryptFilesystemOpenSnapshot(
      operationEpoch: veraCryptOperationEpoch,
      selectedFilePath: veraCryptSelectedFilePath,
      inspection: veraCryptResult,
      unlockResult: veraCryptUnlockResult,
      keyFile: veraCryptKeyFileInspection,
      volumeTarget: veraCryptVolumeTarget,
      preparedSession: veraCryptPreparedSession,
    );
  }

  bool _veraCryptFilesystemOpenSnapshotIsCurrent(
    _VeraCryptFilesystemOpenSnapshot snapshot, {
    int? expectedEpoch,
  }) {
    return veraCryptIsOperationCurrent(
          expectedEpoch ?? snapshot.operationEpoch,
        ) &&
        veraCryptSelectedFilePath == snapshot.selectedFilePath &&
        identical(veraCryptResult, snapshot.inspection) &&
        identical(veraCryptUnlockResult, snapshot.unlockResult) &&
        snapshot.unlockResult?.success == true &&
        identical(veraCryptKeyFileInspection, snapshot.keyFile) &&
        veraCryptVolumeTarget == snapshot.volumeTarget &&
        identical(veraCryptPreparedSession, snapshot.preparedSession) &&
        !(snapshot.preparedSessionWasOpen &&
            snapshot.preparedSession!.isClosed);
  }

  Future<void> _veraCryptOpenAndAdoptFatRoot(
    ToolboxVeraCryptUnlockedSession session,
    int operationEpoch,
  ) async {
    var sessionTransferred = false;
    try {
      final openedRoot = await veraCryptRunAdmittedVeraCryptFatIo(
        spec: buildVeraCryptFatDirectoryWorkSpec(
          operationId: nextVeraCryptAdmissionOperationId('fat-open-directory'),
        ),
        body: (fatCancellation) async {
          try {
            final volume = await session.openFat32Volume(
              cancellationToken: fatCancellation,
            );
            fatCancellation.throwIfCancelled();
            final index = await ToolboxVeraCryptDirectoryIndex.build(
              volume: volume,
              cancellationToken: fatCancellation,
            );
            final root = ToolboxVeraCryptFat32DirectoryResult(
              entries: index.childrenOfCluster(volume.rootCluster),
              notes: const <String>[
                'toolbox.crypto.veracrypt.fs.note.directory_access',
              ],
            );
            return VeraCryptOpenedFatRoot(
              volume: volume,
              root: root,
              index: index,
            );
          } on Object {
            if (!session.isClosed) {
              await session.close();
            }
            rethrow;
          }
        },
        disposeCancelledResult: (_) async {
          if (!session.isClosed) {
            await session.close();
          }
        },
      );
      if (!mounted || !veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        veraCryptFsSession = session;
        veraCryptFsVolume = openedRoot.volume;
        veraCryptFsDirectoryIndex = openedRoot.index;
        veraCryptFsCurrentEntries = openedRoot.root.entries;
        veraCryptFsPathSegments
          ..clear()
          ..add(
            cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.fs.breadcrumb_root',
            ),
          );
        veraCryptFsClusterStack
          ..clear()
          ..add(openedRoot.volume.rootCluster);
        veraCryptFsBusy = false;
        veraCryptFsStatus = null;
      });
      sessionTransferred = true;
    } finally {
      if (!sessionTransferred && !session.isClosed) {
        await session.close();
      }
    }
  }

  void _veraCryptShowFilesystemOpenError(int operationEpoch, String noteKey) {
    if (!veraCryptIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      veraCryptFsBusy = false;
      veraCryptFsStatus = cryptoToolText(context, noteKey);
    });
  }

  @override
  Future<void> veraCryptCloseFilesystem() async {
    final operationEpoch = veraCryptBeginSensitiveOperation();
    final session = veraCryptFsSession;
    if (session == null) {
      veraCryptResetFilesystemState();
      return;
    }
    setState(() {
      veraCryptFsBusy = true;
      veraCryptFsStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.fs.closing',
      );
    });
    await session.close();
    if (!veraCryptIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(veraCryptResetFilesystemState);
  }

  @override
  Future<void> veraCryptEnterDirectory(ToolboxVeraCryptFat32Entry entry) async {
    final index = veraCryptFsDirectoryIndex;
    if (index == null || !entry.isDirectory) {
      return;
    }
    veraCryptClearSelectedFilePreview();
    try {
      final children = index.childrenOfCluster(entry.firstCluster);
      veraCryptFsCurrentEntries = children;
      veraCryptFsPathSegments.add(entry.displayName);
      veraCryptFsClusterStack.add(entry.firstCluster);
      veraCryptFsSelectedEntry = null;
      veraCryptFsSelectedFileSha = null;
      veraCryptFsSelectedTruncated = false;
      veraCryptFsBusy = false;
      veraCryptFsStatus = null;
      veraCryptNotifyFileManagerChanged();
    } on Object {
      veraCryptFsBusy = false;
      veraCryptFsStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.fs.note.io_failure',
      );
      veraCryptNotifyFileManagerChanged();
    }
  }

  @override
  Future<void> veraCryptNavigateToSegment(int segmentIndex) async {
    final index = veraCryptFsDirectoryIndex;
    if (index == null ||
        segmentIndex < 0 ||
        segmentIndex >= veraCryptFsClusterStack.length) {
      return;
    }
    if (segmentIndex == veraCryptFsClusterStack.length - 1) {
      // Already at this segment; nothing to do.
      return;
    }
    veraCryptClearSelectedFilePreview();
    final targetCluster = veraCryptFsClusterStack[segmentIndex];
    try {
      final children = index.childrenOfCluster(targetCluster);
      veraCryptFsCurrentEntries = children;
      veraCryptFsPathSegments.removeRange(
        segmentIndex + 1,
        veraCryptFsPathSegments.length,
      );
      veraCryptFsClusterStack.removeRange(
        segmentIndex + 1,
        veraCryptFsClusterStack.length,
      );
      veraCryptFsSelectedEntry = null;
      veraCryptFsSelectedFileSha = null;
      veraCryptFsSelectedTruncated = false;
      veraCryptFsBusy = false;
      veraCryptFsStatus = null;
      veraCryptNotifyFileManagerChanged();
    } on Object {
      veraCryptFsBusy = false;
      veraCryptFsStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.fs.note.io_failure',
      );
      veraCryptNotifyFileManagerChanged();
    }
  }

  @override
  Future<void> veraCryptNavigateToDirectoryNode(
    ToolboxVeraCryptDirectoryIndexNode node,
  ) async {
    final index = veraCryptFsDirectoryIndex;
    if (index == null) {
      return;
    }
    try {
      final children = index.childrenOfCluster(node.directoryCluster);
      final clusters = index.clusterPathFor(node);
      final rootLabel = veraCryptFsPathSegments.isEmpty
          ? cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.fs.breadcrumb_root',
            )
          : veraCryptFsPathSegments.first;
      veraCryptClearSelectedFilePreview();
      veraCryptFsCurrentEntries = children;
      veraCryptFsPathSegments
        ..clear()
        ..add(rootLabel)
        ..addAll(node.pathSegments);
      veraCryptFsClusterStack
        ..clear()
        ..addAll(clusters);
      veraCryptFsSelectedEntry = null;
      veraCryptFsSelectedFileSha = null;
      veraCryptFsSelectedTruncated = false;
      veraCryptFsStatus = null;
      veraCryptNotifyFileManagerChanged();
    } on Object {
      veraCryptFsStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.fs.note.io_failure',
      );
      veraCryptNotifyFileManagerChanged();
    }
  }

  @override
  Future<void> veraCryptSelectEntry(ToolboxVeraCryptFat32Entry entry) async {
    final volume = veraCryptFsVolume;
    if (volume == null || veraCryptWorkspaceBusy) {
      return;
    }
    if (entry.isDirectory) {
      veraCryptClearSelectedFilePreview();
      veraCryptFsSelectedEntry = entry;
      veraCryptFsSelectedFileSha = null;
      veraCryptFsSelectedTruncated = false;
      veraCryptFsBusy = false;
      veraCryptFsStatus = null;
      veraCryptNotifyFileManagerChanged();
      return;
    }
    final operationEpoch = veraCryptBeginSensitiveOperation();
    veraCryptClearSelectedFilePreview();
    veraCryptFsBusy = true;
    veraCryptFsStatus = null;
    veraCryptFsSelectedEntry = entry;
    veraCryptFsSelectedFileSha = null;
    veraCryptFsSelectedTruncated = false;
    veraCryptNotifyFileManagerChanged();
    bool stillSelected() =>
        mounted &&
        veraCryptIsOperationCurrent(operationEpoch) &&
        identical(veraCryptFsVolume, volume) &&
        identical(veraCryptFsSelectedEntry, entry);
    try {
      final result = await veraCryptRunAdmittedVeraCryptFatIo(
        spec: buildVeraCryptFatStreamWorkSpec(
          operationId: nextVeraCryptAdmissionOperationId('fat-preview'),
        ),
        body: (fatCancellation) => volume.readFileChunks(
          entry: entry,
          cancellationToken: fatCancellation,
          onChunk: (chunk) async {},
        ),
      );
      if (!mounted || !stillSelected()) {
        return;
      }
      veraCryptFsSelectedFileReady = true;
      veraCryptFsSelectedFileSha = result.sha256;
      veraCryptFsSelectedTruncated = result.truncated;
      veraCryptFsBusy = false;
      veraCryptNotifyFileManagerChanged();
    } on ToolboxVeraCryptFat32Exception catch (error) {
      if (!mounted || !stillSelected()) {
        return;
      }
      veraCryptFsBusy = false;
      veraCryptFsStatus = cryptoToolText(context, error.noteKey);
      veraCryptNotifyFileManagerChanged();
    } on Object {
      if (!mounted || !stillSelected()) {
        return;
      }
      veraCryptFsBusy = false;
      veraCryptFsStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.fs.note.io_failure',
      );
      veraCryptNotifyFileManagerChanged();
    }
  }
}

final class _VeraCryptFilesystemOpenSnapshot {
  _VeraCryptFilesystemOpenSnapshot({
    required this.operationEpoch,
    required this.selectedFilePath,
    required this.inspection,
    required this.unlockResult,
    required this.keyFile,
    required this.volumeTarget,
    required this.preparedSession,
  }) : preparedSessionWasOpen =
           preparedSession != null && !preparedSession.isClosed;

  final int operationEpoch;
  final String? selectedFilePath;
  final ToolboxVeraCryptInspectionResult? inspection;
  final ToolboxVeraCryptHeaderUnlockResult? unlockResult;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptVolumeTarget volumeTarget;
  final ToolboxVeraCryptUnlockedSession? preparedSession;
  final bool preparedSessionWasOpen;
}
