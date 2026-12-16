import 'veracrypt_container_access.dart';
import 'veracrypt_page_base.dart';
import 'veracrypt_page_contracts.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_security_work.dart';
import 'veracrypt_source_picker.dart';

/// Bridges the FAT browser and the app-private, provider-visible editing
/// workspace. The workspace never receives or persists unlock material.
mixin VeraCryptPageWorkspace<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig>, VeraCryptPageWorkspacePolicy<TConfig> {
  @override
  Future<void> veraCryptOpenSelectedExternally() async {
    if (!veraCryptRequireWritableContainer()) {
      return;
    }
    final previous = veraCryptWorkspaceManifest;
    await veraCryptStageSelectedForEditing();
    if (mounted &&
        veraCryptWorkspaceManifest != null &&
        !identical(previous, veraCryptWorkspaceManifest) &&
        veraCryptWorkspaceMatchesSelection()) {
      await veraCryptOpenWorkspaceEditor();
    }
  }

  @override
  void veraCryptClearWorkspaceSelection() {
    veraCryptWorkspaceManifest = null;
    veraCryptWorkspaceBoundContainer = null;
    veraCryptWorkspaceOwner = null;
    veraCryptWorkspaceChangeStatus = null;
    veraCryptWorkspaceBusy = false;
    veraCryptWorkspaceStatus = null;
    veraCryptClearExternalEditorTracking();
    veraCryptClearWorkspaceLocationTracking();
  }

  @override
  Future<void> veraCryptStageSelectedForEditing() async {
    if (veraCryptWorkspaceBusy) return;
    final containerPath = veraCryptSelectedFilePath;
    final session = veraCryptFsSession;
    final entry = veraCryptFsSelectedEntry;
    if (containerPath == null || session == null || entry == null) {
      veraCryptSetWorkspaceStatus(
        'toolbox.crypto.veracrypt.workspace.need_file',
      );
      return;
    }
    if (!veraCryptRequireWritableContainer()) {
      return;
    }
    if (entry.isDirectory || entry.isReadOnly || entry.location == null) {
      veraCryptSetWorkspaceStatus(
        'toolbox.crypto.veracrypt.workspace.read_only_entry',
      );
      return;
    }
    final operationEpoch = veraCryptBeginSensitiveOperation();
    final owner = Object();
    veraCryptWorkspaceOwner = owner;
    setState(() {
      veraCryptWorkspaceManifest = null;
      veraCryptWorkspaceBoundContainer = null;
      veraCryptWorkspaceBusy = true;
      veraCryptWorkspaceStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.workspace.staging',
      );
      veraCryptError = null;
    });
    try {
      await veraCryptWorkspaceStartupCleanup;
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      final workspace = await veraCryptRunAdmittedVeraCryptFatIo(
        spec: buildVeraCryptFatStreamWorkSpec(
          operationId: nextVeraCryptAdmissionOperationId('workspace-stage'),
        ),
        body: (cancellationToken) => veraCryptWorkspaceManager.stageFile(
          containerFile: File(containerPath),
          session: session,
          entry: entry,
          pathSegments: List<String>.unmodifiable(veraCryptFsPathSegments),
          mimeType: _workspaceMimeType(entry.safeExportName),
          cancellationToken: cancellationToken,
        ),
      );
      if (!veraCryptIsOperationCurrent(operationEpoch) ||
          !identical(entry, veraCryptFsSelectedEntry) ||
          !identical(session, veraCryptFsSession) ||
          containerPath != veraCryptSelectedFilePath) {
        await veraCryptWorkspaceManager.abandonIfSafe(
          workspace.manifest.workspaceId,
        );
        return;
      }
      setState(() {
        veraCryptWorkspaceBoundContainer = containerPath;
        veraCryptWorkspaceManifest = workspace.manifest;
        veraCryptWorkspaceChangeStatus =
            ToolboxVeraCryptWorkspaceChangeStatus.unchanged;
        veraCryptWorkspaceBusy = false;
        veraCryptWorkspaceStatus = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.workspace.ready',
        );
      });
    } on Object catch (error) {
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      veraCryptShowWorkspaceError(
        'toolbox.crypto.veracrypt.workspace.stage_failed',
        error,
      );
    } finally {
      if (mounted && identical(veraCryptWorkspaceOwner, owner)) {
        setState(() {
          veraCryptWorkspaceOwner = null;
          veraCryptWorkspaceBusy = false;
        });
      }
    }
  }

  @override
  Future<void> veraCryptDetectWorkspaceChanges() async {
    if (veraCryptWorkspaceBusy) return;
    final manifest = veraCryptWorkspaceManifest;
    if (manifest == null || !veraCryptWorkspaceMatchesSelection()) {
      return;
    }
    final epoch = veraCryptOperationEpoch;
    final owner = Object();
    veraCryptWorkspaceOwner = owner;
    setState(() {
      veraCryptWorkspaceBusy = true;
      veraCryptWorkspaceStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.workspace.checking',
      );
    });
    try {
      final result = await veraCryptWorkspaceManager.detectChanges(
        manifest.workspaceId,
      );
      if (!mounted ||
          !veraCryptIsOperationCurrent(epoch) ||
          !identical(manifest, veraCryptWorkspaceManifest) ||
          !veraCryptWorkspaceMatchesSelection()) {
        return;
      }
      setState(() {
        veraCryptWorkspaceManifest = result.manifest;
        veraCryptWorkspaceChangeStatus = result.status;
        veraCryptWorkspaceBusy = false;
        veraCryptWorkspaceStatus = cryptoToolText(
          context,
          veraCryptWorkspaceChangeStatusKey(result.status),
        );
      });
    } on Object catch (error) {
      if (!veraCryptIsOperationCurrent(epoch) ||
          !identical(manifest, veraCryptWorkspaceManifest)) {
        return;
      }
      veraCryptShowWorkspaceError(
        'toolbox.crypto.veracrypt.workspace.check_failed',
        error,
      );
    } finally {
      if (mounted && identical(veraCryptWorkspaceOwner, owner)) {
        setState(() {
          veraCryptWorkspaceOwner = null;
          veraCryptWorkspaceBusy = false;
        });
      }
    }
  }

  @override
  Future<void> veraCryptCommitWorkspace() async {
    final pendingRecovery =
        veraCryptWorkspaceManifest?.hasPendingCommit == true &&
        veraCryptWorkspaceBoundContainer == veraCryptSelectedFilePath;
    if (!pendingRecovery && !veraCryptWorkspaceMatchesSelection()) return;
    if (!veraCryptRequireWritableContainer()) {
      return;
    }
    final request = _veraCryptCaptureWorkspaceOperationSnapshot();
    final manifest = request.manifest;
    final containerPath = request.containerPath;
    if (manifest == null || containerPath == null) {
      return;
    }
    VeraCryptUiCredential? credentials;
    try {
      if (!_veraCryptWorkspaceSnapshotIsCurrent(request)) {
        return;
      }
      credentials = await veraCryptCaptureCredentialResources();
      final operationCredentials = credentials;
      if (operationCredentials == null ||
          !_veraCryptWorkspaceSnapshotIsCurrent(request)) {
        return;
      }
      await _veraCryptExecuteWorkspaceCommit(
        request: request,
        manifest: manifest,
        containerPath: containerPath,
        credentials: operationCredentials,
      );
    } on Object catch (error) {
      if (_veraCryptWorkspaceSnapshotIsCurrent(request)) {
        veraCryptShowWorkspaceError(
          'toolbox.crypto.veracrypt.workspace.commit_failed',
          error,
        );
      }
    } finally {
      credentials?.dispose();
    }
  }

  Future<void> _veraCryptExecuteWorkspaceCommit({
    required _VeraCryptWorkspaceOperationSnapshot request,
    required ToolboxVeraCryptWorkspaceManifest manifest,
    required String containerPath,
    required VeraCryptUiCredential credentials,
  }) async {
    final operationEpoch = veraCryptBeginSensitiveOperation();
    VeraCryptFatIoCancellation? cancellation;
    try {
      await veraCryptCloseFilesystemForWorkspaceCommit();
      if (!_veraCryptWorkspaceSnapshotIsCurrent(
        request,
        expectedEpoch: operationEpoch,
      )) {
        return;
      }
      setState(() {
        veraCryptWorkspaceBusy = true;
        veraCryptWorkspaceStatus = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.workspace.committing',
        );
        veraCryptError = null;
      });
      final activeCancellation = veraCryptRegisterFatIoOperation();
      cancellation = activeCancellation;
      final result = await veraCryptWorkspaceManager.commit(
        workspaceId: manifest.workspaceId,
        containerFile: File(containerPath),
        credential: credentials.credential,
        pim: credentials.pim,
        keyFile: request.keyFile,
        cancellationToken: activeCancellation.service,
      );
      if (!_veraCryptWorkspaceSnapshotIsCurrent(
        request,
        expectedEpoch: operationEpoch,
      )) {
        return;
      }
      if (veraCryptCommitAllowsPlaintextCleanup(result.status)) {
        await veraCryptWorkspaceManager.abandon(manifest.workspaceId);
        if (!_veraCryptWorkspaceSnapshotIsCurrent(
          request,
          expectedEpoch: operationEpoch,
        )) {
          return;
        }
        setState(() {
          veraCryptClearWorkspaceSelection();
          veraCryptWorkspaceStatus = cryptoToolText(
            context,
            veraCryptWorkspaceCommitStatusKey(result.status),
          );
        });
        return;
      }
      setState(() {
        veraCryptWorkspaceManifest = result.manifest;
        veraCryptWorkspaceBusy = false;
        veraCryptWorkspaceStatus = cryptoToolText(
          context,
          veraCryptWorkspaceCommitStatusKey(result.status),
        );
        veraCryptWorkspaceChangeStatus =
            result.status == ToolboxVeraCryptWorkspaceCommitStatus.committed
            ? ToolboxVeraCryptWorkspaceChangeStatus.unchanged
            : veraCryptWorkspaceChangeStatus;
      });
    } on Object catch (error) {
      if (_veraCryptWorkspaceSnapshotIsCurrent(
        request,
        expectedEpoch: operationEpoch,
      )) {
        veraCryptShowWorkspaceError(
          'toolbox.crypto.veracrypt.workspace.commit_failed',
          error,
        );
      }
    } finally {
      veraCryptFinishFatIoOperation(cancellation);
    }
  }

  @override
  Future<void> veraCryptAbandonWorkspace() async {
    final request = _veraCryptCaptureWorkspaceOperationSnapshot();
    final manifest = request.manifest;
    if (manifest == null) {
      return;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(context, 'toolbox.crypto.veracrypt.workspace.abandon'),
        ),
        content: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.workspace.abandon_confirm',
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.common.cancel'),
            ),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.workspace.abandon',
              ),
            ),
          ),
        ],
      ),
    );
    if (confirmed != true || !_veraCryptWorkspaceSnapshotIsCurrent(request)) {
      return;
    }
    final operationEpoch = veraCryptBeginSensitiveOperation();
    setState(() {
      veraCryptWorkspaceBusy = true;
      veraCryptWorkspaceStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.workspace.abandonning',
      );
    });
    try {
      final abandoned = await veraCryptWorkspaceManager.abandonIfSafe(
        manifest.workspaceId,
      );
      if (!_veraCryptWorkspaceSnapshotIsCurrent(
        request,
        expectedEpoch: operationEpoch,
      )) {
        return;
      }
      if (!abandoned) {
        setState(() {
          veraCryptWorkspaceBusy = false;
          veraCryptWorkspaceStatus = cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.workspace.indeterminate',
          );
        });
        return;
      }
      setState(veraCryptClearWorkspaceSelection);
    } on Object catch (error) {
      if (_veraCryptWorkspaceSnapshotIsCurrent(
        request,
        expectedEpoch: operationEpoch,
      )) {
        veraCryptShowWorkspaceError(
          'toolbox.crypto.veracrypt.workspace.abandon_failed',
          error,
        );
      }
    }
  }
}

mixin VeraCryptPageWorkspacePolicy<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  _VeraCryptWorkspaceOperationSnapshot
  _veraCryptCaptureWorkspaceOperationSnapshot() {
    final manifest = veraCryptWorkspaceManifest;
    return _VeraCryptWorkspaceOperationSnapshot(
      operationEpoch: veraCryptOperationEpoch,
      manifest: manifest,
      workspaceId: manifest?.workspaceId,
      generation: manifest?.generation,
      containerPath: veraCryptSelectedFilePath,
      writeCapability: veraCryptSelectedContainerWriteCapability,
      inspection: veraCryptResult,
      unlockResult: veraCryptUnlockResult,
      keyFile: veraCryptKeyFileInspection,
      volumeTarget: veraCryptVolumeTarget,
      pimText: veraCryptPimController.text,
      primaryCredentialConfigured: veraCryptPrimaryCredentialInput.configured,
      primaryCredentialGeneration:
          veraCryptPrimaryCredentialInput.selectionGeneration,
    );
  }

  bool _veraCryptWorkspaceSnapshotIsCurrent(
    _VeraCryptWorkspaceOperationSnapshot snapshot, {
    int? expectedEpoch,
  }) {
    final currentManifest = veraCryptWorkspaceManifest;
    return veraCryptIsOperationCurrent(
          expectedEpoch ?? snapshot.operationEpoch,
        ) &&
        identical(currentManifest, snapshot.manifest) &&
        currentManifest?.workspaceId == snapshot.workspaceId &&
        currentManifest?.generation == snapshot.generation &&
        veraCryptSelectedFilePath == snapshot.containerPath &&
        veraCryptSelectedContainerWriteCapability == snapshot.writeCapability &&
        identical(veraCryptResult, snapshot.inspection) &&
        identical(veraCryptUnlockResult, snapshot.unlockResult) &&
        identical(veraCryptKeyFileInspection, snapshot.keyFile) &&
        veraCryptVolumeTarget == snapshot.volumeTarget &&
        veraCryptPimController.text == snapshot.pimText &&
        veraCryptPrimaryCredentialInput.configured ==
            snapshot.primaryCredentialConfigured &&
        veraCryptPrimaryCredentialInput.selectionGeneration ==
            snapshot.primaryCredentialGeneration;
  }

  @override
  bool veraCryptRequireWritableContainer() {
    if (veraCryptCanWriteSelectedContainer) {
      return true;
    }
    veraCryptSetWorkspaceStatus(
      veraCryptSelectedFilePath == null
          ? 'toolbox.crypto.veracrypt.workspace.need_file'
          : 'toolbox.crypto.veracrypt.workspace.read_only_entry',
    );
    return false;
  }

  Future<void> veraCryptCloseFilesystemForWorkspaceCommit() async {
    final session = veraCryptFsSession;
    if (session != null && !session.isClosed) {
      await session.close();
    }
    if (mounted) {
      setState(() => veraCryptResetFilesystemState(closeSession: false));
    }
  }

  void veraCryptSetWorkspaceStatus(String key) {
    if (!mounted) {
      return;
    }
    setState(() => veraCryptWorkspaceStatus = cryptoToolText(context, key));
  }

  void veraCryptShowWorkspaceError(String key, Object error) {
    if (!mounted) {
      return;
    }
    setState(() {
      veraCryptWorkspaceBusy = false;
      veraCryptWorkspaceStatus = null;
      veraCryptError = cryptoToolText(
        context,
        key,
        params: <String, Object?>{
          'error': veraCryptFriendlyVeraCryptError(error),
        },
      );
    });
  }

  String veraCryptWorkspaceChangeStatusKey(
    ToolboxVeraCryptWorkspaceChangeStatus status,
  ) {
    return switch (status) {
      ToolboxVeraCryptWorkspaceChangeStatus.unchanged =>
        'toolbox.crypto.veracrypt.workspace.unchanged',
      ToolboxVeraCryptWorkspaceChangeStatus.dirty =>
        'toolbox.crypto.veracrypt.workspace.changed',
      ToolboxVeraCryptWorkspaceChangeStatus.missingStage =>
        'toolbox.crypto.veracrypt.workspace.missing_stage',
      ToolboxVeraCryptWorkspaceChangeStatus.expired =>
        'toolbox.crypto.veracrypt.workspace.expired',
    };
  }

  String veraCryptWorkspaceCommitStatusKey(
    ToolboxVeraCryptWorkspaceCommitStatus status,
  ) {
    return switch (status) {
      ToolboxVeraCryptWorkspaceCommitStatus.committed =>
        'toolbox.crypto.veracrypt.workspace.committed',
      ToolboxVeraCryptWorkspaceCommitStatus.unchanged =>
        'toolbox.crypto.veracrypt.workspace.unchanged',
      ToolboxVeraCryptWorkspaceCommitStatus.unlockFailed =>
        'toolbox.crypto.veracrypt.workspace.unlock_failed',
      ToolboxVeraCryptWorkspaceCommitStatus.conflict =>
        'toolbox.crypto.veracrypt.workspace.conflict',
      ToolboxVeraCryptWorkspaceCommitStatus.indeterminate =>
        'toolbox.crypto.veracrypt.workspace.indeterminate',
      ToolboxVeraCryptWorkspaceCommitStatus.cleanupPending =>
        'toolbox.crypto.veracrypt.workspace.cleanup_pending',
    };
  }

  bool veraCryptCommitAllowsPlaintextCleanup(
    ToolboxVeraCryptWorkspaceCommitStatus status,
  ) {
    return status == ToolboxVeraCryptWorkspaceCommitStatus.committed ||
        status == ToolboxVeraCryptWorkspaceCommitStatus.unchanged;
  }

  String _workspaceMimeType(String fileName) {
    final extension = fileName.split('.').last.toLowerCase();
    return switch (extension) {
      'txt' || 'md' || 'csv' || 'log' => 'text/plain',
      'json' => 'application/json',
      'pdf' => 'application/pdf',
      'png' => 'image/png',
      'jpg' || 'jpeg' => 'image/jpeg',
      'gif' => 'image/gif',
      'webp' => 'image/webp',
      _ => 'application/octet-stream',
    };
  }
}

final class _VeraCryptWorkspaceOperationSnapshot {
  const _VeraCryptWorkspaceOperationSnapshot({
    required this.operationEpoch,
    required this.manifest,
    required this.workspaceId,
    required this.generation,
    required this.containerPath,
    required this.writeCapability,
    required this.inspection,
    required this.unlockResult,
    required this.keyFile,
    required this.volumeTarget,
    required this.pimText,
    required this.primaryCredentialConfigured,
    required this.primaryCredentialGeneration,
  });

  final int operationEpoch;
  final ToolboxVeraCryptWorkspaceManifest? manifest;
  final String? workspaceId;
  final int? generation;
  final String? containerPath;
  final VeraCryptContainerWriteCapability writeCapability;
  final ToolboxVeraCryptInspectionResult? inspection;
  final ToolboxVeraCryptHeaderUnlockResult? unlockResult;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptVolumeTarget volumeTarget;
  final String pimText;
  final bool primaryCredentialConfigured;
  final int primaryCredentialGeneration;
}
