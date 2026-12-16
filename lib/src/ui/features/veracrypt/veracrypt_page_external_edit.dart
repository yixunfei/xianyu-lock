import 'veracrypt_container_access.dart';
import 'veracrypt_external_editor_interaction.dart';
import 'veracrypt_page_base.dart';
import 'veracrypt_page_contracts.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_page_workspace.dart';

const Duration _veraCryptExternalEditorFocusTransferTimeout = Duration(
  seconds: 5,
);

mixin VeraCryptPageExternalEdit<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig>, VeraCryptPageWorkspace<TConfig> {
  @override
  Future<void> veraCryptOpenWorkspaceEditor() async {
    if (!veraCryptWorkspaceMatchesSelection()) return;
    if (!veraCryptRequireWritableContainer()) {
      return;
    }
    final manifest = veraCryptWorkspaceManifest;
    final containerPath = veraCryptSelectedFilePath;
    final writeCapability = veraCryptSelectedContainerWriteCapability;
    if (manifest == null || containerPath == null) {
      return;
    }
    final operationEpoch = veraCryptOperationEpoch;
    if (!mounted ||
        !veraCryptIsOperationCurrent(operationEpoch) ||
        !identical(veraCryptWorkspaceManifest, manifest) ||
        veraCryptSelectedFilePath != containerPath ||
        veraCryptSelectedContainerWriteCapability != writeCapability ||
        !veraCryptCanWriteSelectedContainer) {
      return;
    }
    final interaction = veraCryptExternalEditorCoordinator.tryBegin();
    if (interaction == null) {
      veraCryptSetWorkspaceStatus(
        'toolbox.crypto.veracrypt.workspace.editor_unavailable',
      );
      return;
    }
    setState(() {
      veraCryptWorkspaceBusy = true;
      veraCryptWorkspaceStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.workspace.opening_editor',
      );
    });
    _scheduleExternalEditorFocusTransferTimeout(interaction);
    try {
      final opened = await veraCryptWorkspaceManager.openExternalEditor(
        manifest.workspaceId,
      );
      final interactionWasCurrent = veraCryptExternalEditorCoordinator
          .isCurrent(interaction);
      final disposition = veraCryptExternalEditorCoordinator.markOpenResult(
        interaction,
        opened: opened,
      );
      if (!mounted || !interactionWasCurrent) {
        return;
      }
      if (!opened) {
        veraCryptClearExternalEditorTracking();
        if (!veraCryptExternalEditorCoordinator.hostReady) {
          veraCryptInvalidateVeraCryptForSecurityBoundary();
          return;
        }
      }
      setState(() {
        veraCryptWorkspaceBusy = false;
        veraCryptWorkspaceStatus = cryptoToolText(
          context,
          opened
              ? 'toolbox.crypto.veracrypt.workspace.editor_opened'
              : 'toolbox.crypto.veracrypt.workspace.editor_unavailable',
        );
      });
      if (disposition ==
          VeraCryptExternalEditorBoundaryDisposition.controlledReturn) {
        _cancelExternalEditorFocusTransferTimeout();
        unawaited(veraCryptSynchronizeExternalEditOnResume());
      }
    } on Object catch (error) {
      if (veraCryptExternalEditorCoordinator.isCurrent(interaction)) {
        veraCryptExternalEditorCoordinator.markOpenResult(
          interaction,
          opened: false,
        );
        veraCryptClearExternalEditorTracking();
        if (!veraCryptExternalEditorCoordinator.hostReady) {
          veraCryptInvalidateVeraCryptForSecurityBoundary();
          return;
        }
        veraCryptShowWorkspaceError(
          'toolbox.crypto.veracrypt.workspace.editor_failed',
          error,
        );
      }
    }
  }

  @override
  Future<void> veraCryptRevealWorkspaceLocation() async {
    if (!veraCryptWorkspaceMatchesSelection()) return;
    final manifest = veraCryptWorkspaceManifest;
    if (manifest == null || veraCryptWorkspaceBusy) {
      return;
    }
    final interaction = veraCryptWorkspaceLocationCoordinator.tryBegin();
    if (interaction == null) {
      veraCryptSetWorkspaceStatus(
        'toolbox.crypto.veracrypt.workspace.location_unavailable',
      );
      return;
    }
    _scheduleWorkspaceLocationFocusTransferTimeout(interaction);
    try {
      final revealed = await veraCryptWorkspaceManager.revealWorkspaceLocation(
        manifest.workspaceId,
      );
      final interactionWasCurrent = veraCryptWorkspaceLocationCoordinator
          .isCurrent(interaction);
      final disposition = veraCryptWorkspaceLocationCoordinator.markOpenResult(
        interaction,
        opened: revealed,
      );
      if (!mounted ||
          !interactionWasCurrent ||
          !identical(veraCryptWorkspaceManifest, manifest)) {
        return;
      }
      if (!revealed && !veraCryptWorkspaceLocationCoordinator.hostReady) {
        veraCryptInvalidateVeraCryptForSecurityBoundary();
        return;
      }
      veraCryptSetWorkspaceStatus(
        revealed
            ? 'toolbox.crypto.veracrypt.workspace.location_opened'
            : 'toolbox.crypto.veracrypt.workspace.location_unavailable',
      );
      if (disposition ==
          VeraCryptExternalEditorBoundaryDisposition.controlledReturn) {
        _cancelWorkspaceLocationFocusTransferTimeout();
      }
    } on Object catch (error) {
      if (veraCryptWorkspaceLocationCoordinator.isCurrent(interaction)) {
        veraCryptWorkspaceLocationCoordinator.markOpenResult(
          interaction,
          opened: false,
        );
        _cancelWorkspaceLocationFocusTransferTimeout();
        if (!veraCryptWorkspaceLocationCoordinator.hostReady) {
          veraCryptInvalidateVeraCryptForSecurityBoundary();
          return;
        }
        veraCryptShowWorkspaceError(
          'toolbox.crypto.veracrypt.workspace.location_failed',
          error,
        );
      }
    }
  }

  @override
  Future<void> veraCryptSynchronizeExternalEditOnResume() async {
    if (!veraCryptRequireWritableContainer()) {
      veraCryptClearExternalEditorTracking();
      return;
    }
    final pending = _capturePendingExternalEdit();
    if (pending == null) {
      return;
    }
    final credentials = await veraCryptCaptureCredentialResources();
    if (credentials == null || !_pendingExternalEditIsCurrent(pending)) {
      credentials?.dispose();
      veraCryptClearExternalEditorTracking();
      return;
    }
    final operationEpoch = veraCryptBeginSensitiveOperation();
    setState(() {
      veraCryptWorkspaceBusy = true;
      veraCryptWorkspaceStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.workspace.checking',
      );
    });
    try {
      await veraCryptWorkspaceManager.extendLifetime(
        pending.manifest.workspaceId,
      );
      if (!_pendingExternalEditIsCurrent(
        pending,
        expectedEpoch: operationEpoch,
      )) {
        return;
      }
      final changed = await veraCryptWorkspaceManager.detectChanges(
        pending.manifest.workspaceId,
      );
      if (!_pendingExternalEditIsCurrent(
        pending,
        expectedEpoch: operationEpoch,
      )) {
        return;
      }
      if (changed.status != ToolboxVeraCryptWorkspaceChangeStatus.dirty) {
        await _finishUnchangedExternalEdit(
          pending,
          changed.status,
          operationEpoch,
        );
        return;
      }
      await _commitPendingExternalEdit(
        pending: pending,
        credentials: credentials,
        operationEpoch: operationEpoch,
      );
    } on Object catch (error) {
      if (_pendingExternalEditIsCurrent(
        pending,
        expectedEpoch: operationEpoch,
      )) {
        veraCryptShowWorkspaceError(
          'toolbox.crypto.veracrypt.workspace.commit_failed',
          error,
        );
      }
    } finally {
      credentials.dispose();
    }
  }

  _VeraCryptPendingExternalEdit? _capturePendingExternalEdit() {
    final manifest = veraCryptWorkspaceManifest;
    final containerPath = veraCryptSelectedFilePath;
    if (manifest == null ||
        containerPath == null ||
        !veraCryptWorkspaceMatchesSelection() ||
        !veraCryptCanWriteSelectedContainer) {
      veraCryptClearExternalEditorTracking();
      return null;
    }
    return _VeraCryptPendingExternalEdit(
      operationEpoch: veraCryptOperationEpoch,
      manifest: manifest,
      workspaceId: manifest.workspaceId,
      generation: manifest.generation,
      containerPath: containerPath,
      writeCapability: veraCryptSelectedContainerWriteCapability,
      keyFile: veraCryptKeyFileInspection,
    );
  }

  bool _pendingExternalEditIsCurrent(
    _VeraCryptPendingExternalEdit pending, {
    int? expectedEpoch,
  }) {
    final currentManifest = veraCryptWorkspaceManifest;
    return veraCryptIsOperationCurrent(
          expectedEpoch ?? pending.operationEpoch,
        ) &&
        identical(currentManifest, pending.manifest) &&
        currentManifest?.workspaceId == pending.workspaceId &&
        currentManifest?.generation == pending.generation &&
        veraCryptSelectedFilePath == pending.containerPath &&
        veraCryptWorkspaceBoundContainer == pending.containerPath &&
        currentManifest?.volumeTarget == veraCryptVolumeTarget &&
        (veraCryptFsSelectedEntry == null ||
            veraCryptWorkspaceMatchesSelection()) &&
        veraCryptSelectedContainerWriteCapability == pending.writeCapability &&
        pending.writeCapability.allowsInPlaceWrite &&
        identical(veraCryptKeyFileInspection, pending.keyFile);
  }

  @override
  void veraCryptClearExternalEditorTracking() {
    _cancelExternalEditorFocusTransferTimeout();
    veraCryptExternalEditorCoordinator.reset();
  }

  @override
  void veraCryptClearWorkspaceLocationTracking() {
    _cancelWorkspaceLocationFocusTransferTimeout();
    veraCryptWorkspaceLocationCoordinator.reset();
  }

  void _scheduleExternalEditorFocusTransferTimeout(
    VeraCryptExternalEditorInteraction interaction,
  ) {
    _cancelExternalEditorFocusTransferTimeout();
    veraCryptExternalEditorFocusTransferTimer = Timer(
      _veraCryptExternalEditorFocusTransferTimeout,
      () {
        if (!veraCryptExternalEditorCoordinator.expireFocusTransfer(
          interaction,
        )) {
          return;
        }
        veraCryptClearExternalEditorTracking();
        if (!mounted) {
          return;
        }
        setState(() {
          veraCryptWorkspaceBusy = false;
          veraCryptWorkspaceStatus = cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.workspace.editor_unavailable',
          );
        });
      },
    );
  }

  void _cancelExternalEditorFocusTransferTimeout() {
    veraCryptExternalEditorFocusTransferTimer?.cancel();
    veraCryptExternalEditorFocusTransferTimer = null;
  }

  void _scheduleWorkspaceLocationFocusTransferTimeout(
    VeraCryptExternalEditorInteraction interaction,
  ) {
    _cancelWorkspaceLocationFocusTransferTimeout();
    veraCryptWorkspaceLocationFocusTransferTimer = Timer(
      _veraCryptExternalEditorFocusTransferTimeout,
      () {
        if (!veraCryptWorkspaceLocationCoordinator.expireFocusTransfer(
          interaction,
        )) {
          return;
        }
        _cancelWorkspaceLocationFocusTransferTimeout();
        if (mounted) {
          veraCryptSetWorkspaceStatus(
            'toolbox.crypto.veracrypt.workspace.location_unavailable',
          );
        }
      },
    );
  }

  void _cancelWorkspaceLocationFocusTransferTimeout() {
    veraCryptWorkspaceLocationFocusTransferTimer?.cancel();
    veraCryptWorkspaceLocationFocusTransferTimer = null;
  }

  Future<void> _finishUnchangedExternalEdit(
    _VeraCryptPendingExternalEdit pending,
    ToolboxVeraCryptWorkspaceChangeStatus status,
    int operationEpoch,
  ) async {
    await veraCryptWorkspaceManager.abandon(pending.workspaceId);
    if (!_pendingExternalEditIsCurrent(
      pending,
      expectedEpoch: operationEpoch,
    )) {
      return;
    }
    setState(() {
      veraCryptClearWorkspaceSelection();
      veraCryptWorkspaceStatus = cryptoToolText(
        context,
        veraCryptWorkspaceChangeStatusKey(status),
      );
    });
  }

  Future<void> _commitPendingExternalEdit({
    required _VeraCryptPendingExternalEdit pending,
    required VeraCryptUiCredential credentials,
    required int operationEpoch,
  }) async {
    if (!veraCryptRequireWritableContainer() ||
        !_pendingExternalEditIsCurrent(
          pending,
          expectedEpoch: operationEpoch,
        )) {
      return;
    }
    await veraCryptCloseFilesystemForWorkspaceCommit();
    if (!_pendingExternalEditIsCurrent(
      pending,
      expectedEpoch: operationEpoch,
    )) {
      return;
    }
    final cancellation = veraCryptRegisterFatIoOperation();
    try {
      final result = await veraCryptWorkspaceManager.commit(
        workspaceId: pending.workspaceId,
        containerFile: File(pending.containerPath),
        credential: credentials.credential,
        pim: credentials.pim,
        keyFile: pending.keyFile,
        cancellationToken: cancellation.service,
      );
      if (!_pendingExternalEditIsCurrent(
        pending,
        expectedEpoch: operationEpoch,
      )) {
        return;
      }
      if (veraCryptCommitAllowsPlaintextCleanup(result.status)) {
        await veraCryptWorkspaceManager.abandon(pending.workspaceId);
        if (!_pendingExternalEditIsCurrent(
          pending,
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
      });
    } finally {
      veraCryptFinishFatIoOperation(cancellation);
    }
  }
}

final class _VeraCryptPendingExternalEdit {
  const _VeraCryptPendingExternalEdit({
    required this.operationEpoch,
    required this.manifest,
    required this.workspaceId,
    required this.generation,
    required this.containerPath,
    required this.writeCapability,
    required this.keyFile,
  });

  final int operationEpoch;
  final ToolboxVeraCryptWorkspaceManifest manifest;
  final String workspaceId;
  final int generation;
  final String containerPath;
  final VeraCryptContainerWriteCapability writeCapability;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
}
