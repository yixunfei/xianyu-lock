import 'veracrypt_management_dialogs.dart';
import 'veracrypt_management_picker.dart';
import 'veracrypt_container_access.dart';
import 'veracrypt_page_base.dart';
import 'veracrypt_page_contracts.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_security_work.dart';

mixin VeraCryptPageManagement<TConfig extends VeraCryptPageConfig>
    on
        VeraCryptPageStateBase<TConfig>,
        VeraCryptPageManagementState<TConfig>,
        VeraCryptPageManagementExecution<TConfig> {
  @override
  Future<void> veraCryptImportFiles() async {
    final trace = veraCryptManagementDiagnostics.start('import-files');
    if (!_managementReady()) {
      trace.cancelled('management_preflight', reason: 'management_not_ready');
      return;
    }
    final snapshot = _captureManagementSnapshot();
    try {
      trace.event(phase: 'file_picker', status: 'opening');
      final files = await pickVeraCryptManagementFilesPurposeBound(
        interactionCoordinator: veraCryptOpenPickerCoordinator,
        purpose: 'veracrypt-management-import-files',
        allowMultiple: true,
        excludedContainerPath: veraCryptSelectedFilePath!,
        pickerForTesting: widget.openPickerForTesting,
        pickerTimeout: widget.openPickerTimeoutForTesting,
        adoptionTimeout: widget.openAdoptionTimeoutForTesting,
        trace: trace,
      );
      if (files == null ||
          files.isEmpty ||
          !mounted ||
          !_managementSnapshotIsCurrent(snapshot)) {
        trace.cancelled('file_picker');
        return;
      }
      trace.event(
        phase: 'file_picker',
        status: 'completed',
        data: <String, Object?>{'sourceCount': files.length},
      );
      trace.event(phase: 'conflict_policy', status: 'requesting');
      final policy = await showVeraCryptManagementConflictDialog(context);
      if (policy == null ||
          !mounted ||
          !_managementSnapshotIsCurrent(snapshot)) {
        trace.cancelled('conflict_policy');
        return;
      }
      trace.event(
        phase: 'conflict_policy',
        status: 'selected',
        data: <String, Object?>{'conflictPolicy': policy},
      );
      await _authorizeAndExecute(
        snapshot: snapshot,
        actionId: 'import-files',
        trace: trace,
        operation: (transaction, cancellationToken) => _importPickedFiles(
          transaction: transaction,
          cancellationToken: cancellationToken,
          parentDirectoryCluster: snapshot.parentDirectoryCluster,
          files: files,
          policy: policy,
          trace: trace,
        ),
      );
    } on Object catch (error) {
      trace.failed('import_preparation', error);
      _showPreparationError(error);
    }
  }

  @override
  Future<void> veraCryptImportFolder() async {
    final trace = veraCryptManagementDiagnostics.start('import-folder');
    if (!_managementReady()) {
      trace.cancelled('management_preflight', reason: 'management_not_ready');
      return;
    }
    final snapshot = _captureManagementSnapshot();
    try {
      trace.event(phase: 'folder_picker', status: 'opening');
      final plan = await pickVeraCryptManagementFolderPurposeBound(
        interactionCoordinator: veraCryptOpenPickerCoordinator,
        purpose: 'veracrypt-management-import-folder',
        excludedContainerPath: veraCryptSelectedFilePath!,
        trace: trace,
      );
      if (plan == null || !mounted || !_managementSnapshotIsCurrent(snapshot)) {
        trace.cancelled('folder_picker');
        return;
      }
      trace.event(
        phase: 'folder_picker',
        status: 'completed',
        data: <String, Object?>{
          'sourceCount': plan.files.length,
          'directoryCount': plan.relativeDirectories.length,
        },
      );
      trace.event(phase: 'conflict_policy', status: 'requesting');
      final policy = await showVeraCryptManagementConflictDialog(context);
      if (policy == null ||
          !mounted ||
          !_managementSnapshotIsCurrent(snapshot)) {
        trace.cancelled('conflict_policy');
        return;
      }
      trace.event(
        phase: 'conflict_policy',
        status: 'selected',
        data: <String, Object?>{'conflictPolicy': policy},
      );
      await _authorizeAndExecute(
        snapshot: snapshot,
        actionId: 'import-folder',
        trace: trace,
        operation: (transaction, cancellationToken) => _importFolderPlan(
          transaction: transaction,
          cancellationToken: cancellationToken,
          parentDirectoryCluster: snapshot.parentDirectoryCluster,
          plan: plan,
          policy: policy,
          trace: trace,
        ),
      );
    } on Object catch (error) {
      trace.failed('import_preparation', error);
      _showPreparationError(error);
    }
  }

  @override
  Future<void> veraCryptCreateFolder() async {
    final trace = veraCryptManagementDiagnostics.start('create-folder');
    if (!_managementReady()) {
      trace.cancelled('management_preflight', reason: 'management_not_ready');
      return;
    }
    final snapshot = _captureManagementSnapshot();
    trace.event(phase: 'name_prompt', status: 'opening');
    final name = await showVeraCryptManagementNameDialog(
      context: context,
      titleKey: 'toolbox.crypto.veracrypt.management.create_folder_title',
      actionKey: 'toolbox.crypto.veracrypt.management.create_folder',
    );
    if (name == null || !mounted || !_managementSnapshotIsCurrent(snapshot)) {
      trace.cancelled('name_prompt');
      return;
    }
    trace.event(phase: 'name_prompt', status: 'completed');
    await _authorizeAndExecute(
      snapshot: snapshot,
      actionId: 'create-folder',
      trace: trace,
      operation: (transaction, _) async {
        final result = await transaction.createDirectory(
          parentDirectoryCluster: snapshot.parentDirectoryCluster,
          name: name,
        );
        return _managementResultForMutation(result);
      },
    );
  }

  @override
  Future<void> veraCryptRenameSelectedEntry() async {
    final trace = veraCryptManagementDiagnostics.start('rename-entry');
    final entry = _mutableSelectedEntry();
    if (entry == null) {
      trace.cancelled('management_preflight', reason: 'entry_not_selected');
      return;
    }
    final snapshot = _captureManagementSnapshot(selectedEntry: entry);
    trace.event(phase: 'name_prompt', status: 'opening');
    final name = await showVeraCryptManagementNameDialog(
      context: context,
      titleKey: 'toolbox.crypto.veracrypt.management.rename_title',
      actionKey: 'toolbox.crypto.veracrypt.management.rename',
      initialValue: entry.displayName,
    );
    if (name == null ||
        name == entry.displayName ||
        !mounted ||
        !_managementSnapshotIsCurrent(snapshot)) {
      trace.cancelled('name_prompt');
      return;
    }
    trace.event(phase: 'name_prompt', status: 'completed');
    await _authorizeAndExecute(
      snapshot: snapshot,
      actionId: 'rename-entry',
      trace: trace,
      operation: (transaction, _) async {
        final result = await transaction.renameEntry(
          entry: entry,
          newName: name,
        );
        return _managementResultForMutation(result);
      },
    );
  }

  @override
  Future<void> veraCryptMoveSelectedEntry() async {
    final trace = veraCryptManagementDiagnostics.start('move-entry');
    final entry = _mutableSelectedEntry();
    final index = veraCryptFsDirectoryIndex;
    if (entry == null || index == null) {
      trace.cancelled('management_preflight', reason: 'entry_not_selected');
      return;
    }
    final destinations = _eligibleMoveDestinations(index, entry);
    if (destinations.isEmpty) {
      trace.cancelled('move_destination', reason: 'no_eligible_destination');
      _setManagementStatus(
        'toolbox.crypto.veracrypt.management.move_no_destination',
      );
      return;
    }
    final snapshot = _captureManagementSnapshot(selectedEntry: entry);
    final target = await showVeraCryptManagementMoveDialog(
      context: context,
      directories: destinations,
    );
    if (target == null || !mounted || !_managementSnapshotIsCurrent(snapshot)) {
      trace.cancelled('move_destination');
      return;
    }
    trace.event(phase: 'move_destination', status: 'selected');
    await _authorizeAndExecute(
      snapshot: snapshot,
      actionId: 'move-entry',
      trace: trace,
      operation: (transaction, _) async {
        final result = await transaction.moveEntry(
          entry: entry,
          targetDirectoryCluster: target.directoryCluster,
        );
        return _managementResultForMutation(result);
      },
    );
  }

  @override
  Future<void> veraCryptReplaceSelectedFile() async {
    final trace = veraCryptManagementDiagnostics.start('replace-file');
    final entry = _mutableSelectedEntry();
    if (entry == null || entry.isDirectory) {
      trace.cancelled('management_preflight', reason: 'file_not_selected');
      return;
    }
    final snapshot = _captureManagementSnapshot(selectedEntry: entry);
    try {
      trace.event(phase: 'file_picker', status: 'opening');
      final selected = await pickVeraCryptManagementFilesPurposeBound(
        interactionCoordinator: veraCryptOpenPickerCoordinator,
        purpose: 'veracrypt-management-replace-file',
        allowMultiple: false,
        excludedContainerPath: veraCryptSelectedFilePath!,
        pickerForTesting: widget.openPickerForTesting,
        pickerTimeout: widget.openPickerTimeoutForTesting,
        adoptionTimeout: widget.openAdoptionTimeoutForTesting,
        trace: trace,
      );
      if (selected == null ||
          selected.isEmpty ||
          !mounted ||
          !_managementSnapshotIsCurrent(snapshot)) {
        trace.cancelled('file_picker');
        return;
      }
      trace.event(
        phase: 'file_picker',
        status: 'completed',
        data: const <String, Object?>{'sourceCount': 1},
      );
      await _authorizeAndExecute(
        snapshot: snapshot,
        actionId: 'replace-file',
        trace: trace,
        operation: (transaction, cancellationToken) => _replaceFile(
          transaction: transaction,
          cancellationToken: cancellationToken,
          entry: entry,
          picked: selected.single,
          trace: trace,
        ),
      );
    } on Object catch (error) {
      trace.failed('replace_preparation', error);
      _showPreparationError(error);
    }
  }

  @override
  Future<void> veraCryptDeleteSelectedEntry() async {
    final trace = veraCryptManagementDiagnostics.start('delete-entry');
    final entry = _mutableSelectedEntry();
    final index = veraCryptFsDirectoryIndex;
    if (entry == null || index == null) {
      trace.cancelled('management_preflight', reason: 'entry_not_selected');
      return;
    }
    final recursive =
        entry.isDirectory &&
        index.childrenOfCluster(entry.firstCluster).isNotEmpty;
    final snapshot = _captureManagementSnapshot(selectedEntry: entry);
    final confirmed = await showVeraCryptManagementDeleteDialog(
      context: context,
      name: entry.displayName,
      directory: entry.isDirectory,
      recursive: recursive,
    );
    if (!confirmed || !mounted || !_managementSnapshotIsCurrent(snapshot)) {
      trace.cancelled('delete_confirmation');
      return;
    }
    trace.event(
      phase: 'delete_confirmation',
      status: 'confirmed',
      data: <String, Object?>{'recursive': recursive},
    );
    await _authorizeAndExecute(
      snapshot: snapshot,
      actionId: 'delete-entry',
      trace: trace,
      operation: (transaction, _) async {
        final result = await transaction.deleteEntry(
          entry: entry,
          recursive: recursive,
        );
        return _managementResultForMutation(result);
      },
    );
  }

  @override
  Future<void> veraCryptAcknowledgePendingMutations() async {
    final trace = veraCryptManagementDiagnostics.start('recover-journal');
    if (veraCryptPendingMutationCount <= 0 || !_managementReady()) {
      trace.cancelled('recovery_preflight', reason: 'no_recoverable_mutation');
      return;
    }
    final snapshot = _captureManagementSnapshot();
    final confirmed = await showVeraCryptPendingMutationAcknowledgementDialog(
      context: context,
      operationCount: veraCryptPendingMutationCount,
    );
    if (!confirmed || !mounted || !_managementSnapshotIsCurrent(snapshot)) {
      trace.cancelled('recovery_confirmation');
      return;
    }
    trace.event(
      phase: 'recovery_confirmation',
      status: 'confirmed',
      data: <String, Object?>{'pendingCount': veraCryptPendingMutationCount},
    );
    final credentials = await veraCryptCaptureCredentialResources();
    if (credentials == null || !_managementSnapshotIsCurrent(snapshot)) {
      credentials?.dispose();
      trace.cancelled('credential_capture');
      return;
    }
    try {
      await _executePendingRecovery(snapshot, credentials, trace);
    } finally {
      credentials.dispose();
    }
  }
}

mixin VeraCryptPageManagementExecution<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig>, VeraCryptPageManagementState<TConfig> {
  Future<void> _executePendingRecovery(
    _VeraCryptManagementSnapshot snapshot,
    VeraCryptUiCredential credentials,
    ToolboxVeraCryptManagementTrace trace,
  ) async {
    final epoch = veraCryptBeginSensitiveOperation();
    _beginManagementUi();
    try {
      trace.event(phase: 'browser_session_close', status: 'started');
      await _closeBrowserBeforeManagement();
      trace.event(phase: 'browser_session_close', status: 'completed');
      if (!_managementSnapshotIsCurrent(snapshot, expectedEpoch: epoch)) {
        trace.cancelled('operation_epoch', reason: 'snapshot_changed');
        return;
      }
      final execution = await veraCryptRunAdmittedVeraCryptFatIo(
        spec: buildVeraCryptUnlockWorkSpec(
          operationId: nextVeraCryptAdmissionOperationId('recover-journal'),
          pim: credentials.pim,
        ),
        body: (cancellationToken) => _runPendingRecoveryAndRefresh(
          snapshot: snapshot,
          credentials: credentials,
          cancellationToken: cancellationToken,
          trace: trace,
        ),
        disposeCancelledResult: (result) => result.refreshed?.session.close(),
      );
      if (!_managementSnapshotIsCurrent(snapshot, expectedEpoch: epoch)) {
        await execution.refreshed?.session.close();
        trace.cancelled('operation_epoch', reason: 'snapshot_changed');
        return;
      }
      _adoptRecoveryExecution(execution);
      trace.completed(
        data: <String, Object?>{
          'cleared': execution.recovery.cleared,
          'retained': execution.recovery.retained,
          'refreshFailed': execution.refreshFailed,
        },
      );
    } on Object catch (error) {
      trace.failed('recovery_execution', error);
      _showManagementExecutionError(error, epoch);
    } finally {
      if (mounted && veraCryptIsOperationCurrent(epoch)) {
        setState(() => veraCryptManagementBusy = false);
      }
    }
  }

  Future<_VeraCryptRecoveryExecution> _runPendingRecoveryAndRefresh({
    required _VeraCryptManagementSnapshot snapshot,
    required VeraCryptUiCredential credentials,
    required ToolboxVeraCryptCancellationToken cancellationToken,
    required ToolboxVeraCryptManagementTrace trace,
  }) async {
    cancellationToken.throwIfCancelled();
    final lease = await MethodChannelVeraCryptContainerAccess()
        .openExistingWritable(snapshot.containerPath);
    ToolboxVeraCryptUnlockedSession? verificationSession;
    late ToolboxVeraCryptRecoveryBatchResult recovery;
    try {
      final identity = await veraCryptManagementService
          .captureIdentityFromLease(lease);
      final opened = await veraCryptService.openReadOnlySessionFromLease(
        lease: lease,
        credential: credentials.credential,
        pim: credentials.pim,
        keyFile: snapshot.keyFile,
        volumeTarget: snapshot.volumeTarget,
        cancellationToken: cancellationToken,
      );
      verificationSession = opened.session;
      if (!opened.success || verificationSession == null) {
        throw ToolboxVeraCryptManagementOpenException(opened.status);
      }
      final pending = await veraCryptManagementRecovery.listPending(
        identity,
        trace: trace,
      );
      final verification = await ToolboxVeraCryptReadOnlyVerification.verify(
        session: verificationSession,
        lease: lease,
        identity: identity,
        records: pending.pending,
      );
      cancellationToken.throwIfCancelled();
      recovery = await veraCryptManagementRecovery.confirmVerifiedAndClear(
        identity: identity,
        operationIds: pending.pending.map((entry) => entry.operationId),
        verification: verification,
        trace: trace,
      );
    } finally {
      await verificationSession?.close();
      await lease.close();
    }
    try {
      final refreshed = await _refreshBrowser(
        snapshot: snapshot,
        credentials: credentials,
        cancellationToken: cancellationToken,
        trace: trace,
      );
      return _VeraCryptRecoveryExecution(
        recovery: recovery,
        refreshed: refreshed,
      );
    } on Object {
      return _VeraCryptRecoveryExecution(
        recovery: recovery,
        refreshFailed: true,
      );
    }
  }

  Future<void> _authorizeAndExecute({
    required _VeraCryptManagementSnapshot snapshot,
    required String actionId,
    required ToolboxVeraCryptManagementTrace trace,
    required _VeraCryptManagementOperation operation,
  }) async {
    if (!_managementSnapshotIsCurrent(snapshot)) {
      trace.cancelled('management_snapshot', reason: 'snapshot_changed');
      return;
    }
    VeraCryptUiCredential? credentials;
    try {
      trace.event(phase: 'credential_capture', status: 'started');
      credentials = await veraCryptCaptureCredentialResources();
      if (credentials == null || !_managementSnapshotIsCurrent(snapshot)) {
        trace.cancelled('credential_capture');
        return;
      }
      trace.event(phase: 'credential_capture', status: 'completed');
      await _executeManagement(
        snapshot: snapshot,
        actionId: actionId,
        credentials: credentials,
        operation: operation,
        trace: trace,
      );
    } finally {
      credentials?.dispose();
    }
  }

  Future<void> _executeManagement({
    required _VeraCryptManagementSnapshot snapshot,
    required String actionId,
    required VeraCryptUiCredential credentials,
    required _VeraCryptManagementOperation operation,
    required ToolboxVeraCryptManagementTrace trace,
  }) async {
    final epoch = veraCryptBeginSensitiveOperation();
    _beginManagementUi();
    try {
      trace.event(phase: 'browser_session_close', status: 'started');
      await _closeBrowserBeforeManagement();
      trace.event(phase: 'browser_session_close', status: 'completed');
      if (!_managementSnapshotIsCurrent(snapshot, expectedEpoch: epoch)) {
        trace.cancelled('operation_epoch', reason: 'snapshot_changed');
        return;
      }
      trace.event(phase: 'security_admission', status: 'started');
      final execution = await veraCryptRunAdmittedVeraCryptFatIo(
        spec: buildVeraCryptUnlockWorkSpec(
          operationId: nextVeraCryptAdmissionOperationId(actionId),
          pim: credentials.pim,
        ),
        body: (cancellationToken) => _runManagementAndRefresh(
          snapshot: snapshot,
          credentials: credentials,
          cancellationToken: cancellationToken,
          operation: operation,
          trace: trace,
        ),
        disposeCancelledResult: (result) => result.refreshed?.session.close(),
      );
      if (!_managementSnapshotIsCurrent(snapshot, expectedEpoch: epoch)) {
        await execution.refreshed?.session.close();
        trace.cancelled('operation_epoch', reason: 'snapshot_changed');
        return;
      }
      trace.event(phase: 'security_admission', status: 'completed');
      _adoptManagementExecution(execution);
      trace.completed(
        data: <String, Object?>{
          'committed': execution.result.committed,
          'skipped': execution.result.skipped,
          'cleanupPending': execution.result.cleanupPending,
          'refreshFailed': execution.refreshFailed,
        },
      );
    } on Object catch (error) {
      trace.failed('management_execution', error);
      _showManagementExecutionError(error, epoch);
    } finally {
      if (mounted && veraCryptIsOperationCurrent(epoch)) {
        setState(() => veraCryptManagementBusy = false);
      }
    }
  }

  Future<_VeraCryptManagementExecution> _runManagementAndRefresh({
    required _VeraCryptManagementSnapshot snapshot,
    required VeraCryptUiCredential credentials,
    required ToolboxVeraCryptCancellationToken cancellationToken,
    required _VeraCryptManagementOperation operation,
    required ToolboxVeraCryptManagementTrace trace,
  }) async {
    trace.event(phase: 'management_service', status: 'dispatching');
    final pendingWorkspace = await veraCryptWorkspaceManager
        .findPendingCommitForContainer(File(snapshot.containerPath));
    if (pendingWorkspace != null) {
      throw const ToolboxVeraCryptPendingMutationException(1);
    }
    final result = await veraCryptManagementService.run(
      request: ToolboxVeraCryptManagementRequest(
        containerPath: snapshot.containerPath,
        credential: credentials.credential,
        pim: credentials.pim,
        keyFile: snapshot.keyFile,
        volumeTarget: snapshot.volumeTarget,
        cancellationToken: cancellationToken,
      ),
      trace: trace,
      operation: (transaction) => operation(transaction, cancellationToken),
    );
    try {
      trace.event(phase: 'browser_refresh', status: 'started');
      final refreshed = await _refreshBrowser(
        snapshot: snapshot,
        credentials: credentials,
        cancellationToken: cancellationToken,
        trace: trace,
      );
      trace.event(phase: 'browser_refresh', status: 'completed');
      return _VeraCryptManagementExecution(
        result: result,
        refreshed: refreshed,
      );
    } on Object {
      trace.event(
        phase: 'browser_refresh',
        status: 'failed',
        level: ToolboxVeraCryptDiagnosticLevel.warning,
      );
      return _VeraCryptManagementExecution(result: result, refreshFailed: true);
    }
  }

  Future<_VeraCryptRefreshedBrowser> _refreshBrowser({
    required _VeraCryptManagementSnapshot snapshot,
    required VeraCryptUiCredential credentials,
    required ToolboxVeraCryptCancellationToken cancellationToken,
    required ToolboxVeraCryptManagementTrace trace,
  }) async {
    trace.event(phase: 'browser_session_reopen', status: 'started');
    final opened = await veraCryptService.openSession(
      file: File(snapshot.containerPath),
      credential: credentials.credential,
      pim: credentials.pim,
      keyFile: snapshot.keyFile,
      volumeTarget: snapshot.volumeTarget,
      cancellationToken: cancellationToken,
    );
    final session = opened.session;
    if (!opened.success || session == null) {
      throw ToolboxVeraCryptManagementOpenException(opened.status);
    }
    trace.event(phase: 'browser_session_reopen', status: 'completed');
    var transferred = false;
    try {
      final volume = await session.openFat32Volume(
        cancellationToken: cancellationToken,
      );
      trace.event(phase: 'browser_fat32_volume', status: 'opened');
      trace.event(phase: 'directory_index_rebuild', status: 'started');
      final index = await ToolboxVeraCryptDirectoryIndex.build(
        volume: volume,
        cancellationToken: cancellationToken,
      );
      final restored = _restoreDirectory(index, volume, snapshot.pathSegments);
      trace.event(
        phase: 'directory_index_rebuild',
        status: 'completed',
        data: <String, Object?>{
          'visibleEntryCount': restored.entries.length,
          'restoredDepth': restored.pathSegments.length,
        },
      );
      final result = _VeraCryptRefreshedBrowser(
        session: session,
        volume: volume,
        index: index,
        entries: restored.entries,
        pathSegments: restored.pathSegments,
        clusterStack: restored.clusterStack,
      );
      transferred = true;
      return result;
    } finally {
      if (!transferred) {
        await session.close();
      }
    }
  }

  _RestoredDirectory _restoreDirectory(
    ToolboxVeraCryptDirectoryIndex index,
    ToolboxVeraCryptFat32Volume volume,
    List<String> originalSegments,
  ) {
    final names = <String>[];
    final clusters = <int>[volume.rootCluster];
    final prefix = <String>[];
    for (final segment in originalSegments) {
      prefix.add(segment);
      final entry = index.find(prefix);
      if (entry == null || !entry.isDirectory) {
        break;
      }
      names.add(entry.displayName);
      clusters.add(entry.firstCluster);
    }
    return _RestoredDirectory(
      entries: index.childrenOfCluster(clusters.last),
      pathSegments: names,
      clusterStack: clusters,
    );
  }

  Future<ToolboxVeraCryptManagementResult> _importPickedFiles({
    required ToolboxVeraCryptManagementTransaction transaction,
    required ToolboxVeraCryptCancellationToken cancellationToken,
    required int parentDirectoryCluster,
    required List<VeraCryptManagementPickedFile> files,
    required ToolboxVeraCryptNameConflictPolicy policy,
    required ToolboxVeraCryptManagementTrace trace,
  }) async {
    var aggregate = _emptyManagementResult;
    for (final indexed in files.indexed) {
      try {
        final sourceIndex = indexed.$1;
        final picked = indexed.$2;
        cancellationToken.throwIfCancelled();
        final source = await ToolboxVeraCryptImportSource.bind(
          file: File(picked.absolutePath),
          name: picked.name,
          cancellationToken: cancellationToken,
          trace: trace,
          sourceIndex: sourceIndex,
        );
        final result = await veraCryptImportCoordinator.import(
          transaction: transaction,
          parentDirectoryCluster: parentDirectoryCluster,
          sources: <ToolboxVeraCryptImportSource>[source],
          conflictPolicy: policy,
        );
        aggregate = _combineManagementResults(aggregate, result);
      } on Object catch (error, stack) {
        Error.throwWithStackTrace(
          mergeVeraCryptPartialFailure(error, aggregate, indexed.$1),
          stack,
        );
      }
    }
    return aggregate;
  }

  Future<ToolboxVeraCryptManagementResult> _importFolderPlan({
    required ToolboxVeraCryptManagementTransaction transaction,
    required ToolboxVeraCryptCancellationToken cancellationToken,
    required int parentDirectoryCluster,
    required VeraCryptManagementFolderPlan plan,
    required ToolboxVeraCryptNameConflictPolicy policy,
    required ToolboxVeraCryptManagementTrace trace,
  }) async {
    var aggregate = await veraCryptImportCoordinator.import(
      transaction: transaction,
      parentDirectoryCluster: parentDirectoryCluster,
      sources: const <ToolboxVeraCryptImportSource>[],
      conflictPolicy: policy,
      relativeDirectories: plan.relativeDirectories,
    );
    for (final indexed in plan.files.indexed) {
      try {
        final sourceIndex = indexed.$1;
        final picked = indexed.$2;
        cancellationToken.throwIfCancelled();
        trace.event(
          phase: 'folder_source_revalidation',
          status: 'started',
          data: <String, Object?>{'sourceIndex': sourceIndex},
        );
        await validateVeraCryptManagementFolderSource(plan, picked);
        trace.event(
          phase: 'folder_source_revalidation',
          status: 'completed',
          data: <String, Object?>{'sourceIndex': sourceIndex},
        );
        final source = await ToolboxVeraCryptImportSource.bind(
          file: File(picked.absolutePath),
          name: picked.name,
          relativeParentSegments: picked.relativeParentSegments,
          cancellationToken: cancellationToken,
          trace: trace,
          sourceIndex: sourceIndex,
        );
        final result = await veraCryptImportCoordinator.import(
          transaction: transaction,
          parentDirectoryCluster: parentDirectoryCluster,
          sources: <ToolboxVeraCryptImportSource>[source],
          conflictPolicy: policy,
        );
        aggregate = _combineManagementResults(aggregate, result);
      } on Object catch (error, stack) {
        Error.throwWithStackTrace(
          mergeVeraCryptPartialFailure(error, aggregate, indexed.$1),
          stack,
        );
      }
    }
    return aggregate;
  }

  Future<ToolboxVeraCryptManagementResult> _replaceFile({
    required ToolboxVeraCryptManagementTransaction transaction,
    required ToolboxVeraCryptCancellationToken cancellationToken,
    required ToolboxVeraCryptFat32Entry entry,
    required VeraCryptManagementPickedFile picked,
    required ToolboxVeraCryptManagementTrace trace,
  }) async {
    final source = await ToolboxVeraCryptImportSource.bind(
      file: File(picked.absolutePath),
      name: picked.name,
      cancellationToken: cancellationToken,
      trace: trace,
      sourceIndex: 0,
    );
    try {
      final result = await transaction.replaceFile(
        entry: entry,
        source: source,
      );
      return _managementResultForMutation(result);
    } finally {
      await source.close();
    }
  }
}

mixin VeraCryptPageManagementState<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  void _adoptManagementExecution(_VeraCryptManagementExecution execution) {
    final refreshed = execution.refreshed;
    setState(() {
      veraCryptManagementBusy = false;
      veraCryptPendingMutationCount = 0;
      veraCryptResetFilesystemState(closeSession: false);
      if (refreshed != null) {
        _adoptRefreshedBrowserFields(refreshed);
      }
      veraCryptManagementStatus = cryptoToolText(
        context,
        execution.refreshFailed
            ? 'toolbox.crypto.veracrypt.management.completed_refresh_failed'
            : execution.result.cleanupPending
            ? 'toolbox.crypto.veracrypt.management.completed_cleanup_pending'
            : 'toolbox.crypto.veracrypt.management.completed',
        params: <String, Object?>{
          'committed': execution.result.committed,
          'skipped': execution.result.skipped,
        },
      );
    });
    veraCryptNotifyFileManagerChanged();
  }

  void _adoptRecoveryExecution(_VeraCryptRecoveryExecution execution) {
    final refreshed = execution.refreshed;
    final retained =
        execution.recovery.retained + execution.recovery.journalIssues.length;
    setState(() {
      veraCryptManagementBusy = false;
      veraCryptPendingMutationCount = retained;
      veraCryptResetFilesystemState(closeSession: false);
      if (refreshed != null) {
        _adoptRefreshedBrowserFields(refreshed);
      }
      veraCryptManagementStatus = cryptoToolText(
        context,
        execution.refreshFailed
            ? 'toolbox.crypto.veracrypt.management.recovery_refresh_failed'
            : retained > 0
            ? 'toolbox.crypto.veracrypt.management.recovery_retained'
            : 'toolbox.crypto.veracrypt.management.recovery_completed',
        params: <String, Object?>{
          'cleared': execution.recovery.cleared,
          'retained': retained,
        },
      );
    });
    veraCryptNotifyFileManagerChanged();
  }

  void _adoptRefreshedBrowserFields(_VeraCryptRefreshedBrowser refreshed) {
    veraCryptFsSession = refreshed.session;
    veraCryptFsVolume = refreshed.volume;
    veraCryptFsDirectoryIndex = refreshed.index;
    veraCryptFsCurrentEntries = refreshed.entries;
    veraCryptFsPathSegments
      ..add(
        cryptoToolText(context, 'toolbox.crypto.veracrypt.fs.breadcrumb_root'),
      )
      ..addAll(refreshed.pathSegments);
    veraCryptFsClusterStack.addAll(refreshed.clusterStack);
  }

  void _showManagementExecutionError(Object error, int epoch) {
    if (!mounted || !veraCryptIsOperationCurrent(epoch)) {
      return;
    }
    setState(() {
      veraCryptManagementBusy = false;
      if (error is ToolboxVeraCryptPendingMutationException) {
        veraCryptPendingMutationCount = error.operationCount;
      }
      veraCryptManagementStatus = cryptoToolText(
        context,
        _managementErrorKey(error),
        params: <String, Object?>{
          'committed': error is ToolboxVeraCryptPartialMutationException
              ? error.partialResult.committed
              : 0,
          'skipped': error is ToolboxVeraCryptPartialMutationException
              ? error.partialResult.skipped
              : 0,
          'count': error is ToolboxVeraCryptPendingMutationException
              ? error.operationCount
              : 0,
        },
      );
    });
    veraCryptNotifyFileManagerChanged();
  }

  String _managementErrorKey(Object error) {
    if (error is ToolboxVeraCryptPartialMutationException) {
      return 'toolbox.crypto.veracrypt.management.partial_failed';
    }
    if (error is VeraCryptWorkspaceInspectionException) {
      return 'toolbox.crypto.veracrypt.error.workspace_inspection';
    }
    if (error is ToolboxSecurityWorkCancelledException) {
      return 'toolbox.crypto.veracrypt.management.cancelled';
    }
    if (error is ToolboxVeraCryptPendingMutationException) {
      return 'toolbox.crypto.veracrypt.management.pending_blocked';
    }
    if (error is ToolboxVeraCryptFat32Exception) {
      return switch (error.code) {
        ToolboxVeraCryptFat32ErrorCode.commitIndeterminate =>
          'toolbox.crypto.veracrypt.error.indeterminate',
        ToolboxVeraCryptFat32ErrorCode.invalidName =>
          'toolbox.crypto.veracrypt.management.error_invalid_name',
        ToolboxVeraCryptFat32ErrorCode.nameConflict =>
          'toolbox.crypto.veracrypt.management.error_name_conflict',
        ToolboxVeraCryptFat32ErrorCode.directoryFull =>
          'toolbox.crypto.veracrypt.management.error_directory_full',
        ToolboxVeraCryptFat32ErrorCode.directoryNotEmpty =>
          'toolbox.crypto.veracrypt.management.error_directory_not_empty',
        ToolboxVeraCryptFat32ErrorCode.sourceChanged =>
          'toolbox.crypto.veracrypt.management.error_source_changed',
        ToolboxVeraCryptFat32ErrorCode.invalidMove =>
          'toolbox.crypto.veracrypt.management.error_invalid_move',
        _ => 'toolbox.crypto.veracrypt.management.failed',
      };
    }
    return 'toolbox.crypto.veracrypt.management.failed';
  }

  void _showPreparationError(Object error) {
    if (!mounted || error is ToolboxSecurityWorkCancelledException) {
      return;
    }
    setState(() {
      veraCryptManagementStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.management.source_invalid',
      );
    });
    veraCryptNotifyFileManagerChanged();
  }

  void _beginManagementUi() {
    setState(() {
      veraCryptManagementBusy = true;
      veraCryptManagementStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.management.working',
      );
      veraCryptError = null;
    });
    veraCryptNotifyFileManagerChanged();
  }

  Future<void> _closeBrowserBeforeManagement() async {
    final session = veraCryptFsSession;
    if (session != null && !session.isClosed) {
      await session.close();
    }
    if (mounted) {
      setState(() => veraCryptResetFilesystemState(closeSession: false));
    }
  }

  bool _managementReady() {
    if (!veraCryptCanWriteSelectedContainer) {
      _setManagementStatus(
        'toolbox.crypto.veracrypt.management.write_unavailable',
      );
      return false;
    }
    if (veraCryptManagementBusy ||
        veraCryptFsDirectoryIndex == null ||
        veraCryptFsClusterStack.isEmpty) {
      _setManagementStatus(
        'toolbox.crypto.veracrypt.management.open_filesystem_first',
      );
      return false;
    }
    return true;
  }

  ToolboxVeraCryptFat32Entry? _mutableSelectedEntry() {
    if (!_managementReady()) {
      return null;
    }
    final entry = veraCryptFsSelectedEntry;
    if (entry == null || entry.location == null || entry.isReadOnly) {
      _setManagementStatus(
        'toolbox.crypto.veracrypt.management.select_mutable_entry',
      );
      return null;
    }
    return entry;
  }

  _VeraCryptManagementSnapshot _captureManagementSnapshot({
    ToolboxVeraCryptFat32Entry? selectedEntry,
  }) {
    return _VeraCryptManagementSnapshot(
      operationEpoch: veraCryptOperationEpoch,
      containerPath: veraCryptSelectedFilePath!,
      inspection: veraCryptResult,
      unlockResult: veraCryptUnlockResult,
      keyFile: veraCryptKeyFileInspection,
      volumeTarget: veraCryptVolumeTarget,
      writeCapability: veraCryptSelectedContainerWriteCapability,
      parentDirectoryCluster: veraCryptFsClusterStack.last,
      selectedEntry: selectedEntry,
      pathSegments: List<String>.unmodifiable(veraCryptFsPathSegments.skip(1)),
    );
  }

  bool _managementSnapshotIsCurrent(
    _VeraCryptManagementSnapshot snapshot, {
    int? expectedEpoch,
  }) {
    return veraCryptIsOperationCurrent(
          expectedEpoch ?? snapshot.operationEpoch,
        ) &&
        veraCryptSelectedFilePath == snapshot.containerPath &&
        identical(veraCryptResult, snapshot.inspection) &&
        identical(veraCryptUnlockResult, snapshot.unlockResult) &&
        snapshot.unlockResult?.success == true &&
        identical(veraCryptKeyFileInspection, snapshot.keyFile) &&
        veraCryptVolumeTarget == snapshot.volumeTarget &&
        veraCryptSelectedContainerWriteCapability == snapshot.writeCapability &&
        (veraCryptFsClusterStack.isEmpty ||
            veraCryptFsClusterStack.last == snapshot.parentDirectoryCluster) &&
        (snapshot.selectedEntry == null ||
            identical(veraCryptFsSelectedEntry, snapshot.selectedEntry) ||
            (expectedEpoch != null &&
                veraCryptFsSession == null &&
                veraCryptFsClusterStack.isEmpty));
  }

  List<ToolboxVeraCryptDirectoryIndexNode> _eligibleMoveDestinations(
    ToolboxVeraCryptDirectoryIndex index,
    ToolboxVeraCryptFat32Entry entry,
  ) {
    final parent = entry.location!.directoryCluster;
    final sourceNode = entry.isDirectory
        ? index.directoryByCluster(entry.firstCluster)
        : null;
    return index.directories
        .where((node) {
          if (node.directoryCluster == parent) {
            return false;
          }
          final sourcePath = sourceNode?.pathSegments;
          if (sourcePath == null ||
              node.pathSegments.length < sourcePath.length) {
            return true;
          }
          for (var index = 0; index < sourcePath.length; index += 1) {
            if (node.pathSegments[index].toUpperCase() !=
                sourcePath[index].toUpperCase()) {
              return true;
            }
          }
          return false;
        })
        .toList(growable: false);
  }

  void _setManagementStatus(String key) {
    if (!mounted) {
      return;
    }
    setState(() => veraCryptManagementStatus = cryptoToolText(context, key));
    veraCryptNotifyFileManagerChanged();
  }
}

typedef _VeraCryptManagementOperation =
    Future<ToolboxVeraCryptManagementResult> Function(
      ToolboxVeraCryptManagementTransaction transaction,
      ToolboxVeraCryptCancellationToken cancellationToken,
    );

final class _VeraCryptManagementSnapshot {
  const _VeraCryptManagementSnapshot({
    required this.operationEpoch,
    required this.containerPath,
    required this.inspection,
    required this.unlockResult,
    required this.keyFile,
    required this.volumeTarget,
    required this.writeCapability,
    required this.parentDirectoryCluster,
    required this.selectedEntry,
    required this.pathSegments,
  });

  final int operationEpoch;
  final String containerPath;
  final ToolboxVeraCryptInspectionResult? inspection;
  final ToolboxVeraCryptHeaderUnlockResult? unlockResult;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptVolumeTarget volumeTarget;
  final VeraCryptContainerWriteCapability writeCapability;
  final int parentDirectoryCluster;
  final ToolboxVeraCryptFat32Entry? selectedEntry;
  final List<String> pathSegments;
}

final class _VeraCryptManagementExecution {
  const _VeraCryptManagementExecution({
    required this.result,
    this.refreshed,
    this.refreshFailed = false,
  });

  final ToolboxVeraCryptManagementResult result;
  final _VeraCryptRefreshedBrowser? refreshed;
  final bool refreshFailed;
}

final class _VeraCryptRecoveryExecution {
  const _VeraCryptRecoveryExecution({
    required this.recovery,
    this.refreshed,
    this.refreshFailed = false,
  });

  final ToolboxVeraCryptRecoveryBatchResult recovery;
  final _VeraCryptRefreshedBrowser? refreshed;
  final bool refreshFailed;
}

final class _VeraCryptRefreshedBrowser {
  const _VeraCryptRefreshedBrowser({
    required this.session,
    required this.volume,
    required this.index,
    required this.entries,
    required this.pathSegments,
    required this.clusterStack,
  });

  final ToolboxVeraCryptUnlockedSession session;
  final ToolboxVeraCryptFat32Volume volume;
  final ToolboxVeraCryptDirectoryIndex index;
  final List<ToolboxVeraCryptFat32Entry> entries;
  final List<String> pathSegments;
  final List<int> clusterStack;
}

final class _RestoredDirectory {
  const _RestoredDirectory({
    required this.entries,
    required this.pathSegments,
    required this.clusterStack,
  });

  final List<ToolboxVeraCryptFat32Entry> entries;
  final List<String> pathSegments;
  final List<int> clusterStack;
}

const ToolboxVeraCryptManagementResult _emptyManagementResult =
    ToolboxVeraCryptManagementResult(
      committed: 0,
      skipped: 0,
      cleanupPending: false,
    );

ToolboxVeraCryptManagementResult _managementResultForMutation(
  ToolboxVeraCryptFat32MutationResult mutation,
) {
  return ToolboxVeraCryptManagementResult(
    committed: mutation.committed ? 1 : 0,
    skipped: 0,
    cleanupPending: mutation.cleanupPending,
  );
}

ToolboxVeraCryptManagementResult _combineManagementResults(
  ToolboxVeraCryptManagementResult left,
  ToolboxVeraCryptManagementResult right,
) {
  return ToolboxVeraCryptManagementResult(
    committed: left.committed + right.committed,
    skipped: left.skipped + right.skipped,
    cleanupPending: left.cleanupPending || right.cleanupPending,
  );
}
