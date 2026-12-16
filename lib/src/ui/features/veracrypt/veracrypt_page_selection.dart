import 'veracrypt_page_base.dart';
import 'veracrypt_management_admission.dart';
import 'veracrypt_page_create_destination.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_source_picker.dart';

mixin VeraCryptPageSelection<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  Future<void> veraCryptPickContainer() async {
    final pickerTrustEpoch = veraCryptOpenPickerTrustEpoch;
    var operationEpoch = veraCryptOperationEpoch;
    setState(() {
      veraCryptBusy = true;
      veraCryptError = null;
    });
    try {
      final file = await pickVeraCryptOpenFilePurposeBound(
        interactionCoordinator: veraCryptOpenPickerCoordinator,
        purpose: 'veracrypt-container-open',
        pickerForTesting: widget.openPickerForTesting,
        pickerTimeout: widget.openPickerTimeoutForTesting,
        adoptionTimeout: widget.openAdoptionTimeoutForTesting,
      );
      if (file == null) {
        if (veraCryptIsOpenPickerTrustCurrent(pickerTrustEpoch)) {
          setState(() => veraCryptBusy = false);
        }
        return;
      }
      if (!veraCryptIsOpenPickerTrustCurrent(pickerTrustEpoch)) {
        return;
      }
      operationEpoch = veraCryptBeginSensitiveOperation();
      final inspection = await veraCryptService.inspectFile(
        file: File(file.path),
        fileName: file.name,
        fileSize: file.size,
      );
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      await veraCryptWorkspaceStartupCleanup;
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      final pendingJournal = file.writeCapability.allowsInPlaceWrite
          ? await veraCryptWorkspaceManager.findPendingCommitForContainer(
              File(file.path),
            )
          : null;
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      final managementAdmission = await _inspectManagementAdmission(file);
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      _adoptPickedContainer(
        file: file,
        inspection: inspection,
        pendingJournal: pendingJournal,
        managementAdmission: managementAdmission,
      );
    } on ToolboxSecurityWorkCancelledException {
      return;
    } on Object catch (error) {
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        veraCryptError = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.pick_failed',
          params: <String, Object?>{
            'error': veraCryptFriendlyVeraCryptError(error),
          },
        );
        veraCryptBusy = false;
      });
    }
  }

  void _adoptPickedContainer({
    required VeraCryptOpenFileDescriptor file,
    required ToolboxVeraCryptInspectionResult inspection,
    required ToolboxVeraCryptWorkspaceManifest? pendingJournal,
    required VeraCryptManagementAdmission managementAdmission,
  }) {
    final previousWorkspace = veraCryptWorkspaceManifest;
    if (previousWorkspace != null &&
        previousWorkspace.workspaceId != pendingJournal?.workspaceId) {
      unawaited(
        veraCryptWorkspaceManager
            .abandonIfSafe(previousWorkspace.workspaceId)
            .then<void>((_) {}, onError: (Object _, StackTrace _) {}),
      );
    }
    setState(() {
      veraCryptResult = inspection;
      veraCryptUnlockResult = null;
      veraCryptDataProbeResult = null;
      veraCryptSelectedFilePath = file.path;
      veraCryptSelectedFileName = file.name;
      veraCryptSelectedContainerWriteCapability =
          managementAdmission.writeCapability;
      veraCryptResetFilesystemState();
      veraCryptClearWorkspaceSelection();
      veraCryptPendingMutationCount = managementAdmission.pendingCount;
      veraCryptManagementAdmissionFailure = managementAdmission.failure;
      veraCryptManagementStatus = managementAdmission.pendingCount > 0
          ? cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.management.pending_blocked',
              params: <String, Object?>{
                'count': managementAdmission.pendingCount,
              },
            )
          : null;
      if (pendingJournal != null) {
        veraCryptWorkspaceBoundContainer = file.path;
        veraCryptWorkspaceManifest = pendingJournal;
        veraCryptWorkspaceChangeStatus =
            ToolboxVeraCryptWorkspaceChangeStatus.dirty;
        veraCryptWorkspaceStatus = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.workspace.indeterminate',
        );
      }
      veraCryptBusy = false;
    });
  }

  Future<VeraCryptManagementAdmission> _inspectManagementAdmission(
    VeraCryptOpenFileDescriptor file,
  ) => inspectVeraCryptManagementAdmission(
    containerPath: file.path,
    writeCapability: file.writeCapability,
    captureIdentity: veraCryptManagementService.captureIdentity,
    listPending: veraCryptManagementRecovery.listPending,
  );

  @override
  Future<void> veraCryptPickCreateSourceFile() =>
      _pickCreateSourceFile(forHiddenVolume: false);

  @override
  Future<void> veraCryptPickHiddenCreateSourceFile() =>
      _pickCreateSourceFile(forHiddenVolume: true);

  Future<void> _pickCreateSourceFile({required bool forHiddenVolume}) async {
    final pickerTrustEpoch = veraCryptOpenPickerTrustEpoch;
    var operationEpoch = veraCryptOperationEpoch;
    setState(() {
      veraCryptCreateBusy = true;
      veraCryptCreateStatus = null;
    });
    try {
      final selection = await pickVeraCryptCreateSourcesPurposeBound(
        interactionCoordinator: veraCryptOpenPickerCoordinator,
        purpose: forHiddenVolume
            ? 'veracrypt-hidden-create-source-open'
            : 'veracrypt-create-source-open',
        pickerForTesting: widget.openPickerForTesting,
        pickerTimeout: widget.openPickerTimeoutForTesting,
        adoptionTimeout: widget.openAdoptionTimeoutForTesting,
      );
      if (selection == null) {
        if (veraCryptIsOpenPickerTrustCurrent(pickerTrustEpoch)) {
          setState(() => veraCryptCreateBusy = false);
        }
        return;
      }
      if (!veraCryptIsOpenPickerTrustCurrent(pickerTrustEpoch)) {
        selection.disposeSensitive();
        return;
      }
      operationEpoch = veraCryptBeginSensitiveOperation();
      final sources = selection.sources;
      if (sources.isEmpty) {
        setState(() {
          veraCryptCreateBusy = false;
          if (forHiddenVolume) {
            veraCryptDisposeHiddenCreateSources();
          } else {
            veraCryptDisposeCreateSources();
          }
          veraCryptCreateStatus = cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.create.source_path_unavailable',
          );
        });
        return;
      }
      setState(() {
        if (forHiddenVolume) {
          veraCryptDisposeHiddenCreateSources();
          veraCryptHiddenCreateSources = sources;
        } else {
          veraCryptDisposeCreateSources();
          veraCryptCreateSources = sources;
        }
        if (!forHiddenVolume &&
            veraCryptCreateDestination == null &&
            veraCryptCreateFileNameController.text ==
                'veracrypt_container.hc') {
          final suggestedName = suggestedVeraCryptCreateFileName(sources);
          veraCryptSuppressCreateFileNameListener = true;
          veraCryptCreateFileNameController.value = TextEditingValue(
            text: suggestedName,
            selection: TextSelection.collapsed(offset: suggestedName.length),
          );
          veraCryptSuppressCreateFileNameListener = false;
        }
        veraCryptCreateBusy = false;
        veraCryptCreateStatus = selection.selectedCount == sources.length
            ? null
            : cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.create.source_path_unavailable',
              );
      });
    } on ToolboxSecurityWorkCancelledException {
      return;
    } on Object catch (error) {
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        veraCryptCreateBusy = false;
        veraCryptCreateStatus = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.create.failed',
          params: <String, Object?>{
            'error': veraCryptFriendlyVeraCryptError(error),
          },
        );
      });
    }
  }
}
