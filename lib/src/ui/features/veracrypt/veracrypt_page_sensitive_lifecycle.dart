import 'veracrypt_container_access.dart';
import 'veracrypt_page_base.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_security_work.dart';
import 'veracrypt_source_picker.dart';

mixin VeraCryptPageSensitiveLifecycle<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  void veraCryptInvalidateVeraCryptForSecurityBoundary({
    bool preserveSavePickerInteraction = false,
    bool preserveOpenPickerInteraction = false,
  }) {
    final hadSensitiveState =
        veraCryptHiddenCreatePimController.text.isNotEmpty ||
        veraCryptCreateDestination != null ||
        veraCryptCreateFileNameController.text != 'veracrypt_container.hc' ||
        veraCryptPimController.text.isNotEmpty ||
        veraCryptSelectedFilePath != null ||
        veraCryptCreateSources.isNotEmpty ||
        veraCryptHiddenCreateSources.isNotEmpty ||
        veraCryptKeyFileInspection != null ||
        veraCryptHiddenCreateKeyFileInspection != null ||
        veraCryptUnlockResult != null ||
        veraCryptDataProbeResult != null ||
        veraCryptPreparedSession != null ||
        veraCryptFsSession != null ||
        veraCryptFsSelectedFileReady;
    if (!mounted) {
      veraCryptInvalidateSensitiveState(
        clearCredentials: true,
        clearKeyFile: true,
        preserveSavePickerInteraction: preserveSavePickerInteraction,
        preserveOpenPickerInteraction: preserveOpenPickerInteraction,
      );
      return;
    }
    setState(() {
      veraCryptInvalidateSensitiveState(
        clearCredentials: true,
        clearKeyFile: true,
        preserveSavePickerInteraction: preserveSavePickerInteraction,
        preserveOpenPickerInteraction: preserveOpenPickerInteraction,
      );
      if (hadSensitiveState) {
        veraCryptError = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.lifecycle_locked',
        );
      }
    });
  }

  @override
  bool veraCryptIsOperationCurrent(int epoch) =>
      mounted && epoch == veraCryptOperationEpoch;

  @override
  bool veraCryptIsOpenPickerTrustCurrent(int epoch) =>
      mounted && epoch == veraCryptOpenPickerTrustEpoch;

  @override
  void veraCryptCancelOpenPickerInteraction() {
    veraCryptOpenPickerTrustEpoch += 1;
    veraCryptOpenPickerCoordinator.reset();
  }

  @override
  int veraCryptBeginSensitiveOperation() {
    veraCryptCancelOpenPickerInteraction();
    veraCryptCancelSavePickerInteraction();
    veraCryptCancelActiveKdfOperation();
    veraCryptCancelActiveFatIoOperation();
    veraCryptActiveCreateOperation?.cancel();
    veraCryptActiveCreateOperation = null;
    veraCryptOperationEpoch += 1;
    return veraCryptOperationEpoch;
  }

  @override
  int veraCryptBeginSaveOperation() {
    veraCryptSaveOperationEpoch += 1;
    return veraCryptSaveOperationEpoch;
  }

  @override
  bool veraCryptIsSaveOperationCurrent(int epoch) =>
      mounted && epoch == veraCryptSaveOperationEpoch;

  @override
  void veraCryptCancelSavePickerInteraction() {
    veraCryptCancelProviderExport?.call();
    veraCryptCancelProviderExport = null;
    veraCryptSaveOperationEpoch += 1;
    veraCryptSavePickerCoordinator.reset();
  }

  @override
  VeraCryptKdfCancellation veraCryptRegisterKdfOperation() {
    final token = VeraCryptKdfCancellation();
    veraCryptActiveKdfCancellation = token;
    return token;
  }

  @override
  void veraCryptFinishKdfOperation(VeraCryptKdfCancellation? token) {
    if (identical(veraCryptActiveKdfCancellation, token)) {
      veraCryptActiveKdfCancellation = null;
    }
  }

  @override
  void veraCryptCancelActiveKdfOperation() {
    final token = veraCryptActiveKdfCancellation;
    veraCryptActiveKdfCancellation = null;
    token?.cancel();
  }

  @override
  VeraCryptFatIoCancellation veraCryptRegisterFatIoOperation() {
    final token = VeraCryptFatIoCancellation();
    veraCryptActiveFatIoCancellation = token;
    return token;
  }

  @override
  void veraCryptFinishFatIoOperation(VeraCryptFatIoCancellation? token) {
    if (identical(veraCryptActiveFatIoCancellation, token)) {
      veraCryptActiveFatIoCancellation = null;
    }
  }

  @override
  void veraCryptCancelActiveFatIoOperation() {
    final token = veraCryptActiveFatIoCancellation;
    veraCryptActiveFatIoCancellation = null;
    token?.cancel();
  }

  @override
  Future<T> veraCryptRunAdmittedVeraCryptFatIo<T>({
    required ToolboxSecurityWorkSpec spec,
    required FutureOr<T> Function(
      ToolboxVeraCryptCancellationToken cancellationToken,
    )
    body,
    FutureOr<void> Function(T result)? disposeCancelledResult,
  }) async {
    final cancellation = veraCryptRegisterFatIoOperation();
    try {
      return await scheduleVeraCryptSecurityWork<T>(
        controller: veraCryptAdmissionController,
        spec: spec,
        cancellationToken: cancellation.admission,
        body: () {
          cancellation.service.throwIfCancelled();
          return body(cancellation.service);
        },
        disposeCancelledResult: disposeCancelledResult,
      );
    } finally {
      veraCryptFinishFatIoOperation(cancellation);
    }
  }

  @override
  void veraCryptInvalidateSensitiveState({
    required bool clearCredentials,
    required bool clearKeyFile,
    bool preserveSavePickerInteraction = false,
    bool preserveOpenPickerInteraction = false,
  }) {
    veraCryptCredential.memoryConsent.clearWorkspace();
    if (!preserveOpenPickerInteraction) {
      veraCryptCancelOpenPickerInteraction();
    }
    if (!preserveSavePickerInteraction) {
      veraCryptCancelSavePickerInteraction();
    }
    veraCryptCancelActiveKdfOperation();
    veraCryptCancelActiveFatIoOperation();
    veraCryptActiveCreateOperation?.cancel();
    veraCryptActiveCreateOperation = null;
    veraCryptClearExternalEditorTracking();
    veraCryptClearWorkspaceLocationTracking();
    veraCryptOperationEpoch += 1;
    veraCryptUnlockResult = null;
    veraCryptDataProbeResult = null;
    veraCryptResetFilesystemState();
    veraCryptManagementBusy = false;
    veraCryptManagementStatus = null;
    veraCryptManagementAdmissionFailure = null;
    veraCryptPendingMutationCount = 0;
    final workspace = veraCryptWorkspaceManifest;
    if (workspace != null) {
      unawaited(
        veraCryptWorkspaceManager
            .abandonIfSafe(workspace.workspaceId)
            .then<void>((_) {}, onError: (Object _, StackTrace _) {}),
      );
      veraCryptClearWorkspaceSelection();
    }
    veraCryptResult = null;
    veraCryptSelectedFilePath = null;
    veraCryptSelectedFileName = null;
    veraCryptSelectedContainerWriteCapability =
        VeraCryptContainerWriteCapability.none;
    veraCryptDisposeCreateSources();
    veraCryptDisposeHiddenCreateSources();
    veraCryptClearCreateDestination();
    veraCryptCreateStatus = null;
    veraCryptError = null;
    if (clearKeyFile) {
      veraCryptDisposeKeyFileInspection();
      veraCryptDisposeHiddenCreateKeyFileInspection();
    }
    if (clearCredentials) {
      veraCryptPrimaryCredentialInput.clear();
      veraCryptHiddenCredentialInput.clear();
      veraCryptSuppressUnlockMaterialListener = true;
      veraCryptHiddenCreatePimController.clear();
      veraCryptPimController.clear();
      veraCryptSuppressUnlockMaterialListener = false;
      veraCryptCreateHiddenVolume = false;
    }
    veraCryptBusy = false;
    veraCryptKeyFileBusy = false;
    veraCryptHiddenCreateKeyFileBusy = false;
    veraCryptUnlockBusy = false;
    veraCryptDataProbeBusy = false;
    veraCryptCreateBusy = false;
    veraCryptCreateProgress = null;
    veraCryptWorkspaceBusy = false;
  }
}
