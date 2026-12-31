import 'veracrypt_container_access.dart';
import '../../../features/veracrypt/infrastructure/service/veracrypt_hidden_protection.dart';
import 'veracrypt_external_editor_interaction.dart';
import 'veracrypt_management_admission.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_page_contracts.dart';
import 'veracrypt_source_picker.dart';

enum VeraCryptPageSection { manage, create }

@internal
abstract class VeraCryptPageConfig extends StatefulWidget {
  const VeraCryptPageConfig({
    this.admissionControllerForTesting,
    this.savePickerForTesting,
    this.savePathPickerForTesting,
    this.localSaveForTesting,
    this.fallbackExportDirectoryForTesting,
    this.platformWritesSaveBytesForTesting,
    this.webDownloadForTesting,
    this.savePickerTimeoutForTesting = const Duration(seconds: 60),
    this.saveAdoptionTimeoutForTesting = const Duration(seconds: 10),
    this.openPickerForTesting,
    this.openPickerTimeoutForTesting = const Duration(seconds: 60),
    this.openAdoptionTimeoutForTesting = const Duration(seconds: 10),
    this.createWorkerForTesting,
    this.openSessionWorkerForTesting,
    this.workspaceManagerForTesting,
    this.credentialPromptForTesting,
    super.key,
  });

  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final CryptoSavePickerForTesting? savePickerForTesting;
  final CryptoSavePathPickerForTesting? savePathPickerForTesting;
  final CryptoLocalSaveForTesting? localSaveForTesting;
  final Directory? fallbackExportDirectoryForTesting;
  final bool? platformWritesSaveBytesForTesting;
  final bool? webDownloadForTesting;
  final Duration savePickerTimeoutForTesting;
  final Duration saveAdoptionTimeoutForTesting;
  final VeraCryptOpenPickerForTesting? openPickerForTesting;
  final Duration openPickerTimeoutForTesting;
  final Duration openAdoptionTimeoutForTesting;
  final VeraCryptCreateWorkerForTesting? createWorkerForTesting;
  final VeraCryptOpenSessionWorkerForTesting? openSessionWorkerForTesting;
  final ToolboxVeraCryptWorkspaceManager? workspaceManagerForTesting;
  final NativeCryptoCredentialPrompt? credentialPromptForTesting;
}

abstract interface class VeraCryptPageOperations {
  void veraCryptInvalidateVeraCryptForSecurityBoundary({
    bool preserveSavePickerInteraction = false,
    bool preserveOpenPickerInteraction = false,
  });

  bool veraCryptIsOperationCurrent(int epoch);

  bool veraCryptIsOpenPickerTrustCurrent(int epoch);

  void veraCryptCancelOpenPickerInteraction();

  int veraCryptBeginSensitiveOperation();

  int veraCryptBeginSaveOperation();

  bool veraCryptIsSaveOperationCurrent(int epoch);

  void veraCryptCancelSavePickerInteraction();

  VeraCryptKdfCancellation veraCryptRegisterKdfOperation();

  void veraCryptFinishKdfOperation(VeraCryptKdfCancellation? token);

  void veraCryptCancelActiveKdfOperation();

  void veraCryptCancelUnlockWork();

  void veraCryptCancelCreateWork();

  VeraCryptFatIoCancellation veraCryptRegisterFatIoOperation();

  void veraCryptFinishFatIoOperation(VeraCryptFatIoCancellation? token);

  void veraCryptCancelActiveFatIoOperation();

  Future<T> veraCryptRunAdmittedVeraCryptFatIo<T>({
    required ToolboxSecurityWorkSpec spec,
    required FutureOr<T> Function(
      ToolboxVeraCryptCancellationToken cancellationToken,
    )
    body,
    FutureOr<void> Function(T result)? disposeCancelledResult,
  });

  void veraCryptInvalidateSensitiveState({
    required bool clearCredentials,
    required bool clearKeyFile,
    bool preserveSavePickerInteraction = false,
    bool preserveOpenPickerInteraction = false,
  });

  void veraCryptDisposeKeyFileInspection();

  void veraCryptDisposeCreateSources();

  void veraCryptDisposeHiddenCreateSources();

  void veraCryptDisposeHiddenCreateKeyFileInspection();

  void veraCryptClearCreateDestination();

  void veraCryptClearSelectedFilePreview();

  bool get veraCryptProviderWritesSaveBytes;

  bool get veraCryptIsWebDownload;

  bool get veraCryptCreateUsesDeferredProviderDestination;

  String? get veraCryptNormalizedCreateFileName;

  void veraCryptRecordSaveIndeterminate();

  void veraCryptPresentPendingSaveIndeterminateIfReady();

  void veraCryptClearPreparedSession();

  void veraCryptRestartPreparedSessionTimer(
    ToolboxVeraCryptUnlockedSession session,
  );

  void veraCryptStorePreparedSession(ToolboxVeraCryptUnlockedSession session);

  ToolboxVeraCryptUnlockedSession? veraCryptTakePreparedSession();

  void veraCryptHandleCreateConfirmationChanged();

  void veraCryptHandleCreateFileNameChanged();

  Widget veraCryptBuildStageCard(BuildContext context);

  Widget veraCryptBuildUnlockPanel(BuildContext context);

  Widget veraCryptBuildCreateContainerPanel(BuildContext context);

  List<Widget> veraCryptBuildUnlockActionChildren(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  );

  Widget veraCryptBuildResultPanel(
    BuildContext context,
    ToolboxVeraCryptInspectionResult result,
  );

  Future<void> veraCryptPickContainer();

  Future<void> veraCryptPickCreateSourceFile();

  Future<void> veraCryptPickHiddenCreateSourceFile();

  Future<void> veraCryptPickCreateDestination();

  Future<void> veraCryptCreateEncryptedContainer();

  Future<bool> veraCryptConfirmVeraCryptCreateRiskIfNeeded({
    required int credentialUnicodeScalars,
    required int pim,
  });

  Future<void> veraCryptPickKeyFile();

  Future<void> veraCryptPickHiddenCreateKeyFile();

  void veraCryptClearKeyFile();

  void veraCryptClearHiddenCreateKeyFile();

  void veraCryptHandleUnlockMaterialChanged();

  Future<VeraCryptUiCredential?> veraCryptCaptureCredentialResources();

  Future<void> veraCryptAttemptHeaderUnlock();

  Future<void> veraCryptAttemptDataProbe();

  void veraCryptResetFilesystemState({bool closeSession = true});

  Future<void> veraCryptOpenFilesystem();

  Future<void> veraCryptCloseFilesystem();

  Future<void> veraCryptEnterDirectory(ToolboxVeraCryptFat32Entry entry);

  Future<void> veraCryptNavigateToSegment(int segmentIndex);

  Future<void> veraCryptNavigateToDirectoryNode(
    ToolboxVeraCryptDirectoryIndexNode node,
  );

  Future<void> veraCryptSelectEntry(ToolboxVeraCryptFat32Entry entry);

  Future<void> veraCryptExportSelected();

  Future<void> veraCryptStageSelectedForEditing();

  Future<void> veraCryptOpenSelectedExternally();

  bool get veraCryptCanWriteSelectedContainer;

  bool get veraCryptHasUnlockedContainer;

  bool veraCryptRequireWritableContainer();

  Future<void> veraCryptOpenWorkspaceEditor();

  Future<void> veraCryptRevealWorkspaceLocation();

  Future<void> veraCryptQuickLockAndUnload();

  Future<void> veraCryptDetectWorkspaceChanges();

  Future<void> veraCryptSynchronizeExternalEditOnResume();

  Future<void> veraCryptCommitWorkspace();

  Future<bool> veraCryptReleaseWorkspaceForChange();

  Future<void> veraCryptAbandonWorkspace();

  Future<void> veraCryptImportFiles();

  Future<void> veraCryptImportFolder();

  Future<void> veraCryptCreateFolder();

  Future<void> veraCryptRenameSelectedEntry();

  Future<void> veraCryptMoveSelectedEntry();

  Future<void> veraCryptReplaceSelectedFile();

  Future<void> veraCryptDeleteSelectedEntry();

  Future<void> veraCryptAcknowledgePendingMutations();

  void veraCryptClearWorkspaceSelection();

  void veraCryptClearExternalEditorTracking();

  void veraCryptClearWorkspaceLocationTracking();

  String? veraCryptExtensionOf(String fileName);

  ToolboxVeraCryptUnlockMaterialSummary get veraCryptUnlockSummary;

  String veraCryptReadinessText(
    BuildContext context,
    ToolboxVeraCryptReadiness readiness,
  );

  String veraCryptContainerKindText(
    BuildContext context,
    ToolboxVeraCryptContainerKind kind,
  );

  String veraCryptMaterialStatusText(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  );

  Color veraCryptMaterialStatusColor(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  );

  String veraCryptPimStatusText(
    BuildContext context,
    ToolboxVeraCryptPimStatus status,
  );

  String veraCryptKeyFileStatusText(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  );

  String veraCryptHeaderWindowStatusText(
    BuildContext context,
    ToolboxVeraCryptHeaderWindow window,
  );

  String veraCryptNextActionText(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  );

  bool veraCryptCanAttemptHeaderUnlock(
    ToolboxVeraCryptUnlockMaterialSummary summary,
  );

  bool veraCryptCanProbeDataArea(ToolboxVeraCryptUnlockMaterialSummary summary);

  String veraCryptFriendlyVeraCryptError(Object error);

  String veraCryptFormatBytes(int bytes);
}

@internal
abstract class VeraCryptPageStateBase<T extends VeraCryptPageConfig>
    extends State<T>
    with WidgetsBindingObserver
    implements VeraCryptPageOperations {
  Future<ToolboxVeraCryptSessionOpenResult> openVeraCryptWithWritePolicy({
    required ToolboxVeraCryptVolumeTarget target,
    VeraCryptContainerAccessLease? lease,
    required Future<ToolboxVeraCryptSessionOpenResult> Function(
      VeraCryptHiddenProtection?,
      bool,
    )
    open,
  });

  bool get veraCryptCanCommitWorkspace {
    final manifest = veraCryptWorkspaceManifest;
    if (manifest == null ||
        veraCryptSelectedFilePath == null ||
        veraCryptWorkspaceBoundContainer != veraCryptSelectedFilePath) {
      return false;
    }
    if (manifest.hasPendingCommit) return true;
    // A commit closes the browser session and clears the selected entry.
    // A newer edit still belongs to the same bound container and volume.
    return veraCryptWorkspaceMatchesSelection() ||
        (veraCryptFsSession == null &&
            veraCryptFsSelectedEntry == null &&
            manifest.volumeTarget == veraCryptVolumeTarget &&
            veraCryptWorkspaceChangeStatus ==
                ToolboxVeraCryptWorkspaceChangeStatus.dirty);
  }

  bool veraCryptWorkspaceMatchesSelection() {
    final manifest = veraCryptWorkspaceManifest;
    final entry = veraCryptFsSelectedEntry;
    final location = entry?.location;
    return manifest != null &&
        entry != null &&
        location != null &&
        veraCryptWorkspaceBoundContainer == veraCryptSelectedFilePath &&
        manifest.volumeTarget == veraCryptVolumeTarget &&
        manifest.directoryCluster == location.directoryCluster &&
        manifest.shortEntryOffset == location.shortEntryOffset &&
        manifest.entryFirstCluster == entry.firstCluster &&
        manifest.entryAttributes == entry.attributes &&
        manifest.baselineSize == entry.size &&
        manifest.displayName == entry.displayName;
  }

  final Color veraCryptAccent = Color(0xFF315F92);
  final Duration veraCryptPreparedSessionTtl = Duration(seconds: 30);

  final ToolboxVeraCryptService veraCryptService = ToolboxVeraCryptService();
  late final ToolboxVeraCryptMutationJournalStore
  veraCryptMutationJournalStore = ToolboxVeraCryptMutationJournalStore();
  late final ToolboxVeraCryptManagementDiagnostics
  veraCryptManagementDiagnostics = ToolboxVeraCryptManagementDiagnostics.app();
  late final ToolboxVeraCryptManagementService veraCryptManagementService =
      ToolboxVeraCryptManagementService(
        leaseOpener:
            MethodChannelVeraCryptContainerAccess().openExistingWritable,
        sessionOpener: (request) => openVeraCryptWithWritePolicy(
          target: request.volumeTarget,
          lease: request.lease,
          open: (protection, unprotected) =>
              veraCryptService.openWritableSessionFromLease(
                hiddenProtection: protection,
                allowUnprotectedOuterWrites: unprotected,
                lease: request.lease,
                credential: request.credential,
                pim: request.pim,
                keyFile: request.keyFile,
                volumeTarget: request.volumeTarget,
                cancellationToken: request.cancellationToken,
              ),
        ),
        journalStore: veraCryptMutationJournalStore,
      );
  late final ToolboxVeraCryptManagementRecovery veraCryptManagementRecovery =
      ToolboxVeraCryptManagementRecovery(veraCryptMutationJournalStore);
  final ToolboxVeraCryptImportCoordinator veraCryptImportCoordinator =
      const ToolboxVeraCryptImportCoordinator();
  late final ToolboxVeraCryptWorkspaceManager veraCryptWorkspaceManager =
      widget.workspaceManagerForTesting ??
      ToolboxVeraCryptWorkspaceManager(
        leaseOpener:
            MethodChannelVeraCryptContainerAccess().openExistingWritable,
        leaseSessionOpener: (request) => openVeraCryptWithWritePolicy(
          target: request.volumeTarget,
          lease: request.lease,
          open: (protection, unprotected) =>
              veraCryptService.openWritableSessionFromLease(
                hiddenProtection: protection,
                allowUnprotectedOuterWrites: unprotected,
                lease: request.lease,
                credential: request.credential,
                pim: request.pim,
                keyFile: request.keyFile,
                volumeTarget: request.volumeTarget,
                cancellationToken: request.cancellationToken,
              ),
        ),
        sessionOpener: (request) => openVeraCryptWithWritePolicy(
          target: request.volumeTarget,
          open: (protection, unprotected) =>
              veraCryptService.openWritableSession(
                hiddenProtection: protection,
                allowUnprotectedOuterWrites: unprotected,
                file: request.file,
                credential: request.credential,
                pim: request.pim,
                keyFile: request.keyFile,
                volumeTarget: request.volumeTarget,
                cancellationToken: request.cancellationToken,
              ),
        ),
      );
  late final NativeCryptoCredentialCoordinator veraCryptCredential =
      NativeCryptoCredentialCoordinator(
        promptInteractionCoordinator: veraCryptNativePromptCoordinator,
        promptForTesting: widget.credentialPromptForTesting,
      );
  bool veraCryptConfirmNewCredentials = false;
  late final ToolboxNativePromptInteractionCoordinator
  veraCryptNativePromptCoordinator;
  final ToolboxNativePromptSoftBoundaryGuard
  veraCryptNativePromptBoundaryGuard = ToolboxNativePromptSoftBoundaryGuard();
  final NativeCredentialInputController veraCryptPrimaryCredentialInput =
      NativeCredentialInputController();
  final NativeCredentialInputController veraCryptHiddenCredentialInput =
      NativeCredentialInputController();
  ToolboxSecurityWorkAdmissionController get veraCryptAdmissionController;
  final TextEditingController veraCryptHiddenCreatePimController =
      TextEditingController();
  final TextEditingController veraCryptHiddenCreateSizeController =
      TextEditingController(text: '16');
  final TextEditingController veraCryptCreateFileNameController =
      TextEditingController(text: 'veracrypt_container.hc');
  final TextEditingController veraCryptCreateSizeController =
      TextEditingController(text: '64');
  final TextEditingController veraCryptPimController = TextEditingController();
  final ToolboxPickerInteractionGate veraCryptPickerGate =
      ToolboxPickerInteractionGate();
  late final ToolboxPickerInteractionCoordinator veraCryptOpenPickerCoordinator;
  late final ToolboxPickerInteractionCoordinator veraCryptSavePickerCoordinator;
  final ToolboxPickerSoftBoundaryGuard veraCryptPickerBoundaryGuard =
      ToolboxPickerSoftBoundaryGuard();
  late final ToolboxExternalOperationDomain veraCryptExternalOperationDomain;
  late final VeraCryptExternalEditorInteractionCoordinator
  veraCryptExternalEditorCoordinator;
  late final VeraCryptExternalEditorInteractionCoordinator
  veraCryptWorkspaceLocationCoordinator;
  final ScrollController veraCryptPageScrollController = ScrollController();
  final ValueNotifier<int> veraCryptFileManagerRevision = ValueNotifier<int>(0);

  void veraCryptNotifyFileManagerChanged() {
    if (mounted) {
      veraCryptFileManagerRevision.value += 1;
    }
  }

  ToolboxVeraCryptInspectionResult? veraCryptResult;
  ToolboxVeraCryptKeyFileInspectionResult? veraCryptKeyFileInspection;
  ToolboxVeraCryptHeaderUnlockResult? veraCryptUnlockResult;
  ToolboxVeraCryptDataProbeResult? veraCryptDataProbeResult;
  ToolboxVeraCryptVolumeTarget veraCryptVolumeTarget =
      ToolboxVeraCryptVolumeTarget.normal;
  // FS browse session state (PLAN_349).
  ToolboxVeraCryptUnlockedSession? veraCryptFsSession;
  ToolboxVeraCryptUnlockedSession? veraCryptPreparedSession;
  Timer? veraCryptPreparedSessionTimer;
  ToolboxVeraCryptFat32Volume? veraCryptFsVolume;
  ToolboxVeraCryptDirectoryIndex? veraCryptFsDirectoryIndex;
  List<ToolboxVeraCryptFat32Entry> veraCryptFsCurrentEntries =
      const <ToolboxVeraCryptFat32Entry>[];
  final List<String> veraCryptFsPathSegments = <String>[];
  final List<int> veraCryptFsClusterStack = <int>[];
  ToolboxVeraCryptFat32Entry? veraCryptFsSelectedEntry;
  bool veraCryptFsSelectedFileReady = false;
  String? veraCryptFsSelectedFileSha;
  bool veraCryptFsSelectedTruncated = false;
  bool veraCryptFsBusy = false;
  bool veraCryptFsExportBusy = false;
  Object? veraCryptExportOwner;
  Object? veraCryptWorkspaceOwner;
  String? veraCryptWorkspaceBoundContainer;
  ToolboxVeraCryptWorkspaceManifest? veraCryptWorkspaceManifest;
  ToolboxVeraCryptWorkspaceChangeStatus? veraCryptWorkspaceChangeStatus;
  Future<void> veraCryptWorkspaceStartupCleanup = Future<void>.value();
  bool veraCryptWorkspaceBusy = false;
  bool veraCryptQuickLockBusy = false;
  bool veraCryptManagementBusy = false;
  String? veraCryptManagementStatus;
  VeraCryptManagementAdmissionFailure? veraCryptManagementAdmissionFailure;
  int veraCryptPendingMutationCount = 0;
  Timer? veraCryptExternalEditorFocusTransferTimer;
  Timer? veraCryptWorkspaceLocationFocusTransferTimer;
  String? veraCryptWorkspaceStatus;
  bool veraCryptPendingSaveIndeterminate = false;
  String? veraCryptFsStatus;
  List<VeraCryptCreateSource> veraCryptCreateSources =
      const <VeraCryptCreateSource>[];
  List<VeraCryptCreateSource> veraCryptHiddenCreateSources =
      const <VeraCryptCreateSource>[];
  VeraCryptCreateDestination? veraCryptCreateDestination;
  ToolboxVeraCryptKeyFileInspectionResult?
  veraCryptHiddenCreateKeyFileInspection;
  String? veraCryptHiddenCreateKeyFileName;
  bool veraCryptHiddenCreateKeyFileBusy = false;
  bool veraCryptCreateHiddenVolume = false;
  ToolboxVeraCryptKdf veraCryptCreateKdf = ToolboxVeraCryptKdf.pbkdf2Sha512;
  ToolboxVeraCryptCipherChain veraCryptCreateCipherChain =
      ToolboxVeraCryptCipherChain.aes;
  ToolboxVeraCryptKdf veraCryptHiddenCreateKdf =
      ToolboxVeraCryptKdf.pbkdf2Sha512;
  ToolboxVeraCryptCipherChain veraCryptHiddenCreateCipherChain =
      ToolboxVeraCryptCipherChain.aes;
  VeraCryptCreateSizeUnit veraCryptCreateSizeUnit = VeraCryptCreateSizeUnit.mib;
  VeraCryptCreateSizeUnit veraCryptHiddenCreateSizeUnit =
      VeraCryptCreateSizeUnit.mib;
  ToolboxVeraCryptCreateFormat veraCryptCreateFormat =
      ToolboxVeraCryptCreateFormat.full;
  ToolboxVeraCryptCreateProgress? veraCryptCreateProgress;
  VeraCryptCreateWorkerOperation? veraCryptActiveCreateOperation;
  bool veraCryptCreateBusy = false;
  VoidCallback? veraCryptCancelProviderExport;
  String? veraCryptCreateStatus;
  String? veraCryptSelectedFilePath;
  String? veraCryptSelectedFileName;
  VeraCryptContainerWriteCapability veraCryptSelectedContainerWriteCapability =
      VeraCryptContainerWriteCapability.none;
  String? veraCryptKeyFileName;
  String? veraCryptError;
  bool veraCryptBusy = false;
  bool veraCryptKeyFileBusy = false;
  bool veraCryptUnlockBusy = false;
  bool veraCryptDataProbeBusy = false;
  bool veraCryptShowAdvancedUnlock = false;
  bool veraCryptSuppressUnlockMaterialListener = false;
  bool veraCryptSuppressCreateFileNameListener = false;
  VeraCryptPageSection veraCryptPageSection = VeraCryptPageSection.manage;
  int veraCryptOperationEpoch = 0;
  int veraCryptOpenPickerTrustEpoch = 0;
  int veraCryptSaveOperationEpoch = 0;
  VeraCryptKdfCancellation? veraCryptActiveKdfCancellation;
  VeraCryptFatIoCancellation? veraCryptActiveFatIoCancellation;

  bool get veraCryptExternalEditorActive =>
      veraCryptExternalEditorCoordinator.hasActiveInteraction;

  @override
  bool get veraCryptCanWriteSelectedContainer =>
      veraCryptSelectedContainerWriteCapability.allowsInPlaceWrite;

  @override
  bool get veraCryptHasUnlockedContainer =>
      veraCryptUnlockResult?.success == true ||
      veraCryptDataProbeResult?.status ==
          ToolboxVeraCryptDataProbeStatus.success ||
      veraCryptPreparedSession != null ||
      (veraCryptFsSession != null && !veraCryptFsSession!.isClosed);
}
