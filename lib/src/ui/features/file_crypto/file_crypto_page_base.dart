import 'file_crypto_page_dependencies.dart';
import 'file_crypto_source_io.dart';

enum FileCryptoMode { encrypt, decrypt }

enum FileCryptoCredentialMode { passphrase, managedKey }

@internal
abstract class FileCryptoPageConfig extends StatefulWidget {
  const FileCryptoPageConfig({
    this.initialOutput,
    this.initiallyDecrypt = false,
    this.savePicker,
    this.fallbackExportDirectory,
    this.byteSavePicker,
    this.localSave,
    this.platformWritesSaveBytes,
    this.webDownload,
    this.savePickerTimeout = const Duration(seconds: 60),
    this.saveAdoptionTimeout = const Duration(seconds: 10),
    this.sourcePickerTimeout = const Duration(seconds: 60),
    this.sourceAdoptionTimeout = const Duration(seconds: 10),
    this.sourcePicker,
    this.pickerFocusRecoveryForTesting,
    this.keyFilePicker,
    this.admissionHooksForTesting,
    this.exportHooksForTesting,
    this.admissionControllerForTesting,
    this.initialBusyForTesting = false,
    this.initialStatusMessageForTesting,
    this.onManageKeys,
    this.managedKeyRepositoryForTesting,
    this.credentialPromptForTesting,
    this.publicDownloadServiceForTesting,
    super.key,
  });

  final bool initiallyDecrypt;
  final FileCryptoTestingOutput? initialOutput;
  final FileCryptoSavePickerForTesting? savePicker;
  final Directory? fallbackExportDirectory;
  final CryptoSavePickerForTesting? byteSavePicker;
  final CryptoLocalSaveForTesting? localSave;
  final bool? platformWritesSaveBytes;
  final bool? webDownload;
  final Duration savePickerTimeout;
  final Duration saveAdoptionTimeout;
  final Duration sourcePickerTimeout;
  final Duration sourceAdoptionTimeout;
  final FileCryptoSourcePickerForTesting? sourcePicker;
  final ToolboxWindowFocusRecovery? pickerFocusRecoveryForTesting;
  final CryptoKeyFilePickerForTesting? keyFilePicker;
  final FileCryptoAdmissionHooksForTesting? admissionHooksForTesting;
  final FileCryptoExportHooksForTesting? exportHooksForTesting;
  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final bool initialBusyForTesting;
  final String? initialStatusMessageForTesting;
  final VoidCallback? onManageKeys;
  final ToolboxAsymmetricKeyRepository? managedKeyRepositoryForTesting;
  final NativeCryptoCredentialPrompt? credentialPromptForTesting;
  final ToolboxPublicSpaceDownloadService? publicDownloadServiceForTesting;
}

abstract interface class FileCryptoPageOperations {
  int fileCryptoBeginFileSaveOperation();

  bool fileCryptoIsFileSaveOperationCurrent(int epoch);

  void fileCryptoRecordFileSaveIndeterminate();

  void fileCryptoPresentPendingSaveIndeterminateIfReady();

  Widget fileCryptoBuildStageCard(BuildContext context);

  Widget fileCryptoBuildStatusBlock(BuildContext context);

  Widget fileCryptoBuildModePanel(BuildContext context);

  Widget fileCryptoBuildSourcePanel(BuildContext context);

  Widget fileCryptoBuildCredentialPanel(BuildContext context);

  Widget fileCryptoBuildKeyFileActionRow(BuildContext context);

  Widget fileCryptoBuildEncryptionPanel(BuildContext context);

  List<Widget> fileCryptoBuildEncryptionControls(BuildContext context);

  Widget fileCryptoBuildCascadePicker(BuildContext context);

  Widget fileCryptoBuildConfigHint(BuildContext context);

  Widget fileCryptoBuildLimitControls(BuildContext context);

  Widget fileCryptoBuildActionPanel(BuildContext context);

  Widget fileCryptoBuildResultPanel(BuildContext context);

  Future<void> fileCryptoPickSource();

  Future<void> fileCryptoLoadPublicSource();

  void fileCryptoCancelPublicSourceLoad({bool rebuild = false});

  Future<FileCryptoPickedSource> fileCryptoReadAdmittedWebSource(
    FileCryptoSourceDescriptor descriptor,
    ToolboxPickerInteraction interaction,
  );

  Future<ToolboxCryptoCombinedKeyFileResult> fileCryptoCombineKeyFilesAdmitted({
    required List<ToolboxCryptoKeyFileInput> entries,
    required int operationEpoch,
    required String action,
  });

  Future<String> fileCryptoExportTemporaryOutputAdmitted({
    required String sourcePath,
    required String targetPath,
    bool allowReplacement = true,
    required String expectedSha256,
    required bool normalizePrivateTimestamps,
  });

  Future<void> fileCryptoPickKeyFiles();

  Future<void> fileCryptoGenerateKeyFileForCurrentSelection();

  Future<void> fileCryptoExportCurrentKeyFile();

  Future<void> fileCryptoEncryptSource();

  Future<void> fileCryptoDecryptSource();

  Future<FileStreamCryptoWorkerResult> fileCryptoRunAdmittedFileCryptoEncrypt({
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
    required String? sourcePath,
    required int sourceLength,
    required int expectedResidentSourceBytes,
    required int expectedKeyFileBytes,
    required CryptoNativeCredentialHandle? credential,
    required String? sourceName,
    required String suggestedOutputName,
    required ToolboxCryptoAlgorithm algorithm,
    required List<ToolboxCryptoCascadeCipher>? cascade,
    required ToolboxCryptoStrength strength,
    required ToolboxCryptoKeyBits keyBits,
    required int derivedKeyMaterialBits,
    required ToolboxCryptoFilePaddingPolicy paddingPolicy,
    required int? fixedTargetBytes,
    required int maximumRandomCoverChunks,
    required String? recipientPublicKeyText,
  });

  Future<FileStreamCryptoWorkerResult> fileCryptoRunAdmittedFileCryptoDecrypt({
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
    required String? sourcePath,
    required int sourceLength,
    required int expectedResidentSourceBytes,
    required int expectedKeyFileBytes,
    required CryptoNativeCredentialHandle? credential,
    required ToolboxCryptoFileKdfCost confirmedKdfCost,
    required CryptoNativeAsymmetricKey? recipientPrivateKey,
  });

  void fileCryptoEnsureFileCryptoAdmissionCurrent(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  );

  Future<void> fileCryptoDisposeCancelledFileCryptoResult(
    FileStreamCryptoWorkerResult result,
  );

  Future<void> fileCryptoExportOutput();

  Future<void> fileCryptoUploadOutput();

  void fileCryptoCancelPublicShare();

  Future<void> fileCryptoCopyShareLink();

  Future<void> fileCryptoOpenShareLink();

  Future<void> fileCryptoTriggerThresholdClear(String messageKey);

  Future<ToolboxCryptoFileKdfCost> fileCryptoInspectSelectedFileCryptoKdf({
    required String? sourcePath,
    required Uint8List? sourceBytes,
  });

  Future<bool> fileCryptoConfirmFileCryptoRisks(List<String> risks);

  void fileCryptoSetError(String key, Object error);

  void fileCryptoSetPlainError(String key);

  void fileCryptoClearSource();

  void fileCryptoClearKeyFiles();

  void fileCryptoClearOutputOnly();

  void fileCryptoClearAll();

  void fileCryptoWipeAndClearSensitiveState();

  void fileCryptoWipeCombinedKeyFile();

  bool fileCryptoIsOperationCurrent(int operationEpoch);

  void fileCryptoCancelActiveFileAdmission();

  void fileCryptoInvalidateFileCryptoOperation({bool resetPicker = true});

  void fileCryptoClearSensitiveStateForBoundary();

  void fileCryptoClearSensitiveInputsForExternalSave();

  void fileCryptoWipeBytes(Uint8List? bytes);

  int get fileCryptoMaxErrorCount;

  int get fileCryptoMaxDecryptCount;

  String fileCryptoEncryptedOutputName({required bool privacyExport});

  String fileCryptoDecryptedOutputName();

  String fileCryptoExtensionForFileName(String fileName);

  String fileCryptoFriendlyCryptoError(Object error);

  String fileCryptoAlgorithmKey(ToolboxCryptoAlgorithm algorithm);

  String fileCryptoStrengthKey(ToolboxCryptoStrength strength);
}

@internal
abstract class FileCryptoPageStateBase<T extends FileCryptoPageConfig>
    extends State<T>
    with WidgetsBindingObserver
    implements FileCryptoPageOperations {
  final ToolboxCryptoService fileCryptoService = ToolboxCryptoService();
  late final ToolboxAsymmetricKeyRepository fileCryptoManagedKeyRepository =
      widget.managedKeyRepositoryForTesting ?? ToolboxAsymmetricKeyRepository();
  final ToolboxExternalOperationDomain fileCryptoExternalOperationDomain =
      ToolboxExternalOperationDomain(
        scope: 'file-crypto',
        allowsConcurrentOperations: false,
      );
  late final ToolboxNativePromptInteractionCoordinator
  fileCryptoNativePromptCoordinator = ToolboxNativePromptInteractionCoordinator(
    operationDomain: fileCryptoExternalOperationDomain,
  );
  final ToolboxNativePromptSoftBoundaryGuard
  fileCryptoNativePromptBoundaryGuard = ToolboxNativePromptSoftBoundaryGuard();
  late final NativeCryptoCredentialCoordinator fileCryptoCredential =
      NativeCryptoCredentialCoordinator(
        promptInteractionCoordinator: fileCryptoNativePromptCoordinator,
        promptForTesting: widget.credentialPromptForTesting,
      );
  final NativeCredentialInputController fileCryptoCredentialInput =
      NativeCredentialInputController();
  late final NativePrivateKeyCredentialCoordinator
  fileCryptoPrivateKeyCredential = NativePrivateKeyCredentialCoordinator(
    promptInteractionCoordinator: fileCryptoNativePromptCoordinator,
  );
  final NativeCredentialInputController fileCryptoRecipientKeyCredentialInput =
      NativeCredentialInputController();
  final TextEditingController fileCryptoMaxErrorsController =
      TextEditingController(text: '0');
  final TextEditingController fileCryptoMaxDecryptsController =
      TextEditingController(text: '0');
  final TextEditingController fileCryptoFixedTargetMiBController =
      TextEditingController();
  final TextEditingController fileCryptoMaximumCoverChunksController =
      TextEditingController(text: '0');
  final TextEditingController fileCryptoDerivedKeyMaterialController =
      TextEditingController(text: '256');
  final TextEditingController fileCryptoPublicSourceUrlController =
      TextEditingController();
  final TextEditingController fileCryptoPublicSourceSha256Controller =
      TextEditingController();
  final SensitiveUiOperationEpoch fileCryptoOperationEpoch =
      SensitiveUiOperationEpoch();
  late final ToolboxPickerInteractionCoordinator fileCryptoPickerCoordinator =
      createCryptoPickerInteractionCoordinator(
        operationDomain: fileCryptoExternalOperationDomain,
        focusRecovery: widget.pickerFocusRecoveryForTesting,
        onFocusRecovered: fileCryptoOperationEpoch.restorePickerFocus,
      );
  final ToolboxPickerSoftBoundaryGuard fileCryptoPickerBoundaryGuard =
      ToolboxPickerSoftBoundaryGuard();
  late final ToolboxExternalNavigationInteractionCoordinator
  fileCryptoExternalNavigationCoordinator =
      ToolboxExternalNavigationInteractionCoordinator(
        scope: 'file-crypto-navigation',
        operationDomain: fileCryptoExternalOperationDomain,
      );
  final ToolboxExternalNavigationSoftBoundaryGuard
  fileCryptoExternalNavigationBoundaryGuard =
      ToolboxExternalNavigationSoftBoundaryGuard();
  final SensitiveClipboardCoordinator fileCryptoClipboardClearer =
      SensitiveClipboardCoordinator();
  ToolboxSecurityWorkCancellationToken?
  fileCryptoActiveFileAdmissionCancellation;
  FileCryptoWebSourceReader? fileCryptoActiveWebSourceReader;
  ToolboxSecurityWorkCancellationToken?
  fileCryptoActivePublicShareAdmissionCancellation;
  ToolboxPublicShareCancellationToken? fileCryptoActivePublicShareCancellation;
  ToolboxPublicShareCancellationToken? fileCryptoActivePublicSourceCancellation;
  ToolboxPublicSpaceDownloadProgress? fileCryptoPublicSourceProgress;

  FileCryptoMode fileCryptoMode = FileCryptoMode.encrypt;
  FileCryptoCredentialMode fileCryptoCredentialMode =
      FileCryptoCredentialMode.passphrase;
  ToolboxCryptoAlgorithm fileCryptoAlgorithm =
      ToolboxCryptoAlgorithm.xchacha20Poly1305;
  List<ToolboxCryptoCascadeCipher> fileCryptoCascade =
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.serpent,
      ];
  ToolboxCryptoStrength fileCryptoStrength = ToolboxCryptoStrength.standard;
  ToolboxCryptoKeyBits fileCryptoKeyBits = ToolboxCryptoKeyBits.bits256;
  FileCryptoDerivedKeyMaterialChoice fileCryptoDerivedKeyMaterialChoice =
      FileCryptoDerivedKeyMaterialChoice.bits256;
  ToolboxCryptoFilePaddingPolicy fileCryptoPaddingPolicy =
      ToolboxCryptoFilePaddingPolicy.compact;
  bool fileCryptoPrivacyExport = false;

  String? fileCryptoSourceName;
  String? fileCryptoSourcePath;
  bool fileCryptoSourceOwnsTemporaryPath = false;
  int? fileCryptoSourceLength;
  Uint8List? fileCryptoSourceBytes;
  ShareOutputKind? fileCryptoOutputKind;
  Uint8List? fileCryptoOutputBytes;
  String? fileCryptoOutputPath;
  int? fileCryptoOutputLength;
  String? fileCryptoOutputSha256;
  String? fileCryptoOutputName;
  ToolboxPublicShareResult? fileCryptoShareResult;
  ToolboxPublicShareProviderId fileCryptoShareProvider =
      ToolboxPublicShareProviderId.uguu;
  bool fileCryptoOutputUsesPrivacyExport = false;
  String? fileCryptoSavedPath;
  ToolboxCryptoCombinedKeyFileResult? fileCryptoCombinedKeyFile;
  ToolboxManagedAsymmetricKeySelection? fileCryptoRecipientKey;
  int fileCryptoManagedKeyRevision = 0;
  String? fileCryptoStatusMessage;
  String? fileCryptoError;
  bool fileCryptoBusy = false;
  Future<ToolboxPublicShareResult> Function(
    ToolboxPublicShareCancellationToken,
  )?
  fileCryptoUploadForTesting;
  bool fileCryptoUploading = false;
  bool fileCryptoExporting = false;
  bool fileCryptoUploadUnconfirmed = false;
  bool fileCryptoDownloadingSource = false;
  bool fileCryptoConfigExpanded = false;
  bool fileCryptoExternalSaveInteraction = false;
  bool fileCryptoPendingSaveIndeterminate = false;
  int fileCryptoSaveOperationEpoch = 0;
  bool fileCryptoDefaultsApplied = false;
  bool fileCryptoConfirmNewCredentials = false;
  int fileCryptoFailedAttempts = 0;
  int fileCryptoSuccessfulDecrypts = 0;

  bool get fileCryptoIsEncrypt => fileCryptoMode == FileCryptoMode.encrypt;
  bool get fileCryptoHasSource =>
      fileCryptoSourcePath != null || fileCryptoSourceBytes != null;
  bool get fileCryptoHasOutput =>
      fileCryptoOutputPath != null || fileCryptoOutputBytes != null;
  ToolboxSecurityWorkAdmissionController get fileCryptoAdmissionController;
}
