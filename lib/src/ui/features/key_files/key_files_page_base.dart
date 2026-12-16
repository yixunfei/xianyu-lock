import 'key_files_page_contracts.dart';
import 'key_files_page_dependencies.dart';

export 'key_files_page_contracts.dart';

@internal
abstract class KeyFilesPageConfig extends StatefulWidget {
  const KeyFilesPageConfig({
    this.deriveWorkerForTesting,
    this.initiallyPassphraseMode = false,
    this.initiallyCombineMode = false,
    this.initialStrength = ToolboxCryptoStrength.standard,
    this.confirmedLengthForTesting,
    this.skipExportForTesting = false,
    this.admissionControllerForTesting,
    this.keyFilePickerForTesting,
    this.credentialPromptForTesting,
    super.key,
  });

  final KeyFileDeriveWorkerForTesting? deriveWorkerForTesting;
  final bool initiallyPassphraseMode;
  final bool initiallyCombineMode;
  final ToolboxCryptoStrength initialStrength;
  final int? confirmedLengthForTesting;
  final bool skipExportForTesting;
  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final CryptoKeyFilePickerForTesting? keyFilePickerForTesting;
  final NativeCryptoCredentialPrompt? credentialPromptForTesting;

  ToolboxSecurityWorkAdmissionController get keyFilesAdmissionController;
}

abstract interface class KeyFilesPageOperations {
  Widget keyFilesBuildStageCard(BuildContext context);

  Widget keyFilesBuildStatusBlock(BuildContext context);

  Widget keyFilesBuildModePanel(BuildContext context);

  Widget keyFilesBuildModeBody(BuildContext context);

  Widget keyFilesBuildRandomPanel(BuildContext context);

  Widget keyFilesBuildPassphrasePanel(BuildContext context);

  Widget keyFilesBuildCombinePanel(BuildContext context);

  Widget keyFilesBuildLengthField(BuildContext context);

  Widget keyFilesBuildResultPanel(BuildContext context);

  Future<void> keyFilesGenerateRandom();

  Future<void> keyFilesDeriveFromPassphrase();

  int? keyFilesReadLength();

  Future<void> keyFilesCombineImported();

  Future<void> keyFilesExportCurrent();

  void keyFilesPresentPendingExportIndeterminateIfReady();

  bool keyFilesSetKeyResult({
    required Uint8List bytes,
    required String fileName,
    required String sha256,
    required List<ToolboxCryptoKeyFileEntryInfo> entries,
    required String messageKey,
    required int operationEpoch,
  });

  void keyFilesDropDerivedResultForInputChange();

  void keyFilesRegenerateDerivationSalt();

  Future<bool> keyFilesConfirmKeyFileDerivationRisks(List<String> risks);

  void keyFilesClearResult();

  void keyFilesWipeBytes(Uint8List? bytes);

  void keyFilesSetError(
    String key,
    Object error, {
    required int operationEpoch,
  });

  bool keyFilesIsOperationCurrent(int operationEpoch);

  void keyFilesClearSensitiveStateForBoundary();

  String keyFilesFriendlyCryptoError(Object error);
}

@internal
abstract class KeyFilesPageStateBase<TConfig extends KeyFilesPageConfig>
    extends State<TConfig>
    with WidgetsBindingObserver
    implements KeyFilesPageOperations {
  final TextEditingController keyFilesLengthController = TextEditingController(
    text: '4096',
  );
  final TextEditingController keyFilesSaltController = TextEditingController();
  final ToolboxExternalOperationDomain keyFilesExternalOperationDomain =
      ToolboxExternalOperationDomain(
        scope: 'key-files',
        allowsConcurrentOperations: false,
      );
  late final ToolboxNativePromptInteractionCoordinator
  keyFilesNativePromptCoordinator = ToolboxNativePromptInteractionCoordinator(
    operationDomain: keyFilesExternalOperationDomain,
  );
  final ToolboxNativePromptSoftBoundaryGuard keyFilesNativePromptBoundaryGuard =
      ToolboxNativePromptSoftBoundaryGuard();
  late final NativeCryptoCredentialCoordinator keyFilesCredential =
      NativeCryptoCredentialCoordinator(
        promptInteractionCoordinator: keyFilesNativePromptCoordinator,
        promptForTesting: widget.credentialPromptForTesting,
      );
  final NativeCredentialInputController keyFilesCredentialInput =
      NativeCredentialInputController();

  bool keyFilesInvalidLength = false;
  KeyFileMode keyFilesMode = KeyFileMode.random;
  ToolboxCryptoStrength keyFilesStrength = ToolboxCryptoStrength.standard;
  Uint8List? keyFilesKeyBytes;
  String? keyFilesFileName;
  String? keyFilesSha256;
  String? keyFilesSavedPath;
  List<ToolboxCryptoKeyFileEntryInfo> keyFilesEntries =
      const <ToolboxCryptoKeyFileEntryInfo>[];
  bool keyFilesBusy = false;
  bool keyFilesPendingExportIndeterminate = false;
  String? keyFilesStatusMessage;
  String? keyFilesError;
  bool keyFilesDefaultsApplied = false;
  bool keyFilesConfirmNewCredentials = false;
  final SensitiveUiOperationEpoch keyFilesOperationEpoch =
      SensitiveUiOperationEpoch();
  late final ToolboxPickerInteractionCoordinator
  keyFilesKeyFilePickerCoordinator = createCryptoPickerInteractionCoordinator(
    operationDomain: keyFilesExternalOperationDomain,
    onFocusRecovered: keyFilesOperationEpoch.restorePickerFocus,
  );
  final ToolboxPickerSoftBoundaryGuard keyFilesPickerBoundaryGuard =
      ToolboxPickerSoftBoundaryGuard();
  ToolboxSecurityWorkCancellationToken?
  keyFilesActiveDeriveAdmissionCancellation;

  ToolboxSecurityWorkAdmissionController get keyFilesAdmissionController =>
      widget.keyFilesAdmissionController;
}
