import 'asymmetric_page_contracts.dart';
import 'asymmetric_page_dependencies.dart';

export 'asymmetric_page_contracts.dart';

@internal
abstract class AsymmetricPageConfig extends StatefulWidget {
  const AsymmetricPageConfig({
    this.generateWorkerForTesting,
    this.signWorkerForTesting,
    this.verifyWorkerForTesting,
    this.encryptWorkerForTesting,
    this.decryptWorkerForTesting,
    this.messageUtf8Limit = ToolboxCryptoService.maxAsymmetricTextUtf8Bytes,
    this.jsonCharacterLimit = ToolboxCryptoService.maxAsymmetricJsonCharacters,
    this.initialMode = AsymmetricToolMode.generate,
    this.admissionControllerForTesting,
    this.admissionHooksForTesting,
    this.credentialPromptForTesting,
    this.persistGeneratedWorkerResultForTesting = false,
    this.bypassAccessGateForTesting = false,
    this.keyAuthenticatorForTesting,
    this.accessFocusRecoveryForTesting,
    this.persistAccessPromptAcrossBackgroundingForTesting,
    this.accessPolicyStoreForTesting,
    this.deviceAuthenticationPlatformSupportedForTesting,
    this.keyRepositoryForTesting,
    this.savePickerForTesting,
    this.savePathPickerForTesting,
    this.openPickerForTesting,
    this.privateKeyPathPickerForTesting,
    this.localSaveForTesting,
    this.platformWritesSaveBytesForTesting,
    this.webDownloadForTesting,
    this.savePickerTimeout = cryptoKeyFilePickerTimeout,
    this.saveAdoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
    super.key,
  });

  final AsymmetricGenerateWorkerForTesting? generateWorkerForTesting;
  final AsymmetricSignWorkerForTesting? signWorkerForTesting;
  final AsymmetricVerifyWorkerForTesting? verifyWorkerForTesting;
  final AsymmetricEncryptWorkerForTesting? encryptWorkerForTesting;
  final AsymmetricDecryptWorkerForTesting? decryptWorkerForTesting;
  final int messageUtf8Limit;
  final int jsonCharacterLimit;
  final AsymmetricToolMode initialMode;
  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final AsymmetricAdmissionHooksForTesting? admissionHooksForTesting;
  final AsymmetricCredentialPromptForTesting? credentialPromptForTesting;
  final bool persistGeneratedWorkerResultForTesting;
  final bool bypassAccessGateForTesting;
  final ToolboxAsymmetricKeyAuthenticator? keyAuthenticatorForTesting;
  final ToolboxAsymmetricKeyAccessFocusRecovery? accessFocusRecoveryForTesting;
  final bool? persistAccessPromptAcrossBackgroundingForTesting;
  final ToolboxAsymmetricKeyAccessPolicyStore? accessPolicyStoreForTesting;
  final bool? deviceAuthenticationPlatformSupportedForTesting;
  final ToolboxAsymmetricKeyRepository? keyRepositoryForTesting;
  final CryptoSavePickerForTesting? savePickerForTesting;
  final CryptoSavePathPickerForTesting? savePathPickerForTesting;
  final CryptoPlatformFilesPickerForTesting? openPickerForTesting;
  final SecurePrivateKeyPathPickerForTesting? privateKeyPathPickerForTesting;
  final CryptoLocalSaveForTesting? localSaveForTesting;
  final bool? platformWritesSaveBytesForTesting;
  final bool? webDownloadForTesting;
  final Duration savePickerTimeout;
  final Duration saveAdoptionTimeout;

  ToolboxSecurityWorkAdmissionController get asymmetricAdmissionController;
}

abstract interface class AsymmetricPageOperations {
  Widget asymmetricBuildAccessGatePanel(BuildContext context);

  Widget asymmetricBuildStageCard(BuildContext context);

  Widget asymmetricBuildStatusBlock(BuildContext context, Color accent);

  Widget asymmetricBuildModePanel(BuildContext context);

  Widget asymmetricBuildGeneratePanel(BuildContext context);

  Widget asymmetricBuildManagedKeyPanel(BuildContext context);

  Widget asymmetricBuildAlgorithmPicker(BuildContext context);

  Widget asymmetricBuildSignVerifyPanel(BuildContext context);

  Widget asymmetricBuildRecipientPanel(BuildContext context);

  Widget asymmetricBuildKeyTextPanel(BuildContext context);

  Widget asymmetricBuildKeyOutputBlock(
    BuildContext context, {
    required String labelKey,
    required String text,
    bool sensitive = false,
  });

  Widget asymmetricBuildLargeTextField(
    BuildContext context, {
    required TextEditingController controller,
    required String labelKey,
    required String fieldKey,
    bool sensitiveInput = false,
    bool integritySensitiveInput = false,
    bool writingContent = false,
  });

  Future<void> asymmetricGenerateKeys();

  Future<void> asymmetricInitializeAccessGate();

  Future<void> asymmetricRetryAccessAuthentication();

  Future<void> asymmetricReloadManagedKeys({String? preferredFingerprint});

  Future<void> asymmetricImportManagedKeyFromFile();

  Future<void> asymmetricImportManagedKeyFromText();

  Future<void> asymmetricLoadManagedPublicKey();

  Future<void> asymmetricLoadManagedPrivateKey();

  Future<void> asymmetricExportKey({required bool privateKey});

  Future<void> asymmetricRemoveManagedKey();

  Future<void> asymmetricSignMessage();

  Future<void> asymmetricVerifyMessage();

  Future<void> asymmetricEncryptSmallText();

  Future<void> asymmetricDecryptSmallText();

  Future<CryptoNativeCredentialHandle?> asymmetricPromptPrivateKeyCredential({
    required bool confirmation,
    bool creating = false,
  });

  Future<void> asymmetricCopyText(String text, {bool sensitive = false});

  void asymmetricSetError(
    String key,
    Object error, {
    required int operationEpoch,
  });

  bool asymmetricIsOperationCurrent(int operationEpoch);

  void asymmetricClearSensitiveStateForBoundary();

  void asymmetricCancelActiveAsymmetricAdmission();

  void asymmetricLockAccessForBoundary();

  String asymmetricFriendlyCryptoError(Object error);
}

enum AsymmetricAccessStatus { checking, authenticating, locked, unlocked }

@internal
abstract class AsymmetricPageStateBase<TConfig extends AsymmetricPageConfig>
    extends State<TConfig>
    with WidgetsBindingObserver
    implements AsymmetricPageOperations {
  final ToolboxCryptoService asymmetricCryptoService = ToolboxCryptoService();
  final TextEditingController asymmetricPublicKeyController =
      TextEditingController();
  final TextEditingController asymmetricMessageController =
      TextEditingController();
  final TextEditingController asymmetricSignatureController =
      TextEditingController();
  final TextEditingController asymmetricCipherController =
      TextEditingController();
  final TextEditingController asymmetricKeyNameController =
      TextEditingController(text: 'My key');
  late final ToolboxSecureSecretService asymmetricSecureSecretService;
  final SecureMemoryConsentController asymmetricMemoryConsent =
      SecureMemoryConsentController();
  final TextEditingController asymmetricImportKeyController =
      TextEditingController();
  final SensitiveClipboardCoordinator asymmetricClipboardClearer =
      SensitiveClipboardCoordinator();
  final SensitiveUiOperationEpoch asymmetricOperationEpoch =
      SensitiveUiOperationEpoch();
  final ToolboxExternalOperationDomain asymmetricExternalOperationDomain =
      ToolboxExternalOperationDomain(
        scope: 'asymmetric',
        allowsConcurrentOperations: false,
      );
  late final ToolboxNativePromptInteractionCoordinator
  asymmetricNativePromptCoordinator = ToolboxNativePromptInteractionCoordinator(
    operationDomain: asymmetricExternalOperationDomain,
  );
  final ToolboxNativePromptSoftBoundaryGuard
  asymmetricNativePromptBoundaryGuard = ToolboxNativePromptSoftBoundaryGuard();
  late final ToolboxPickerInteractionCoordinator asymmetricPickerCoordinator =
      createCryptoPickerInteractionCoordinator(
        operationDomain: asymmetricExternalOperationDomain,
        onFocusRecovered: asymmetricOperationEpoch.restorePickerFocus,
      );
  final ToolboxPickerSoftBoundaryGuard asymmetricPickerBoundaryGuard =
      ToolboxPickerSoftBoundaryGuard();
  late final ToolboxAsymmetricKeyRepository asymmetricKeyRepository;
  late final ToolboxAsymmetricKeyAuthenticator asymmetricKeyAuthenticator;
  late final ToolboxAsymmetricKeyAccessPolicyStore asymmetricAccessPolicyStore;
  late final ToolboxAsymmetricKeyAuthenticationGuard
  asymmetricAccessPromptGuard;

  AsymmetricToolMode asymmetricMode = AsymmetricToolMode.generate;
  ToolboxCryptoAsymmetricAlgorithm asymmetricAlgorithm =
      ToolboxCryptoAsymmetricAlgorithm.ec;
  ToolboxCryptoEcCurve asymmetricCurve = ToolboxCryptoEcCurve.p256;
  List<ToolboxAsymmetricKeyRecord> asymmetricManagedKeys =
      const <ToolboxAsymmetricKeyRecord>[];
  String? asymmetricSelectedManagedFingerprint;
  ToolboxCryptoAsymmetricKeyPairResult? asymmetricKeyPair;
  CryptoNativeAsymmetricKey? asymmetricPrivateKeyHandle;
  String? asymmetricPlainOutput;
  String? asymmetricVerifyStatusKey;
  String? asymmetricStatusMessage;
  String? asymmetricError;
  bool asymmetricBusy = false;
  bool asymmetricPrivateKeyVisible = false;
  bool asymmetricConfirmNewCredentials = false;
  AsymmetricAccessStatus asymmetricAccessStatus =
      AsymmetricAccessStatus.checking;
  ToolboxAsymmetricKeyAuthenticationCapability? asymmetricAccessCapability;
  String? asymmetricAccessError;
  String? asymmetricAccessNoticeKey;
  bool asymmetricAccessSetupRequired = false;
  bool asymmetricAccessDialogVisible = false;
  int asymmetricAccessEpoch = 0;
  int asymmetricExportSequence = 0;
  ToolboxSecurityWorkCancellationToken? asymmetricActiveAsymmetricAdmission;

  bool get asymmetricAccessUnlocked =>
      asymmetricAccessStatus == AsymmetricAccessStatus.unlocked;

  ToolboxSecurityWorkAdmissionController get asymmetricAdmissionController =>
      widget.asymmetricAdmissionController;

  final asymmetricManagedPanelKey = GlobalKey();

  Widget asymmetricKeyManagementLink(BuildContext context, String hintKey) {
    return TextButton.icon(
      key: const ValueKey<String>('crypto_asymmetric_open_management'),
      icon: const Icon(Icons.arrow_upward_rounded),
      label: Text(cryptoToolText(context, hintKey)),
      onPressed: asymmetricBusy
          ? null
          : () async {
              final target = asymmetricManagedPanelKey.currentContext;
              if (target == null) return;
              FocusScope.of(context).unfocus();
              await Scrollable.ensureVisible(target);
            },
    );
  }

  void clearAsymmetricResult() {
    asymmetricVerifyStatusKey = null;
    asymmetricPlainOutput = null;
    asymmetricStatusMessage = null;
    asymmetricError = null;
    asymmetricClipboardClearer.invalidatePendingFlows();
  }

  void replaceAsymmetricPrivateKeyHandle(CryptoNativeAsymmetricKey? handle) {
    clearAsymmetricResult();
    final previous = asymmetricPrivateKeyHandle;
    asymmetricPrivateKeyHandle = handle;
    if (!identical(previous, handle)) {
      previous?.dispose();
    }
  }
}
