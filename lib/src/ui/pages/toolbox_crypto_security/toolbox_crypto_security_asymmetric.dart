import '../../features/asymmetric/asymmetric_page_base.dart';
import '../../features/asymmetric/asymmetric_page_access.dart';
import '../../features/asymmetric/asymmetric_page_clipboard.dart';
import '../../features/asymmetric/asymmetric_page_credentials.dart';
import '../../features/asymmetric/asymmetric_page_decrypt.dart';
import '../../features/asymmetric/asymmetric_page_dependencies.dart';
import '../../features/asymmetric/asymmetric_page_encrypt.dart';
import '../../features/asymmetric/asymmetric_page_generate.dart';
import '../../features/asymmetric/asymmetric_page_export.dart';
import '../../features/asymmetric/asymmetric_page_generate_panel.dart';
import '../../features/asymmetric/asymmetric_page_import.dart';
import '../../features/asymmetric/asymmetric_page_key_panel.dart';
import '../../features/asymmetric/asymmetric_page_lifecycle.dart';
import '../../features/asymmetric/asymmetric_page_management.dart';
import '../../features/asymmetric/asymmetric_page_recipient_panel.dart';
import '../../features/asymmetric/asymmetric_page_session.dart';
import '../../features/asymmetric/asymmetric_page_sign.dart';
import '../../features/asymmetric/asymmetric_page_sign_verify_panel.dart';
import '../../features/asymmetric/asymmetric_page_stage.dart';
import '../../features/asymmetric/asymmetric_page_verify.dart';
import 'toolbox_security_work_admission.dart';

Widget buildAsymmetricCryptoToolPage({bool signVerify = false}) =>
    _AsymmetricCryptoToolPage(
      initialMode: signVerify
          ? AsymmetricToolMode.signVerify
          : AsymmetricToolMode.generate,
    );

Widget buildAsymmetricCryptoToolPageForTesting({
  AsymmetricGenerateWorkerForTesting? generateWorker,
  AsymmetricSignWorkerForTesting? signWorker,
  AsymmetricVerifyWorkerForTesting? verifyWorker,
  AsymmetricEncryptWorkerForTesting? encryptWorker,
  AsymmetricDecryptWorkerForTesting? decryptWorker,
  int messageUtf8Limit = ToolboxCryptoService.maxAsymmetricTextUtf8Bytes,
  int jsonCharacterLimit = ToolboxCryptoService.maxAsymmetricJsonCharacters,
  bool startInSignVerifyMode = false,
  bool startInRecipientMode = false,
  ToolboxSecurityWorkAdmissionController? admissionController,
  AsymmetricAdmissionHooksForTesting? admissionHooks,
  AsymmetricCredentialPromptForTesting? credentialPrompt,
  bool persistGeneratedWorkerResult = false,
  bool bypassAccessGate = true,
  ToolboxAsymmetricKeyAuthenticator? keyAuthenticator,
  ToolboxAsymmetricKeyAccessFocusRecovery? accessFocusRecovery,
  bool? persistAccessPromptAcrossBackgrounding,
  ToolboxAsymmetricKeyAccessPolicyStore? accessPolicyStore,
  bool? deviceAuthenticationPlatformSupported,
  ToolboxAsymmetricKeyRepository? keyRepository,
  CryptoSavePickerForTesting? savePicker,
  CryptoSavePathPickerForTesting? savePathPicker,
  CryptoPlatformFilesPickerForTesting? openPicker,
  SecurePrivateKeyPathPickerForTesting? privateKeyPathPicker,
  CryptoLocalSaveForTesting? localSave,
  bool? platformWritesSaveBytes,
  bool? webDownload,
  Duration savePickerTimeout = cryptoKeyFilePickerTimeout,
  Duration saveAdoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
}) {
  if (messageUtf8Limit <= 0 ||
      messageUtf8Limit > ToolboxCryptoService.maxAsymmetricTextUtf8Bytes) {
    throw ArgumentError.value(messageUtf8Limit, 'messageUtf8Limit');
  }
  if (jsonCharacterLimit <= 0 ||
      jsonCharacterLimit > ToolboxCryptoService.maxAsymmetricJsonCharacters) {
    throw ArgumentError.value(jsonCharacterLimit, 'jsonCharacterLimit');
  }
  if (startInSignVerifyMode && startInRecipientMode) {
    throw ArgumentError('Only one asymmetric test mode may be selected.');
  }
  return _AsymmetricCryptoToolPage(
    generateWorkerForTesting: generateWorker,
    signWorkerForTesting: signWorker,
    verifyWorkerForTesting: verifyWorker,
    encryptWorkerForTesting: encryptWorker,
    decryptWorkerForTesting: decryptWorker,
    messageUtf8Limit: messageUtf8Limit,
    jsonCharacterLimit: jsonCharacterLimit,
    initialMode: startInSignVerifyMode
        ? AsymmetricToolMode.signVerify
        : startInRecipientMode
        ? AsymmetricToolMode.recipientEncrypt
        : AsymmetricToolMode.generate,
    admissionControllerForTesting: admissionController,
    admissionHooksForTesting: admissionHooks,
    credentialPromptForTesting: credentialPrompt,
    persistGeneratedWorkerResultForTesting: persistGeneratedWorkerResult,
    bypassAccessGateForTesting: bypassAccessGate,
    keyAuthenticatorForTesting: keyAuthenticator,
    accessFocusRecoveryForTesting: accessFocusRecovery,
    persistAccessPromptAcrossBackgroundingForTesting:
        persistAccessPromptAcrossBackgrounding,
    accessPolicyStoreForTesting: accessPolicyStore,
    deviceAuthenticationPlatformSupportedForTesting:
        deviceAuthenticationPlatformSupported,
    keyRepositoryForTesting: keyRepository,
    savePickerForTesting: savePicker,
    savePathPickerForTesting: savePathPicker,
    openPickerForTesting: openPicker,
    privateKeyPathPickerForTesting: privateKeyPathPicker,
    localSaveForTesting: localSave,
    platformWritesSaveBytesForTesting: platformWritesSaveBytes,
    webDownloadForTesting: webDownload,
    savePickerTimeout: savePickerTimeout,
    saveAdoptionTimeout: saveAdoptionTimeout,
  );
}

class _AsymmetricCryptoToolPage extends AsymmetricPageConfig {
  const _AsymmetricCryptoToolPage({
    super.generateWorkerForTesting,
    super.signWorkerForTesting,
    super.verifyWorkerForTesting,
    super.encryptWorkerForTesting,
    super.decryptWorkerForTesting,
    super.messageUtf8Limit,
    super.jsonCharacterLimit,
    super.initialMode,
    super.admissionControllerForTesting,
    super.admissionHooksForTesting,
    super.credentialPromptForTesting,
    super.persistGeneratedWorkerResultForTesting,
    super.bypassAccessGateForTesting,
    super.keyAuthenticatorForTesting,
    super.accessFocusRecoveryForTesting,
    super.persistAccessPromptAcrossBackgroundingForTesting,
    super.accessPolicyStoreForTesting,
    super.deviceAuthenticationPlatformSupportedForTesting,
    super.keyRepositoryForTesting,
    super.savePickerForTesting,
    super.savePathPickerForTesting,
    super.openPickerForTesting,
    super.privateKeyPathPickerForTesting,
    super.localSaveForTesting,
    super.platformWritesSaveBytesForTesting,
    super.webDownloadForTesting,
    super.savePickerTimeout,
    super.saveAdoptionTimeout,
  });

  @override
  ToolboxSecurityWorkAdmissionController get asymmetricAdmissionController =>
      admissionControllerForTesting ?? toolboxSecurityWorkAdmissionController;

  @override
  State<_AsymmetricCryptoToolPage> createState() =>
      _AsymmetricCryptoToolPageState();
}

class _AsymmetricCryptoToolPageState
    extends AsymmetricPageStateBase<_AsymmetricCryptoToolPage>
    with
        AsymmetricPageLifecycle<_AsymmetricCryptoToolPage>,
        AsymmetricPageCredentials<_AsymmetricCryptoToolPage>,
        AsymmetricPageAccess<_AsymmetricCryptoToolPage>,
        AsymmetricPageManagement<_AsymmetricCryptoToolPage>,
        AsymmetricPageExport<_AsymmetricCryptoToolPage>,
        AsymmetricPageImport<_AsymmetricCryptoToolPage>,
        AsymmetricPageStage<_AsymmetricCryptoToolPage>,
        AsymmetricPageGeneratePanel<_AsymmetricCryptoToolPage>,
        AsymmetricPageSignVerifyPanel<_AsymmetricCryptoToolPage>,
        AsymmetricPageRecipientPanel<_AsymmetricCryptoToolPage>,
        AsymmetricPageKeyPanel<_AsymmetricCryptoToolPage>,
        AsymmetricPageGenerate<_AsymmetricCryptoToolPage>,
        AsymmetricPageSign<_AsymmetricCryptoToolPage>,
        AsymmetricPageVerify<_AsymmetricCryptoToolPage>,
        AsymmetricPageEncrypt<_AsymmetricCryptoToolPage>,
        AsymmetricPageDecrypt<_AsymmetricCryptoToolPage>,
        AsymmetricPageClipboard<_AsymmetricCryptoToolPage>,
        AsymmetricPageSession<_AsymmetricCryptoToolPage> {}
