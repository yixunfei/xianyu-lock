import '../../features/text_crypto/text_crypto_page_base.dart';
import '../../features/text_crypto/text_crypto_page_clipboard.dart';
import '../../features/text_crypto/text_crypto_page_config.dart';
import '../../features/text_crypto/text_crypto_page_decrypt.dart';
import '../../features/text_crypto/text_crypto_page_dependencies.dart';
import '../../features/text_crypto/text_crypto_page_encrypt.dart';
import '../../features/text_crypto/text_crypto_page_input.dart';
import '../../features/text_crypto/text_crypto_page_key_files.dart';
import '../../features/text_crypto/text_crypto_page_lifecycle.dart';
import '../../features/text_crypto/text_crypto_page_result.dart';
import '../../features/text_crypto/text_crypto_page_session.dart';
import '../../features/text_crypto/text_crypto_page_stage.dart';
import 'toolbox_security_work_admission.dart';
import '../../../features/secure_communication/communication_artifacts.dart';

Widget buildTextCryptoToolPage({
  String initialText = '',
  VoidCallback? onManageKeys,
  bool initiallyDecrypt = false,
  ValueChanged<SecureCommunicationArtifact>? onCommunicationReturn,
}) => _TextCryptoToolPage(
  initialText: initialText,
  onManageKeys: onManageKeys,
  initiallyDecrypt: initiallyDecrypt,
  onCommunicationReturn: onCommunicationReturn,
);

Widget buildTextCryptoToolPageForTesting({
  TextCryptoEncryptWorkerForTesting? encryptWorker,
  TextCryptoDecryptWorkerForTesting? decryptWorker,
  ToolboxSecurityWorkAdmissionController? admissionController,
  TextCryptoAdmissionHooksForTesting? admissionHooks,
  CryptoKeyFilePickerForTesting? keyFilePicker,
  ToolboxCryptoCombinedKeyFileResult? initialKeyFile,
  ToolboxCryptoStrength initialStrength = ToolboxCryptoStrength.standard,
  int plainUtf8Limit = textCryptoMaxPlainUtf8Bytes,
  int envelopeBytesLimit = textCryptoMaxEnvelopeBytes,
  bool initiallyDecrypt = false,
  ValueChanged<SecureCommunicationArtifact>? onCommunicationReturn,
  NativeCryptoCredentialPrompt? credentialPrompt,
  ToolboxAsymmetricKeyRepository? managedKeyRepository,
}) {
  if (plainUtf8Limit <= 0 || plainUtf8Limit > textCryptoMaxPlainUtf8Bytes) {
    throw ArgumentError.value(plainUtf8Limit, 'plainUtf8Limit');
  }
  if (envelopeBytesLimit <= 0 ||
      envelopeBytesLimit > textCryptoMaxEnvelopeBytes) {
    throw ArgumentError.value(envelopeBytesLimit, 'envelopeBytesLimit');
  }
  if (initialKeyFile != null &&
      (initialKeyFile.length != initialKeyFile.bytes.length ||
          initialKeyFile.bytes.length < ToolboxCryptoService.minKeyFileBytes ||
          initialKeyFile.bytes.length > ToolboxCryptoService.maxKeyFileBytes)) {
    throw ArgumentError.value(initialKeyFile, 'initialKeyFile');
  }
  return _TextCryptoToolPage(
    encryptWorkerForTesting: encryptWorker,
    decryptWorkerForTesting: decryptWorker,
    admissionControllerForTesting: admissionController,
    admissionHooksForTesting: admissionHooks,
    keyFilePickerForTesting: keyFilePicker,
    initialKeyFileForTesting: initialKeyFile,
    initialStrength: initialStrength,
    plainUtf8Limit: plainUtf8Limit,
    envelopeBytesLimit: envelopeBytesLimit,
    initiallyDecrypt: initiallyDecrypt,
    onCommunicationReturn: onCommunicationReturn,
    credentialPromptForTesting: credentialPrompt,
    managedKeyRepositoryForTesting: managedKeyRepository,
  );
}

class _TextCryptoToolPage extends TextCryptoPageConfig {
  const _TextCryptoToolPage({
    super.initialText,
    super.onManageKeys,
    super.onCommunicationReturn,
    super.encryptWorkerForTesting,
    super.decryptWorkerForTesting,
    super.admissionControllerForTesting,
    super.admissionHooksForTesting,
    super.keyFilePickerForTesting,
    super.initialKeyFileForTesting,
    super.initialStrength,
    super.plainUtf8Limit,
    super.envelopeBytesLimit,
    super.initiallyDecrypt,
    super.credentialPromptForTesting,
    super.managedKeyRepositoryForTesting,
  });

  @override
  ToolboxSecurityWorkAdmissionController get textCryptoAdmissionController =>
      admissionControllerForTesting ?? toolboxSecurityWorkAdmissionController;

  @override
  State<_TextCryptoToolPage> createState() => _TextCryptoToolPageState();
}

class _TextCryptoToolPageState
    extends TextCryptoPageStateBase<_TextCryptoToolPage>
    with
        TextCryptoPageLifecycle<_TextCryptoToolPage>,
        TextCryptoPageStage<_TextCryptoToolPage>,
        TextCryptoPageInput<_TextCryptoToolPage>,
        TextCryptoPageConfigPresentation<_TextCryptoToolPage>,
        TextCryptoPageResultPresentation<_TextCryptoToolPage>,
        TextCryptoPageKeyFiles<_TextCryptoToolPage>,
        TextCryptoPageEncrypt<_TextCryptoToolPage>,
        TextCryptoPageDecrypt<_TextCryptoToolPage>,
        TextCryptoPageClipboard<_TextCryptoToolPage>,
        TextCryptoPageSession<_TextCryptoToolPage> {}
