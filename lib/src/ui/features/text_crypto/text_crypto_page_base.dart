import 'text_crypto_page_contracts.dart';
import 'text_crypto_page_dependencies.dart';
import '../../../features/secure_communication/communication_artifacts.dart';

export 'text_crypto_page_contracts.dart';

// Dart strips an initial UTF-8 BOM. Keep it for byte-exact encrypted text.
String decodeTextCryptoPlaintext(Uint8List bytes) {
  final text = utf8.decode(bytes);
  return bytes.length >= 3 &&
          bytes[0] == 0xef &&
          bytes[1] == 0xbb &&
          bytes[2] == 0xbf
      ? '\ufeff$text'
      : text;
}

const int textCryptoMaxSynchronousSizeDisplayCodeUnits = 64 * 1024;

@internal
abstract class TextCryptoPageConfig extends StatefulWidget {
  const TextCryptoPageConfig({
    this.initialText = '',
    this.onManageKeys,
    this.onCommunicationReturn,
    this.encryptWorkerForTesting,
    this.decryptWorkerForTesting,
    this.admissionControllerForTesting,
    this.admissionHooksForTesting,
    this.keyFilePickerForTesting,
    this.initialKeyFileForTesting,
    this.initialStrength = ToolboxCryptoStrength.standard,
    this.plainUtf8Limit = textCryptoMaxPlainUtf8Bytes,
    this.envelopeBytesLimit = textCryptoMaxEnvelopeBytes,
    this.initiallyDecrypt = false,
    this.credentialPromptForTesting,
    this.managedKeyRepositoryForTesting,
    super.key,
  });

  final String initialText;
  final VoidCallback? onManageKeys;
  final ValueChanged<SecureCommunicationArtifact>? onCommunicationReturn;
  final TextCryptoEncryptWorkerForTesting? encryptWorkerForTesting;
  final TextCryptoDecryptWorkerForTesting? decryptWorkerForTesting;
  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final TextCryptoAdmissionHooksForTesting? admissionHooksForTesting;
  final CryptoKeyFilePickerForTesting? keyFilePickerForTesting;
  final ToolboxCryptoCombinedKeyFileResult? initialKeyFileForTesting;
  final ToolboxCryptoStrength initialStrength;
  final int plainUtf8Limit;
  final int envelopeBytesLimit;
  final bool initiallyDecrypt;
  final NativeCryptoCredentialPrompt? credentialPromptForTesting;
  final ToolboxAsymmetricKeyRepository? managedKeyRepositoryForTesting;

  ToolboxSecurityWorkAdmissionController get textCryptoAdmissionController;
}

abstract interface class TextCryptoPageOperations {
  Widget textCryptoBuildStageCard(BuildContext context);

  Widget textCryptoBuildStatusBlock(BuildContext context, Color accent);

  Widget textCryptoBuildModePanel(BuildContext context);

  Widget textCryptoBuildInputPanel(BuildContext context);

  Widget textCryptoBuildEncryptionPanel(BuildContext context);

  List<Widget> textCryptoBuildEncryptionControls(BuildContext context);

  Widget textCryptoBuildCascadePicker(BuildContext context);

  Widget textCryptoBuildCredentialPanel(BuildContext context);

  Widget textCryptoBuildActionPanel(BuildContext context);

  Widget textCryptoBuildResultPanel(BuildContext context);

  Future<void> textCryptoPickKeyFiles();

  Future<void> textCryptoEncryptText();

  Future<void> textCryptoDecryptText();

  Future<void> textCryptoCopyText(String text);

  void textCryptoSetError(
    String key,
    Object error, {
    required int operationEpoch,
  });

  void textCryptoHandleInputChanged(String value);

  void textCryptoClearInput();

  void textCryptoClearResult();

  void textCryptoClearKeyFiles();

  void textCryptoWipeKeyFile();

  Uint8List? textCryptoCopyCurrentTextCryptoKeyFile({
    required String? expectedSha256,
    required int expectedLength,
  });

  void textCryptoCancelActiveTextAdmission();

  void textCryptoEnsureTextAdmissionCurrent(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  );

  bool textCryptoIsOperationCurrent(int operationEpoch);

  void textCryptoClearSensitiveStateForBoundary();

  String textCryptoFriendlyCryptoError(Object error);
}

@internal
abstract class TextCryptoPageStateBase<TConfig extends TextCryptoPageConfig>
    extends State<TConfig>
    with WidgetsBindingObserver
    implements TextCryptoPageOperations {
  final ToolboxCryptoService textCryptoService = ToolboxCryptoService();
  late final ToolboxAsymmetricKeyRepository textCryptoManagedKeyRepository =
      widget.managedKeyRepositoryForTesting ?? ToolboxAsymmetricKeyRepository();
  final TextEditingController textCryptoInputController =
      TextEditingController();
  final ToolboxExternalOperationDomain textCryptoExternalOperationDomain =
      ToolboxExternalOperationDomain(
        scope: 'text-crypto',
        allowsConcurrentOperations: false,
      );
  late final ToolboxNativePromptInteractionCoordinator
  textCryptoNativePromptCoordinator = ToolboxNativePromptInteractionCoordinator(
    operationDomain: textCryptoExternalOperationDomain,
  );
  final ToolboxNativePromptSoftBoundaryGuard
  textCryptoNativePromptBoundaryGuard = ToolboxNativePromptSoftBoundaryGuard();
  late final NativeCryptoCredentialCoordinator textCryptoCredential =
      NativeCryptoCredentialCoordinator(
        promptInteractionCoordinator: textCryptoNativePromptCoordinator,
        promptForTesting: widget.credentialPromptForTesting,
      );
  final NativeCredentialInputController textCryptoCredentialInput =
      NativeCredentialInputController();
  late final NativePrivateKeyCredentialCoordinator
  textCryptoPrivateKeyCredential = NativePrivateKeyCredentialCoordinator(
    promptInteractionCoordinator: textCryptoNativePromptCoordinator,
  );
  final NativeCredentialInputController textCryptoRecipientKeyCredentialInput =
      NativeCredentialInputController();
  final NativeCredentialInputController textCryptoSigningKeyCredentialInput =
      NativeCredentialInputController();
  final SensitiveClipboardCoordinator textCryptoClipboardClearer =
      SensitiveClipboardCoordinator();
  final SensitiveUiOperationEpoch textCryptoOperationEpoch =
      SensitiveUiOperationEpoch();
  late final ToolboxPickerInteractionCoordinator
  textCryptoKeyFilePickerCoordinator = createCryptoPickerInteractionCoordinator(
    operationDomain: textCryptoExternalOperationDomain,
    onFocusRecovered: textCryptoOperationEpoch.restorePickerFocus,
  );
  final ToolboxPickerSoftBoundaryGuard textCryptoPickerBoundaryGuard =
      ToolboxPickerSoftBoundaryGuard();
  ToolboxSecurityWorkCancellationToken?
  textCryptoActiveTextAdmissionCancellation;

  TextCryptoMode textCryptoMode = TextCryptoMode.encrypt;
  ToolboxCryptoAlgorithm textCryptoAlgorithm =
      ToolboxCryptoAlgorithm.xchacha20Poly1305;
  ToolboxCryptoStrength textCryptoStrength = ToolboxCryptoStrength.standard;
  ToolboxCryptoKeyBits textCryptoKeyBits = ToolboxCryptoKeyBits.bits256;
  ToolboxCryptoMacAlgorithm textCryptoMacAlgorithm =
      ToolboxCryptoMacAlgorithm.sha256;
  ToolboxCryptoSignatureMode textCryptoSignatureMode =
      ToolboxCryptoSignatureMode.none;
  List<ToolboxCryptoCascadeCipher> textCryptoCascade =
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.serpent,
      ];

  ToolboxCryptoCombinedKeyFileResult? textCryptoCombinedKeyFile;
  ToolboxManagedAsymmetricKeySelection? textCryptoRecipientKey;
  ToolboxManagedAsymmetricKeySelection? textCryptoSigningKey;
  ToolboxManagedAsymmetricKeySelection? textCryptoVerificationKey;
  bool textCryptoUseManagedKey = false;
  int textCryptoOutputSize = 0;
  String? textCryptoOutputText;
  String? textCryptoStatusMessage;
  String? textCryptoError;
  bool textCryptoBusy = false;
  bool textCryptoConfigExpanded = false;
  bool textCryptoDefaultsApplied = false;
  bool textCryptoConfirmNewCredentials = false;
  int textCryptoInputDisplayBytes = 0;
  bool textCryptoInputDisplaySizeExact = true;
  bool textCryptoInputExceedsLimit = false;
  int textCryptoInputRevision = 0;
  int textCryptoManagedKeyRevision = 0;

  void textCryptoChangeParameters(VoidCallback update) {
    textCryptoCancelActiveTextAdmission();
    textCryptoOperationEpoch.invalidate();
    textCryptoClipboardClearer.invalidatePendingFlows();
    setState(() {
      final hadResult = textCryptoOutputText != null;
      textCryptoOutputText = null;
      textCryptoError = null;
      textCryptoStatusMessage = hadResult
          ? cryptoToolText(context, 'toolbox.crypto.text.regenerate')
          : null;
      textCryptoBusy = false;
      update();
    });
  }

  bool textCryptoCheckInput(int epoch) {
    final value = textCryptoInputController.text;
    if (value.isNotEmpty &&
        textCryptoUseManagedKey &&
        textCryptoRecipientKey == null) {
      setState(() {
        textCryptoError = cryptoToolText(
          context,
          'toolbox.crypto.text.key_required',
        );
        textCryptoStatusMessage = null;
      });
      return false;
    }
    if (value.isEmpty) {
      setState(() {
        textCryptoError = cryptoToolText(
          context,
          textCryptoIsEncrypt
              ? 'toolbox.crypto.text.input_encrypt_subtitle'
              : 'toolbox.crypto.text.input_decrypt_subtitle',
        );
        textCryptoStatusMessage = null;
      });
      return false;
    }
    try {
      if (textCryptoIsEncrypt) {
        validateTextCryptoPlainResource(
          value,
          maximumBytes: widget.plainUtf8Limit,
        );
      } else {
        validateTextCryptoEnvelopeResource(
          value,
          maximumEnvelopeBytes: widget.envelopeBytesLimit,
        );
      }
      return true;
    } on ToolboxCryptoException catch (error) {
      textCryptoSetError(
        textCryptoIsEncrypt
            ? 'toolbox.crypto.text.encrypt_failed'
            : 'toolbox.crypto.text.decrypt_failed',
        error,
        operationEpoch: epoch,
      );
      return false;
    }
  }

  bool get textCryptoIsEncrypt => textCryptoMode == TextCryptoMode.encrypt;

  ToolboxSecurityWorkAdmissionController get textCryptoAdmissionController =>
      widget.textCryptoAdmissionController;
}
