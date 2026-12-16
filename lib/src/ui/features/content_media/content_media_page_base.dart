import 'content_media_page_dependencies.dart';

enum ContentMediaMode { encode, decode }

enum ContentMediaCredentialMode { passphrase, managedKey }

enum ContentMediaInputKind { text, file }

enum ContentMediaImageMinimum { auto, square512, square1024 }

@internal
abstract class ContentMediaPageConfig extends StatefulWidget {
  const ContentMediaPageConfig({
    this.encodeWorkerForTesting,
    this.decodeInspectWorkerForTesting,
    this.decodeKdfWorkerForTesting,
    this.damageWorkerForTesting,
    this.filePickerForTesting,
    this.admissionControllerForTesting,
    this.textUtf8Limit = contentMediaMaxTextUtf8Bytes,
    this.synchronousSizeDisplayCodeUnitLimit =
        contentMediaMaxSynchronousSizeDisplayCodeUnits,
    this.pickerTimeoutForTesting = contentMediaPickerInteractionTimeout,
    this.pickerAdoptionTimeoutForTesting = contentMediaPickerAdoptionTimeout,
    this.onSizeDisplayExactScanForTesting,
    this.onEncodeExactScanForTesting,
    this.onManageKeys,
    this.managedKeyRepositoryForTesting,
    this.credentialPromptForTesting,
    super.key,
  });

  final ContentMediaEncodeWorkerForTesting? encodeWorkerForTesting;
  final ContentMediaDecodeInspectWorkerForTesting?
  decodeInspectWorkerForTesting;
  final ContentMediaDecodeKdfWorkerForTesting? decodeKdfWorkerForTesting;
  final ContentMediaDamageWorkerForTesting? damageWorkerForTesting;
  final ContentMediaFilePickerForTesting? filePickerForTesting;
  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final int textUtf8Limit;
  final int synchronousSizeDisplayCodeUnitLimit;
  final Duration pickerTimeoutForTesting;
  final Duration pickerAdoptionTimeoutForTesting;
  final void Function()? onSizeDisplayExactScanForTesting;
  final void Function()? onEncodeExactScanForTesting;
  final VoidCallback? onManageKeys;
  final ToolboxAsymmetricKeyRepository? managedKeyRepositoryForTesting;
  final NativeCryptoCredentialPrompt? credentialPromptForTesting;

  ToolboxSecurityWorkAdmissionController get contentMediaAdmissionController;
}

abstract interface class ContentMediaPageOperations {
  Future<void> contentMediaPickPlainFile();

  Future<void> contentMediaPickEncodedMedia();

  Future<({CryptoPickedFile file, int operationEpoch})?>
  contentMediaPickContentMediaFile({
    required bool encodedMedia,
    required int maxBytes,
  });

  Future<void> contentMediaLoadNetworkImage();

  Future<void> contentMediaPickKeyFiles();

  Future<void> contentMediaEncodeContent();

  Future<void> contentMediaDecodeContent();

  Future<void> contentMediaShowRestoredTextDialog(String restoredText);

  Future<void> contentMediaCopyRestoredText(String restoredText);

  Future<void> contentMediaExportOutput();
  Future<void> contentMediaSaveDamageCopy(Uint8List bytes, String fileName);

  Future<void> contentMediaSimulatePngDamage();

  Future<void> contentMediaUploadEncryptedPngToUguu();

  Future<void> contentMediaUploadOutput();

  void contentMediaCancelPublicShare();

  Future<void> contentMediaCopyShareLink();

  Future<void> contentMediaOpenShareLink();

  Future<void> contentMediaToggleAudioPreview();

  Future<void> contentMediaStopAudioPreview({required bool updateState});

  void contentMediaStopAudioPreviewSilently();

  void contentMediaAdoptAudioPreviewHandle(
    ContentMediaAudioPreviewHandle handle,
  );

  Future<void> contentMediaHandleAudioPreviewComplete(
    ContentMediaAudioPreviewHandle handle,
  );

  Future<void> contentMediaStopAndReleaseAudioPreview(
    ContentMediaAudioPreviewHandle? handle,
  );

  Future<void> contentMediaDisposeAudioPreview();

  void contentMediaResetContentMediaSourceInteraction();

  void contentMediaClearPlainFile();

  void contentMediaClearEncodedMedia();

  void contentMediaClearKeyFiles();

  void contentMediaClearAll();

  Future<void> contentMediaTriggerThresholdClear(String messageKey);

  void contentMediaWipeAndClearSensitiveState();

  List<Uint8List?> contentMediaDetachAllSensitiveBufferReferences();

  Future<void> contentMediaShowGenerateKeyFileDialog();

  Future<void> contentMediaGenerateKeyFileForCurrentSelection();

  Future<void> contentMediaExportCurrentKeyFile();

  void contentMediaClearResultOnly();

  void contentMediaWipeResultBuffers();

  List<Uint8List?> contentMediaDetachResultBufferReferences();

  bool contentMediaIsOperationCurrent(int operationEpoch);

  void contentMediaCancelActiveContentAdmission();

  void contentMediaEnsureContentAdmissionCurrent(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  );

  int contentMediaBeginContentSaveOperation();

  void contentMediaRecordContentSaveIndeterminate();

  void contentMediaPresentPendingSaveIndeterminateIfReady();

  void contentMediaDisposeCancelledContentEncodeResult(
    ToolboxContentMediaEncodeResult result,
  );

  void contentMediaDisposeCancelledContentDecodeResult(
    ToolboxContentMediaDecodeResult result,
  );

  void contentMediaDisposeContentMediaDecodeDescriptor(
    ToolboxContentMediaDecodeDescriptor descriptor,
  );

  void contentMediaClearSensitiveStateForBoundary({
    bool preserveActiveExport = false,
  });

  void contentMediaReleasePrivacyBoundaryIfSafe();

  void contentMediaSetError(
    String key,
    Object error, {
    Map<String, Object?> extraParams = const <String, Object?>{},
    int? operationEpoch,
  });

  void contentMediaSetPlainError(String key);

  void contentMediaHandleContentTextChanged(String value);

  int get contentMediaPlainSize;

  bool get contentMediaPlainSizeExact;

  String get contentMediaPlainSizeLabel;

  void contentMediaWipeCombinedKeyFile();

  void contentMediaWipeBytes(Uint8List? bytes);

  String contentMediaFriendlyMediaError(Object error);

  String contentMediaFriendlyContentMediaMessage(String message);

  String? contentMediaContentMediaErrorKey(String message);

  String contentMediaDecryptedOutputName(String mediaName);

  String? contentMediaDecodedTextOrNull(ToolboxContentMediaDecodeResult result);

  bool contentMediaLooksLikeTextResult(ToolboxContentMediaDecodeResult result);

  String contentMediaExtensionForFileName(String fileName);

  String contentMediaFormatDuration(Duration duration);

  int get contentMediaMinimumImageWidth;

  int get contentMediaMinimumImageHeight;

  int get contentMediaMaxErrorCount;

  int get contentMediaMaxDecryptCount;

  ToolboxContentMediaAttemptPolicy get contentMediaAttemptPolicy;

  String contentMediaDamagedPngName(String fileName);

  Widget contentMediaBuildEncryptionPanel(BuildContext context);

  List<Widget> contentMediaBuildEncryptionControls(BuildContext context);

  Widget contentMediaBuildCascadePicker(BuildContext context);

  Widget contentMediaBuildCredentialPanel(BuildContext context);

  Widget contentMediaBuildSessionLimitPanel(BuildContext context);

  Widget contentMediaBuildContentMediaKeyFileActionRow(BuildContext context);

  Widget contentMediaBuildActionPanel(BuildContext context);

  Widget contentMediaBuildStageCard(BuildContext context);

  Widget contentMediaBuildStatusBlock(BuildContext context, Color accent);

  Widget contentMediaBuildModePanel(BuildContext context);

  Widget contentMediaBuildInputPanel(BuildContext context);

  Widget contentMediaBuildPlainFilePicker(BuildContext context);

  Widget contentMediaBuildMediaPickPanel(BuildContext context);

  Widget contentMediaBuildFormatPanel(BuildContext context);

  Widget contentMediaBuildPngImageOptions(BuildContext context);

  Widget contentMediaBuildResultPanel(BuildContext context);

  Widget contentMediaBuildCreatedMediaPreview(
    BuildContext context,
    ToolboxContentMediaEncodeResult encode,
  );

  bool contentMediaIsContentSaveOperationCurrent(int epoch);
}

@internal
abstract class ContentMediaPageStateBase<TConfig extends ContentMediaPageConfig>
    extends State<TConfig>
    with WidgetsBindingObserver
    implements ContentMediaPageOperations {
  final ToolboxCryptoService contentMediaCryptoService = ToolboxCryptoService();
  late final ToolboxAsymmetricKeyRepository contentMediaManagedKeyRepository =
      widget.managedKeyRepositoryForTesting ?? ToolboxAsymmetricKeyRepository();
  final SensitiveClipboardCoordinator contentMediaClipboardClearer =
      SensitiveClipboardCoordinator();
  final SensitiveUiOperationEpoch contentMediaOperationEpoch =
      SensitiveUiOperationEpoch();
  final ToolboxExternalOperationDomain contentMediaExternalOperationDomain =
      ToolboxExternalOperationDomain(
        scope: 'content-media',
        allowsConcurrentOperations: false,
      );
  late final ToolboxNativePromptInteractionCoordinator
  contentMediaNativePromptCoordinator =
      ToolboxNativePromptInteractionCoordinator(
        operationDomain: contentMediaExternalOperationDomain,
      );
  final ToolboxNativePromptSoftBoundaryGuard
  contentMediaNativePromptBoundaryGuard =
      ToolboxNativePromptSoftBoundaryGuard();
  late final ToolboxPickerInteractionCoordinator contentMediaPickerCoordinator =
      createCryptoPickerInteractionCoordinator(
        operationDomain: contentMediaExternalOperationDomain,
        onFocusRecovered: () {
          contentMediaOperationEpoch.restorePickerFocus();
          contentMediaViewFocused = true;
          contentMediaLifecycleActive = true;
          contentMediaReleasePrivacyBoundaryIfSafe();
        },
      );
  final ToolboxPickerSoftBoundaryGuard contentMediaPickerBoundaryGuard =
      ToolboxPickerSoftBoundaryGuard();
  late final ToolboxExternalNavigationInteractionCoordinator
  contentMediaExternalNavigationCoordinator =
      ToolboxExternalNavigationInteractionCoordinator(
        scope: 'content-media-navigation',
        operationDomain: contentMediaExternalOperationDomain,
      );
  final ToolboxExternalNavigationSoftBoundaryGuard
  contentMediaExternalNavigationBoundaryGuard =
      ToolboxExternalNavigationSoftBoundaryGuard();
  int contentMediaSaveOperationEpoch = 0;
  bool contentMediaExternalSaveInteraction = false;
  bool contentMediaPendingSaveIndeterminate = false;
  ToolboxSecurityWorkCancellationToken?
  contentMediaActiveContentAdmissionCancellation;
  ContentMediaIoAbortHandle? contentMediaActiveContentIoAbort;
  ToolboxPublicShareCancellationToken?
  contentMediaActiveContentUploadCancellation;
  final TextEditingController contentMediaTextController =
      TextEditingController();
  late final NativeCryptoCredentialCoordinator contentMediaCredential =
      NativeCryptoCredentialCoordinator(
        promptInteractionCoordinator: contentMediaNativePromptCoordinator,
        promptForTesting: widget.credentialPromptForTesting,
      );
  final NativeCredentialInputController contentMediaCredentialInput =
      NativeCredentialInputController();
  late final NativePrivateKeyCredentialCoordinator
  contentMediaPrivateKeyCredential = NativePrivateKeyCredentialCoordinator(
    promptInteractionCoordinator: contentMediaNativePromptCoordinator,
  );
  final NativeCredentialInputController
  contentMediaRecipientKeyCredentialInput = NativeCredentialInputController();
  final NativeCredentialInputController contentMediaSigningKeyCredentialInput =
      NativeCredentialInputController();
  final TextEditingController contentMediaKeyFileLengthController =
      TextEditingController(text: '4096');
  final TextEditingController contentMediaMediaUrlController =
      TextEditingController();
  final TextEditingController contentMediaMaxErrorsController =
      TextEditingController(text: '0');
  final TextEditingController contentMediaMaxDecryptsController =
      TextEditingController(text: '0');

  ContentMediaMode contentMediaMode = ContentMediaMode.encode;
  ContentMediaCredentialMode contentMediaCredentialMode =
      ContentMediaCredentialMode.passphrase;
  ContentMediaInputKind contentMediaInputKind = ContentMediaInputKind.text;
  ToolboxContentMediaFormat contentMediaFormat =
      ToolboxContentMediaFormat.imagePng;
  ToolboxCryptoAlgorithm contentMediaAlgorithm =
      ToolboxCryptoAlgorithm.xchacha20Poly1305;
  ToolboxCryptoStrength contentMediaStrength = ToolboxCryptoStrength.standard;
  ToolboxCryptoKeyBits contentMediaKeyBits = ToolboxCryptoKeyBits.bits256;
  ToolboxCryptoMacAlgorithm contentMediaMacAlgorithm =
      ToolboxCryptoMacAlgorithm.sha256;
  ToolboxCryptoSignatureMode contentMediaSignatureMode =
      ToolboxCryptoSignatureMode.none;
  ContentMediaImageMinimum contentMediaImageMinimum =
      ContentMediaImageMinimum.square512;
  ToolboxContentMediaImageFillMode contentMediaImageFillMode =
      ToolboxContentMediaImageFillMode.softGradient;
  List<ToolboxCryptoCascadeCipher> contentMediaCascade =
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.serpent,
      ];

  CryptoPickedFile? contentMediaSourceFile;
  CryptoPickedFile? contentMediaMediaFile;
  ToolboxCryptoCombinedKeyFileResult? contentMediaCombinedKeyFile;
  ToolboxManagedAsymmetricKeySelection? contentMediaRecipientKey;
  ToolboxManagedAsymmetricKeySelection? contentMediaSigningKey;
  ToolboxManagedAsymmetricKeySelection? contentMediaVerificationKey;
  ToolboxContentMediaEncodeResult? contentMediaEncodeResult;
  ToolboxContentMediaDecodeResult? contentMediaDecodeResult;
  ToolboxPublicShareResult? contentMediaShareResult;
  ToolboxPublicShareProviderId contentMediaShareProvider =
      ToolboxPublicShareProviderId.uguu;
  Uint8List? contentMediaOutputBytes;
  String? contentMediaOutputName;
  String? contentMediaRestoredText;
  String? contentMediaSavedPath;
  String? contentMediaStatusMessage;
  String? contentMediaError;
  bool contentMediaBusy = false;
  bool contentMediaUploading = false;
  bool contentMediaConfigExpanded = false;
  final ContentMediaAudioPreviewOwnershipGuard contentMediaPreviewOwnership =
      ContentMediaAudioPreviewOwnershipGuard();
  ContentMediaAudioPreviewHandle? contentMediaPreviewHandle;
  bool contentMediaPreviewPlaying = false;
  bool contentMediaDefaultsApplied = false;
  bool contentMediaConfirmNewCredentials = false;
  int contentMediaFailedAttempts = 0;
  int contentMediaSuccessfulDecrypts = 0;
  int contentMediaTextDisplayCodeUnits = 0;
  int contentMediaTextDisplayBytes = 0;
  bool contentMediaTextDisplaySizeExact = true;
  bool contentMediaPrivacyBoundaryActive = false;
  bool contentMediaLifecycleActive = true;
  bool contentMediaViewFocused = true;
  int contentMediaContentTextRevision = 0;
  int contentMediaManagedKeyRevision = 0;

  bool contentMediaCheckInput({required bool encode}) {
    if (contentMediaBusy ||
        contentMediaUploading ||
        !contentMediaOperationEpoch.isActive) {
      return false;
    }
    if (encode) {
      final text = contentMediaInputKind == ContentMediaInputKind.text;
      if (text
          ? contentMediaTextController.text.isEmpty
          : (contentMediaSourceFile?.bytes.isEmpty ?? true)) {
        contentMediaSetPlainError(
          'toolbox.crypto.content_media.error_need_content',
        );
        return false;
      }
      // Larger inputs keep the exact check in the admitted worker.
      if (text &&
          (contentMediaTextController.text.length > widget.textUtf8Limit ||
              (contentMediaTextController.text.length <=
                      widget.synchronousSizeDisplayCodeUnitLimit &&
                  contentMediaTextController.text.length ==
                      contentMediaTextDisplayCodeUnits &&
                  !contentMediaTextDisplaySizeExact))) {
        contentMediaSetPlainError(
          'toolbox.crypto.content_media.error_envelope_too_large',
        );
        return false;
      }
    } else if (contentMediaMediaFile == null) {
      contentMediaSetPlainError(
        'toolbox.crypto.content_media.error_need_media',
      );
      return false;
    }
    if (contentMediaCredentialMode == ContentMediaCredentialMode.managedKey &&
        contentMediaRecipientKey == null) {
      contentMediaSetPlainError('toolbox.crypto.managed_key.error_required');
      return false;
    }
    return true;
  }

  ShareOutputKind? get contentMediaOutputKind {
    final bytes = contentMediaOutputBytes;
    if (bytes == null) return null;
    if (identical(bytes, contentMediaEncodeResult?.bytes)) {
      return ShareOutputKind.carrier;
    }
    if (identical(bytes, contentMediaDecodeResult?.plainBytes)) {
      return ShareOutputKind.plaintext;
    }
    return null;
  }

  bool get contentMediaIsEncode => contentMediaMode == ContentMediaMode.encode;

  ToolboxSecurityWorkAdmissionController get contentMediaAdmissionController =>
      widget.contentMediaAdmissionController;
}
