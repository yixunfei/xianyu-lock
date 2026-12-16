import 'dart:async';
import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'steganography_page_dependencies.dart';
import '../../../features/secure_communication/communication_artifacts.dart';

const List<String> steganographyAudioExtensions = <String>[
  'wav',
  'wave',
  'm4a',
  'm4b',
  'm4r',
  'mp4',
  'aac',
  'mp3',
  'mp2',
  'mpga',
  'flac',
  'ogg',
  'oga',
  'opus',
  'weba',
  'wma',
  'aiff',
  'aif',
  'aifc',
  'caf',
  'mka',
  'ac3',
  'eac3',
  'ape',
  'amr',
  'au',
  'snd',
  'ra',
  'ram',
];

const List<String> steganographyVideoExtensions = <String>[
  'mp4',
  'mov',
  'm4v',
  'f4v',
  '3gp',
  '3g2',
  'mkv',
  'webm',
  'avi',
  'wmv',
  'flv',
  'mpeg',
  'mpg',
  'mpe',
  'mpv',
  'ts',
  'mts',
  'm2ts',
  'vob',
  'ogv',
  'asf',
  'rm',
  'rmvb',
  'divx',
  'mxf',
];

class SteganographyLocatorConfirmationDeclined implements Exception {
  const SteganographyLocatorConfirmationDeclined();
}

class SteganographyPayloadKdfConfirmationDeclined implements Exception {
  const SteganographyPayloadKdfConfirmationDeclined();
}

class SteganographyPrivateKeyCredentialDeclined implements Exception {
  const SteganographyPrivateKeyCredentialDeclined();
}

final class SteganographyWriteCredentials {
  const SteganographyWriteCredentials({
    required this.hidden,
    required this.cover,
    required this.signingPrivateKey,
    required this.signingKey,
  });

  final CryptoNativeCredentialHandle? hidden;
  final CryptoNativeCredentialHandle? cover;
  final CryptoNativeCredentialHandle? signingPrivateKey;
  final CryptoNativeAsymmetricKey? signingKey;

  void dispose() {
    hidden?.dispose();
    cover?.dispose();
    signingPrivateKey?.dispose();
    signingKey?.dispose();
  }
}

@internal
abstract class SteganographyPageConfig extends StatefulWidget {
  const SteganographyPageConfig({
    this.initialText = '',
    this.onCommunicationReturn,
    this.onExchangeReturn,
    this.initiallyReveal = false,
    this.initialDualLayerEnabled = false,
    this.initialFileWorkspace = false,
    this.initialAdvancedExpandedForTesting = false,
    this.initialMediaKindForTesting = ToolboxSteganographyMediaKind.image,
    this.onFileEncryptionErrorForTesting,
    this.admissionControllerForTesting,
    this.initialKeyFileBytesForTesting,
    this.initialKeyFileNameForTesting = 'stego-test-key.bin',
    this.openPickerForTesting,
    this.openPickerTimeoutForTesting = const Duration(seconds: 60),
    this.openPickerAdoptionTimeoutForTesting = const Duration(seconds: 10),
    this.savePickerForTesting,
    this.localSaveForTesting,
    this.platformWritesSaveBytesForTesting,
    this.webDownloadForTesting,
    this.savePickerTimeoutForTesting = const Duration(seconds: 60),
    this.saveAdoptionTimeoutForTesting = const Duration(seconds: 10),
    this.secureFileHandleProviderForTesting,
    this.localSourceDeletionSupportedForTesting,
    this.onManageKeys,
    this.managedKeyRepositoryForTesting,
    this.decodeFailureTrackerForTesting,
    this.credentialPromptForTesting,
    super.key,
  });

  final String initialText;
  final ValueChanged<SecureCommunicationArtifact>? onCommunicationReturn;
  final ValueChanged<SecureCommunicationExchangePayload>? onExchangeReturn;
  final bool initiallyReveal;
  final bool initialDualLayerEnabled;
  final bool initialFileWorkspace;
  final bool initialAdvancedExpandedForTesting;
  final ToolboxSteganographyMediaKind initialMediaKindForTesting;
  final void Function(Object error, StackTrace stackTrace)?
  onFileEncryptionErrorForTesting;
  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final Uint8List? initialKeyFileBytesForTesting;
  final String initialKeyFileNameForTesting;
  final CryptoPlatformFilesPickerForTesting? openPickerForTesting;
  final Duration openPickerTimeoutForTesting;
  final Duration openPickerAdoptionTimeoutForTesting;
  final CryptoSavePickerForTesting? savePickerForTesting;
  final CryptoLocalSaveForTesting? localSaveForTesting;
  final bool? platformWritesSaveBytesForTesting;
  final bool? webDownloadForTesting;
  final Duration savePickerTimeoutForTesting;
  final Duration saveAdoptionTimeoutForTesting;
  final ToolboxSecureFileHandleProvider? secureFileHandleProviderForTesting;
  final bool? localSourceDeletionSupportedForTesting;
  final VoidCallback? onManageKeys;
  final ToolboxAsymmetricKeyRepository? managedKeyRepositoryForTesting;
  final SteganographyDecodeFailureTracker? decodeFailureTrackerForTesting;
  final NativeCryptoCredentialPrompt? credentialPromptForTesting;
}

abstract interface class SteganographyPagePresentationOperations {
  bool get steganographyHasControlledPickerSoftBoundary;

  bool steganographyIsControlledPickerSoftBoundary(
    ToolboxPickerInteraction? interaction,
  );

  void steganographyWatchControlledPickerSoftBoundaryCancellation();

  void steganographyClearAfterAbandonedPickerSoftBoundary(
    ToolboxPickerInteraction interaction,
  );

  Widget steganographyBuildCryptoAdvancedPanel();

  Widget steganographyBuildCustomCascadeControls();

  Future<void> steganographyShowStegoGuide();

  Widget steganographyBuildStagePanel(BuildContext context);

  void steganographySetWorkspace(SteganographyWorkspace value);

  void steganographySetStegoMode(SteganographyMode value);

  void steganographySetFileMode(SteganographyFileMode value);

  void steganographySetMediaKind(ToolboxSteganographyMediaKind value);

  Widget steganographyBuildInputPanel(BuildContext context);

  Widget steganographyBuildActionPanel(BuildContext context);

  Widget steganographyBuildRevealedCarrierActions(BuildContext context);

  Widget steganographyBuildFilePanel(BuildContext context);

  Widget steganographyBuildHashPanel(BuildContext context);

  Widget steganographyBuildResultPanel(BuildContext context);

  Widget steganographyBuildFileResultPanel(BuildContext context);

  Widget steganographyBuildStegoPublicUploadPanel(
    BuildContext context, {
    bool fileMode = false,
  });

  Widget steganographyBuildFingerprintPanel(
    BuildContext context,
    ToolboxSteganographyCarrierFingerprint fingerprint,
  );

  Widget steganographyBuildWritePreviewPanel(
    BuildContext context,
    ToolboxSteganographyCapacityCheck check,
  );

  Widget steganographyBuildHashResultPanel(BuildContext context);

  Widget steganographyBuildPreviewPanel(BuildContext context);

  Widget steganographyBuildBoundaryPanel(BuildContext context);

  Widget steganographyBuildMessagePanel(
    BuildContext context, {
    required String text,
    required IconData icon,
    required Color color,
    required Color foreground,
    bool busy = false,
  });

  Widget steganographyBuildInlineNotice(
    BuildContext context, {
    required IconData icon,
    required String text,
  });

  Widget steganographyBuildAlgorithmSafetyNotice(BuildContext context);

  ButtonStyle steganographyGreenActionButtonStyle(BuildContext context);

  String steganographyKeyFileSummary(BuildContext context);

  Widget steganographyImageTile({
    required BuildContext context,
    required String titleKey,
    required ui.Image? image,
  });

  Future<({CryptoPickedFile file, int operationEpoch})?>
  steganographyPickStegoFilePurposeBound({
    required String purpose,
    required int maxBytes,
    List<String>? allowedExtensions,
    FileType? pickerType,
  });

  Future<({CryptoPickedPathFile file, int operationEpoch})?>
  steganographyPickStegoFilePathPurposeBound({
    required String purpose,
    required int maxBytes,
    Map<String, int>? extensionMaxBytes,
    List<String>? allowedExtensions,
    FileType? pickerType,
  });

  bool get steganographyLocalSourceDeletionSupported;

  String? steganographyLocalSourcePathForDeletion(CryptoPickedFile file);

  bool get steganographyCanDeleteOriginalCarrier;

  Future<ui.Image> steganographyValidateAndDecodePickedImagePreview(
    Uint8List bytes, {
    required int operationEpoch,
  });

  Future<void> steganographyPickMedia();

  Future<void> steganographyLoadNetworkMedia();

  Future<void> steganographyPickKeyFile();

  Future<void> steganographyShowKeyFileDialog();

  Future<void> steganographyGenerateKeyFile();

  Future<void> steganographySaveKeyFile();

  Future<void> steganographyPickCryptoFile();

  Future<void> steganographyPickCoverCryptoFile();

  Future<void> steganographyPickHashFile();

  Future<void> steganographyPickAnyFile({
    required String purpose,
    required int maxBytes,
    required void Function(CryptoPickedFile file, Uint8List bytes) onPicked,
    required String errorZh,
    required String errorEn,
  });

  int steganographyMaxMediaPickBytes(ToolboxSteganographyMediaKind kind);

  Future<ToolboxPickerSaveResult> steganographySaveStegoBytesPurposeBound({
    required int saveLease,
    required String purpose,
    required String dialogTitle,
    required String fileName,
    required String extension,
    required Uint8List bytes,
    required List<String> fallbackSegments,
    required String fallbackFileName,
  });

  void steganographyRecordSaveIndeterminate();

  void steganographyPresentPendingSaveIndeterminateIfReady();

  Future<bool> steganographyConfirmCarrierOverwriteOnce();

  Future<bool> steganographyConfirmCapacityMode(
    ToolboxSteganographyCapacityCheck capacity, {
    required int operationEpoch,
  });

  Future<bool> steganographyConfirmHighCostRevealLocator(
    ToolboxSteganographyLocatorReadPlan plan, {
    required int operationEpoch,
  });

  Future<bool> steganographyConfirmHighCostPayloadKdf(
    ToolboxCryptoKdfResourceEstimate kdf, {
    required int operationEpoch,
  });
}

abstract interface class SteganographyPageProcessingOperations {
  Future<void> steganographyPreviewTextWrite();

  Future<ToolboxSteganographyEmbedResult>
  steganographyRunPreparedTextEmbedPipeline({
    required Uint8List source,
    required ToolboxSteganographyCapacityCheck capacity,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
  });

  Future<ToolboxSteganographyFileEmbedResult>
  steganographyRunPreparedTextFilePathEmbedPipeline({
    required String sourcePath,
    required int sourceBytes,
    required String targetPath,
    required ToolboxSteganographyCapacityCheck capacity,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
  });

  SteganographyPreparedEmbedConfig steganographyPreparedEmbedConfig({
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
    required CryptoNativeAsymmetricKey? signingPrivateKey,
    required CryptoNativeCredentialHandle? hiddenCredential,
    required CryptoNativeCredentialHandle? coverCredential,
  });

  Future<void> steganographyEmbed();

  int steganographyEstimatedRevealBlockBytes(Uint8List carrierBytes);

  Future<SteganographyPreparedRevealExtraction>
  steganographyRunPreparedRevealExtractionPipeline({
    required Uint8List source,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  });

  Future<SteganographyPreparedRevealExtraction>
  steganographyRunPreparedFilePathRevealExtractionPipeline({
    required String sourcePath,
    required int sourceBytes,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  });

  Future<ToolboxSteganographyRevealResult>
  steganographyRunPreparedTextRevealPipeline({
    required Uint8List source,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  });

  SteganographyPreparedDecryptConfig steganographyPreparedDecryptConfig(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellation,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  );

  Future<void> steganographyReveal();

  Future<void> steganographyPreviewFileWrite();

  Future<ToolboxSteganographyEmbedResult>
  steganographyRunPreparedFileEmbedPipeline({
    required Uint8List carrier,
    required Uint8List file,
    required ToolboxSteganographyCapacityCheck capacity,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
  });

  Future<ToolboxSteganographyFileEmbedResult>
  steganographyRunPreparedFilePathEmbedPipeline({
    required String sourcePath,
    required int sourceBytes,
    required String targetPath,
    required Uint8List file,
    required ToolboxSteganographyCapacityCheck capacity,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
  });

  Future<void> steganographyEncryptFile();

  Future<ToolboxSteganographyDecryptedPayload>
  steganographyRunPreparedFileRevealPipeline({
    required Uint8List source,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  });

  Future<void> steganographyDecryptFile();

  Future<void> steganographyHashFile();

  Future<void> steganographySaveOutput();

  Future<void> steganographyUploadStegoPngToUguu({required bool fileMode});

  Future<void> steganographyUploadOutput({required bool fileMode});

  Future<void> steganographyCopyStegoUploadLink();

  Future<void> steganographyOpenStegoUploadLink();

  Future<bool> steganographyConfirmCarrierSourceAction({
    required String titleKey,
    required String bodyKey,
    required String actionKey,
    required Key dialogKey,
  });

  Future<void> steganographyExportRevealedCarrierCopy();

  Future<void> steganographyDeleteOriginalCarrier();

  Future<void> steganographySaveFileOutput();

  Future<void> steganographyCopyFingerprint(
    ToolboxSteganographyCarrierFingerprint fingerprint,
  );

  Future<void> steganographySaveFingerprintFile(
    ToolboxSteganographyCarrierFingerprint fingerprint,
  );

  Future<void> steganographySaveFingerprintAfterCarrier(
    ToolboxSteganographyCarrierFingerprint fingerprint, {
    required String baseName,
    required int saveLease,
  });

  Future<ToolboxPickerSaveResult> steganographyWriteFingerprintFile(
    ToolboxSteganographyCarrierFingerprint fingerprint, {
    required String baseName,
    required int saveLease,
  });

  Future<void> steganographyPickFingerprintFile();

  Future<bool> steganographyVerifyExpectedFingerprint(
    Uint8List source, {
    required int operationEpoch,
  });

  Future<bool> steganographyVerifyExpectedFileFingerprint({
    required int operationEpoch,
  });

  String steganographyFingerprintBaseName();

  bool steganographyIsCurrentStegoFingerprint(
    ToolboxSteganographyCarrierFingerprint fingerprint,
  );

  Future<void> steganographyRecordLocalStegoCarrier({
    required ToolboxSteganographyCarrierFingerprint fingerprint,
    required int saveLease,
    required bool Function() sourceIsCurrent,
  });

  Future<void> steganographyClearLocalStegoVault();

  Future<bool> steganographyLookupLocalStegoCarrier(
    ToolboxSteganographyCarrierFingerprint fingerprint, {
    required int operationEpoch,
  });

  Future<void> steganographyShowRevealedTextDialog(
    String text, {
    required int operationEpoch,
  });
}

abstract interface class SteganographyPageSessionOperations {
  Future<ui.Image> steganographyDecodePreview(Uint8List bytes);

  void steganographyClearResults();

  void steganographyClearFileResults();

  void steganographyClearPrimaryFileInputValues();

  void steganographyClearCoverLayerInputValues();

  void steganographyClearFileInputs();

  void steganographySetDualLayerEnabled(bool value);

  void steganographyClearKeyFiles();

  Future<SteganographyPreparedKeyFileBundle> steganographyPrepareKeyFileEntries(
    List<SteganographyKeyFileEntry> entries, {
    required int operationEpoch,
  });

  void steganographyAdoptPreparedKeyFileEntries(
    List<SteganographyKeyFileEntry> entries,
    SteganographyPreparedKeyFileBundle prepared,
  );

  int steganographyCompareKeyFileEntries(
    SteganographyKeyFileEntry left,
    SteganographyKeyFileEntry right,
  );

  void steganographyResetFileCrypto();

  void steganographyResetCoverFileCrypto();

  void steganographyResetFileCarrier();

  void steganographyResetHash();

  void steganographyClearSourceAndResult();

  ui.Image? steganographyDetachCarrierState();

  void steganographyResetAll();

  void steganographyResetStegoPickerInteractions();

  void steganographyClearSecretInputs();

  void steganographyClearSensitiveStateForBoundary();

  void steganographyClearSensitiveStateValues();

  bool steganographyIsOperationCurrent(int operationEpoch);

  int steganographyBeginStegoSaveLease();

  void steganographyInvalidateStegoSaveLease();

  bool steganographyOwnsStegoSaveLease(int saveLease);

  bool steganographyCanAdoptStegoSaveResult(int saveLease);

  void steganographyFinishStegoSaveLease(int saveLease);

  ToolboxSecurityWorkCancellationToken steganographyBeginStegoAdmission();

  void steganographyFinishStegoAdmission(
    ToolboxSecurityWorkCancellationToken cancellation,
  );

  void steganographyEnsureStegoAdmissionCurrent(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellation,
  );

  Future<T> steganographyScheduleStegoStage<T>({
    required ToolboxSecurityWorkSpec spec,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required Future<T> Function() body,
    FutureOr<void> Function(T result)? disposeCancelledResult,
  });

  void steganographyBorrowStegoBuffer(Uint8List? bytes);

  void steganographyReleaseStegoBuffer(Uint8List? bytes);

  void steganographyWipeStegoBuffer(Uint8List? bytes);

  Future<T> steganographyWithBorrowedStegoBuffers<T>(
    Iterable<Uint8List?> buffers,
    Future<T> Function() operation,
  );

  Future<T> steganographyWithOwnedStegoWorkerCopies<T>(
    List<Uint8List?> sources,
    Future<T> Function(List<Uint8List?> copies) operation,
  );

  Future<T> steganographyRunAdmittedStegoCpuStage<T>({
    required String action,
    required StegoSecurityWorkStage stage,
    required int operationEpoch,
    required int inputBytes,
    required int carrierBytes,
    required int decodedPixelBytes,
    required List<Uint8List?> sources,
    required Future<T> Function(List<Uint8List?> copies) worker,
    FutureOr<void> Function(T result)? disposeCancelledResult,
  });

  Future<ToolboxSteganographyCarrierFingerprint>
  steganographyComputeAdmittedCarrierFingerprint(
    Uint8List source, {
    required int operationEpoch,
  });

  Future<SteganographyImageCarrierNormalizationResult>
  steganographyNormalizePickedImageCarrier(
    Uint8List source, {
    required int operationEpoch,
    required bool preserveExistingPayload,
  });

  String steganographyStegoTextOutputName();

  String steganographyStegoFileOutputName();

  Duration? get steganographyDecodeLockRemaining;

  Duration? steganographyDecodeLockRemainingForKey(String key);

  bool get steganographyIsRevealMode;

  bool get steganographyIsUnsupportedMediaWrite;

  bool get steganographyRecommendsHighSecurityKeyFile;

  Future<ToolboxSteganographyCapacityCheck?>
  steganographyEnsureTextWriteCapacity({
    required Uint8List source,
    required int operationEpoch,
  });

  Future<ToolboxSteganographyCapacityCheck?>
  steganographyEnsureTextFilePathWriteCapacity({
    required String sourcePath,
    required int sourceBytes,
    required int operationEpoch,
  });

  Future<ToolboxSteganographyCapacityCheck?>
  steganographyEnsureFileWriteCapacity({
    required Uint8List carrier,
    required Uint8List file,
    required int operationEpoch,
  });

  Future<ToolboxSteganographyCapacityCheck?>
  steganographyEnsureFilePathWriteCapacity({
    required String sourcePath,
    required int sourceBytes,
    required Uint8List file,
    required int operationEpoch,
  });

  String steganographyCapacityCheckText(
    BuildContext context,
    ToolboxSteganographyCapacityCheck check,
  );

  String steganographyDualLayerBytesText(
    BuildContext context, {
    required int coverBytes,
    required int hiddenBytes,
  });

  int steganographyEstimatedOutputBytes({
    required int sourceBytes,
    required ToolboxSteganographyCapacityCheck check,
  });

  int steganographyEstimatedPngOutputBytes(
    ToolboxSteganographyCapacityCheck check,
  );

  Future<bool> steganographyEnsureDecodeUnlocked();

  Future<void> steganographyRegisterDecodeSuccess(Uint8List? source);

  Future<SteganographyDecodeFailureStatus> steganographyRegisterDecodeFailure(
    Uint8List? source,
  );

  Future<String?> steganographyApplyDecodeFailureProtection(
    Object error,
    Uint8List? source,
  );

  String steganographyDecodeFailureStatusText(
    BuildContext context,
    SteganographyDecodeFailureStatus status,
  );

  String steganographyDecodeLockText(BuildContext context, Duration remaining);

  String steganographyGenericDecodeFailureText(BuildContext context);

  String steganographyCurrentSourceFailureKey(Uint8List? source);

  String steganographyFailureKeyForFingerprint(
    ToolboxSteganographyCarrierFingerprint fingerprint,
  );

  List<String>? steganographyMediaAllowedExtensions(
    ToolboxSteganographyMediaKind kind,
  );

  String steganographyMediaLabel(
    BuildContext context,
    ToolboxSteganographyMediaKind kind,
  );

  String steganographyWorkspaceLabel(
    BuildContext context,
    SteganographyWorkspace workspace,
  );

  String steganographyAlgorithmSafetyText(
    BuildContext context,
    ToolboxCryptoAlgorithm encryption,
  );

  String steganographyEncryptionLabel(
    BuildContext context,
    ToolboxCryptoAlgorithm encryption,
  );

  String steganographyStrengthLabel(
    BuildContext context,
    ToolboxCryptoStrength strength,
  );

  String steganographyHashLabel(
    BuildContext context,
    ToolboxCryptoHashAlgorithm algorithm,
  );

  String steganographyFormatBytes(int bytes);

  String steganographyFriendlyError(BuildContext context, Object error);

  int get steganographyStegoDecodedPixelReservation;

  List<ToolboxCryptoCascadeCipher>? get steganographySelectedCascade;

  Uint8List? get steganographyActiveKeyFileBytes;

  bool get steganographyShouldShowPreviewPanel;

  bool get steganographyIsDecodeLocked;

  bool get steganographyIsWriteBlocked;

  ToolboxSecurityWorkAdmissionController get steganographyAdmissionController;
}

@internal
abstract class SteganographyPageStateBase<T extends SteganographyPageConfig>
    extends State<T>
    with WidgetsBindingObserver
    implements
        SteganographyPagePresentationOperations,
        SteganographyPageProcessingOperations,
        SteganographyPageSessionOperations {
  Future<void> steganographyAdoptPickedImageCarrier({
    required CryptoPickedFile file,
    required int operationEpoch,
  });

  void steganographyReportMediaPickError(
    Object error, {
    required bool beginNewEpoch,
  });

  late final ToolboxAsymmetricKeyRepository steganographyManagedKeyRepository =
      widget.managedKeyRepositoryForTesting ?? ToolboxAsymmetricKeyRepository();
  Future<SteganographyWriteCredentials?>
  steganographyAcquireWriteCredentials() async {
    CryptoNativeCredentialHandle? signing;
    CryptoNativeAsymmetricKey? signingKey;
    CryptoNativeCredentialHandle? hidden;
    CryptoNativeCredentialHandle? cover;
    var retained = false;
    try {
      if (steganographySigningKey != null) {
        signing = await _acquireSteganographySigningCredential();
        if (signing == null) {
          return null;
        }
        signingKey = await steganographyManagedKeyRepository
            .loadEncryptedPrivateKeyHandle(
              fingerprint: steganographySigningKey!.record.fingerprint,
              passphrase: signing,
            );
      }
      if (!mounted) {
        return null;
      }
      final argon2MemoryKib = math.max(
        steganographyStrength.argon2MemoryKib,
        steganographyLocatorStrength.cryptoStrength.argon2MemoryKib,
      );
      if ((steganographyHiddenCredentialInput.configured ||
              steganographyCoverCredentialInput.configured) &&
          !await steganographyCredential.ensureMemoryProtection(
            context: context,
            knownCredentialBytes: [
              steganographyHiddenCredentialInput.selectedBytes ?? 0,
              steganographyCoverCredentialInput.selectedBytes ?? 0,
            ].reduce((a, b) => a > b ? a : b),
            argon2MemoryKib: argon2MemoryKib,
          )) {
        return null;
      }
      if (!mounted) {
        return null;
      }
      if (steganographyDualLayerEnabled) {
        final acquiredCover = steganographyCoverCredentialInput.configured
            ? steganographyCoverCredentialInput.duplicateSelection()
            : await steganographyCredential.prompt(
                context: context,
                argon2MemoryKib: argon2MemoryKib,
                confirmation: steganographyConfirmNewCredentials,
                allowEmpty: false,
                minimumUnicodeScalars: 1,
                purpose: NativeCryptoCredentialPurpose.steganographyCoverWrite,
                warnIfWeak: true,
              );
        if (!acquiredCover.accepted) {
          return null;
        }
        cover = acquiredCover.credential;
      }
      if (!mounted) {
        return null;
      }
      final acquiredHidden = steganographyHiddenCredentialInput.configured
          ? steganographyHiddenCredentialInput.duplicateSelection()
          : await steganographyCredential.prompt(
              context: context,
              argon2MemoryKib: argon2MemoryKib,
              confirmation: steganographyConfirmNewCredentials,
              allowEmpty: steganographyActiveKeyFileBytes != null,
              minimumUnicodeScalars: steganographyActiveKeyFileBytes != null
                  ? 0
                  : 1,
              purpose: NativeCryptoCredentialPurpose.steganographyHiddenWrite,
              warnIfWeak: true,
            );
      if (!acquiredHidden.accepted) {
        return null;
      }
      hidden = acquiredHidden.credential;
      if (cover != null && hidden != null && cover.equals(hidden)) {
        throw const ToolboxCryptoException(
          'Dual-layer protected credentials must be different.',
        );
      }
      retained = true;
      return SteganographyWriteCredentials(
        hidden: hidden,
        cover: cover,
        signingPrivateKey: signing,
        signingKey: signingKey,
      );
    } finally {
      if (!retained) {
        hidden?.dispose();
        cover?.dispose();
        signing?.dispose();
        signingKey?.dispose();
      }
    }
  }

  Future<CryptoNativeCredentialHandle?>
  _acquireSteganographySigningCredential() async {
    if (!steganographySigningKeyCredentialInput.configured) {
      return steganographyPrivateKeyCredential.prompt(
        context: context,
        confirmation: false,
      );
    }
    final admitted = await steganographyPrivateKeyCredential
        .ensureMemoryProtection(
          context: context,
          knownCredentialBytes:
              steganographySigningKeyCredentialInput.selectedBytes,
        );
    if (!admitted || !mounted) {
      return null;
    }
    return steganographySigningKeyCredentialInput
        .duplicateSelection()
        .credential;
  }

  Future<NativeCryptoCredentialResult> steganographyAcquireRevealCredential(
    ToolboxSteganographyLocatorReadPlan plan,
  ) async {
    if (steganographyHiddenCredentialInput.configured) {
      final admitted = await steganographyCredential.ensureMemoryProtection(
        context: context,
        knownCredentialBytes: steganographyHiddenCredentialInput.selectedBytes,
        argon2MemoryKib: plan.locatorStrength.cryptoStrength.argon2MemoryKib,
      );
      if (!admitted) {
        return const NativeCryptoCredentialResult.cancelled();
      }
      return steganographyHiddenCredentialInput.duplicateSelection();
    }
    return steganographyCredential.prompt(
      context: context,
      argon2MemoryKib: plan.locatorStrength.cryptoStrength.argon2MemoryKib,
      confirmation: false,
      allowEmpty: steganographyActiveKeyFileBytes != null,
      minimumUnicodeScalars: 0,
      purpose: NativeCryptoCredentialPurpose.steganographyReveal,
    );
  }

  Future<bool> steganographyConfirmAndProtectPayloadKdf(
    ToolboxCryptoKdfResourceEstimate kdf, {
    required int operationEpoch,
  }) async {
    if (!await steganographyConfirmHighCostPayloadKdf(
          kdf,
          operationEpoch: operationEpoch,
        ) ||
        !mounted ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return false;
    }
    return steganographyCredential.ensureMemoryProtection(
      context: context,
      argon2MemoryKib: kdf.memoryKib,
    );
  }

  final SteganographyPreparedEmbedController
  steganographyPreparedEmbedController =
      const SteganographyPreparedEmbedController();
  final SteganographyPreparedRevealController
  steganographyPreparedRevealController =
      const SteganographyPreparedRevealController();
  final SteganographyPreparedDecryptController
  steganographyPreparedDecryptController =
      const SteganographyPreparedDecryptController();
  final ToolboxStegoLocalIndexService steganographyLocalStegoIndex =
      ToolboxStegoLocalIndexService();
  final TextEditingController steganographySecretController =
      TextEditingController();
  final TextEditingController steganographyCoverSecretController =
      TextEditingController();
  final TextEditingController steganographyMediaUrlController =
      TextEditingController();
  final SensitiveClipboardCoordinator steganographyClipboardClearer =
      SensitiveClipboardCoordinator();
  final SensitiveUiOperationEpoch steganographyOperationEpoch =
      SensitiveUiOperationEpoch();
  final ToolboxExternalOperationDomain steganographyExternalOperationDomain =
      ToolboxExternalOperationDomain(
        scope: 'steganography',
        allowsConcurrentOperations: false,
      );
  late final ToolboxNativePromptInteractionCoordinator
  steganographyNativePromptCoordinator =
      ToolboxNativePromptInteractionCoordinator(
        operationDomain: steganographyExternalOperationDomain,
      );
  final ToolboxNativePromptSoftBoundaryGuard
  steganographyNativePromptBoundaryGuard =
      ToolboxNativePromptSoftBoundaryGuard();
  final ToolboxPickerInteractionGate steganographyPickerGate =
      ToolboxPickerInteractionGate();
  late final ToolboxPickerInteractionCoordinator
  steganographySavePickerCoordinator = createCryptoPickerInteractionCoordinator(
    gate: steganographyPickerGate,
    operationDomain: steganographyExternalOperationDomain,
    onFocusRecovered: steganographyOperationEpoch.restorePickerFocus,
  );
  late final ToolboxPickerInteractionCoordinator
  steganographyOpenPickerCoordinator = createCryptoPickerInteractionCoordinator(
    gate: steganographyPickerGate,
    operationDomain: steganographyExternalOperationDomain,
    onFocusRecovered: steganographyOperationEpoch.restorePickerFocus,
  );
  late final ToolboxExternalNavigationInteractionCoordinator
  steganographyExternalNavigationCoordinator =
      ToolboxExternalNavigationInteractionCoordinator(
        scope: 'steganography-navigation',
        operationDomain: steganographyExternalOperationDomain,
      );
  final ToolboxExternalNavigationSoftBoundaryGuard
  steganographyExternalNavigationBoundaryGuard =
      ToolboxExternalNavigationSoftBoundaryGuard();
  ToolboxPickerInteraction? steganographyWatchedOpenPickerSoftBoundary;
  ToolboxPickerInteraction? steganographyWatchedSavePickerSoftBoundary;
  ToolboxSecurityWorkCancellationToken?
  steganographyActiveStegoAdmissionCancellation;
  final Map<Uint8List, int> steganographyBorrowedSensitiveBuffers =
      Map<Uint8List, int>.identity();
  final Map<Uint8List, bool> steganographyDeferredSensitiveWipes =
      Map<Uint8List, bool>.identity();
  late final NativeCryptoCredentialCoordinator steganographyCredential =
      NativeCryptoCredentialCoordinator(
        promptInteractionCoordinator: steganographyNativePromptCoordinator,
        promptForTesting: widget.credentialPromptForTesting,
      );
  final NativeCredentialInputController steganographyHiddenCredentialInput =
      NativeCredentialInputController();
  final NativeCredentialInputController steganographyCoverCredentialInput =
      NativeCredentialInputController();
  late final NativePrivateKeyCredentialCoordinator
  steganographyPrivateKeyCredential = NativePrivateKeyCredentialCoordinator(
    promptInteractionCoordinator: steganographyNativePromptCoordinator,
  );
  final NativeCredentialInputController
  steganographyRecipientKeyCredentialInput = NativeCredentialInputController();
  final NativeCredentialInputController steganographySigningKeyCredentialInput =
      NativeCredentialInputController();
  final TextEditingController steganographyKeyFileLengthController =
      TextEditingController(text: '256');

  SteganographyWorkspace steganographyWorkspace =
      SteganographyWorkspace.steganography;
  SteganographyMode steganographyMode = SteganographyMode.embed;
  SteganographyFileMode steganographyFileMode = SteganographyFileMode.encrypt;
  ToolboxSteganographyMediaKind steganographyMediaKind =
      ToolboxSteganographyMediaKind.image;
  ToolboxCryptoAlgorithm steganographyEncryption =
      ToolboxCryptoAlgorithm.xchacha20Poly1305;
  ToolboxCryptoStrength steganographyStrength = ToolboxCryptoStrength.standard;
  ToolboxCryptoHashAlgorithm steganographyHashAlgorithm =
      ToolboxCryptoHashAlgorithm.sha256;
  ToolboxCryptoKeyBits steganographyKeyBits = ToolboxCryptoKeyBits.bits256;
  ToolboxCryptoMacAlgorithm steganographyMacAlgorithm =
      ToolboxCryptoMacAlgorithm.sha256;
  ToolboxCryptoSignatureMode steganographySignatureMode =
      ToolboxCryptoSignatureMode.none;
  bool steganographyDualLayerEnabled = false;
  bool steganographyRevealHiddenLayer = false;
  bool steganographyExportFingerprintFile = false;
  bool steganographyLocalStegoVaultEnabled = false;
  ToolboxSteganographyCarrierProtectionMode steganographyCarrierProtectionMode =
      ToolboxSteganographyCarrierProtectionMode.deniable;
  ToolboxSteganographyEmbeddingPreference steganographyEmbeddingPreference =
      ToolboxSteganographyEmbeddingPreference.automatic;
  ToolboxSteganographyCarrierFingerprint? steganographyExpectedFingerprint;
  String? steganographyExpectedFingerprintName;
  ToolboxSteganographyLocatorAlgorithm steganographyLocatorAlgorithm =
      ToolboxSteganographyLocatorAlgorithm.sha256;
  ToolboxSteganographyLocatorStrength steganographyLocatorStrength =
      ToolboxSteganographyLocatorStrength.standard;
  List<ToolboxCryptoCascadeCipher> steganographyCascade =
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
      ];

  bool get steganographyLocalStegoVaultAvailable =>
      !kIsWeb && ToolboxStegoLocalIndexService.isSupportedPlatform;
  String? steganographySourceName;
  String? steganographySourcePath;
  String? steganographySourceFilePath;
  int? steganographySourceFileLength;
  bool steganographySourceFileOwned = false;
  String? steganographySourceExtension;
  Uint8List? steganographySourceBytes;
  ToolboxSteganographyCarrierFingerprint? steganographySourceFingerprint;
  String? steganographySourceFailureKey;
  int steganographySourceDecodedPixelBytes = 0;
  bool steganographyUseKeyFiles = false;
  String? steganographyKeyFileName;
  Uint8List? steganographyKeyFileBytes;
  List<String> steganographyKeyFileEntryNames = const <String>[];
  ToolboxManagedAsymmetricKeySelection? steganographyRecipientKey;
  ToolboxManagedAsymmetricKeySelection? steganographySigningKey;
  ToolboxManagedAsymmetricKeySelection? steganographyVerificationKey;
  int steganographyManagedKeyRevision = 0;
  String? steganographyFileName;
  String? steganographyFileExtension;
  Uint8List? steganographyFileBytes;
  String? steganographyFilePath;
  int? steganographyFileLength;
  bool steganographyFileOwned = false;
  String? steganographyCoverFileName;
  String? steganographyCoverFileExtension;
  Uint8List? steganographyCoverFileBytes;
  Uint8List? steganographyFileOutputBytes;
  ToolboxSteganographyEmbedResult? steganographyFileEmbedResult;
  String? steganographyFileOutputPath;
  ToolboxSteganographyFileEmbedResult? steganographyFilePathEmbedResult;
  ToolboxSteganographyFileRevealResult? steganographyFileRevealResult;
  ToolboxSteganographyCapacityCheck? steganographyWritePreview;
  int? steganographyWritePreviewOutputBytes;
  ToolboxCryptoHashResult? steganographyHashResult;
  Uint8List? steganographyOutputBytes;
  ui.Image? steganographySourcePreview;
  ui.Image? steganographyOutputPreview;
  ToolboxSteganographyEmbedResult? steganographyEmbedResult;
  ToolboxSteganographyRevealResult? steganographyRevealResult;
  ToolboxPublicShareResult? steganographyPublicShareResult;
  ToolboxPublicShareProviderId steganographyPublicShareProvider =
      ToolboxPublicShareProviderId.uguu;
  ToolboxPublicShareCancellationToken?
  steganographyActivePublicShareCancellation;
  ToolboxNetworkIoAbortHandle? steganographyActiveNetworkMediaAbort;
  bool steganographyBusy = false;
  int steganographyStegoSaveLeaseSequence = 0;
  int? steganographyActiveStegoSaveLease;
  bool steganographyPendingSaveIndeterminate = false;
  bool steganographyStegoUploading = false;
  bool steganographyRevealedTextDialogOpen = false;
  String? steganographySavedPath;
  String? steganographyStatusMessage;
  String? steganographyError;
  bool steganographyDefaultsApplied = false;
  bool steganographyConfirmNewCredentials = false;
  Timer? steganographyDecodeUnlockTimer;
  late final SteganographyDecodeFailureTracker
  steganographyDecodeFailureTracker =
      widget.decodeFailureTrackerForTesting ??
      SteganographyDecodeFailureTracker.shared;
}
