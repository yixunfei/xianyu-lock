import 'package:flutter/foundation.dart';

import '../features/steganography/application/steganography_carrier_operation_registry.dart';
import '../features/steganography/application/steganography_carrier_capability_resolver.dart';
import '../features/steganography/application/steganography_carrier_ports.dart';
import '../features/steganography/application/steganography_carrier_registry.dart';
import '../features/steganography/domain/steganography_platform_capability_models.dart';
import '../features/steganography/domain/steganography_carrier_models.dart';
import '../features/steganography/domain/steganography_models.dart';
import '../features/steganography/infrastructure/carrier_registry/current_carrier_operation_registry.dart';
import '../features/steganography/infrastructure/carrier_registry/current_carrier_registry.dart';
import '../features/steganography/infrastructure/image_carrier/image_carrier_normalization.dart';
import '../features/steganography/infrastructure/platform_capabilities/current_platform_capability_registry.dart';
import '../features/steganography/infrastructure/service/steganography_service_engine.dart'
    as internal;
import '../features/steganography/infrastructure/service/steganography_service_operations.dart';
import 'toolbox_crypto_service.dart';
import 'crypto_native/crypto_native.dart';
export '../features/steganography/domain/steganography_models.dart';
export '../features/steganography/domain/steganography_limits.dart';
export '../features/steganography/domain/steganography_carrier_models.dart';
export '../features/steganography/domain/steganography_media_session_models.dart';
export '../features/steganography/domain/steganography_android_media_models.dart';
export '../features/steganography/domain/steganography_platform_capability_models.dart';
export '../features/steganography/application/steganography_android_media_ports.dart';
export '../features/steganography/application/steganography_carrier_capability_resolver.dart';
export '../features/steganography/application/steganography_carrier_ports.dart';
export '../features/steganography/application/steganography_carrier_operation_registry.dart';
export '../features/steganography/application/steganography_carrier_registry.dart';
export '../features/steganography/application/steganography_media_session_coordinator.dart';
export '../features/steganography/application/steganography_media_session_ports.dart';
export '../features/steganography/application/steganography_platform_capability_ports.dart';
export '../features/steganography/application/steganography_platform_capability_registry.dart';
export '../features/steganography/infrastructure/platform_capabilities/current_platform_capability_registry.dart';
export '../features/steganography/infrastructure/carrier_registry/current_carrier_registry.dart';
export '../features/steganography/infrastructure/steganography_binary_codec.dart';
export '../features/steganography/infrastructure/steganography_block_codec.dart';
export '../features/steganography/infrastructure/platform_media/android_media_channel.dart';
export '../features/steganography/infrastructure/steganography_fingerprint_verification.dart';
export '../features/steganography/infrastructure/image_carrier/image_carrier_normalization.dart';

class ToolboxSteganographyService extends _SteganographyServiceRevealFacade {
  ToolboxSteganographyService({
    ToolboxCryptoService? cryptoService,
    this.onSensitiveBytesWiped,
    @visibleForTesting int Function()? revealClockMicros,
  }) : super(
         internal.SteganographyServiceEngine(
           cryptoService: cryptoService,
           onSensitiveBytesWiped: onSensitiveBytesWiped,
           revealClockMicros: revealClockMicros,
         ),
       );
  @visibleForTesting
  final void Function(String label, Uint8List bytes)? onSensitiveBytesWiped;
  static const int maxExtensionLength = internal.maxExtensionLength;
  static const int maxImageCarrierBytes = internal.maxImageCarrierBytes;
  static const int maxFingerprintFileBytes = internal.maxFingerprintFileBytes;
  static const int maxTextPayloadUtf8Bytes = internal.maxTextPayloadUtf8Bytes;
  static const int maxSecretFileBytes = internal.maxSecretFileBytes;
  static const int maxDenseMediaPayloadBytes =
      internal.maxDenseMediaPayloadBytes;
  static const int maxImagePixels = internal.maxImagePixels;
  static const int maxTailCarrierBytes = internal.maxTailCarrierBytes;
  static const int maxMediaFileCarrierBytes = internal.maxMediaFileCarrierBytes;
  static const int maxMediaRevealScanMultiplier =
      internal.maxMediaRevealScanMultiplier;
  static const int maxMediaRevealScanBytes = internal.maxMediaRevealScanBytes;
  static const int maxMediaRevealPositionProbes =
      internal.maxMediaRevealPositionProbes;
  static const int maxImageRevealPositionProbeFloor =
      internal.maxImageRevealPositionProbeFloor;
  static const int maxMediaRevealCandidateRegions =
      internal.maxMediaRevealCandidateRegions;
  static const int maxMediaLocatorKdfAttempts =
      internal.maxMediaLocatorKdfAttempts;
  static const Duration maxMediaRevealWallWork =
      internal.maxMediaRevealWallWork;
  static const int maxWavChunkScanCount = internal.maxWavChunkScanCount;
  static const int maxMp4TopLevelBoxes = internal.maxMp4TopLevelBoxes;
  static const int maxMp4StructureBoxScanCount =
      internal.maxMp4StructureBoxScanCount;
  static const int maxImageStructureEntryCount =
      internal.maxImageStructureEntryCount;
  static const int maxGifDataSubBlockCount = internal.maxGifDataSubBlockCount;
  static const int maxImageMetadataChunkBytes =
      internal.maxImageMetadataChunkBytes;
  static const int maxImageMetadataTotalBytes =
      internal.maxImageMetadataTotalBytes;
  static int validateTextPayloadResource(
    String value, {
    int maximumBytes = maxTextPayloadUtf8Bytes,
  }) => internal.validateTextPayloadResource(value, maximumBytes: maximumBytes);
  static String? cleanExtension(String? extension) =>
      internal.cleanExtension(extension);
  static ToolboxSteganographyCarrierFingerprint carrierFingerprint(
    Uint8List bytes,
  ) => internal.carrierFingerprint(bytes);
  static ToolboxSteganographyCarrierFingerprint parseFingerprintBytes(
    Uint8List bytes,
  ) => internal.parseFingerprintBytes(bytes);
  static List<String> stegoSecurityAdvisoryKeys({
    required ToolboxCryptoStrength strength,
    required Uint8List? keyFileBytes,
  }) => internal.stegoSecurityAdvisoryKeys(
    strength: strength,
    keyFileBytes: keyFileBytes,
  );
  static Future<SteganographyCarrierRoutingResult> probeCarrierCapabilities({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    String? extensionHint,
    SteganographyCarrierProbeBudget? budget,
  }) async {
    final routing = await SteganographyCurrentCarrierRegistry.probe(
      carrierBytes: carrierBytes,
      mediaKind: mediaKind,
      extensionHint: extensionHint,
      budget: budget,
    );
    final platformCapabilities =
        await SteganographyCurrentPlatformCapabilityRegistry.report(
          deadlineEpochMicros: budget?.deadlineEpochMicros,
        );
    return SteganographyCarrierCapabilityResolver.resolve(
      routing,
      platformCapabilities,
    );
  }

  static Future<SteganographyPlatformCapabilitySnapshot>
  currentPlatformCarrierCapabilities({int? deadlineEpochMicros}) {
    return SteganographyCurrentPlatformCapabilityRegistry.report(
      deadlineEpochMicros: deadlineEpochMicros,
    );
  }
}

abstract class _SteganographyServiceEngineOwner {
  _SteganographyServiceEngineOwner(internal.SteganographyServiceEngine engine)
    : _engine = engine;
  final internal.SteganographyServiceEngine _engine;
  late final SteganographyCarrierOperationRegistry<Uint8List, Uint8List>
  _carrierOperations = SteganographyCurrentCarrierOperationRegistry.forEngine(
    _engine,
  );
}

abstract class _SteganographyServicePreparedFacade
    extends _SteganographyServiceEngineOwner {
  _SteganographyServicePreparedFacade(super.engine);
  ToolboxSteganographyEmbedResult embedOpaqueBlock({
    required ToolboxSteganographyMediaKind mediaKind,
    required SteganographyCarrierCodecId codecId,
    required Uint8List carrierBytes,
    required Uint8List blockBytes,
    required ToolboxSteganographyPreparedLocator locator,
    String? sourceExtension,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) => _engine.embedOpaqueBlock(
    mediaKind: mediaKind,
    codecId: codecId,
    carrierBytes: carrierBytes,
    blockBytes: blockBytes,
    locator: locator,
    sourceExtension: sourceExtension,
    carrierProtectionMode: carrierProtectionMode,
    allowCarrierOverwrite: allowCarrierOverwrite,
    embeddingPreference: embeddingPreference,
    capacityModeConfirmed: capacityModeConfirmed,
  );
  Uint8List extractOpaqueBlockWithLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required SteganographyCarrierCodecId codecId,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator locator,
  }) => _engine.extractOpaqueBlockWithLocator(
    mediaKind: mediaKind,
    codecId: codecId,
    carrierBytes: carrierBytes,
    plan: plan,
    locator: locator,
  );
  Uint8List verifyOpaqueBlockWithLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required SteganographyCarrierCodecId codecId,
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedLocator locator,
  }) => _engine.verifyOpaqueBlockWithLocator(
    mediaKind: mediaKind,
    codecId: codecId,
    carrierBytes: carrierBytes,
    locator: locator,
  );
  Future<SteganographyCarrierCapacityEstimate> estimatePreparedCarrierCapacity(
    SteganographyCarrierCapacityRequest<Uint8List> request,
  ) => _carrierOperations.estimateCapacity(request);
  Future<SteganographyCarrierEmbedOutcome<Uint8List>>
  embedPreparedWithCarrierBackend(
    SteganographyCarrierEmbedRequest<Uint8List> request,
  ) => _carrierOperations.embed(request);
  Future<SteganographyCarrierRevealOutcome> extractPreparedWithCarrierBackend(
    SteganographyCarrierRevealRequest<Uint8List> request,
  ) => _carrierOperations.reveal(request);
  Future<SteganographyCarrierSanitizeOutcome<Uint8List>>
  sanitizePreparedWithCarrierBackend(
    SteganographyCarrierSanitizeRequest<Uint8List> request,
  ) => _carrierOperations.sanitize(request);
  @visibleForTesting
  Uint8List stegoPrfForTesting({
    required ToolboxSteganographyLocatorAlgorithm algorithm,
    required Uint8List key,
    required String domain,
    required Uint8List context,
    int length = 64,
  }) => _engine.stegoPrfForTesting(
    algorithm: algorithm,
    key: key,
    domain: domain,
    context: context,
    length: length,
  );
  ToolboxSteganographyPreparedPayload prepareTextPayload({
    required String text,
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle? credential,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    Uint8List? keyFileBytes,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    String? recipientPublicKeyText,
    CryptoNativeAsymmetricKey? signingPrivateKey,
  }) => _engine.prepareTextPayload(
    text: text,
    encryption: encryption,
    credential: credential,
    strength: strength,
    keyFileBytes: keyFileBytes,
    cascade: cascade,
    keyBits: keyBits,
    macAlgorithm: macAlgorithm,
    signatureMode: signatureMode,
    recipientPublicKeyText: recipientPublicKeyText,
    signingPrivateKey: signingPrivateKey,
  );
  ToolboxSteganographyPreparedPayload prepareFilePayload({
    required Uint8List fileBytes,
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle? credential,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    Uint8List? keyFileBytes,
    String? fileName,
    String? mediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    String? recipientPublicKeyText,
    CryptoNativeAsymmetricKey? signingPrivateKey,
  }) => _engine.prepareFilePayload(
    fileBytes: fileBytes,
    encryption: encryption,
    credential: credential,
    strength: strength,
    keyFileBytes: keyFileBytes,
    fileName: fileName,
    mediaType: mediaType,
    cascade: cascade,
    keyBits: keyBits,
    macAlgorithm: macAlgorithm,
    signatureMode: signatureMode,
    recipientPublicKeyText: recipientPublicKeyText,
    signingPrivateKey: signingPrivateKey,
  );
  ToolboxSteganographyPreparedLocator deriveWriteLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeCredentialHandle? credential,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    Uint8List? keyFileBytes,
    ToolboxSteganographyPreparedLocator? coverLocator,
    bool hiddenLayer = false,
  }) => _engine.deriveWriteLocator(
    mediaKind: mediaKind,
    credential: credential,
    locatorAlgorithm: locatorAlgorithm,
    locatorStrength: locatorStrength,
    carrierProtectionMode: carrierProtectionMode,
    keyFileBytes: keyFileBytes,
    coverLocator: coverLocator,
    hiddenLayer: hiddenLayer,
  );
  ToolboxSteganographyLocatorReadPlan inspectRevealLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
  }) => _engine.inspectRevealLocator(
    mediaKind: mediaKind,
    carrierBytes: carrierBytes,
  );
  ToolboxSteganographyPreparedLocator deriveRevealLocator({
    required ToolboxSteganographyLocatorReadPlan plan,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    required bool hiddenLayer,
    bool allowHighCostLocator = false,
  }) => _engine.deriveRevealLocator(
    plan: plan,
    credential: credential,
    keyFileBytes: keyFileBytes,
    hiddenLayer: hiddenLayer,
    allowHighCostLocator: allowHighCostLocator,
  );
  ToolboxSteganographyEmbedResult embedPreparedSingle({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedPayload payload,
    required ToolboxSteganographyPreparedLocator locator,
    String? sourceExtension,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) => _engine.embedPreparedSingle(
    mediaKind: mediaKind,
    carrierBytes: carrierBytes,
    payload: payload,
    locator: locator,
    sourceExtension: sourceExtension,
    carrierProtectionMode: carrierProtectionMode,
    allowCarrierOverwrite: allowCarrierOverwrite,
    embeddingPreference: embeddingPreference,
    capacityModeConfirmed: capacityModeConfirmed,
  );
  ToolboxSteganographyEmbedResult embedPreparedDual({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedPayload coverPayload,
    required ToolboxSteganographyPreparedPayload hiddenPayload,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    String? sourceExtension,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) => _engine.embedPreparedDual(
    mediaKind: mediaKind,
    carrierBytes: carrierBytes,
    coverPayload: coverPayload,
    hiddenPayload: hiddenPayload,
    coverLocator: coverLocator,
    hiddenLocator: hiddenLocator,
    sourceExtension: sourceExtension,
    carrierProtectionMode: carrierProtectionMode,
    allowCarrierOverwrite: allowCarrierOverwrite,
    embeddingPreference: embeddingPreference,
    capacityModeConfirmed: capacityModeConfirmed,
  );
  ToolboxSteganographyPreparedReveal extractPreparedReveal({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
  }) => _engine.extractPreparedReveal(
    mediaKind: mediaKind,
    carrierBytes: carrierBytes,
    plan: plan,
    coverLocator: coverLocator,
    hiddenLocator: hiddenLocator,
  );
  ToolboxSteganographyPreparedReveal extractPreparedRevealWithLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator locator,
  }) => _engine.extractPreparedRevealWithLocator(
    mediaKind: mediaKind,
    carrierBytes: carrierBytes,
    plan: plan,
    locator: locator,
  );
  ToolboxSteganographySanitizeResult stripPreparedWithLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator locator,
  }) => _engine.stripPreparedWithLocator(
    mediaKind: mediaKind,
    carrierBytes: carrierBytes,
    plan: plan,
    locator: locator,
  );
  Future<ToolboxSteganographyCapacityCheck> checkIsoBmffFileCapacity({
    required String sourcePath,
    required ToolboxSteganographyMediaKind mediaKind,
    required int coverRequiredBytes,
    int? hiddenRequiredBytes,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) => _engine.checkIsoBmffFileCapacity(
    sourcePath: sourcePath,
    mediaKind: mediaKind,
    coverRequiredBytes: coverRequiredBytes,
    hiddenRequiredBytes: hiddenRequiredBytes,
    embeddingPreference: embeddingPreference,
  );
  Future<ToolboxSteganographyCarrierFingerprint> fingerprintIsoBmffFile({
    required String sourcePath,
    required ToolboxSteganographyMediaKind mediaKind,
    void Function()? checkpoint,
  }) => _engine.fingerprintIsoBmffFile(
    sourcePath: sourcePath,
    mediaKind: mediaKind,
    checkpoint: checkpoint,
  );
  Future<ToolboxSteganographyFileEmbedResult> embedPreparedSingleInIsoBmffFile({
    required String sourcePath,
    required String targetPath,
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyPreparedPayload payload,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
    ToolboxSteganographyCarrierFingerprint? expectedSourceFingerprint,
    ToolboxSteganographyEmbeddingChannel? expectedEmbeddingChannel,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    void Function()? checkpoint,
  }) => _engine.embedPreparedSingleInIsoBmffFile(
    sourcePath: sourcePath,
    targetPath: targetPath,
    mediaKind: mediaKind,
    payload: payload,
    locator: locator,
    carrierProtectionMode: carrierProtectionMode,
    allowCarrierOverwrite: allowCarrierOverwrite,
    capacityModeConfirmed: capacityModeConfirmed,
    expectedSourceFingerprint: expectedSourceFingerprint,
    expectedEmbeddingChannel: expectedEmbeddingChannel,
    embeddingPreference: embeddingPreference,
    checkpoint: checkpoint,
  );
  Future<ToolboxSteganographyFileEmbedResult> embedPreparedDualInIsoBmffFile({
    required String sourcePath,
    required String targetPath,
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyPreparedPayload coverPayload,
    required ToolboxSteganographyPreparedPayload hiddenPayload,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
    ToolboxSteganographyCarrierFingerprint? expectedSourceFingerprint,
    ToolboxSteganographyEmbeddingChannel? expectedEmbeddingChannel,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    void Function()? checkpoint,
  }) => _engine.embedPreparedDualInIsoBmffFile(
    sourcePath: sourcePath,
    targetPath: targetPath,
    mediaKind: mediaKind,
    coverPayload: coverPayload,
    hiddenPayload: hiddenPayload,
    coverLocator: coverLocator,
    hiddenLocator: hiddenLocator,
    carrierProtectionMode: carrierProtectionMode,
    allowCarrierOverwrite: allowCarrierOverwrite,
    capacityModeConfirmed: capacityModeConfirmed,
    expectedSourceFingerprint: expectedSourceFingerprint,
    expectedEmbeddingChannel: expectedEmbeddingChannel,
    embeddingPreference: embeddingPreference,
    checkpoint: checkpoint,
  );
  Future<ToolboxSteganographyLocatorReadPlan> inspectIsoBmffFileRevealLocator({
    required String sourcePath,
    required ToolboxSteganographyMediaKind mediaKind,
    void Function()? checkpoint,
  }) => _engine.inspectIsoBmffFileRevealLocator(
    sourcePath: sourcePath,
    mediaKind: mediaKind,
    checkpoint: checkpoint,
  );
  Future<ToolboxSteganographyPreparedReveal>
  extractPreparedRevealFromIsoBmffFile({
    required String sourcePath,
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator locator,
    void Function()? checkpoint,
  }) => _engine.extractPreparedRevealFromIsoBmffFile(
    sourcePath: sourcePath,
    mediaKind: mediaKind,
    plan: plan,
    locator: locator,
    checkpoint: checkpoint,
  );
  Future<ToolboxSteganographyFileSanitizeResult>
  stripPreparedIsoBmffFileWithLocator({
    required String sourcePath,
    required String targetPath,
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator locator,
    void Function()? checkpoint,
  }) => _engine.stripPreparedIsoBmffFileWithLocator(
    sourcePath: sourcePath,
    targetPath: targetPath,
    mediaKind: mediaKind,
    plan: plan,
    locator: locator,
    checkpoint: checkpoint,
  );
  ToolboxSteganographyRevealResult decryptPreparedText({
    required ToolboxSteganographyPreparedReveal prepared,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    String? verificationPublicKeyText,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) => _engine.decryptPreparedText(
    prepared: prepared,
    credential: credential,
    keyFileBytes: keyFileBytes,
    confirmedKdfCost: confirmedKdfCost,
    verificationPublicKeyText: verificationPublicKeyText,
    recipientPrivateKey: recipientPrivateKey,
  );
  ToolboxSteganographyTextRevealBytes decryptPreparedTextBytes({
    required ToolboxSteganographyPreparedReveal prepared,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    String? verificationPublicKeyText,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) => _engine.decryptPreparedTextBytes(
    prepared: prepared,
    credential: credential,
    keyFileBytes: keyFileBytes,
    confirmedKdfCost: confirmedKdfCost,
    verificationPublicKeyText: verificationPublicKeyText,
    recipientPrivateKey: recipientPrivateKey,
  );
  ToolboxSteganographyDecryptedPayload decryptPreparedPayloadBytes({
    required ToolboxSteganographyPreparedReveal prepared,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    String? verificationPublicKeyText,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) => _engine.decryptPreparedPayloadBytes(
    prepared: prepared,
    credential: credential,
    keyFileBytes: keyFileBytes,
    confirmedKdfCost: confirmedKdfCost,
    verificationPublicKeyText: verificationPublicKeyText,
    recipientPrivateKey: recipientPrivateKey,
  );
  ToolboxSteganographyFileRevealResult decryptPreparedFile({
    required ToolboxSteganographyPreparedReveal prepared,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    String? verificationPublicKeyText,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) => _engine.decryptPreparedFile(
    prepared: prepared,
    credential: credential,
    keyFileBytes: keyFileBytes,
    confirmedKdfCost: confirmedKdfCost,
    verificationPublicKeyText: verificationPublicKeyText,
    recipientPrivateKey: recipientPrivateKey,
  );
  ToolboxSteganographySanitizeResult stripPrepared({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
  }) => _engine.stripPrepared(
    mediaKind: mediaKind,
    carrierBytes: carrierBytes,
    plan: plan,
    coverLocator: coverLocator,
    hiddenLocator: hiddenLocator,
  );
}

abstract class _SteganographyServiceWriteFacade
    extends _SteganographyServicePreparedFacade {
  _SteganographyServiceWriteFacade(super.engine);
  ToolboxSteganographyCapacityCheck checkTextWriteCapacityFromUtf8Lengths({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required int textUtf8Bytes,
    required bool dualLayerEnabled,
    int coverTextUtf8Bytes = 0,
    required ToolboxCryptoAlgorithm encryption,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) => _engine.checkTextWriteCapacityFromUtf8Lengths(
    mediaKind: mediaKind,
    carrierBytes: carrierBytes,
    textUtf8Bytes: textUtf8Bytes,
    dualLayerEnabled: dualLayerEnabled,
    coverTextUtf8Bytes: coverTextUtf8Bytes,
    encryption: encryption,
    strength: strength,
    cascade: cascade,
    keyBits: keyBits,
    macAlgorithm: macAlgorithm,
    signatureMode: signatureMode,
    embeddingPreference: embeddingPreference,
  );
  ToolboxSteganographyCapacityCheck checkFileWriteCapacityFromLengths({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required int fileBytesLength,
    bool dualLayerEnabled = false,
    int? coverFileBytesLength,
    required ToolboxCryptoAlgorithm encryption,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    String? fileName,
    String? mediaType,
    String? coverFileName,
    String? coverMediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) => _engine.checkFileWriteCapacityFromLengths(
    mediaKind: mediaKind,
    carrierBytes: carrierBytes,
    fileBytesLength: fileBytesLength,
    dualLayerEnabled: dualLayerEnabled,
    coverFileBytesLength: coverFileBytesLength,
    encryption: encryption,
    strength: strength,
    fileName: fileName,
    mediaType: mediaType,
    coverFileName: coverFileName,
    coverMediaType: coverMediaType,
    cascade: cascade,
    keyBits: keyBits,
    macAlgorithm: macAlgorithm,
    signatureMode: signatureMode,
    embeddingPreference: embeddingPreference,
  );
  int estimatePreparedBlockLength({
    required ToolboxSteganographyPayloadKind payloadKind,
    required int plainBytesLength,
    required ToolboxCryptoAlgorithm encryption,
    required ToolboxCryptoStrength strength,
    String? fileName,
    String? mediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
  }) => _engine.estimatedBlockLength(
    payloadKind: payloadKind,
    plainBytesLength: plainBytesLength,
    encryption: encryption,
    strength: strength,
    fileName: fileName,
    mediaType: mediaType,
    cascade: cascade,
    keyBits: keyBits,
    macAlgorithm: macAlgorithm,
    signatureMode: signatureMode,
  );
}

abstract class _SteganographyServiceRevealFacade
    extends _SteganographyServiceWriteFacade {
  _SteganographyServiceRevealFacade(super.engine);
  void validateWriteCredentialPolicy({
    required ToolboxCryptoAlgorithm encryption,
    required ToolboxCryptoStrength strength,
    required CryptoNativeCredentialHandle? credential,
    required bool dualLayerEnabled,
    CryptoNativeCredentialHandle? coverCredential,
    Uint8List? keyFileBytes,
  }) => _engine.validateWriteCredentialPolicy(
    encryption: encryption,
    strength: strength,
    credential: credential,
    dualLayerEnabled: dualLayerEnabled,
    coverCredential: coverCredential,
    keyFileBytes: keyFileBytes,
  );
  void validateImageCarrierForPreview(Uint8List carrierBytes) =>
      _engine.validateImageCarrierForPreview(carrierBytes);
  int estimateImageDecodedPixelBytes(Uint8List carrierBytes) =>
      _engine.estimateImageDecodedPixelBytes(carrierBytes);
  SteganographyImageCarrierNormalizationResult
  normalizeImageCarrierForPickerResult(
    Uint8List carrierBytes, {
    bool preserveExistingPayload = false,
  }) => _engine.normalizeImageCarrierForPickerResult(
    carrierBytes,
    preserveExistingPayload: preserveExistingPayload,
  );
  Uint8List normalizeImageCarrierForPicker(
    Uint8List carrierBytes, {
    bool preserveExistingPayload = false,
  }) => _engine.normalizeImageCarrierForPicker(
    carrierBytes,
    preserveExistingPayload: preserveExistingPayload,
  );
  @visibleForTesting
  List<int> selectPositionsForTesting({
    required int total,
    required int count,
    required Uint8List seed,
    Set<int>? excluded,
    ToolboxSteganographyLocatorAlgorithm locatorAlgorithm =
        ToolboxSteganographyLocatorAlgorithm.sha256,
  }) => _engine.selectPositionsForTesting(
    total: total,
    count: count,
    seed: seed,
    excluded: excluded,
    locatorAlgorithm: locatorAlgorithm,
  );
  @visibleForTesting
  int publicPolicyPermutationTableBytesForTesting({
    required int total,
    required Uint8List seed,
    ToolboxSteganographyLocatorAlgorithm locatorAlgorithm =
        ToolboxSteganographyLocatorAlgorithm.sha256,
  }) => _engine.publicPolicyPermutationTableBytesForTesting(
    total: total,
    seed: seed,
    locatorAlgorithm: locatorAlgorithm,
  );
  @visibleForTesting
  List<int> selectSlotPositionsForTesting({
    required int total,
    required int count,
    required Uint8List seed,
    required int slot,
    Set<int>? excluded,
  }) => _engine.selectSlotPositionsForTesting(
    total: total,
    count: count,
    seed: seed,
    slot: slot,
    excluded: excluded,
  );
}
