import 'steganography_service_engine.dart';
import 'steganography_carrier_read_operations.dart';
import 'steganography_carrier_write_operations.dart';
import 'steganography_payload_operations.dart';
import 'steganography_policy_operations.dart';
import 'steganography_prepared_locator_operations.dart';
import 'steganography_locator_inspection_operations.dart';
import '../../domain/steganography_carrier_models.dart';
import '../../../../services/crypto_native/crypto_native.dart';

extension SteganographyStagedOperations on SteganographyServiceEngine {
  /// Embeds a protocol-framed opaque block with an already prepared locator.
  ///
  /// This is intentionally separate from [embedPreparedSingle]: the normal
  /// steganography payload path requires an authenticated crypto envelope,
  /// while secure communication already supplies an MLS-authenticated
  /// ciphertext capsule.  The block framing is still checked here so callers
  /// cannot use this method as a raw carrier mutation primitive.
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
  }) {
    _validateOpaqueCodec(mediaKind, codecId, carrierBytes);
    _validateOpaqueBlock(blockBytes);
    validatePreparedLocator(locator, expectHidden: false);
    if (locator.mediaKind != mediaKind) {
      throw const ToolboxSteganographyException(
        'Prepared locator media type does not match.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    if (carrierBytes.isEmpty) {
      throw const ToolboxSteganographyException('Source media is empty.');
    }
    validateMediaWriteBackend(mediaKind);
    return switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => embedInImage(
        carrierBytes: carrierBytes,
        block: blockBytes,
        locator: locator,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
      ),
      ToolboxSteganographyMediaKind.audio => embedInAudio(
        carrierBytes: carrierBytes,
        block: blockBytes,
        sourceExtension: sourceExtension,
        locator: locator,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
        embeddingPreference: embeddingPreference,
        capacityModeConfirmed: capacityModeConfirmed,
      ),
      ToolboxSteganographyMediaKind.video => embedInVideo(
        carrierBytes: carrierBytes,
        block: blockBytes,
        sourceExtension: sourceExtension,
        locator: locator,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
        embeddingPreference: embeddingPreference,
        capacityModeConfirmed: capacityModeConfirmed,
      ),
    };
  }

  /// Extracts one protocol-framed opaque block using exactly one prepared
  /// locator.  No credential search or payload KDF is performed.
  Uint8List extractOpaqueBlockWithLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required SteganographyCarrierCodecId codecId,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator locator,
  }) {
    _validateOpaqueCodec(mediaKind, codecId, carrierBytes);
    _validateOpaqueLocatorPlan(mediaKind, plan, locator);
    if (carrierBytes.isEmpty) {
      throw const ToolboxSteganographyException('Source media is empty.');
    }
    final budget = revealBudgetForLocators(
      carrierBytes.length,
      <ToolboxSteganographyPreparedLocator>[locator],
    );
    validateCarrierMatchesPlan(plan, carrierBytes, budget);
    final block = switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => extractImageBlock(
        carrierBytes,
        credential: null,
        keyFileBytes: null,
        locatorAlgorithm: plan.locatorAlgorithm,
        locatorStrength: plan.locatorStrength,
        preparedLocators: <ToolboxSteganographyPreparedLocator>[locator],
        revealBudget: budget,
      ),
      ToolboxSteganographyMediaKind.audio => extractAudioBlock(
        carrierBytes,
        credential: null,
        keyFileBytes: null,
        locatorAlgorithm: plan.locatorAlgorithm,
        locatorStrength: plan.locatorStrength,
        preparedLocators: <ToolboxSteganographyPreparedLocator>[locator],
        revealBudget: budget,
      ),
      ToolboxSteganographyMediaKind.video => extractVideoBlock(
        carrierBytes,
        credential: null,
        keyFileBytes: null,
        locatorAlgorithm: plan.locatorAlgorithm,
        locatorStrength: plan.locatorStrength,
        preparedLocators: <ToolboxSteganographyPreparedLocator>[locator],
        revealBudget: budget,
      ),
    };
    try {
      budget.checkpoint();
      _validateOpaqueBlock(block);
      return Uint8List.fromList(block);
    } finally {
      wipeSensitive('opaqueBlock.reveal', block);
    }
  }

  /// Verifies a freshly embedded opaque block with the exact write locator.
  ///
  /// A write locator deliberately has no reveal-budget metadata.  Reusing it
  /// directly for a normal reveal would either fail the plan binding check or
  /// tempt a caller to bypass the bounded inspection stage.  This helper
  /// performs one bounded public-header inspection, duplicates only the
  /// native protected-key handle, and constructs a short-lived reveal locator
  /// carrying the exact plan counters.  No credential bytes or KDF search
  /// crosses this boundary.
  Uint8List verifyOpaqueBlockWithLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required SteganographyCarrierCodecId codecId,
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedLocator locator,
  }) {
    _validateOpaqueCodec(mediaKind, codecId, carrierBytes);
    validatePreparedLocator(locator, expectHidden: false);
    if (locator.mediaKind != mediaKind || carrierBytes.isEmpty) {
      throw const ToolboxSteganographyException(
        'Prepared opaque verification input is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }

    ToolboxSteganographyLocatorReadPlan? plan;
    ToolboxSteganographyPreparedLocator? revealLocator;
    CryptoNativeKeyHandle? duplicatedKey;
    try {
      final inspectedPlan = inspectRevealLocator(
        mediaKind: mediaKind,
        carrierBytes: carrierBytes,
      );
      plan = inspectedPlan;
      if (inspectedPlan.locatorAlgorithm != locator.locatorAlgorithm ||
          inspectedPlan.locatorStrength != locator.locatorStrength ||
          !constantTimeBytesEqual(inspectedPlan.coverSalt, locator.coverSalt)) {
        throw const ToolboxSteganographyException(
          'Embedded locator does not match the carrier header.',
          code: ToolboxSteganographyErrorCode.authentication,
        );
      }
      duplicatedKey = locator.locatorKey.duplicate();
      revealLocator = createPreparedLocator(
        mediaKind: mediaKind,
        locatorAlgorithm: locator.locatorAlgorithm,
        locatorStrength: locator.locatorStrength,
        coverSalt: inspectedPlan.coverSalt,
        derivationSalt: inspectedPlan.coverSalt,
        locatorKey: duplicatedKey,
        workspaceProtection: locator.workspaceProtection,
        hiddenLayer: false,
        revealDeadlineEpochMicros: inspectedPlan.revealDeadlineEpochMicros,
        revealScanBytesConsumed: inspectedPlan.revealScanBytesConsumed,
        revealPositionProbesConsumed:
            inspectedPlan.revealPositionProbesConsumed,
        revealCandidateRegionsConsumed:
            inspectedPlan.revealCandidateRegionsConsumed,
      );
      duplicatedKey = null;
      return extractOpaqueBlockWithLocator(
        mediaKind: mediaKind,
        codecId: codecId,
        carrierBytes: carrierBytes,
        plan: inspectedPlan,
        locator: revealLocator,
      );
    } finally {
      revealLocator?.wipe();
      duplicatedKey?.dispose();
      plan?.wipe();
    }
  }

  /// Embeds one already encrypted layer with one already derived locator. This
  /// stage performs no KDF and accepts no credential.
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
  }) {
    validatePreparedPayload(payload);
    validatePreparedLocator(locator, expectHidden: false);
    if (locator.mediaKind != mediaKind) {
      throw const ToolboxSteganographyException(
        'Prepared locator media type does not match.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    if (carrierBytes.isEmpty) {
      throw const ToolboxSteganographyException('Source media is empty.');
    }
    validateMediaWriteBackend(mediaKind);
    return switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => embedInImage(
        carrierBytes: carrierBytes,
        block: payload.blockBytes,
        locator: locator,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
      ),
      ToolboxSteganographyMediaKind.audio => embedInAudio(
        carrierBytes: carrierBytes,
        block: payload.blockBytes,
        sourceExtension: sourceExtension,
        locator: locator,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
        embeddingPreference: embeddingPreference,
        capacityModeConfirmed: capacityModeConfirmed,
      ),
      ToolboxSteganographyMediaKind.video => embedInVideo(
        carrierBytes: carrierBytes,
        block: payload.blockBytes,
        sourceExtension: sourceExtension,
        locator: locator,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
        embeddingPreference: embeddingPreference,
        capacityModeConfirmed: capacityModeConfirmed,
      ),
    };
  }

  void _validateOpaqueBlock(Uint8List block) {
    if (block.isEmpty || block.length > maxTailCarrierBytes) {
      throw const ToolboxSteganographyException(
        'Opaque carrier block exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    // bodyBytesView authenticates the bounded framing checksum and rejects
    // length/version/flag changes before any carrier write or reveal result
    // is accepted.  The secure-communication adapter authenticates the
    // capsule-specific wrapper inside this frame.
    blockCodec.bodyBytesView(block);
  }

  void _validateOpaqueLocatorPlan(
    ToolboxSteganographyMediaKind mediaKind,
    ToolboxSteganographyLocatorReadPlan plan,
    ToolboxSteganographyPreparedLocator locator,
  ) {
    validateLocatorPlan(plan);
    validatePreparedLocator(locator, expectHidden: false);
    if (plan.mediaKind != mediaKind ||
        locator.mediaKind != mediaKind ||
        !constantTimeBytesEqual(plan.coverSalt, locator.coverSalt) ||
        plan.locatorAlgorithm != locator.locatorAlgorithm ||
        plan.locatorStrength != locator.locatorStrength ||
        plan.revealScanBytesConsumed != locator.revealScanBytesConsumed ||
        plan.revealPositionProbesConsumed !=
            locator.revealPositionProbesConsumed ||
        plan.revealCandidateRegionsConsumed !=
            locator.revealCandidateRegionsConsumed) {
      throw const ToolboxSteganographyException(
        'Prepared reveal locator does not match the carrier plan.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  void _validateOpaqueCodec(
    ToolboxSteganographyMediaKind mediaKind,
    SteganographyCarrierCodecId codecId,
    Uint8List carrierBytes,
  ) {
    final matches = switch (codecId) {
      SteganographyCarrierCodecId.rasterLsbV1 =>
        mediaKind == ToolboxSteganographyMediaKind.image &&
            !jpegCoefficientCarrier.matches(carrierBytes),
      SteganographyCarrierCodecId.jpegDctMatrixV1 =>
        mediaKind == ToolboxSteganographyMediaKind.image &&
            jpegCoefficientCarrier.matches(carrierBytes),
      SteganographyCarrierCodecId.pcmWavLsbV1 =>
        mediaKind == ToolboxSteganographyMediaKind.audio &&
            SteganographyMediaFormatDetector.looksLikeWav(carrierBytes),
      SteganographyCarrierCodecId.isoBmffAudioFreeLsbV1 =>
        mediaKind == ToolboxSteganographyMediaKind.audio &&
            SteganographyMediaFormatDetector.looksLikeIsoBmff(carrierBytes),
      SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1 =>
        mediaKind == ToolboxSteganographyMediaKind.video &&
            SteganographyMediaFormatDetector.looksLikeIsoBmff(carrierBytes),
      _ => false,
    };
    if (!matches) {
      throw const ToolboxSteganographyException(
        'Carrier codec does not match the probed source.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }
}
