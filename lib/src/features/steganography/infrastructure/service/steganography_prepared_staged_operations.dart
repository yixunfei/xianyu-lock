import 'steganography_service_engine.dart';
import 'steganography_carrier_read_operations.dart';
import 'steganography_carrier_sanitize_operations.dart';
import 'steganography_carrier_write_operations.dart';
import 'steganography_payload_operations.dart';
import 'steganography_prepared_locator_operations.dart';

extension SteganographyPreparedStagedOperations on SteganographyServiceEngine {
  /// Embeds two already encrypted layers. This stage performs no KDF and
  /// accepts no credential.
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
  }) {
    validatePreparedPayload(coverPayload);
    validatePreparedPayload(hiddenPayload);
    validatePreparedLocatorPair(
      mediaKind: mediaKind,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
    );
    if (coverPayload.payloadKind != hiddenPayload.payloadKind) {
      throw const ToolboxSteganographyException(
        'Prepared payload types do not match.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    if (carrierBytes.isEmpty) {
      throw const ToolboxSteganographyException('Source media is empty.');
    }
    return switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => embedDualBlocksInImage(
        carrierBytes: carrierBytes,
        coverBlock: coverPayload.blockBytes,
        hiddenBlock: hiddenPayload.blockBytes,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
      ),
      ToolboxSteganographyMediaKind.audio => embedDualBlocksInAudio(
        carrierBytes: carrierBytes,
        coverBlock: coverPayload.blockBytes,
        hiddenBlock: hiddenPayload.blockBytes,
        sourceExtension: sourceExtension,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
        embeddingPreference: embeddingPreference,
        capacityModeConfirmed: capacityModeConfirmed,
      ),
      ToolboxSteganographyMediaKind.video => embedDualBlocksInVideo(
        carrierBytes: carrierBytes,
        coverBlock: coverPayload.blockBytes,
        hiddenBlock: hiddenPayload.blockBytes,
        sourceExtension: sourceExtension,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
        embeddingPreference: embeddingPreference,
        capacityModeConfirmed: capacityModeConfirmed,
      ),
    };
  }

  ToolboxSteganographyPreparedReveal extractPreparedReveal({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
  }) {
    validatePreparedLocatorPair(
      mediaKind: mediaKind,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
    );
    return extractPreparedRevealWithLocators(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      plan: plan,
      locators: <ToolboxSteganographyPreparedLocator>[
        coverLocator,
        hiddenLocator,
      ],
    );
  }

  /// Extracts exactly one user-selected locator layer. This entry point never
  /// performs a fallback locator KDF and is the safe default for interactive
  /// reveal flows.
  ToolboxSteganographyPreparedReveal extractPreparedRevealWithLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator locator,
  }) {
    validatePreparedLocator(locator, expectHidden: locator.hiddenLayer);
    return extractPreparedRevealWithLocators(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      plan: plan,
      locators: <ToolboxSteganographyPreparedLocator>[locator],
    );
  }

  ToolboxSteganographyPreparedReveal extractPreparedRevealWithLocators({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required List<ToolboxSteganographyPreparedLocator> locators,
  }) {
    validateLocatorPlan(plan);
    if (locators.isEmpty ||
        locators.length > 2 ||
        plan.mediaKind != mediaKind) {
      throw const ToolboxSteganographyException(
        'Prepared reveal locator does not match the carrier plan.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    for (final locator in locators) {
      validatePreparedLocator(locator, expectHidden: locator.hiddenLayer);
      if (!constantTimeBytesEqual(plan.coverSalt, locator.coverSalt) ||
          locator.mediaKind != mediaKind ||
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
    final revealBudget = revealBudgetForLocators(carrierBytes.length, locators);
    validateCarrierMatchesPlan(plan, carrierBytes, revealBudget);
    final block = switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => extractImageBlock(
        carrierBytes,
        credential: null,
        keyFileBytes: null,
        locatorAlgorithm: plan.locatorAlgorithm,
        locatorStrength: plan.locatorStrength,
        preparedLocators: locators,
        revealBudget: revealBudget,
      ),
      ToolboxSteganographyMediaKind.audio => extractAudioBlock(
        carrierBytes,
        credential: null,
        keyFileBytes: null,
        locatorAlgorithm: plan.locatorAlgorithm,
        locatorStrength: plan.locatorStrength,
        preparedLocators: locators,
        revealBudget: revealBudget,
      ),
      ToolboxSteganographyMediaKind.video => extractVideoBlock(
        carrierBytes,
        credential: null,
        keyFileBytes: null,
        locatorAlgorithm: plan.locatorAlgorithm,
        locatorStrength: plan.locatorStrength,
        preparedLocators: locators,
        revealBudget: revealBudget,
      ),
    };
    revealBudget.checkpoint();
    final prepared = prepareRevealFromBlock(
      block,
      carrierDetail: carrierDetailForReveal(mediaKind, carrierBytes),
    );
    revealBudget.checkpoint();
    return prepared;
  }

  /// Clears exactly one authenticated locator slot without deriving or
  /// exporting any secret material in Dart.
  ToolboxSteganographySanitizeResult stripPreparedWithLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator locator,
  }) {
    validateLocatorPlan(plan);
    validatePreparedLocator(locator, expectHidden: locator.hiddenLayer);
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
        'Prepared strip locator does not match the carrier plan.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final revealBudget = revealBudgetForLocators(
      carrierBytes.length,
      <ToolboxSteganographyPreparedLocator>[locator],
    );
    validateCarrierMatchesPlan(plan, carrierBytes, revealBudget);
    return switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => stripPreparedImageWithLocator(
        carrierBytes: carrierBytes,
        locator: locator,
        locatorAlgorithm: plan.locatorAlgorithm,
        revealBudget: revealBudget,
      ),
      ToolboxSteganographyMediaKind.audio => stripPreparedAudioWithLocator(
        carrierBytes: carrierBytes,
        locator: locator,
        locatorAlgorithm: plan.locatorAlgorithm,
        revealBudget: revealBudget,
      ),
      ToolboxSteganographyMediaKind.video => stripPreparedVideoWithLocator(
        carrierBytes: carrierBytes,
        locator: locator,
        locatorAlgorithm: plan.locatorAlgorithm,
        revealBudget: revealBudget,
      ),
    };
  }

  ToolboxSteganographySanitizeResult stripPrepared({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
  }) {
    validateLocatorPlan(plan);
    validatePreparedLocatorPair(
      mediaKind: mediaKind,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
    );
    if (!constantTimeBytesEqual(plan.coverSalt, coverLocator.coverSalt) ||
        plan.mediaKind != mediaKind ||
        plan.locatorAlgorithm != coverLocator.locatorAlgorithm ||
        plan.locatorStrength != coverLocator.locatorStrength ||
        plan.revealScanBytesConsumed != coverLocator.revealScanBytesConsumed ||
        plan.revealPositionProbesConsumed !=
            coverLocator.revealPositionProbesConsumed ||
        plan.revealCandidateRegionsConsumed !=
            coverLocator.revealCandidateRegionsConsumed) {
      throw const ToolboxSteganographyException(
        'Prepared strip locator does not match the carrier plan.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    if (carrierBytes.isEmpty) {
      throw const ToolboxSteganographyException('Source media is empty.');
    }
    final revealBudget = revealBudgetForLocators(
      carrierBytes.length,
      <ToolboxSteganographyPreparedLocator>[coverLocator, hiddenLocator],
    );
    validateCarrierMatchesPlan(plan, carrierBytes, revealBudget);
    return switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => stripPreparedImagePair(
        carrierBytes: carrierBytes,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
        locatorAlgorithm: plan.locatorAlgorithm,
        revealBudget: revealBudget,
      ),
      ToolboxSteganographyMediaKind.audio => stripPreparedAudioPair(
        carrierBytes: carrierBytes,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
        locatorAlgorithm: plan.locatorAlgorithm,
        revealBudget: revealBudget,
      ),
      ToolboxSteganographyMediaKind.video => stripPreparedVideoPair(
        carrierBytes: carrierBytes,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
        locatorAlgorithm: plan.locatorAlgorithm,
        revealBudget: revealBudget,
      ),
    };
  }
}
