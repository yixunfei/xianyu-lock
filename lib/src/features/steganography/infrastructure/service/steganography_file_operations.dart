import 'dart:io';

import '../../../../core/security/sensitive_bytes.dart';
import 'steganography_locator_crypto_operations.dart';
import 'steganography_payload_operations.dart';
import 'steganography_policy_operations.dart';
import 'steganography_prepared_locator_operations.dart';
import 'steganography_service_engine.dart';

extension SteganographyFileOperations on SteganographyServiceEngine {
  Future<ToolboxSteganographyCarrierFingerprint> fingerprintIsoBmffFile({
    required String sourcePath,
    required ToolboxSteganographyMediaKind mediaKind,
    void Function()? checkpoint,
  }) async {
    final carrier = await _parseFileCarrier(sourcePath, mediaKind);
    return isoBmffFileDenseEngine.fingerprint(
      carrier.source.file,
      carrier.source.length,
      checkpoint,
    );
  }

  Future<ToolboxSteganographyCapacityCheck> checkIsoBmffFileCapacity({
    required String sourcePath,
    required ToolboxSteganographyMediaKind mediaKind,
    required int coverRequiredBytes,
    int? hiddenRequiredBytes,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) async {
    _validateFileMediaKind(mediaKind);
    final source = await SteganographyIsoBmffFileSource.open(File(sourcePath));
    final carrier = await isoBmffFileParser.parse(source, mediaKind: mediaKind);
    final sourceFingerprint = await isoBmffFileDenseEngine.fingerprint(
      source.file,
      source.length,
      null,
    );
    final dual = hiddenRequiredBytes != null;
    final stealth = isoBmffFileLsbEngine.select(
      carrier,
      protocol: mediaLsbProtocol,
    );
    final stealthFits = dual
        ? stealth != null &&
              stealth.coverCapacityBytes >= coverRequiredBytes &&
              stealth.hiddenCapacityBytes >= hiddenRequiredBytes
        : stealth != null && stealth.capacityBytes >= coverRequiredBytes;
    final useStealth = switch (embeddingPreference) {
      ToolboxSteganographyEmbeddingPreference.stealth => true,
      ToolboxSteganographyEmbeddingPreference.capacity => false,
      ToolboxSteganographyEmbeddingPreference.automatic => stealthFits,
    };
    if (useStealth) {
      return ToolboxSteganographyCapacityCheck(
        dualLayer: dual,
        mediaKind: mediaKind,
        width: 0,
        height: 0,
        capacityBytes: stealth?.capacityBytes ?? 0,
        requiredBytes: coverRequiredBytes + (hiddenRequiredBytes ?? 0),
        coverCapacityBytes: dual ? stealth?.coverCapacityBytes ?? 0 : null,
        hiddenCapacityBytes: dual ? stealth?.hiddenCapacityBytes ?? 0 : null,
        coverRequiredBytes: dual ? coverRequiredBytes : null,
        hiddenRequiredBytes: hiddenRequiredBytes,
        minimumPixels: 0,
        minimumCarrierBytes: source.length,
        carrierLabel:
            '${carrier.displayLabel} streaming existing free-space LSB',
        embeddingPreference: embeddingPreference,
        embeddingChannel: ToolboxSteganographyEmbeddingChannel.stealth,
        sourceFingerprint: sourceFingerprint,
        estimatedOutputBytes: source.length,
      );
    }
    final layout = dual
        ? isoBmffDenseEngine.planDual(
            coverRequiredBytes: coverRequiredBytes,
            hiddenRequiredBytes: hiddenRequiredBytes,
          )
        : isoBmffDenseEngine.planSingle(requiredBytes: coverRequiredBytes);
    _validateDenseOutputLength(source.length + 8 + layout.dataLength);
    return ToolboxSteganographyCapacityCheck(
      dualLayer: dual,
      mediaKind: mediaKind,
      width: 0,
      height: 0,
      capacityBytes: layout.totalCapacityBytes,
      requiredBytes: coverRequiredBytes + (hiddenRequiredBytes ?? 0),
      coverCapacityBytes: dual ? layout.coverCapacityBytes : null,
      hiddenCapacityBytes: layout.hiddenCapacityBytes,
      coverRequiredBytes: dual ? coverRequiredBytes : null,
      hiddenRequiredBytes: hiddenRequiredBytes,
      minimumPixels: 0,
      minimumCarrierBytes: source.length,
      carrierLabel:
          '${carrier.displayLabel} ${mediaKind.name} '
          'streaming dense encrypted capacity',
      embeddingPreference: embeddingPreference,
      embeddingChannel: ToolboxSteganographyEmbeddingChannel.capacity,
      sourceFingerprint: sourceFingerprint,
      requiresCapacityModeConfirmation: true,
      estimatedOutputBytes: source.length + 8 + layout.dataLength,
    );
  }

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
  }) async {
    validatePreparedPayload(payload);
    validatePreparedLocator(locator, expectHidden: false);
    final carrier = await _parseFileCarrier(sourcePath, mediaKind);
    await _validateExpectedFileBinding(
      carrier,
      expectedSourceFingerprint,
      checkpoint,
    );
    _validateFileWrite(mediaKind, locator, allowCarrierOverwrite);
    final stealth = isoBmffFileLsbEngine.select(
      carrier,
      protocol: mediaLsbProtocol,
    );
    final useStealth = _resolveFileEmbeddingChannel(
      embeddingPreference,
      stealth != null && stealth.capacityBytes >= payload.blockBytes.length,
      expectedEmbeddingChannel,
    );
    if (!useStealth) {
      requireCapacityModeConfirmation(capacityModeConfirmed);
    }
    final header = buildMediaLocatorHeader(
      locator.coverSalt,
      mediaKind: mediaKind,
      locatorAlgorithm: locator.locatorAlgorithm,
      locatorStrength: locator.locatorStrength,
      carrierProtectionMode: useStealth
          ? carrierProtectionMode
          : ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    try {
      final result = useStealth
          ? await isoBmffFileLsbEngine.embedSingle(
              carrier: carrier,
              target: File(targetPath),
              mediaKind: mediaKind,
              block: payload.blockBytes,
              locatorHeader: header,
              locatorSecret: locator.locatorKey,
              locatorAlgorithm: locator.locatorAlgorithm,
              protocol: mediaLsbProtocol,
              outputExtension: _fileExtension(carrier, mediaKind),
              checkpoint: checkpoint,
            )
          : await isoBmffFileDenseEngine.embedSingle(
              carrier: carrier,
              target: File(targetPath),
              mediaKind: mediaKind,
              block: payload.blockBytes,
              locatorHeader: header,
              locatorSecret: locator.locatorKey,
              locatorAlgorithm: locator.locatorAlgorithm,
              protocol: mediaLsbProtocol,
              outputExtension: _fileExtension(carrier, mediaKind),
              randomBytes: randomBytes,
              paddingChunks:
                  secureRandom.nextInt(
                    SteganographyLimits.maxDenseMediaPaddingChunks,
                  ) +
                  1,
              checkpoint: checkpoint,
            );
      return _publicFileEmbedResult(
        result,
        useStealth
            ? ToolboxSteganographyEmbeddingChannel.stealth
            : ToolboxSteganographyEmbeddingChannel.capacity,
      );
    } finally {
      wipeSensitiveBytes(header);
    }
  }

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
  }) async {
    _validateDualFileInputs(
      mediaKind: mediaKind,
      coverPayload: coverPayload,
      hiddenPayload: hiddenPayload,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
    );
    final prepared = await _prepareDualFileWrite(
      sourcePath: sourcePath,
      mediaKind: mediaKind,
      coverLocator: coverLocator,
      expectedSourceFingerprint: expectedSourceFingerprint,
      expectedEmbeddingChannel: expectedEmbeddingChannel,
      embeddingPreference: embeddingPreference,
      coverBytes: coverPayload.blockBytes.length,
      hiddenBytes: hiddenPayload.blockBytes.length,
      capacityModeConfirmed: capacityModeConfirmed,
      allowCarrierOverwrite: allowCarrierOverwrite,
      checkpoint: checkpoint,
    );
    final carrier = prepared.carrier;
    final useStealth = prepared.useStealth;
    final header = buildMediaLocatorHeader(
      coverLocator.coverSalt,
      mediaKind: mediaKind,
      locatorAlgorithm: coverLocator.locatorAlgorithm,
      locatorStrength: coverLocator.locatorStrength,
      carrierProtectionMode: useStealth
          ? carrierProtectionMode
          : ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    try {
      final result = useStealth
          ? await isoBmffFileLsbEngine.embedDual(
              carrier: carrier,
              target: File(targetPath),
              mediaKind: mediaKind,
              coverBlock: coverPayload.blockBytes,
              hiddenBlock: hiddenPayload.blockBytes,
              locatorHeader: header,
              coverLocatorSecret: coverLocator.locatorKey,
              hiddenLocatorSecret: hiddenLocator.locatorKey,
              locatorAlgorithm: coverLocator.locatorAlgorithm,
              protocol: mediaLsbProtocol,
              outputExtension: _fileExtension(carrier, mediaKind),
              checkpoint: checkpoint,
            )
          : await isoBmffFileDenseEngine.embedDual(
              carrier: carrier,
              target: File(targetPath),
              mediaKind: mediaKind,
              coverBlock: coverPayload.blockBytes,
              hiddenBlock: hiddenPayload.blockBytes,
              locatorHeader: header,
              coverLocatorSecret: coverLocator.locatorKey,
              hiddenLocatorSecret: hiddenLocator.locatorKey,
              locatorAlgorithm: coverLocator.locatorAlgorithm,
              protocol: mediaLsbProtocol,
              outputExtension: _fileExtension(carrier, mediaKind),
              randomBytes: randomBytes,
              coverPaddingChunks:
                  secureRandom.nextInt(
                    SteganographyLimits.maxDenseMediaPaddingChunks,
                  ) +
                  1,
              hiddenPaddingChunks:
                  secureRandom.nextInt(
                    SteganographyLimits.maxDenseMediaPaddingChunks,
                  ) +
                  1,
              checkpoint: checkpoint,
            );
      return _publicFileEmbedResult(
        result,
        useStealth
            ? ToolboxSteganographyEmbeddingChannel.stealth
            : ToolboxSteganographyEmbeddingChannel.capacity,
      );
    } finally {
      wipeSensitiveBytes(header);
    }
  }

  Future<_PreparedIsoBmffFileWrite> _prepareDualFileWrite({
    required String sourcePath,
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyCarrierFingerprint? expectedSourceFingerprint,
    required ToolboxSteganographyEmbeddingChannel? expectedEmbeddingChannel,
    required ToolboxSteganographyEmbeddingPreference embeddingPreference,
    required int coverBytes,
    required int hiddenBytes,
    required bool capacityModeConfirmed,
    required bool allowCarrierOverwrite,
    required void Function()? checkpoint,
  }) async {
    final carrier = await _parseFileCarrier(sourcePath, mediaKind);
    await _validateExpectedFileBinding(
      carrier,
      expectedSourceFingerprint,
      checkpoint,
    );
    _validateFileWrite(mediaKind, coverLocator, allowCarrierOverwrite);
    final stealth = isoBmffFileLsbEngine.select(
      carrier,
      protocol: mediaLsbProtocol,
    );
    final fits =
        stealth != null &&
        stealth.coverCapacityBytes >= coverBytes &&
        stealth.hiddenCapacityBytes >= hiddenBytes;
    final useStealth = _resolveFileEmbeddingChannel(
      embeddingPreference,
      fits,
      expectedEmbeddingChannel,
    );
    if (!useStealth) requireCapacityModeConfirmation(capacityModeConfirmed);
    return _PreparedIsoBmffFileWrite(carrier, useStealth);
  }

  void _validateDualFileInputs({
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyPreparedPayload coverPayload,
    required ToolboxSteganographyPreparedPayload hiddenPayload,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
  }) {
    validatePreparedPayload(coverPayload);
    validatePreparedPayload(hiddenPayload);
    validatePreparedLocatorPair(
      mediaKind: mediaKind,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
    );
  }

  Future<SteganographyIsoBmffFileCarrier> _parseFileCarrier(
    String path,
    ToolboxSteganographyMediaKind mediaKind,
  ) async {
    _validateFileMediaKind(mediaKind);
    final source = await SteganographyIsoBmffFileSource.open(File(path));
    return isoBmffFileParser.parse(source, mediaKind: mediaKind);
  }

  void _validateFileWrite(
    ToolboxSteganographyMediaKind mediaKind,
    ToolboxSteganographyPreparedLocator locator,
    bool allowCarrierOverwrite,
  ) {
    _validateFileMediaKind(mediaKind);
    if (locator.mediaKind != mediaKind) {
      throw const ToolboxSteganographyException(
        'Prepared locator media type does not match.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    requireCarrierOverwriteConfirmation(allowCarrierOverwrite);
  }

  void _validateFileMediaKind(ToolboxSteganographyMediaKind mediaKind) {
    if (mediaKind == ToolboxSteganographyMediaKind.image) {
      throw const ToolboxSteganographyException(
        'Streaming file sessions support ISO BMFF audio and video only.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  void _validateDenseOutputLength(int length) {
    if (length > SteganographyLimits.maxMediaFileCarrierBytes) {
      throw const ToolboxSteganographyException(
        'Dense media output exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  String _fileExtension(
    SteganographyIsoBmffFileCarrier carrier,
    ToolboxSteganographyMediaKind kind,
  ) => kind == ToolboxSteganographyMediaKind.audio
      ? carrier.defaultAudioExtension
      : carrier.defaultVideoExtension;

  ToolboxSteganographyFileEmbedResult _publicFileEmbedResult(
    SteganographyIsoBmffFileEmbedResult result,
    ToolboxSteganographyEmbeddingChannel embeddingChannel,
  ) => ToolboxSteganographyFileEmbedResult(
    outputPath: result.file.absolute.path,
    outputExtension: result.outputExtension,
    payloadBytes: result.payloadBytes,
    sourceBytes: result.sourceBytes,
    outputBytes: result.outputBytes,
    capacityBytes: result.capacityBytes,
    carrierDetail: result.carrierDetail,
    fingerprint: result.fingerprint,
    embeddingChannel: embeddingChannel,
  );

  bool _useStealth(
    ToolboxSteganographyEmbeddingPreference preference,
    bool stealthFits,
  ) => switch (preference) {
    ToolboxSteganographyEmbeddingPreference.stealth => true,
    ToolboxSteganographyEmbeddingPreference.capacity => false,
    ToolboxSteganographyEmbeddingPreference.automatic => stealthFits,
  };

  bool _resolveFileEmbeddingChannel(
    ToolboxSteganographyEmbeddingPreference preference,
    bool stealthFits,
    ToolboxSteganographyEmbeddingChannel? expectedChannel,
  ) {
    if (expectedChannel == null) {
      if (preference == ToolboxSteganographyEmbeddingPreference.automatic) {
        throw const ToolboxSteganographyException(
          'Automatic media channel selection requires a capacity preflight.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
      return _useStealth(preference, stealthFits);
    }
    final useStealth =
        expectedChannel == ToolboxSteganographyEmbeddingChannel.stealth;
    if (useStealth && !stealthFits) {
      throw const ToolboxSteganographyException(
        'The source no longer fits the selected stealth channel.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return useStealth;
  }

  Future<void> _validateExpectedFileBinding(
    SteganographyIsoBmffFileCarrier carrier,
    ToolboxSteganographyCarrierFingerprint? expected,
    void Function()? checkpoint,
  ) async {
    if (expected == null) return;
    final actual = await isoBmffFileDenseEngine.fingerprint(
      carrier.source.file,
      carrier.source.length,
      checkpoint,
    );
    if (!expected.hasSameIdentityAs(actual)) {
      throw const ToolboxSteganographyException(
        'Source media changed after capacity confirmation.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }
}

final class _PreparedIsoBmffFileWrite {
  const _PreparedIsoBmffFileWrite(this.carrier, this.useStealth);

  final SteganographyIsoBmffFileCarrier carrier;
  final bool useStealth;
}
