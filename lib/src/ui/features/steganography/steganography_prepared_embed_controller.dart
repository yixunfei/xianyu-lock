import '../../../core/security/sensitive_bytes.dart';

import 'package:flutter/foundation.dart';

import '../../../features/steganography/infrastructure/steganography_security_work.dart';
import '../../../features/steganography/infrastructure/steganography_workers.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../../../services/toolbox_steganography_service.dart';
import 'steganography_prepared_stage_ports.dart';

final class SteganographyPreparedEmbedConfig {
  const SteganographyPreparedEmbedConfig({
    required this.mediaKind,
    required this.encryption,
    required this.strength,
    required this.locatorStrength,
    required this.locatorAlgorithm,
    required this.carrierProtectionMode,
    required this.cascade,
    required this.keyBits,
    required this.macAlgorithm,
    required this.signatureMode,
    required this.recipientPublicKeyText,
    required this.signingPrivateKey,
    required this.dualLayer,
    required this.hiddenCredential,
    required this.coverCredential,
    required this.keyFileBytes,
    required this.sourceExtension,
    required this.decodedPixelReservation,
    required this.operationEpoch,
    required this.cancellation,
    required this.allowCarrierOverwrite,
    required this.capacityModeConfirmed,
    required this.admissionController,
    required this.stageRunner,
    required this.ownedCopiesRunner,
  });

  final ToolboxSteganographyMediaKind mediaKind;
  final ToolboxCryptoAlgorithm encryption;
  final ToolboxCryptoStrength strength;
  final ToolboxSteganographyLocatorStrength locatorStrength;
  final ToolboxSteganographyLocatorAlgorithm locatorAlgorithm;
  final ToolboxSteganographyCarrierProtectionMode carrierProtectionMode;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final ToolboxCryptoKeyBits keyBits;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final String? recipientPublicKeyText;
  final CryptoNativeAsymmetricKey? signingPrivateKey;
  final bool dualLayer;
  final CryptoNativeCredentialHandle? hiddenCredential;
  final CryptoNativeCredentialHandle? coverCredential;
  final Uint8List? keyFileBytes;
  final String? sourceExtension;
  final int decodedPixelReservation;
  final int operationEpoch;
  final ToolboxSecurityWorkCancellationToken cancellation;
  final bool allowCarrierOverwrite;
  final bool capacityModeConfirmed;
  final ToolboxSecurityWorkAdmissionController admissionController;
  final SteganographyPreparedStageRunner stageRunner;
  final SteganographyOwnedCopiesRunner ownedCopiesRunner;
}

final class SteganographyPreparedTextEmbedInput {
  const SteganographyPreparedTextEmbedInput({
    required this.carrier,
    required this.capacity,
    required this.hiddenText,
    required this.coverText,
  });

  final Uint8List carrier;
  final ToolboxSteganographyCapacityCheck capacity;
  final String hiddenText;
  final String coverText;
}

final class SteganographyPreparedFileEmbedInput {
  const SteganographyPreparedFileEmbedInput({
    required this.carrier,
    required this.hiddenFile,
    required this.coverFile,
    required this.hiddenFileName,
    required this.hiddenMediaType,
    required this.coverFileName,
    required this.coverMediaType,
    required this.capacity,
  });

  final Uint8List carrier;
  final Uint8List hiddenFile;
  final Uint8List? coverFile;
  final String? hiddenFileName;
  final String? hiddenMediaType;
  final String? coverFileName;
  final String? coverMediaType;
  final ToolboxSteganographyCapacityCheck capacity;
}

final class SteganographyPreparedFilePathEmbedInput {
  const SteganographyPreparedFilePathEmbedInput({
    required this.sourcePath,
    required this.sourceBytes,
    required this.targetPath,
    required this.hiddenFile,
    required this.coverFile,
    required this.hiddenFileName,
    required this.hiddenMediaType,
    required this.coverFileName,
    required this.coverMediaType,
    required this.capacity,
  });

  final String sourcePath;
  final int sourceBytes;
  final String targetPath;
  final Uint8List hiddenFile;
  final Uint8List? coverFile;
  final String? hiddenFileName;
  final String? hiddenMediaType;
  final String? coverFileName;
  final String? coverMediaType;
  final ToolboxSteganographyCapacityCheck capacity;
}

final class SteganographyPreparedTextFilePathEmbedInput {
  const SteganographyPreparedTextFilePathEmbedInput({
    required this.sourcePath,
    required this.sourceBytes,
    required this.targetPath,
    required this.capacity,
    required this.hiddenText,
    required this.coverText,
  });

  final String sourcePath;
  final int sourceBytes;
  final String targetPath;
  final ToolboxSteganographyCapacityCheck capacity;
  final String hiddenText;
  final String coverText;
}

/// Runs the prepared payload/locator/transform stages through caller-owned
/// admission and byte-copy ports. Every prepared stage is wiped in `finally`.
final class SteganographyPreparedEmbedController {
  const SteganographyPreparedEmbedController();

  Future<ToolboxSteganographyEmbedResult> runText({
    required SteganographyPreparedEmbedConfig config,
    required SteganographyPreparedTextEmbedInput input,
  }) async {
    _requireCapacityModeConfirmation(config, input.capacity);
    await _validateMemoryCapacityBinding(config, input.capacity, input.carrier);
    final hiddenInputBytes =
        ToolboxSteganographyService.validateTextPayloadResource(
          input.hiddenText,
        );
    final coverInputBytes = config.dualLayer
        ? ToolboxSteganographyService.validateTextPayloadResource(
            input.coverText,
          )
        : 0;
    final plan = _buildPlan(
      config: config,
      capacity: input.capacity,
      hiddenInputBytes: hiddenInputBytes,
      coverInputBytes: coverInputBytes,
      carrierBytes: input.carrier.length,
      carrierSource: input.carrier,
      actions: const _PreparedEmbedActions.text(),
    );
    validateStegoPermanentFit(config.admissionController, plan.specs);
    final stages = _PreparedEmbedStages();
    try {
      await _prepareTextPayloads(config, input, plan, stages);
      await _deriveLocators(config, plan, stages);
      return await _embedCarrier(config, input.carrier, plan, stages);
    } finally {
      stages.wipe();
    }
  }

  Future<ToolboxSteganographyEmbedResult> runFile({
    required SteganographyPreparedEmbedConfig config,
    required SteganographyPreparedFileEmbedInput input,
  }) async {
    _requireCapacityModeConfirmation(config, input.capacity);
    await _validateMemoryCapacityBinding(config, input.capacity, input.carrier);
    if (config.dualLayer && input.coverFile == null) {
      throw const ToolboxSteganographyException('Cover file is missing.');
    }
    final plan = _buildPlan(
      config: config,
      capacity: input.capacity,
      hiddenInputBytes: input.hiddenFile.length,
      coverInputBytes: input.coverFile?.length ?? 0,
      carrierBytes: input.carrier.length,
      carrierSource: input.carrier,
      actions: const _PreparedEmbedActions.file(),
    );
    validateStegoPermanentFit(config.admissionController, plan.specs);
    final stages = _PreparedEmbedStages();
    try {
      await _prepareFilePayloads(config, input, plan, stages);
      await _deriveLocators(config, plan, stages);
      return await _embedCarrier(config, input.carrier, plan, stages);
    } finally {
      stages.wipe();
    }
  }

  Future<ToolboxSteganographyFileEmbedResult> runFilePath({
    required SteganographyPreparedEmbedConfig config,
    required SteganographyPreparedFilePathEmbedInput input,
  }) async {
    _requireCapacityModeConfirmation(config, input.capacity);
    await _validateFileCapacityBinding(
      config,
      input.capacity,
      input.sourcePath,
    );
    if (config.dualLayer && input.coverFile == null) {
      throw const ToolboxSteganographyException('Cover file is missing.');
    }
    final plan = _buildPlan(
      config: config,
      capacity: input.capacity,
      hiddenInputBytes: input.hiddenFile.length,
      coverInputBytes: input.coverFile?.length ?? 0,
      carrierBytes: input.sourceBytes,
      actions: const _PreparedEmbedActions.file(),
    );
    validateStegoPermanentFit(config.admissionController, plan.specs);
    final stages = _PreparedEmbedStages();
    try {
      await _prepareFilePayloads(
        config,
        SteganographyPreparedFileEmbedInput(
          carrier: Uint8List(0),
          hiddenFile: input.hiddenFile,
          coverFile: input.coverFile,
          hiddenFileName: input.hiddenFileName,
          hiddenMediaType: input.hiddenMediaType,
          coverFileName: input.coverFileName,
          coverMediaType: input.coverMediaType,
          capacity: input.capacity,
        ),
        plan,
        stages,
      );
      await _deriveLocators(config, plan, stages);
      return await _embedFilePath(
        config,
        sourcePath: input.sourcePath,
        targetPath: input.targetPath,
        plan: plan,
        stages: stages,
      );
    } finally {
      stages.wipe();
    }
  }

  Future<ToolboxSteganographyFileEmbedResult> runTextFilePath({
    required SteganographyPreparedEmbedConfig config,
    required SteganographyPreparedTextFilePathEmbedInput input,
  }) async {
    _requireCapacityModeConfirmation(config, input.capacity);
    await _validateFileCapacityBinding(
      config,
      input.capacity,
      input.sourcePath,
    );
    final hiddenInputBytes =
        ToolboxSteganographyService.validateTextPayloadResource(
          input.hiddenText,
        );
    final coverInputBytes = config.dualLayer
        ? ToolboxSteganographyService.validateTextPayloadResource(
            input.coverText,
          )
        : 0;
    final plan = _buildPlan(
      config: config,
      capacity: input.capacity,
      hiddenInputBytes: hiddenInputBytes,
      coverInputBytes: coverInputBytes,
      carrierBytes: input.sourceBytes,
      actions: const _PreparedEmbedActions.text(),
    );
    validateStegoPermanentFit(config.admissionController, plan.specs);
    final stages = _PreparedEmbedStages();
    try {
      await _prepareTextPayloads(
        config,
        SteganographyPreparedTextEmbedInput(
          carrier: Uint8List(0),
          capacity: input.capacity,
          hiddenText: input.hiddenText,
          coverText: input.coverText,
        ),
        plan,
        stages,
      );
      await _deriveLocators(config, plan, stages);
      return await _embedFilePath(
        config,
        sourcePath: input.sourcePath,
        targetPath: input.targetPath,
        plan: plan,
        stages: stages,
      );
    } finally {
      stages.wipe();
    }
  }

  void _requireCapacityModeConfirmation(
    SteganographyPreparedEmbedConfig config,
    ToolboxSteganographyCapacityCheck capacity,
  ) {
    if (capacity.requiresCapacityModeConfirmation &&
        !config.capacityModeConfirmed) {
      throw const ToolboxSteganographyException(
        'Capacity mode requires explicit risk confirmation before key derivation.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  Future<void> _validateMemoryCapacityBinding(
    SteganographyPreparedEmbedConfig config,
    ToolboxSteganographyCapacityCheck capacity,
    Uint8List carrier,
  ) async {
    final expected = _requireSourceFingerprint(capacity);
    final actual = await config.ownedCopiesRunner(<Uint8List?>[
      carrier,
    ], (copies) => compute(runStegoCarrierFingerprint, copies[0]!));
    _requireMatchingFingerprint(expected, actual);
  }

  Future<void> _validateFileCapacityBinding(
    SteganographyPreparedEmbedConfig config,
    ToolboxSteganographyCapacityCheck capacity,
    String sourcePath,
  ) async {
    final expected = _requireSourceFingerprint(capacity);
    final actual = await ToolboxSteganographyService().fingerprintIsoBmffFile(
      sourcePath: sourcePath,
      mediaKind: config.mediaKind,
      checkpoint: () {
        if (config.cancellation.isCancelled) {
          throw const ToolboxSecurityWorkCancelledException();
        }
      },
    );
    _requireMatchingFingerprint(expected, actual);
  }

  ToolboxSteganographyCarrierFingerprint _requireSourceFingerprint(
    ToolboxSteganographyCapacityCheck capacity,
  ) {
    final fingerprint = capacity.sourceFingerprint;
    if (fingerprint == null) {
      throw const ToolboxSteganographyException(
        'Steganography capacity decision is not bound to the source.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return fingerprint;
  }

  void _requireMatchingFingerprint(
    ToolboxSteganographyCarrierFingerprint expected,
    ToolboxSteganographyCarrierFingerprint actual,
  ) {
    if (!expected.hasSameIdentityAs(actual)) {
      throw const ToolboxSteganographyException(
        'Source media changed after capacity confirmation.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  _PreparedEmbedPlan _buildPlan({
    required SteganographyPreparedEmbedConfig config,
    required ToolboxSteganographyCapacityCheck capacity,
    required int hiddenInputBytes,
    required int coverInputBytes,
    required int carrierBytes,
    Uint8List? carrierSource,
    required _PreparedEmbedActions actions,
  }) {
    final sizes = _preparedSizes(config, capacity);
    final hiddenPreparedBytes = sizes.$1;
    final coverPreparedBytes = sizes.$2;
    final payloadKdf = config.strength.argon2WorkingMemoryBytes;
    final locatorKdf =
        config.locatorStrength.cryptoStrength.argon2WorkingMemoryBytes;
    final locatorKeyFileBytes = config.keyFileBytes?.length ?? 0;
    final payloadKeyFileBytes = config.recipientPublicKeyText == null
        ? locatorKeyFileBytes
        : 32;
    var retainedKdf = 0;
    final coverPayload = config.dualLayer
        ? _spec(
            action: actions.coverPayload,
            stage: StegoSecurityWorkStage.payloadKdf,
            input: coverInputBytes,
            output: coverPreparedBytes,
            kdf: payloadKdf,
            retainedKdf: retainedKdf,
          )
        : null;
    if (config.dualLayer) retainedKdf += payloadKdf;
    final hiddenPayload = _spec(
      action: actions.hiddenPayload,
      stage: StegoSecurityWorkStage.payloadKdf,
      input: hiddenInputBytes,
      output: hiddenPreparedBytes,
      keyFile: payloadKeyFileBytes,
      kdf: payloadKdf,
      retainedKdf: retainedKdf,
      retainedPayload: config.dualLayer ? coverPreparedBytes : 0,
    );
    retainedKdf += payloadKdf;
    final preparedTotal = hiddenPreparedBytes + coverPreparedBytes;
    final coverLocator = _spec(
      action: actions.coverLocator,
      stage: StegoSecurityWorkStage.locatorKdf,
      input:
          (config.dualLayer ? config.coverCredential : config.hiddenCredential)
              ?.utf8Length ??
          0,
      keyFile: config.dualLayer ? 0 : locatorKeyFileBytes,
      kdf: locatorKdf,
      retainedKdf: retainedKdf,
      retainedPayload: preparedTotal,
    );
    retainedKdf += locatorKdf;
    final hiddenLocator = config.dualLayer
        ? _spec(
            action: actions.hiddenLocator,
            stage: StegoSecurityWorkStage.locatorKdf,
            input: config.hiddenCredential?.utf8Length ?? 0,
            keyFile: locatorKeyFileBytes,
            kdf: locatorKdf,
            retainedKdf: retainedKdf,
            retainedPayload: preparedTotal,
          )
        : null;
    if (config.dualLayer) retainedKdf += locatorKdf;
    final transform = _spec(
      action: actions.transform,
      stage: StegoSecurityWorkStage.transformCarrier,
      input: preparedTotal,
      output: carrierBytes,
      carrier: carrierBytes,
      carrierSource: carrierSource,
      decodedPixels: config.decodedPixelReservation,
      retainedKdf: retainedKdf,
    );
    return _PreparedEmbedPlan(
      coverPayload: coverPayload,
      hiddenPayload: hiddenPayload,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
      transform: transform,
      embeddingPreference: switch (capacity.embeddingChannel) {
        ToolboxSteganographyEmbeddingChannel.stealth =>
          ToolboxSteganographyEmbeddingPreference.stealth,
        ToolboxSteganographyEmbeddingChannel.capacity =>
          ToolboxSteganographyEmbeddingPreference.capacity,
        null => capacity.embeddingPreference,
      },
      sourceFingerprint: capacity.sourceFingerprint,
      embeddingChannel: capacity.embeddingChannel,
    );
  }

  (int, int) _preparedSizes(
    SteganographyPreparedEmbedConfig config,
    ToolboxSteganographyCapacityCheck capacity,
  ) {
    final hidden = config.dualLayer
        ? (capacity.hiddenRequiredBytes ?? capacity.requiredBytes)
        : capacity.requiredBytes;
    final cover = config.dualLayer
        ? (capacity.coverRequiredBytes ?? capacity.requiredBytes)
        : 0;
    _validateCapacity(config, capacity, hidden, cover);
    return (hidden, cover);
  }

  ToolboxSecurityWorkSpec _spec({
    required String action,
    required StegoSecurityWorkStage stage,
    int input = 0,
    int output = 0,
    int carrier = 0,
    Uint8List? carrierSource,
    int decodedPixels = 0,
    int keyFile = 0,
    int kdf = 0,
    int retainedKdf = 0,
    int retainedPayload = 0,
  }) {
    return buildStegoWorkSpec(
      operationId: nextStegoAdmissionOperationId(action),
      stage: stage,
      inputBytes: input,
      outputBytes: output,
      carrierBytes: carrier,
      carrierSource: carrierSource,
      decodedPixelBytes: decodedPixels,
      keyFileBytes: keyFile,
      kdfMemoryBytes: kdf,
      retainedWebKdfBytes: kIsWeb ? retainedKdf : 0,
      retainedPayloadBytes: retainedPayload,
    );
  }

  void _validateCapacity(
    SteganographyPreparedEmbedConfig config,
    ToolboxSteganographyCapacityCheck capacity,
    int hiddenPreparedBytes,
    int coverPreparedBytes,
  ) {
    if (capacity.dualLayer != config.dualLayer ||
        capacity.mediaKind != config.mediaKind ||
        hiddenPreparedBytes <= 0 ||
        (config.dualLayer && coverPreparedBytes <= 0)) {
      throw const ToolboxSteganographyException(
        'Steganography capacity descriptor is missing.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }
}

extension SteganographyPreparedEmbedExecution
    on SteganographyPreparedEmbedController {
  Future<void> _prepareTextPayloads(
    SteganographyPreparedEmbedConfig config,
    SteganographyPreparedTextEmbedInput input,
    _PreparedEmbedPlan plan,
    _PreparedEmbedStages stages,
  ) async {
    if (config.dualLayer) {
      stages.coverPayload = await config
          .stageRunner<ToolboxSteganographyPreparedPayload>(
            spec: plan.coverPayload!,
            operationEpoch: config.operationEpoch,
            cancellation: config.cancellation,
            disposeCancelledResult: (result) => result.wipe(),
            body: () => _runTextPayload(
              config,
              _textPayloadRequest(
                config,
                text: input.coverText,
                credential: config.coverCredential,
                keyFileBytes: null,
              ),
            ),
          );
    }
    stages.hiddenPayload = await config
        .stageRunner<ToolboxSteganographyPreparedPayload>(
          spec: plan.hiddenPayload,
          operationEpoch: config.operationEpoch,
          cancellation: config.cancellation,
          disposeCancelledResult: (result) => result.wipe(),
          body: () =>
              config.ownedCopiesRunner<ToolboxSteganographyPreparedPayload>(
                <Uint8List?>[
                  config.recipientPublicKeyText == null
                      ? config.keyFileBytes
                      : null,
                ],
                (copies) => _runTextPayload(
                  config,
                  _textPayloadRequest(
                    config,
                    text: input.hiddenText,
                    credential: config.hiddenCredential,
                    keyFileBytes: copies[0],
                  ),
                ),
              ),
        );
  }

  Future<void> _prepareFilePayloads(
    SteganographyPreparedEmbedConfig config,
    SteganographyPreparedFileEmbedInput input,
    _PreparedEmbedPlan plan,
    _PreparedEmbedStages stages,
  ) async {
    if (config.dualLayer) {
      stages.coverPayload = await config
          .stageRunner<ToolboxSteganographyPreparedPayload>(
            spec: plan.coverPayload!,
            operationEpoch: config.operationEpoch,
            cancellation: config.cancellation,
            disposeCancelledResult: (result) => result.wipe(),
            body: () =>
                config.ownedCopiesRunner<ToolboxSteganographyPreparedPayload>(
                  <Uint8List?>[input.coverFile],
                  (copies) => _runFilePayload(
                    config,
                    _filePayloadRequest(
                      config,
                      fileBytes: copies[0]!,
                      fileName: input.coverFileName,
                      mediaType: input.coverMediaType,
                      credential: config.coverCredential,
                      keyFileBytes: null,
                    ),
                  ),
                ),
          );
    }
    stages.hiddenPayload = await config
        .stageRunner<ToolboxSteganographyPreparedPayload>(
          spec: plan.hiddenPayload,
          operationEpoch: config.operationEpoch,
          cancellation: config.cancellation,
          disposeCancelledResult: (result) => result.wipe(),
          body: () =>
              config.ownedCopiesRunner<ToolboxSteganographyPreparedPayload>(
                <Uint8List?>[
                  input.hiddenFile,
                  config.recipientPublicKeyText == null
                      ? config.keyFileBytes
                      : null,
                ],
                (copies) => _runFilePayload(
                  config,
                  _filePayloadRequest(
                    config,
                    fileBytes: copies[0]!,
                    fileName: input.hiddenFileName,
                    mediaType: input.hiddenMediaType,
                    credential: config.hiddenCredential,
                    keyFileBytes: copies[1],
                  ),
                ),
              ),
        );
  }

  Future<void> _deriveLocators(
    SteganographyPreparedEmbedConfig config,
    _PreparedEmbedPlan plan,
    _PreparedEmbedStages stages,
  ) async {
    stages.coverLocator = await config
        .stageRunner<ToolboxSteganographyPreparedLocator>(
          spec: plan.coverLocator,
          operationEpoch: config.operationEpoch,
          cancellation: config.cancellation,
          disposeCancelledResult: (result) => result.wipe(),
          body: () =>
              config.ownedCopiesRunner<ToolboxSteganographyPreparedLocator>(
                <Uint8List?>[config.dualLayer ? null : config.keyFileBytes],
                (copies) => Future<ToolboxSteganographyPreparedLocator>.value(
                  runStegoDeriveWriteLocator(
                    _locatorRequest(
                      config,
                      credential: config.dualLayer
                          ? config.coverCredential
                          : config.hiddenCredential,
                      keyFileBytes: config.dualLayer ? null : copies[0],
                      coverLocator: null,
                      hiddenLayer: false,
                    ),
                  ),
                ),
              ),
        );
    if (config.dualLayer) {
      stages.hiddenLocator = await config
          .stageRunner<ToolboxSteganographyPreparedLocator>(
            spec: plan.hiddenLocator!,
            operationEpoch: config.operationEpoch,
            cancellation: config.cancellation,
            disposeCancelledResult: (result) => result.wipe(),
            body: () =>
                config.ownedCopiesRunner<ToolboxSteganographyPreparedLocator>(
                  <Uint8List?>[config.keyFileBytes],
                  (copies) => Future<ToolboxSteganographyPreparedLocator>.value(
                    runStegoDeriveWriteLocator(
                      _locatorRequest(
                        config,
                        credential: config.hiddenCredential,
                        keyFileBytes: copies[0],
                        coverLocator: stages.coverLocator,
                        hiddenLayer: true,
                      ),
                    ),
                  ),
                ),
          );
    }
  }

  Future<ToolboxSteganographyEmbedResult> _embedCarrier(
    SteganographyPreparedEmbedConfig config,
    Uint8List carrier,
    _PreparedEmbedPlan plan,
    _PreparedEmbedStages stages,
  ) {
    return config.stageRunner<ToolboxSteganographyEmbedResult>(
      spec: plan.transform,
      operationEpoch: config.operationEpoch,
      cancellation: config.cancellation,
      disposeCancelledResult: (result) =>
          wipeSensitiveListBestEffort(result.bytes),
      body: () => config.ownedCopiesRunner<ToolboxSteganographyEmbedResult>(
        <Uint8List?>[carrier],
        (copies) => Future<ToolboxSteganographyEmbedResult>.value(
          runStegoEmbedPrepared(
            SteganographyEmbedPreparedRequest(
              mediaKind: config.mediaKind,
              carrierBytes: copies[0]!,
              coverPayload: stages.coverPayload,
              hiddenPayload: stages.hiddenPayload!,
              coverLocator: stages.coverLocator!,
              hiddenLocator: stages.hiddenLocator,
              sourceExtension: config.sourceExtension,
              carrierProtectionMode: config.carrierProtectionMode,
              allowCarrierOverwrite: config.allowCarrierOverwrite,
              embeddingPreference: plan.embeddingPreference,
              capacityModeConfirmed: config.capacityModeConfirmed,
            ),
          ),
        ),
      ),
    );
  }

  Future<ToolboxSteganographyFileEmbedResult> _embedFilePath(
    SteganographyPreparedEmbedConfig config, {
    required String sourcePath,
    required String targetPath,
    required _PreparedEmbedPlan plan,
    required _PreparedEmbedStages stages,
  }) {
    return config.stageRunner<ToolboxSteganographyFileEmbedResult>(
      spec: plan.transform,
      operationEpoch: config.operationEpoch,
      cancellation: config.cancellation,
      disposeCancelledResult: (_) {},
      body: () async {
        if (config.cancellation.isCancelled) {
          throw const ToolboxSecurityWorkCancelledException();
        }
        final service = ToolboxSteganographyService();
        if (config.dualLayer) {
          return service.embedPreparedDualInIsoBmffFile(
            sourcePath: sourcePath,
            targetPath: targetPath,
            mediaKind: config.mediaKind,
            coverPayload: stages.coverPayload!,
            hiddenPayload: stages.hiddenPayload!,
            coverLocator: stages.coverLocator!,
            hiddenLocator: stages.hiddenLocator!,
            carrierProtectionMode: config.carrierProtectionMode,
            allowCarrierOverwrite: config.allowCarrierOverwrite,
            capacityModeConfirmed: config.capacityModeConfirmed,
            embeddingPreference: plan.embeddingPreference,
            expectedSourceFingerprint: plan.sourceFingerprint,
            expectedEmbeddingChannel: plan.embeddingChannel,
            checkpoint: () {
              if (config.cancellation.isCancelled) {
                throw const ToolboxSecurityWorkCancelledException();
              }
            },
          );
        }
        return service.embedPreparedSingleInIsoBmffFile(
          sourcePath: sourcePath,
          targetPath: targetPath,
          mediaKind: config.mediaKind,
          payload: stages.hiddenPayload!,
          locator: stages.coverLocator!,
          carrierProtectionMode: config.carrierProtectionMode,
          allowCarrierOverwrite: config.allowCarrierOverwrite,
          capacityModeConfirmed: config.capacityModeConfirmed,
          embeddingPreference: plan.embeddingPreference,
          expectedSourceFingerprint: plan.sourceFingerprint,
          expectedEmbeddingChannel: plan.embeddingChannel,
          checkpoint: () {
            if (config.cancellation.isCancelled) {
              throw const ToolboxSecurityWorkCancelledException();
            }
          },
        );
      },
    );
  }

  Future<ToolboxSteganographyPreparedPayload> _runTextPayload(
    SteganographyPreparedEmbedConfig config,
    SteganographyPrepareTextPayloadRequest request,
  ) {
    if (request.credential != null || config.signingPrivateKey != null) {
      return Future<ToolboxSteganographyPreparedPayload>.value(
        runStegoPrepareTextPayload(request),
      );
    }
    return compute(runStegoPrepareTextPayload, request);
  }

  Future<ToolboxSteganographyPreparedPayload> _runFilePayload(
    SteganographyPreparedEmbedConfig config,
    SteganographyPrepareFilePayloadRequest request,
  ) {
    if (request.credential != null || config.signingPrivateKey != null) {
      return Future<ToolboxSteganographyPreparedPayload>.value(
        runStegoPrepareFilePayload(request),
      );
    }
    return compute(runStegoPrepareFilePayload, request);
  }

  SteganographyPrepareTextPayloadRequest _textPayloadRequest(
    SteganographyPreparedEmbedConfig config, {
    required String text,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
  }) {
    return SteganographyPrepareTextPayloadRequest(
      text: text,
      encryption: config.encryption,
      credential: config.recipientPublicKeyText == null ? credential : null,
      strength: config.strength,
      keyFileBytes: keyFileBytes,
      cascade: config.cascade,
      keyBits: config.keyBits,
      macAlgorithm: config.macAlgorithm,
      signatureMode: config.signatureMode,
      recipientPublicKeyText: config.recipientPublicKeyText,
      signingPrivateKey: config.signingPrivateKey,
    );
  }

  SteganographyPrepareFilePayloadRequest _filePayloadRequest(
    SteganographyPreparedEmbedConfig config, {
    required Uint8List fileBytes,
    required String? fileName,
    required String? mediaType,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
  }) {
    return SteganographyPrepareFilePayloadRequest(
      fileBytes: fileBytes,
      fileName: fileName,
      mediaType: mediaType,
      encryption: config.encryption,
      credential: config.recipientPublicKeyText == null ? credential : null,
      strength: config.strength,
      keyFileBytes: keyFileBytes,
      cascade: config.cascade,
      keyBits: config.keyBits,
      macAlgorithm: config.macAlgorithm,
      signatureMode: config.signatureMode,
      recipientPublicKeyText: config.recipientPublicKeyText,
      signingPrivateKey: config.signingPrivateKey,
    );
  }

  SteganographyDeriveWriteLocatorRequest _locatorRequest(
    SteganographyPreparedEmbedConfig config, {
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyPreparedLocator? coverLocator,
    required bool hiddenLayer,
  }) {
    return SteganographyDeriveWriteLocatorRequest(
      mediaKind: config.mediaKind,
      credential: credential,
      keyFileBytes: keyFileBytes,
      locatorAlgorithm: config.locatorAlgorithm,
      locatorStrength: config.locatorStrength,
      carrierProtectionMode: config.carrierProtectionMode,
      coverLocator: coverLocator,
      hiddenLayer: hiddenLayer,
    );
  }
}

final class _PreparedEmbedPlan {
  const _PreparedEmbedPlan({
    required this.coverPayload,
    required this.hiddenPayload,
    required this.coverLocator,
    required this.hiddenLocator,
    required this.transform,
    required this.embeddingPreference,
    required this.sourceFingerprint,
    required this.embeddingChannel,
  });

  final ToolboxSecurityWorkSpec? coverPayload;
  final ToolboxSecurityWorkSpec hiddenPayload;
  final ToolboxSecurityWorkSpec coverLocator;
  final ToolboxSecurityWorkSpec? hiddenLocator;
  final ToolboxSecurityWorkSpec transform;
  final ToolboxSteganographyEmbeddingPreference embeddingPreference;
  final ToolboxSteganographyCarrierFingerprint? sourceFingerprint;
  final ToolboxSteganographyEmbeddingChannel? embeddingChannel;

  List<ToolboxSecurityWorkSpec> get specs => <ToolboxSecurityWorkSpec>[
    ?coverPayload,
    hiddenPayload,
    coverLocator,
    ?hiddenLocator,
    transform,
  ];
}

final class _PreparedEmbedStages {
  ToolboxSteganographyPreparedPayload? coverPayload;
  ToolboxSteganographyPreparedPayload? hiddenPayload;
  ToolboxSteganographyPreparedLocator? coverLocator;
  ToolboxSteganographyPreparedLocator? hiddenLocator;

  void wipe() {
    coverPayload?.wipe();
    hiddenPayload?.wipe();
    coverLocator?.wipe();
    hiddenLocator?.wipe();
  }
}

final class _PreparedEmbedActions {
  const _PreparedEmbedActions._({
    required this.coverPayload,
    required this.hiddenPayload,
    required this.coverLocator,
    required this.hiddenLocator,
    required this.transform,
  });

  const _PreparedEmbedActions.text()
    : this._(
        coverPayload: 'text-cover-payload',
        hiddenPayload: 'text-hidden-payload',
        coverLocator: 'write-cover-locator',
        hiddenLocator: 'write-hidden-locator',
        transform: 'text-carrier-transform',
      );

  const _PreparedEmbedActions.file()
    : this._(
        coverPayload: 'file-cover-payload',
        hiddenPayload: 'file-hidden-payload',
        coverLocator: 'file-cover-locator',
        hiddenLocator: 'file-hidden-locator',
        transform: 'file-carrier-transform',
      );

  final String coverPayload;
  final String hiddenPayload;
  final String coverLocator;
  final String hiddenLocator;
  final String transform;
}
