import 'dart:math' as math;

import 'package:flutter/foundation.dart';

import '../../../core/encoding/plaintext_utf8.dart';
import '../../../features/steganography/infrastructure/steganography_security_work.dart';
import '../../../features/steganography/infrastructure/steganography_workers.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../../../services/toolbox_steganography_service.dart';
import 'steganography_prepared_reveal_controller.dart';
import 'steganography_prepared_stage_ports.dart';

typedef SteganographyPayloadCostConfirmation = Future<bool> Function(
  ToolboxCryptoKdfResourceEstimate estimate,
);
typedef SteganographyDecryptOperationValidator = void Function();

final class SteganographyPreparedDecryptConfig {
  const SteganographyPreparedDecryptConfig({
    required this.keyFileBytes,
    required this.recipientPrivateKey,
    required this.verificationPublicKeyText,
    required this.operationEpoch,
    required this.cancellation,
    required this.admissionController,
    required this.stageRunner,
    required this.ownedCopiesRunner,
    required this.confirmPayloadCost,
    required this.validateCurrent,
  });

  final Uint8List? keyFileBytes;
  final CryptoNativeAsymmetricKey? recipientPrivateKey;
  final String? verificationPublicKeyText;
  final int operationEpoch;
  final ToolboxSecurityWorkCancellationToken cancellation;
  final ToolboxSecurityWorkAdmissionController admissionController;
  final SteganographyPreparedStageRunner stageRunner;
  final SteganographyOwnedCopiesRunner ownedCopiesRunner;
  final SteganographyPayloadCostConfirmation confirmPayloadCost;
  final SteganographyDecryptOperationValidator validateCurrent;
}

/// Runs the authenticated payload KDF/decrypt stage after locator extraction.
final class SteganographyPreparedDecryptController {
  const SteganographyPreparedDecryptController();

  Future<ToolboxSteganographyRevealResult?> decryptText({
    required SteganographyPreparedDecryptConfig config,
    required SteganographyPreparedRevealExtraction extraction,
  }) async {
    try {
      final plan = await _authorize(
        config,
        extraction,
        action: 'reveal-text-decrypt',
      );
      if (plan == null) {
        return null;
      }
      final decrypted = await _runTextStage(config, extraction, plan);
      config.validateCurrent();
      try {
        return ToolboxSteganographyRevealResult(
          text: decodePlaintextUtf8(decrypted.bytes),
          encryption: decrypted.encryption,
          strength: decrypted.strength,
          payloadBytes: decrypted.payloadBytes,
          carrierDetail: decrypted.carrierDetail,
        );
      } on FormatException {
        throw const ToolboxSteganographyException(
          'Payload text is not valid UTF-8.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      } finally {
        decrypted.wipe();
      }
    } finally {
      extraction.wipe();
    }
  }

  Future<ToolboxSteganographyDecryptedPayload?> decryptFile({
    required SteganographyPreparedDecryptConfig config,
    required SteganographyPreparedRevealExtraction extraction,
  }) async {
    try {
      final plan = await _authorize(
        config,
        extraction,
        action: 'reveal-file-decrypt',
      );
      if (plan == null) {
        return null;
      }
      return await config.stageRunner<ToolboxSteganographyDecryptedPayload>(
        spec: plan.spec,
        operationEpoch: config.operationEpoch,
        cancellation: config.cancellation,
        disposeCancelledResult: (result) => result.wipe(),
        body: () =>
            config.ownedCopiesRunner<ToolboxSteganographyDecryptedPayload>(
              <Uint8List?>[
                config.recipientPrivateKey == null ? config.keyFileBytes : null,
              ],
              (copies) => _runFilePayload(
                config,
                _request(config, extraction, plan, copies[0]),
              ),
            ),
      );
    } finally {
      extraction.wipe();
    }
  }

  Future<_PreparedDecryptPlan?> _authorize(
    SteganographyPreparedDecryptConfig config,
    SteganographyPreparedRevealExtraction extraction, {
    required String action,
  }) async {
    final prepared = extraction.prepared;
    final kdf = ToolboxCryptoService().inspectEnvelopeKdfResource(
      prepared.cryptoEnvelopeBytes,
    );
    if (!await config.confirmPayloadCost(kdf)) {
      return null;
    }
    config.validateCurrent();
    final spec = buildStegoWorkSpec(
      operationId: nextStegoAdmissionOperationId(action),
      stage: StegoSecurityWorkStage.decryptPayload,
      inputBytes: prepared.cryptoEnvelopeBytes.length,
      outputBytes: math.min(
        prepared.cryptoEnvelopeBytes.length,
        ToolboxCryptoService.maxPlainBytes,
      ),
      carrierBytes: 0,
      decodedPixelBytes: 0,
      keyFileBytes: config.recipientPrivateKey == null
          ? config.keyFileBytes?.length ?? 0
          : 32,
      kdfMemoryBytes: kdf.estimatedMemoryBytes,
      retainedWebKdfBytes: kIsWeb
          ? extraction.locatorStrength.cryptoStrength.argon2WorkingMemoryBytes
          : 0,
    );
    validateStegoPermanentFit(
      config.admissionController,
      <ToolboxSecurityWorkSpec>[spec],
    );
    return _PreparedDecryptPlan(spec: spec, kdf: kdf);
  }

  Future<ToolboxSteganographyTextRevealBytes> _runTextStage(
    SteganographyPreparedDecryptConfig config,
    SteganographyPreparedRevealExtraction extraction,
    _PreparedDecryptPlan plan,
  ) {
    return config.stageRunner<ToolboxSteganographyTextRevealBytes>(
      spec: plan.spec,
      operationEpoch: config.operationEpoch,
      cancellation: config.cancellation,
      disposeCancelledResult: (result) => result.wipe(),
      body: () => config.ownedCopiesRunner<ToolboxSteganographyTextRevealBytes>(
        <Uint8List?>[
          config.recipientPrivateKey == null ? config.keyFileBytes : null,
        ],
        (copies) => _runTextPayload(
          config,
          _request(config, extraction, plan, copies[0]),
        ),
      ),
    );
  }

  Future<ToolboxSteganographyDecryptedPayload> _runFilePayload(
    SteganographyPreparedDecryptConfig config,
    SteganographyDecryptPreparedRequest request,
  ) {
    if (request.credential != null || config.recipientPrivateKey != null) {
      return Future<ToolboxSteganographyDecryptedPayload>.value(
        runStegoDecryptPreparedPayload(request),
      );
    }
    return compute(runStegoDecryptPreparedPayload, request);
  }

  Future<ToolboxSteganographyTextRevealBytes> _runTextPayload(
    SteganographyPreparedDecryptConfig config,
    SteganographyDecryptPreparedRequest request,
  ) {
    if (request.credential != null || config.recipientPrivateKey != null) {
      return Future<ToolboxSteganographyTextRevealBytes>.value(
        runStegoDecryptPreparedText(request),
      );
    }
    return compute(runStegoDecryptPreparedText, request);
  }

  SteganographyDecryptPreparedRequest _request(
    SteganographyPreparedDecryptConfig config,
    SteganographyPreparedRevealExtraction extraction,
    _PreparedDecryptPlan plan,
    Uint8List? keyFileBytes,
  ) {
    return SteganographyDecryptPreparedRequest(
      prepared: extraction.prepared,
      credential: config.recipientPrivateKey == null
          ? extraction.credential
          : null,
      keyFileBytes: keyFileBytes,
      confirmedKdfCost: plan.kdf.requiresExplicitResourceConfirmation
          ? plan.kdf
          : null,
      verificationPublicKeyText: config.verificationPublicKeyText,
      recipientPrivateKey: config.recipientPrivateKey,
    );
  }
}

final class _PreparedDecryptPlan {
  const _PreparedDecryptPlan({required this.spec, required this.kdf});

  final ToolboxSecurityWorkSpec spec;
  final ToolboxCryptoKdfResourceEstimate kdf;
}
