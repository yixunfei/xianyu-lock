import 'dart:async';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../../../services/toolbox_steganography_service.dart';
import 'media_format_detector.dart';
import 'wav_input_inspector.dart';
import 'wav_pcm16_normalizer.dart';

enum StegoSecurityWorkStage {
  payloadKdf,
  locatorKdf,
  fingerprintCarrier,
  hashInput,
  capacityCarrier,
  inspectCarrier,
  transformCarrier,
  extractEnvelope,
  decryptPayload,
}

const int _stegoAdmissionReserveBytes = 16 * 1024 * 1024;
const int _stegoKeyFileCopies = 3;
const int _stegoPayloadCopies = 4;
const int _stegoPreparedCopies = 3;
const int _stegoCarrierTransformCopies = 4;
const int _stegoPublicShareReserveBytes = 8 * 1024 * 1024;
int _stegoAdmissionSequence = 0;

String nextStegoAdmissionOperationId(String action) {
  _stegoAdmissionSequence += 1;
  return 'stego-$action-$_stegoAdmissionSequence';
}

int _wavWorkBytes(Uint8List? source, StegoSecurityWorkStage stage) {
  if (source == null ||
      !SteganographyMediaFormatDetector.looksLikeWav(source)) {
    return 0;
  }
  final descriptor = const SteganographyWavInputInspector().inspect(source);
  // Eligibility depends on actual samples. Reserve its bitmap even for PCM.
  final bitmap = (descriptor.decodedFrames * descriptor.channels + 7) ~/ 8;
  if (!descriptor.requiresPcm16Normalization) return bitmap;
  final output =
      SteganographyWavPcm16Normalizer.pcm16HeaderBytes +
      descriptor.decodedPcm16Bytes;
  if (output > ToolboxSteganographyService.maxTailCarrierBytes) {
    throw const ToolboxSteganographyException(
      'Normalized WAV exceeds its resource budget.',
      code: ToolboxSteganographyErrorCode.resourceLimit,
    );
  }
  final scratch = SteganographyWavPcm16Normalizer().nativeScratchBytesFor(
    descriptor.codecId,
  );
  // The transform also owns the modified PCM buffer. Capacity retains the
  // original selection in addition to the two worker copies charged below.
  final extra = stage == StegoSecurityWorkStage.transformCarrier
      ? output
      : source.length;
  return output + extra + scratch + bitmap;
}

ToolboxSecurityWorkSpec buildStegoWorkSpec({
  required String operationId,
  required StegoSecurityWorkStage stage,
  required int inputBytes,
  required int outputBytes,
  required int carrierBytes,
  Uint8List? carrierSource,
  required int decodedPixelBytes,
  required int keyFileBytes,
  required int kdfMemoryBytes,
  required int retainedWebKdfBytes,
  int retainedPayloadBytes = 0,
}) {
  final outputMaximumBytes = stage == StegoSecurityWorkStage.transformCarrier
      ? ToolboxSteganographyService.maxImageCarrierBytes
      : ToolboxCryptoService.maxEnvelopeBytes;
  if (inputBytes < 0 ||
      inputBytes > ToolboxCryptoService.maxEnvelopeBytes ||
      outputBytes < 0 ||
      outputBytes > outputMaximumBytes ||
      carrierBytes < 0 ||
      (carrierSource != null && carrierBytes != carrierSource.length) ||
      carrierBytes > ToolboxSteganographyService.maxTailCarrierBytes ||
      decodedPixelBytes < 0 ||
      decodedPixelBytes > ToolboxSteganographyService.maxImagePixels * 4 ||
      keyFileBytes < 0 ||
      keyFileBytes > ToolboxCryptoService.maxKeyFileBytes ||
      kdfMemoryBytes < 0 ||
      kdfMemoryBytes > ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes ||
      retainedWebKdfBytes < 0 ||
      retainedWebKdfBytes >
          ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes * 4 ||
      retainedPayloadBytes < 0 ||
      retainedPayloadBytes >
          ToolboxSteganographyService.maxTailCarrierBytes * 2) {
    throw const ToolboxSteganographyException(
      'Steganography resource estimate is invalid.',
      code: ToolboxSteganographyErrorCode.resourceLimit,
    );
  }
  final requiresKdf = switch (stage) {
    StegoSecurityWorkStage.payloadKdf ||
    StegoSecurityWorkStage.locatorKdf ||
    StegoSecurityWorkStage.decryptPayload => true,
    _ => false,
  };
  if (requiresKdf != (kdfMemoryBytes > 0)) {
    throw const ToolboxSteganographyException(
      'Steganography KDF resource estimate is invalid.',
      code: ToolboxSteganographyErrorCode.resourceLimit,
    );
  }
  final stageBytes = switch (stage) {
    StegoSecurityWorkStage.payloadKdf =>
      inputBytes * _stegoPayloadCopies +
          outputBytes * _stegoPreparedCopies +
          keyFileBytes * _stegoKeyFileCopies,
    StegoSecurityWorkStage.locatorKdf =>
      inputBytes * 2 + keyFileBytes * _stegoKeyFileCopies,
    StegoSecurityWorkStage.fingerprintCarrier => carrierBytes * 2,
    StegoSecurityWorkStage.hashInput => inputBytes * 2,
    StegoSecurityWorkStage.capacityCarrier =>
      carrierBytes * 2 +
          decodedPixelBytes * 3 +
          _wavWorkBytes(carrierSource, stage),
    StegoSecurityWorkStage.inspectCarrier =>
      carrierBytes * 2 + decodedPixelBytes * 3,
    StegoSecurityWorkStage.transformCarrier =>
      carrierBytes * _stegoCarrierTransformCopies +
          _wavWorkBytes(carrierSource, stage) +
          decodedPixelBytes * 4 +
          inputBytes * 2,
    StegoSecurityWorkStage.extractEnvelope =>
      carrierBytes * 2 + decodedPixelBytes * 4 + outputBytes * 2,
    StegoSecurityWorkStage.decryptPayload =>
      inputBytes * _stegoPreparedCopies +
          outputBytes * 2 +
          keyFileBytes * _stegoKeyFileCopies,
  };
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        _stegoAdmissionReserveBytes +
        retainedWebKdfBytes +
        retainedPayloadBytes +
        kdfMemoryBytes +
        stageBytes,
    memoryHardBytes: kdfMemoryBytes,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildStegoPublicShareWorkSpec({
  required String operationId,
  required int bytes,
  required int residentCopyBytes,
}) {
  if (bytes <= 0 ||
      bytes > ToolboxSteganographyService.maxTailCarrierBytes ||
      residentCopyBytes < 0 ||
      residentCopyBytes > bytes) {
    throw const ToolboxSteganographyException(
      'Steganography public share resource estimate is invalid.',
      code: ToolboxSteganographyErrorCode.resourceLimit,
    );
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        _stegoPublicShareReserveBytes + residentCopyBytes * 2,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

@visibleForTesting
ToolboxSecurityWorkSpec buildStegoWorkSpecForTesting({
  required String operationId,
  required StegoSecurityWorkStage stage,
  required int inputBytes,
  int outputBytes = 0,
  int carrierBytes = 0,
  Uint8List? carrierSource,
  int decodedPixelBytes = 0,
  int keyFileBytes = 0,
  int kdfMemoryBytes = 0,
  int retainedWebKdfBytes = 0,
  int retainedPayloadBytes = 0,
}) => buildStegoWorkSpec(
  operationId: operationId,
  stage: stage,
  inputBytes: inputBytes,
  outputBytes: outputBytes,
  carrierBytes: carrierBytes,
  carrierSource: carrierSource,
  decodedPixelBytes: decodedPixelBytes,
  keyFileBytes: keyFileBytes,
  kdfMemoryBytes: kdfMemoryBytes,
  retainedWebKdfBytes: retainedWebKdfBytes,
  retainedPayloadBytes: retainedPayloadBytes,
);

void validateStegoPermanentFit(
  ToolboxSecurityWorkAdmissionController controller,
  Iterable<ToolboxSecurityWorkSpec> specs,
) {
  for (final spec in specs) {
    if (spec.estimatedAdditionalPeakBytes >
        controller.totalTransientBudgetBytes) {
      throw const ToolboxSecurityWorkResourceLimitException(
        ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
      );
    }
    if (spec.memoryHardBytes > 0 && controller.memoryHardLaneCount == 0) {
      throw const ToolboxSecurityWorkResourceLimitException(
        ToolboxSecurityWorkResourceLimit.memoryHardLaneBudget,
      );
    }
    if (spec.cpuSlots > controller.totalCpuSlots) {
      throw const ToolboxSecurityWorkResourceLimitException(
        ToolboxSecurityWorkResourceLimit.cpuSlotBudget,
      );
    }
  }
}

@visibleForTesting
void validateStegoPermanentFitForTesting(
  ToolboxSecurityWorkAdmissionController controller,
  Iterable<ToolboxSecurityWorkSpec> specs,
) => validateStegoPermanentFit(controller, specs);

@visibleForTesting
Future<T> runStegoAdmittedStageForTesting<T>({
  required ToolboxSecurityWorkAdmissionController controller,
  required ToolboxSecurityWorkSpec spec,
  required FutureOr<T> Function() body,
  ToolboxSecurityWorkCancellationToken? cancellationToken,
  FutureOr<void> Function(T result)? disposeCancelledResult,
}) {
  return controller.schedule<T>(
    spec: spec,
    body: body,
    cancellationToken: cancellationToken,
    disposeCancelledResult: disposeCancelledResult,
  );
}

bool shouldCountStegoDecodeFailure(Object error) {
  return error is ToolboxCryptoAuthenticationException ||
      error is ToolboxSteganographyException &&
          error.code == ToolboxSteganographyErrorCode.authentication;
}

@visibleForTesting
bool shouldCountStegoDecodeFailureForTesting(Object error) =>
    shouldCountStegoDecodeFailure(error);
