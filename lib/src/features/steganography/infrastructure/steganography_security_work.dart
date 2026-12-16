import 'dart:async';

import 'package:meta/meta.dart';

import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../../../services/toolbox_steganography_service.dart';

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

ToolboxSecurityWorkSpec buildStegoWorkSpec({
  required String operationId,
  required StegoSecurityWorkStage stage,
  required int inputBytes,
  required int outputBytes,
  required int carrierBytes,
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
      carrierBytes * 2 + decodedPixelBytes * 3,
    StegoSecurityWorkStage.inspectCarrier =>
      carrierBytes * 2 + decodedPixelBytes * 3,
    StegoSecurityWorkStage.transformCarrier =>
      carrierBytes * _stegoCarrierTransformCopies +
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
