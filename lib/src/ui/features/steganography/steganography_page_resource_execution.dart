import 'dart:async';

import 'package:flutter/foundation.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageResourceExecution<
  TConfig extends SteganographyPageConfig
>
    on SteganographyPageStateBase<TConfig> {
  @override
  bool steganographyIsOperationCurrent(int operationEpoch) {
    return mounted && steganographyOperationEpoch.accepts(operationEpoch);
  }

  @override
  int steganographyBeginStegoSaveLease() {
    steganographyStegoSaveLeaseSequence += 1;
    steganographyActiveStegoSaveLease = steganographyStegoSaveLeaseSequence;
    return steganographyStegoSaveLeaseSequence;
  }

  @override
  void steganographyInvalidateStegoSaveLease() {
    steganographyStegoSaveLeaseSequence += 1;
    steganographyActiveStegoSaveLease = null;
  }

  @override
  bool steganographyOwnsStegoSaveLease(int saveLease) {
    return mounted && steganographyActiveStegoSaveLease == saveLease;
  }

  @override
  bool steganographyCanAdoptStegoSaveResult(int saveLease) {
    return steganographyOwnsStegoSaveLease(saveLease) &&
        steganographyOperationEpoch.isActive;
  }

  @override
  void steganographyFinishStegoSaveLease(int saveLease) {
    if (!steganographyOwnsStegoSaveLease(saveLease)) {
      return;
    }
    steganographyActiveStegoSaveLease = null;
    setState(() => steganographyBusy = false);
    steganographyPresentPendingSaveIndeterminateIfReady();
  }

  @override
  ToolboxSecurityWorkCancellationToken steganographyBeginStegoAdmission() {
    steganographyActiveStegoAdmissionCancellation?.cancel();
    final cancellation = ToolboxSecurityWorkCancellationToken();
    steganographyActiveStegoAdmissionCancellation = cancellation;
    return cancellation;
  }

  @override
  void steganographyFinishStegoAdmission(
    ToolboxSecurityWorkCancellationToken cancellation,
  ) {
    if (identical(
      steganographyActiveStegoAdmissionCancellation,
      cancellation,
    )) {
      steganographyActiveStegoAdmissionCancellation = null;
    }
  }

  @override
  void steganographyEnsureStegoAdmissionCurrent(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellation,
  ) {
    if (cancellation.isCancelled ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  @override
  Future<T> steganographyScheduleStegoStage<T>({
    required ToolboxSecurityWorkSpec spec,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required Future<T> Function() body,
    FutureOr<void> Function(T result)? disposeCancelledResult,
  }) {
    return steganographyAdmissionController.schedule<T>(
      spec: spec,
      cancellationToken: cancellation,
      disposeCancelledResult: disposeCancelledResult,
      body: () async {
        steganographyEnsureStegoAdmissionCurrent(operationEpoch, cancellation);
        final result = await body();
        if (!steganographyIsOperationCurrent(operationEpoch)) {
          // Let the controller observe cancellation after the result is
          // returned so it can run the stage-specific late-result disposer
          // while the permit is still held.
          cancellation.cancel();
        }
        return result;
      },
    );
  }

  @override
  int get steganographyStegoDecodedPixelReservation =>
      steganographyMediaKind == ToolboxSteganographyMediaKind.image
      ? (steganographySourceDecodedPixelBytes > 0
            ? steganographySourceDecodedPixelBytes
            : ToolboxSteganographyService.maxImagePixels * 4)
      : 0;

  @override
  void steganographyBorrowStegoBuffer(Uint8List? bytes) {
    if (bytes == null) {
      return;
    }
    steganographyBorrowedSensitiveBuffers.update(
      bytes,
      (count) => count + 1,
      ifAbsent: () => 1,
    );
  }

  @override
  void steganographyReleaseStegoBuffer(Uint8List? bytes) {
    if (bytes == null) {
      return;
    }
    final count = steganographyBorrowedSensitiveBuffers[bytes];
    if (count == null) {
      return;
    }
    if (count > 1) {
      steganographyBorrowedSensitiveBuffers[bytes] = count - 1;
      return;
    }
    steganographyBorrowedSensitiveBuffers.remove(bytes);
    if (steganographyDeferredSensitiveWipes.remove(bytes) == true) {
      wipeCryptoBytes(bytes);
    }
  }

  @override
  void steganographyWipeStegoBuffer(Uint8List? bytes) {
    if (bytes == null) {
      return;
    }
    if (steganographyBorrowedSensitiveBuffers.containsKey(bytes)) {
      steganographyDeferredSensitiveWipes[bytes] = true;
      return;
    }
    wipeCryptoBytes(bytes);
  }

  @override
  Future<T> steganographyWithBorrowedStegoBuffers<T>(
    Iterable<Uint8List?> buffers,
    Future<T> Function() operation,
  ) async {
    final borrowed = buffers.toList(growable: false);
    for (final bytes in borrowed) {
      steganographyBorrowStegoBuffer(bytes);
    }
    try {
      return await operation();
    } finally {
      for (final bytes in borrowed.reversed) {
        steganographyReleaseStegoBuffer(bytes);
      }
    }
  }

  /// Creates worker-owned byte copies only after admission. This keeps queued
  /// operations descriptor-only and also prevents web `compute` (which has no
  /// isolate copy boundary) from wiping the UI's canonical buffers.
  @override
  Future<T> steganographyWithOwnedStegoWorkerCopies<T>(
    List<Uint8List?> sources,
    Future<T> Function(List<Uint8List?> copies) operation,
  ) {
    return steganographyWithBorrowedStegoBuffers(sources, () async {
      final copies = <Uint8List?>[
        for (final source in sources)
          source == null ? null : Uint8List.fromList(source),
      ];
      try {
        return await operation(copies);
      } finally {
        for (final copy in copies) {
          wipeCryptoBytes(copy);
        }
      }
    });
  }

  /// Admits non-KDF Stego CPU work before creating any worker-owned byte copy
  /// or request object. On cancellation, [_withOwnedStegoWorkerCopies] wipes
  /// every mutable input copy before this body returns and the controller can
  /// release its CPU/transient-memory permit.
  @override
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
  }) async {
    final cancellation = steganographyBeginStegoAdmission();
    try {
      final spec = buildStegoWorkSpec(
        operationId: nextStegoAdmissionOperationId(action),
        stage: stage,
        inputBytes: inputBytes,
        outputBytes: 0,
        carrierBytes: carrierBytes,
        carrierSource: stage == StegoSecurityWorkStage.capacityCarrier
            ? sources.first!
            : null,
        decodedPixelBytes: decodedPixelBytes,
        keyFileBytes: 0,
        kdfMemoryBytes: 0,
        retainedWebKdfBytes: 0,
      );
      validateStegoPermanentFit(
        steganographyAdmissionController,
        <ToolboxSecurityWorkSpec>[spec],
      );
      return await steganographyScheduleStegoStage<T>(
        spec: spec,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
        disposeCancelledResult: disposeCancelledResult,
        body: () => steganographyWithOwnedStegoWorkerCopies(sources, worker),
      );
    } finally {
      steganographyFinishStegoAdmission(cancellation);
    }
  }

  @override
  Future<ToolboxSteganographyCarrierFingerprint>
  steganographyComputeAdmittedCarrierFingerprint(
    Uint8List source, {
    required int operationEpoch,
  }) {
    return steganographyRunAdmittedStegoCpuStage<
      ToolboxSteganographyCarrierFingerprint
    >(
      action: 'carrier-fingerprint',
      stage: StegoSecurityWorkStage.fingerprintCarrier,
      operationEpoch: operationEpoch,
      inputBytes: 0,
      carrierBytes: source.length,
      decodedPixelBytes: 0,
      sources: <Uint8List?>[source],
      worker: (copies) => compute(runStegoCarrierFingerprint, copies[0]!),
    );
  }

  @override
  Future<SteganographyImageCarrierNormalizationResult>
  steganographyNormalizePickedImageCarrier(
    Uint8List source, {
    required int operationEpoch,
    required bool preserveExistingPayload,
  }) {
    // Probe the container header before admission. This keeps the resource
    // reservation proportional to the actual carrier dimensions while still
    // rejecting malformed or oversized images before a worker allocates
    // decoded pixels.
    final decodedPixelBytes = ToolboxSteganographyService()
        .estimateImageDecodedPixelBytes(source);
    return steganographyRunAdmittedStegoCpuStage<
      SteganographyImageCarrierNormalizationResult
    >(
      action: 'image-normalize',
      stage: StegoSecurityWorkStage.transformCarrier,
      operationEpoch: operationEpoch,
      inputBytes: 0,
      carrierBytes: source.length,
      decodedPixelBytes: decodedPixelBytes,
      sources: <Uint8List?>[source],
      worker: (copies) => compute(
        runStegoNormalizeImageCarrierForPicker,
        SteganographyNormalizeImageCarrierRequest(
          carrierBytes: copies[0]!,
          preserveExistingPayload: preserveExistingPayload,
        ),
      ),
      disposeCancelledResult: (result) => wipeCryptoBytes(result.bytes),
    );
  }
}
