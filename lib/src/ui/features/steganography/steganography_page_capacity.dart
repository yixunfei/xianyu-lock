import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:path/path.dart' as path;

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

// Capacity checks and presentation helpers are split into extensions below
// so this mixin remains a narrow page-facing capability adapter.
mixin SteganographyPageCapacity<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  List<ToolboxCryptoCascadeCipher>? get steganographySelectedCascade =>
      steganographyEncryption == ToolboxCryptoAlgorithm.customCascade
      ? steganographyCascade
      : null;

  @override
  Uint8List? get steganographyActiveKeyFileBytes =>
      steganographyUseKeyFiles ? steganographyKeyFileBytes : null;

  @override
  String steganographyStegoTextOutputName() {
    final sourceName = steganographySourceName ?? 'media';
    final baseName = ToolboxImageToWebService.safeBaseName(
      path.basenameWithoutExtension(sourceName),
      fallback: 'stego_image',
    );
    return '${baseName}_stego.png';
  }

  @override
  String steganographyStegoFileOutputName() {
    final sourceName = steganographySourceName ?? 'media';
    final baseName = ToolboxImageToWebService.safeBaseName(
      path.basenameWithoutExtension(sourceName),
      fallback: 'stego_file_image',
    );
    return '${baseName}_file_stego.png';
  }

  @override
  bool get steganographyShouldShowPreviewPanel =>
      steganographySourcePreview != null || steganographyOutputPreview != null;

  @override
  Duration? get steganographyDecodeLockRemaining {
    final source = steganographySourceBytes;
    if (source == null && steganographySourceFilePath == null) {
      return null;
    }
    return steganographyDecodeLockRemainingForKey(
      steganographyCurrentSourceFailureKey(source),
    );
  }

  @override
  Duration? steganographyDecodeLockRemainingForKey(String key) {
    final remaining = steganographyDecodeFailureTracker.cachedRemainingForKey(
      key,
    );
    steganographyDecodeUnlockTimer?.cancel();
    if (remaining != null && mounted) {
      // Refresh at each displayed minute boundary, including a restored lock.
      // Read the actual deadline again on rebuild in case it was extended.
      final us = remaining.inMicroseconds;
      final next = (us - 1) % Duration.microsecondsPerMinute + 1;
      steganographyDecodeUnlockTimer = Timer(Duration(microseconds: next), () {
        if (mounted && steganographyOperationEpoch.isActive) setState(() {});
      });
    }
    return remaining;
  }

  @override
  bool get steganographyIsDecodeLocked =>
      steganographyDecodeLockRemaining != null;

  @override
  bool get steganographyIsRevealMode {
    return switch (steganographyWorkspace) {
      SteganographyWorkspace.steganography =>
        steganographyMode == SteganographyMode.reveal,
      SteganographyWorkspace.file =>
        steganographyFileMode == SteganographyFileMode.decrypt,
      SteganographyWorkspace.hash => false,
    };
  }

  @override
  bool get steganographyIsUnsupportedMediaWrite {
    return false;
  }

  // T2: an independent key file is recommended (not required) at extreme
  // strength. This drives a soft advisory in the UI and no longer blocks writes.
  @override
  bool get steganographyRecommendsHighSecurityKeyFile {
    return !steganographyIsRevealMode &&
        steganographyWorkspace != SteganographyWorkspace.hash &&
        steganographyStrength == ToolboxCryptoStrength.extreme &&
        steganographyActiveKeyFileBytes == null;
  }

  @override
  bool get steganographyIsWriteBlocked => steganographyIsUnsupportedMediaWrite;

  @override
  Future<ToolboxSteganographyCapacityCheck?>
  steganographyEnsureTextWriteCapacity({
    required Uint8List source,
    required int operationEpoch,
  }) async {
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'cipher_vault.ui.checking_carrier_capacity.ff0b23d0b83f',
      );
      steganographyError = null;
    });
    try {
      final textUtf8Bytes =
          ToolboxSteganographyService.validateTextPayloadResource(
            steganographySecretController.text,
          );
      final coverTextUtf8Bytes = steganographyDualLayerEnabled
          ? ToolboxSteganographyService.validateTextPayloadResource(
              steganographyCoverSecretController.text,
            )
          : 0;
      final check =
          await steganographyRunAdmittedStegoCpuStage<
            ToolboxSteganographyCapacityCheck
          >(
            action: 'text-capacity',
            stage: StegoSecurityWorkStage.capacityCarrier,
            operationEpoch: operationEpoch,
            inputBytes: 0,
            carrierBytes: source.length,
            decodedPixelBytes: steganographyStegoDecodedPixelReservation,
            sources: <Uint8List?>[source],
            worker: (copies) => compute(
              runStegoTextCapacityCheck,
              SteganographyTextCapacityRequest(
                mediaKind: steganographyMediaKind,
                carrierBytes: copies[0]!,
                textUtf8Bytes: textUtf8Bytes,
                dualLayerEnabled: steganographyDualLayerEnabled,
                coverTextUtf8Bytes: coverTextUtf8Bytes,
                encryption: steganographyEncryption,
                strength: steganographyStrength,
                cascade: steganographySelectedCascade,
                keyBits: steganographyKeyBits,
                macAlgorithm: steganographyMacAlgorithm,
                signatureMode: steganographySignatureMode,
                embeddingPreference: steganographyEmbeddingPreference,
              ),
            ),
          );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return null;
      }
      return _adoptCapacityCheck(
        check: check,
        sourceBytes: source.length,
        clearResults: steganographyClearResults,
      );
    } catch (error) {
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return null;
      }
      setState(() {
        steganographyClearResults();
        steganographyStatusMessage = null;
        steganographyWritePreview = null;
        steganographyWritePreviewOutputBytes = null;
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.preflight_check_failed.c49c74dffb',
          params: <String, Object?>{
            'p0': steganographyFriendlyError(context, error),
          },
        );
      });
      return null;
    } finally {
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
  }

  @override
  Future<ToolboxSteganographyCapacityCheck?>
  steganographyEnsureTextFilePathWriteCapacity({
    required String sourcePath,
    required int sourceBytes,
    required int operationEpoch,
  }) async {
    _beginCapacityCheck();
    try {
      final service = ToolboxSteganographyService();
      final hiddenTextBytes =
          ToolboxSteganographyService.validateTextPayloadResource(
            steganographySecretController.text,
          );
      final coverTextBytes = steganographyDualLayerEnabled
          ? ToolboxSteganographyService.validateTextPayloadResource(
              steganographyCoverSecretController.text,
            )
          : 0;
      final hiddenRequired = service.estimatePreparedBlockLength(
        payloadKind: ToolboxSteganographyPayloadKind.text,
        plainBytesLength: hiddenTextBytes,
        encryption: steganographyEncryption,
        strength: steganographyStrength,
        cascade: steganographySelectedCascade,
        keyBits: steganographyKeyBits,
        macAlgorithm: steganographyMacAlgorithm,
        signatureMode: steganographySignatureMode,
      );
      final coverRequired = steganographyDualLayerEnabled
          ? service.estimatePreparedBlockLength(
              payloadKind: ToolboxSteganographyPayloadKind.text,
              plainBytesLength: coverTextBytes,
              encryption: steganographyEncryption,
              strength: steganographyStrength,
              cascade: steganographySelectedCascade,
              keyBits: steganographyKeyBits,
              macAlgorithm: steganographyMacAlgorithm,
              signatureMode: steganographySignatureMode,
            )
          : hiddenRequired;
      final check = await service.checkIsoBmffFileCapacity(
        sourcePath: sourcePath,
        mediaKind: steganographyMediaKind,
        coverRequiredBytes: coverRequired,
        hiddenRequiredBytes: steganographyDualLayerEnabled
            ? hiddenRequired
            : null,
        embeddingPreference: steganographyEmbeddingPreference,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) return null;
      return _adoptCapacityCheck(
        check: check,
        sourceBytes: sourceBytes,
        clearResults: steganographyClearResults,
      );
    } catch (error) {
      return _handleCapacityFailure(
        error,
        operationEpoch: operationEpoch,
        clearResults: steganographyClearResults,
      );
    } finally {
      _finishCapacityCheck(operationEpoch);
    }
  }

  @override
  Future<ToolboxSteganographyCapacityCheck?>
  steganographyEnsureFileWriteCapacity({
    required Uint8List carrier,
    required Uint8List file,
    required int operationEpoch,
  }) async {
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'cipher_vault.ui.checking_carrier_capacity.ff0b23d0b83f',
      );
      steganographyError = null;
    });
    try {
      final coverFileBytes = steganographyCoverFileBytes;
      final check =
          await steganographyRunAdmittedStegoCpuStage<
            ToolboxSteganographyCapacityCheck
          >(
            action: 'file-capacity',
            stage: StegoSecurityWorkStage.capacityCarrier,
            operationEpoch: operationEpoch,
            inputBytes: 0,
            carrierBytes: carrier.length,
            decodedPixelBytes: steganographyStegoDecodedPixelReservation,
            sources: <Uint8List?>[carrier],
            worker: (copies) => compute(
              runStegoFileCapacityCheck,
              SteganographyFileCapacityRequest(
                mediaKind: steganographyMediaKind,
                carrierBytes: copies[0]!,
                fileBytesLength: file.length,
                dualLayerEnabled: steganographyDualLayerEnabled,
                coverFileBytesLength: coverFileBytes?.length,
                fileName: steganographyFileName,
                coverFileName: steganographyCoverFileName,
                encryption: steganographyEncryption,
                strength: steganographyStrength,
                mediaType: steganographyFileExtension,
                coverMediaType: steganographyCoverFileExtension,
                cascade: steganographySelectedCascade,
                keyBits: steganographyKeyBits,
                macAlgorithm: steganographyMacAlgorithm,
                signatureMode: steganographySignatureMode,
                embeddingPreference: steganographyEmbeddingPreference,
              ),
            ),
          );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return null;
      }
      return _adoptCapacityCheck(
        check: check,
        sourceBytes: carrier.length,
        clearResults: steganographyClearFileResults,
      );
    } catch (error) {
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return null;
      }
      setState(() {
        steganographyClearFileResults();
        steganographyStatusMessage = null;
        steganographyWritePreview = null;
        steganographyWritePreviewOutputBytes = null;
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.preflight_check_failed.c49c74dffb',
          params: <String, Object?>{
            'p0': steganographyFriendlyError(context, error),
          },
        );
      });
      return null;
    } finally {
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
  }

  @override
  Future<ToolboxSteganographyCapacityCheck?>
  steganographyEnsureFilePathWriteCapacity({
    required String sourcePath,
    required int sourceBytes,
    required Uint8List file,
    required int operationEpoch,
  }) async {
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'cipher_vault.ui.checking_carrier_capacity.ff0b23d0b83f',
      );
      steganographyError = null;
    });
    try {
      final service = ToolboxSteganographyService();
      final hiddenRequired = service.estimatePreparedBlockLength(
        payloadKind: ToolboxSteganographyPayloadKind.file,
        plainBytesLength: file.length,
        encryption: steganographyEncryption,
        strength: steganographyStrength,
        fileName: steganographyFileName,
        mediaType: steganographyFileExtension,
        cascade: steganographySelectedCascade,
        keyBits: steganographyKeyBits,
        macAlgorithm: steganographyMacAlgorithm,
        signatureMode: steganographySignatureMode,
      );
      final coverRequired = steganographyDualLayerEnabled
          ? service.estimatePreparedBlockLength(
              payloadKind: ToolboxSteganographyPayloadKind.file,
              plainBytesLength: steganographyCoverFileBytes?.length ?? 0,
              encryption: steganographyEncryption,
              strength: steganographyStrength,
              fileName: steganographyCoverFileName,
              mediaType: steganographyCoverFileExtension,
              cascade: steganographySelectedCascade,
              keyBits: steganographyKeyBits,
              macAlgorithm: steganographyMacAlgorithm,
              signatureMode: steganographySignatureMode,
            )
          : hiddenRequired;
      final check = await service.checkIsoBmffFileCapacity(
        sourcePath: sourcePath,
        mediaKind: steganographyMediaKind,
        coverRequiredBytes: coverRequired,
        hiddenRequiredBytes: steganographyDualLayerEnabled
            ? hiddenRequired
            : null,
        embeddingPreference: steganographyEmbeddingPreference,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) return null;
      return _adoptCapacityCheck(
        check: check,
        sourceBytes: sourceBytes,
        clearResults: steganographyClearFileResults,
      );
    } catch (error) {
      if (!steganographyIsOperationCurrent(operationEpoch)) return null;
      setState(() {
        steganographyClearFileResults();
        steganographyStatusMessage = null;
        steganographyWritePreview = null;
        steganographyWritePreviewOutputBytes = null;
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.preflight_check_failed.c49c74dffb',
          params: <String, Object?>{
            'p0': steganographyFriendlyError(context, error),
          },
        );
      });
      return null;
    } finally {
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
  }

  void _beginCapacityCheck() {
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'cipher_vault.ui.checking_carrier_capacity.ff0b23d0b83f',
      );
      steganographyError = null;
    });
  }

  ToolboxSteganographyCapacityCheck? _handleCapacityFailure(
    Object error, {
    required int operationEpoch,
    required VoidCallback clearResults,
  }) {
    if (!steganographyIsOperationCurrent(operationEpoch)) return null;
    setState(() {
      clearResults();
      steganographyStatusMessage = null;
      steganographyWritePreview = null;
      steganographyWritePreviewOutputBytes = null;
      steganographyError = cryptoToolText(
        context,
        'cipher_vault.ui.preflight_check_failed.c49c74dffb',
        params: <String, Object?>{
          'p0': steganographyFriendlyError(context, error),
        },
      );
    });
    return null;
  }

  void _finishCapacityCheck(int operationEpoch) {
    if (steganographyIsOperationCurrent(operationEpoch)) {
      setState(() => steganographyBusy = false);
    }
  }

  ToolboxSteganographyCapacityCheck? _adoptCapacityCheck({
    required ToolboxSteganographyCapacityCheck check,
    required int sourceBytes,
    required VoidCallback clearResults,
  }) {
    if (!check.fits) {
      setState(() {
        clearResults();
        steganographyStatusMessage = null;
        steganographyWritePreview = null;
        steganographyWritePreviewOutputBytes = null;
        steganographyError = steganographyCapacityCheckText(context, check);
      });
      return null;
    }
    setState(() {
      clearResults();
      steganographyWritePreview = check;
      steganographyWritePreviewOutputBytes = steganographyEstimatedOutputBytes(
        sourceBytes: sourceBytes,
        check: check,
      );
      steganographyStatusMessage = null;
    });
    return check;
  }
}

mixin SteganographyPageCapacityFormatting<
  TConfig extends SteganographyPageConfig
>
    on SteganographyPageStateBase<TConfig> {
  @override
  String steganographyCapacityCheckText(
    BuildContext context,
    ToolboxSteganographyCapacityCheck check,
  ) {
    final side = math.max(1, math.sqrt(check.minimumPixels).ceil());
    final capacityText = check.dualLayer
        ? steganographyDualLayerBytesText(
            context,
            coverBytes: check.coverCapacityBytes!,
            hiddenBytes: check.hiddenCapacityBytes!,
          )
        : steganographyFormatBytes(check.capacityBytes);
    final requiredText = check.dualLayer
        ? steganographyDualLayerBytesText(
            context,
            coverBytes: check.coverRequiredBytes!,
            hiddenBytes: check.hiddenRequiredBytes!,
          )
        : steganographyFormatBytes(check.requiredBytes);
    if (check.carrierLabel?.startsWith('ISO BMFF') ?? false) {
      return cryptoToolText(
        context,
        'cipher_vault.ui.the_payload_exceeds_this_mp4_mov.b750508333',
        params: <String, Object?>{
          'p0': capacityText,
          'p1': requiredText,
          'p2': steganographyFormatBytes(
            ToolboxSteganographyService.maxTailCarrierBytes,
          ),
        },
      );
    }
    if (check.mediaKind == ToolboxSteganographyMediaKind.audio) {
      return cryptoToolText(
        context,
        'cipher_vault.ui.the_payload_exceeds_this_wav_pcm.357a1e2e89',
        params: <String, Object?>{
          'p0': capacityText,
          'p1': requiredText,
          'p2': steganographyFormatBytes(check.minimumCarrierBytes ?? 0),
          'p3': steganographyFormatBytes(
            ToolboxSteganographyService.maxTailCarrierBytes,
          ),
        },
      );
    }
    if (check.mediaKind == ToolboxSteganographyMediaKind.video) {
      return cryptoToolText(
        context,
        'cipher_vault.ui.the_payload_exceeds_this_mp4_mov.b750508333',
        params: <String, Object?>{
          'p0': capacityText,
          'p1': requiredText,
          'p2': steganographyFormatBytes(
            ToolboxSteganographyService.maxTailCarrierBytes,
          ),
        },
      );
    }
    return cryptoToolText(
      context,
      'cipher_vault.ui.the_payload_exceeds_this_image_capacity.6da5ecf7a2',
      params: <String, Object?>{
        'width': check.width,
        'height': check.height,
        'p2': capacityText,
        'p3': requiredText,
        'side': side,
        'maxImagePixels': ToolboxSteganographyService.maxImagePixels,
        'p6': steganographyFormatBytes(
          ToolboxSteganographyService.maxImageCarrierBytes,
        ),
      },
    );
  }

  @override
  String steganographyDualLayerBytesText(
    BuildContext context, {
    required int coverBytes,
    required int hiddenBytes,
  }) {
    final coverLabel = cryptoToolText(
      context,
      'cipher_vault.ui.cover_layer_text.54090799a895',
    );
    final hiddenLabel = cryptoToolText(
      context,
      'cipher_vault.ui.hidden_layer_text.67996b8e305d',
    );
    return '$coverLabel ${steganographyFormatBytes(coverBytes)} · '
        '$hiddenLabel ${steganographyFormatBytes(hiddenBytes)}';
  }

  @override
  int steganographyEstimatedOutputBytes({
    required int sourceBytes,
    required ToolboxSteganographyCapacityCheck check,
  }) {
    return steganographyEstimatedOutputBytesForCheck(
      sourceBytes: sourceBytes,
      check: check,
      estimateImageOutputBytes: () =>
          steganographyEstimatedPngOutputBytes(check),
    );
  }

  @override
  int steganographyEstimatedPngOutputBytes(
    ToolboxSteganographyCapacityCheck check,
  ) {
    final width = check.width;
    final height = check.height;
    if (width <= 0 ||
        height <= 0 ||
        width > ToolboxSteganographyService.maxImagePixels ~/ height) {
      return ToolboxSteganographyService.maxTailCarrierBytes;
    }
    final scanlineBytes = (width * height * 4) + height;
    final conservativeDeflateOverhead = (scanlineBytes ~/ 100) + (1024 * 1024);
    return math.min(
      ToolboxSteganographyService.maxTailCarrierBytes,
      scanlineBytes + conservativeDeflateOverhead,
    );
  }
}

@visibleForTesting
int steganographyEstimatedOutputBytesForCheck({
  required int sourceBytes,
  required ToolboxSteganographyCapacityCheck check,
  required int Function() estimateImageOutputBytes,
}) {
  final wavOutputBytes = check.wavOutputFacts?.estimatedOutputBytes;
  if (wavOutputBytes != null) {
    return wavOutputBytes;
  }
  return switch (check.mediaKind) {
    ToolboxSteganographyMediaKind.image => estimateImageOutputBytes(),
    ToolboxSteganographyMediaKind.audio => sourceBytes,
    ToolboxSteganographyMediaKind.video => sourceBytes,
  };
}
