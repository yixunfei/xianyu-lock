import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';

import '../../../features/steganography/infrastructure/steganography_bounded_file_reader.dart';
import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';
import 'steganography_media_picker_policy.dart';

mixin SteganographyPageMediaPicker<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<({CryptoPickedFile file, int operationEpoch})?>
  steganographyPickStegoFilePurposeBound({
    required String purpose,
    required int maxBytes,
    List<String>? allowedExtensions,
    FileType? pickerType,
  }) async {
    final picked = await pickCryptoFilePurposeBound(
      interactionCoordinator: steganographyOpenPickerCoordinator,
      purpose: purpose,
      maxBytes: maxBytes,
      allowedExtensions: allowedExtensions,
      pickerType: pickerType,
      pickerForTesting: widget.openPickerForTesting,
      pickerTimeout: widget.openPickerTimeoutForTesting,
      adoptionTimeout: widget.openPickerAdoptionTimeoutForTesting,
    );
    if (picked == null) {
      return null;
    }
    if (!await steganographyOperationEpoch.waitUntilActive() || !mounted) {
      wipeCryptoBytes(picked.bytes);
      return null;
    }
    final operationEpoch = steganographyOperationEpoch.begin();
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      wipeCryptoBytes(picked.bytes);
      return null;
    }
    return (file: picked, operationEpoch: operationEpoch);
  }

  @override
  Future<({CryptoPickedPathFile file, int operationEpoch})?>
  steganographyPickStegoFilePathPurposeBound({
    required String purpose,
    required int maxBytes,
    Map<String, int>? extensionMaxBytes,
    List<String>? allowedExtensions,
    FileType? pickerType,
  }) async {
    final picked = await pickCryptoFilePathPurposeBound(
      interactionCoordinator: steganographyOpenPickerCoordinator,
      purpose: purpose,
      maxBytes: maxBytes,
      extensionMaxBytes: extensionMaxBytes,
      allowedExtensions: allowedExtensions,
      pickerType: pickerType,
      pickerForTesting: widget.openPickerForTesting,
      pickerTimeout: widget.openPickerTimeoutForTesting,
      adoptionTimeout: widget.openPickerAdoptionTimeoutForTesting,
    );
    if (picked == null) return null;
    if (!await steganographyOperationEpoch.waitUntilActive() || !mounted) {
      await picked.dispose();
      return null;
    }
    final operationEpoch = steganographyOperationEpoch.begin();
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      await picked.dispose();
      return null;
    }
    return (file: picked, operationEpoch: operationEpoch);
  }

  @override
  Future<ui.Image> steganographyValidateAndDecodePickedImagePreview(
    Uint8List bytes, {
    required int operationEpoch,
  }) async {
    final cancellation = steganographyBeginStegoAdmission();
    try {
      // The image header gives us the exact bounded RGBA reservation for this
      // carrier. Avoid charging every preview against the global 24 MP cap.
      final decodedPixelBytes = ToolboxSteganographyService()
          .estimateImageDecodedPixelBytes(bytes);
      final spec = buildStegoWorkSpec(
        operationId: nextStegoAdmissionOperationId('image-preview'),
        stage: StegoSecurityWorkStage.inspectCarrier,
        inputBytes: 0,
        outputBytes: 0,
        carrierBytes: bytes.length,
        decodedPixelBytes: decodedPixelBytes,
        keyFileBytes: 0,
        kdfMemoryBytes: 0,
        retainedWebKdfBytes: 0,
      );
      validateStegoPermanentFit(
        steganographyAdmissionController,
        <ToolboxSecurityWorkSpec>[spec],
      );
      return await steganographyScheduleStegoStage<ui.Image>(
        spec: spec,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
        disposeCancelledResult: (image) => image.dispose(),
        body: () => steganographyWithOwnedStegoWorkerCopies(
          <Uint8List?>[bytes],
          (copies) async {
            await compute(runStegoValidateImageCarrierForPreview, copies[0]!);
            steganographyEnsureStegoAdmissionCurrent(
              operationEpoch,
              cancellation,
            );
            return steganographyDecodePreview(bytes);
          },
        ),
      );
    } finally {
      steganographyFinishStegoAdmission(cancellation);
    }
  }

  @override
  Future<void> steganographyPickMedia() async {
    if (steganographyMediaKind != ToolboxSteganographyMediaKind.image) {
      await _pickFileBackedMedia();
      return;
    }
    final imagePickerPolicy = resolveSteganographyImagePickerPolicy(
      isAndroid: !kIsWeb && Platform.isAndroid,
      isWeb: kIsWeb,
    );
    try {
      final mediaKind = steganographyMediaKind;
      final picked = await steganographyPickStegoFilePurposeBound(
        purpose: 'steganography-media-${mediaKind.name}',
        maxBytes: steganographyMaxMediaPickBytes(mediaKind),
        allowedExtensions: imagePickerPolicy.allowedExtensions,
        pickerType: imagePickerPolicy.type,
      );
      if (picked == null) {
        return;
      }
      final memoryHint = await _estimateImageMemoryHint(picked.file.bytes);
      await steganographyAdoptPickedImageCarrier(
        file: picked.file,
        operationEpoch: picked.operationEpoch,
      );
      if (memoryHint != null &&
          mounted &&
          steganographyIsOperationCurrent(picked.operationEpoch)) {
        setState(() => steganographyStatusMessage = memoryHint);
      }
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      steganographyReportMediaPickError(error, beginNewEpoch: true);
    }
  }

  Future<String?> _estimateImageMemoryHint(Uint8List bytes) async {
    try {
      final service = ToolboxSteganographyService();
      final decodedPixelBytes = service.estimateImageDecodedPixelBytes(bytes);
      final spec = buildStegoWorkSpec(
        operationId: nextStegoAdmissionOperationId('image-memory-hint'),
        stage: StegoSecurityWorkStage.inspectCarrier,
        inputBytes: 0,
        outputBytes: 0,
        carrierBytes: bytes.length,
        decodedPixelBytes: decodedPixelBytes,
        keyFileBytes: 0,
        kdfMemoryBytes: 0,
        retainedWebKdfBytes: 0,
      );
      final hint = await ToolboxDeviceMemory.assess(
        estimatedPeakBytes: spec.estimatedAdditionalPeakBytes,
      );
      if (!mounted || !hint.isKnown || !hint.isWarning) return null;
      return cryptoToolText(
        context,
        'toolbox.crypto.stego.memory_hint',
        params: <String, Object?>{
          'required': ToolboxDeviceMemory.formatBytes(hint.requiredBytes),
          'available': ToolboxDeviceMemory.formatBytes(
            hint.snapshot.availableBytes!,
          ),
          'safe': ToolboxDeviceMemory.formatBytes(hint.safeBytes!),
        },
      );
    } on Object {
      // A hint failure must never reject an otherwise valid carrier.
      return null;
    }
  }

  @override
  Future<void> steganographyAdoptPickedImageCarrier({
    required CryptoPickedFile file,
    required int operationEpoch,
  }) async {
    Uint8List? pendingAdoptedBytes;
    ui.Image? pendingPreview;
    try {
      final sourceBytes = file.bytes;
      final normalization = await steganographyNormalizePickedImageCarrier(
        sourceBytes,
        operationEpoch: operationEpoch,
        preserveExistingPayload: steganographyIsRevealMode,
      );
      final bytes = normalization.bytes;
      pendingAdoptedBytes = bytes;
      wipeCryptoBytes(sourceBytes);
      if (bytes.isEmpty) {
        return;
      }
      final fingerprint = await steganographyComputeAdmittedCarrierFingerprint(
        bytes,
        operationEpoch: operationEpoch,
      );
      final preview = await steganographyValidateAndDecodePickedImagePreview(
        bytes,
        operationEpoch: operationEpoch,
      );
      pendingPreview = preview;
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      final oldSource = steganographySourcePreview;
      final oldSourceBytes = steganographySourceBytes;
      final oldOwnedPath = steganographySourceFileOwned
          ? steganographySourceFilePath
          : null;
      setState(() {
        steganographySourceName = file.name;
        steganographySourcePath = normalization.changed
            ? null
            : steganographyLocalSourcePathForDeletion(file);
        steganographySourceFilePath = null;
        steganographySourceFileLength = null;
        steganographySourceFileOwned = false;
        steganographySourceExtension =
            normalization.outputExtension ?? file.extension;
        steganographySourceBytes = bytes;
        steganographySourceFingerprint = fingerprint;
        steganographySourceFailureKey = steganographyFailureKeyForFingerprint(
          fingerprint,
        );
        steganographySourceDecodedPixelBytes =
            preview.width * preview.height * 4;
        steganographySourcePreview = preview;
        if (steganographyWorkspace == SteganographyWorkspace.file) {
          steganographyClearFileResults();
        } else {
          steganographyClearResults();
        }
      });
      pendingAdoptedBytes = null;
      pendingPreview = null;
      oldSource?.dispose();
      if (!identical(oldSourceBytes, bytes)) {
        steganographyWipeStegoBuffer(oldSourceBytes);
      }
      if (oldOwnedPath != null) await _deleteOwnedPath(oldOwnedPath);
      await _reportLocalCarrierMatch(
        fingerprint: fingerprint,
        bytes: bytes,
        operationEpoch: operationEpoch,
      );
    } finally {
      wipeCryptoBytes(file.bytes);
      wipeCryptoBytes(pendingAdoptedBytes);
      pendingPreview?.dispose();
    }
  }

  Future<void> _pickFileBackedMedia() async {
    CryptoPickedPathFile? pending;
    try {
      final picked = await steganographyPickStegoFilePathPurposeBound(
        purpose: 'steganography-media-${steganographyMediaKind.name}-path',
        maxBytes: ToolboxSteganographyService.maxMediaFileCarrierBytes,
        extensionMaxBytes:
            steganographyMediaKind == ToolboxSteganographyMediaKind.audio
            ? <String, int>{
                'wav': ToolboxSteganographyService.maxTailCarrierBytes,
                'wave': ToolboxSteganographyService.maxTailCarrierBytes,
              }
            : null,
        allowedExtensions: steganographyMediaAllowedExtensions(
          steganographyMediaKind,
        ),
      );
      if (picked == null) return;
      pending = picked.file;
      final operationEpoch = picked.operationEpoch;
      if (steganographyMediaKind == ToolboxSteganographyMediaKind.audio &&
          (await looksLikeSteganographyWavFile(pending.path) ||
              isSteganographyWavExtension(pending.extension))) {
        if (pending.length > ToolboxSteganographyService.maxTailCarrierBytes) {
          throw const ToolboxSteganographyException(
            'WAV carrier exceeds the resource limit.',
            code: ToolboxSteganographyErrorCode.resourceLimit,
          );
        }
        await _adoptFileBackedWav(pending, operationEpoch);
        return;
      }
      final fingerprint = await ToolboxSteganographyService()
          .fingerprintIsoBmffFile(
            sourcePath: pending.path,
            mediaKind: steganographyMediaKind,
          );
      if (!mounted || !steganographyIsOperationCurrent(operationEpoch)) return;
      final oldOwnedPath = steganographySourceFileOwned
          ? steganographySourceFilePath
          : null;
      final oldSourceBytes = steganographySourceBytes;
      final oldPreview = steganographySourcePreview;
      setState(() {
        steganographySourceName = pending!.name;
        steganographySourcePath = pending.path;
        steganographySourceFilePath = pending.path;
        steganographySourceFileLength = pending.length;
        steganographySourceFileOwned = pending.ownedByApp;
        steganographySourceExtension = pending.extension;
        steganographySourceBytes = null;
        steganographySourceFingerprint = fingerprint;
        steganographySourceFailureKey = steganographyFailureKeyForFingerprint(
          fingerprint,
        );
        steganographySourceDecodedPixelBytes = 0;
        steganographySourcePreview = null;
        if (steganographyWorkspace == SteganographyWorkspace.file) {
          steganographyClearFileResults();
        } else {
          steganographyClearResults();
        }
      });
      pending = null;
      oldPreview?.dispose();
      steganographyWipeStegoBuffer(oldSourceBytes);
      if (oldOwnedPath != null && oldOwnedPath != steganographySourceFilePath) {
        await _deleteOwnedPath(oldOwnedPath);
      }
      if (steganographyLocalStegoVaultEnabled &&
          steganographyIsOperationCurrent(operationEpoch)) {
        final localMatch = await steganographyLookupLocalStegoCarrier(
          fingerprint,
          operationEpoch: operationEpoch,
        );
        if (localMatch &&
            mounted &&
            steganographyIsOperationCurrent(operationEpoch)) {
          setState(() {
            steganographyStatusMessage = cryptoToolText(
              context,
              'toolbox.crypto.stego.local_vault_match',
            );
          });
        }
      }
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      steganographyReportMediaPickError(error, beginNewEpoch: false);
    } finally {
      await pending?.dispose();
    }
  }

  Future<void> _adoptFileBackedWav(
    CryptoPickedPathFile file,
    int operationEpoch,
  ) async {
    final bytes = await _readAdmittedFileBackedWav(file, operationEpoch);
    if (bytes.isEmpty ||
        bytes.length > ToolboxSteganographyService.maxTailCarrierBytes) {
      wipeCryptoBytes(bytes);
      throw const ToolboxSteganographyException(
        'WAV carrier exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    final fingerprint = await steganographyComputeAdmittedCarrierFingerprint(
      bytes,
      operationEpoch: operationEpoch,
    );
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      wipeCryptoBytes(bytes);
      return;
    }
    final oldOwnedPath = steganographySourceFileOwned
        ? steganographySourceFilePath
        : null;
    final oldBytes = steganographySourceBytes;
    final oldPreview = steganographySourcePreview;
    setState(() {
      steganographySourceName = file.name;
      steganographySourcePath = file.ownedByApp ? null : file.path;
      steganographySourceFilePath = null;
      steganographySourceFileLength = null;
      steganographySourceFileOwned = false;
      steganographySourceExtension = file.extension;
      steganographySourceBytes = bytes;
      steganographySourceFingerprint = fingerprint;
      steganographySourceFailureKey = steganographyFailureKeyForFingerprint(
        fingerprint,
      );
      steganographySourceDecodedPixelBytes = 0;
      steganographySourcePreview = null;
      if (steganographyWorkspace == SteganographyWorkspace.file) {
        steganographyClearFileResults();
      } else {
        steganographyClearResults();
      }
    });
    oldPreview?.dispose();
    if (!identical(oldBytes, bytes)) steganographyWipeStegoBuffer(oldBytes);
    if (oldOwnedPath != null) await _deleteOwnedPath(oldOwnedPath);
    await _reportLocalCarrierMatch(
      fingerprint: fingerprint,
      bytes: bytes,
      operationEpoch: operationEpoch,
    );
  }

  Future<Uint8List> _readAdmittedFileBackedWav(
    CryptoPickedPathFile file,
    int operationEpoch,
  ) async {
    final cancellation = steganographyBeginStegoAdmission();
    try {
      return await readAdmittedSteganographyFileExactBounded(
        controller: steganographyAdmissionController,
        operationId: nextStegoAdmissionOperationId('wav-read'),
        path: file.path,
        expectedBytes: file.length,
        maximumBytes: ToolboxSteganographyService.maxTailCarrierBytes,
        stageRunner: (spec, body) => steganographyScheduleStegoStage<Uint8List>(
          spec: spec,
          operationEpoch: operationEpoch,
          cancellation: cancellation,
          disposeCancelledResult: wipeCryptoBytes,
          body: body,
        ),
        checkCancellation: () => steganographyEnsureStegoAdmissionCurrent(
          operationEpoch,
          cancellation,
        ),
      );
    } finally {
      steganographyFinishStegoAdmission(cancellation);
    }
  }

  Future<void> _deleteOwnedPath(String value) async {
    try {
      await File(value).delete();
    } on Object {
      // Best effort cleanup for app-owned provider materialization.
    }
  }

  Future<void> _reportLocalCarrierMatch({
    required ToolboxSteganographyCarrierFingerprint fingerprint,
    required Uint8List bytes,
    required int operationEpoch,
  }) async {
    if (!steganographyLocalStegoVaultEnabled) {
      return;
    }
    final localMatch = await steganographyLookupLocalStegoCarrier(
      fingerprint,
      operationEpoch: operationEpoch,
    );
    if (!steganographyIsOperationCurrent(operationEpoch) ||
        !identical(steganographySourceBytes, bytes) ||
        !localMatch) {
      return;
    }
    setState(() {
      steganographyStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.stego.local_vault_match',
      );
    });
  }
}
