import 'dart:async';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageSessionMutation<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<ui.Image> steganographyDecodePreview(Uint8List bytes) async {
    final codec = await ui.instantiateImageCodec(bytes);
    try {
      final frame = await codec.getNextFrame();
      return frame.image;
    } finally {
      codec.dispose();
    }
  }

  @override
  void steganographyClearResults() {
    final oldOutput = steganographyOutputPreview;
    _releaseOwnedFilePath(steganographyFileOutputPath);
    steganographyWipeStegoBuffer(steganographyOutputBytes);
    steganographyWipeStegoBuffer(steganographyEmbedResult?.bytes);
    steganographyOutputBytes = null;
    steganographyOutputPreview = null;
    steganographyEmbedResult = null;
    steganographyFileOutputPath = null;
    steganographyFilePathEmbedResult = null;
    steganographyRevealResult = null;
    steganographyWritePreview = null;
    steganographyWritePreviewOutputBytes = null;
    steganographyPublicShareResult = null;
    steganographyStegoUploading = false;
    steganographySavedPath = null;
    steganographyStatusMessage = null;
    steganographyError = null;
    oldOutput?.dispose();
  }

  @override
  void steganographyClearFileResults() {
    _releaseOwnedFilePath(steganographyFileOutputPath);
    steganographyWipeStegoBuffer(steganographyFileOutputBytes);
    steganographyWipeStegoBuffer(steganographyFileEmbedResult?.bytes);
    steganographyWipeStegoBuffer(steganographyFileRevealResult?.bytes);
    steganographyFileOutputBytes = null;
    steganographyFileEmbedResult = null;
    steganographyFileOutputPath = null;
    steganographyFilePathEmbedResult = null;
    steganographyFileRevealResult = null;
    steganographyWritePreview = null;
    steganographyWritePreviewOutputBytes = null;
    steganographyPublicShareResult = null;
    steganographyStegoUploading = false;
    steganographySavedPath = null;
    steganographyStatusMessage = null;
    steganographyError = null;
  }

  @override
  void steganographyClearPrimaryFileInputValues() {
    _releaseOwnedFilePath(
      steganographyFileOwned ? steganographyFilePath : null,
    );
    steganographyWipeStegoBuffer(steganographyFileBytes);
    steganographyFileName = null;
    steganographyFileExtension = null;
    steganographyFileBytes = null;
    steganographyFilePath = null;
    steganographyFileLength = null;
    steganographyFileOwned = false;
  }

  @override
  void steganographyClearCoverLayerInputValues() {
    steganographyWipeStegoBuffer(steganographyCoverFileBytes);
    steganographyCoverFileName = null;
    steganographyCoverFileExtension = null;
    steganographyCoverFileBytes = null;
    steganographyCoverSecretController.clear();
  }

  @override
  void steganographyClearFileInputs() {
    steganographyClearPrimaryFileInputValues();
    steganographyClearCoverLayerInputValues();
    steganographyHashResult = null;
    steganographyClearFileResults();
  }

  @override
  void steganographySetDualLayerEnabled(bool value) {
    if (steganographyDualLayerEnabled == value) {
      return;
    }
    steganographyResetStegoPickerInteractions();
    steganographyCoverCredentialInput.clear();
    setState(() {
      steganographyDualLayerEnabled = value;
      steganographyClearCoverLayerInputValues();
      steganographyClearResults();
      steganographyClearFileResults();
    });
  }

  @override
  void steganographyClearKeyFiles() {
    steganographyResetStegoPickerInteractions();
    setState(() {
      steganographyWipeStegoBuffer(steganographyKeyFileBytes);
      steganographyUseKeyFiles = false;
      steganographyKeyFileName = null;
      steganographyKeyFileBytes = null;
      steganographyKeyFileEntryNames = const <String>[];
      steganographyClearResults();
      steganographyClearFileResults();
    });
  }

  @override
  Future<SteganographyPreparedKeyFileBundle> steganographyPrepareKeyFileEntries(
    List<SteganographyKeyFileEntry> entries, {
    required int operationEpoch,
  }) async {
    if (!steganographyIsOperationCurrent(operationEpoch)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    final cancellation = steganographyBeginStegoAdmission();
    try {
      final spec = buildStegoKeyFileCombineWorkSpec(
        operationId: nextStegoAdmissionOperationId('keyfile-combine'),
        entryLengths: <int>[for (final entry in entries) entry.bytes.length],
      );
      validateStegoPermanentFit(
        steganographyAdmissionController,
        <ToolboxSecurityWorkSpec>[spec],
      );
      return await steganographyScheduleStegoStage<
        SteganographyPreparedKeyFileBundle
      >(
        spec: spec,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
        body: () => compute(
          runStegoKeyFileCombine,
          List<SteganographyKeyFileEntry>.of(entries),
        ),
        disposeCancelledResult: (cancelled) {
          wipeCryptoBytes(cancelled.bytes);
        },
      );
    } finally {
      steganographyFinishStegoAdmission(cancellation);
    }
  }

  @override
  void steganographyAdoptPreparedKeyFileEntries(
    List<SteganographyKeyFileEntry> entries,
    SteganographyPreparedKeyFileBundle prepared,
  ) {
    final sorted = entries.toList(growable: false)
      ..sort(steganographyCompareKeyFileEntries);
    var adopted = false;
    try {
      steganographyWipeStegoBuffer(steganographyKeyFileBytes);
      steganographyKeyFileEntryNames = <String>[
        for (final entry in sorted) entry.name,
      ];
      steganographyKeyFileBytes = prepared.bytes;
      steganographyKeyFileName = prepared.fileName;
      adopted = true;
    } finally {
      for (final entry in entries) {
        wipeStegoKeyFileEntry(entry);
      }
      if (!adopted) {
        steganographyWipeStegoBuffer(prepared.bytes);
      }
    }
  }

  @override
  int steganographyCompareKeyFileEntries(
    SteganographyKeyFileEntry left,
    SteganographyKeyFileEntry right,
  ) {
    return compareStegoKeyFileEntries(left, right);
  }

  @override
  void steganographyResetFileCrypto() {
    steganographyResetStegoPickerInteractions();
    setState(() {
      steganographyClearPrimaryFileInputValues();
      steganographyClearFileResults();
    });
  }

  @override
  void steganographyResetCoverFileCrypto() {
    steganographyResetStegoPickerInteractions();
    setState(() {
      steganographyClearCoverLayerInputValues();
      steganographyClearFileResults();
    });
  }

  @override
  void steganographyResetFileCarrier() {
    steganographyResetStegoPickerInteractions();
    final oldSource = steganographySourcePreview;
    final oldOwnedPath = steganographySourceFileOwned
        ? steganographySourceFilePath
        : null;
    setState(() {
      steganographyWipeStegoBuffer(steganographySourceBytes);
      steganographySourceName = null;
      steganographySourcePath = null;
      steganographySourceFilePath = null;
      steganographySourceFileLength = null;
      steganographySourceFileOwned = false;
      steganographySourceExtension = null;
      steganographySourceBytes = null;
      steganographySourceFingerprint = null;
      steganographySourceFailureKey = null;
      steganographySourceDecodedPixelBytes = 0;
      steganographySourcePreview = null;
      steganographyClearFileResults();
    });
    oldSource?.dispose();
    _releaseOwnedFilePath(oldOwnedPath);
  }

  @override
  void steganographyResetHash() {
    steganographyResetStegoPickerInteractions();
    setState(() {
      steganographyClearFileInputs();
    });
  }

  @override
  void steganographyClearSourceAndResult() {
    final oldSource = steganographySourcePreview;
    final oldOwnedPath = steganographySourceFileOwned
        ? steganographySourceFilePath
        : null;
    steganographyWipeStegoBuffer(steganographySourceBytes);
    steganographySourceName = null;
    steganographySourcePath = null;
    steganographySourceFilePath = null;
    steganographySourceFileLength = null;
    steganographySourceFileOwned = false;
    steganographySourceExtension = null;
    steganographySourceBytes = null;
    steganographySourceFingerprint = null;
    steganographySourceFailureKey = null;
    steganographySourceDecodedPixelBytes = 0;
    steganographySourcePreview = null;
    steganographyClearResults();
    steganographyClearFileResults();
    oldSource?.dispose();
    _releaseOwnedFilePath(oldOwnedPath);
  }

  @override
  ui.Image? steganographyDetachCarrierState() {
    final oldSource = steganographySourcePreview;
    final oldOwnedPath = steganographySourceFileOwned
        ? steganographySourceFilePath
        : null;
    steganographyWipeStegoBuffer(steganographySourceBytes);
    steganographySourceName = null;
    steganographySourcePath = null;
    steganographySourceFilePath = null;
    steganographySourceFileLength = null;
    steganographySourceFileOwned = false;
    steganographySourceExtension = null;
    steganographySourceBytes = null;
    steganographySourceFingerprint = null;
    steganographySourceFailureKey = null;
    steganographySourceDecodedPixelBytes = 0;
    steganographySourcePreview = null;
    _releaseOwnedFilePath(oldOwnedPath);
    return oldSource;
  }

  void _releaseOwnedFilePath(String? value) {
    if (value == null || value.trim().isEmpty) return;
    unawaited(
      File(value).delete().then<void>(
        (_) {},
        onError: (Object _) {
          // Temporary provider files are best-effort cleanup targets.
        },
      ),
    );
  }

  @override
  void steganographyResetAll() {
    steganographyResetStegoPickerInteractions();
    setState(() {
      steganographyRevealHiddenLayer = false;
      steganographyClearSourceAndResult();
      steganographyClearFileInputs();
      steganographyClearSecretInputs();
    });
  }

  @override
  void steganographyResetStegoPickerInteractions() {
    steganographyInvalidateStegoSaveLease();
    steganographySavePickerCoordinator.reset();
    steganographyOpenPickerCoordinator.reset();
    steganographyOperationEpoch.invalidate();
  }

  @override
  void steganographyClearSecretInputs() {
    steganographyHiddenCredentialInput.clear();
    steganographyCoverCredentialInput.clear();
    steganographyRecipientKeyCredentialInput.clear();
    steganographySigningKeyCredentialInput.clear();
    steganographyWipeStegoBuffer(steganographyKeyFileBytes);
    steganographyUseKeyFiles = false;
    steganographyKeyFileName = null;
    steganographyKeyFileBytes = null;
    steganographyKeyFileEntryNames = const <String>[];
    steganographySecretController.clear();
    steganographyCoverSecretController.clear();
    steganographyRecipientKey = null;
    steganographySigningKey = null;
    steganographyVerificationKey = null;
    steganographySignatureMode = ToolboxCryptoSignatureMode.none;
    steganographyManagedKeyRevision += 1;
    steganographyExpectedFingerprint = null;
    steganographyExpectedFingerprintName = null;
  }

  @override
  void steganographyClearSensitiveStateForBoundary() {
    steganographyCredential.memoryConsent.clearWorkspace();
    if (mounted) RetainedToolCleanup.discardEditorHistory(context);
    steganographyOperationEpoch.invalidate();
    steganographyActiveStegoAdmissionCancellation?.cancel();
    steganographyActiveStegoAdmissionCancellation = null;
    steganographyActiveNetworkMediaAbort?.cancel();
    steganographyActiveNetworkMediaAbort = null;
    steganographyActivePublicShareCancellation?.cancel();
    steganographyActivePublicShareCancellation = null;
    steganographyClipboardClearer.invalidatePendingFlows();
    FocusManager.instance.primaryFocus?.unfocus();
    if (!mounted) {
      return;
    }
    if (steganographyRevealedTextDialogOpen) {
      unawaited(Navigator.of(context, rootNavigator: true).maybePop());
    }
    setState(steganographyClearSensitiveStateValues);
  }

  @override
  void steganographyClearSensitiveStateValues() {
    steganographyInvalidateStegoSaveLease();
    steganographyClearSourceAndResult();
    steganographyClearFileInputs();
    steganographyClearSecretInputs();
    steganographyRevealHiddenLayer = false;
    steganographyBusy = false;
    steganographyStegoUploading = false;
    steganographyPublicShareResult = null;
    steganographySavedPath = null;
    steganographyStatusMessage = null;
    steganographyError = null;
  }
}
