import 'package:path/path.dart' as path;

import 'image_capacity_page_base.dart';
import 'image_capacity_page_dependencies.dart';

mixin ImageCapacityPageSave<TConfig extends ImageCapacityPageConfig>
    on ImageCapacityPageStateBase<TConfig> {
  @override
  Future<void> imageCapacitySaveResult() async {
    final result = imageCapacityResultBytes;
    final resultFormat = imageCapacityResultFormat;
    if (result == null || resultFormat == null) {
      return;
    }
    imageCapacityBeginOperation();
    final saveOperationEpoch = imageCapacityBeginSaveOperation();
    setState(() {
      imageCapacitySaving = true;
      imageCapacityError = null;
      imageCapacitySavedPath = null;
    });

    try {
      final saveResult = await _imageCapacityScheduleSave(
        result: result,
        resultFormat: resultFormat,
        saveOperationEpoch: saveOperationEpoch,
      );
      _imageCapacityAdoptSaveResult(saveResult, saveOperationEpoch);
    } catch (error) {
      _imageCapacityPresentSaveError(error, saveOperationEpoch);
    } finally {
      if (imageCapacityIsSaveOperationCurrent(saveOperationEpoch)) {
        setState(() => imageCapacitySaving = false);
      }
    }
  }

  Future<ToolboxPickerSaveResult> _imageCapacityScheduleSave({
    required Uint8List result,
    required ToolboxImageUpscaleFormat resultFormat,
    required int saveOperationEpoch,
  }) {
    final sourceName = imageCapacitySourceName ?? 'image';
    final baseName = path.basenameWithoutExtension(sourceName);
    final extension = imageCapacityFormatExtension(resultFormat);
    final fileName = '${baseName}_upscaled.$extension';
    final canOpenPicker = imageCapacityPickerCoordinator
        .capturePendingAdmission();
    return imageCapacityAdmissionController.schedule(
      spec: buildImageCapacitySaveWorkSpec(
        operationId: nextImageUpscaleOperationId(),
        outputBytes: result.length,
      ),
      body: () => _imageCapacityWriteSaveCopy(
        canOpenPicker: canOpenPicker,
        result: result,
        baseName: baseName,
        fileName: fileName,
        extension: extension,
        saveOperationEpoch: saveOperationEpoch,
      ),
    );
  }

  Future<ToolboxPickerSaveResult> _imageCapacityWriteSaveCopy({
    required bool Function() canOpenPicker,
    required Uint8List result,
    required String baseName,
    required String fileName,
    required String extension,
    required int saveOperationEpoch,
  }) async {
    if (!canOpenPicker() ||
        !imageCapacityIsSaveOperationCurrent(saveOperationEpoch) ||
        !identical(imageCapacityResultBytes, result)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    final exportBytes = Uint8List.fromList(result);
    widget.admissionHooksForTesting?.onSaveExportCopyCreated?.call(exportBytes);
    try {
      return await saveCryptoBytesPurposeBound(
        interactionCoordinator: imageCapacityPickerCoordinator,
        useAndroidDocumentSave: true,
        purpose: 'image-capacity-upscaled-result-export',
        dialogTitle: cryptoToolText(
          context,
          'cipher_vault.ui.save_upscaled_image.03390afabac6',
        ),
        fileName: fileName,
        extension: extension,
        bytes: exportBytes,
        fallbackSegments: const <String>['cipher_vault', 'image_capacity'],
        fallbackFileName:
            '${baseName}_${DateTime.now().millisecondsSinceEpoch}.$extension',
        isCurrent: () =>
            imageCapacityIsSaveOperationCurrent(saveOperationEpoch),
        pickerForTesting: widget.savePickerForTesting,
        localSaveForTesting: widget.localSaveForTesting,
        platformWritesBytesForTesting: widget.platformWritesSaveBytesForTesting,
        webDownloadForTesting: widget.webDownloadForTesting,
        pickerTimeout: widget.savePickerTimeoutForTesting,
        adoptionTimeout: widget.saveAdoptionTimeoutForTesting,
      );
    } finally {
      wipeCryptoBytes(exportBytes);
      widget.admissionHooksForTesting?.onSaveExportCopyWiped?.call();
    }
  }

  void _imageCapacityAdoptSaveResult(
    ToolboxPickerSaveResult saveResult,
    int saveOperationEpoch,
  ) {
    if (saveResult.outcome == ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
      return;
    }
    if (saveResult.outcome == ToolboxPickerSaveOutcome.indeterminate) {
      imageCapacityRecordSaveIndeterminate();
      return;
    }
    if (!imageCapacityIsSaveOperationCurrent(saveOperationEpoch)) {
      return;
    }
    setState(() {
      imageCapacitySavedPath =
          saveResult.displayedName ??
          cryptoToolText(
            context,
            'cipher_vault.ui.browser_download_started_check_your.b28d392515b4',
          );
    });
  }

  void _imageCapacityPresentSaveError(Object error, int saveOperationEpoch) {
    if (!imageCapacityIsSaveOperationCurrent(saveOperationEpoch)) {
      return;
    }
    setState(() {
      imageCapacityError = cryptoToolText(
        context,
        'cipher_vault.ui.save_failed.733e2f2246',
        params: <String, Object?>{
          'error': imageCapacityLocalizedUpscaleError(error),
        },
      );
    });
  }
}
