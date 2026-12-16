import 'dart:math' as math;

import 'image_capacity_page_base.dart';
import 'image_capacity_page_dependencies.dart';

mixin ImageCapacityPageSession<TConfig extends ImageCapacityPageConfig>
    on ImageCapacityPageStateBase<TConfig> {
  @override
  ImageUpscaleSettingsSnapshot imageCapacityCaptureSettings() {
    return ImageUpscaleSettingsSnapshot(
      mode: imageCapacityMode,
      algorithm: imageCapacityAlgorithm,
      format: imageCapacityFormat,
      canvasMode: imageCapacityCanvasMode,
      scale: imageCapacityScale,
      targetWidth: imageCapacityTargetWidth.round(),
      targetHeight: imageCapacityTargetHeight.round(),
      jpegQuality: imageCapacityJpegQuality.round(),
      canvasRgb: imageCapacityCanvasColor.toARGB32() & 0xFFFFFF,
      expectedSourceWidth: imageCapacitySourceWidth,
      expectedSourceHeight: imageCapacitySourceHeight,
    );
  }

  @override
  ({int width, int height}) imageCapacityExpectedSize() {
    try {
      return ToolboxImageUpscaleService.expectedSize(
        imageCapacitySourceWidth,
        imageCapacitySourceHeight,
        ToolboxImageUpscaleRequest(
          sourceBytes: imageCapacitySourceBytes ?? Uint8List(0),
          mode: imageCapacityMode,
          algorithm: imageCapacityAlgorithm,
          format: imageCapacityFormat,
          canvasMode: imageCapacityCanvasMode,
          scale: imageCapacityScale,
          targetWidth: imageCapacityTargetWidth.round(),
          targetHeight: imageCapacityTargetHeight.round(),
          jpegQuality: imageCapacityJpegQuality.round(),
          canvasRgb: imageCapacityCanvasColor.toARGB32() & 0xFFFFFF,
        ),
      );
    } on ToolboxImageUpscaleException {
      return (width: 0, height: 0);
    }
  }

  @override
  void imageCapacitySyncCustomScaleFromInput() {
    final parsed = parseImageUpscaleScale(
      imageCapacityCustomScaleController.text,
    );
    if ((parsed.isNaN && imageCapacityScale.isNaN) ||
        (!parsed.isNaN &&
            !(imageCapacityScale.isNaN) &&
            (parsed - imageCapacityScale).abs() < 0.001)) {
      return;
    }
    if (!mounted) {
      return;
    }
    setState(() {
      // Preserve the exact user choice, including values outside the allowed
      // processing range. The service reports the stable invalid-scale error
      // before worker dispatch; it is never silently clamped.
      imageCapacityScale = parsed;
    });
  }

  @override
  void imageCapacityApplyInitialSettingsForTesting(
    ImageUpscaleSettingsForTesting? settings,
  ) {
    if (settings == null) {
      return;
    }
    if (settings.canvasRgb < 0 || settings.canvasRgb > 0xFFFFFF) {
      throw ArgumentError.value(settings.canvasRgb, 'settings.canvasRgb');
    }
    imageCapacityMode = settings.mode;
    imageCapacityAlgorithm = settings.algorithm;
    imageCapacityFormat = settings.format;
    imageCapacityCanvasMode = settings.canvasMode;
    imageCapacityScale = settings.scale;
    imageCapacityTargetWidth = settings.targetWidth.toDouble();
    imageCapacityTargetHeight = settings.targetHeight.toDouble();
    imageCapacityJpegQuality = settings.jpegQuality.toDouble();
    imageCapacityCanvasColor = Color(0xFF000000 | settings.canvasRgb);
    imageCapacityCustomScaleController.text = settings.scale.toString();
  }

  @override
  void imageCapacityAdoptInitialSourceForTesting(
    ImageUpscaleOwnedSourceForTesting? source,
  ) {
    if (source == null) {
      return;
    }
    if (source.bytes.isEmpty || source.width <= 0 || source.height <= 0) {
      throw ArgumentError.value(source, 'initialSourceForTesting');
    }
    imageCapacitySourceName = source.name;
    imageCapacitySourceBytes = source.bytes;
    imageCapacitySourceWidth = source.width;
    imageCapacitySourceHeight = source.height;
    imageCapacitySourceSize = source.bytes.length;
    imageCapacityTargetWidth = math.max(64, source.width * 2).toDouble();
    imageCapacityTargetHeight = math.max(64, source.height * 2).toDouble();
  }

  @override
  void imageCapacityReplaceInitialSourceForTesting(
    ImageUpscaleOwnedSourceForTesting? source,
  ) {
    imageCapacityInvalidateActiveOperation(updateBusyState: false);
    imageCapacityClearOwnedSourceAndResult(updateState: false);
    imageCapacityAdoptInitialSourceForTesting(source);
  }

  @override
  int imageCapacityBeginOperation({bool invalidatePicker = true}) {
    if (invalidatePicker) {
      imageCapacityPickerCoordinator.reset();
    }
    imageCapacitySaveOperationEpoch += 1;
    imageCapacityInvalidateActiveOperation(updateBusyState: false);
    return imageCapacityOperationEpoch;
  }

  @override
  int imageCapacityBeginSourceReplacement({bool invalidatePicker = true}) {
    if (invalidatePicker) {
      imageCapacityPickerCoordinator.reset();
    }
    imageCapacitySaveOperationEpoch += 1;
    imageCapacityInvalidateActiveOperation(updateBusyState: false);
    return imageCapacityOperationEpoch;
  }

  @override
  void imageCapacityInvalidateActiveOperation({required bool updateBusyState}) {
    final cancellation = imageCapacityActiveImageUpscaleAdmission;
    imageCapacityActiveImageUpscaleAdmission = null;
    cancellation?.cancel();
    imageCapacityOperationEpoch += 1;
    if (updateBusyState &&
        mounted &&
        (imageCapacityProcessing || imageCapacitySaving)) {
      setState(() {
        imageCapacityProcessing = false;
        imageCapacitySaving = false;
      });
    }
  }

  @override
  bool imageCapacityIsOperationCurrent(int operationEpoch) {
    return mounted && operationEpoch == imageCapacityOperationEpoch;
  }

  @override
  int imageCapacityBeginSaveOperation() {
    imageCapacitySaveOperationEpoch += 1;
    return imageCapacitySaveOperationEpoch;
  }

  @override
  bool imageCapacityIsSaveOperationCurrent(int epoch) =>
      mounted && epoch == imageCapacitySaveOperationEpoch;

  @override
  void imageCapacityRecordSaveIndeterminate() {
    imageCapacityPendingSaveIndeterminate = true;
    imageCapacityPresentPendingSaveIndeterminateIfReady();
  }

  @override
  void imageCapacityPresentPendingSaveIndeterminateIfReady() {
    if (!imageCapacityPendingSaveIndeterminate ||
        !mounted ||
        !imageCapacityPickerCoordinator.hostReady) {
      return;
    }
    imageCapacityPendingSaveIndeterminate = false;
    setState(() {
      imageCapacitySaving = false;
      imageCapacityError = cryptoToolText(
        context,
        'toolbox.crypto.common.export_indeterminate',
      );
    });
  }

  @override
  bool imageCapacityIsUpscaleOperationCurrent(
    int operationEpoch,
    Uint8List source,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) {
    return !cancellationToken.isCancelled &&
        imageCapacityIsOperationCurrent(operationEpoch) &&
        identical(imageCapacitySourceBytes, source);
  }

  @override
  bool imageCapacityIsPickerOperationCurrent(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) {
    return !cancellationToken.isCancelled &&
        imageCapacityIsOperationCurrent(operationEpoch);
  }

  @override
  void imageCapacityDisposeCancelledWorkProduct(
    ImageUpscaleWorkProduct product,
    ImageUpscaleAdmissionHooksForTesting? hooks,
  ) {
    wipeCryptoBytes(product.result.bytes);
    hooks?.onCancelledResultBytesWiped?.call();
    try {
      product.preview.dispose();
    } finally {
      hooks?.onCancelledPreviewDisposed?.call();
      hooks?.onCancelledProductDisposed?.call();
    }
  }

  @override
  void imageCapacityDisposeCancelledPickedProduct(
    ImageUpscalePickedProduct product,
  ) {
    wipeCryptoBytes(product.bytes);
    product.preview.dispose();
  }

  @override
  void imageCapacityClearSensitiveImageStateForBoundary() {
    imageCapacityInvalidateActiveOperation(updateBusyState: false);
    imageCapacityClearOwnedSourceAndResult(updateState: mounted);
  }

  @override
  void imageCapacityClearOwnedResult({required bool updateState}) {
    final bytes = imageCapacityResultBytes;
    final preview = imageCapacityResultPreview;
    wipeCryptoBytes(bytes);

    void clearState() {
      imageCapacityResultBytes = null;
      imageCapacityResultPreview = null;
      imageCapacityResultWidth = 0;
      imageCapacityResultHeight = 0;
      imageCapacityResultSize = 0;
      imageCapacityResultFormat = null;
      imageCapacitySavedPath = null;
      imageCapacityResultDetail = null;
    }

    if (updateState && mounted) {
      setState(clearState);
    } else {
      clearState();
    }
    if (preview != null) {
      preview.dispose();
      widget.admissionHooksForTesting?.onOwnedResultPreviewDisposed?.call();
    }
  }

  @override
  void imageCapacityClearOwnedSourceAndResult({required bool updateState}) {
    final sourceBytes = imageCapacitySourceBytes;
    final sourcePreview = imageCapacitySourcePreview;
    final resultBytes = imageCapacityResultBytes;
    final resultPreview = imageCapacityResultPreview;
    wipeCryptoBytes(sourceBytes);
    wipeCryptoBytes(resultBytes);

    void clearState() {
      imageCapacitySourceName = null;
      imageCapacitySourceBytes = null;
      imageCapacitySourcePreview = null;
      imageCapacitySourceWidth = 0;
      imageCapacitySourceHeight = 0;
      imageCapacitySourceSize = 0;
      imageCapacityResultBytes = null;
      imageCapacityResultPreview = null;
      imageCapacityResultWidth = 0;
      imageCapacityResultHeight = 0;
      imageCapacityResultSize = 0;
      imageCapacityResultFormat = null;
      imageCapacitySavedPath = null;
      imageCapacityResultDetail = null;
      imageCapacityProcessing = false;
      imageCapacitySaving = false;
    }

    if (updateState && mounted) {
      setState(clearState);
    } else {
      clearState();
    }
    if (sourcePreview != null) {
      sourcePreview.dispose();
      widget.admissionHooksForTesting?.onOwnedSourcePreviewDisposed?.call();
    }
    if (resultPreview != null) {
      resultPreview.dispose();
      widget.admissionHooksForTesting?.onOwnedResultPreviewDisposed?.call();
    }
  }

  @override
  void imageCapacityResetAll() {
    imageCapacitySaveOperationEpoch += 1;
    imageCapacityPickerCoordinator.reset();
    imageCapacityInvalidateActiveOperation(updateBusyState: false);
    imageCapacityClearOwnedSourceAndResult(updateState: false);
    setState(() {
      imageCapacityError = null;
      imageCapacityMode = ToolboxImageUpscaleMode.ratio;
      imageCapacityAlgorithm = ToolboxImageUpscaleAlgorithm.duplicate;
      imageCapacityFormat = ToolboxImageUpscaleFormat.png;
      imageCapacityCanvasMode = ToolboxImageUpscaleCanvasMode.edge;
      imageCapacityScale = 2;
      imageCapacityCustomScaleController.text = '2.00';
      imageCapacityTargetWidth = 2048;
      imageCapacityTargetHeight = 2048;
      imageCapacityJpegQuality = 92;
      imageCapacityCanvasColor = const Color(0xFFF4F0E8);
    });
  }
}
