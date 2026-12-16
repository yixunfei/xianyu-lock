import 'image_capacity_page_base.dart';
import 'image_capacity_page_dependencies.dart';

mixin ImageCapacityPageUpscale<TConfig extends ImageCapacityPageConfig>
    on ImageCapacityPageStateBase<TConfig> {
  @override
  Future<void> imageCapacityRunUpscale() async {
    final source = imageCapacitySourceBytes;
    if (source == null) {
      return;
    }
    final settings = imageCapacityCaptureSettings();
    final operationEpoch = imageCapacityBeginOperation();
    final cancellationToken = ToolboxSecurityWorkCancellationToken();
    imageCapacityActiveImageUpscaleAdmission = cancellationToken;
    imageCapacityClearOwnedResult(updateState: false);
    setState(() {
      imageCapacityProcessing = true;
      imageCapacitySavedPath = null;
      imageCapacityError = null;
    });

    try {
      final product = await _imageCapacityScheduleUpscale(
        source: source,
        settings: settings,
        operationEpoch: operationEpoch,
        cancellationToken: cancellationToken,
      );
      if (!imageCapacityIsUpscaleOperationCurrent(
        operationEpoch,
        source,
        cancellationToken,
      )) {
        imageCapacityDisposeCancelledWorkProduct(
          product,
          widget.admissionHooksForTesting,
        );
        return;
      }
      _imageCapacityAdoptUpscaleProduct(product, settings);
    } catch (error) {
      _imageCapacityPresentUpscaleError(error, operationEpoch);
    } finally {
      if (identical(
        imageCapacityActiveImageUpscaleAdmission,
        cancellationToken,
      )) {
        imageCapacityActiveImageUpscaleAdmission = null;
      }
      if (imageCapacityIsOperationCurrent(operationEpoch)) {
        setState(() => imageCapacityProcessing = false);
      }
    }
  }

  Future<ImageUpscaleWorkProduct> _imageCapacityScheduleUpscale({
    required Uint8List source,
    required ImageUpscaleSettingsSnapshot settings,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  }) {
    // Preflight runs before queuing, while request construction for the
    // isolate remains inside the admitted body.
    final preflight = ToolboxImageUpscaleService.preflight(
      settings.buildRequest(source),
    );
    final worker =
        widget.workerForTesting ??
        (request) => compute(runImageUpscaleRequest, request);
    final decoder =
        widget.previewDecoderForTesting ?? imageCapacityDecodePreview;
    final hooks = widget.admissionHooksForTesting;
    return imageCapacityAdmissionController.schedule(
      spec: buildImageUpscaleWorkSpec(
        operationId: nextImageUpscaleOperationId(),
        preflight: preflight,
      ),
      cancellationToken: cancellationToken,
      body: () => _imageCapacityExecuteUpscale(
        source: source,
        settings: settings,
        operationEpoch: operationEpoch,
        cancellationToken: cancellationToken,
        worker: worker,
        decoder: decoder,
        hooks: hooks,
      ),
      disposeCancelledResult: (product) {
        imageCapacityDisposeCancelledWorkProduct(product, hooks);
      },
    );
  }

  Future<ImageUpscaleWorkProduct> _imageCapacityExecuteUpscale({
    required Uint8List source,
    required ImageUpscaleSettingsSnapshot settings,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
    required ImageUpscaleWorkerForTesting worker,
    required ImageUpscalePreviewDecoderForTesting decoder,
    required ImageUpscaleAdmissionHooksForTesting? hooks,
  }) async {
    _imageCapacityRequireCurrentUpscale(
      operationEpoch,
      source,
      cancellationToken,
    );
    final request = settings.buildRequest(source);
    hooks?.onRequestConstructed?.call();
    final result = await worker(request);
    if (!imageCapacityIsUpscaleOperationCurrent(
      operationEpoch,
      source,
      cancellationToken,
    )) {
      wipeCryptoBytes(result.bytes);
      hooks?.onCancelledResultBytesWiped?.call();
      throw const ToolboxSecurityWorkCancelledException();
    }
    try {
      final preview = await decoder(result.bytes);
      return ImageUpscaleWorkProduct(result: result, preview: preview);
    } on Object {
      wipeCryptoBytes(result.bytes);
      rethrow;
    }
  }

  void _imageCapacityRequireCurrentUpscale(
    int operationEpoch,
    Uint8List source,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) {
    if (!imageCapacityIsUpscaleOperationCurrent(
      operationEpoch,
      source,
      cancellationToken,
    )) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  void _imageCapacityAdoptUpscaleProduct(
    ImageUpscaleWorkProduct product,
    ImageUpscaleSettingsSnapshot settings,
  ) {
    setState(() {
      imageCapacityResultBytes = product.result.bytes;
      imageCapacityResultPreview = product.preview;
      imageCapacityResultWidth = product.result.width;
      imageCapacityResultHeight = product.result.height;
      imageCapacityResultSize = product.result.outputBytesLength;
      imageCapacityResultFormat = settings.format;
      imageCapacityResultDetail = imageCapacityBuildResultDetail(
        settings,
        product.result,
      );
    });
  }

  void _imageCapacityPresentUpscaleError(Object error, int operationEpoch) {
    if (!imageCapacityIsOperationCurrent(operationEpoch) ||
        error is ToolboxSecurityWorkCancelledException) {
      return;
    }
    setState(() {
      imageCapacityError = cryptoToolText(
        context,
        'cipher_vault.ui.upscale_failed.78f8fb476d',
        params: <String, Object?>{
          'error': imageCapacityLocalizedUpscaleError(error),
        },
      );
    });
  }
}
