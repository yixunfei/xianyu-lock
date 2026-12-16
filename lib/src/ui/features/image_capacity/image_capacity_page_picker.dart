import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:path/path.dart' as path;

import 'image_capacity_page_base.dart';
import 'image_capacity_page_dependencies.dart';

final class _ImageCapacityPickerResources {
  int? operationEpoch;
  ToolboxSecurityWorkCancellationToken? cancellationToken;
}

mixin ImageCapacityPagePicker<TConfig extends ImageCapacityPageConfig>
    on ImageCapacityPageStateBase<TConfig> {
  @override
  Future<void> imageCapacityPickImage() async {
    imageCapacityBeginOperation(invalidatePicker: false);
    if (mounted) {
      setState(() => imageCapacityError = null);
    }
    final resources = _ImageCapacityPickerResources();
    try {
      final product = await _imageCapacityPickProduct(resources);
      if (product == null) {
        return;
      }
      final adoptedProduct = _imageCapacityPreparePickedProduct(
        product,
        resources,
      );
      if (adoptedProduct != null) {
        _imageCapacityAdoptPickedProduct(adoptedProduct);
      }
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      _imageCapacityPresentPickerError(error);
    } finally {
      if (identical(
        imageCapacityActiveImageUpscaleAdmission,
        resources.cancellationToken,
      )) {
        imageCapacityActiveImageUpscaleAdmission = null;
      }
    }
  }

  Future<ImageUpscalePickedProduct?> _imageCapacityPickProduct(
    _ImageCapacityPickerResources resources,
  ) {
    final picker =
        widget.platformPickerForTesting ?? _imageCapacityBuildDefaultPicker();
    final decoder =
        widget.previewDecoderForTesting ?? imageCapacityDecodePreview;
    return runPurposeBoundCryptoOpenPicker<ImageUpscalePickedProduct>(
      interactionCoordinator: imageCapacityPickerCoordinator,
      purpose: 'image-capacity-source',
      picker: picker,
      pickerTimeout: widget.pickerTimeoutForTesting,
      adoptionTimeout: widget.pickerAdoptionTimeoutForTesting,
      disposeMaterialized: imageCapacityDisposeCancelledPickedProduct,
      materialize: (files, providerReadBudget) =>
          _imageCapacityMaterializePickedImage(
            files: files,
            providerReadBudget: providerReadBudget,
            decoder: decoder,
            resources: resources,
          ),
    );
  }

  CryptoPlatformFilesPickerForTesting _imageCapacityBuildDefaultPicker() {
    return () async {
      final picked = await FilePicker.pickFiles(
        lockParentWindow: true,
        allowMultiple: false,
        type: FileType.custom,
        allowedExtensions: imageCapacityInputExtensions,
        withData: false,
        withReadStream: true,
      );
      return picked?.files;
    };
  }

  Future<ImageUpscalePickedProduct?> _imageCapacityMaterializePickedImage({
    required List<PlatformFile> files,
    required CryptoProviderReadBudget providerReadBudget,
    required ImageUpscalePreviewDecoderForTesting decoder,
    required _ImageCapacityPickerResources resources,
  }) async {
    if (files.isEmpty) {
      return null;
    }
    final file = _imageCapacityValidatePickedImage(files);
    final operationEpoch = imageCapacityBeginSourceReplacement(
      invalidatePicker: false,
    );
    resources.operationEpoch = operationEpoch;
    // The previous generation remains live until this picker is adopted by
    // the same resumed and focused host.
    imageCapacityClearOwnedSourceAndResult(updateState: true);
    final cancellationToken = ToolboxSecurityWorkCancellationToken();
    resources.cancellationToken = cancellationToken;
    imageCapacityActiveImageUpscaleAdmission = cancellationToken;
    try {
      return await imageCapacityAdmissionController
          .schedule<ImageUpscalePickedProduct>(
            spec: buildImageUpscalePreviewWorkSpec(
              operationId: nextImageUpscaleOperationId(),
            ),
            cancellationToken: cancellationToken,
            body: () => _imageCapacityReadPickedImage(
              file: file,
              providerReadBudget: providerReadBudget,
              decoder: decoder,
              operationEpoch: operationEpoch,
              cancellationToken: cancellationToken,
            ),
            disposeCancelledResult: imageCapacityDisposeCancelledPickedProduct,
          );
    } finally {
      if (identical(
        imageCapacityActiveImageUpscaleAdmission,
        cancellationToken,
      )) {
        imageCapacityActiveImageUpscaleAdmission = null;
      }
    }
  }

  PlatformFile _imageCapacityValidatePickedImage(List<PlatformFile> files) {
    if (files.length != 1) {
      throw const ToolboxCryptoException(
        'File picker returned an invalid selection count.',
      );
    }
    final file = files.single;
    ToolboxCryptoService.validateKeyFileNameResource(file.name);
    final rawExtension = path.extension(file.name);
    final extension = rawExtension.isEmpty
        ? null
        : rawExtension.substring(1).toLowerCase();
    if (extension == null ||
        !imageCapacityInputExtensions.contains(extension)) {
      throw const ToolboxCryptoException(
        'Selected image extension is invalid.',
      );
    }
    return file;
  }

  Future<ImageUpscalePickedProduct> _imageCapacityReadPickedImage({
    required PlatformFile file,
    required CryptoProviderReadBudget providerReadBudget,
    required ImageUpscalePreviewDecoderForTesting decoder,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  }) async {
    Uint8List? bytes;
    ui.Image? preview;
    try {
      _imageCapacityRequireCurrentPicker(operationEpoch, cancellationToken);
      bytes = await readCryptoPlatformFile(
        file,
        maxBytes: ToolboxImageUpscaleService.maxInputBytes,
        providerReadBudget: providerReadBudget,
      );
      providerReadBudget.throwIfCancelled();
      _imageCapacityRequireCurrentPicker(operationEpoch, cancellationToken);
      ToolboxImageUpscaleService.validateSourceDimensionsForPreview(bytes);
      _imageCapacityRequireCurrentPicker(operationEpoch, cancellationToken);
      preview = await decoder(bytes);
      return ImageUpscalePickedProduct(
        name: file.name,
        bytes: bytes,
        preview: preview,
      );
    } on Object {
      wipeCryptoBytes(bytes);
      preview?.dispose();
      rethrow;
    }
  }

  void _imageCapacityRequireCurrentPicker(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) {
    if (!imageCapacityIsPickerOperationCurrent(
      operationEpoch,
      cancellationToken,
    )) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  ImageUpscalePickedProduct? _imageCapacityPreparePickedProduct(
    ImageUpscalePickedProduct product,
    _ImageCapacityPickerResources resources,
  ) {
    final operationEpoch = resources.operationEpoch;
    final cancellationToken = resources.cancellationToken;
    if (operationEpoch == null ||
        cancellationToken == null ||
        !imageCapacityIsPickerOperationCurrent(
          operationEpoch,
          cancellationToken,
        )) {
      imageCapacityDisposeCancelledPickedProduct(product);
      return null;
    }
    return product;
  }

  void _imageCapacityAdoptPickedProduct(ImageUpscalePickedProduct product) {
    setState(() {
      imageCapacitySourceName = product.name;
      imageCapacitySourceBytes = product.bytes;
      imageCapacitySourcePreview = product.preview;
      imageCapacitySourceWidth = product.preview.width;
      imageCapacitySourceHeight = product.preview.height;
      imageCapacitySourceSize = product.bytes.length;
      imageCapacityTargetWidth = math
          .max(64, product.preview.width * 2)
          .toDouble();
      imageCapacityTargetHeight = math
          .max(64, product.preview.height * 2)
          .toDouble();
      imageCapacityCustomScaleController.text = imageCapacityScale
          .toStringAsFixed(2);
      imageCapacityResultBytes = null;
      imageCapacityResultPreview = null;
      imageCapacityResultWidth = 0;
      imageCapacityResultHeight = 0;
      imageCapacityResultSize = 0;
      imageCapacityResultFormat = null;
      imageCapacitySavedPath = null;
      imageCapacityError = null;
      imageCapacityResultDetail = null;
    });
  }

  void _imageCapacityPresentPickerError(Object error) {
    if (!mounted || !imageCapacityPickerCoordinator.hostReady) {
      return;
    }
    setState(() {
      imageCapacityError = cryptoToolText(
        context,
        'cipher_vault.ui.failed_to_pick_image.6e0bad236d',
        params: <String, Object?>{
          'error': imageCapacityLocalizedUpscaleError(error),
        },
      );
    });
  }
}
