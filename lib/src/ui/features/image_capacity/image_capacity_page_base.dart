import 'dart:ui' as ui;
import 'dart:math' as math;

import 'image_capacity_page_contracts.dart';
import 'image_capacity_page_dependencies.dart';

export 'image_capacity_page_contracts.dart';

@internal
abstract class ImageCapacityPageConfig extends StatefulWidget {
  const ImageCapacityPageConfig({
    this.initialSourceForTesting,
    this.initialSettingsForTesting,
    this.admissionControllerForTesting,
    this.workerForTesting,
    this.platformPickerForTesting,
    this.pickerTimeoutForTesting = const Duration(seconds: 60),
    this.pickerAdoptionTimeoutForTesting = const Duration(seconds: 10),
    this.savePickerForTesting,
    this.localSaveForTesting,
    this.platformWritesSaveBytesForTesting,
    this.webDownloadForTesting,
    this.savePickerTimeoutForTesting = const Duration(seconds: 60),
    this.saveAdoptionTimeoutForTesting = const Duration(seconds: 10),
    this.previewDecoderForTesting,
    this.admissionHooksForTesting,
    super.key,
  });

  final ImageUpscaleOwnedSourceForTesting? initialSourceForTesting;
  final ImageUpscaleSettingsForTesting? initialSettingsForTesting;
  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final ImageUpscaleWorkerForTesting? workerForTesting;
  final CryptoPlatformFilesPickerForTesting? platformPickerForTesting;
  final Duration pickerTimeoutForTesting;
  final Duration pickerAdoptionTimeoutForTesting;
  final CryptoSavePickerForTesting? savePickerForTesting;
  final CryptoLocalSaveForTesting? localSaveForTesting;
  final bool? platformWritesSaveBytesForTesting;
  final bool? webDownloadForTesting;
  final Duration savePickerTimeoutForTesting;
  final Duration saveAdoptionTimeoutForTesting;
  final ImageUpscalePreviewDecoderForTesting? previewDecoderForTesting;
  final ImageUpscaleAdmissionHooksForTesting? admissionHooksForTesting;

  ToolboxSecurityWorkAdmissionController get imageCapacityAdmissionController;
}

abstract interface class ImageCapacityPageOperations {
  Widget imageCapacityBuildStagePanel(BuildContext context);

  Widget imageCapacityBuildConfigPanel(BuildContext context);

  Widget imageCapacityBuildActionRow(BuildContext context);

  Widget imageCapacityBuildErrorPanel(BuildContext context);

  Widget imageCapacityBuildSavedPanel(BuildContext context);

  Widget imageCapacityBuildMetricsPanel(BuildContext context);

  Widget imageCapacityBuildPreviewPanel(BuildContext context);

  Widget imageCapacityPreviewTile({
    required BuildContext context,
    required String titleKey,
    required ui.Image? image,
  });

  Future<void> imageCapacityPickImage();

  Future<void> imageCapacityRunUpscale();

  Future<void> imageCapacitySaveResult();

  ImageUpscaleSettingsSnapshot imageCapacityCaptureSettings();

  ({int width, int height}) imageCapacityExpectedSize();

  void imageCapacitySyncCustomScaleFromInput();

  void imageCapacityApplyInitialSettingsForTesting(
    ImageUpscaleSettingsForTesting? settings,
  );

  void imageCapacityAdoptInitialSourceForTesting(
    ImageUpscaleOwnedSourceForTesting? source,
  );

  void imageCapacityReplaceInitialSourceForTesting(
    ImageUpscaleOwnedSourceForTesting? source,
  );

  int imageCapacityBeginOperation({bool invalidatePicker = true});

  int imageCapacityBeginSourceReplacement({bool invalidatePicker = true});

  void imageCapacityInvalidateActiveOperation({required bool updateBusyState});

  bool imageCapacityIsOperationCurrent(int operationEpoch);

  int imageCapacityBeginSaveOperation();

  void imageCapacityRecordSaveIndeterminate();

  void imageCapacityPresentPendingSaveIndeterminateIfReady();

  bool imageCapacityIsUpscaleOperationCurrent(
    int operationEpoch,
    Uint8List source,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  );

  bool imageCapacityIsPickerOperationCurrent(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  );

  void imageCapacityDisposeCancelledWorkProduct(
    ImageUpscaleWorkProduct product,
    ImageUpscaleAdmissionHooksForTesting? hooks,
  );

  void imageCapacityDisposeCancelledPickedProduct(
    ImageUpscalePickedProduct product,
  );

  void imageCapacityClearSensitiveImageStateForBoundary();

  void imageCapacityClearOwnedResult({required bool updateState});

  void imageCapacityClearOwnedSourceAndResult({required bool updateState});

  String imageCapacityLocalizedUpscaleError(Object error);

  String imageCapacityModeLabel(
    ToolboxImageUpscaleMode mode,
    BuildContext context,
  );

  String imageCapacityAlgorithmLabel(
    ToolboxImageUpscaleAlgorithm algorithm,
    BuildContext context,
  );

  String imageCapacityFormatLabel(
    ToolboxImageUpscaleFormat format,
    BuildContext context,
  );

  String imageCapacityCanvasModeLabel(
    ToolboxImageUpscaleCanvasMode canvasMode,
    BuildContext context,
  );

  String imageCapacityFormatExtension(ToolboxImageUpscaleFormat format);

  String imageCapacityBuildResultDetail(
    ImageUpscaleSettingsSnapshot settings,
    ToolboxImageUpscaleResult result,
  );

  Future<ui.Image> imageCapacityDecodePreview(Uint8List bytes);

  String imageCapacityFormatBytes(int bytes);

  void imageCapacityResetAll();

  bool imageCapacityIsSaveOperationCurrent(int epoch);
}

@internal
abstract class ImageCapacityPageStateBase<
  TConfig extends ImageCapacityPageConfig
>
    extends State<TConfig>
    with WidgetsBindingObserver
    implements ImageCapacityPageOperations {
  final TextEditingController imageCapacityCustomScaleController =
      TextEditingController(text: '2.0');

  String? imageCapacitySourceName;
  Uint8List? imageCapacitySourceBytes;
  ui.Image? imageCapacitySourcePreview;
  int imageCapacitySourceWidth = 0;
  int imageCapacitySourceHeight = 0;
  int imageCapacitySourceSize = 0;

  Uint8List? imageCapacityResultBytes;
  ui.Image? imageCapacityResultPreview;
  int imageCapacityResultWidth = 0;
  int imageCapacityResultHeight = 0;
  int imageCapacityResultSize = 0;
  ToolboxImageUpscaleFormat? imageCapacityResultFormat;
  String? imageCapacitySavedPath;

  ToolboxImageUpscaleMode imageCapacityMode = ToolboxImageUpscaleMode.ratio;
  ToolboxImageUpscaleAlgorithm imageCapacityAlgorithm =
      ToolboxImageUpscaleAlgorithm.duplicate;
  ToolboxImageUpscaleFormat imageCapacityFormat = ToolboxImageUpscaleFormat.png;
  ToolboxImageUpscaleCanvasMode imageCapacityCanvasMode =
      ToolboxImageUpscaleCanvasMode.edge;
  double imageCapacityScale = 2;
  void imageCapacityResetTargetSize() {
    final width = imageCapacitySourceWidth;
    final height = imageCapacitySourceHeight;
    final scale = math.min(
      2.0,
      math.sqrt(ToolboxImageUpscaleService.maxOutputPixels / (width * height)),
    );
    int target(int side) =>
        (side * scale).floor().clamp(64, ToolboxImageUpscaleService.maxSide);
    imageCapacityTargetWidth = target(width).toDouble();
    imageCapacityTargetHeight = target(height).toDouble();
  }

  double imageCapacityTargetWidth = 2048;
  double imageCapacityTargetHeight = 2048;
  double imageCapacityJpegQuality = 92;
  Color imageCapacityCanvasColor = const Color(0xFFF4F0E8);

  bool imageCapacityProcessing = false;
  bool imageCapacitySaving = false;
  String? imageCapacityError;
  String? imageCapacityResultDetail;
  int imageCapacityOperationEpoch = 0;
  int imageCapacitySaveOperationEpoch = 0;
  bool imageCapacityPendingSaveIndeterminate = false;
  final ToolboxPickerInteractionCoordinator imageCapacityPickerCoordinator =
      createCryptoPickerInteractionCoordinator();
  final ToolboxPickerSoftBoundaryGuard imageCapacityPickerBoundaryGuard =
      ToolboxPickerSoftBoundaryGuard();
  ToolboxSecurityWorkCancellationToken?
  imageCapacityActiveImageUpscaleAdmission;

  bool get imageCapacityHasSource => imageCapacitySourceBytes != null;
  bool get imageCapacityHasResult => imageCapacityResultBytes != null;
  bool get imageCapacityUsesCanvasMode =>
      imageCapacityMode == ToolboxImageUpscaleMode.canvas;
  bool get imageCapacityUsesJpegQuality =>
      imageCapacityFormat == ToolboxImageUpscaleFormat.jpg;

  ToolboxSecurityWorkAdmissionController get imageCapacityAdmissionController =>
      widget.imageCapacityAdmissionController;
}
