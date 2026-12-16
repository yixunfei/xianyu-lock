import 'dart:ui' as ui;

import 'package:path/path.dart' as path;

import 'image_capacity_page_dependencies.dart';

ToolboxImageUpscaleResult runImageUpscaleRequest(
  ToolboxImageUpscaleRequest request,
) {
  return ToolboxImageUpscaleService.process(request);
}

typedef ImageUpscaleWorkerForTesting =
    Future<ToolboxImageUpscaleResult> Function(
      ToolboxImageUpscaleRequest request,
    );

const List<String> imageCapacityInputExtensions = <String>[
  'png',
  'jpg',
  'jpeg',
  'gif',
  'webp',
  'bmp',
];

typedef ImageUpscalePreviewDecoderForTesting = Future<ui.Image> Function(
  Uint8List bytes,
);

class ImageUpscaleOwnedSourceForTesting {
  const ImageUpscaleOwnedSourceForTesting({
    required this.bytes,
    required this.width,
    required this.height,
    this.name = 'image.png',
  });

  /// Ownership is transferred to the page. Replacement, reset and disposal
  /// best-effort overwrite this exact buffer.
  final Uint8List bytes;
  final int width;
  final int height;
  final String name;
}

class ImageUpscaleSettingsForTesting {
  const ImageUpscaleSettingsForTesting({
    this.mode = ToolboxImageUpscaleMode.ratio,
    this.algorithm = ToolboxImageUpscaleAlgorithm.duplicate,
    this.format = ToolboxImageUpscaleFormat.png,
    this.canvasMode = ToolboxImageUpscaleCanvasMode.edge,
    this.scale = 2,
    this.targetWidth = 2048,
    this.targetHeight = 2048,
    this.jpegQuality = 92,
    this.canvasRgb = 0xF4F0E8,
  });

  final ToolboxImageUpscaleMode mode;
  final ToolboxImageUpscaleAlgorithm algorithm;
  final ToolboxImageUpscaleFormat format;
  final ToolboxImageUpscaleCanvasMode canvasMode;
  final double scale;
  final int targetWidth;
  final int targetHeight;
  final int jpegQuality;
  final int canvasRgb;
}

class ImageUpscaleAdmissionHooksForTesting {
  const ImageUpscaleAdmissionHooksForTesting({
    this.onRequestConstructed,
    this.onCancelledResultBytesWiped,
    this.onCancelledPreviewDisposed,
    this.onCancelledProductDisposed,
    this.onOwnedSourcePreviewDisposed,
    this.onOwnedResultPreviewDisposed,
    this.onSaveExportCopyCreated,
    this.onSaveExportCopyWiped,
  });

  final VoidCallback? onRequestConstructed;
  final VoidCallback? onCancelledResultBytesWiped;
  final VoidCallback? onCancelledPreviewDisposed;
  final VoidCallback? onCancelledProductDisposed;
  final VoidCallback? onOwnedSourcePreviewDisposed;
  final VoidCallback? onOwnedResultPreviewDisposed;
  final void Function(Uint8List bytes)? onSaveExportCopyCreated;
  final VoidCallback? onSaveExportCopyWiped;
}

@visibleForTesting
String imageCapacityDisplayedSavePathForTesting(String savedPath) =>
    imageCapacityDisplayedSavePath(savedPath);

String imageCapacityDisplayedSavePath(String savedPath) {
  final basename = path.posix.basename(savedPath.replaceAll('\\', '/'));
  return basename.isEmpty ? 'saved-output' : basename;
}

int imageUpscaleAdmissionSequence = 0;
const int imageCapacitySaveTransientCopyCount = 3;

String nextImageUpscaleOperationId() {
  imageUpscaleAdmissionSequence += 1;
  return 'image-upscale-$imageUpscaleAdmissionSequence';
}

ToolboxSecurityWorkSpec buildImageUpscaleWorkSpec({
  required String operationId,
  required ToolboxImageUpscalePreflight preflight,
}) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: preflight.estimatedPeakBytes,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildImageUpscalePreviewWorkSpec({
  required String operationId,
}) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    // A provider's declared size is not authoritative. Reserve the complete
    // accepted input and source-pixel caps before reading or preview decode.
    estimatedAdditionalPeakBytes:
        ToolboxImageUpscaleService.estimatePreviewStagingPeakBytes(
          inputBytes: ToolboxImageUpscaleService.maxInputBytes,
        ),
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildImageCapacitySaveWorkSpec({
  required String operationId,
  required int outputBytes,
}) {
  ToolboxImageUpscaleService.validateEncodedOutputLength(outputBytes);
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    // Reserve the owned export copy plus conservative platform-channel and
    // provider/native staging copies. The page-owned result is already
    // resident and is therefore not part of this additional peak estimate.
    estimatedAdditionalPeakBytes:
        outputBytes * imageCapacitySaveTransientCopyCount,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

@visibleForTesting
ToolboxSecurityWorkSpec buildImageUpscaleWorkSpecForTesting({
  required String operationId,
  required ToolboxImageUpscalePreflight preflight,
}) {
  return buildImageUpscaleWorkSpec(
    operationId: operationId,
    preflight: preflight,
  );
}

class ImageUpscaleSettingsSnapshot {
  const ImageUpscaleSettingsSnapshot({
    required this.mode,
    required this.algorithm,
    required this.format,
    required this.canvasMode,
    required this.scale,
    required this.targetWidth,
    required this.targetHeight,
    required this.jpegQuality,
    required this.canvasRgb,
    required this.expectedSourceWidth,
    required this.expectedSourceHeight,
  });

  final ToolboxImageUpscaleMode mode;
  final ToolboxImageUpscaleAlgorithm algorithm;
  final ToolboxImageUpscaleFormat format;
  final ToolboxImageUpscaleCanvasMode canvasMode;
  final double scale;
  final int targetWidth;
  final int targetHeight;
  final int jpegQuality;
  final int canvasRgb;
  final int expectedSourceWidth;
  final int expectedSourceHeight;

  ToolboxImageUpscaleRequest buildRequest(Uint8List sourceBytes) {
    return ToolboxImageUpscaleRequest(
      sourceBytes: sourceBytes,
      mode: mode,
      algorithm: algorithm,
      format: format,
      canvasMode: canvasMode,
      scale: scale,
      targetWidth: targetWidth,
      targetHeight: targetHeight,
      jpegQuality: jpegQuality,
      canvasRgb: canvasRgb,
      expectedSourceWidth: expectedSourceWidth,
      expectedSourceHeight: expectedSourceHeight,
    );
  }
}

class ImageUpscaleWorkProduct {
  const ImageUpscaleWorkProduct({required this.result, required this.preview});

  final ToolboxImageUpscaleResult result;
  final ui.Image preview;
}

class ImageUpscalePickedProduct {
  const ImageUpscalePickedProduct({
    required this.name,
    required this.bytes,
    required this.preview,
  });

  final String name;
  final Uint8List bytes;
  final ui.Image preview;
}

Future<ToolboxImageUpscaleResult> dispatchImageUpscaleRequest(
  ToolboxImageUpscaleRequest request, {
  required Future<ToolboxImageUpscaleResult> Function(
    ToolboxImageUpscaleRequest request,
  )
  worker,
}) async {
  // This completes before `compute` serializes the request and its encoded
  // source buffer. The worker repeats the same fail-closed checks.
  ToolboxImageUpscaleService.preflight(request);
  return worker(request);
}

@visibleForTesting
Future<ToolboxImageUpscaleResult> dispatchImageUpscaleRequestForTesting(
  ToolboxImageUpscaleRequest request, {
  required Future<ToolboxImageUpscaleResult> Function(
    ToolboxImageUpscaleRequest request,
  )
  worker,
}) {
  return dispatchImageUpscaleRequest(request, worker: worker);
}

double parseImageUpscaleScale(String value) {
  return double.tryParse(value.trim()) ?? double.nan;
}

@visibleForTesting
double parseImageUpscaleScaleForTesting(String value) {
  return parseImageUpscaleScale(value);
}
