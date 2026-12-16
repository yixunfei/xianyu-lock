import 'dart:math' as math;

({int width, int height})? contentMediaPreviewDecodeSize({
  required int? sourceWidth,
  required int? sourceHeight,
  required double logicalMaxWidth,
  required double logicalMaxHeight,
  required double devicePixelRatio,
}) {
  if (sourceWidth == null ||
      sourceHeight == null ||
      sourceWidth <= 0 ||
      sourceHeight <= 0 ||
      !logicalMaxWidth.isFinite ||
      !logicalMaxHeight.isFinite ||
      !devicePixelRatio.isFinite ||
      logicalMaxWidth <= 0 ||
      logicalMaxHeight <= 0 ||
      devicePixelRatio <= 0) {
    return null;
  }

  final maximumWidth = logicalMaxWidth * devicePixelRatio;
  final maximumHeight = logicalMaxHeight * devicePixelRatio;
  final scale = math.min(
    1.0,
    math.min(maximumWidth / sourceWidth, maximumHeight / sourceHeight),
  );
  if (scale >= 1.0) {
    return null;
  }
  return (
    width: math.max(1, (sourceWidth * scale).round()),
    height: math.max(1, (sourceHeight * scale).round()),
  );
}
