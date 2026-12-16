import 'dart:typed_data';

/// Describes the canonical bytes adopted at the image picker boundary.
///
/// The bytes are always owned by the caller. A worker may return a detached
/// copy even when [changed] is false, so callers must use the flag rather than
/// identity comparison to decide whether the original provider path remains
/// bound to the adopted carrier.
enum SteganographyImageCarrierNormalizationAction {
  unchanged,
  strippedJpegTrailer,
  repairedOrientationMetadata,
  bakedOrientationToPng,
}

final class SteganographyImageCarrierNormalizationResult {
  const SteganographyImageCarrierNormalizationResult({
    required this.bytes,
    required this.changed,
    required this.action,
    this.outputExtension,
  });

  final Uint8List bytes;
  final bool changed;
  final SteganographyImageCarrierNormalizationAction action;
  final String? outputExtension;

  bool get orientationNormalized =>
      action ==
          SteganographyImageCarrierNormalizationAction
              .repairedOrientationMetadata ||
      action ==
          SteganographyImageCarrierNormalizationAction.bakedOrientationToPng;
}
