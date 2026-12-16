import 'steganography_carrier_models.dart';

/// Product-facing identity and hard ceilings for robust-video profile v1.
///
/// The byte-level framing and capacity arithmetic live in the Rust
/// `robust_video_wire` module so later signal/ECC stages share one native source
/// of truth. Declaring this profile does not make any platform backend usable.
abstract final class SteganographyRobustVideoProfileV1 {
  static const int wireVersion = 1;
  static const int wireProfileId = 1;
  static const int maximumPayloadBlockBytes = 64 * 1024;
  static const int maximumPayloadLayers = 1;
  static const Duration minimumDuration = Duration(seconds: 10);
  static const int minimumShortEdge = 480;
  static const int minimumLongEdge = 640;

  static const SteganographyCarrierCodecId codecId =
      SteganographyCarrierCodecId.robustMp4LumaQimV1;
  static const SteganographyCarrierSignalDomainId signalDomain =
      SteganographyCarrierSignalDomainId.videoLumaMidbandQim;
  static const SteganographyCarrierOutputProfileId outputProfileId =
      SteganographyCarrierOutputProfileId('mp4-h264-yuv420-aac-v1');

  static final SteganographyCarrierOutputProfile outputProfile =
      SteganographyCarrierOutputProfile(
        id: outputProfileId,
        format: const SteganographyCarrierFormatId('mp4'),
        extension: 'mp4',
        encodingLabel: 'MP4/H.264 8-bit YUV420/AAC',
        normalizesInput: true,
        lossy: true,
      );
}
