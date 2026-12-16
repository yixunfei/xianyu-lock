import '../../application/steganography_platform_capability_ports.dart';
import '../../domain/steganography_carrier_models.dart';
import '../../domain/steganography_models.dart';
import '../../domain/steganography_platform_capability_models.dart';
import '../../domain/steganography_robust_video_profile.dart';

/// Explicit fail-closed report for a robust-video platform adapter that has
/// not passed its implementation and native validation gates.
final class SteganographyUnavailableRobustVideoCapabilityReporter
    implements SteganographyPlatformCodecCapabilityReporter {
  SteganographyUnavailableRobustVideoCapabilityReporter({
    required this.reporterId,
    required SteganographyRuntimePlatform platform,
    required this.backendId,
    required this.detailCode,
  }) : supportedPlatforms = <SteganographyRuntimePlatform>{platform} {
    if (!platform.isTargetPlatform || detailCode.isEmpty) {
      throw ArgumentError('Unavailable robust-video reporter is invalid.');
    }
  }

  @override
  final String reporterId;

  @override
  SteganographyCarrierCodecId get codecId =>
      SteganographyRobustVideoProfileV1.codecId;

  @override
  final SteganographyPlatformBackendId backendId;

  final String detailCode;

  @override
  Set<ToolboxSteganographyMediaKind> get mediaKinds =>
      const <ToolboxSteganographyMediaKind>{
        ToolboxSteganographyMediaKind.video,
      };

  @override
  final Set<SteganographyRuntimePlatform> supportedPlatforms;

  @override
  Future<SteganographyPlatformCodecCapability> inspect(
    SteganographyPlatformCapabilityRequest request,
  ) async {
    if (!supportedPlatforms.contains(request.platform)) {
      throw StateError('Robust-video reporter used on another platform.');
    }
    return SteganographyPlatformCodecCapability.unavailable(
      platform: request.platform,
      codecId: codecId,
      backendId: backendId,
      mediaKinds: mediaKinds,
      detailCode: detailCode,
    );
  }
}
