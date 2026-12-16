import '../../application/steganography_platform_capability_ports.dart';
import '../../domain/steganography_carrier_models.dart';
import '../../domain/steganography_models.dart';
import '../../domain/steganography_platform_capability_models.dart';
import '../../domain/steganography_robust_video_profile.dart';
import 'android_media_channel.dart';

/// Reports the Android robust-video operations backed by MediaCodec and Rust.
final class SteganographyAndroidMediaCapabilityReporter
    implements SteganographyPlatformCodecCapabilityReporter {
  SteganographyAndroidMediaCapabilityReporter({
    SteganographyAndroidMediaChannel? channel,
  }) : _channel = channel ?? SteganographyAndroidMediaChannel();

  final SteganographyAndroidMediaChannel _channel;

  @override
  String get reporterId => 'android-robust-video-media-stack-v1';

  @override
  SteganographyCarrierCodecId get codecId =>
      SteganographyRobustVideoProfileV1.codecId;

  @override
  SteganographyPlatformBackendId get backendId =>
      SteganographyPlatformBackendId.androidMediaCodec;

  @override
  Set<ToolboxSteganographyMediaKind> get mediaKinds =>
      const <ToolboxSteganographyMediaKind>{
        ToolboxSteganographyMediaKind.video,
      };

  @override
  Set<SteganographyRuntimePlatform> get supportedPlatforms =>
      const <SteganographyRuntimePlatform>{
        SteganographyRuntimePlatform.android,
      };

  @override
  Future<SteganographyPlatformCodecCapability> inspect(
    SteganographyPlatformCapabilityRequest request,
  ) async {
    if (request.platform != SteganographyRuntimePlatform.android) {
      throw StateError('Android media reporter used on another platform.');
    }
    final capabilities = await _channel.inspectCapabilities(
      deadlineEpochMicros: request.deadlineEpochMicros,
    );
    if (!capabilities.supportsInputDecode ||
        !capabilities.supportsOutputStack) {
      return SteganographyPlatformCodecCapability.unavailable(
        platform: request.platform,
        codecId: codecId,
        backendId: backendId,
        mediaKinds: mediaKinds,
        detailCode: capabilities.detailCode,
      );
    }
    return SteganographyPlatformCodecCapability(
      platform: request.platform,
      codecId: codecId,
      backendId: backendId,
      mediaKinds: mediaKinds,
      operations:
          const <
            SteganographyCarrierOperation,
            SteganographyCarrierOperationSupport
          >{
            SteganographyCarrierOperation.capacity:
                SteganographyCarrierOperationSupport.supported(),
            SteganographyCarrierOperation.embed:
                SteganographyCarrierOperationSupport.supported(),
            SteganographyCarrierOperation.reveal:
                SteganographyCarrierOperationSupport.unavailable(
                  SteganographyCarrierUnavailableReason.policyDisabled,
                  detailCode: 'robust-video-android-reveal-incomplete',
                ),
            SteganographyCarrierOperation.sanitize:
                SteganographyCarrierOperationSupport.unavailable(
                  SteganographyCarrierUnavailableReason.policyDisabled,
                  detailCode: 'robust-video-sanitize-unsupported',
                ),
          },
      outputProfileIds: <SteganographyCarrierOutputProfileId>{
        SteganographyRobustVideoProfileV1.outputProfileId,
      },
      maximumPayloadBytes:
          SteganographyRobustVideoProfileV1.maximumPayloadBlockBytes,
    );
  }
}
