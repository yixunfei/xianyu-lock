import '../domain/steganography_carrier_models.dart';
import '../domain/steganography_models.dart';
import '../domain/steganography_platform_capability_models.dart';

final class SteganographyPlatformCapabilityRequest {
  SteganographyPlatformCapabilityRequest({
    required this.platform,
    this.deadlineEpochMicros,
  }) {
    final deadline = deadlineEpochMicros;
    if (deadline != null && deadline <= 0) {
      throw ArgumentError.value(deadline, 'deadlineEpochMicros');
    }
  }

  final SteganographyRuntimePlatform platform;
  final int? deadlineEpochMicros;
}

/// Runtime capability probe for exactly one carrier codec implementation.
///
/// Implementations may call a platform channel or inspect an in-process
/// backend, but must not parse a user-selected carrier or perform media work.
abstract interface class SteganographyPlatformCodecCapabilityReporter {
  String get reporterId;

  SteganographyCarrierCodecId get codecId;

  SteganographyPlatformBackendId get backendId;

  Set<ToolboxSteganographyMediaKind> get mediaKinds;

  Set<SteganographyRuntimePlatform> get supportedPlatforms;

  Future<SteganographyPlatformCodecCapability> inspect(
    SteganographyPlatformCapabilityRequest request,
  );
}

abstract interface class SteganographyPlatformCapabilityProvider {
  Future<SteganographyPlatformCapabilitySnapshot> report(
    SteganographyPlatformCapabilityRequest request,
  );
}
