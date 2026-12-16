import 'steganography_carrier_models.dart';
import 'steganography_models.dart';

enum SteganographyRuntimePlatform {
  windows,
  android,
  ios,
  macos,
  unsupported;

  bool get isTargetPlatform => this != SteganographyRuntimePlatform.unsupported;
}

/// Open identifier for the implementation boundary that owns media work.
final class SteganographyPlatformBackendId {
  const SteganographyPlatformBackendId(this.value)
    : assert(value.length > 0 && value.length <= 96);

  static const dartBoundedBytes = SteganographyPlatformBackendId(
    'dart-bounded-bytes',
  );
  static const nativeRustCoefficient = SteganographyPlatformBackendId(
    'native-rust-coefficient',
  );
  static const androidMediaCodec = SteganographyPlatformBackendId(
    'android-media-codec',
  );
  static const appleAvFoundation = SteganographyPlatformBackendId(
    'apple-av-foundation',
  );
  static const windowsMediaFoundation = SteganographyPlatformBackendId(
    'windows-media-foundation',
  );

  final String value;

  @override
  bool operator ==(Object other) {
    return other is SteganographyPlatformBackendId && other.value == value;
  }

  @override
  int get hashCode => value.hashCode;

  @override
  String toString() => value;
}

/// Runtime truth for one codec on one host platform.
///
/// This report describes backend availability only. A content probe still has
/// to validate the selected source, and its decisions may only be narrowed by
/// this report, never expanded.
final class SteganographyPlatformCodecCapability {
  factory SteganographyPlatformCodecCapability({
    required SteganographyRuntimePlatform platform,
    required SteganographyCarrierCodecId codecId,
    required SteganographyPlatformBackendId backendId,
    required Set<ToolboxSteganographyMediaKind> mediaKinds,
    required Map<
      SteganographyCarrierOperation,
      SteganographyCarrierOperationSupport
    >
    operations,
    Set<SteganographyCarrierOutputProfileId> outputProfileIds = const {},
    int? maximumPayloadBytes,
  }) {
    if (!platform.isTargetPlatform || mediaKinds.isEmpty) {
      throw ArgumentError('Platform codec capability is invalid.');
    }
    _validateOperationMap(operations);
    if (maximumPayloadBytes != null && maximumPayloadBytes <= 0) {
      throw ArgumentError.value(maximumPayloadBytes, 'maximumPayloadBytes');
    }
    final writeSupported =
        operations[SteganographyCarrierOperation.embed]!.isSupported ||
        operations[SteganographyCarrierOperation.sanitize]!.isSupported;
    if (writeSupported && outputProfileIds.isEmpty) {
      throw ArgumentError(
        'A runtime write capability requires an output profile.',
      );
    }
    return SteganographyPlatformCodecCapability._(
      platform: platform,
      codecId: codecId,
      backendId: backendId,
      mediaKinds: Set.unmodifiable(mediaKinds),
      operations: Map.unmodifiable(operations),
      outputProfileIds: Set.unmodifiable(outputProfileIds),
      maximumPayloadBytes: maximumPayloadBytes,
    );
  }

  factory SteganographyPlatformCodecCapability.unavailable({
    required SteganographyRuntimePlatform platform,
    required SteganographyCarrierCodecId codecId,
    required SteganographyPlatformBackendId backendId,
    required Set<ToolboxSteganographyMediaKind> mediaKinds,
    required String detailCode,
  }) {
    if (detailCode.isEmpty) {
      throw ArgumentError.value(detailCode, 'detailCode');
    }
    return SteganographyPlatformCodecCapability(
      platform: platform,
      codecId: codecId,
      backendId: backendId,
      mediaKinds: mediaKinds,
      operations:
          <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
            for (final operation in SteganographyCarrierOperation.values)
              operation: SteganographyCarrierOperationSupport.unavailable(
                SteganographyCarrierUnavailableReason.platformUnavailable,
                detailCode: detailCode,
              ),
          },
    );
  }

  const SteganographyPlatformCodecCapability._({
    required this.platform,
    required this.codecId,
    required this.backendId,
    required this.mediaKinds,
    required this.operations,
    required this.outputProfileIds,
    required this.maximumPayloadBytes,
  });

  final SteganographyRuntimePlatform platform;
  final SteganographyCarrierCodecId codecId;
  final SteganographyPlatformBackendId backendId;
  final Set<ToolboxSteganographyMediaKind> mediaKinds;
  final Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>
  operations;
  final Set<SteganographyCarrierOutputProfileId> outputProfileIds;
  final int? maximumPayloadBytes;

  SteganographyCarrierOperationSupport supportFor(
    SteganographyCarrierOperation operation,
  ) => operations[operation]!;

  bool supports(SteganographyCarrierOperation operation) {
    return supportFor(operation).isSupported;
  }
}

enum SteganographyPlatformCapabilitySnapshotStatus {
  ready,
  degraded,
  unsupported,
}

/// Immutable aggregate consumed by application and presentation code.
final class SteganographyPlatformCapabilitySnapshot {
  factory SteganographyPlatformCapabilitySnapshot({
    required SteganographyRuntimePlatform platform,
    required SteganographyPlatformCapabilitySnapshotStatus status,
    required Iterable<SteganographyPlatformCodecCapability> capabilities,
    String? detailCode,
  }) {
    final unsupported = platform == SteganographyRuntimePlatform.unsupported;
    if (unsupported !=
        (status == SteganographyPlatformCapabilitySnapshotStatus.unsupported)) {
      throw ArgumentError('Platform snapshot status is inconsistent.');
    }
    if ((status == SteganographyPlatformCapabilitySnapshotStatus.degraded) !=
        (detailCode != null && detailCode.isNotEmpty)) {
      throw ArgumentError('Degraded snapshots require one stable detail code.');
    }
    final byId =
        <SteganographyCarrierCodecId, SteganographyPlatformCodecCapability>{};
    for (final capability in capabilities) {
      if (capability.platform != platform ||
          byId.containsKey(capability.codecId)) {
        throw ArgumentError('Platform snapshot codec reports are invalid.');
      }
      byId[capability.codecId] = capability;
    }
    if (unsupported && byId.isNotEmpty) {
      throw ArgumentError('Unsupported platforms cannot expose codecs.');
    }
    return SteganographyPlatformCapabilitySnapshot._(
      platform: platform,
      status: status,
      capabilitiesById: Map.unmodifiable(byId),
      detailCode: detailCode,
    );
  }

  factory SteganographyPlatformCapabilitySnapshot.unsupported() {
    return SteganographyPlatformCapabilitySnapshot(
      platform: SteganographyRuntimePlatform.unsupported,
      status: SteganographyPlatformCapabilitySnapshotStatus.unsupported,
      capabilities: const <SteganographyPlatformCodecCapability>[],
    );
  }

  const SteganographyPlatformCapabilitySnapshot._({
    required this.platform,
    required this.status,
    required this.capabilitiesById,
    required this.detailCode,
  });

  final SteganographyRuntimePlatform platform;
  final SteganographyPlatformCapabilitySnapshotStatus status;
  final Map<SteganographyCarrierCodecId, SteganographyPlatformCodecCapability>
  capabilitiesById;
  final String? detailCode;

  List<SteganographyCarrierCodecId> get codecIds {
    final result = capabilitiesById.keys.toList(growable: false)
      ..sort((left, right) => left.value.compareTo(right.value));
    return List.unmodifiable(result);
  }

  SteganographyPlatformCodecCapability? capabilityFor(
    SteganographyCarrierCodecId codecId,
  ) => capabilitiesById[codecId];
}

void _validateOperationMap(
  Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>
  operations,
) {
  if (operations.length != SteganographyCarrierOperation.values.length ||
      !operations.keys.toSet().containsAll(
        SteganographyCarrierOperation.values,
      )) {
    throw ArgumentError(
      'Every runtime carrier operation requires an explicit decision.',
    );
  }
}
