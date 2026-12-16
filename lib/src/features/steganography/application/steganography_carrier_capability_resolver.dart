import '../domain/steganography_carrier_models.dart';
import '../domain/steganography_platform_capability_models.dart';
import 'steganography_carrier_registry.dart';

/// Narrows content-probe decisions with a runtime backend snapshot.
///
/// Source-specific rejections always win. Runtime reports can remove support
/// or lower a payload ceiling, but can never enable an operation rejected by
/// the content probe.
abstract final class SteganographyCarrierCapabilityResolver {
  static SteganographyCarrierRoutingResult resolve(
    SteganographyCarrierRoutingResult routing,
    SteganographyPlatformCapabilitySnapshot snapshot,
  ) {
    if (routing is! SteganographyCarrierRoutingMatch) {
      return routing;
    }
    final match = routing.match;
    final resolvedMatch = SteganographyCarrierProbeMatch(
      codecId: match.codecId,
      inspectedBytes: match.inspectedBytes,
      inspectedStructureEntries: match.inspectedStructureEntries,
      metadata: match.metadata,
      capabilities: _resolveCapabilities(match, snapshot),
    );
    return SteganographyCarrierRoutingMatch(
      attemptedCodecIds: routing.attemptedCodecIds,
      inspectedBytes: routing.inspectedBytes,
      inspectedStructureEntries: routing.inspectedStructureEntries,
      match: resolvedMatch,
    );
  }

  static SteganographyCarrierCapabilities _resolveCapabilities(
    SteganographyCarrierProbeMatch match,
    SteganographyPlatformCapabilitySnapshot snapshot,
  ) {
    final source = match.capabilities;
    final runtime = snapshot.capabilityFor(match.codecId);
    final operations =
        <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
          for (final operation in SteganographyCarrierOperation.values)
            operation: _resolveOperation(
              operation,
              source: source,
              runtime: runtime,
              mediaKindMatches:
                  runtime?.mediaKinds.contains(match.metadata.mediaKind) ??
                  false,
            ),
        };
    return SteganographyCarrierCapabilities(
      codecId: source.codecId,
      mediaKind: source.mediaKind,
      operations: operations,
      maxPayloadLayers: source.maxPayloadLayers,
      signalDomain: source.signalDomain,
      robustness: source.robustness,
      outputProfile: source.outputProfile,
      maximumPayloadBytes: _narrowMaximumPayloadBytes(
        source.maximumPayloadBytes,
        runtime?.maximumPayloadBytes,
      ),
    );
  }
}

SteganographyCarrierOperationSupport _resolveOperation(
  SteganographyCarrierOperation operation, {
  required SteganographyCarrierCapabilities source,
  required SteganographyPlatformCodecCapability? runtime,
  required bool mediaKindMatches,
}) {
  final sourceSupport = source.supportFor(operation);
  if (!sourceSupport.isSupported) {
    return sourceSupport;
  }
  if (runtime == null || !mediaKindMatches) {
    return const SteganographyCarrierOperationSupport.unavailable(
      SteganographyCarrierUnavailableReason.platformUnavailable,
      detailCode: 'platform-carrier-backend-unavailable',
    );
  }
  final runtimeSupport = runtime.supportFor(operation);
  if (!runtimeSupport.isSupported) {
    return runtimeSupport;
  }
  if (_writesOutput(operation) && !_supportsOutputProfile(source, runtime)) {
    return const SteganographyCarrierOperationSupport.unavailable(
      SteganographyCarrierUnavailableReason.platformUnavailable,
      detailCode: 'platform-output-profile-unavailable',
    );
  }
  return const SteganographyCarrierOperationSupport.supported();
}

bool _writesOutput(SteganographyCarrierOperation operation) {
  return operation == SteganographyCarrierOperation.embed ||
      operation == SteganographyCarrierOperation.sanitize;
}

bool _supportsOutputProfile(
  SteganographyCarrierCapabilities source,
  SteganographyPlatformCodecCapability runtime,
) {
  final outputProfile = source.outputProfile;
  return outputProfile != null &&
      runtime.outputProfileIds.contains(outputProfile.id);
}

int? _narrowMaximumPayloadBytes(int? source, int? runtime) {
  if (source == null) {
    return runtime;
  }
  if (runtime == null) {
    return source;
  }
  return source < runtime ? source : runtime;
}
