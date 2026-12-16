import '../domain/steganography_carrier_models.dart';
import '../domain/steganography_models.dart';

/// Common identity boundary implemented by every carrier operation port.
abstract interface class SteganographyCarrierCodecPort {
  SteganographyCarrierCodecId get codecId;
}

/// Bounded, content-based format probe. Implementations must not trust a file
/// extension and must account work against [request.budget].
abstract interface class SteganographyCarrierProbe<TSource>
    implements SteganographyCarrierCodecPort {
  Future<SteganographyCarrierProbeResult> probe(
    SteganographyCarrierProbeRequest<TSource> request,
  );
}

/// Capacity/quality/resource estimation without KDF or plaintext decoding.
abstract interface class SteganographyCarrierCapacityEstimator<TSource>
    implements SteganographyCarrierCodecPort {
  Future<SteganographyCarrierCapacityEstimate> estimateCapacity(
    SteganographyCarrierCapacityRequest<TSource> request,
  );
}

/// Embeds already prepared ciphertext and locator material. This port never
/// accepts a passphrase or performs payload/locator KDF work.
abstract interface class SteganographyCarrierEmbedder<TSource, TOutput>
    implements SteganographyCarrierCodecPort {
  Future<SteganographyCarrierEmbedOutcome<TOutput>> embed(
    SteganographyCarrierEmbedRequest<TSource> request,
  );
}

/// Extracts an authenticated-envelope candidate for the selected locator.
/// Plaintext remains unavailable until the existing AEAD decrypt stage passes.
abstract interface class SteganographyCarrierRevealer<TSource>
    implements SteganographyCarrierCodecPort {
  Future<SteganographyCarrierRevealOutcome> reveal(
    SteganographyCarrierRevealRequest<TSource> request,
  );
}

/// Clears only the slot located and authenticated by the supplied credential.
/// It does not promise physical erasure or removal of every robust copy.
abstract interface class SteganographyCarrierSanitizer<TSource, TOutput>
    implements SteganographyCarrierCodecPort {
  Future<SteganographyCarrierSanitizeOutcome<TOutput>> sanitize(
    SteganographyCarrierSanitizeRequest<TSource> request,
  );
}

final class SteganographyCarrierProbeRequest<TSource> {
  const SteganographyCarrierProbeRequest({
    required this.source,
    required this.budget,
    this.expectedMediaKind,
    this.extensionHint,
  });

  final TSource source;
  final SteganographyCarrierProbeBudget budget;
  final ToolboxSteganographyMediaKind? expectedMediaKind;

  /// Routing may use this only to prioritize probes; a successful result must
  /// still come from bounded content parsing.
  final String? extensionHint;
}

final class SteganographyCarrierCapacityRequest<TSource> {
  SteganographyCarrierCapacityRequest({
    required this.source,
    required this.probe,
    required this.layout,
  }) {
    _requireOperation(probe, SteganographyCarrierOperation.capacity);
    if (layout.dualLayer && probe.capabilities.maxPayloadLayers < 2) {
      throw ArgumentError('The probed carrier does not support two layers.');
    }
  }

  final TSource source;
  final SteganographyCarrierProbeMatch probe;
  final SteganographyCarrierPayloadLayout layout;
}

/// Borrowed staged material for a single or dual-layer embed. The request does
/// not own or wipe payload/locator objects; the orchestration layer retains
/// their existing `try/finally` lifetime responsibility.
final class SteganographyCarrierEmbedRequest<TSource> {
  factory SteganographyCarrierEmbedRequest.single({
    required TSource source,
    required SteganographyCarrierProbeMatch probe,
    required ToolboxSteganographyPreparedPayload payload,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyCarrierProtectionMode protectionMode,
    required bool allowCarrierOverwrite,
  }) {
    _requireOperation(probe, SteganographyCarrierOperation.embed);
    _validatePrimaryLayer(probe, locator);
    return SteganographyCarrierEmbedRequest._(
      source: source,
      probe: probe,
      primaryPayload: payload,
      primaryLocator: locator,
      hiddenPayload: null,
      hiddenLocator: null,
      protectionMode: protectionMode,
      allowCarrierOverwrite: allowCarrierOverwrite,
    );
  }

  factory SteganographyCarrierEmbedRequest.dual({
    required TSource source,
    required SteganographyCarrierProbeMatch probe,
    required ToolboxSteganographyPreparedPayload coverPayload,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedPayload hiddenPayload,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyCarrierProtectionMode protectionMode,
    required bool allowCarrierOverwrite,
  }) {
    _requireOperation(probe, SteganographyCarrierOperation.embed);
    _validatePrimaryLayer(probe, coverLocator);
    if (probe.capabilities.maxPayloadLayers < 2 ||
        !hiddenLocator.hiddenLayer ||
        hiddenLocator.mediaKind != probe.metadata.mediaKind ||
        hiddenLocator.mediaKind != coverLocator.mediaKind) {
      throw ArgumentError('Dual-layer carrier request is inconsistent.');
    }
    return SteganographyCarrierEmbedRequest._(
      source: source,
      probe: probe,
      primaryPayload: coverPayload,
      primaryLocator: coverLocator,
      hiddenPayload: hiddenPayload,
      hiddenLocator: hiddenLocator,
      protectionMode: protectionMode,
      allowCarrierOverwrite: allowCarrierOverwrite,
    );
  }

  const SteganographyCarrierEmbedRequest._({
    required this.source,
    required this.probe,
    required this.primaryPayload,
    required this.primaryLocator,
    required this.hiddenPayload,
    required this.hiddenLocator,
    required this.protectionMode,
    required this.allowCarrierOverwrite,
  });

  final TSource source;
  final SteganographyCarrierProbeMatch probe;
  final ToolboxSteganographyPreparedPayload primaryPayload;
  final ToolboxSteganographyPreparedLocator primaryLocator;
  final ToolboxSteganographyPreparedPayload? hiddenPayload;
  final ToolboxSteganographyPreparedLocator? hiddenLocator;
  final ToolboxSteganographyCarrierProtectionMode protectionMode;
  final bool allowCarrierOverwrite;

  bool get dualLayer => hiddenPayload != null;

  SteganographyCarrierPayloadLayout get layout {
    final hidden = hiddenPayload;
    return hidden == null
        ? SteganographyCarrierPayloadLayout.single(
            primaryBytes: primaryPayload.byteLength,
          )
        : SteganographyCarrierPayloadLayout.dual(
            coverBytes: primaryPayload.byteLength,
            hiddenBytes: hidden.byteLength,
          );
  }
}

final class SteganographyCarrierRevealRequest<TSource> {
  SteganographyCarrierRevealRequest({
    required this.source,
    required this.probe,
    required this.plan,
    required this.locator,
  }) {
    _requireOperation(probe, SteganographyCarrierOperation.reveal);
    _validatePreparedLocator(probe, plan, locator);
  }

  final TSource source;
  final SteganographyCarrierProbeMatch probe;
  final ToolboxSteganographyLocatorReadPlan plan;
  final ToolboxSteganographyPreparedLocator locator;
}

final class SteganographyCarrierSanitizeRequest<TSource> {
  SteganographyCarrierSanitizeRequest({
    required this.source,
    required this.probe,
    required this.plan,
    required this.locator,
  }) {
    _requireOperation(probe, SteganographyCarrierOperation.sanitize);
    _validatePreparedLocator(probe, plan, locator);
  }

  final TSource source;
  final SteganographyCarrierProbeMatch probe;
  final ToolboxSteganographyLocatorReadPlan plan;
  final ToolboxSteganographyPreparedLocator locator;
}

final class SteganographyCarrierEmbedOutcome<TOutput> {
  const SteganographyCarrierEmbedOutcome({
    required this.output,
    required this.report,
  });

  final TOutput output;
  final SteganographyCarrierProcessingReport report;
}

final class SteganographyCarrierRevealOutcome {
  SteganographyCarrierRevealOutcome({
    required this.codecId,
    required this.prepared,
    required this.detailCode,
  }) {
    if (detailCode.isEmpty) {
      throw ArgumentError.value(detailCode, 'detailCode');
    }
  }

  final SteganographyCarrierCodecId codecId;
  final ToolboxSteganographyPreparedReveal prepared;
  final String detailCode;
}

final class SteganographyCarrierSanitizeOutcome<TOutput> {
  SteganographyCarrierSanitizeOutcome({
    required this.output,
    required this.removed,
    required this.codecId,
    required this.outputProfile,
    required this.sourceBytes,
    required this.outputBytes,
    required this.detailCode,
  }) {
    if (sourceBytes < 0 || outputBytes < 0 || detailCode.isEmpty) {
      throw ArgumentError('Carrier sanitize outcome is invalid.');
    }
  }

  final TOutput output;
  final bool removed;
  final SteganographyCarrierCodecId codecId;
  final SteganographyCarrierOutputProfile outputProfile;
  final int sourceBytes;
  final int outputBytes;
  final String detailCode;
}

void _validatePrimaryLayer(
  SteganographyCarrierProbeMatch probe,
  ToolboxSteganographyPreparedLocator locator,
) {
  if (locator.hiddenLayer || locator.mediaKind != probe.metadata.mediaKind) {
    throw ArgumentError('Primary carrier layer is inconsistent.');
  }
}

void _requireOperation(
  SteganographyCarrierProbeMatch probe,
  SteganographyCarrierOperation operation,
) {
  if (!probe.capabilities.supports(operation)) {
    throw ArgumentError('The probed carrier does not support $operation.');
  }
}

void _validatePreparedLocator(
  SteganographyCarrierProbeMatch probe,
  ToolboxSteganographyLocatorReadPlan plan,
  ToolboxSteganographyPreparedLocator locator,
) {
  if (plan.mediaKind != probe.metadata.mediaKind ||
      locator.mediaKind != probe.metadata.mediaKind ||
      locator.locatorAlgorithm != plan.locatorAlgorithm ||
      locator.locatorStrength != plan.locatorStrength) {
    throw ArgumentError('Prepared carrier locator is inconsistent.');
  }
}
