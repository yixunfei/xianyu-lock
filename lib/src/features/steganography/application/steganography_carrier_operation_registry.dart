import '../domain/steganography_carrier_models.dart';
import '../domain/steganography_models.dart';
import 'steganography_carrier_ports.dart';

/// Operation ports registered under one probed carrier codec identity.
///
/// Probe routing remains independently composable, while this registry binds
/// every post-probe operation to the exact codec that produced the match.
final class SteganographyCarrierOperationBackend<TSource, TOutput> {
  factory SteganographyCarrierOperationBackend({
    required SteganographyCarrierCapacityEstimator<TSource> capacityEstimator,
    required SteganographyCarrierEmbedder<TSource, TOutput> embedder,
    required SteganographyCarrierRevealer<TSource> revealer,
    required SteganographyCarrierSanitizer<TSource, TOutput> sanitizer,
    required Set<ToolboxSteganographyMediaKind> mediaKinds,
  }) {
    final codecId = capacityEstimator.codecId;
    if (mediaKinds.isEmpty ||
        embedder.codecId != codecId ||
        revealer.codecId != codecId ||
        sanitizer.codecId != codecId) {
      throw ArgumentError('Carrier operation backend is inconsistent.');
    }
    return SteganographyCarrierOperationBackend._(
      codecId: codecId,
      capacityEstimator: capacityEstimator,
      embedder: embedder,
      revealer: revealer,
      sanitizer: sanitizer,
      mediaKinds: Set<ToolboxSteganographyMediaKind>.unmodifiable(mediaKinds),
    );
  }

  const SteganographyCarrierOperationBackend._({
    required this.codecId,
    required this.capacityEstimator,
    required this.embedder,
    required this.revealer,
    required this.sanitizer,
    required this.mediaKinds,
  });

  final SteganographyCarrierCodecId codecId;
  final SteganographyCarrierCapacityEstimator<TSource> capacityEstimator;
  final SteganographyCarrierEmbedder<TSource, TOutput> embedder;
  final SteganographyCarrierRevealer<TSource> revealer;
  final SteganographyCarrierSanitizer<TSource, TOutput> sanitizer;
  final Set<ToolboxSteganographyMediaKind> mediaKinds;
}

/// Resolves post-probe operations by the codec identity returned by content
/// probing. Missing, mismatched, or forged identities fail closed.
final class SteganographyCarrierOperationRegistry<TSource, TOutput> {
  factory SteganographyCarrierOperationRegistry(
    Iterable<SteganographyCarrierOperationBackend<TSource, TOutput>> backends,
  ) {
    final byId =
        <
          SteganographyCarrierCodecId,
          SteganographyCarrierOperationBackend<TSource, TOutput>
        >{};
    for (final backend in backends) {
      if (byId.containsKey(backend.codecId)) {
        throw ArgumentError(
          'Duplicate carrier operation backend: ${backend.codecId}',
        );
      }
      byId[backend.codecId] = backend;
    }
    return SteganographyCarrierOperationRegistry._(Map.unmodifiable(byId));
  }

  const SteganographyCarrierOperationRegistry._(this._backendsById);

  final Map<
    SteganographyCarrierCodecId,
    SteganographyCarrierOperationBackend<TSource, TOutput>
  >
  _backendsById;

  List<SteganographyCarrierCodecId> get codecIds {
    final ids = _backendsById.keys.toList(growable: false)
      ..sort((left, right) => left.value.compareTo(right.value));
    return List<SteganographyCarrierCodecId>.unmodifiable(ids);
  }

  Future<SteganographyCarrierCapacityEstimate> estimateCapacity(
    SteganographyCarrierCapacityRequest<TSource> request,
  ) async {
    final backend = _backendFor(request.probe);
    final result = await backend.capacityEstimator.estimateCapacity(request);
    if (result.codecId != backend.codecId) {
      throw StateError('Carrier capacity backend changed codec identity.');
    }
    return result;
  }

  Future<SteganographyCarrierEmbedOutcome<TOutput>> embed(
    SteganographyCarrierEmbedRequest<TSource> request,
  ) async {
    final backend = _backendFor(request.probe);
    final result = await backend.embedder.embed(request);
    _validateProcessingReport(request.probe, result.report);
    return result;
  }

  Future<SteganographyCarrierRevealOutcome> reveal(
    SteganographyCarrierRevealRequest<TSource> request,
  ) async {
    final backend = _backendFor(request.probe);
    final result = await backend.revealer.reveal(request);
    if (result.codecId != backend.codecId) {
      result.prepared.wipe();
      throw StateError('Carrier reveal backend changed codec identity.');
    }
    return result;
  }

  Future<SteganographyCarrierSanitizeOutcome<TOutput>> sanitize(
    SteganographyCarrierSanitizeRequest<TSource> request,
  ) async {
    final backend = _backendFor(request.probe);
    final result = await backend.sanitizer.sanitize(request);
    if (result.codecId != backend.codecId ||
        result.outputProfile.id !=
            request.probe.capabilities.outputProfile?.id) {
      throw StateError('Carrier sanitize backend changed codec identity.');
    }
    return result;
  }

  SteganographyCarrierOperationBackend<TSource, TOutput> _backendFor(
    SteganographyCarrierProbeMatch probe,
  ) {
    final backend = _backendsById[probe.codecId];
    if (backend == null ||
        !backend.mediaKinds.contains(probe.metadata.mediaKind)) {
      throw StateError('No operation backend matches the carrier probe.');
    }
    return backend;
  }
}

void _validateProcessingReport(
  SteganographyCarrierProbeMatch probe,
  SteganographyCarrierProcessingReport report,
) {
  if (report.codecId != probe.codecId ||
      report.outputProfile.id != probe.capabilities.outputProfile?.id) {
    throw StateError('Carrier embed backend changed codec identity.');
  }
}
