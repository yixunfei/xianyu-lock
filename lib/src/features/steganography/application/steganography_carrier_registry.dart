import '../domain/steganography_carrier_models.dart';
import '../domain/steganography_models.dart';
import 'steganography_carrier_ports.dart';

/// One codec probe registration. Extension hints influence order only; the
/// probe still has to recognize and validate source content.
final class SteganographyCarrierProbeRegistration<TSource> {
  factory SteganographyCarrierProbeRegistration({
    required SteganographyCarrierProbe<TSource> probe,
    required Set<ToolboxSteganographyMediaKind> mediaKinds,
    Set<String> extensionHints = const <String>{},
    int priority = 100,
  }) {
    if (mediaKinds.isEmpty || priority < 0) {
      throw ArgumentError('Carrier probe registration is invalid.');
    }
    final normalizedHints = <String>{};
    for (final hint in extensionHints) {
      final normalized = _normalizeExtension(hint);
      if (normalized == null) {
        throw ArgumentError.value(hint, 'extensionHints');
      }
      normalizedHints.add(normalized);
    }
    return SteganographyCarrierProbeRegistration._(
      probe: probe,
      mediaKinds: Set.unmodifiable(mediaKinds),
      extensionHints: Set.unmodifiable(normalizedHints),
      priority: priority,
    );
  }

  const SteganographyCarrierProbeRegistration._({
    required this.probe,
    required this.mediaKinds,
    required this.extensionHints,
    required this.priority,
  });

  final SteganographyCarrierProbe<TSource> probe;
  final Set<ToolboxSteganographyMediaKind> mediaKinds;
  final Set<String> extensionHints;
  final int priority;

  SteganographyCarrierCodecId get codecId => probe.codecId;
}

sealed class SteganographyCarrierRoutingResult {
  const SteganographyCarrierRoutingResult({
    required this.attemptedCodecIds,
    required this.inspectedBytes,
    required this.inspectedStructureEntries,
  });

  final List<SteganographyCarrierCodecId> attemptedCodecIds;
  final int inspectedBytes;
  final int inspectedStructureEntries;
}

final class SteganographyCarrierRoutingMatch
    extends SteganographyCarrierRoutingResult {
  const SteganographyCarrierRoutingMatch({
    required super.attemptedCodecIds,
    required super.inspectedBytes,
    required super.inspectedStructureEntries,
    required this.match,
  });

  final SteganographyCarrierProbeMatch match;
}

final class SteganographyCarrierRoutingNoMatch
    extends SteganographyCarrierRoutingResult {
  const SteganographyCarrierRoutingNoMatch({
    required super.attemptedCodecIds,
    required super.inspectedBytes,
    required super.inspectedStructureEntries,
  });
}

final class SteganographyCarrierRoutingRejection
    extends SteganographyCarrierRoutingResult {
  const SteganographyCarrierRoutingRejection({
    required super.attemptedCodecIds,
    required super.inspectedBytes,
    required super.inspectedStructureEntries,
    required this.reason,
    required this.detailCode,
    this.backendRejection,
  });

  final SteganographyCarrierUnavailableReason reason;
  final String detailCode;
  final SteganographyCarrierProbeRejection? backendRejection;
}

/// Ordered registry for bounded content probes.
///
/// A recognized rejection stops fallback, preventing malformed content from
/// being reinterpreted by a more permissive codec. Only a true no-match may
/// continue to the next registration.
final class SteganographyCarrierCodecRegistry<TSource> {
  factory SteganographyCarrierCodecRegistry(
    Iterable<SteganographyCarrierProbeRegistration<TSource>> registrations, {
    int Function()? clockMicros,
  }) {
    final copied =
        List<SteganographyCarrierProbeRegistration<TSource>>.unmodifiable(
          registrations,
        );
    final ids = <SteganographyCarrierCodecId>{};
    for (final registration in copied) {
      if (!ids.add(registration.codecId)) {
        throw ArgumentError(
          'Duplicate carrier codec id: ${registration.codecId}',
        );
      }
    }
    return SteganographyCarrierCodecRegistry._(
      copied,
      clockMicros ?? (() => DateTime.now().microsecondsSinceEpoch),
    );
  }

  const SteganographyCarrierCodecRegistry._(
    this.registrations,
    this._clockMicros,
  );

  final List<SteganographyCarrierProbeRegistration<TSource>> registrations;
  final int Function() _clockMicros;

  List<SteganographyCarrierCodecId> get codecIds {
    return List<SteganographyCarrierCodecId>.unmodifiable(
      registrations.map((registration) => registration.codecId),
    );
  }

  Future<SteganographyCarrierRoutingResult> probe(
    SteganographyCarrierProbeRequest<TSource> request,
  ) async {
    final candidates = _orderedCandidates(request);
    final attempts = <SteganographyCarrierCodecId>[];
    var inspectedBytes = 0;
    var inspectedEntries = 0;
    for (final registration in candidates) {
      if (_deadlineExpired(request.budget.deadlineEpochMicros)) {
        return _budgetRejection(attempts, inspectedBytes, inspectedEntries);
      }
      final remainingBytes = request.budget.maxBytesToInspect - inspectedBytes;
      final remainingEntries =
          request.budget.maxStructureEntries - inspectedEntries;
      if (remainingBytes <= 0 || remainingEntries <= 0) {
        return _budgetRejection(attempts, inspectedBytes, inspectedEntries);
      }
      final result = await registration.probe.probe(
        _requestWithRemainingBudget(
          request,
          remainingBytes: remainingBytes,
          remainingEntries: remainingEntries,
        ),
      );
      if (result.codecId != registration.codecId) {
        throw StateError('Carrier probe returned another codec identity.');
      }
      attempts.add(registration.codecId);
      if (result.inspectedBytes > remainingBytes ||
          result.inspectedStructureEntries > remainingEntries) {
        return _budgetRejection(attempts, inspectedBytes, inspectedEntries);
      }
      inspectedBytes += result.inspectedBytes;
      inspectedEntries += result.inspectedStructureEntries;
      if (_deadlineExpired(request.budget.deadlineEpochMicros)) {
        return _budgetRejection(attempts, inspectedBytes, inspectedEntries);
      }
      if (result is SteganographyCarrierProbeMatch) {
        return SteganographyCarrierRoutingMatch(
          attemptedCodecIds: List.unmodifiable(attempts),
          inspectedBytes: inspectedBytes,
          inspectedStructureEntries: inspectedEntries,
          match: result,
        );
      }
      if (result is SteganographyCarrierProbeRejection) {
        return SteganographyCarrierRoutingRejection(
          attemptedCodecIds: List.unmodifiable(attempts),
          inspectedBytes: inspectedBytes,
          inspectedStructureEntries: inspectedEntries,
          reason: result.reason,
          detailCode: result.detailCode ?? 'carrier-probe-rejected',
          backendRejection: result,
        );
      }
    }
    return SteganographyCarrierRoutingNoMatch(
      attemptedCodecIds: List.unmodifiable(attempts),
      inspectedBytes: inspectedBytes,
      inspectedStructureEntries: inspectedEntries,
    );
  }

  List<SteganographyCarrierProbeRegistration<TSource>> _orderedCandidates(
    SteganographyCarrierProbeRequest<TSource> request,
  ) {
    final expectedKind = request.expectedMediaKind;
    final extension = _normalizeExtension(request.extensionHint);
    final candidates = registrations
        .where(
          (registration) =>
              expectedKind == null ||
              registration.mediaKinds.contains(expectedKind),
        )
        .toList(growable: false);
    candidates.sort((left, right) {
      final leftHint =
          extension != null && left.extensionHints.contains(extension);
      final rightHint =
          extension != null && right.extensionHints.contains(extension);
      if (leftHint != rightHint) {
        return leftHint ? -1 : 1;
      }
      final priorityOrder = left.priority.compareTo(right.priority);
      return priorityOrder != 0
          ? priorityOrder
          : left.codecId.value.compareTo(right.codecId.value);
    });
    return candidates;
  }

  bool _deadlineExpired(int? deadlineEpochMicros) {
    return deadlineEpochMicros != null && _clockMicros() >= deadlineEpochMicros;
  }
}

SteganographyCarrierProbeRequest<TSource> _requestWithRemainingBudget<TSource>(
  SteganographyCarrierProbeRequest<TSource> request, {
  required int remainingBytes,
  required int remainingEntries,
}) {
  return SteganographyCarrierProbeRequest<TSource>(
    source: request.source,
    expectedMediaKind: request.expectedMediaKind,
    extensionHint: request.extensionHint,
    budget: SteganographyCarrierProbeBudget(
      maxBytesToInspect: remainingBytes,
      maxStructureEntries: remainingEntries,
      maxExpandedBytes: request.budget.maxExpandedBytes,
      deadlineEpochMicros: request.budget.deadlineEpochMicros,
    ),
  );
}

SteganographyCarrierRoutingRejection _budgetRejection(
  List<SteganographyCarrierCodecId> attempts,
  int inspectedBytes,
  int inspectedEntries,
) {
  return SteganographyCarrierRoutingRejection(
    attemptedCodecIds: List.unmodifiable(attempts),
    inspectedBytes: inspectedBytes,
    inspectedStructureEntries: inspectedEntries,
    reason: SteganographyCarrierUnavailableReason.resourceLimit,
    detailCode: 'carrier-probe-budget-exceeded',
  );
}

String? _normalizeExtension(String? value) {
  if (value == null) {
    return null;
  }
  var normalized = value.trim().toLowerCase();
  while (normalized.startsWith('.')) {
    normalized = normalized.substring(1);
  }
  if (normalized.isEmpty ||
      normalized.length > 16 ||
      !RegExp(r'^[a-z0-9]+$').hasMatch(normalized)) {
    return null;
  }
  return normalized;
}
