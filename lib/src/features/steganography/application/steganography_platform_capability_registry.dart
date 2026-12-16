import 'dart:async';

import '../domain/steganography_carrier_models.dart';
import '../domain/steganography_models.dart';
import '../domain/steganography_platform_capability_models.dart';
import 'steganography_platform_capability_ports.dart';

/// Aggregates independently replaceable runtime backend reporters.
///
/// Reporter failures are converted to explicit unavailable capabilities so a
/// UI query fails closed without losing healthy reports from other codecs.
final class SteganographyPlatformCapabilityRegistry
    implements SteganographyPlatformCapabilityProvider {
  factory SteganographyPlatformCapabilityRegistry(
    Iterable<SteganographyPlatformCodecCapabilityReporter> reporters, {
    int Function()? clockMicros,
    Duration defaultTimeout = const Duration(seconds: 2),
  }) {
    if (defaultTimeout <= Duration.zero) {
      throw ArgumentError.value(defaultTimeout, 'defaultTimeout');
    }
    final registrations = _buildRegistrations(reporters);
    return SteganographyPlatformCapabilityRegistry._(
      registrations,
      clockMicros ?? (() => DateTime.now().microsecondsSinceEpoch),
      defaultTimeout,
    );
  }

  const SteganographyPlatformCapabilityRegistry._(
    this._registrations,
    this._clockMicros,
    this._defaultTimeout,
  );

  final List<_ReporterRegistration> _registrations;
  final int Function() _clockMicros;
  final Duration _defaultTimeout;

  @override
  Future<SteganographyPlatformCapabilitySnapshot> report(
    SteganographyPlatformCapabilityRequest request,
  ) async {
    if (!request.platform.isTargetPlatform) {
      return SteganographyPlatformCapabilitySnapshot.unsupported();
    }
    final selected = _registrations
        .where(
          (registration) =>
              registration.supportedPlatforms.contains(request.platform),
        )
        .toList(growable: false);
    final deadline =
        request.deadlineEpochMicros ??
        _clockMicros() + _defaultTimeout.inMicroseconds;
    final effectiveRequest = SteganographyPlatformCapabilityRequest(
      platform: request.platform,
      deadlineEpochMicros: deadline,
    );
    final results = await Future.wait(
      selected.map(
        (registration) => _inspect(
          registration,
          request: effectiveRequest,
          deadlineEpochMicros: deadline,
        ),
      ),
    );
    final degraded = results.any((result) => result.degraded);
    return SteganographyPlatformCapabilitySnapshot(
      platform: request.platform,
      status: degraded
          ? SteganographyPlatformCapabilitySnapshotStatus.degraded
          : SteganographyPlatformCapabilitySnapshotStatus.ready,
      capabilities: results.map((result) => result.capability),
      detailCode: degraded ? 'platform-capability-report-degraded' : null,
    );
  }

  Future<_ReporterResult> _inspect(
    _ReporterRegistration registration, {
    required SteganographyPlatformCapabilityRequest request,
    required int deadlineEpochMicros,
  }) async {
    final remainingMicros = deadlineEpochMicros - _clockMicros();
    if (remainingMicros <= 0) {
      return registration.unavailable(
        request.platform,
        'platform-capability-deadline-expired',
      );
    }
    try {
      final capability = await registration.reporter
          .inspect(request)
          .timeout(Duration(microseconds: remainingMicros));
      if (_clockMicros() >= deadlineEpochMicros) {
        return registration.unavailable(
          request.platform,
          'platform-capability-deadline-expired',
        );
      }
      if (!registration.accepts(capability)) {
        return registration.unavailable(
          request.platform,
          'platform-capability-invalid-report',
        );
      }
      return _ReporterResult(capability: capability, degraded: false);
    } on Object {
      return registration.unavailable(
        request.platform,
        'platform-capability-reporter-failed',
      );
    }
  }
}

final class _ReporterRegistration {
  _ReporterRegistration(
    this.reporter, {
    required this.reporterId,
    required this.codecId,
    required this.backendId,
    required Set<ToolboxSteganographyMediaKind> mediaKinds,
    required Set<SteganographyRuntimePlatform> supportedPlatforms,
  }) : mediaKinds = Set.unmodifiable(mediaKinds),
       supportedPlatforms = Set.unmodifiable(supportedPlatforms);

  final SteganographyPlatformCodecCapabilityReporter reporter;
  final String reporterId;
  final SteganographyCarrierCodecId codecId;
  final SteganographyPlatformBackendId backendId;
  final Set<ToolboxSteganographyMediaKind> mediaKinds;
  final Set<SteganographyRuntimePlatform> supportedPlatforms;

  bool accepts(SteganographyPlatformCodecCapability capability) {
    return capability.codecId == codecId &&
        capability.backendId == backendId &&
        supportedPlatforms.contains(capability.platform) &&
        capability.mediaKinds.isNotEmpty &&
        mediaKinds.containsAll(capability.mediaKinds);
  }

  _ReporterResult unavailable(
    SteganographyRuntimePlatform platform,
    String detailCode,
  ) {
    return _ReporterResult(
      capability: SteganographyPlatformCodecCapability.unavailable(
        platform: platform,
        codecId: codecId,
        backendId: backendId,
        mediaKinds: mediaKinds,
        detailCode: detailCode,
      ),
      degraded: true,
    );
  }
}

final class _ReporterResult {
  const _ReporterResult({required this.capability, required this.degraded});

  final SteganographyPlatformCodecCapability capability;
  final bool degraded;
}

List<_ReporterRegistration> _buildRegistrations(
  Iterable<SteganographyPlatformCodecCapabilityReporter> reporters,
) {
  final registrations = <_ReporterRegistration>[];
  final reporterIds = <String>{};
  final codecPlatforms =
      <SteganographyCarrierCodecId, Set<SteganographyRuntimePlatform>>{};
  for (final reporter in reporters) {
    _validateReporter(reporter);
    if (!reporterIds.add(reporter.reporterId)) {
      throw ArgumentError('Duplicate platform capability reporter.');
    }
    final occupiedPlatforms = codecPlatforms.putIfAbsent(
      reporter.codecId,
      () => <SteganographyRuntimePlatform>{},
    );
    if (occupiedPlatforms.any(reporter.supportedPlatforms.contains)) {
      throw ArgumentError('Overlapping platform codec capability reporters.');
    }
    occupiedPlatforms.addAll(reporter.supportedPlatforms);
    registrations.add(
      _ReporterRegistration(
        reporter,
        reporterId: reporter.reporterId,
        codecId: reporter.codecId,
        backendId: reporter.backendId,
        mediaKinds: reporter.mediaKinds,
        supportedPlatforms: reporter.supportedPlatforms,
      ),
    );
  }
  registrations.sort(
    (left, right) => left.reporterId.compareTo(right.reporterId),
  );
  return List.unmodifiable(registrations);
}

void _validateReporter(SteganographyPlatformCodecCapabilityReporter reporter) {
  if (!RegExp(r'^[a-z0-9][a-z0-9._-]{0,95}$').hasMatch(reporter.reporterId) ||
      reporter.mediaKinds.isEmpty ||
      reporter.supportedPlatforms.isEmpty ||
      reporter.supportedPlatforms.any(
        (platform) => !platform.isTargetPlatform,
      )) {
    throw ArgumentError('Platform capability reporter is invalid.');
  }
}
