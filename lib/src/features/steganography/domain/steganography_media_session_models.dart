import 'steganography_carrier_models.dart';

enum SteganographyMediaSessionOperation { capacity, embed, reveal, sanitize }

enum SteganographyMediaProgressPhase {
  preparing,
  decoding,
  transforming,
  encoding,
  finalizing,
}

enum SteganographyMediaSessionState {
  running,
  cancelling,
  succeeded,
  failed,
  cancelled,
  closed,
}

enum SteganographyOutputTransactionState {
  open,
  committing,
  committed,
  rollingBack,
  rolledBack,
}

/// Hard ceilings for one streaming media session.
///
/// These values describe file/session work rather than Dart heap admission.
/// A backend must keep decoded frames bounded by [maxDecodedFrameBytes] and
/// [maxInFlightFrames] instead of materializing a complete media file.
final class SteganographyMediaSessionBudget {
  SteganographyMediaSessionBudget({
    required this.maxSourceBytes,
    required this.maxOutputBytes,
    required this.maxTemporaryBytes,
    required this.maxDecodedFrameBytes,
    required this.maxInFlightFrames,
    required this.maxStructureEntries,
    this.deadlineEpochMicros,
  }) {
    _requirePositive(maxSourceBytes, 'maxSourceBytes');
    _requirePositive(maxOutputBytes, 'maxOutputBytes');
    _requirePositive(maxTemporaryBytes, 'maxTemporaryBytes');
    _requirePositive(maxDecodedFrameBytes, 'maxDecodedFrameBytes');
    _requirePositive(maxInFlightFrames, 'maxInFlightFrames');
    _requirePositive(maxStructureEntries, 'maxStructureEntries');
    if (maxTemporaryBytes < maxOutputBytes) {
      throw ArgumentError(
        'Temporary output budget cannot be smaller than final output budget.',
      );
    }
    final deadline = deadlineEpochMicros;
    if (deadline != null) {
      _requirePositive(deadline, 'deadlineEpochMicros');
    }
  }

  final int maxSourceBytes;
  final int maxOutputBytes;
  final int maxTemporaryBytes;
  final int maxDecodedFrameBytes;
  final int maxInFlightFrames;
  final int maxStructureEntries;
  final int? deadlineEpochMicros;

  void validateProbe(SteganographyCarrierProbeMatch probe) {
    if (probe.metadata.sourceBytes > maxSourceBytes ||
        probe.inspectedStructureEntries > maxStructureEntries) {
      throw StateError('Media session probe exceeds its resource budget.');
    }
  }

  void checkDeadline({int? nowEpochMicros}) {
    final deadline = deadlineEpochMicros;
    if (deadline != null &&
        (nowEpochMicros ?? DateTime.now().microsecondsSinceEpoch) >= deadline) {
      throw const SteganographyMediaSessionCancelledException(
        detailCode: 'media-session-deadline-expired',
      );
    }
  }
}

/// Monotonic progress snapshot emitted by a streaming backend.
final class SteganographyMediaProgress {
  SteganographyMediaProgress({
    required this.sequence,
    required this.phase,
    required this.completedUnits,
    required this.processedBytes,
    required this.detailCode,
    this.totalUnits,
    this.estimatedTotalBytes,
  }) {
    _requireNonNegative(sequence, 'sequence');
    _requireNonNegative(completedUnits, 'completedUnits');
    _requireNonNegative(processedBytes, 'processedBytes');
    final total = totalUnits;
    if (total != null && (total <= 0 || completedUnits > total)) {
      throw ArgumentError('Media progress unit counts are invalid.');
    }
    final estimatedBytes = estimatedTotalBytes;
    if (estimatedBytes != null &&
        (estimatedBytes <= 0 || processedBytes > estimatedBytes)) {
      throw ArgumentError('Media progress byte counts are invalid.');
    }
    if (detailCode.isEmpty) {
      throw ArgumentError.value(detailCode, 'detailCode');
    }
  }

  final int sequence;
  final SteganographyMediaProgressPhase phase;
  final int completedUnits;
  final int? totalUnits;
  final int processedBytes;
  final int? estimatedTotalBytes;
  final String detailCode;

  double? get fraction {
    final total = totalUnits;
    return total == null ? null : completedUnits / total;
  }
}

/// Stateful validator used at the application boundary before forwarding
/// backend progress to UI code.
final class SteganographyMediaProgressValidator {
  SteganographyMediaProgress? _last;

  SteganographyMediaProgress? get last => _last;

  void add(SteganographyMediaProgress progress) {
    final previous = _last;
    if (previous != null) {
      _validateProgressOrder(previous, progress);
    }
    _last = progress;
  }
}

/// Completion report written before the temporary output may be committed.
final class SteganographyMediaWriteReport {
  SteganographyMediaWriteReport.embed({
    required this.codecId,
    required this.outputProfile,
    required this.sourceBytes,
    required this.outputBytes,
    required this.detailCode,
    required this.capacity,
  }) : operation = SteganographyMediaSessionOperation.embed,
       removed = null {
    _validate();
  }

  SteganographyMediaWriteReport.sanitize({
    required this.codecId,
    required this.outputProfile,
    required this.sourceBytes,
    required this.outputBytes,
    required this.detailCode,
    required this.removed,
  }) : operation = SteganographyMediaSessionOperation.sanitize,
       capacity = null {
    _validate();
  }

  final SteganographyMediaSessionOperation operation;
  final SteganographyCarrierCodecId codecId;
  final SteganographyCarrierOutputProfile outputProfile;
  final int sourceBytes;
  final int outputBytes;
  final String detailCode;
  final SteganographyCarrierCapacityEstimate? capacity;
  final bool? removed;

  void _validate() {
    _requireNonNegative(sourceBytes, 'sourceBytes');
    _requireNonNegative(outputBytes, 'outputBytes');
    if (outputBytes == 0 || detailCode.isEmpty) {
      throw ArgumentError('Media write report is invalid.');
    }
    final capacityValue = capacity;
    if (operation == SteganographyMediaSessionOperation.embed &&
        (capacityValue == null || capacityValue.codecId != codecId)) {
      throw ArgumentError('Media embed report requires matching capacity.');
    }
  }
}

final class SteganographyMediaCommittedWrite<TOutput> {
  const SteganographyMediaCommittedWrite({
    required this.output,
    required this.report,
  });

  final TOutput output;
  final SteganographyMediaWriteReport report;
}

final class SteganographyOutputTransactionRequest {
  SteganographyOutputTransactionRequest({
    required this.operation,
    required this.codecId,
    required this.outputProfile,
    required this.maximumOutputBytes,
    required this.maximumTemporaryBytes,
  }) {
    if (operation != SteganographyMediaSessionOperation.embed &&
        operation != SteganographyMediaSessionOperation.sanitize) {
      throw ArgumentError('This media session does not create output.');
    }
    _requirePositive(maximumOutputBytes, 'maximumOutputBytes');
    _requirePositive(maximumTemporaryBytes, 'maximumTemporaryBytes');
    if (maximumTemporaryBytes < maximumOutputBytes) {
      throw ArgumentError('Output transaction budget is inconsistent.');
    }
  }

  final SteganographyMediaSessionOperation operation;
  final SteganographyCarrierCodecId codecId;
  final SteganographyCarrierOutputProfile outputProfile;
  final int maximumOutputBytes;
  final int maximumTemporaryBytes;
}

final class SteganographyMediaSessionCancelledException implements Exception {
  const SteganographyMediaSessionCancelledException({
    this.detailCode = 'media-session-cancelled',
  });

  final String detailCode;

  @override
  String toString() => 'Media session cancelled.';
}

final class SteganographyMediaSessionCleanupException implements Exception {
  const SteganographyMediaSessionCleanupException({
    required this.primaryError,
    required this.cleanupError,
  });

  final Object primaryError;
  final Object cleanupError;

  @override
  String toString() => 'Media session cleanup failed.';
}

void _validateProgressOrder(
  SteganographyMediaProgress previous,
  SteganographyMediaProgress current,
) {
  final phaseChanged = current.phase != previous.phase;
  if (current.sequence <= previous.sequence ||
      current.phase.index < previous.phase.index ||
      current.processedBytes < previous.processedBytes ||
      (!phaseChanged && current.completedUnits < previous.completedUnits) ||
      !_optionalTotalIsStable(previous.totalUnits, current.totalUnits) ||
      !_optionalTotalIsStable(
        previous.estimatedTotalBytes,
        current.estimatedTotalBytes,
      )) {
    throw StateError('Media session progress is not monotonic.');
  }
}

bool _optionalTotalIsStable(int? previous, int? current) {
  return previous == null || current == previous;
}

void _requirePositive(int value, String name) {
  if (value <= 0) {
    throw ArgumentError.value(value, name);
  }
}

void _requireNonNegative(int value, String name) {
  if (value < 0) {
    throw ArgumentError.value(value, name);
  }
}
