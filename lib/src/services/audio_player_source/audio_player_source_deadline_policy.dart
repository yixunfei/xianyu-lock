import 'package:flutter/foundation.dart';

const int audioPlayerMaximumInMemoryAudioBytes = 32 * 1024 * 1024;
const Duration _maximumConfigurableAudioSourceDeadline = Duration(minutes: 2);

@immutable
final class AudioPlayerSourceDeadlinePolicy {
  const AudioPlayerSourceDeadlinePolicy({
    this.creationIdleTimeout = const Duration(seconds: 4),
    this.providerIdleTimeout = const Duration(seconds: 12),
    this.providerTotalTimeout = const Duration(seconds: 16),
    this.strategyIdleTimeout = const Duration(seconds: 15),
    this.strategyTotalTimeout = const Duration(seconds: 30),
    this.cancellationWaitTimeout = const Duration(milliseconds: 750),
    this.metadataIdleTimeout = const Duration(seconds: 2),
    this.metadataTotalTimeout = const Duration(seconds: 5),
    this.fileReadIdleTimeout = const Duration(seconds: 3),
    this.fileReadTotalTimeout = const Duration(seconds: 30),
  });

  final Duration creationIdleTimeout;
  final Duration providerIdleTimeout;
  final Duration providerTotalTimeout;
  final Duration strategyIdleTimeout;
  final Duration strategyTotalTimeout;
  final Duration cancellationWaitTimeout;
  final Duration metadataIdleTimeout;
  final Duration metadataTotalTimeout;
  final Duration fileReadIdleTimeout;
  final Duration fileReadTotalTimeout;
}

void validateAudioPlayerSourceDeadlinePolicy(
  AudioPlayerSourceDeadlinePolicy policy,
) {
  final values = <String, Duration>{
    'creationIdleTimeout': policy.creationIdleTimeout,
    'providerIdleTimeout': policy.providerIdleTimeout,
    'providerTotalTimeout': policy.providerTotalTimeout,
    'strategyIdleTimeout': policy.strategyIdleTimeout,
    'strategyTotalTimeout': policy.strategyTotalTimeout,
    'cancellationWaitTimeout': policy.cancellationWaitTimeout,
    'metadataIdleTimeout': policy.metadataIdleTimeout,
    'metadataTotalTimeout': policy.metadataTotalTimeout,
    'fileReadIdleTimeout': policy.fileReadIdleTimeout,
    'fileReadTotalTimeout': policy.fileReadTotalTimeout,
  };
  for (final entry in values.entries) {
    if (entry.value <= Duration.zero ||
        entry.value > _maximumConfigurableAudioSourceDeadline) {
      throw ArgumentError.value(
        entry.value,
        entry.key,
        'Must be positive and no more than '
        '$_maximumConfigurableAudioSourceDeadline.',
      );
    }
  }
}
