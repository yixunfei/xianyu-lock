import '../../../services/authentication_attempt_limiter.dart';

final class SteganographyDecodeFailureStatus {
  const SteganographyDecodeFailureStatus({
    required this.locked,
    this.remaining,
    this.lockActivated = false,
  });

  final bool locked;
  final Duration? remaining;
  final bool lockActivated;
}

/// Persists bounded, escalating decode-failure state across app restarts.
final class SteganographyDecodeFailureTracker {
  SteganographyDecodeFailureTracker({
    this.errorWindow = const Duration(minutes: 5),
    Duration? lockDuration,
    this.errorLimit = 5,
    this.maxTrackedCarriers = 64,
    AuthenticationAttemptLimiter? limiter,
  }) : lockDuration = lockDuration ?? _defaultLockDurations.first,
       _limiter =
           limiter ??
           AuthenticationAttemptLimiter(
             namespace: 'steganography',
             policy: AuthenticationAttemptPolicy(
               failureLimit: errorLimit,
               failureWindow: errorWindow,
               lockDurations: lockDuration == null
                   ? _defaultLockDurations
                   : <Duration>[lockDuration],
               maximumRecords: maxTrackedCarriers,
             ),
           ) {
    if (errorWindow <= Duration.zero ||
        this.lockDuration <= Duration.zero ||
        errorLimit <= 0 ||
        maxTrackedCarriers <= 0) {
      throw ArgumentError('Decode failure tracker limits must be positive.');
    }
  }

  static const List<Duration> _defaultLockDurations = <Duration>[
    Duration(minutes: 5),
    Duration(minutes: 15),
    Duration(hours: 1),
    Duration(hours: 6),
    Duration(hours: 24),
  ];

  static final SteganographyDecodeFailureTracker shared =
      SteganographyDecodeFailureTracker();

  final Duration errorWindow;
  final Duration lockDuration;
  final int errorLimit;
  final int maxTrackedCarriers;
  final AuthenticationAttemptLimiter _limiter;

  Future<void> get ready => _limiter.ready;

  Duration? cachedRemainingForKey(String key, {DateTime? now}) =>
      _limiter.cachedRemainingForKey(key, now: now);

  Future<Duration?> remainingForKey(String key, {DateTime? now}) =>
      _limiter.remainingForKey(key, now: now);

  Future<void> registerSuccess(String key) => _limiter.registerSuccess(key);

  Future<SteganographyDecodeFailureStatus> registerFailure(
    String key, {
    DateTime? now,
  }) async {
    final status = await _limiter.registerFailure(key, now: now);
    return SteganographyDecodeFailureStatus(
      locked: status.locked,
      remaining: status.remaining,
      lockActivated: status.lockActivated,
    );
  }
}
