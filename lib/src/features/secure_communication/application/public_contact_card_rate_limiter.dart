/// Process-level anti-abuse rate limiting for public contact card ingress.
///
/// The limiter is a fail-closed, in-memory fixed-window counter. It never
/// throws for over-limit traffic; callers receive an explicit
/// [PublicContactCardRateLimitDecision.limited] verdict and must reject the
/// operation before any reservation/burn state changes. Buckets are keyed by
/// [PublicContactCardRateLimitOperation] and an optional operator key; the
/// local card flow has no remote identity, so the production default uses a
/// single process-wide bucket per operation.
///
/// The limiter state is deliberately process-local and never persisted:
/// surviving device reboot preemption/exhaustion acceptance remains a
/// real-device task (see the F-012 evidence document).
library;

/// Ingress operations that share the abuse surface. `pull` and `consume`
/// stay in separate buckets so either side of the provider-read boundary can
/// be tightened independently; both are still bounded per window.
enum PublicContactCardRateLimitOperation { reserve, pull, consume }

/// Verdict of a single rate-limit admission check. [retryAfter] is only
/// meaningful when [limited] is true and reports when the current window
/// resets; callers must not treat it as a promise of admission.
final class PublicContactCardRateLimitDecision {
  const PublicContactCardRateLimitDecision._({
    required this.limited,
    required this.retryAfter,
  });

  final bool limited;
  final Duration retryAfter;
}

/// Policy for one operation bucket: at most [maximumAttempts] admissions per
/// [window]. Both values are construction-validated against hard bounds so a
/// configuration mistake cannot silently open the floodgates.
final class PublicContactCardRateLimitPolicy {
  // Not const: the constructor body validates against hard bounds.
  PublicContactCardRateLimitPolicy({
    required this.window,
    required this.maximumAttempts,
  }) {
    if (window <= Duration.zero ||
        window > PublicContactCardRateLimiter.maximumWindow) {
      throw ArgumentError.value(window, 'window');
    }
    if (maximumAttempts <= 0 ||
        maximumAttempts >
            PublicContactCardRateLimiter.maximumAttemptsPerBucket) {
      throw ArgumentError.value(maximumAttempts, 'maximumAttempts');
    }
  }

  final Duration window;
  final int maximumAttempts;
}

/// Contract for public-card ingress rate limiters. Custom implementations
/// (shared stores, metrics-wrapped variants) may implement this interface;
/// the executor treats a throwing limiter as fail-closed.
abstract interface class PublicContactCardRateLimiter {
  factory PublicContactCardRateLimiter({
    required Map<
      PublicContactCardRateLimitOperation,
      PublicContactCardRateLimitPolicy
    >
    policies,
    DateTime Function()? clock,
  }) = MemoryPublicContactCardRateLimiter;

  /// Default production防线：reserve 每桶 10 次/10 分钟，pull/consume 各 30 次
  /// /10 分钟（consume 与 pull 独立桶）。本地入口没有可验证的远端身份，因此
  /// 生产默认全部落在进程级全局桶上。
  factory PublicContactCardRateLimiter.productionDefaults({
    DateTime Function()? clock,
  }) => clock == null ? _productionLimiter : _newProductionLimiter(clock);

  static final PublicContactCardRateLimiter _productionLimiter =
      _newProductionLimiter(null);

  static PublicContactCardRateLimiter _newProductionLimiter(
    DateTime Function()? clock,
  ) => PublicContactCardRateLimiter(
    clock: clock,
    policies: {
      PublicContactCardRateLimitOperation.reserve:
          PublicContactCardRateLimitPolicy(
            window: const Duration(minutes: 10),
            maximumAttempts: 10,
          ),
      PublicContactCardRateLimitOperation.pull:
          PublicContactCardRateLimitPolicy(
            window: const Duration(minutes: 10),
            maximumAttempts: 30,
          ),
      PublicContactCardRateLimitOperation.consume:
          PublicContactCardRateLimitPolicy(
            window: const Duration(minutes: 10),
            maximumAttempts: 30,
          ),
    },
  );

  /// Hard construction bounds. A window above one hour or a bucket above ten
  /// thousand attempts is treated as a configuration error, not a wider net.
  static const Duration maximumWindow = Duration(seconds: 3600);
  static const int maximumAttemptsPerBucket = 10000;
  static const int maximumBuckets = 256;
  static const int maximumOperatorKeyCharacters = 128;

  /// Operator bucket used when the caller has no authenticated identity.
  static const String globalOperatorKey = '';

  /// Checks whether one [operation] attempt by [operatorKey] is admitted.
  /// An admitted attempt consumes one unit of the current window; a limited
  /// attempt consumes nothing and changes no bucket state. Operations without
  /// a configured policy fail closed.
  PublicContactCardRateLimitDecision check(
    PublicContactCardRateLimitOperation operation, {
    String operatorKey = globalOperatorKey,
  });
}

/// Fixed-window, per-(operation, operator) counter with an injectable
/// monotonic clock. All methods are synchronous and total: over-limit checks
/// return a decision instead of throwing, and clock anomalies fail closed
/// (treated as limited).
final class MemoryPublicContactCardRateLimiter
    implements PublicContactCardRateLimiter {
  MemoryPublicContactCardRateLimiter({
    required Map<
      PublicContactCardRateLimitOperation,
      PublicContactCardRateLimitPolicy
    >
    policies,
    DateTime Function()? clock,
  }) : _clock = clock ?? _monotonicClock() {
    if (policies.isEmpty) {
      throw ArgumentError.value(policies, 'policies', 'must not be empty');
    }
    // Copy to detach from caller mutation; each policy already self-validates.
    _policies =
        Map<
          PublicContactCardRateLimitOperation,
          PublicContactCardRateLimitPolicy
        >.unmodifiable(policies);
  }

  final DateTime Function() _clock;
  DateTime? _lastObserved;
  late final Map<
    PublicContactCardRateLimitOperation,
    PublicContactCardRateLimitPolicy
  >
  _policies;
  final Map<_BucketKey, _FixedWindowBucket> _buckets =
      <_BucketKey, _FixedWindowBucket>{};

  @override
  PublicContactCardRateLimitDecision check(
    PublicContactCardRateLimitOperation operation, {
    String operatorKey = PublicContactCardRateLimiter.globalOperatorKey,
  }) {
    final policy = _policies[operation];
    if (policy == null ||
        operatorKey.length >
            PublicContactCardRateLimiter.maximumOperatorKeyCharacters) {
      return const PublicContactCardRateLimitDecision._(
        limited: true,
        retryAfter: Duration.zero,
      );
    }
    final DateTime now;
    try {
      now = _clock();
    } on Object {
      // A broken clock must not open the gate.
      return const PublicContactCardRateLimitDecision._(
        limited: true,
        retryAfter: Duration.zero,
      );
    }
    if (_lastObserved != null && now.isBefore(_lastObserved!)) {
      return PublicContactCardRateLimitDecision._(
        limited: true,
        retryAfter: policy.window,
      );
    }
    _lastObserved = now;
    final key = _BucketKey(operation, operatorKey);
    if (!_buckets.containsKey(key) &&
        _buckets.length >= PublicContactCardRateLimiter.maximumBuckets) {
      _buckets.removeWhere(
        (key, bucket) =>
            now.difference(bucket.windowStartedAt) >=
            _policies[key.operation]!.window,
      );
      if (_buckets.length >= PublicContactCardRateLimiter.maximumBuckets) {
        return PublicContactCardRateLimitDecision._(
          limited: true,
          retryAfter: policy.window,
        );
      }
    }
    final bucket = _buckets.putIfAbsent(
      key,
      () => _FixedWindowBucket(windowStartedAt: now, count: 0),
    );
    final elapsed = now.difference(bucket.windowStartedAt);
    if (elapsed >= policy.window) {
      bucket
        ..windowStartedAt = now
        ..count = 0;
    }
    if (bucket.count >= policy.maximumAttempts) {
      final retryAfter = policy.window - now.difference(bucket.windowStartedAt);
      return PublicContactCardRateLimitDecision._(
        limited: true,
        retryAfter: retryAfter.isNegative ? Duration.zero : retryAfter,
      );
    }
    bucket.count += 1;
    return const PublicContactCardRateLimitDecision._(
      limited: false,
      retryAfter: Duration.zero,
    );
  }

  static DateTime Function() _monotonicClock() {
    final timer = Stopwatch()..start();
    final origin = DateTime.utc(2026);
    return () => origin.add(timer.elapsed);
  }
}

final class _BucketKey {
  const _BucketKey(this.operation, this.operatorKey);

  final PublicContactCardRateLimitOperation operation;
  final String operatorKey;

  @override
  bool operator ==(Object other) =>
      other is _BucketKey &&
      other.operation == operation &&
      other.operatorKey == operatorKey;

  @override
  int get hashCode => Object.hash(operation, operatorKey);
}

final class _FixedWindowBucket {
  _FixedWindowBucket({required this.windowStartedAt, required this.count});

  DateTime windowStartedAt;
  int count;
}
