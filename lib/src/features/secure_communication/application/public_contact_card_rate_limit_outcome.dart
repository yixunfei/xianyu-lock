/// User-visible result of a public contact card rate-limit admission check.
///
/// When the anti-abuse limiter (F-012) rejects an ingress attempt, the
/// session surfaces this exception so the UI can tell the operator the
/// attempt was throttled — with the window reset hint — instead of showing a
/// generic failure. A limited attempt consumed no reservation and read no
/// network object; retrying after [retryAfter] is safe but never guaranteed.
final class PublicContactCardRateLimitedException implements Exception {
  const PublicContactCardRateLimitedException({
    required this.operation,
    required this.retryAfter,
  });

  /// The throttled ingress operation (`reserve`, `pull` or `consume`);
  /// matches `PublicContactCardRateLimitOperation.name`.
  final String operation;

  /// When the current fixed window resets. This is a hint, not a promise of
  /// admission on the next attempt.
  final Duration retryAfter;

  @override
  String toString() =>
      'Public contact card $operation was rate limited; retry after '
      '${retryAfter.inSeconds}s.';
}
