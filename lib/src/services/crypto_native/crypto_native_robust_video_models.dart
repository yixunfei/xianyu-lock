final class CryptoNativeRobustVideoRevealStats {
  const CryptoNativeRobustVideoRevealStats({
    required this.inputFrames,
    required this.observedFrames,
    required this.candidateSymbols,
    required this.payloadObservedSymbols,
    required this.payloadUnknownSymbols,
    required this.authenticatedBytes,
  });

  final int inputFrames;
  final int observedFrames;
  final int candidateSymbols;
  final int payloadObservedSymbols;
  final int payloadUnknownSymbols;
  final int authenticatedBytes;
}

final class CryptoNativeRobustVideoVerifiedResult<T> {
  const CryptoNativeRobustVideoVerifiedResult({
    required this.value,
    required this.stats,
  });

  final T value;
  final CryptoNativeRobustVideoRevealStats stats;
}
