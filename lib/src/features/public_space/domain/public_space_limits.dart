final class ToolboxPublicShareLimits {
  const ToolboxPublicShareLimits._();

  static const int maxResponseBytes = 128 * 1024;
  static const int maxResponseEvents = 4096;
  static const int maxErrorResponseBytes = 4 * 1024;
  static const int maxErrorResponseEvents = 64;
  static const Duration errorResponseTimeout = Duration(seconds: 3);
  static const Duration minimumSendTimeout = Duration(minutes: 3);
  static const Duration maximumSendTimeout = Duration(minutes: 45);
  static const int minimumSustainedUploadBytesPerSecond = 512 * 1024;
  static const Duration responseTimeout = Duration(seconds: 20);
  static const Duration responseIdleTimeout = Duration(seconds: 6);
  static const Duration cleanupTimeout = Duration(seconds: 2);
  static const int maxUguuUploadBytes = 128 * 1024 * 1024;
  static const int maxFilebinUploadBytes = 1024 * 1024 * 1024;
  static const int maxDownloadEvents = 256 * 1024;
  static const int maxDownloadChunkBytes = 4 * 1024 * 1024;
  static const int maxConsecutiveEmptyDownloadChunks = 32;
  static const int maxDownloadRedirects = 6;
  static const Duration downloadConnectionTimeout = Duration(seconds: 10);
  static const Duration downloadDnsTimeout = Duration(seconds: 6);
  static const Duration downloadIdleTimeout = Duration(seconds: 10);
  static const Duration minimumDownloadTimeout = Duration(minutes: 2);
  static const Duration maximumDownloadTimeout = Duration(minutes: 60);
  static const int minimumSustainedDownloadBytesPerSecond = 256 * 1024;
  static const Duration downloadThroughputWindow = Duration(seconds: 15);

  static Duration sendTimeoutForBytes(int bytes) {
    if (bytes <= 0) {
      throw ArgumentError.value(bytes, 'bytes');
    }
    const setupAllowanceSeconds = 30;
    final transferSeconds =
        (bytes + minimumSustainedUploadBytesPerSecond - 1) ~/
        minimumSustainedUploadBytesPerSecond;
    final estimated = Duration(
      seconds: transferSeconds + setupAllowanceSeconds,
    );
    if (estimated < minimumSendTimeout) {
      return minimumSendTimeout;
    }
    if (estimated > maximumSendTimeout) {
      return maximumSendTimeout;
    }
    return estimated;
  }

  static Duration downloadTimeoutForBytes(int bytes) {
    if (bytes <= 0) {
      throw ArgumentError.value(bytes, 'bytes');
    }
    const setupAllowanceSeconds = 30;
    final transferSeconds =
        (bytes + minimumSustainedDownloadBytesPerSecond - 1) ~/
        minimumSustainedDownloadBytesPerSecond;
    final estimated = Duration(
      seconds: transferSeconds + setupAllowanceSeconds,
    );
    if (estimated < minimumDownloadTimeout) {
      return minimumDownloadTimeout;
    }
    if (estimated > maximumDownloadTimeout) {
      return maximumDownloadTimeout;
    }
    return estimated;
  }
}
