/// Stable Rust NativeError ABI values used by vault user-facing feedback.
abstract final class CryptoNativeErrorCodes {
  static const invalidLength = 2;
  static const unsupportedAlgorithm = 3;
  static const invalidParameter = 4;
  static const authenticationFailed = 7;
  static const bufferTooSmall = 8;
  static const invalidHandle = 9;
  static const memoryLockUnavailable = 11;
  static const capacityExceeded = 20;
  static const operationTimeout = 21;
}
