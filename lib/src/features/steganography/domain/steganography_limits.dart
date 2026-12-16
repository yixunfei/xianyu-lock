/// Central resource and parser ceilings for the steganography feature.
///
/// Keeping these limits independent from the service facade lets application
/// and infrastructure components enforce the same fail-closed policy without
/// depending on the legacy service implementation.
abstract final class SteganographyLimits {
  /// Legacy bounded-byte operations remain capped because they materialize the
  /// complete carrier. File-backed audio/video sessions use
  /// [maxMediaFileCarrierBytes] instead.
  /// In-memory carriers are still bounded to prevent an untrusted picker or
  /// network response from forcing an unbounded Dart allocation. This is a
  /// ceiling, not the normal operating target; admission and memory hints are
  /// evaluated before decode/transform work starts.
  static const int maxTailCarrierBytes = 512 * 1024 * 1024;
  static const int maxMediaFileCarrierBytes = 8 * 1024 * 1024 * 1024;
  static const int maxImageCarrierBytes = 512 * 1024 * 1024;
  static const int maxFingerprintFileBytes = 4 * 1024;
  static const int maxTextPayloadUtf8Bytes = 4 * 1024 * 1024;
  static const int maxSecretFileBytes = 16 * 1024 * 1024;
  // Prepared blocks include encrypted envelope and metadata overhead on top of
  // the admitted 16 MiB plaintext file.
  static const int maxDenseMediaPayloadBytes =
      maxSecretFileBytes + (1024 * 1024);
  static const int denseMediaChunkBytes = 64 * 1024;
  static const int denseMediaPrefixBytes = 4 * 1024;
  static const int maxDenseMediaPaddingChunks = 4;
  static const int maxImagePixels = 24 * 1000 * 1000;

  static const int maxMediaRevealScanMultiplier = 6;
  static const int maxMediaRevealScanBytes =
      maxTailCarrierBytes * maxMediaRevealScanMultiplier;
  static const int maxMediaRevealPositionProbes = maxTailCarrierBytes * 4;
  static const int maxImageRevealPositionProbeFloor =
      (maxImagePixels * 3 * 2) + (1024 * 1024);
  static const int maxMediaRevealCandidateRegions = 1;
  static const int maxMediaLocatorKdfAttempts = 2;
  static const Duration maxMediaRevealWallWork = Duration(seconds: 90);

  static const int maxWavChunkScanCount = 1024;
  static const int maxMp4TopLevelBoxes = 128;
  static const int maxMp4StructureBoxScanCount = 1024;
  static const int maxImageStructureEntryCount = 4096;
  static const int maxGifDataSubBlockCount = 262144;
  static const int maxImageMetadataChunkBytes = 1024 * 1024;
  static const int maxImageMetadataTotalBytes = 4 * 1024 * 1024;
}
