final class ImageToWebUguuLimits {
  const ImageToWebUguuLimits._();

  static const String uploadEndpoint = 'https://uguu.se/upload';
  static const Duration responseTimeout = Duration(seconds: 15);
  static const Duration responseIdleTimeout = Duration(seconds: 5);
  static const int maxUploadBytes = 32 * 1024 * 1024;
  static const int maxUploadPixels = 32 * 1024 * 1024;
  static const int maxResponseBytes = 64 * 1024;
  static const int maxResponseEvents = 4096;
}
