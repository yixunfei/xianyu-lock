import '../domain/steganography_android_media_models.dart';
import 'steganography_media_session_ports.dart';

/// Android-only transport boundary used before the robust signal backend is
/// registered as a carrier. No video or frame bytes cross this interface.
abstract interface class SteganographyAndroidMediaPort {
  Future<SteganographyAndroidMediaCapabilities> inspectCapabilities({
    int? deadlineEpochMicros,
  });

  Future<SteganographyAndroidMediaProbeResult> probe(
    SteganographyAndroidMediaSource source,
  );

  Future<
    SteganographyMediaOperationSession<SteganographyAndroidMediaStreamReport>
  >
  openAnalysis(
    SteganographyAndroidMediaSource source, {
    required SteganographyMediaCancellationToken cancellation,
  });

  Future<
    SteganographyMediaOperationSession<SteganographyAndroidMediaStreamReport>
  >
  openEmbed(
    SteganographyAndroidMediaSource source,
    SteganographyAndroidMediaEmbedInput input, {
    required SteganographyMediaCancellationToken cancellation,
  });

  Future<
    SteganographyMediaOperationSession<SteganographyAndroidMediaRevealReport>
  >
  openReveal(
    SteganographyAndroidMediaSource source,
    SteganographyAndroidMediaRevealInput input, {
    required SteganographyMediaCancellationToken cancellation,
  });
}
