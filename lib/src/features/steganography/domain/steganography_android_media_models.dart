import 'dart:typed_data';

import 'steganography_media_session_models.dart';

enum SteganographyAndroidMediaProbeStatus { admitted, rejected, unavailable }

/// Runtime facts for the Android platform media stack.
///
/// These facts only admit the extractor/decoder/session boundary. They do not
/// claim that robust-video signal embedding or authenticated reveal is ready.
final class SteganographyAndroidMediaCapabilities {
  SteganographyAndroidMediaCapabilities({
    required this.available,
    required this.extractorAvailable,
    required this.h264DecoderAvailable,
    required this.hevcDecoderAvailable,
    required this.h264EncoderAvailable,
    required this.aacEncoderAvailable,
    required this.mp4MuxerAvailable,
    required this.rustSignalAvailable,
    required this.maximumConcurrentSessions,
    required this.maximumSourceBytes,
    required this.maximumDecodedFrameBytes,
    required this.detailCode,
  }) {
    final stackAvailable =
        extractorAvailable &&
        (h264DecoderAvailable || hevcDecoderAvailable) &&
        h264EncoderAvailable &&
        aacEncoderAvailable &&
        mp4MuxerAvailable &&
        rustSignalAvailable &&
        maximumConcurrentSessions > 0;
    if (available != stackAvailable ||
        maximumConcurrentSessions < 0 ||
        maximumSourceBytes < 0 ||
        maximumDecodedFrameBytes < 0 ||
        (maximumConcurrentSessions > 0 &&
            (maximumSourceBytes == 0 || maximumDecodedFrameBytes == 0)) ||
        detailCode.isEmpty) {
      throw ArgumentError('Android media capabilities are inconsistent.');
    }
  }

  factory SteganographyAndroidMediaCapabilities.unavailable(String detailCode) {
    return SteganographyAndroidMediaCapabilities(
      available: false,
      extractorAvailable: false,
      h264DecoderAvailable: false,
      hevcDecoderAvailable: false,
      h264EncoderAvailable: false,
      aacEncoderAvailable: false,
      mp4MuxerAvailable: false,
      rustSignalAvailable: false,
      maximumConcurrentSessions: 0,
      maximumSourceBytes: 0,
      maximumDecodedFrameBytes: 0,
      detailCode: detailCode,
    );
  }

  final bool available;
  final bool extractorAvailable;
  final bool h264DecoderAvailable;
  final bool hevcDecoderAvailable;
  final bool h264EncoderAvailable;
  final bool aacEncoderAvailable;
  final bool mp4MuxerAvailable;
  final bool rustSignalAvailable;
  final int maximumConcurrentSessions;
  final int maximumSourceBytes;
  final int maximumDecodedFrameBytes;
  final String detailCode;

  bool get supportsInputDecode =>
      extractorAvailable &&
      (h264DecoderAvailable || hevcDecoderAvailable) &&
      maximumConcurrentSessions > 0;

  bool get supportsOutputStack =>
      h264EncoderAvailable &&
      aacEncoderAvailable &&
      mp4MuxerAvailable &&
      rustSignalAvailable;
}

final class SteganographyAndroidMediaSource {
  SteganographyAndroidMediaSource({required this.uri, required this.budget}) {
    if (!uri.hasScheme ||
        (uri.scheme != 'content' && uri.scheme != 'file') ||
        uri.toString().length > 4096 ||
        uri.toString().contains('\u0000')) {
      throw ArgumentError.value(uri, 'uri');
    }
  }

  final Uri uri;
  final SteganographyMediaSessionBudget budget;
}

final class SteganographyAndroidMediaEmbedInput {
  SteganographyAndroidMediaEmbedInput({
    required this.sinkUri,
    required this.locatorKeyHandle,
    required Uint8List robustSessionId,
    required Uint8List locatorDescriptor,
    required Uint8List transportBlock,
  }) : robustSessionId = Uint8List.fromList(robustSessionId),
       locatorDescriptor = Uint8List.fromList(locatorDescriptor),
       transportBlock = Uint8List.fromList(transportBlock) {
    if (!sinkUri.hasScheme ||
        (sinkUri.scheme != 'content' && sinkUri.scheme != 'file') ||
        sinkUri.toString().length > 4096 ||
        sinkUri.toString().contains('\u0000') ||
        locatorKeyHandle <= 0 ||
        this.robustSessionId.length != 16 ||
        this.robustSessionId.every((value) => value == 0) ||
        this.locatorDescriptor.length != 23 ||
        this.transportBlock.isEmpty ||
        this.transportBlock.length > 64 * 1024) {
      throw ArgumentError('Android robust-video embed input is invalid.');
    }
  }

  final Uri sinkUri;
  final int locatorKeyHandle;
  final Uint8List robustSessionId;
  final Uint8List locatorDescriptor;
  final Uint8List transportBlock;
}

final class SteganographyAndroidMediaRevealInput {
  SteganographyAndroidMediaRevealInput({required this.locatorKeyHandle}) {
    if (locatorKeyHandle <= 0) {
      throw ArgumentError.value(locatorKeyHandle, 'locatorKeyHandle');
    }
  }

  final int locatorKeyHandle;
}

final class SteganographyAndroidMediaProbeFacts {
  SteganographyAndroidMediaProbeFacts({
    required this.sourceBytes,
    required this.width,
    required this.height,
    required this.durationMicros,
    required this.rotationDegrees,
    required this.videoMime,
    required this.audioMime,
    required this.videoTrackIndex,
    required this.audioTrackIndex,
    required this.frameRate,
    required this.inspectedStructureEntries,
    required this.decoderAvailable,
    required this.outputStackAvailable,
  }) {
    if (sourceBytes <= 0 ||
        width <= 0 ||
        height <= 0 ||
        durationMicros <= 0 ||
        !const <int>{0, 90, 180, 270}.contains(rotationDegrees) ||
        (videoMime != 'video/avc' && videoMime != 'video/hevc') ||
        videoTrackIndex < 0 ||
        (audioMime == null) != (audioTrackIndex == null) ||
        (audioMime != null && !audioMime!.startsWith('audio/')) ||
        (audioTrackIndex != null && audioTrackIndex! < 0) ||
        audioTrackIndex == videoTrackIndex ||
        (frameRate != null && frameRate! <= 0) ||
        inspectedStructureEntries <= 0 ||
        !decoderAvailable ||
        !outputStackAvailable) {
      throw ArgumentError('Android media probe facts are invalid.');
    }
  }

  final int sourceBytes;
  final int width;
  final int height;
  final int durationMicros;
  final int rotationDegrees;
  final String videoMime;
  final String? audioMime;
  final int videoTrackIndex;
  final int? audioTrackIndex;
  final int? frameRate;
  final int inspectedStructureEntries;
  final bool decoderAvailable;
  final bool outputStackAvailable;
}

final class SteganographyAndroidMediaProbeResult {
  SteganographyAndroidMediaProbeResult({
    required this.status,
    required this.detailCode,
    required this.facts,
  }) {
    if (detailCode.isEmpty ||
        (status == SteganographyAndroidMediaProbeStatus.admitted) !=
            (facts != null)) {
      throw ArgumentError('Android media probe result is inconsistent.');
    }
  }

  final SteganographyAndroidMediaProbeStatus status;
  final String detailCode;
  final SteganographyAndroidMediaProbeFacts? facts;

  bool get isAdmitted =>
      status == SteganographyAndroidMediaProbeStatus.admitted;
}

final class SteganographyAndroidMediaStreamReport {
  SteganographyAndroidMediaStreamReport({
    required this.decodedFrames,
    required this.processedBytes,
    required this.sourceBytes,
    required this.maximumObservedFrameBytes,
    required this.durationMicros,
    required this.detailCode,
  }) {
    if (decodedFrames <= 0 ||
        processedBytes < 0 ||
        sourceBytes <= 0 ||
        processedBytes > sourceBytes ||
        maximumObservedFrameBytes <= 0 ||
        durationMicros <= 0 ||
        detailCode.isEmpty) {
      throw ArgumentError('Android media stream report is invalid.');
    }
  }

  final int decodedFrames;
  final int processedBytes;
  final int sourceBytes;
  final int maximumObservedFrameBytes;
  final int durationMicros;
  final String detailCode;
}

final class SteganographyAndroidMediaRevealReport {
  SteganographyAndroidMediaRevealReport({
    required this.decodedFrames,
    required this.processedBytes,
    required this.sourceBytes,
    required this.maximumObservedFrameBytes,
    required this.durationMicros,
    required this.detailCode,
    required this.recoveredTransportHandle,
  }) {
    if (decodedFrames <= 0 ||
        processedBytes < 0 ||
        sourceBytes <= 0 ||
        processedBytes > sourceBytes ||
        maximumObservedFrameBytes <= 0 ||
        durationMicros <= 0 ||
        detailCode.isEmpty ||
        recoveredTransportHandle <= 0) {
      throw ArgumentError('Android media reveal report is invalid.');
    }
  }

  final int decodedFrames;
  final int processedBytes;
  final int sourceBytes;
  final int maximumObservedFrameBytes;
  final int durationMicros;
  final String detailCode;

  /// Opaque Rust recovery handle. It contains no directly readable transport
  /// bytes and must be consumed before the owning media session is closed.
  final int recoveredTransportHandle;
}

final class SteganographyAndroidMediaSessionSnapshot {
  SteganographyAndroidMediaSessionSnapshot({
    required this.sessionId,
    required this.state,
    required this.sequence,
    required this.decodedFrames,
    required this.processedBytes,
    required this.sourceBytes,
    required this.detailCode,
    required this.maximumObservedFrameBytes,
    required this.durationMicros,
    required this.recoveredTransportHandle,
  }) {
    if (sessionId.isEmpty ||
        sequence < 0 ||
        decodedFrames < 0 ||
        processedBytes < 0 ||
        sourceBytes <= 0 ||
        processedBytes > sourceBytes ||
        detailCode.isEmpty ||
        (maximumObservedFrameBytes != null &&
            maximumObservedFrameBytes! <= 0) ||
        (durationMicros != null && durationMicros! <= 0) ||
        (recoveredTransportHandle != null && recoveredTransportHandle! <= 0) ||
        (state != SteganographyMediaSessionState.succeeded &&
            recoveredTransportHandle != null)) {
      throw ArgumentError('Android media session snapshot is invalid.');
    }
    if (state == SteganographyMediaSessionState.succeeded &&
        (decodedFrames == 0 ||
            maximumObservedFrameBytes == null ||
            durationMicros == null)) {
      throw ArgumentError('Successful Android media session is incomplete.');
    }
  }

  final String sessionId;
  final SteganographyMediaSessionState state;
  final int sequence;
  final int decodedFrames;
  final int processedBytes;
  final int sourceBytes;
  final String detailCode;
  final int? maximumObservedFrameBytes;
  final int? durationMicros;
  final int? recoveredTransportHandle;

  bool get isTerminal => switch (state) {
    SteganographyMediaSessionState.succeeded ||
    SteganographyMediaSessionState.failed ||
    SteganographyMediaSessionState.cancelled ||
    SteganographyMediaSessionState.closed => true,
    SteganographyMediaSessionState.running ||
    SteganographyMediaSessionState.cancelling => false,
  };

  SteganographyAndroidMediaStreamReport toReport() {
    if (state != SteganographyMediaSessionState.succeeded ||
        recoveredTransportHandle != null) {
      throw StateError('Android media session did not succeed.');
    }
    return SteganographyAndroidMediaStreamReport(
      decodedFrames: decodedFrames,
      processedBytes: processedBytes,
      sourceBytes: sourceBytes,
      maximumObservedFrameBytes: maximumObservedFrameBytes!,
      durationMicros: durationMicros!,
      detailCode: detailCode,
    );
  }

  SteganographyAndroidMediaRevealReport toRevealReport() {
    if (state != SteganographyMediaSessionState.succeeded ||
        recoveredTransportHandle == null) {
      throw StateError('Android media reveal session did not succeed.');
    }
    return SteganographyAndroidMediaRevealReport(
      decodedFrames: decodedFrames,
      processedBytes: processedBytes,
      sourceBytes: sourceBytes,
      maximumObservedFrameBytes: maximumObservedFrameBytes!,
      durationMicros: durationMicros!,
      detailCode: detailCode,
      recoveredTransportHandle: recoveredTransportHandle!,
    );
  }
}

final class SteganographyAndroidMediaException implements Exception {
  const SteganographyAndroidMediaException(this.detailCode);

  final String detailCode;

  @override
  String toString() => 'Android media operation failed.';
}
