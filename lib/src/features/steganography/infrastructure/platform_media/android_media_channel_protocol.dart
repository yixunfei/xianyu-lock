import '../../domain/steganography_android_media_models.dart';
import '../../domain/steganography_media_session_models.dart';

abstract final class SteganographyAndroidMediaProtocol {
  static const int version = 1;
  static const String channelName =
      'app.vocabulary.cipher_vault_toolbox/steganography_android_media';

  static const Set<String> capabilityKeys = <String>{
    'protocolVersion',
    'available',
    'extractorAvailable',
    'h264DecoderAvailable',
    'hevcDecoderAvailable',
    'h264EncoderAvailable',
    'aacEncoderAvailable',
    'mp4MuxerAvailable',
    'rustSignalAvailable',
    'maximumConcurrentSessions',
    'maximumSourceBytes',
    'maximumDecodedFrameBytes',
    'detailCode',
  };

  static const Set<String> probeKeys = <String>{
    'protocolVersion',
    'status',
    'detailCode',
    'sourceBytes',
    'width',
    'height',
    'durationMicros',
    'rotationDegrees',
    'videoMime',
    'audioMime',
    'videoTrackIndex',
    'audioTrackIndex',
    'frameRate',
    'inspectedStructureEntries',
    'decoderAvailable',
    'outputStackAvailable',
  };

  static const Set<String> sessionKeys = <String>{
    'protocolVersion',
    'sessionId',
    'state',
    'sequence',
    'decodedFrames',
    'processedBytes',
    'sourceBytes',
    'detailCode',
    'maximumObservedFrameBytes',
    'durationMicros',
    'recoveredTransportHandle',
  };

  static const Set<String> acknowledgementKeys = <String>{
    'protocolVersion',
    'sessionId',
    'status',
  };
}

SteganographyAndroidMediaCapabilities decodeAndroidMediaCapabilities(
  Object? value,
) {
  final map = _strictMap(
    value,
    SteganographyAndroidMediaProtocol.capabilityKeys,
  );
  _requireProtocol(map);
  final detailCode = _requiredString(map, 'detailCode');
  return _decodeValidated(
    () => SteganographyAndroidMediaCapabilities(
      available: _requiredBool(map, 'available'),
      extractorAvailable: _requiredBool(map, 'extractorAvailable'),
      h264DecoderAvailable: _requiredBool(map, 'h264DecoderAvailable'),
      hevcDecoderAvailable: _requiredBool(map, 'hevcDecoderAvailable'),
      h264EncoderAvailable: _requiredBool(map, 'h264EncoderAvailable'),
      aacEncoderAvailable: _requiredBool(map, 'aacEncoderAvailable'),
      mp4MuxerAvailable: _requiredBool(map, 'mp4MuxerAvailable'),
      rustSignalAvailable: _requiredBool(map, 'rustSignalAvailable'),
      maximumConcurrentSessions: _requiredInt(map, 'maximumConcurrentSessions'),
      maximumSourceBytes: _requiredInt(map, 'maximumSourceBytes'),
      maximumDecodedFrameBytes: _requiredInt(map, 'maximumDecodedFrameBytes'),
      detailCode: detailCode,
    ),
  );
}

SteganographyAndroidMediaProbeResult decodeAndroidMediaProbe(Object? value) {
  final map = _strictMap(value, SteganographyAndroidMediaProtocol.probeKeys);
  _requireProtocol(map);
  final status = switch (_requiredString(map, 'status')) {
    'admitted' => SteganographyAndroidMediaProbeStatus.admitted,
    'rejected' => SteganographyAndroidMediaProbeStatus.rejected,
    'unavailable' => SteganographyAndroidMediaProbeStatus.unavailable,
    _ => throw const SteganographyAndroidMediaException(
      'android-media-protocol-error',
    ),
  };
  return _decodeValidated(
    () => SteganographyAndroidMediaProbeResult(
      status: status,
      detailCode: _requiredString(map, 'detailCode'),
      facts: status == SteganographyAndroidMediaProbeStatus.admitted
          ? _decodeProbeFacts(map)
          : null,
    ),
  );
}

SteganographyAndroidMediaSessionSnapshot decodeAndroidMediaSession(
  Object? value,
) {
  final map = _strictMap(value, SteganographyAndroidMediaProtocol.sessionKeys);
  _requireProtocol(map);
  return _decodeValidated(
    () => SteganographyAndroidMediaSessionSnapshot(
      sessionId: _requiredString(map, 'sessionId'),
      state: _decodeSessionState(_requiredString(map, 'state')),
      sequence: _requiredInt(map, 'sequence'),
      decodedFrames: _requiredInt(map, 'decodedFrames'),
      processedBytes: _requiredInt(map, 'processedBytes'),
      sourceBytes: _requiredInt(map, 'sourceBytes'),
      detailCode: _requiredString(map, 'detailCode'),
      maximumObservedFrameBytes: _nullableInt(map, 'maximumObservedFrameBytes'),
      durationMicros: _nullableInt(map, 'durationMicros'),
      recoveredTransportHandle: _nullableInt(map, 'recoveredTransportHandle'),
    ),
  );
}

T _decodeValidated<T>(T Function() decode) {
  try {
    return decode();
  } on ArgumentError {
    throw const SteganographyAndroidMediaException(
      'android-media-protocol-error',
    );
  }
}

void validateAndroidMediaAcknowledgement(
  Object? value, {
  required String sessionId,
  required Set<String> allowedStatuses,
}) {
  final map = _strictMap(
    value,
    SteganographyAndroidMediaProtocol.acknowledgementKeys,
  );
  _requireProtocol(map);
  if (_requiredString(map, 'sessionId') != sessionId ||
      !allowedStatuses.contains(_requiredString(map, 'status'))) {
    throw const SteganographyAndroidMediaException(
      'android-media-protocol-error',
    );
  }
}

SteganographyAndroidMediaProbeFacts _decodeProbeFacts(
  Map<String, Object?> map,
) {
  return SteganographyAndroidMediaProbeFacts(
    sourceBytes: _requiredInt(map, 'sourceBytes'),
    width: _requiredInt(map, 'width'),
    height: _requiredInt(map, 'height'),
    durationMicros: _requiredInt(map, 'durationMicros'),
    rotationDegrees: _requiredInt(map, 'rotationDegrees'),
    videoMime: _requiredString(map, 'videoMime'),
    audioMime: _nullableString(map, 'audioMime'),
    videoTrackIndex: _requiredInt(map, 'videoTrackIndex'),
    audioTrackIndex: _nullableInt(map, 'audioTrackIndex'),
    frameRate: _nullableInt(map, 'frameRate'),
    inspectedStructureEntries: _requiredInt(map, 'inspectedStructureEntries'),
    decoderAvailable: _requiredBool(map, 'decoderAvailable'),
    outputStackAvailable: _requiredBool(map, 'outputStackAvailable'),
  );
}

SteganographyMediaSessionState _decodeSessionState(String value) {
  return switch (value) {
    'running' => SteganographyMediaSessionState.running,
    'cancelling' => SteganographyMediaSessionState.cancelling,
    'succeeded' => SteganographyMediaSessionState.succeeded,
    'failed' => SteganographyMediaSessionState.failed,
    'cancelled' => SteganographyMediaSessionState.cancelled,
    'closed' => SteganographyMediaSessionState.closed,
    _ => throw const SteganographyAndroidMediaException(
      'android-media-protocol-error',
    ),
  };
}

Map<String, Object?> _strictMap(Object? value, Set<String> expectedKeys) {
  if (value is! Map || value.length != expectedKeys.length) {
    throw const SteganographyAndroidMediaException(
      'android-media-protocol-error',
    );
  }
  final result = <String, Object?>{};
  for (final entry in value.entries) {
    final key = entry.key;
    if (key is! String || !expectedKeys.contains(key)) {
      throw const SteganographyAndroidMediaException(
        'android-media-protocol-error',
      );
    }
    result[key] = entry.value;
  }
  return result;
}

void _requireProtocol(Map<String, Object?> map) {
  if (_requiredInt(map, 'protocolVersion') !=
      SteganographyAndroidMediaProtocol.version) {
    throw const SteganographyAndroidMediaException(
      'android-media-protocol-error',
    );
  }
}

int _requiredInt(Map<String, Object?> map, String key) {
  final value = map[key];
  if (value is int) return value;
  throw const SteganographyAndroidMediaException(
    'android-media-protocol-error',
  );
}

int? _nullableInt(Map<String, Object?> map, String key) {
  final value = map[key];
  if (value == null || value is int) return value as int?;
  throw const SteganographyAndroidMediaException(
    'android-media-protocol-error',
  );
}

bool _requiredBool(Map<String, Object?> map, String key) {
  final value = map[key];
  if (value is bool) return value;
  throw const SteganographyAndroidMediaException(
    'android-media-protocol-error',
  );
}

String _requiredString(Map<String, Object?> map, String key) {
  final value = map[key];
  if (value is String && value.isNotEmpty) return value;
  throw const SteganographyAndroidMediaException(
    'android-media-protocol-error',
  );
}

String? _nullableString(Map<String, Object?> map, String key) {
  final value = map[key];
  if (value == null || value is String && value.isNotEmpty) {
    return value as String?;
  }
  throw const SteganographyAndroidMediaException(
    'android-media-protocol-error',
  );
}
