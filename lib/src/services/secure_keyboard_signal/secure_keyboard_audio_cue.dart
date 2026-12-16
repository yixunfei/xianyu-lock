import 'dart:math' as math;
import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';

final class SecureKeyboardAudioCue {
  const SecureKeyboardAudioCue({required this.bytes, required this.duration});

  final Uint8List bytes;
  final Duration duration;
}

const Duration secureKeyboardPrivateAudioRouteGuardDuration = Duration(
  milliseconds: 700,
);

SecureKeyboardAudioCue buildSecureKeyboardAudioCue({
  required int cue,
  required int repeats,
}) {
  if (cue < 1 || cue > 4 || repeats < 1 || repeats > 2) {
    throw ArgumentError('Audio cue bounds are invalid.');
  }
  const sampleRate = 44100;
  const toneMs = 115;
  const pulseGapMs = 155;
  const repeatGapMs = 480;
  const maximumCue = 4;
  final totalMs =
      secureKeyboardPrivateAudioRouteGuardDuration.inMilliseconds +
      repeats * (maximumCue * toneMs + (maximumCue - 1) * pulseGapMs) +
      (repeats - 1) * repeatGapMs;
  final sampleCount = (sampleRate * totalMs / 1000).ceil();
  final pcm = Int16List(sampleCount);
  var cursorMs = secureKeyboardPrivateAudioRouteGuardDuration.inMilliseconds;
  for (var repeat = 0; repeat < repeats; repeat += 1) {
    for (var pulse = 0; pulse < cue; pulse += 1) {
      _writeTone(
        pcm,
        sampleRate: sampleRate,
        startMs: cursorMs,
        durationMs: toneMs,
      );
      cursorMs += toneMs;
      if (pulse + 1 < cue) {
        cursorMs += pulseGapMs;
      }
    }
    if (repeat + 1 < repeats) {
      cursorMs += repeatGapMs;
    }
  }
  final bytes = Uint8List(44 + pcm.lengthInBytes);
  try {
    _writeWaveHeader(bytes, sampleRate: sampleRate, sampleCount: pcm.length);
    bytes.buffer.asByteData().setAllInt16(44, pcm, Endian.little);
  } finally {
    wipeSensitiveBytes(
      Uint8List.view(pcm.buffer, pcm.offsetInBytes, pcm.lengthInBytes),
    );
  }
  return SecureKeyboardAudioCue(
    bytes: bytes,
    duration: Duration(milliseconds: totalMs),
  );
}

void _writeTone(
  Int16List output, {
  required int sampleRate,
  required int startMs,
  required int durationMs,
}) {
  final start = (sampleRate * startMs / 1000).round();
  final length = (sampleRate * durationMs / 1000).round();
  const frequency = 720.0;
  const amplitude = 0.28 * 32767;
  final fadeSamples = math.min((sampleRate * 0.008).round(), length ~/ 2);
  for (
    var index = 0;
    index < length && start + index < output.length;
    index += 1
  ) {
    final fade = index < fadeSamples
        ? index / fadeSamples
        : index >= length - fadeSamples
        ? (length - index - 1) / fadeSamples
        : 1.0;
    final phase = 2 * math.pi * frequency * index / sampleRate;
    output[start + index] = (math.sin(phase) * amplitude * fade).round();
  }
}

void _writeWaveHeader(
  Uint8List output, {
  required int sampleRate,
  required int sampleCount,
}) {
  final data = ByteData.sublistView(output);
  output.setRange(0, 4, 'RIFF'.codeUnits);
  data.setUint32(4, output.length - 8, Endian.little);
  output.setRange(8, 12, 'WAVE'.codeUnits);
  output.setRange(12, 16, 'fmt '.codeUnits);
  data
    ..setUint32(16, 16, Endian.little)
    ..setUint16(20, 1, Endian.little)
    ..setUint16(22, 1, Endian.little)
    ..setUint32(24, sampleRate, Endian.little)
    ..setUint32(28, sampleRate * 2, Endian.little)
    ..setUint16(32, 2, Endian.little)
    ..setUint16(34, 16, Endian.little);
  output.setRange(36, 40, 'data'.codeUnits);
  data.setUint32(40, sampleCount * 2, Endian.little);
}

extension on ByteData {
  void setAllInt16(int byteOffset, Int16List values, Endian endian) {
    for (var index = 0; index < values.length; index += 1) {
      setInt16(byteOffset + index * 2, values[index], endian);
    }
  }
}
