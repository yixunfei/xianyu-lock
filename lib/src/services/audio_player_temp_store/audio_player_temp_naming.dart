import 'dart:math';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

const String audioPlayerTempRootDirectoryName =
    'cipher_vault_audio_preview_temp_v1';

final class AudioPlayerTempNameGenerator {
  const AudioPlayerTempNameGenerator(this._secureRandom);

  final Random _secureRandom;

  String randomHex(int byteLength) {
    final buffer = StringBuffer();
    for (var index = 0; index < byteLength; index += 1) {
      buffer.write(
        _secureRandom.nextInt(256).toRadixString(16).padLeft(2, '0'),
      );
    }
    return buffer.toString();
  }
}

final class AudioPlayerTempExtensionResolver {
  const AudioPlayerTempExtensionResolver();

  static const Set<String> _allowedAudioExtensions = <String>{
    '.wav',
    '.mp3',
    '.m4a',
    '.aac',
    '.ogg',
    '.flac',
    '.webm',
    '.wma',
  };

  String resolve({
    required Uint8List bytes,
    required String? mimeType,
    required String? hintPath,
  }) {
    return _fromHint(hintPath) ??
        _fromMimeType(mimeType) ??
        _fromHeader(bytes) ??
        '.bin';
  }

  String? _fromHint(String? hintPath) {
    final normalized = hintPath?.trim();
    if (normalized == null || normalized.isEmpty) {
      return null;
    }
    final withoutQuery = normalized.split('?').first.split('#').first;
    final extension = p.extension(withoutQuery).trim().toLowerCase();
    return _allowedAudioExtensions.contains(extension) ? extension : null;
  }

  String? _fromMimeType(String? mimeType) {
    final normalized = mimeType?.trim().toLowerCase();
    return switch (normalized) {
      'audio/wav' || 'audio/x-wav' || 'audio/wave' => '.wav',
      'audio/mpeg' || 'audio/mp3' => '.mp3',
      'audio/mp4' || 'audio/x-m4a' || 'audio/m4a' => '.m4a',
      'audio/aac' || 'audio/aacp' => '.aac',
      'audio/ogg' || 'application/ogg' => '.ogg',
      'audio/flac' => '.flac',
      'audio/webm' => '.webm',
      'audio/x-ms-wma' => '.wma',
      _ => null,
    };
  }

  String? _fromHeader(Uint8List bytes) {
    if (_matches(bytes, 0, <int>[0x52, 0x49, 0x46, 0x46]) &&
        _matches(bytes, 8, <int>[0x57, 0x41, 0x56, 0x45])) {
      return '.wav';
    }
    if (_matches(bytes, 0, <int>[0x4f, 0x67, 0x67, 0x53])) {
      return '.ogg';
    }
    if (_matches(bytes, 0, <int>[0x66, 0x4c, 0x61, 0x43])) {
      return '.flac';
    }
    if (_matches(bytes, 0, <int>[0x49, 0x44, 0x33])) {
      return '.mp3';
    }
    if (bytes.length >= 2 && bytes[0] == 0xff && (bytes[1] & 0xe0) == 0xe0) {
      return '.mp3';
    }
    if (_matches(bytes, 4, <int>[0x66, 0x74, 0x79, 0x70])) {
      return '.m4a';
    }
    return null;
  }

  bool _matches(Uint8List bytes, int offset, List<int> signature) {
    if (bytes.length < offset + signature.length) {
      return false;
    }
    for (var index = 0; index < signature.length; index += 1) {
      if (bytes[offset + index] != signature[index]) {
        return false;
      }
    }
    return true;
  }
}
