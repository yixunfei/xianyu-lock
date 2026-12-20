import 'dart:math';
import 'dart:typed_data';

import '../../../core/encoding/published_file_name.dart';
import '../../../core/security/sensitive_bytes.dart';
import '../domain/public_space_models.dart';

final class ToolboxPublicShareFileNames {
  const ToolboxPublicShareFileNames._();

  static final Random _secureRandom = Random.secure();
  static final RegExp _safeExtension = RegExp(r'^\.[a-z0-9]{1,16}$');

  static String randomUploadName(String sourceName) {
    final extension = _extensionOf(sourceName)?.toLowerCase() ?? '.bin';
    return '${_randomHexToken()}$extension';
  }

  static String randomBinName() => _randomHexToken();

  static String randomOpaqueToken() => _randomHexToken();

  static String safeDownloadName(String rawName) {
    final normalized = rawName.trim().replaceAll('\\', '/');
    final basename = normalized.split('/').last;
    final buffer = StringBuffer();
    for (var index = 0; index < basename.length; index += 1) {
      final unit = basename.codeUnitAt(index);
      final forbidden =
          unit < 0x20 ||
          unit == 0x7f ||
          (unit >= 0x80 && unit <= 0x9f) ||
          (unit >= 0x202a && unit <= 0x202e) ||
          (unit >= 0x2066 && unit <= 0x2069) ||
          '<>:"/\\|?*'.contains(String.fromCharCode(unit));
      if (!forbidden) {
        buffer.writeCharCode(unit);
      }
    }
    final value = buffer.toString().trim().replaceFirst(RegExp(r'[. ]+$'), '');
    final name = fitPublishedFileName(value);
    return name.isEmpty ? 'public-space-download.bin' : name;
  }

  /// The sequence number is part of the final filesystem component.
  static String numberedDownloadName(String safeName, int index) {
    if (index < 1 || index > 9999) throw RangeError.range(index, 1, 9999);
    return fitPublishedFileName(safeName, suffix: '-$index');
  }

  static ToolboxPublicSharePayload randomizedPayload(
    ToolboxPublicSharePayload payload,
  ) {
    final remoteName = randomUploadName(payload.fileName);
    final bytes = payload.bytes;
    if (bytes != null) {
      return ToolboxPublicSharePayload.bytes(
        fileName: remoteName,
        sizeBytes: payload.sizeBytes,
        bytes: bytes,
        mediaType: payload.mediaType,
      );
    }
    return ToolboxPublicSharePayload.stream(
      fileName: remoteName,
      sizeBytes: payload.sizeBytes,
      stream: payload.stream!,
      mediaType: payload.mediaType,
    );
  }

  static String? _extensionOf(String sourceName) {
    final lastDot = sourceName.lastIndexOf('.');
    if (lastDot <= 0 || lastDot == sourceName.length - 1) {
      return null;
    }
    final candidate = sourceName.substring(lastDot);
    return _safeExtension.hasMatch(candidate.toLowerCase()) ? candidate : null;
  }

  static String _randomHexToken() {
    final bytes = Uint8List(16);
    try {
      for (var index = 0; index < bytes.length; index += 1) {
        bytes[index] = _secureRandom.nextInt(256);
      }
      return bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }
}
