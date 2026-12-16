import 'dart:convert';
import 'dart:typed_data';

import 'package:path/path.dart' as path;

import 'image_to_web_uguu_limits.dart';

final class ImageToWebImagePolicy {
  const ImageToWebImagePolicy._();

  static void validateUploadPng(Uint8List imageBytes) {
    if (imageBytes.isEmpty ||
        imageBytes.length > ImageToWebUguuLimits.maxUploadBytes) {
      throw const FormatException('PNG upload exceeds the size limit.');
    }
    if (!_isPngBytes(imageBytes)) {
      throw const FormatException('Only PNG uploads are supported.');
    }
    _validateUploadPngHeader(imageBytes);
  }

  static String detectMimeType(String fileName, Uint8List bytes) {
    final extension = path.extension(fileName).toLowerCase();
    if (_looksLikeActiveXmlImage(bytes) ||
        extension == '.svg' ||
        extension == '.xml') {
      throw const FormatException('SVG/XML images are not supported.');
    }
    if (_isPngBytes(bytes)) {
      return 'image/png';
    }
    if (_startsWith(bytes, const <int>[0xFF, 0xD8, 0xFF])) {
      return 'image/jpeg';
    }
    if (_startsWith(bytes, const <int>[0x47, 0x49, 0x46, 0x38])) {
      return 'image/gif';
    }
    if (_startsWith(bytes, const <int>[0x52, 0x49, 0x46, 0x46]) &&
        bytes.length >= 12 &&
        ascii.decode(bytes.sublist(8, 12), allowInvalid: true) == 'WEBP') {
      return 'image/webp';
    }
    return switch (extension) {
      '.jpg' || '.jpeg' => 'image/jpeg',
      '.gif' => 'image/gif',
      '.webp' => 'image/webp',
      '.bmp' => 'image/bmp',
      '.avif' => 'image/avif',
      _ => 'image/png',
    };
  }

  static bool _startsWith(Uint8List bytes, List<int> prefix) {
    if (bytes.length < prefix.length) {
      return false;
    }
    for (var index = 0; index < prefix.length; index += 1) {
      if (bytes[index] != prefix[index]) {
        return false;
      }
    }
    return true;
  }

  static bool _isPngBytes(Uint8List bytes) {
    return _startsWith(bytes, const <int>[137, 80, 78, 71, 13, 10, 26, 10]);
  }

  static void _validateUploadPngHeader(Uint8List bytes) {
    if (bytes.length < 33) {
      throw const FormatException('Only PNG uploads are supported.');
    }
    final ihdrLength = _readPngUint32(bytes, 8);
    final chunkType = ascii.decode(bytes.sublist(12, 16), allowInvalid: true);
    if (ihdrLength != 13 || chunkType != 'IHDR') {
      throw const FormatException('Only PNG uploads are supported.');
    }
    final width = _readPngUint32(bytes, 16);
    final height = _readPngUint32(bytes, 20);
    if (width <= 0 ||
        height <= 0 ||
        width > ImageToWebUguuLimits.maxUploadPixels ||
        height > ImageToWebUguuLimits.maxUploadPixels ||
        width > ImageToWebUguuLimits.maxUploadPixels ~/ height) {
      throw const FormatException('PNG upload exceeds the size limit.');
    }
  }

  static int _readPngUint32(Uint8List bytes, int offset) {
    if (offset < 0 || offset + 4 > bytes.length) {
      throw const FormatException('Only PNG uploads are supported.');
    }
    return (bytes[offset] << 24) |
        (bytes[offset + 1] << 16) |
        (bytes[offset + 2] << 8) |
        bytes[offset + 3];
  }

  static bool _looksLikeActiveXmlImage(Uint8List bytes) {
    final prefixLength = bytes.length < 64 ? bytes.length : 64;
    final prefix = ascii
        .decode(bytes.sublist(0, prefixLength), allowInvalid: true)
        .trimLeft()
        .toLowerCase();
    return prefix.startsWith('<svg') || prefix.startsWith('<?xml');
  }
}
