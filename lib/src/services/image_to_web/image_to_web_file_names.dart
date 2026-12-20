import 'dart:math' as math;
import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';
import '../../core/encoding/utf16_prefix.dart';

import 'package:path/path.dart' as path;
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

final class ImageToWebFileNames {
  const ImageToWebFileNames._();

  static final math.Random _secureRandom = CryptoNativeRandom();

  static String randomUploadPng() {
    final bytes = Uint8List(16);
    try {
      for (var index = 0; index < bytes.length; index += 1) {
        bytes[index] = _secureRandom.nextInt(256);
      }
      final token = bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0'));
      return '${token.join()}.png';
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  static String suggestedHtml(String sourceName) {
    final base = safeBaseName(path.basenameWithoutExtension(sourceName));
    return '${base.isEmpty ? 'image_page' : base}_image_page.html';
  }

  static String safeBaseName(String value, {String fallback = 'image_page'}) {
    final normalized = path.basename(value.trim());
    final safe = normalized
        .replaceAll(RegExp(r'[<>:"/\\|?*\x00-\x1F]+'), '_')
        .replaceAll(RegExp(r'\s+'), '_')
        .replaceAll(RegExp(r'_+'), '_')
        .replaceAll(RegExp(r'_+\.'), '.')
        .replaceAll(RegExp(r'_+$'), '')
        .replaceAll(RegExp(r'^[. ]+'), '')
        .replaceAll(RegExp(r'[. ]+$'), '')
        .trim();
    if (safe.isEmpty || safe == '.' || safe == '..') {
      return fallback;
    }
    if (safe.length <= 160) {
      return safe;
    }
    final dot = safe.lastIndexOf('.');
    if (dot > 0 && dot < safe.length - 1 && safe.length - dot <= 17) {
      final extension = safe.substring(dot);
      final baseLimit = 160 - extension.length;
      return '${utf16Prefix(safe, baseLimit)}$extension';
    }
    return utf16Prefix(safe, 160).replaceFirst(RegExp(r'[. ]+$'), '');
  }
}
