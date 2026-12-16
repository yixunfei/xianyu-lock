import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import 'content_media_codec_contracts.dart';

final math.Random contentMediaSecureRandom = CryptoNativeRandom();

bool contentMediaBytesEqual(List<int> left, List<int> right) {
  if (left.length != right.length) {
    return false;
  }
  for (var index = 0; index < left.length; index += 1) {
    if (left[index] != right[index]) {
      return false;
    }
  }
  return true;
}

bool contentMediaConstantTimeBytesEqual(List<int> left, List<int> right) {
  var diff = left.length ^ right.length;
  final maxLength = math.max(left.length, right.length);
  for (var index = 0; index < maxLength; index += 1) {
    final l = index < left.length ? left[index] : 0;
    final r = index < right.length ? right[index] : 0;
    diff |= l ^ r;
  }
  return diff == 0;
}

void contentMediaWriteUint16(Uint8List bytes, int offset, int value) {
  bytes[offset] = (value >> 8) & 255;
  bytes[offset + 1] = value & 255;
}

void contentMediaWriteUint32(Uint8List bytes, int offset, int value) {
  bytes[offset] = (value >> 24) & 255;
  bytes[offset + 1] = (value >> 16) & 255;
  bytes[offset + 2] = (value >> 8) & 255;
  bytes[offset + 3] = value & 255;
}

int contentMediaReadUint32(Uint8List bytes, int offset) {
  if (offset < 0 || offset + 4 > bytes.length) {
    throw const ToolboxContentMediaException(
      'Encrypted media payload header is invalid.',
    );
  }
  return (bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3];
}

String contentMediaNormalizedFileName(String fileName, String extension) {
  final safeExtension = contentMediaSafeExtension(extension);
  final safeName = contentMediaSafeFileName(
    fileName,
    fallback: 'cipher_vault_content_media.$safeExtension',
  );
  return safeName.toLowerCase().endsWith('.$safeExtension')
      ? safeName
      : '$safeName.$safeExtension';
}

String contentMediaSafeFileName(String fileName, {required String fallback}) {
  final normalized = fileName.trim().replaceAll('\\', '/');
  final segments = normalized
      .split('/')
      .where((value) => value.isNotEmpty)
      .toList(growable: false);
  var safe = (segments.isEmpty ? '' : segments.last)
      .replaceAll(RegExp(r'[\x00-\x1F<>:"|?*]+'), '_')
      .replaceAll(RegExp(r'[^A-Za-z0-9._ -]+'), '_')
      .replaceAll(RegExp(r'\s+'), '_')
      .replaceAll(RegExp(r'_+'), '_')
      .replaceAll(RegExp(r'_+\.'), '.')
      .replaceAll(RegExp(r'_+$'), '')
      .replaceAll(RegExp(r'^[. ]+'), '')
      .replaceAll(RegExp(r'[. ]+$'), '')
      .trim();
  if (safe.isEmpty || safe == '.' || safe == '..') {
    safe = fallback;
  }
  if (safe.length <= 160) {
    return safe;
  }
  final dot = safe.lastIndexOf('.');
  if (dot > 0 && dot < safe.length - 1) {
    final extension = safe.substring(dot);
    return '${safe.substring(0, 160 - extension.length)}$extension';
  }
  return safe.substring(0, 160);
}

String contentMediaSafeExtension(String extension) {
  final safe = extension
      .trim()
      .replaceFirst(RegExp(r'^\.+'), '')
      .replaceAll(RegExp(r'[^A-Za-z0-9]+'), '')
      .toLowerCase();
  return safe.isEmpty ? 'bin' : safe;
}

String contentMediaHexDigest(crypto.Digest digest) => digest.toString();
