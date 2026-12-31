import 'dart:convert';
import 'dart:typed_data';

import '../domain/dense_text_models.dart';

/// Transport encoding only. Authentication is the envelope's responsibility.
abstract final class DenseTextCodec {
  static const visiblePrefix = 'CVT64:';
  static const invisibleStart = '\u2063\u2060\u2063';
  static const invisibleEnd = '\u2063\u2061\u2063';

  static String encode(
    Uint8List bytes,
    DenseTextEncoding encoding, {
    String cover = '',
  }) {
    if (bytes.isEmpty || bytes.length > DenseTextLimits.envelopeBytes) {
      throw const DenseTextException(DenseTextFailure.tooLarge);
    }
    if (encoding == DenseTextEncoding.visible) {
      return '$visiblePrefix${base64Url.encode(bytes)}';
    }
    validateCover(cover);
    final output = StringBuffer(invisibleStart);
    for (final byte in bytes) {
      // The 16 BMP selectors and 240 supplementary selectors form 256 symbols.
      output.writeCharCode(byte < 16 ? 0xfe00 + byte : 0xe0100 + byte - 16);
    }
    output.write(invisibleEnd);
    final firstLength = cover.runes.first > 0xffff ? 2 : 1;
    return '${cover.substring(0, firstLength)}$output${cover.substring(firstLength)}';
  }

  static void validateCover(String cover) {
    DenseTextLimits.textBytes(cover, DenseTextLimits.coverBytes);
    // The last separator of the inserted end marker can start another
    // marker when followed by the two trailing code points in the cover.
    final offset = cover.isEmpty ? 0 : (cover.runes.first > 0xffff ? 2 : 1);
    if (cover.trim().isEmpty ||
        cover.startsWith(invisibleStart.substring(1), offset) ||
        cover.startsWith(invisibleEnd.substring(1), offset) ||
        cover.contains(invisibleStart) ||
        cover.contains(invisibleEnd)) {
      throw const DenseTextException(DenseTextFailure.cover);
    }
  }

  static (Uint8List, DenseTextEncoding) decode(String text) {
    DenseTextLimits.textBytes(text, DenseTextLimits.inputBytes);
    final trimmed = text.trim();
    if (trimmed.startsWith(visiblePrefix)) {
      return (_decodeVisible(trimmed), DenseTextEncoding.visible);
    }
    return (_decodeInvisible(text), DenseTextEncoding.invisible);
  }

  static Uint8List _decodeVisible(String text) {
    final encoded = text
        .substring(visiblePrefix.length)
        .replaceAll(RegExp(r'[ \t\r\n]'), '');
    if (encoded.isEmpty ||
        encoded.length > ((DenseTextLimits.envelopeBytes + 2) ~/ 3) * 4) {
      throw const DenseTextException(DenseTextFailure.tooLarge);
    }
    if (!RegExp(r'^[A-Za-z0-9_-]+={0,2}$').hasMatch(encoded)) {
      throw const DenseTextException(DenseTextFailure.malformed);
    }
    try {
      final bytes = base64Url.decode(encoded);
      // Reject noncanonical padding/bits and concatenated messages.
      if (base64Url.encode(bytes) != encoded ||
          bytes.length > DenseTextLimits.envelopeBytes) {
        throw const DenseTextException(DenseTextFailure.malformed);
      }
      return bytes;
    } on FormatException {
      throw const DenseTextException(DenseTextFailure.malformed);
    }
  }

  static Uint8List _decodeInvisible(String text) {
    final start = text.indexOf(invisibleStart);
    final end = text.indexOf(invisibleEnd);
    if (start < 0 ||
        end <= start ||
        text.indexOf(invisibleStart, start + invisibleStart.length) >= 0 ||
        text.indexOf(invisibleEnd, end + invisibleEnd.length) >= 0) {
      throw const DenseTextException(DenseTextFailure.malformed);
    }
    final bodyStart = start + invisibleStart.length;
    if (end - bodyStart > DenseTextLimits.envelopeBytes * 2) {
      throw const DenseTextException(DenseTextFailure.tooLarge);
    }
    final output = Uint8List(DenseTextLimits.envelopeBytes);
    var count = 0;
    for (final rune in text.substring(bodyStart, end).runes) {
      final byte = switch (rune) {
        >= 0xfe00 && <= 0xfe0f => rune - 0xfe00,
        >= 0xe0100 && <= 0xe01ef => rune - 0xe0100 + 16,
        _ => -1,
      };
      if (byte < 0 || count >= output.length) {
        throw const DenseTextException(DenseTextFailure.malformed);
      }
      output[count++] = byte;
    }
    if (count == 0) throw const DenseTextException(DenseTextFailure.malformed);
    return Uint8List.sublistView(output, 0, count);
  }
}
