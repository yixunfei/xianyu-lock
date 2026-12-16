import 'secure_clipboard_models.dart';

abstract final class SecureClipboardResourcePolicy {
  static int validateWrite(
    String text,
    Duration ttl, {
    required int maximumUtf8Bytes,
  }) {
    if (ttl <= Duration.zero ||
        ttl.inMilliseconds % Duration.millisecondsPerSecond != 0 ||
        ttl.inSeconds > toolboxSecureClipboardMaximumTtlSeconds) {
      throw const ToolboxSecureClipboardException(
        ToolboxSecureClipboardErrorCode.invalidTtl,
      );
    }
    validateText(text, maximumUtf8Bytes: maximumUtf8Bytes);
    return ttl.inSeconds;
  }

  static int validateText(
    String text, {
    int maximumUtf8Bytes = toolboxSecureClipboardMaximumUtf8Bytes,
  }) {
    if (maximumUtf8Bytes <= 0 ||
        maximumUtf8Bytes > toolboxSecureClipboardMaximumUtf8Bytes) {
      throw ArgumentError.value(maximumUtf8Bytes, 'maximumUtf8Bytes');
    }
    if (text.isEmpty) {
      throw const ToolboxSecureClipboardException(
        ToolboxSecureClipboardErrorCode.emptyText,
      );
    }
    var utf8Bytes = 0;
    for (var index = 0; index < text.length; index += 1) {
      final first = text.codeUnitAt(index);
      int bytesToAdd;
      if (first <= 0x7f) {
        bytesToAdd = 1;
      } else if (first <= 0x7ff) {
        bytesToAdd = 2;
      } else if (first >= 0xd800 && first <= 0xdbff) {
        if (index + 1 >= text.length) {
          _throwMalformedUnicode();
        }
        final second = text.codeUnitAt(index + 1);
        if (second < 0xdc00 || second > 0xdfff) {
          _throwMalformedUnicode();
        }
        index += 1;
        bytesToAdd = 4;
      } else if (first >= 0xdc00 && first <= 0xdfff) {
        _throwMalformedUnicode();
      } else {
        bytesToAdd = 3;
      }
      if (utf8Bytes > maximumUtf8Bytes - bytesToAdd) {
        throw const ToolboxSecureClipboardException(
          ToolboxSecureClipboardErrorCode.textTooLarge,
        );
      }
      utf8Bytes += bytesToAdd;
    }
    return utf8Bytes;
  }

  static Never _throwMalformedUnicode() {
    throw const ToolboxSecureClipboardException(
      ToolboxSecureClipboardErrorCode.malformedUnicode,
    );
  }
}
