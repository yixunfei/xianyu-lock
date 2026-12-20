import 'dart:convert';

// Dart strips an initial UTF-8 BOM. Keep it for byte-exact encrypted text.
String decodePlaintextUtf8(List<int> bytes) {
  final text = utf8.decode(bytes, allowMalformed: false);
  return bytes.length >= 3 &&
          bytes[0] == 0xef &&
          bytes[1] == 0xbb &&
          bytes[2] == 0xbf
      ? '\ufeff$text'
      : text;
}
