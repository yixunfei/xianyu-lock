import 'dart:convert';

/// The envelope is a flat object of six scalar fields. JSON decoding of each
/// token retains standard escape/number rules without losing duplicate keys.
Map<String, Object?> decodeCommunicationArtifactJson(String source) =>
    _ArtifactJsonReader(source).read();

final class _ArtifactJsonReader {
  _ArtifactJsonReader(this.source);
  final String source;
  int offset = 0;

  Map<String, Object?> read() {
    final fields = <String, Object?>{};
    _expect(0x7b);
    while (true) {
      _whitespace();
      final key = _string();
      if (fields.containsKey(key) || fields.length == 6) _invalid();
      _expect(0x3a);
      _whitespace();
      fields[key] = _scalar();
      _whitespace();
      if (_peek == 0x7d) {
        offset++;
        break;
      }
      _expect(0x2c);
    }
    _whitespace();
    if (offset != source.length) _invalid();
    return fields;
  }

  Object? _scalar() {
    if (_peek == 0x22) return _string();
    final start = offset;
    while (offset < source.length && _peek != 0x2c && _peek != 0x7d) {
      if (_peek == 0x7b || _peek == 0x5b) _invalid();
      offset++;
    }
    return jsonDecode(source.substring(start, offset));
  }

  String _string() {
    final start = offset;
    if (_peek != 0x22) _invalid();
    offset++;
    while (offset < source.length) {
      final char = source.codeUnitAt(offset++);
      if (char == 0x22) {
        final value = jsonDecode(source.substring(start, offset)) as String;
        // Dart strings can contain lone surrogates; UTF-8 replacement must not
        // silently change a supplied field into another value.
        if (utf8.decode(utf8.encode(value)) != value) _invalid();
        return value;
      }
      if (char == 0x5c) offset++;
    }
    return _invalid();
  }

  int get _peek => offset < source.length ? source.codeUnitAt(offset) : -1;

  void _expect(int char) {
    _whitespace();
    if (_peek != char) _invalid();
    offset++;
  }

  void _whitespace() {
    while (_peek == 0x20 || _peek == 0x09 || _peek == 0x0a || _peek == 0x0d) {
      offset++;
    }
  }

  Never _invalid() => throw const FormatException('Invalid artifact object.');
}
