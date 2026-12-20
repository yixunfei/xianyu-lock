import 'dart:convert';

/// Keep completed files outside the namespace reserved for hidden and
/// in-progress outputs. Call after basename sanitization and truncation.
String publishedFileName(String name) {
  if (name.startsWith('.')) name = '_${name.substring(1)}';
  const suffix = '.cvt-pending';
  if (name.endsWith(suffix)) {
    name = '${name.substring(0, name.length - suffix.length)}_cvt-pending';
  }
  return name;
}

/// Budget a sanitized basename together with its collision suffix. The
/// caller supplies the fallback if truncation leaves no usable characters.
String fitPublishedFileName(
  String value, {
  String suffix = '',
  int maxBytes = 255,
}) {
  if (maxBytes < 4 ||
      maxBytes > 255 ||
      utf8.encode(suffix).length > maxBytes - 4) {
    throw ArgumentError('Invalid output name budget.');
  }
  // Keep the actual extension, including non-ASCII ones. An overlong
  // extension that cannot leave room for one scalar is part of the stem.
  const maxCodeUnits = 180;
  final dot = value.lastIndexOf('.');
  var tail = suffix;
  var stem = value;
  if (dot > 0 && value.length - dot + suffix.length <= maxCodeUnits - 2) {
    final candidate = '$suffix${value.substring(dot)}';
    if (utf8.encode(candidate).length <= maxBytes - 4) {
      tail = candidate;
      stem = value.substring(0, dot);
    }
  }
  var remaining = maxBytes - utf8.encode(tail).length;
  final maxUnits = maxCodeUnits - tail.length;
  var end = 0;
  for (final rune in stem.runes) {
    final units = rune > 0xffff ? 2 : 1;
    final bytes = switch (rune) {
      <= 0x7f => 1,
      <= 0x7ff => 2,
      <= 0xffff => 3,
      _ => 4,
    };
    if (end + units > maxUnits || bytes > remaining) break;
    remaining -= bytes;
    end += units;
  }
  final name = '${stem.substring(0, end)}$tail'.replaceFirst(
    RegExp(r'[. ]+$'),
    '',
  );
  return publishedFileName(name);
}
