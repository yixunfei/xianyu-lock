final class ToolboxPublicSpaceErrorDetails {
  const ToolboxPublicSpaceErrorDetails._();

  static const int maxDisplayedCharacters = 2048;
  static const int maxSanitizedInputCharacters = 8 * 1024;

  static final RegExp _headerSecret = RegExp(
    r'\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key)\s*[:=]\s*[^\r\n]+',
    caseSensitive: false,
  );
  static final RegExp _structuredSecret = RegExp(
    r'''((?:["']?)(?:access[_-]?token|refresh[_-]?token|token|api[_-]?key|key|secret|signature|authorization|cookie)(?:["']?)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^,\s;}]+)''',
    caseSensitive: false,
  );
  static final RegExp _authorizationValue = RegExp(
    r'\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+',
    caseSensitive: false,
  );
  static final RegExp _querySecret = RegExp(
    r'([?&](?:access[_-]?token|refresh[_-]?token|api[_-]?key|key|secret|signature|sig|x-amz-(?:credential|signature|security-token))=)[^&#\s]*',
    caseSensitive: false,
  );
  static final RegExp _urlFragment = RegExp(r'(https?://[^\s#]+)#[^\s]+');
  static final RegExp _windowsPath = RegExp(
    r'\b[A-Za-z]:\\(?:[^\\\r\n]+\\)*[^\\\r\n]*',
  );
  static final RegExp _unixPath = RegExp(
    r'(?<![\w:/])/(?:[^/\s\r\n]+/)*[^/\s\r\n]+',
  );

  static String? sanitize(Object? value) {
    if (value == null) {
      return null;
    }
    final raw = value.toString();
    final inputWasTruncated = raw.length > maxSanitizedInputCharacters;
    final boundedInput = inputWasTruncated
        ? raw.substring(0, maxSanitizedInputCharacters)
        : raw;
    var text = _removeUnsafeControls(boundedInput).trim();
    if (text.isEmpty) {
      return null;
    }
    text = text.replaceAllMapped(
      _headerSecret,
      (match) => '${match.group(1)}: [REDACTED]',
    );
    text = text.replaceAllMapped(
      _structuredSecret,
      (match) => '${match.group(1)}[REDACTED]',
    );
    text = text.replaceAllMapped(
      _authorizationValue,
      (match) => '${match.group(1)} [REDACTED]',
    );
    text = text.replaceAllMapped(
      _querySecret,
      (match) => '${match.group(1)}[REDACTED]',
    );
    text = text.replaceAllMapped(
      _urlFragment,
      (match) => '${match.group(1)}#[REDACTED]',
    );
    text = text.replaceAll(_windowsPath, '[LOCAL_PATH]');
    text = text.replaceAll(_unixPath, '[LOCAL_PATH]');
    if (!inputWasTruncated && text.length <= maxDisplayedCharacters) {
      return text;
    }
    const suffix = '\n[details truncated]';
    final prefixLength = text.length < maxDisplayedCharacters - suffix.length
        ? text.length
        : maxDisplayedCharacters - suffix.length;
    return '${text.substring(0, prefixLength)}$suffix';
  }

  static String describeUnexpected(Object error, {required String stage}) {
    return sanitize(
          'stage=$stage\n'
          'exception=${error.runtimeType}\n'
          'message=$error',
        ) ??
        'stage=$stage\nexception=${error.runtimeType}';
  }

  static String _removeUnsafeControls(String input) {
    final output = StringBuffer();
    for (final rune in input.runes) {
      if (rune == 0x0a) {
        output.writeCharCode(rune);
      } else if (rune == 0x09 || rune == 0x0d) {
        output.write(' ');
      } else if (rune < 0x20 ||
          (rune >= 0x7f && rune <= 0x9f) ||
          (rune >= 0x202a && rune <= 0x202e) ||
          (rune >= 0x2066 && rune <= 0x2069)) {
        output.write(' ');
      } else {
        output.writeCharCode(rune);
      }
    }
    return output.toString();
  }
}
