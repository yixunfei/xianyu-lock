import 'dart:convert';
import 'dart:typed_data';

/// A transport capability. Possession never authenticates an MLS participant.
final class RelayAuthorization {
  RelayAuthorization._(Map<String, dynamic> value)
    : route = value['route'] as String,
      _token = value['token'] as String,
      permission = value['permission'] as String,
      bindingDigest = _decode(value['bindingDigest'], 32),
      generation = _decode(value['generation'], 16),
      objectBytes = value['objectBytes'] as int,
      expiresAt = DateTime.fromMillisecondsSinceEpoch(
        (value['expiresAt'] as int) * 1000,
        isUtc: true,
      ),
      _age = Stopwatch()..start() {
    _decode(route, 16);
    _decode(_token, 32);
    _remaining = expiresAt.difference(DateTime.now().toUtc());
    if (!const ['send', 'receive'].contains(permission) ||
        objectBytes < 1 ||
        objectBytes > 768 * 1024 ||
        _remaining <= Duration.zero ||
        _remaining > const Duration(minutes: 10)) {
      throw const FormatException('Invalid or expired relay authorization.');
    }
  }

  factory RelayAuthorization.decode(String text) {
    try {
      if (text.length > 4096) throw const FormatException();
      final value = jsonDecode(text);
      if (value is! Map<String, dynamic> ||
          value.length != 9 ||
          value['version'] is! int ||
          value['version'] != 1 ||
          value['type'] != 'cvt-relay-authorization' ||
          value['objectBytes'] is! int ||
          value['expiresAt'] is! int) {
        throw const FormatException();
      }
      return RelayAuthorization._(value);
    } on Object {
      throw const FormatException('Invalid or expired relay authorization.');
    }
  }

  final String route, permission;
  final String _token;
  final Uint8List bindingDigest, generation;
  final int objectBytes;
  final DateTime expiresAt;
  final Stopwatch _age;
  late final Duration _remaining;
  bool get current =>
      _age.elapsed < _remaining && DateTime.now().toUtc().isBefore(expiresAt);
  bool get canSend => permission == 'send';
  bool get canReceive => permission == 'receive';
  Uint8List get routeTag => _decode(route, 16);

  bool matchesScope({
    required List<int> binding,
    required List<int> conversation,
  }) =>
      base64Url.encode(binding) == base64Url.encode(bindingDigest) &&
      base64Url.encode(conversation) == base64Url.encode(generation);

  Map<String, String> get headers => {
    'authorization': 'Bearer $_token',
    'x-cvt-binding-digest': base64Url.encode(bindingDigest).replaceAll('=', ''),
    'x-cvt-generation': base64Url.encode(generation).replaceAll('=', ''),
  };

  static Uint8List _decode(dynamic raw, int length) {
    if (raw is! String || raw.isEmpty || raw.contains('=')) {
      throw const FormatException('Invalid relay credential encoding.');
    }
    final bytes = base64Url.decode(base64Url.normalize(raw));
    if (bytes.length != length ||
        bytes.every((v) => v == 0) ||
        base64Url.encode(bytes).replaceAll('=', '') != raw) {
      throw const FormatException('Invalid relay credential encoding.');
    }
    return bytes.asUnmodifiableView();
  }

  @override
  String toString() => 'RelayAuthorization(<redacted>)';
}
