import 'dart:convert';
import 'dart:typed_data';

import 'send_origin.dart';

/// Native-authenticated local metadata, not a transport or delivery receipt.
final class SecureCommunicationOutboxEntry {
  SecureCommunicationOutboxEntry._(Map<String, dynamic> value)
    : sequence = _integer(value['sequence'], 0, 0x7fffffffffffffff),
      operation = _integer(value['operation'], 2, 17),
      recordedAt = DateTime.fromMillisecondsSinceEpoch(
        _integer(value['recordedAtMs'], 1, 253402300799999),
        isUtc: true,
      ),
      byteLength = _integer(value['byteLength'], 1, 524416),
      objectId = _identifier(value['objectId'], 32),
      commandId = _identifier(value['commandId'], 16) {
    if (!SecureCommunicationSendOrigin.kinds.containsKey(operation) ||
        value.length != 6) {
      throw const FormatException('Invalid outbox entry.');
    }
  }

  final int sequence;
  final int operation;
  final DateTime recordedAt;
  final int byteLength;
  final String objectId;
  final String commandId;
  String get kind => SecureCommunicationSendOrigin.kinds[operation]!;

  bool matches(SecureCommunicationSendOrigin origin, Uint8List wire) =>
      operation == origin.operation &&
      byteLength == wire.length &&
      objectId == base64Url.encode(origin.bytes.sublist(80, 112)) &&
      commandId == base64Url.encode(origin.bytes.sublist(64, 80)) &&
      origin.matchesWire(wire);
}

final class SecureCommunicationOutboxPage {
  SecureCommunicationOutboxPage._(this.entries, this.nextBefore);

  factory SecureCommunicationOutboxPage.decode(
    Uint8List bytes, {
    int before = 0,
  }) {
    if (bytes.isEmpty || bytes.length > maxEncodedBytes || before < 0) {
      throw const FormatException('Invalid outbox page size or cursor.');
    }
    final value = jsonDecode(utf8.decode(bytes));
    if (value is! Map<String, dynamic> ||
        value.length != 3 ||
        value['version'] != 1 ||
        value['entries'] is! List ||
        !value.containsKey('nextBefore')) {
      throw const FormatException('Invalid outbox page.');
    }
    final raw = value['entries'] as List;
    if (raw.length > pageSize) {
      throw const FormatException('Outbox page exceeds bound.');
    }
    final entries = <SecureCommunicationOutboxEntry>[];
    final objects = <String>{};
    final commands = <String>{};
    var previous = before;
    for (final row in raw) {
      if (row is! Map<String, dynamic>) {
        throw const FormatException('Invalid outbox row.');
      }
      final entry = SecureCommunicationOutboxEntry._(row);
      if (((entries.isNotEmpty || before != 0) && entry.sequence >= previous) ||
          !objects.add(entry.objectId) ||
          !commands.add(entry.commandId)) {
        throw const FormatException('Outbox page order or identity mismatch.');
      }
      entries.add(entry);
      previous = entry.sequence;
    }
    final next = value['nextBefore'] == null
        ? null
        : _integer(value['nextBefore'], 1, 0x7fffffffffffffff);
    if (next != null &&
        (entries.length != pageSize || next != entries.last.sequence)) {
      throw const FormatException('Invalid outbox continuation.');
    }
    return SecureCommunicationOutboxPage._(List.unmodifiable(entries), next);
  }

  static const pageSize = 32;
  static const maxEncodedBytes = 16384;
  final List<SecureCommunicationOutboxEntry> entries;
  final int? nextBefore;
}

int _integer(Object? value, int minimum, int maximum) {
  if (value is! int || value < minimum || value > maximum) {
    throw const FormatException('Invalid outbox integer.');
  }
  return value;
}

String _identifier(Object? value, int length) {
  if (value is! String || value.length != ((length + 2) ~/ 3) * 4) {
    throw const FormatException('Invalid outbox identifier.');
  }
  final decoded = base64Url.decode(value);
  if (decoded.length != length ||
      decoded.every((byte) => byte == 0) ||
      base64Url.encode(decoded) != value) {
    throw const FormatException('Invalid outbox identifier encoding.');
  }
  return value;
}
