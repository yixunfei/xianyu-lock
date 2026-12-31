import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;

import 'secure_communication_send_record.dart';

/// Bounded ciphertext catalog codec. Authentication belongs to native storage;
/// the checksum also permits corruption checks in the file-store test oracle.
abstract final class SecureCommunicationSendCatalog {
  static const maxRecords = 64;
  static const maxBytes = 16 * 1024 * 1024;

  static List<SecureCommunicationSendRecord> decode(String text) {
    if (text.length > maxBytes || utf8.encode(text).length > maxBytes) {
      throw const FormatException('Oversized send catalog.');
    }
    final decoded = jsonDecode(text);
    if (decoded is! Map ||
        decoded['records'] is! List ||
        (decoded['records'] as List).length > maxRecords) {
      throw const FormatException('Invalid send catalog.');
    }
    final history = switch (decoded['version']) {
      1 when decoded.length == 3 => <ArchivedSend>[],
      2
          when decoded.length == 4 &&
              decoded['history'] is List &&
              (decoded['history'] as List).isNotEmpty &&
              (decoded['history'] as List).length <= maxHistory =>
        (decoded['history'] as List).map(ArchivedSend.fromJson).toList(),
      _ => throw const FormatException('Invalid send catalog version.'),
    };
    final records = (decoded['records'] as List)
        .map(SecureCommunicationSendRecord.fromJson)
        .toList();
    if (decoded['checksum'] != _checksum(_body(records, history))) {
      throw const FormatException('Send catalog checksum mismatch.');
    }
    _validateIdentities(records, history);
    return SendRecordSnapshot(records, history);
  }

  static const maxHistory = 32768;

  static String encode(List<SecureCommunicationSendRecord> records) {
    final active = records.toList();
    final history = SendRecordSnapshot.historyOf(records).toList();
    _validateIdentities(active, history);
    final receiptReserve =
        active
            .where(
              (r) => r.status != SecureCommunicationSendRecordStatus.accepted,
            )
            .length *
        8192;
    while (true) {
      if (active.length <= maxRecords) {
        final body = _body(active, history);
        final text = jsonEncode({
          'version': history.isEmpty ? 1 : 2,
          ...body,
          'checksum': _checksum(body),
        });
        if (utf8.encode(text).length <= maxBytes - receiptReserve) return text;
      }
      final index = active.indexWhere(
        (r) => r.status == SecureCommunicationSendRecordStatus.accepted,
      );
      if (index < 0 || history.length >= maxHistory) {
        throw StateError('Send catalog capacity reached.');
      }
      history.add(ArchivedSend.accepted(active.removeAt(index)));
    }
  }

  static Map<String, Object> _body(
    List<SecureCommunicationSendRecord> records,
    List<ArchivedSend> history,
  ) => {
    'records': records.map((value) => value.toJson()).toList(),
    if (history.isNotEmpty) 'history': history.map((v) => v.toJson()).toList(),
  };

  static void _validateIdentities(
    List<SecureCommunicationSendRecord> records,
    List<ArchivedSend> history,
  ) {
    final ids = <String>{},
        attempts = <String>{},
        operations = <String>{},
        artifacts = <String>{},
        business = <String>{};
    void claim(
      String id,
      String attempt,
      String? operation,
      String artifact,
      String? origin,
    ) {
      if (!ids.add(id) ||
          !attempts.add(attempt) ||
          !artifacts.add(artifact) ||
          (operation != null && !operations.add(operation)) ||
          (origin != null && !business.add(origin))) {
        throw const FormatException('Duplicate send records.');
      }
    }

    for (final old in history) {
      claim(old.id, old.attempt, old.transport, old.artifact, old.business);
    }
    for (final r in records) {
      claim(
        r.logicalOperationId,
        r.attemptId,
        r.transportOperationId,
        r.artifactDigest,
        r.nativeOrigin?.businessId,
      );
    }
  }

  static String _checksum(Map<String, Object> body) => crypto.sha256
      .convert(
        utf8.encode(
          jsonEncode({
            'domain': body.containsKey('history')
                ? 'cvt.secure-communication/send-catalog/v2'
                : 'cvt.secure-communication/send-catalog/v1',
            ...body,
          }),
        ),
      )
      .toString();
}
