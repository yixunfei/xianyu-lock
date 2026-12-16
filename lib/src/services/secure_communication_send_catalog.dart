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
        decoded.length != 3 ||
        decoded['version'] != 1 ||
        decoded['records'] is! List ||
        (decoded['records'] as List).length > maxRecords) {
      throw const FormatException('Invalid send catalog.');
    }
    final records = (decoded['records'] as List)
        .map(SecureCommunicationSendRecord.fromJson)
        .toList();
    if (decoded['checksum'] != _checksum(records)) {
      throw const FormatException('Send catalog checksum mismatch.');
    }
    _validateIdentities(records);
    return List.unmodifiable(records);
  }

  static String encode(List<SecureCommunicationSendRecord> records) {
    if (records.length > maxRecords) {
      throw StateError('Send catalog capacity reached.');
    }
    _validateIdentities(records);
    final text = jsonEncode({
      'version': 1,
      'records': records.map((value) => value.toJson()).toList(),
      'checksum': _checksum(records),
    });
    final receiptReserve =
        records
            .where(
              (value) =>
                  value.status != SecureCommunicationSendRecordStatus.accepted,
            )
            .length *
        8192;
    if (utf8.encode(text).length > maxBytes - receiptReserve) {
      throw StateError('Send catalog capacity reached.');
    }
    return text;
  }

  static void _validateIdentities(List<SecureCommunicationSendRecord> records) {
    if (records.map((value) => value.logicalOperationId).toSet().length !=
            records.length ||
        records.map((value) => value.artifactDigest).toSet().length !=
            records.length ||
        records.map((value) => value.attemptId).toSet().length !=
            records.length) {
      throw const FormatException('Duplicate send records.');
    }
    final operations = records
        .map((value) => value.transportOperationId)
        .whereType<String>()
        .toList();
    if (operations.toSet().length != operations.length) {
      throw const FormatException('Duplicate transport operations.');
    }
  }

  static String _checksum(List<SecureCommunicationSendRecord> records) => crypto
      .sha256
      .convert(
        utf8.encode(
          jsonEncode({
            'domain': 'cvt.secure-communication/send-catalog/v1',
            'records': records.map((value) => value.toJson()).toList(),
          }),
        ),
      )
      .toString();
}
