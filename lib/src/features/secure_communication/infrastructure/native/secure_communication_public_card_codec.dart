import 'dart:convert';
import 'dart:typed_data';

import '../../application/public_contact_card_catalog.dart';
import '../../application/public_contact_card_ingress.dart';
import '../../domain/online_card_service.dart';

String encodeCardService(OnlineCardService service) =>
    jsonEncode(service.toJson());

DurablePublicContactCard? decodeNativePublicCard(
  Uint8List bytes,
  int checkpoint,
) {
  final data = jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
  if (data['version'] != 1 || data['present'] is! bool) {
    throw const FormatException('Invalid public card response.');
  }
  if (data['present'] == false) return null;
  final created = data['created'] as int;
  final expires = data['expires'] as int;
  final entries = (data['entries'] as List<dynamic>)
      .map((raw) {
        final entry = raw as Map<String, dynamic>;
        final reason = entry['reason'] as int;
        if (reason < 0 || reason > PublicContactCardBurnReason.values.length) {
          throw const FormatException('Invalid card status.');
        }
        return DurablePublicContactCardEntry(
          binding: PublicContactCardIngressEntry(
            entryId: _decodeFixed(entry['id'], 16),
            routeTag: _decodeFixed(entry['route'], 16),
            keyPackageReference: _decodeFixed(entry['reference'], 32),
            createdAtSlot: created,
            expiresAtSlot: expires,
          ),
          reason: reason == 0
              ? null
              : PublicContactCardBurnReason.values[reason - 1],
        );
      })
      .toList(growable: false);
  return DurablePublicContactCard(
    cardId: _decodeFixed(data['id'], 16),
    signedBytes: decodeNativeCardBase64(data['card']),
    createdAtSlot: created,
    expiresAtSlot: expires,
    generation: data['generation'] as int,
    checkpointGeneration: checkpoint,
    entries: entries,
    service: OnlineCardService.fromJson(
      data['service'] as Map<String, dynamic>,
    ),
    receiverToken: data['receiverToken'] as String,
  );
}

Uint8List _decodeFixed(Object? value, int length) {
  final bytes = decodeNativeCardBase64(value);
  if (bytes.length != length || bytes.every((byte) => byte == 0)) {
    throw const FormatException('Invalid public card identifier.');
  }
  return bytes;
}

/// Native JSON uses exactly RFC 4648 URL_SAFE_NO_PAD, never permissive variants.
Uint8List decodeNativeCardBase64(Object? value) {
  if (value is! String ||
      value.isEmpty ||
      !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value)) {
    throw const FormatException('Invalid native public card encoding.');
  }
  final bytes = base64Url.decode(base64Url.normalize(value));
  if (base64Url.encode(bytes).replaceAll('=', '') != value) {
    throw const FormatException('Non-canonical native public card encoding.');
  }
  return bytes;
}
