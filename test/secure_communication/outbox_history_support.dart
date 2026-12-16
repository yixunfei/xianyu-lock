import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/send_origin.dart';

Map<String, Object?> historyEntry({
  int sequence = 0,
  int operation = 5,
  SecureCommunicationSendOrigin? origin,
}) => {
  'sequence': sequence,
  'operation': origin?.operation ?? operation,
  'recordedAtMs': 1789259400000,
  'byteLength': origin?.wireLength ?? 256,
  'objectId': base64Url.encode(
    origin?.bytes.sublist(80, 112) ??
        Uint8List.fromList(List.filled(32, sequence + 1)),
  ),
  'commandId': base64Url.encode(
    origin?.bytes.sublist(64, 80) ??
        Uint8List.fromList(List.filled(16, sequence + 1)),
  ),
};

Uint8List historyBytes(List<Map<String, Object?>> entries, {int? nextBefore}) =>
    Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'version': 1,
          'entries': entries,
          'nextBefore': nextBefore,
        }),
      ),
    );
