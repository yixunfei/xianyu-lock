import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/send_origin.dart';

// Structural fixture only. Its zero MAC is intentionally invalid in native storage.
SecureCommunicationSendOrigin originFixture({
  required Uint8List wire,
  int operation = 5,
  int role = 1,
  int generation = 7,
  int slot = 12,
  int command = 3,
}) {
  final bytes = Uint8List(160);
  bytes.setAll(0, ascii.encode('CVTORG01'));
  bytes.fillRange(16, 32, generation);
  bytes.fillRange(32, 64, 2);
  bytes.fillRange(64, 80, command);
  bytes.setAll(80, crypto.sha256.convert(wire).bytes);
  ByteData.sublistView(bytes)
    ..setUint32(8, operation)
    ..setUint32(12, role)
    ..setUint64(112, slot)
    ..setUint32(120, wire.length);
  return SecureCommunicationSendOrigin(bytes);
}
