import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

/// Local native attestation metadata. Only native storage verifies its MAC.
/// These bytes must never be included in the public communication envelope.
final class SecureCommunicationSendOrigin {
  SecureCommunicationSendOrigin(Uint8List bytes)
    : bytes = Uint8List.fromList(bytes).asUnmodifiableView() {
    if (bytes.length != byteLength ||
        ascii.decode(bytes.sublist(0, 8), allowInvalid: true) != 'CVTORG01') {
      throw const FormatException('Invalid native send origin.');
    }
    final data = ByteData.sublistView(this.bytes);
    operation = data.getUint32(8);
    senderRole = data.getUint32(12);
    slot = data.getUint64(112);
    wireLength = data.getUint32(120);
    if (!kinds.containsKey(operation) ||
        senderRole < 1 ||
        senderRole > 2 ||
        slot < 0 ||
        slot > 0x7fffffffffffffff ||
        wireLength < 1 ||
        wireLength > 524416 ||
        data.getUint32(124) != 0 ||
        [
          this.bytes.sublist(16, 32),
          this.bytes.sublist(32, 64),
          this.bytes.sublist(64, 80),
          this.bytes.sublist(80, 112),
        ].any((field) => field.every((byte) => byte == 0))) {
      throw const FormatException('Invalid native send origin facts.');
    }
  }
  factory SecureCommunicationSendOrigin.decode(String encoded) {
    if (encoded.length != 216) {
      throw const FormatException('Invalid native send origin encoding.');
    }
    final bytes = base64Url.decode(encoded);
    if (base64Url.encode(bytes) != encoded) {
      throw const FormatException('Noncanonical native send origin.');
    }
    return SecureCommunicationSendOrigin(bytes);
  }
  static const byteLength = 160;
  static const kinds = {
    2: 'bootstrap',
    3: 'bootstrapAck',
    5: 'message',
    7: 'commit',
    8: 'commitAck',
    16: 'updateRequest',
    17: 'commit',
  };
  final Uint8List bytes;
  late final int operation;
  late final int senderRole;
  late final int slot;
  late final int wireLength;
  String get kind => kinds[operation]!;
  bool matchesWire(Uint8List wire) =>
      wireLength == wire.length &&
      base64Url.encode(crypto.sha256.convert(wire).bytes) ==
          base64Url.encode(bytes.sublist(80, 112));
  String get businessId => base64Url.encode([
    ...bytes.sublist(32, 64),
    ...bytes.sublist(16, 32),
    ...bytes.sublist(80, 112),
  ]);

  bool matches({
    required String kind,
    required Uint8List generation,
    required int senderRole,
    required int slot,
    required Uint8List wire,
  }) =>
      this.kind == kind &&
      this.senderRole == senderRole &&
      this.slot == slot &&
      wireLength == wire.length &&
      base64Url.encode(generation) == base64Url.encode(bytes.sublist(16, 32)) &&
      base64Url.encode(crypto.sha256.convert(wire).bytes) ==
          base64Url.encode(bytes.sublist(80, 112));
}
