import 'dart:typed_data';

import '../root_key_derivation.dart';

class ToolboxOpaqueEnvelopeV1 {
  const ToolboxOpaqueEnvelopeV1({
    required this.kdfSettings,
    required this.salt,
    required this.metadataNonce,
    required this.metadataCipher,
    required this.cipherBytes,
  });

  final KdfSettings kdfSettings;
  final Uint8List salt;
  final Uint8List metadataNonce;
  final Uint8List metadataCipher;
  final Uint8List cipherBytes;
}

Uint8List cryptoUint64Bytes(int value) {
  return Uint8List.fromList(
    List<int>.generate(8, (index) => (value >> ((7 - index) * 8)) & 255),
  );
}

Uint8List cryptoUint32Bytes(int value) {
  return Uint8List.fromList(
    List<int>.generate(4, (index) => (value >> ((3 - index) * 8)) & 255),
  );
}
