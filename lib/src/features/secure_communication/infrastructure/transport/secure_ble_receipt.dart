import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'secure_transport_framing.dart';

/// Public transport receipt: CVTBLE01, stream ID, byte length and SHA-256.
Uint8List secureBleReceiptForFrames(List<Uint8List> frames) {
  if (frames.isEmpty || frames.length > 1024) {
    throw const FormatException('Invalid BLE frame count.');
  }
  final first = SecureCapsuleFragment.decode(frames.first);
  if (first.fragmentCount != frames.length) {
    throw const FormatException('Incomplete BLE send.');
  }
  final reassembler = SecureCapsuleReassembler(
    streamId: first.streamId,
    capsuleLength: first.capsuleLength,
    fragmentCount: first.fragmentCount,
  );
  for (final encoded in frames) {
    if (encoded.length <= 34 ||
        encoded.length > 514 ||
        reassembler.push(SecureCapsuleFragment.decode(encoded)) ==
            SecureFragmentDisposition.duplicate) {
      throw const FormatException('Invalid BLE send frame.');
    }
  }
  final capsule = reassembler.finish();
  final receipt = Uint8List(48);
  receipt.setRange(0, 8, const [67, 86, 84, 66, 76, 69, 48, 49]);
  ByteData.sublistView(receipt)
    ..setUint32(8, first.streamId, Endian.big)
    ..setUint32(12, capsule.length, Endian.big);
  receipt.setRange(16, 48, sha256.convert(capsule).bytes);
  return receipt;
}
