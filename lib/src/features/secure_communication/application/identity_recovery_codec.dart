import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import '../domain/secure_communication_limits.dart';
import 'identity_recovery_ports.dart';

/// A versioned file envelope around the native encrypted recovery blob.
/// The recovery key is deliberately not part of this envelope.
abstract final class IdentityRecoveryFileCodec {
  static const List<int> _magic = <int>[0x43, 0x56, 0x52, 0x31]; // CVR1
  static const int _version = 1;
  static const int _headerBytes = 4 + 1 + 4 + 32;

  static Uint8List encode(IdentityRecoveryArtifact artifact) {
    final payload = artifact.bytes;
    final digest = Uint8List.fromList(crypto.sha256.convert(payload).bytes);
    final output = Uint8List(_headerBytes + payload.length);
    output.setRange(0, 4, _magic);
    output[4] = _version;
    _writeUint32(output, 5, payload.length);
    output.setRange(9, 41, digest);
    output.setRange(41, output.length, payload);
    return output;
  }

  static IdentityRecoveryArtifact decode(Uint8List encoded) {
    if (encoded.length < _headerBytes || !_matchesMagic(encoded)) {
      throw const FormatException('Invalid identity recovery file header.');
    }
    if (encoded[4] != _version) {
      throw const FormatException(
        'Unsupported identity recovery file version.',
      );
    }
    final length = _readUint32(encoded, 5);
    if (length <= 0 ||
        length > SecureCommunicationLimits.maxIdentityRecoveryBytes ||
        encoded.length != _headerBytes + length) {
      throw const FormatException('Invalid identity recovery file length.');
    }
    final payload = Uint8List.fromList(encoded.sublist(_headerBytes));
    final expected = encoded.sublist(9, 41);
    final actual = crypto.sha256.convert(payload).bytes;
    var difference = 0;
    for (var index = 0; index < expected.length; index++) {
      difference |= expected[index] ^ actual[index];
    }
    if (difference != 0) {
      throw const FormatException('Identity recovery file checksum failed.');
    }
    return IdentityRecoveryArtifact(payload);
  }

  static bool _matchesMagic(Uint8List value) {
    for (var index = 0; index < _magic.length; index++) {
      if (value[index] != _magic[index]) return false;
    }
    return true;
  }

  static void _writeUint32(Uint8List target, int offset, int value) {
    target[offset] = value >> 24;
    target[offset + 1] = value >> 16;
    target[offset + 2] = value >> 8;
    target[offset + 3] = value;
  }

  static int _readUint32(Uint8List source, int offset) =>
      (source[offset] << 24) |
      (source[offset + 1] << 16) |
      (source[offset + 2] << 8) |
      source[offset + 3];
}
