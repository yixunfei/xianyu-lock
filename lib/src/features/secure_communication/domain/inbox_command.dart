import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'communication_artifact.dart';

/// Immutable local routing for one originally prepared inbound command.
final class SecureCommunicationInboxCommand {
  SecureCommunicationInboxCommand({
    required Uint8List id,
    required Uint8List admissionId,
    required Uint8List identityHash,
    required Uint8List generation,
    required Uint8List wireDigest,
    required this.role,
    required this.operation,
  }) : id = _fixed(id, 16),
       admissionId = _fixed(admissionId, 16),
       identityHash = _fixed(identityHash, 32),
       generation = _fixed(generation, 16),
       wireDigest = _fixed(wireDigest, 32) {
    if (!operations.values.contains(operation) || ![1, 2].contains(role)) {
      throw const FormatException('Invalid inbox command routing.');
    }
  }
  static const operations = {
    'bootstrap': 3,
    'bootstrapAck': 4,
    'message': 6,
    'commit': 8,
    'commitAck': 9,
    'updateRequest': 17,
  };
  final Uint8List id;
  final Uint8List admissionId;
  final Uint8List identityHash;
  final Uint8List generation;
  final Uint8List wireDigest;
  final int role;
  final int operation;

  bool matches(SecureCommunicationArtifact artifact) =>
      operations[artifact.kind] == operation &&
      role != artifact.senderRole &&
      base64Url.encode(generation) == base64Url.encode(artifact.generation) &&
      base64Url.encode(wireDigest) ==
          base64Url.encode(sha256.convert(artifact.bytes).bytes);

  Map<String, Object?> toJson() => {
    'id': base64Url.encode(id),
    'admissionId': base64Url.encode(admissionId),
    'identityHash': base64Url.encode(identityHash),
    'generation': base64Url.encode(generation),
    'wireDigest': base64Url.encode(wireDigest),
    'role': role,
    'operation': operation,
  };

  factory SecureCommunicationInboxCommand.fromJson(Object? value) {
    if (value is! Map<String, dynamic> ||
        value.length != 7 ||
        value['role'] is! int ||
        value['operation'] is! int) {
      throw const FormatException('Invalid inbox command.');
    }
    return SecureCommunicationInboxCommand(
      id: _decode(value['id'], 16),
      admissionId: _decode(value['admissionId'], 16),
      identityHash: _decode(value['identityHash'], 32),
      generation: _decode(value['generation'], 16),
      wireDigest: _decode(value['wireDigest'], 32),
      role: value['role'] as int,
      operation: value['operation'] as int,
    );
  }
}

Uint8List _fixed(Uint8List bytes, int length) {
  if (bytes.length != length || bytes.every((byte) => byte == 0)) {
    throw const FormatException('Invalid inbox command identifier.');
  }
  return Uint8List.fromList(bytes).asUnmodifiableView();
}

Uint8List _decode(Object? value, int length) {
  if (value is! String || value.length != ((length + 2) ~/ 3) * 4) {
    throw const FormatException('Invalid inbox command encoding.');
  }
  final bytes = base64Url.decode(value);
  if (base64Url.encode(bytes) != value) {
    throw const FormatException('Noncanonical inbox command.');
  }
  return _fixed(bytes, length);
}
