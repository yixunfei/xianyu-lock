import 'dart:convert';
import 'dart:typed_data';

import 'communication_artifact_json.dart';
import 'send_origin.dart';

/// Public routing metadata and ciphertext only. Native authentication, session
/// binding and replay admission remain mandatory after this bounded decoder.
final class SecureCommunicationArtifact {
  SecureCommunicationArtifact({
    required this.kind,
    required Uint8List generation,
    required this.senderRole,
    required this.slot,
    required Uint8List bytes,
    this.nativeOrigin,
  }) : generation = Uint8List.fromList(generation).asUnmodifiableView(),
       bytes = Uint8List.fromList(bytes).asUnmodifiableView() {
    if (!kinds.contains(kind) ||
        generation.length != 16 ||
        generation.every((v) => v == 0) ||
        senderRole < 1 ||
        senderRole > 2 ||
        slot < 0 ||
        slot > 0x7fffffffffffffff ||
        bytes.isEmpty ||
        bytes.length > 524416) {
      throw const FormatException('Invalid communication artifact.');
    }
    if (nativeOrigin != null &&
        !nativeOrigin!.matches(
          kind: kind,
          generation: this.generation,
          senderRole: senderRole,
          slot: slot,
          wire: this.bytes,
        )) {
      throw const FormatException('Native origin does not bind the artifact.');
    }
  }
  static const maximumFileBytes = 768 * 1024;
  static const kinds = {
    'invitation',
    'bootstrap',
    'bootstrapAck',
    'message',
    'commit',
    'commitAck',
    'updateRequest',
    'snapshot',
  };
  final String kind;
  final Uint8List generation;
  final int senderRole;
  final int slot;
  final Uint8List bytes;
  final SecureCommunicationSendOrigin? nativeOrigin;

  Uint8List encode() => Uint8List.fromList(
    utf8.encode(
      jsonEncode({
        'version': 1,
        'kind': kind,
        'generation': base64Url.encode(generation),
        'senderRole': senderRole,
        'slot': slot,
        'ciphertext': base64Url.encode(bytes),
      }),
    ),
  );

  static SecureCommunicationArtifact decode(Uint8List bytes) {
    if (bytes.isEmpty || bytes.length > maximumFileBytes) {
      throw const FormatException('Artifact exceeds limit.');
    }
    return decodeText(utf8.decode(bytes, allowMalformed: false));
  }

  static SecureCommunicationArtifact decodeText(String text) {
    if (text.isEmpty ||
        text.length > maximumFileBytes ||
        utf8.encode(text).length > maximumFileBytes) {
      throw const FormatException('Artifact exceeds limit.');
    }
    final value = decodeCommunicationArtifactJson(text);
    if (value.length != 6 ||
        value['version'] is! int ||
        value['version'] != 1 ||
        value['kind'] is! String ||
        value['generation'] is! String ||
        value['senderRole'] is! int ||
        value['slot'] is! int ||
        value['ciphertext'] is! String) {
      throw const FormatException('Invalid communication artifact.');
    }
    return SecureCommunicationArtifact(
      kind: value['kind'] as String,
      generation: _decodeBase64(value['generation'] as String),
      senderRole: value['senderRole'] as int,
      slot: value['slot'] as int,
      bytes: _decodeBase64(value['ciphertext'] as String),
    );
  }

  static Uint8List _decodeBase64(String encoded) {
    final bytes = base64Url.decode(encoded);
    if (base64Url.encode(bytes) != encoded) {
      throw const FormatException('Non-canonical artifact Base64.');
    }
    return bytes;
  }
}
