import 'dart:convert';
import 'dart:typed_data';

import '../domain/communication_artifact.dart';
import 'durable_identity_ports.dart';
import 'identity_recovery_codec.dart';

enum SecureCommunicationExchangeKind {
  artifact(0),
  contactCard(1),
  identityRecovery(2),
  publicIdentity(3);

  const SecureCommunicationExchangeKind(this.wireId);
  final int wireId;
}

/// Public keys for comparison only. This is neither a signed certificate nor
/// a pairing admission; trust must still be established by the native ceremony.
final class SecureCommunicationPublicIdentity {
  SecureCommunicationPublicIdentity({
    required Uint8List rootPublicKey,
    required Uint8List mlsLeafSignaturePublicKey,
  }) : rootPublicKey = Uint8List.fromList(rootPublicKey).asUnmodifiableView(),
       mlsLeafSignaturePublicKey = Uint8List.fromList(mlsLeafSignaturePublicKey)
           .asUnmodifiableView() {
    for (final key in [rootPublicKey, mlsLeafSignaturePublicKey]) {
      if (key.length != 32 || key.every((byte) => byte == 0)) {
        throw const FormatException('Invalid public identity key.');
      }
    }
  }

  factory SecureCommunicationPublicIdentity.fromFacts(
    SecureCommunicationDurableIdentityFacts facts,
  ) => SecureCommunicationPublicIdentity(
    rootPublicKey: facts.rootPublicKey,
    mlsLeafSignaturePublicKey: facts.mlsLeafSignaturePublicKey,
  );

  final Uint8List rootPublicKey;
  final Uint8List mlsLeafSignaturePublicKey;
}

/// Immutable routing data. Recognizing a kind never authenticates its sender.
final class SecureCommunicationExchangePayload {
  SecureCommunicationExchangePayload._(
    this.kind,
    Uint8List bytes, [
    this.publicIdentity,
  ]) : bytes = Uint8List.fromList(bytes).asUnmodifiableView();

  factory SecureCommunicationExchangePayload.artifact(
    SecureCommunicationArtifact artifact,
  ) => SecureCommunicationExchangePayload._(
    SecureCommunicationExchangeKind.artifact,
    artifact.encode(),
  );

  factory SecureCommunicationExchangePayload.contactCard(Uint8List bytes) {
    // Classify the native online-card wire. Native inspection remains responsible
    // for structure, signature, expiry and service checks before adoption.
    if (bytes.length <= 8 ||
        bytes.length > 128 * 1024 ||
        !SecureCommunicationExchangeCodec._startsWith(
          bytes,
          'CVTONC01'.codeUnits,
        )) {
      throw const FormatException('Invalid public contact card framing.');
    }
    return SecureCommunicationExchangePayload._(
      SecureCommunicationExchangeKind.contactCard,
      bytes,
    );
  }

  factory SecureCommunicationExchangePayload.identityRecovery(
    Uint8List encodedFile,
  ) {
    IdentityRecoveryFileCodec.decode(encodedFile);
    return SecureCommunicationExchangePayload._(
      SecureCommunicationExchangeKind.identityRecovery,
      encodedFile,
    );
  }

  factory SecureCommunicationExchangePayload.publicIdentity(
    SecureCommunicationPublicIdentity identity,
  ) => SecureCommunicationExchangePayload._(
    SecureCommunicationExchangeKind.publicIdentity,
    Uint8List.fromList([
      ...identity.rootPublicKey,
      ...identity.mlsLeafSignaturePublicKey,
    ]),
    identity,
  );

  final SecureCommunicationExchangeKind kind;
  final Uint8List bytes;
  final SecureCommunicationPublicIdentity? publicIdentity;

  SecureCommunicationArtifact get artifact {
    if (kind != SecureCommunicationExchangeKind.artifact) {
      throw StateError('Exchange payload is not an artifact.');
    }
    return SecureCommunicationArtifact.decode(bytes);
  }

  Uint8List encode() => SecureCommunicationExchangeCodec.encode(this);
  String encodeText() => SecureCommunicationExchangeCodec.encodeText(this);
}

/// CVX1 only wraps existing protocol bytes; it does not define a second
/// communication protocol. CVK1 carries two public keys in 91 ASCII bytes.
abstract final class SecureCommunicationExchangeCodec {
  static const int headerBytes = 10;
  static const int maximumBytes =
      SecureCommunicationArtifact.maximumFileBytes + headerBytes;
  static const int maximumTextBytes = 5 + ((maximumBytes + 2) ~/ 3) * 4;
  static const List<int> _magic = [0x43, 0x56, 0x58, 0x31];

  static Uint8List encode(SecureCommunicationExchangePayload payload) {
    final output = Uint8List(headerBytes + payload.bytes.length);
    output.setRange(0, 4, _magic);
    output[4] = 1;
    output[5] = payload.kind.wireId;
    ByteData.sublistView(output).setUint32(6, payload.bytes.length);
    output.setRange(headerBytes, output.length, payload.bytes);
    return output;
  }

  static SecureCommunicationExchangePayload decode(Uint8List input) {
    if (input.isEmpty || input.length > maximumBytes) {
      throw const FormatException('Exchange payload exceeds its limit.');
    }
    if (_startsWith(input, _magic)) return _decodeEnvelope(input);
    if (_startsWith(input, 'CVTONC01'.codeUnits)) {
      return SecureCommunicationExchangePayload.contactCard(input);
    }
    if (_startsWith(input, 'CVR1'.codeUnits)) {
      return SecureCommunicationExchangePayload.identityRecovery(input);
    }
    return decodeText(utf8.decode(input, allowMalformed: false));
  }

  static SecureCommunicationExchangePayload decodeText(String text) {
    if (text.isEmpty ||
        text.length > maximumTextBytes ||
        utf8.encode(text).length > maximumTextBytes) {
      throw const FormatException('Exchange text exceeds its limit.');
    }
    final token = text.trim();
    if (token.startsWith('CVK1.')) {
      return _publicIdentity(_base64(token.substring(5), maximum: 64));
    }
    if (token.startsWith('CVX1.')) {
      return _decodeEnvelope(
        _base64(token.substring(5), maximum: maximumBytes),
      );
    }
    return SecureCommunicationExchangePayload.artifact(
      SecureCommunicationArtifact.decodeText(text),
    );
  }

  static String encodeText(SecureCommunicationExchangePayload payload) =>
      switch (payload.kind) {
        SecureCommunicationExchangeKind.artifact => utf8.decode(payload.bytes),
        SecureCommunicationExchangeKind.publicIdentity =>
          encodePublicIdentityToken(payload.publicIdentity!),
        _ => 'CVX1.${_encodeBase64(payload.encode())}',
      };

  static String encodePublicIdentityToken(
    SecureCommunicationPublicIdentity identity,
  ) =>
      'CVK1.${_encodeBase64([...identity.rootPublicKey, ...identity.mlsLeafSignaturePublicKey])}';

  static SecureCommunicationExchangePayload _publicIdentity(Uint8List bytes) {
    if (bytes.length != 64) {
      throw const FormatException('Invalid public key token length.');
    }
    return SecureCommunicationExchangePayload.publicIdentity(
      SecureCommunicationPublicIdentity(
        rootPublicKey: bytes.sublist(0, 32),
        mlsLeafSignaturePublicKey: bytes.sublist(32),
      ),
    );
  }

  static SecureCommunicationExchangePayload _decodeEnvelope(Uint8List input) {
    if (input.length < headerBytes ||
        input.length > maximumBytes ||
        !_startsWith(input, _magic) ||
        input[4] != 1 ||
        ByteData.sublistView(input).getUint32(6) !=
            input.length - headerBytes) {
      throw const FormatException('Invalid exchange envelope.');
    }
    final body = Uint8List.sublistView(input, headerBytes);
    return switch (input[5]) {
      0 => SecureCommunicationExchangePayload.artifact(
        SecureCommunicationArtifact.decode(body),
      ),
      1 => SecureCommunicationExchangePayload.contactCard(body),
      2 => SecureCommunicationExchangePayload.identityRecovery(body),
      3 => _publicIdentity(body),
      _ => throw const FormatException('Unknown exchange type.'),
    };
  }

  static Uint8List _base64(String encoded, {required int maximum}) {
    if (encoded.isEmpty ||
        encoded.length > ((maximum + 2) ~/ 3) * 4 ||
        !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(encoded)) {
      throw const FormatException('Invalid exchange Base64.');
    }
    final bytes = base64Url.decode(base64Url.normalize(encoded));
    if (bytes.length > maximum || _encodeBase64(bytes) != encoded) {
      throw const FormatException('Non-canonical exchange Base64.');
    }
    return bytes;
  }

  static String _encodeBase64(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');

  static bool _startsWith(List<int> bytes, List<int> prefix) {
    if (bytes.length < prefix.length) return false;
    for (var index = 0; index < prefix.length; index++) {
      if (bytes[index] != prefix[index]) return false;
    }
    return true;
  }
}
