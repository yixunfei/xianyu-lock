import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_recovery_codec.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_recovery_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/secure_communication_exchange.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';

void main() {
  _registerRoundTrips();
  _registerValidation();
}

void _registerRoundTrips() {
  test('round trips typed communication artifacts', () {
    final artifact = SecureCommunicationArtifact(
      kind: 'message',
      generation: Uint8List.fromList(List<int>.generate(16, (i) => i + 1)),
      senderRole: 1,
      slot: 42,
      bytes: Uint8List.fromList(<int>[1, 2, 3]),
    );
    final payload = SecureCommunicationExchangePayload.artifact(artifact);
    final decoded = SecureCommunicationExchangeCodec.decode(payload.encode());

    expect(decoded.kind, SecureCommunicationExchangeKind.artifact);
    expect(decoded.artifact.kind, 'message');
    expect(decoded.artifact.bytes, orderedEquals(<int>[1, 2, 3]));
  });

  test('auto detects existing artifact and recovery file payloads', () {
    final artifact = SecureCommunicationArtifact(
      kind: 'bootstrap',
      generation: Uint8List.fromList(List<int>.generate(16, (i) => i + 1)),
      senderRole: 2,
      slot: 9,
      bytes: Uint8List.fromList(<int>[7]),
    );
    expect(
      SecureCommunicationExchangeCodec.decode(artifact.encode()).kind,
      SecureCommunicationExchangeKind.artifact,
    );
    final recovery = IdentityRecoveryFileCodec.encode(
      IdentityRecoveryArtifact(Uint8List.fromList(<int>[8, 9])),
    );
    expect(
      SecureCommunicationExchangeCodec.decode(recovery).kind,
      SecureCommunicationExchangeKind.identityRecovery,
    );
  });

  test('public identity token stays within text stego payload budget', () {
    final identity = SecureCommunicationPublicIdentity(
      rootPublicKey: Uint8List.fromList(List<int>.filled(32, 1)),
      mlsLeafSignaturePublicKey: Uint8List.fromList(List<int>.filled(32, 2)),
    );
    final token = SecureCommunicationExchangeCodec.encodePublicIdentityToken(
      identity,
    );
    expect(utf8.encode(token).length, 91);
    final decoded = SecureCommunicationExchangeCodec.decodeText(token);
    expect(decoded.kind, SecureCommunicationExchangeKind.publicIdentity);
    expect(decoded.publicIdentity!.rootPublicKey, identity.rootPublicKey);
    expect(
      decoded.publicIdentity!.mlsLeafSignaturePublicKey,
      identity.mlsLeafSignaturePublicKey,
    );
  });

  test('contact cards and recovery packages use the same text envelope', () {
    final card = SecureCommunicationExchangePayload.contactCard(
      Uint8List.fromList([...utf8.encode('CVTONC01'), 4, 5, 6]),
    );
    final decodedCard = SecureCommunicationExchangeCodec.decodeText(
      card.encodeText(),
    );
    expect(decodedCard.kind, SecureCommunicationExchangeKind.contactCard);
    expect(
      decodedCard.bytes,
      orderedEquals([...utf8.encode('CVTONC01'), 4, 5, 6]),
    );

    final identity = SecureCommunicationPublicIdentity(
      rootPublicKey: Uint8List.fromList(List<int>.filled(32, 8)),
      mlsLeafSignaturePublicKey: Uint8List.fromList(List<int>.filled(32, 9)),
    );
    final full = SecureCommunicationExchangePayload.publicIdentity(identity);
    final decodedFull = SecureCommunicationExchangeCodec.decode(full.encode());
    expect(decodedFull.publicIdentity!.rootPublicKey, identity.rootPublicKey);
  });
}

void _registerValidation() {
  test('rejects malformed framing, unknown kinds and oversized inputs', () {
    final identity = SecureCommunicationPublicIdentity(
      rootPublicKey: Uint8List.fromList(List.filled(32, 1)),
      mlsLeafSignaturePublicKey: Uint8List.fromList(List.filled(32, 2)),
    );
    final valid = SecureCommunicationExchangePayload.publicIdentity(identity)
        .encode();
    for (final offset in [4, 5, 9]) {
      final invalid = Uint8List.fromList(valid)..[offset] = 255;
      expect(
        () => SecureCommunicationExchangeCodec.decode(invalid),
        throwsFormatException,
      );
    }
    for (final invalid in [
      Uint8List(0),
      valid.sublist(0, 9),
      Uint8List(SecureCommunicationExchangeCodec.maximumBytes + 1),
      Uint8List.fromList(utf8.encode('CVTONC01')),
    ]) {
      expect(
        () => SecureCommunicationExchangeCodec.decode(invalid),
        throwsFormatException,
      );
    }
    expect(
      () => SecureCommunicationExchangePayload.contactCard(
        Uint8List.fromList([1, 2, 3]),
      ),
      throwsFormatException,
    );
  });

  test(
    'public token rejects padding, alternate trailing bits and empty keys',
    () {
      final token = SecureCommunicationExchangeCodec.encodePublicIdentityToken(
        SecureCommunicationPublicIdentity(
          rootPublicKey: Uint8List.fromList(List.filled(32, 1)),
          mlsLeafSignaturePublicKey: Uint8List.fromList(List.filled(32, 2)),
        ),
      );
      const alphabet =
          'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
      final last = alphabet.indexOf(token[token.length - 1]);
      final alternate =
          token.substring(0, token.length - 1) + alphabet[last + 1];
      for (final invalid in [
        '$token=',
        alternate,
        'CVK1.AA',
        'CVK2.${token.substring(5)}',
      ]) {
        expect(
          () => SecureCommunicationExchangeCodec.decodeText(invalid),
          throwsFormatException,
        );
      }
      expect(
        () => SecureCommunicationPublicIdentity(
          rootPublicKey: Uint8List(32),
          mlsLeafSignaturePublicKey: Uint8List.fromList(List.filled(32, 1)),
        ),
        throwsFormatException,
      );
    },
  );

  test('payload owns immutable copies and detects raw native card framing', () {
    final bytes = Uint8List.fromList([...utf8.encode('CVTONC01'), 4, 5, 6]);
    final payload = SecureCommunicationExchangeCodec.decode(bytes);
    bytes[8] = 99;
    expect(payload.bytes[8], 4);
    expect(() => payload.bytes[8] = 99, throwsUnsupportedError);
    expect(payload.kind, SecureCommunicationExchangeKind.contactCard);
    // Recognition alone does not replace native signature validation.
    expect(payload.publicIdentity, isNull);
  });
}
