import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/domain/authenticator_extended_v1_account.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/authenticator_extended_v1_index_codec.dart';

void main() {
  test('decodes bounded extended v1 display projection', () {
    final bytes = _indexBytes(
      id: List<int>.filled(16, 7),
      revision: 3,
      accountType: 0,
      algorithmId: 2,
      digits: 6,
      movingFactor: 30,
      createdAt: 1000000,
      updatedAt: 2000000,
      favorite: 1,
      issuer: 'Example',
      accountName: 'alice@example.test',
      group: 'Personal',
      iconKey: 'example',
    );

    final accounts = decodeAuthenticatorExtendedV1Index(bytes);
    expect(accounts, hasLength(1));
    final account = accounts.single;
    expect(account.type, AuthenticatorExtendedV1Type.totp);
    expect(account.algorithm, AuthenticatorExtendedV1Algorithm.sha1);
    expect(account.issuer, 'Example');
    expect(account.accountName, 'alice@example.test');
    expect(account.periodSeconds, 30);
    expect(account.favorite, isTrue);
  });

  test('rejects standard v1 index marker and trailing bytes', () {
    final bytes = _indexBytes(
      id: List<int>.filled(16, 1),
      revision: 1,
      accountType: 1,
      algorithmId: 0,
      digits: 8,
      movingFactor: 0,
      createdAt: 1000000,
      updatedAt: 1000000,
      favorite: 0,
      issuer: '',
      accountName: 'account',
      group: '',
      iconKey: '',
    );
    final oldMarker = Uint8List.fromList(bytes);
    oldMarker.setRange(0, 8, utf8.encode('CVTAUTN1'));
    expect(
      () => decodeAuthenticatorExtendedV1Index(oldMarker),
      throwsFormatException,
    );
    expect(
      () => decodeAuthenticatorExtendedV1Index(
        Uint8List.fromList(<int>[...bytes, 0]),
      ),
      throwsFormatException,
    );
  });
}

Uint8List _indexBytes({
  required List<int> id,
  required int revision,
  required int accountType,
  required int algorithmId,
  required int digits,
  required int movingFactor,
  required int createdAt,
  required int updatedAt,
  required int favorite,
  required String issuer,
  required String accountName,
  required String group,
  required String iconKey,
}) {
  final builder = BytesBuilder(copy: false);
  builder.add(utf8.encode('CVTAUTV1'));
  final header = ByteData(4)..setUint32(0, 1, Endian.little);
  builder.add(header.buffer.asUint8List());
  builder.add(id);
  final scalars = ByteData(8 + 1 + 4 + 1 + 2 + 8 + 8 + 8 + 1);
  var offset = 0;
  scalars.setUint64(offset, revision, Endian.little);
  offset += 8;
  scalars.setUint8(offset, accountType);
  offset += 1;
  scalars.setUint32(offset, algorithmId, Endian.little);
  offset += 4;
  scalars.setUint8(offset, digits);
  offset += 1;
  scalars.setUint16(offset, 0, Endian.little);
  offset += 2;
  scalars.setUint64(offset, movingFactor, Endian.little);
  offset += 8;
  scalars.setUint64(offset, createdAt, Endian.little);
  offset += 8;
  scalars.setUint64(offset, updatedAt, Endian.little);
  offset += 8;
  scalars.setUint8(offset, favorite);
  builder.add(scalars.buffer.asUint8List());
  for (final value in <String>[issuer, accountName, group, iconKey]) {
    final encoded = Uint8List.fromList(utf8.encode(value));
    final length = ByteData(2)..setUint16(0, encoded.length, Endian.little);
    builder.add(length.buffer.asUint8List());
    builder.add(encoded);
  }
  return Uint8List.fromList(builder.takeBytes());
}
