import 'dart:convert';
import 'dart:typed_data';

import '../domain/authenticator_extended_v1_account.dart';
import '../domain/authenticator_extended_v1_policy.dart';

const List<int> _magic = <int>[0x43, 0x56, 0x54, 0x41, 0x55, 0x54, 0x56, 0x31];
const int _headerBytes = 12;

List<AuthenticatorExtendedV1Account> decodeAuthenticatorExtendedV1Index(
  Uint8List bytes,
) {
  if (bytes.length < _headerBytes || !_matchesMagic(bytes)) {
    throw const FormatException(
      'Extended Authenticator v1 native index is invalid.',
    );
  }
  final data = ByteData.sublistView(bytes);
  final count = data.getUint32(8, Endian.little);
  if (count > authenticatorExtendedV1MaximumAccounts) {
    throw const FormatException(
      'Extended Authenticator v1 repository is too large.',
    );
  }
  final records = <AuthenticatorExtendedV1Account>[];
  var offset = _headerBytes;
  for (var index = 0; index < count; index += 1) {
    final record = _decodeRecord(bytes, data, offset);
    records.add(record.account);
    offset = record.nextOffset;
  }
  if (offset != bytes.length) {
    throw const FormatException(
      'Extended Authenticator v1 native index has trailing bytes.',
    );
  }
  return List<AuthenticatorExtendedV1Account>.unmodifiable(records);
}

({AuthenticatorExtendedV1Account account, int nextOffset}) _decodeRecord(
  Uint8List bytes,
  ByteData data,
  int offset,
) {
  final id = _readBytes(bytes, offset, 16);
  offset += 16;
  final revision = _readUint64(data, offset);
  offset += 8;
  final accountType = data.getUint8(offset);
  offset += 1;
  final algorithmId = data.getUint32(offset, Endian.little);
  offset += 4;
  final digits = data.getUint8(offset);
  offset += 1;
  if (_readUint16(data, offset) != 0) {
    throw const FormatException(
      'Extended Authenticator v1 native index padding is invalid.',
    );
  }
  offset += 2;
  final movingFactor = _readUint64(data, offset);
  offset += 8;
  final createdAt = _readUint64(data, offset);
  offset += 8;
  final updatedAt = _readUint64(data, offset);
  offset += 8;
  final favorite = data.getUint8(offset);
  offset += 1;
  if (favorite > 1 || id.every((byte) => byte == 0) || revision <= 0) {
    throw const FormatException(
      'Extended Authenticator v1 native index record is invalid.',
    );
  }
  final issuer = _readText(
    bytes,
    data,
    offset,
    authenticatorExtendedV1MaximumIssuerUtf8Bytes,
  );
  offset = issuer.nextOffset;
  final accountName = _readText(
    bytes,
    data,
    offset,
    authenticatorExtendedV1MaximumAccountNameUtf8Bytes,
  );
  offset = accountName.nextOffset;
  final group = _readText(
    bytes,
    data,
    offset,
    authenticatorExtendedV1MaximumGroupUtf8Bytes,
  );
  offset = group.nextOffset;
  final iconKey = _readText(
    bytes,
    data,
    offset,
    authenticatorExtendedV1MaximumIconKeyUtf8Bytes,
  );
  offset = iconKey.nextOffset;
  if (accountName.value.isEmpty) {
    throw const FormatException(
      'Extended Authenticator v1 account name is empty.',
    );
  }
  final type = switch (accountType) {
    0 => AuthenticatorExtendedV1Type.totp,
    1 => AuthenticatorExtendedV1Type.hotp,
    _ => throw const FormatException(
      'Extended Authenticator v1 account type is invalid.',
    ),
  };
  final algorithm = _decodeAlgorithm(algorithmId);
  final created = _dateTime(createdAt);
  final updated = _dateTime(updatedAt);
  final account = AuthenticatorExtendedV1Account(
    id: id,
    revision: revision,
    type: type,
    algorithm: algorithm,
    digits: digits,
    createdAt: created,
    updatedAt: updated,
    issuer: issuer.value.isEmpty ? null : issuer.value,
    accountName: accountName.value,
    periodSeconds: type == AuthenticatorExtendedV1Type.totp
        ? movingFactor
        : null,
    counter: type == AuthenticatorExtendedV1Type.hotp ? movingFactor : null,
    group: group.value,
    iconKey: iconKey.value,
    favorite: favorite == 1,
  );
  return (account: account, nextOffset: offset);
}

AuthenticatorExtendedV1Algorithm _decodeAlgorithm(int id) => switch (id) {
  0 => AuthenticatorExtendedV1Algorithm.sha256,
  1 => AuthenticatorExtendedV1Algorithm.sha512,
  2 => AuthenticatorExtendedV1Algorithm.sha1,
  _ => throw const FormatException(
    'Extended Authenticator v1 algorithm is invalid.',
  ),
};

({String value, int nextOffset}) _readText(
  Uint8List bytes,
  ByteData data,
  int offset,
  int maximum,
) {
  final length = _readUint16(data, offset);
  offset += 2;
  if (length > maximum || offset + length > bytes.length) {
    throw const FormatException(
      'Extended Authenticator v1 index text length is invalid.',
    );
  }
  try {
    return (
      value: utf8.decode(bytes.sublist(offset, offset + length)),
      nextOffset: offset + length,
    );
  } on FormatException {
    throw const FormatException(
      'Extended Authenticator v1 index text is not UTF-8.',
    );
  }
}

Uint8List _readBytes(Uint8List bytes, int offset, int length) {
  if (offset < 0 || length < 0 || offset + length > bytes.length) {
    throw const FormatException(
      'Extended Authenticator v1 native index is truncated.',
    );
  }
  return Uint8List.fromList(bytes.sublist(offset, offset + length));
}

int _readUint16(ByteData data, int offset) {
  if (offset < 0 || offset + 2 > data.lengthInBytes) {
    throw const FormatException(
      'Extended Authenticator v1 native index is truncated.',
    );
  }
  return data.getUint16(offset, Endian.little);
}

int _readUint64(ByteData data, int offset) {
  if (offset < 0 || offset + 8 > data.lengthInBytes) {
    throw const FormatException(
      'Extended Authenticator v1 native index is truncated.',
    );
  }
  return data.getUint64(offset, Endian.little);
}

DateTime _dateTime(int microseconds) {
  try {
    return DateTime.fromMicrosecondsSinceEpoch(microseconds, isUtc: true);
  } on Object {
    throw const FormatException(
      'Extended Authenticator v1 timestamp is invalid.',
    );
  }
}

bool _matchesMagic(Uint8List bytes) {
  for (var index = 0; index < _magic.length; index += 1) {
    if (bytes[index] != _magic[index]) {
      return false;
    }
  }
  return true;
}
