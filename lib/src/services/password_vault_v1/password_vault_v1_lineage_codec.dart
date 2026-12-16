import 'dart:convert';
import 'dart:typed_data';

import 'password_vault_v1_models.dart';

const _lineageMagic = <int>[0x43, 0x56, 0x54, 0x31, 0x4c, 0x49, 0x4e, 0x31];
const _lineageBytes = 160;
const _maximumCounter = 0x1fffffffffffff;

PasswordVaultV1Lineage decodePasswordVaultV1Lineage(Uint8List bytes) {
  if (bytes.length != _lineageBytes) {
    throw const FormatException('Invalid Password Vault v1 lineage length.');
  }
  var difference = 0;
  for (var index = 0; index < _lineageMagic.length; index += 1) {
    difference |= bytes[index] ^ _lineageMagic[index];
  }
  if (difference != 0) {
    throw const FormatException('Invalid Password Vault v1 lineage magic.');
  }
  final data = ByteData.sublistView(bytes);
  final generation = data.getUint64(40, Endian.little);
  final credentialGeneration = data.getUint64(48, Endian.little);
  if (generation < 1 ||
      generation > _maximumCounter ||
      credentialGeneration < 1 ||
      credentialGeneration > _maximumCounter) {
    throw const FormatException('Invalid Password Vault v1 lineage counter.');
  }
  final parentBytes = bytes.sublist(88, 120);
  final parentIsEmpty = parentBytes.every((value) => value == 0);
  final isOrigin = generation == 1 && credentialGeneration == 1;
  if (parentIsEmpty != isOrigin) {
    throw const FormatException('Invalid Password Vault v1 lineage parent.');
  }
  return PasswordVaultV1Lineage(
    vaultId: _id(bytes.sublist(8, 24)),
    viewId: _id(bytes.sublist(24, 40)),
    generation: generation,
    credentialGeneration: credentialGeneration,
    commitIdHex: _hex(bytes.sublist(56, 88)),
    parentCommitIdHex: parentIsEmpty ? null : _hex(parentBytes),
    partitionRootHex: _hex(bytes.sublist(120, 152)),
    partitionLength: data.getUint64(152, Endian.little),
  );
}

String _id(List<int> bytes) => base64UrlEncode(bytes).replaceAll('=', '');

String _hex(List<int> bytes) =>
    bytes.map((value) => value.toRadixString(16).padLeft(2, '0')).join();
