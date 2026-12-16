import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_lineage_codec.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('decodes fixed authenticated lineage metadata', () {
    final bytes = _lineageBytes(generation: 7, credentialGeneration: 3);
    final lineage = decodePasswordVaultV1Lineage(bytes);

    expect(lineage.vaultId, 'AQEBAQEBAQEBAQEBAQEBAQ');
    expect(lineage.viewId, 'AgICAgICAgICAgICAgICAg');
    expect(lineage.generation, 7);
    expect(lineage.credentialGeneration, 3);
    expect(lineage.commitIdHex, '03' * 32);
    expect(lineage.parentCommitIdHex, '04' * 32);
    expect(lineage.partitionRootHex, '05' * 32);
    expect(lineage.partitionLength, 4096);
  });

  test('rejects missing parents outside the origin commit', () {
    final bytes = _lineageBytes(
      generation: 2,
      credentialGeneration: 1,
      emptyParent: true,
    );
    expect(
      () => decodePasswordVaultV1Lineage(bytes),
      throwsA(isA<FormatException>()),
    );
  });
}

Uint8List _lineageBytes({
  required int generation,
  required int credentialGeneration,
  bool emptyParent = false,
}) {
  final bytes = Uint8List(160);
  bytes.setRange(0, 8, 'CVT1LIN1'.codeUnits);
  bytes.fillRange(8, 24, 1);
  bytes.fillRange(24, 40, 2);
  final data = ByteData.sublistView(bytes);
  data.setUint64(40, generation, Endian.little);
  data.setUint64(48, credentialGeneration, Endian.little);
  bytes.fillRange(56, 88, 3);
  if (!emptyParent) {
    bytes.fillRange(88, 120, 4);
  }
  bytes.fillRange(120, 152, 5);
  data.setUint64(152, 4096, Endian.little);
  return bytes;
}
