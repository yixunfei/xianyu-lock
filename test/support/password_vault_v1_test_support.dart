import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';

String testPasswordVaultV1ContainerId(int identityMarker) =>
    base64UrlEncode(List<int>.filled(16, identityMarker & 0xff))
        .replaceAll('=', '');

Uint8List testPasswordVaultV1Container({
  required int marker,
  int identityMarker = 0,
}) {
  final output = Uint8List(ToolboxPasswordVaultV1.fixedHeaderBytes + 1);
  output.setRange(
    0,
    ToolboxPasswordVaultV1.magic.length,
    ToolboxPasswordVaultV1.magic,
  );
  output[ToolboxPasswordVaultV1.normalizationOffset] = 1;
  output[7] = ToolboxPasswordVaultV1.wireVersion;
  output[ToolboxPasswordVaultV1.flagsOffset] = 3;
  output[ToolboxPasswordVaultV1.formatRevisionOffset] =
      ToolboxPasswordVaultV1.formatRevision;
  output[ToolboxPasswordVaultV1.stageCountOffset] = 1;
  output[ToolboxPasswordVaultV1.stageIdsOffset] = 2;
  output.fillRange(
    ToolboxPasswordVaultV1.vaultIdOffset,
    ToolboxPasswordVaultV1.vaultIdOffset + ToolboxPasswordVaultV1.vaultIdBytes,
    identityMarker & 0xff,
  );
  output.fillRange(
    ToolboxPasswordVaultV1.saltOffset,
    ToolboxPasswordVaultV1.saltOffset + ToolboxPasswordVaultV1.saltBytes,
    (identityMarker + 1) & 0xff,
  );
  final data = ByteData.sublistView(output);
  data.setUint32(ToolboxPasswordVaultV1.kdfOffset, 19 * 1024, Endian.little);
  data.setUint32(ToolboxPasswordVaultV1.kdfOffset + 4, 2, Endian.little);
  data.setUint32(ToolboxPasswordVaultV1.kdfOffset + 8, 1, Endian.little);
  output[ToolboxPasswordVaultV1.fixedHeaderBytes] = marker & 0xff;
  return output;
}
