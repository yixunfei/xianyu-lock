import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_container_admission.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/password_vault_v1_test_support.dart';

void main() {
  test('accepts current sealed revision with NFC normalization marker', () {
    final raw = testPasswordVaultV1Container(marker: 1);
    PasswordVaultV1ContainerAdmission.requireSupportedHeader(raw);

    final nfc = Uint8List.fromList(raw)
      ..[ToolboxPasswordVaultV1.normalizationOffset] = 1;
    PasswordVaultV1ContainerAdmission.requireSupportedHeader(nfc);
  });

  test('rejects legacy unsealed revisions', () {
    final legacy = testPasswordVaultV1Container(marker: 1)
      ..[ToolboxPasswordVaultV1.formatRevisionOffset] =
          4;
    expect(
      () => PasswordVaultV1ContainerAdmission.requireSupportedHeader(legacy),
      throwsFormatException,
    );

    final invalid = Uint8List.fromList(legacy)
      ..[ToolboxPasswordVaultV1.normalizationOffset] = 1;
    expect(
      () => PasswordVaultV1ContainerAdmission.requireSupportedHeader(invalid),
      throwsA(isA<FormatException>()),
    );
  });

  test('rejects unknown revisions and normalization markers', () {
    final unknownRevision = testPasswordVaultV1Container(marker: 1)
      ..[ToolboxPasswordVaultV1.formatRevisionOffset] = 255;
    expect(
      () => PasswordVaultV1ContainerAdmission.requireSupportedHeader(
        unknownRevision,
      ),
      throwsA(isA<FormatException>()),
    );

    final unknownNormalization = testPasswordVaultV1Container(marker: 1)
      ..[ToolboxPasswordVaultV1.normalizationOffset] = 2;
    expect(
      () => PasswordVaultV1ContainerAdmission.requireSupportedHeader(
        unknownNormalization,
      ),
      throwsA(isA<FormatException>()),
    );
  });
  test('rejects excessive and weak KDF costs before native dispatch', () {
    for (final cost in [(8, 2, 1), (19 * 1024, 1, 1), (256 * 1024, 20, 4)]) {
      final bytes = testPasswordVaultV1Container(marker: 1);
      final data = ByteData.sublistView(bytes);
      data.setUint32(ToolboxPasswordVaultV1.kdfOffset, cost.$1, Endian.little);
      data.setUint32(
        ToolboxPasswordVaultV1.kdfOffset + 4,
        cost.$2,
        Endian.little,
      );
      data.setUint32(
        ToolboxPasswordVaultV1.kdfOffset + 8,
        cost.$3,
        Endian.little,
      );
      expect(
        () => PasswordVaultV1ContainerAdmission.requireSupportedHeader(bytes),
        throwsArgumentError,
      );
    }
  });
}
