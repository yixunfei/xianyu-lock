import 'dart:convert';
import 'dart:typed_data';

import 'password_vault_v1_native.dart';

final class PasswordVaultV1ContainerHeader {
  const PasswordVaultV1ContainerHeader._();

  /// Returns the public container identity from a structurally valid v1
  /// header. This value is not authenticated until native unlock succeeds and
  /// its lineage reports the same vault id.
  static String inspectUnauthenticatedVaultId(Uint8List encryptedContainer) {
    ToolboxPasswordVaultV1.inspectCryptoSuite(encryptedContainer);
    return base64UrlEncode(
      encryptedContainer.sublist(
        ToolboxPasswordVaultV1.vaultIdOffset,
        ToolboxPasswordVaultV1.vaultIdOffset +
            ToolboxPasswordVaultV1.vaultIdBytes,
      ),
    ).replaceAll('=', '');
  }
}
