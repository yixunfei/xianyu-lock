import 'dart:convert';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:path/path.dart' as path;

import '../../../services/toolbox_password_vault_models.dart';

String resolvePasswordVaultLocalFileName(String vaultId) {
  if (RegExp(r'^[A-Za-z0-9_-]{22}$').hasMatch(vaultId)) {
    return 'cipher_vault_$vaultId.vspvault';
  }
  final digest = sha256.convert(utf8.encode(vaultId)).toString();
  return 'cipher_vault_import_$digest.vspvault';
}

String resolvePasswordVaultLocalFilePath({
  required String vaultDirectoryPath,
  required String vaultId,
}) {
  final normalizedDirectory = path.normalize(vaultDirectoryPath);
  final filePath = path.normalize(
    path.join(normalizedDirectory, resolvePasswordVaultLocalFileName(vaultId)),
  );
  if (!path.isWithin(normalizedDirectory, filePath)) {
    throw const ToolboxPasswordVaultException('Vault file is invalid.');
  }
  return filePath;
}

String passwordVaultHex(List<int> bytes) {
  final output = StringBuffer();
  for (final byte in bytes) {
    output.write(byte.toRadixString(16).padLeft(2, '0'));
  }
  return output.toString();
}
