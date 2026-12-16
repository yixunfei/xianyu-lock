import 'key_files_page_dependencies.dart';

enum KeyFileMode { random, passphrase, combine }

typedef KeyFileDeriveWorkerForTesting =
    Future<ToolboxCryptoKeyFileResult> Function({
      required CryptoNativeCredentialHandle credential,
      required int length,
      required ToolboxCryptoStrength strength,
      required String saltText,
    });

@visibleForTesting
ToolboxSecurityWorkSpec buildKeyFileGenerationWorkSpecForTesting({
  required String operationId,
  required int length,
  int memoryHardBytes = 0,
}) => buildKeyFileGenerationWorkSpec(
  operationId: operationId,
  length: length,
  memoryHardBytes: memoryHardBytes,
);

bool isWeakKeyFileDerivationSalt(String saltText) {
  final normalized = saltText.trim();
  if (normalized.length < 16) {
    return true;
  }
  final lower = normalized.toLowerCase();
  if (lower == 'cipher_vault_keyfile_derived_v1' ||
      RegExp(r'^(salt|default|password|12345678)+$').hasMatch(lower)) {
    return true;
  }
  return normalized.codeUnits.toSet().length < 4;
}

@visibleForTesting
bool isWeakKeyFileDerivationSaltForTesting(String saltText) =>
    isWeakKeyFileDerivationSalt(saltText);
