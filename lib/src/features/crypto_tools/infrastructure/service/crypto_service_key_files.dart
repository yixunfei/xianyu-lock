import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;

import '../../../../core/crypto/crypto_types.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../root_key_derivation.dart';
import 'crypto_service_base.dart';
import 'crypto_service_contracts.dart';
import 'crypto_service_hash_asymmetric.dart';

import 'package:meta/meta.dart';

@internal
mixin CryptoServiceKeyFiles on CryptoServiceHashAsymmetric {
  ToolboxCryptoKeyFileResult generateKeyFile({
    required int length,
    String fileName = 'cipher_vault_keyfile.bin',
  }) {
    if (length < cryptoMinKeyFileBytes || length > cryptoMaxKeyFileBytes) {
      throw const ToolboxCryptoException(
        'Key file length must be between 32 bytes and 1 MB.',
      );
    }
    final bytes = cryptoRandomBytes(length);
    return ToolboxCryptoKeyFileResult(
      bytes: bytes,
      length: bytes.length,
      sha256: cryptoHexDigest(crypto.sha256.convert(bytes).bytes),
      fileName: fileName,
    );
  }

  ToolboxCryptoKeyFileResult deriveKeyFileFromCredential({
    required CryptoNativeCredentialHandle credential,
    required int length,
    required ToolboxCryptoStrength strength,
    String saltText = '',
    String fileName = 'cipher_vault_derived_keyfile.bin',
  }) {
    if (credential.utf8Length == 0) {
      throw const ToolboxCryptoException('Passphrase is required.');
    }
    if (length < cryptoMinKeyFileBytes || length > cryptoMaxKeyFileBytes) {
      throw const ToolboxCryptoException(
        'Key file length must be between 32 bytes and 1 MB.',
      );
    }
    // A per-derivation salt is mandatory. Falling back to a shared constant
    // would make every user's derived key file identical for the same
    // passphrase, enabling one-time precomputation / rainbow-table attacks
    // and cross-user correlation. Require the caller to supply distinct salt.
    cryptoValidateDerivationSaltResource(saltText);
    final normalizedSalt = saltText.trim();
    if (normalizedSalt.length < cryptoMinDerivationSaltLength) {
      throw const ToolboxCryptoException(
        'A salt of at least 8 characters is required to derive a key file.',
      );
    }
    cryptoValidateDerivationSaltResource(normalizedSalt);
    Uint8List? normalizedSaltBytes;
    Uint8List? bytes;
    try {
      normalizedSaltBytes = Uint8List.fromList(utf8.encode(normalizedSalt));
      final kdfSettings = KdfSettings.fromStrength(strength);
      cryptoKdf.validate(kdfSettings);
      onArgon2idInvocation?.call();
      final derived = CryptoNative.deriveKeyFileMaterial(
        credential: credential,
        saltTextBytes: normalizedSaltBytes,
        memoryKib: kdfSettings.memoryKib,
        iterations: kdfSettings.iterations,
        parallelism: kdfSettings.parallelism,
        outputLength: length,
      );
      bytes = derived.bytes;
      final result = ToolboxCryptoKeyFileResult(
        workspaceProtection: derived.workspaceProtection,
        bytes: bytes,
        length: bytes.length,
        sha256: cryptoHexDigest(crypto.sha256.convert(bytes).bytes),
        fileName: fileName,
      );
      bytes = null;
      return result;
    } finally {
      cryptoWipeSensitive('keyFile.saltTextUtf8', normalizedSaltBytes);
      cryptoWipeSensitive('keyFile.failedOutput', bytes);
    }
  }

  ToolboxCryptoKeyFileBundleResourceEstimate inspectKeyFileBundleResource(
    List<ToolboxCryptoKeyFileInput> entries, {
    String fileNamePrefix = 'cipher_vault_key_bundle',
  }) {
    if (entries.isEmpty) {
      throw const ToolboxCryptoException('Key file is required.');
    }
    if (entries.length > cryptoMaxCombinedKeyFileCount) {
      throw const ToolboxCryptoException('Too many key files were selected.');
    }
    final bundled = entries.length > 1;
    var rawBytes = 0;
    var metadataBytes = bundled ? cryptoKeyFileBundleDomain.length + 1 : 0;
    for (final entry in entries) {
      final nameUtf8Bytes = cryptoValidateKeyFileNameResource(entry.name);
      if (entry.bytes.length < cryptoMinKeyFileBytes ||
          entry.bytes.length > cryptoMaxKeyFileBytes) {
        throw const ToolboxCryptoException(
          'Key file length must be between 32 bytes and 1 MB.',
        );
      }
      if (nameUtf8Bytes != entry.cryptoNameUtf8Bytes ||
          entry.cryptoSha256Bytes.length != 32) {
        throw const ToolboxCryptoException('Key file metadata is invalid.');
      }
      final actualDigest = Uint8List.fromList(
        crypto.sha256.convert(entry.bytes).bytes,
      );
      try {
        if (!cryptoConstantTimeBytesEquals(
          actualDigest,
          entry.cryptoSha256Bytes,
        )) {
          throw const ToolboxCryptoException(
            'Key file changed after it was selected.',
          );
        }
      } finally {
        wipeSensitiveListBestEffort(actualDigest);
      }
      rawBytes = cryptoCheckedAddKeyFileResource(
        rawBytes,
        entry.bytes.length,
        maximum: cryptoMaxCombinedKeyFileBytes,
        message: 'Combined key files are too large.',
      );
      if (bundled) {
        metadataBytes = cryptoCheckedAddKeyFileResource(
          metadataBytes,
          8 + nameUtf8Bytes + entry.cryptoSha256Bytes.length,
          maximum: cryptoMaxCombinedKeyFileMetadataBytes,
          message: 'Combined key file metadata is too large.',
        );
      }
    }
    final canonicalBytes = cryptoCheckedAddKeyFileResource(
      rawBytes,
      metadataBytes,
      maximum: cryptoMaxCombinedKeyFileCanonicalBytes,
      message: 'Combined key files are too large.',
    );
    final outputBytes = bundled ? cryptoCombinedKeyFileDigestBytes : rawBytes;
    if (bundled) {
      cryptoValidateKeyFileNameResource(
        '${fileNamePrefix}_${entries.length}.bin',
      );
    }
    return ToolboxCryptoKeyFileBundleResourceEstimate(
      entryCount: entries.length,
      rawBytes: rawBytes,
      metadataBytes: metadataBytes,
      canonicalBytes: canonicalBytes,
      outputBytes: outputBytes,
    );
  }

  ToolboxCryptoCombinedKeyFileResult combineKeyFiles(
    List<ToolboxCryptoKeyFileInput> entries, {
    String fileNamePrefix = 'cipher_vault_key_bundle',
  }) {
    final resource = inspectKeyFileBundleResource(
      entries,
      fileNamePrefix: fileNamePrefix,
    );
    final sorted = entries.toList(growable: false)
      ..sort(cryptoCompareKeyFileInput);
    Uint8List? bytes;
    try {
      bytes = sorted.length == 1
          ? Uint8List.fromList(sorted.first.bytes)
          : cryptoDeriveCombinedKeyFileMaterial(
              sorted,
              expectedCanonicalLength: resource.canonicalBytes,
            );
      onKeyFileBundleAllocation?.call(bytes.length);
      final digest = cryptoHexDigest(crypto.sha256.convert(bytes).bytes);
      final resultEntries = sorted
          .map(
            (entry) => ToolboxCryptoKeyFileEntryInfo(
              name: entry.name,
              length: entry.bytes.length,
              sha256: entry.sha256,
            ),
          )
          .toList(growable: false);
      return ToolboxCryptoCombinedKeyFileResult(
        bytes: bytes,
        length: bytes.length,
        sha256: digest,
        fileName: sorted.length == 1
            ? sorted.first.name
            : '${fileNamePrefix}_${sorted.length}.bin',
        entries: resultEntries,
      );
    } catch (_) {
      wipeSensitiveListBestEffort(bytes);
      rethrow;
    }
  }
}
