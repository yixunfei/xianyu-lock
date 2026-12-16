import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;

import '../../../../core/crypto/crypto_types.dart';
import 'crypto_service_base.dart';
import 'crypto_service_contracts.dart';
import 'crypto_service_policy.dart';

import 'package:meta/meta.dart';

@internal
mixin CryptoServiceKeyBundle on CryptoServicePolicy {
  int cryptoCheckedAddKeyFileResource(
    int current,
    int additional, {
    required int maximum,
    required String message,
  }) {
    if (current < 0 ||
        additional < 0 ||
        current > maximum ||
        additional > maximum - current) {
      throw ToolboxCryptoException(message);
    }
    return current + additional;
  }

  Uint8List cryptoDeriveCombinedKeyFileMaterial(
    List<ToolboxCryptoKeyFileInput> entries, {
    required int expectedCanonicalLength,
  }) {
    // Multiple files are domain-separated and length framed exactly as the
    // former canonical bundle, but the transcript is hashed incrementally.
    // The consumer already normalizes key-file material with SHA-256 before
    // scrypt, so retaining or exporting an additional multi-megabyte copy
    // adds memory exposure without adding entropy. A single file remains
    // byte-for-byte unchanged so an exported/imported key keeps its identity.
    final digestSink = ToolboxCryptoDigestSink();
    final digestInput = crypto.sha256.startChunkedConversion(digestSink);
    final lengthWords = Uint8List(8);
    final lengthData = ByteData.sublistView(lengthWords);
    var canonicalLength = 0;
    try {
      final domainBytes = utf8.encode(cryptoKeyFileBundleDomain);
      digestInput.add(domainBytes);
      digestInput.add(const <int>[0]);
      canonicalLength += domainBytes.length + 1;
      for (final entry in entries) {
        final nameBytes = utf8.encode(entry.name);
        lengthData.setUint32(0, nameBytes.length, Endian.big);
        lengthData.setUint32(4, entry.bytes.length, Endian.big);
        digestInput.add(lengthWords);
        digestInput.add(nameBytes);
        digestInput.add(entry.cryptoSha256Bytes);
        digestInput.add(entry.bytes);
        canonicalLength +=
            lengthWords.length +
            nameBytes.length +
            entry.cryptoSha256Bytes.length +
            entry.bytes.length;
      }
      digestInput.close();
      if (canonicalLength != expectedCanonicalLength) {
        throw const ToolboxCryptoException(
          'Combined key file metadata is invalid.',
        );
      }
      final output = Uint8List.fromList(digestSink.value.bytes);
      if (output.length != cryptoCombinedKeyFileDigestBytes) {
        wipeSensitiveListBestEffort(output);
        throw const ToolboxCryptoException(
          'Combined key file derivation failed.',
        );
      }
      return output;
    } finally {
      wipeSensitiveListBestEffort(lengthWords);
    }
  }
}
