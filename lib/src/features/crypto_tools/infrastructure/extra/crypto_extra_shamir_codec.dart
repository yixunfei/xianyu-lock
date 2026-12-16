import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;

import '../../../../services/crypto_native/crypto_native.dart';

import 'package:meta/meta.dart';

import '../../../../core/encoding/canonical_base64.dart';
import 'crypto_extra_contracts.dart';
import 'crypto_extra_policy.dart';
import 'crypto_extra_shamir_math.dart';

@internal
mixin CryptoExtraShamirCodec on CryptoExtraShamirMath {
  ToolboxCryptoShamirShare cryptoExtraEncodeShamirShare({
    required String setId,
    required int threshold,
    required int index,
    required Uint8List bytes,
  }) {
    final payload = base64UrlEncode(bytes);
    final fingerprint = _shamirFingerprint(
      setId: setId,
      threshold: threshold,
      index: index,
      payload: payload,
    );
    return ToolboxCryptoShamirShare(
      threshold: threshold,
      index: index,
      bytes: Uint8List.fromList(bytes),
      text:
          '$cryptoExtraShamirPrefix:$setId:$threshold:$index:$payload:$fingerprint',
      fingerprint: fingerprint,
      setId: setId,
    );
  }

  Uint8List cryptoExtraRecoverWrappedShamirSecret({
    required List<ToolboxCryptoShamirShare> shares,
    required int threshold,
    required int byteLength,
    required String setId,
  }) {
    final selected = <ToolboxCryptoShamirShare>[];
    Uint8List? recovered;

    void trySelectedCombination() {
      final wrappedBytes = _recoverShamirBytes(
        selected: selected,
        byteLength: byteLength,
      );
      try {
        recovered = _unwrapShamirSecret(
          wrappedBytes: wrappedBytes,
          expectedSetId: setId,
        );
      } on ToolboxCryptoExtraException {
        // Continue through other combinations. New-format shares carry an
        // authenticated wrapper, so a bad combination can be rejected safely.
      } finally {
        wipeSensitiveListBestEffort(wrappedBytes);
      }
    }

    final combinationCount = _boundedCombinationCount(
      shares.length,
      threshold,
      cryptoExtraMaxShamirRecoveryCombinations + 1,
    );
    final workPerCombination = byteLength * threshold * threshold;
    final workBoundedCombinationLimit = math.max(
      1,
      math.min(
        cryptoExtraMaxShamirRecoveryCombinations,
        cryptoExtraMaxShamirRecoveryWorkUnits ~/
            math.max(1, workPerCombination),
      ),
    );
    if (combinationCount > workBoundedCombinationLimit) {
      selected
        ..clear()
        ..addAll(shares.take(threshold));
      trySelectedCombination();
      final secretBytes = recovered;
      if (secretBytes != null) {
        return secretBytes;
      }
      throw const ToolboxCryptoExtraException(
        'Too many share combinations for automatic recovery. Provide exactly the threshold shares.',
      );
    }

    void tryCombinations(int startIndex) {
      if (recovered != null) {
        return;
      }
      final remaining = threshold - selected.length;
      if (remaining == 0) {
        trySelectedCombination();
        return;
      }
      final lastStart = shares.length - remaining;
      for (var index = startIndex; index <= lastStart; index += 1) {
        selected.add(shares[index]);
        tryCombinations(index + 1);
        selected.removeLast();
        if (recovered != null) {
          return;
        }
      }
    }

    tryCombinations(0);
    final secretBytes = recovered;
    if (secretBytes == null) {
      throw const ToolboxCryptoExtraException(
        'Recovered share payload failed integrity verification.',
      );
    }
    return secretBytes;
  }

  int _boundedCombinationCount(int n, int k, int limit) {
    if (k < 0 || k > n) {
      return 0;
    }
    final effectiveK = math.min(k, n - k);
    var result = 1;
    for (var index = 1; index <= effectiveK; index += 1) {
      result = (result * (n - effectiveK + index)) ~/ index;
      if (result > limit) {
        return result;
      }
    }
    return result;
  }

  Uint8List _recoverShamirBytes({
    required List<ToolboxCryptoShamirShare> selected,
    required int byteLength,
  }) {
    final threshold = selected.length;
    final output = Uint8List(byteLength);
    for (var byteIndex = 0; byteIndex < byteLength; byteIndex += 1) {
      var value = 0;
      for (var i = 0; i < threshold; i += 1) {
        final xi = selected[i].index;
        final yi = selected[i].bytes[byteIndex];
        var basis = 1;
        for (var j = 0; j < threshold; j += 1) {
          if (i == j) {
            continue;
          }
          final xj = selected[j].index;
          basis = cryptoExtraGfMul(basis, cryptoExtraGfDiv(xj, xi ^ xj));
        }
        value ^= cryptoExtraGfMul(yi, basis);
      }
      output[byteIndex] = value;
    }
    return output;
  }

  ToolboxCryptoShamirShare cryptoExtraParseShamirShare(
    String text, {
    bool resourceValidated = false,
  }) {
    if (!resourceValidated) {
      validateShamirShareTextResource(text);
    }
    final parts = text.split(':');
    if (parts.length != 6 || parts.first != cryptoExtraShamirPrefix) {
      throw const ToolboxCryptoExtraException('Share format is invalid.');
    }
    final setId = parts[1];
    if (parts[2].isEmpty || parts[2].length > 2) {
      throw const ToolboxCryptoExtraException('Share threshold is invalid.');
    }
    if (parts[3].isEmpty || parts[3].length > 2) {
      throw const ToolboxCryptoExtraException('Share index is invalid.');
    }
    final threshold = int.tryParse(parts[2]);
    final index = int.tryParse(parts[3]);
    final payload = parts[4];
    if (payload.isEmpty ||
        payload.length > cryptoExtraMaxShamirSharePayloadCharacters) {
      throw const ToolboxCryptoExtraException('Share payload is invalid.');
    }
    final fingerprint = parts[5];
    Uint8List? setIdBytes;
    Uint8List? bytes;
    var completed = false;
    try {
      setIdBytes = _decodeCanonicalShamirSetId(setId);
      if (setIdBytes == null ||
          setIdBytes.length != cryptoExtraShamirSetIdBytes) {
        throw const ToolboxCryptoExtraException('Share set ID is invalid.');
      }
      if (threshold == null ||
          threshold < cryptoExtraMinShamirThreshold ||
          threshold > cryptoExtraMaxShamirThreshold ||
          parts[2] != threshold.toString()) {
        throw const ToolboxCryptoExtraException('Share threshold is invalid.');
      }
      if (index == null ||
          index < 1 ||
          index > cryptoExtraMaxShamirShareCount ||
          parts[3] != index.toString()) {
        throw const ToolboxCryptoExtraException('Share index is invalid.');
      }
      if (!_isLowercaseHex(fingerprint, expectedLength: 16)) {
        throw const ToolboxCryptoExtraException('Share checksum is invalid.');
      }
      final expected = _shamirFingerprint(
        setId: setId,
        threshold: threshold,
        index: index,
        payload: payload,
      );
      if (!cryptoExtraConstantTimeAsciiEquals(fingerprint, expected)) {
        throw const ToolboxCryptoExtraException('Share checksum is invalid.');
      }
      bytes = _decodeCanonicalShamirPayload(payload);
      if (bytes.isEmpty ||
          bytes.length > cryptoExtraMaxShamirSharePayloadBytes) {
        throw const ToolboxCryptoExtraException('Share payload is invalid.');
      }
      final result = ToolboxCryptoShamirShare(
        threshold: threshold,
        index: index,
        bytes: bytes,
        text: text,
        fingerprint: fingerprint,
        setId: setId,
      );
      completed = true;
      return result;
    } finally {
      wipeSensitiveListBestEffort(setIdBytes);
      if (!completed) {
        wipeSensitiveListBestEffort(bytes);
      }
    }
  }

  Uint8List? _decodeCanonicalShamirSetId(String value) {
    if (value.length != 22) {
      return null;
    }
    try {
      final expectedBytes = _validateCanonicalBase64Url(
        value,
        maxBytes: cryptoExtraShamirSetIdBytes,
        padded: false,
      );
      final bytes = base64Url.decode('$value==');
      if (bytes.length != expectedBytes ||
          bytes.length != cryptoExtraShamirSetIdBytes) {
        wipeSensitiveListBestEffort(bytes);
        return null;
      }
      return bytes;
    } on FormatException {
      return null;
    } on ToolboxCryptoExtraException {
      return null;
    }
  }

  Uint8List _decodeCanonicalShamirPayload(String value) {
    try {
      final expectedBytes = _validateCanonicalBase64Url(
        value,
        maxBytes: cryptoExtraMaxShamirSharePayloadBytes,
        padded: true,
      );
      final bytes = base64Url.decode(value);
      if (bytes.length != expectedBytes ||
          bytes.length > cryptoExtraMaxShamirSharePayloadBytes) {
        wipeSensitiveListBestEffort(bytes);
        throw const ToolboxCryptoExtraException('Share payload is invalid.');
      }
      return bytes;
    } on FormatException {
      throw const ToolboxCryptoExtraException('Share payload is invalid.');
    }
  }

  int _validateCanonicalBase64Url(
    String value, {
    required int maxBytes,
    required bool padded,
  }) {
    try {
      return canonicalBase64DecodedLength(
        value,
        maximumDecodedBytes: maxBytes,
        alphabet: CanonicalBase64Alphabet.urlSafe,
        padding: padded
            ? CanonicalBase64Padding.required
            : CanonicalBase64Padding.forbidden,
      );
    } on CanonicalBase64Exception {
      throw const ToolboxCryptoExtraException('Share payload is invalid.');
    }
  }

  bool _isLowercaseHex(String value, {required int expectedLength}) {
    if (value.length != expectedLength) {
      return false;
    }
    for (var index = 0; index < value.length; index += 1) {
      final codeUnit = value.codeUnitAt(index);
      if (!((codeUnit >= 0x30 && codeUnit <= 0x39) ||
          (codeUnit >= 0x61 && codeUnit <= 0x66))) {
        return false;
      }
    }
    return true;
  }

  String _shamirFingerprint({
    required String setId,
    required int threshold,
    required int index,
    required String payload,
  }) {
    final fingerprintBytes = utf8.encode(
      '$cryptoExtraShamirPrefix:$setId:$threshold:$index:$payload',
    );
    try {
      final digest = crypto.sha256.convert(fingerprintBytes);
      return cryptoExtraHexDigest(digest.bytes).substring(0, 16);
    } finally {
      wipeSensitiveListBestEffort(fingerprintBytes);
    }
  }

  Uint8List cryptoExtraWrapShamirSecret({
    required Uint8List secretBytes,
    required Uint8List setIdBytes,
    required math.Random random,
  }) {
    final nonce = cryptoExtraRandomBytes(cryptoExtraShamirNonceBytes, random);
    final lengthBytes = cryptoExtraUint32Bytes(secretBytes.length);
    final tagInput = Uint8List(
      cryptoExtraShamirWrappedSecretMagic.length +
          1 +
          setIdBytes.length +
          nonce.length +
          lengthBytes.length +
          secretBytes.length,
    );
    Uint8List? integrityKey;
    Uint8List? tag;
    try {
      var offset = 0;
      tagInput.setRange(
        offset,
        offset + cryptoExtraShamirWrappedSecretMagic.length,
        cryptoExtraShamirWrappedSecretMagic,
      );
      offset += cryptoExtraShamirWrappedSecretMagic.length;
      tagInput[offset] = 1;
      offset += 1;
      tagInput.setRange(offset, offset + setIdBytes.length, setIdBytes);
      offset += setIdBytes.length;
      tagInput.setRange(offset, offset + nonce.length, nonce);
      offset += nonce.length;
      tagInput.setRange(offset, offset + lengthBytes.length, lengthBytes);
      offset += lengthBytes.length;
      tagInput.setRange(offset, offset + secretBytes.length, secretBytes);

      // This is an internal consistency tag, not a digital signature or an
      // independent trust anchor. It detects damaged or partially replaced
      // shares while the reconstructed secret remains unknown to the sender.
      integrityKey = CryptoNative.hash(
        algorithm: CryptoNativeHashAlgorithm.sha256,
        input: secretBytes,
      );
      tag = CryptoNative.hmac(
        algorithm: CryptoNativeHmacAlgorithm.sha256,
        key: integrityKey,
        input: tagInput,
      );
      final wrapped = Uint8List(tagInput.length + tag.length)
        ..setRange(0, tagInput.length, tagInput)
        ..setRange(tagInput.length, tagInput.length + tag.length, tag);
      return wrapped;
    } finally {
      wipeSensitiveListBestEffort(nonce);
      wipeSensitiveListBestEffort(lengthBytes);
      wipeSensitiveListBestEffort(tagInput);
      wipeSensitiveListBestEffort(integrityKey);
      wipeSensitiveListBestEffort(tag);
    }
  }

  Uint8List _unwrapShamirSecret({
    required Uint8List wrappedBytes,
    required String expectedSetId,
  }) {
    final expectedSetIdBytes = _decodeCanonicalShamirSetId(expectedSetId);
    final headerLength =
        cryptoExtraShamirWrappedSecretMagic.length +
        1 +
        cryptoExtraShamirSetIdBytes +
        cryptoExtraShamirNonceBytes +
        cryptoExtraShamirLengthBytes;
    Uint8List? integrityKey;
    Uint8List? expectedTag;
    try {
      if (expectedSetIdBytes == null ||
          expectedSetIdBytes.length != cryptoExtraShamirSetIdBytes ||
          wrappedBytes.length < headerLength + cryptoExtraShamirTagBytes) {
        throw const ToolboxCryptoExtraException(
          'Recovered share payload failed integrity verification.',
        );
      }
      for (
        var index = 0;
        index < cryptoExtraShamirWrappedSecretMagic.length;
        index += 1
      ) {
        if (wrappedBytes[index] != cryptoExtraShamirWrappedSecretMagic[index]) {
          throw const ToolboxCryptoExtraException(
            'Recovered share payload failed integrity verification.',
          );
        }
      }
      final versionOffset = cryptoExtraShamirWrappedSecretMagic.length;
      if (wrappedBytes[versionOffset] != 1) {
        throw const ToolboxCryptoExtraException(
          'Recovered share payload version is unsupported.',
        );
      }
      final setIdOffset = versionOffset + 1;
      final setIdBytes = Uint8List.sublistView(
        wrappedBytes,
        setIdOffset,
        setIdOffset + cryptoExtraShamirSetIdBytes,
      );
      if (!cryptoExtraConstantTimeBytesEquals(setIdBytes, expectedSetIdBytes)) {
        throw const ToolboxCryptoExtraException('Share set IDs differ.');
      }
      final nonceOffset = setIdOffset + cryptoExtraShamirSetIdBytes;
      final lengthOffset = nonceOffset + cryptoExtraShamirNonceBytes;
      final secretLength = cryptoExtraReadUint32(wrappedBytes, lengthOffset);
      if (secretLength <= 0 || secretLength > cryptoExtraMaxShamirSecretBytes) {
        throw const ToolboxCryptoExtraException(
          'Recovered share payload failed integrity verification.',
        );
      }
      final secretOffset = lengthOffset + cryptoExtraShamirLengthBytes;
      final tagOffset = secretOffset + secretLength;
      if (tagOffset + cryptoExtraShamirTagBytes != wrappedBytes.length) {
        throw const ToolboxCryptoExtraException(
          'Recovered share payload failed integrity verification.',
        );
      }
      final secretBytes = Uint8List.sublistView(
        wrappedBytes,
        secretOffset,
        tagOffset,
      );
      final authenticatedPrefix = Uint8List.sublistView(
        wrappedBytes,
        0,
        tagOffset,
      );
      // Verify the internal consistency tag after reconstruction. Possession
      // of enough shares also grants the ability to recompute this tag, so UI
      // and documentation must not present it as sender authentication.
      integrityKey = CryptoNative.hash(
        algorithm: CryptoNativeHashAlgorithm.sha256,
        input: secretBytes,
      );
      expectedTag = CryptoNative.hmac(
        algorithm: CryptoNativeHmacAlgorithm.sha256,
        key: integrityKey,
        input: authenticatedPrefix,
      );
      final actualTag = Uint8List.sublistView(wrappedBytes, tagOffset);
      if (!cryptoExtraConstantTimeBytesEquals(actualTag, expectedTag)) {
        throw const ToolboxCryptoExtraException(
          'Recovered share payload failed integrity verification.',
        );
      }
      return Uint8List.fromList(secretBytes);
    } finally {
      wipeSensitiveListBestEffort(expectedSetIdBytes);
      wipeSensitiveListBestEffort(integrityKey);
      wipeSensitiveListBestEffort(expectedTag);
    }
  }
}
