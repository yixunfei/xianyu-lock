import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import 'crypto_extra_contracts.dart';
import 'crypto_extra_policy.dart';
import 'crypto_extra_shamir_codec.dart';

@internal
mixin CryptoExtraShamir on CryptoExtraShamirCodec {
  ToolboxCryptoShamirSplitResult splitShamirSecret({
    required Uint8List secretBytes,
    required int threshold,
    required int shareCount,
    math.Random? random,
  }) {
    if (secretBytes.isEmpty) {
      throw const ToolboxCryptoExtraException('Secret is empty.');
    }
    if (secretBytes.length > cryptoExtraMaxShamirSecretBytes) {
      throw const ToolboxCryptoExtraException('Secret is too large.');
    }
    if (threshold < cryptoExtraMinShamirThreshold ||
        threshold > cryptoExtraMaxShamirThreshold) {
      throw const ToolboxCryptoExtraException(
        'Threshold must be between 2 and 10.',
      );
    }
    if (shareCount < threshold || shareCount > cryptoExtraMaxShamirShareCount) {
      throw const ToolboxCryptoExtraException(
        'Share count must be between threshold and 16.',
      );
    }
    final rng = random ?? cryptoExtraSecureRandom;
    final setIdBytes = cryptoExtraRandomBytes(cryptoExtraShamirSetIdBytes, rng);
    final setId = cryptoExtraBase64UrlNoPadding(setIdBytes);
    Uint8List? wrappedSecret;
    Uint8List? coefficients;
    var shareBytes = <Uint8List>[];
    try {
      wrappedSecret = cryptoExtraWrapShamirSecret(
        secretBytes: secretBytes,
        setIdBytes: setIdBytes,
        random: rng,
      );
      shareBytes = List<Uint8List>.generate(
        shareCount,
        (_) => Uint8List(wrappedSecret!.length),
      );
      coefficients = Uint8List(threshold);
      for (
        var byteIndex = 0;
        byteIndex < wrappedSecret.length;
        byteIndex += 1
      ) {
        coefficients[0] = wrappedSecret[byteIndex];
        for (var index = 1; index < threshold; index += 1) {
          coefficients[index] = rng.nextInt(256);
        }
        for (var shareIndex = 0; shareIndex < shareCount; shareIndex += 1) {
          final x = shareIndex + 1;
          shareBytes[shareIndex][byteIndex] =
              cryptoExtraEvaluateShamirPolynomial(coefficients, x);
        }
      }
      final shares = <ToolboxCryptoShamirShare>[
        for (var index = 0; index < shareCount; index += 1)
          cryptoExtraEncodeShamirShare(
            setId: setId,
            threshold: threshold,
            index: index + 1,
            bytes: shareBytes[index],
          ),
      ];
      return ToolboxCryptoShamirSplitResult(
        threshold: threshold,
        shareCount: shareCount,
        secretBytes: secretBytes.length,
        shares: shares,
        setId: setId,
      );
    } finally {
      wipeSensitiveListBestEffort(setIdBytes);
      wipeSensitiveListBestEffort(wrappedSecret);
      wipeSensitiveListBestEffort(coefficients);
      for (final bytes in shareBytes) {
        wipeSensitiveListBestEffort(bytes);
      }
    }
  }

  ToolboxCryptoShamirRecoverResult recoverShamirSecret({
    required List<String> shareTexts,
  }) {
    if (shareTexts.isEmpty) {
      throw const ToolboxCryptoExtraException('No shares were provided.');
    }
    if (shareTexts.length > cryptoExtraMaxShamirRecoveryInputLines) {
      throw const ToolboxCryptoExtraException('Too many shares were provided.');
    }
    final parsed = <ToolboxCryptoShamirShare>[];
    var totalCharacters = 0;
    var totalDecodedBytes = 0;
    try {
      for (final shareText in shareTexts) {
        final characters = validateShamirShareTextResource(shareText);
        if (totalCharacters >
            cryptoExtraMaxShamirRecoveryInputCharacters - characters) {
          throw const ToolboxCryptoExtraException('Share input is too large.');
        }
        totalCharacters += characters;
        final share = cryptoExtraParseShamirShare(
          shareText,
          resourceValidated: true,
        );
        if (totalDecodedBytes >
            cryptoExtraMaxShamirDecodedShareBytes - share.bytes.length) {
          wipeSensitiveListBestEffort(share.bytes);
          throw const ToolboxCryptoExtraException(
            'Decoded share input is too large.',
          );
        }
        totalDecodedBytes += share.bytes.length;
        parsed.add(share);
      }
      final threshold = parsed.first.threshold;
      final byteLength = parsed.first.bytes.length;
      final setId = parsed.first.setId;
      final byIndex = <int, ToolboxCryptoShamirShare>{};
      for (final share in parsed) {
        if (share.setId != setId) {
          throw const ToolboxCryptoExtraException('Share set IDs differ.');
        }
        if (share.threshold != threshold) {
          throw const ToolboxCryptoExtraException('Share thresholds differ.');
        }
        if (share.bytes.length != byteLength) {
          throw const ToolboxCryptoExtraException('Share lengths differ.');
        }
        if (byIndex.containsKey(share.index)) {
          throw const ToolboxCryptoExtraException('Duplicate share index.');
        }
        byIndex[share.index] = share;
      }
      if (byIndex.length < threshold) {
        throw const ToolboxCryptoExtraException(
          'Not enough shares for recovery.',
        );
      }
      final shares = byIndex.values.toList(growable: false)
        ..sort((left, right) => left.index.compareTo(right.index));
      final secretBytes = cryptoExtraRecoverWrappedShamirSecret(
        shares: shares,
        threshold: threshold,
        byteLength: byteLength,
        setId: setId,
      );
      return ToolboxCryptoShamirRecoverResult(
        threshold: threshold,
        usedShares: threshold,
        secretBytes: secretBytes,
        setId: setId,
      );
    } finally {
      for (final share in parsed) {
        wipeSensitiveListBestEffort(share.bytes);
      }
    }
  }
}
