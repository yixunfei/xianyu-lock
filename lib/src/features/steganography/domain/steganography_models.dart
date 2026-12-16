import 'dart:convert';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../core/crypto/crypto_types.dart';
import '../../../core/security/opaque_crypto_key.dart';
import '../../../core/security/sensitive_bytes.dart';
import '../domain/steganography_limits.dart';

const int maxSteganographyTailCarrierBytes =
    SteganographyLimits.maxTailCarrierBytes;

enum ToolboxSteganographyMediaKind { image, audio, video }

enum ToolboxSteganographyPayloadKind { text, file }

/// Caller preference for ISO BMFF carriers. Automatic mode chooses the sparse
/// channel only when existing padding can hold every requested layer.
enum ToolboxSteganographyEmbeddingPreference { automatic, stealth, capacity }

/// Concrete ISO BMFF channel selected by capacity planning.
enum ToolboxSteganographyEmbeddingChannel { stealth, capacity }

enum ToolboxSteganographyLocatorAlgorithm {
  sha256,
  sha512,
  sm3,
  sha256Sm3,
  sha512Sm3,
  sha256Sha512Sm3,
}

extension ToolboxSteganographyLocatorAlgorithmInfo
    on ToolboxSteganographyLocatorAlgorithm {
  int get formatCode {
    return switch (this) {
      ToolboxSteganographyLocatorAlgorithm.sha256 => 1,
      ToolboxSteganographyLocatorAlgorithm.sha512 => 2,
      ToolboxSteganographyLocatorAlgorithm.sm3 => 3,
      ToolboxSteganographyLocatorAlgorithm.sha256Sm3 => 4,
      ToolboxSteganographyLocatorAlgorithm.sha512Sm3 => 5,
      ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3 => 6,
    };
  }

  String get id {
    return switch (this) {
      ToolboxSteganographyLocatorAlgorithm.sha256 => 'sha256',
      ToolboxSteganographyLocatorAlgorithm.sha512 => 'sha512',
      ToolboxSteganographyLocatorAlgorithm.sm3 => 'sm3',
      ToolboxSteganographyLocatorAlgorithm.sha256Sm3 => 'sha256_sm3',
      ToolboxSteganographyLocatorAlgorithm.sha512Sm3 => 'sha512_sm3',
      ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3 =>
        'sha256_sha512_sm3',
    };
  }

  String get label {
    return switch (this) {
      ToolboxSteganographyLocatorAlgorithm.sha256 => 'SHA-256',
      ToolboxSteganographyLocatorAlgorithm.sha512 => 'SHA-512',
      ToolboxSteganographyLocatorAlgorithm.sm3 => 'SM3',
      ToolboxSteganographyLocatorAlgorithm.sha256Sm3 => 'SHA-256 + SM3',
      ToolboxSteganographyLocatorAlgorithm.sha512Sm3 => 'SHA-512 + SM3',
      ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3 =>
        'SHA-256 + SHA-512 + SM3',
    };
  }

  int get locatorSecretBytes {
    return switch (this) {
      ToolboxSteganographyLocatorAlgorithm.sha512 ||
      ToolboxSteganographyLocatorAlgorithm.sha512Sm3 ||
      ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3 => 64,
      _ => 32,
    };
  }
}

enum ToolboxSteganographyLocatorStrength { standard, strong, extreme }

extension ToolboxSteganographyLocatorStrengthInfo
    on ToolboxSteganographyLocatorStrength {
  int get formatCode {
    return switch (this) {
      ToolboxSteganographyLocatorStrength.standard => 1,
      ToolboxSteganographyLocatorStrength.strong => 2,
      ToolboxSteganographyLocatorStrength.extreme => 3,
    };
  }

  String get id {
    return switch (this) {
      ToolboxSteganographyLocatorStrength.standard => 'standard',
      ToolboxSteganographyLocatorStrength.strong => 'strong',
      ToolboxSteganographyLocatorStrength.extreme => 'extreme',
    };
  }

  ToolboxCryptoStrength get cryptoStrength {
    return switch (this) {
      ToolboxSteganographyLocatorStrength.standard =>
        ToolboxCryptoStrength.standard,
      ToolboxSteganographyLocatorStrength.strong =>
        ToolboxCryptoStrength.strong,
      ToolboxSteganographyLocatorStrength.extreme =>
        ToolboxCryptoStrength.extreme,
    };
  }
}

enum ToolboxSteganographyCarrierProtectionMode { deniable, guarded }

extension ToolboxSteganographyCarrierProtectionModeInfo
    on ToolboxSteganographyCarrierProtectionMode {
  String get id {
    return switch (this) {
      ToolboxSteganographyCarrierProtectionMode.deniable => 'deniable',
      ToolboxSteganographyCarrierProtectionMode.guarded => 'guarded',
    };
  }
}

extension ToolboxSteganographyPayloadKindInfo
    on ToolboxSteganographyPayloadKind {
  int get formatCode {
    return switch (this) {
      ToolboxSteganographyPayloadKind.text => 1,
      ToolboxSteganographyPayloadKind.file => 2,
    };
  }

  String get id {
    return switch (this) {
      ToolboxSteganographyPayloadKind.text => 'text',
      ToolboxSteganographyPayloadKind.file => 'file',
    };
  }
}

extension ToolboxSteganographyMediaKindWireInfo
    on ToolboxSteganographyMediaKind {
  int get formatCode {
    return switch (this) {
      ToolboxSteganographyMediaKind.image => 1,
      ToolboxSteganographyMediaKind.audio => 2,
      ToolboxSteganographyMediaKind.video => 3,
    };
  }
}

enum ToolboxSteganographyErrorCode {
  authentication,
  resourceLimit,
  invalidFormat,
  noPayload,
}

enum ToolboxSteganographyHeaderConfidence {
  ambiguous,
  structural,
  guarded;

  int get code {
    return switch (this) {
      ToolboxSteganographyHeaderConfidence.ambiguous => 1,
      ToolboxSteganographyHeaderConfidence.structural => 2,
      ToolboxSteganographyHeaderConfidence.guarded => 3,
    };
  }
}

class ToolboxSteganographyException implements Exception {
  const ToolboxSteganographyException(this.message, {this.code});

  final String message;
  final ToolboxSteganographyErrorCode? code;

  @override
  String toString() => message;
}

/// Encrypted and integrity-checked Stego block prepared by exactly one payload
/// encryption operation. The private constructor prevents callers from using
/// arbitrary raw bytes as a shortcut around the staged API.
final class ToolboxSteganographyPreparedPayload {
  @internal
  const ToolboxSteganographyPreparedPayload.internal({
    required this.payloadKind,
    required this.blockBytes,
    required this.bindingSha256,
  });

  final ToolboxSteganographyPayloadKind payloadKind;
  final Uint8List blockBytes;
  final Uint8List bindingSha256;

  int get byteLength => blockBytes.length;

  void wipe() {
    wipeSensitiveListBestEffort(blockBytes);
    wipeSensitiveListBestEffort(bindingSha256);
  }
}

/// Bounded locator descriptor read from the public carrier header without
/// entering a KDF. Exactly one algorithm/strength setting is decoded from the
/// fixed-size header; hostile input cannot cause a settings search.
final class ToolboxSteganographyLocatorReadPlan {
  @internal
  const ToolboxSteganographyLocatorReadPlan.internal({
    required this.mediaKind,
    required this.locatorAlgorithm,
    required this.locatorStrength,
    required this.headerConfidence,
    required this.coverSalt,
    required this.carrierSha256,
    required this.revealDeadlineEpochMicros,
    required this.revealScanBytesConsumed,
    required this.revealPositionProbesConsumed,
    required this.revealCandidateRegionsConsumed,
    required this.bindingSha256,
  });

  final ToolboxSteganographyMediaKind mediaKind;
  final ToolboxSteganographyLocatorAlgorithm locatorAlgorithm;
  final ToolboxSteganographyLocatorStrength locatorStrength;
  final ToolboxSteganographyHeaderConfidence headerConfidence;
  final Uint8List coverSalt;
  final Uint8List carrierSha256;
  final int revealDeadlineEpochMicros;
  final int revealScanBytesConsumed;
  final int revealPositionProbesConsumed;
  final int revealCandidateRegionsConsumed;
  final Uint8List bindingSha256;

  void wipe() {
    wipeSensitiveListBestEffort(coverSalt);
    wipeSensitiveListBestEffort(carrierSha256);
    wipeSensitiveListBestEffort(bindingSha256);
  }
}

/// One prepared locator secret. Creating this value performs exactly one
/// scrypt. The binding detects accidental mutation while this value crosses
/// isolate boundaries; it is not a substitute for the payload authentication
/// performed by the crypto envelope.
final class ToolboxSteganographyPreparedLocator {
  @internal
  const ToolboxSteganographyPreparedLocator.internal({
    required this.mediaKind,
    required this.locatorAlgorithm,
    required this.locatorStrength,
    required this.coverSalt,
    required this.derivationSalt,
    required this.locatorKey,
    required this.keyProtection,
    required this.workspaceProtection,
    required this.hiddenLayer,
    required this.revealDeadlineEpochMicros,
    required this.revealScanBytesConsumed,
    required this.revealPositionProbesConsumed,
    required this.revealCandidateRegionsConsumed,
    required this.bindingSha256,
  });

  final ToolboxSteganographyMediaKind mediaKind;
  final ToolboxSteganographyLocatorAlgorithm locatorAlgorithm;
  final ToolboxSteganographyLocatorStrength locatorStrength;
  final Uint8List coverSalt;
  final Uint8List derivationSalt;
  final CryptoNativeKeyHandle locatorKey;
  final CryptoNativeMemoryProtection keyProtection;
  final CryptoNativeMemoryProtection workspaceProtection;
  final bool hiddenLayer;

  /// Non-null only for locator secrets derived by a reveal operation. It
  /// carries the operation deadline across isolate-backed reveal stages.
  final int? revealDeadlineEpochMicros;
  final int revealScanBytesConsumed;
  final int revealPositionProbesConsumed;
  final int revealCandidateRegionsConsumed;
  final Uint8List bindingSha256;

  void wipe() {
    wipeSensitiveListBestEffort(coverSalt);
    wipeSensitiveListBestEffort(derivationSalt);
    locatorKey.dispose();
    wipeSensitiveListBestEffort(bindingSha256);
  }
}

/// Parsed, bounded crypto envelope extracted from a carrier without performing
/// the payload-decryption KDF. Only this typed intermediate is accepted by the
/// staged decrypt entry points.
final class ToolboxSteganographyPreparedReveal {
  @internal
  const ToolboxSteganographyPreparedReveal.internal({
    required this.payloadVersion,
    required this.payloadKind,
    required this.cryptoEnvelopeBytes,
    required this.fileName,
    required this.mediaType,
    required this.payloadBytes,
    required this.carrierDetail,
    required this.bindingSha256,
  });

  /// Only the opaque crypto envelope is available before payload AEAD
  /// authentication. Payload type and file metadata intentionally remain
  /// unavailable until decryption succeeds.
  final int payloadVersion;
  final ToolboxSteganographyPayloadKind? payloadKind;
  final Uint8List cryptoEnvelopeBytes;
  final String? fileName;
  final String? mediaType;
  final int payloadBytes;
  final String carrierDetail;
  final Uint8List bindingSha256;

  void wipe() {
    wipeSensitiveListBestEffort(cryptoEnvelopeBytes);
    wipeSensitiveListBestEffort(bindingSha256);
  }
}

class ToolboxSteganographyCarrierFingerprint {
  const ToolboxSteganographyCarrierFingerprint({
    required this.version,
    required this.byteLength,
    required this.sha256Hex,
  });

  factory ToolboxSteganographyCarrierFingerprint.fromJson(
    Map<String, Object?> json,
  ) {
    final type = json['type'];
    final version = json['version'];
    final byteLength = json['byteLength'];
    final sha256Hex = json['sha256'];
    if (json.length != 4 ||
        !json.keys.toSet().containsAll(const <String>{
          'type',
          'version',
          'byteLength',
          'sha256',
        }) ||
        type != 'cipher_vault_stego_fingerprint' ||
        version is! int ||
        version != 1 ||
        byteLength is! int ||
        byteLength < 0 ||
        byteLength > SteganographyLimits.maxMediaFileCarrierBytes ||
        sha256Hex is! String ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(sha256Hex)) {
      throw const ToolboxSteganographyException('Fingerprint file is invalid.');
    }
    return ToolboxSteganographyCarrierFingerprint(
      version: 1,
      byteLength: byteLength,
      sha256Hex: sha256Hex,
    );
  }

  final int version;
  final int byteLength;
  final String sha256Hex;

  bool hasSameIdentityAs(ToolboxSteganographyCarrierFingerprint other) {
    return version == other.version &&
        byteLength == other.byteLength &&
        sha256Hex == other.sha256Hex;
  }

  Map<String, Object?> toJson() {
    return <String, Object?>{
      'type': 'cipher_vault_stego_fingerprint',
      'version': version,
      'byteLength': byteLength,
      'sha256': sha256Hex,
    };
  }

  String toCopyText() {
    return ['CVTFP1', 'bytes=$byteLength', 'sha256=$sha256Hex'].join('\n');
  }

  Uint8List toFileBytes() {
    const encoder = JsonEncoder.withIndent('  ');
    return Uint8List.fromList(utf8.encode('${encoder.convert(toJson())}\n'));
  }
}

class ToolboxSteganographyEmbedResult {
  const ToolboxSteganographyEmbedResult({
    required this.bytes,
    required this.outputExtension,
    required this.payloadBytes,
    required this.sourceBytes,
    required this.outputBytes,
    required this.carrierDetail,
    required this.fingerprint,
    this.capacityBytes,
  });

  final Uint8List bytes;
  final String outputExtension;
  final int payloadBytes;
  final int sourceBytes;
  final int outputBytes;
  final String carrierDetail;
  final ToolboxSteganographyCarrierFingerprint fingerprint;
  final int? capacityBytes;
}

/// File-backed carrier output. The carrier body remains on disk so callers do
/// not have to materialize multi-gigabyte media in a Dart heap.
final class ToolboxSteganographyFileEmbedResult {
  const ToolboxSteganographyFileEmbedResult({
    required this.outputPath,
    required this.outputExtension,
    required this.payloadBytes,
    required this.sourceBytes,
    required this.outputBytes,
    required this.capacityBytes,
    required this.carrierDetail,
    required this.fingerprint,
    required this.embeddingChannel,
  });

  final String outputPath;
  final String outputExtension;
  final int payloadBytes;
  final int sourceBytes;
  final int outputBytes;
  final int capacityBytes;
  final String carrierDetail;
  final ToolboxSteganographyCarrierFingerprint fingerprint;
  final ToolboxSteganographyEmbeddingChannel embeddingChannel;
}

class ToolboxSteganographyRevealResult {
  const ToolboxSteganographyRevealResult({
    required this.text,
    required this.encryption,
    required this.strength,
    required this.payloadBytes,
    required this.carrierDetail,
  });

  final String text;
  final ToolboxCryptoAlgorithm encryption;
  final ToolboxCryptoStrength strength;
  final int payloadBytes;
  final String carrierDetail;
}

final class ToolboxSteganographyTextRevealBytes {
  const ToolboxSteganographyTextRevealBytes({
    required this.bytes,
    required this.encryption,
    required this.strength,
    required this.payloadBytes,
    required this.carrierDetail,
  });

  final Uint8List bytes;
  final ToolboxCryptoAlgorithm encryption;
  final ToolboxCryptoStrength strength;
  final int payloadBytes;
  final String carrierDetail;

  void wipe() => wipeSensitiveListBestEffort(bytes);
}

final class ToolboxSteganographyDecryptedPayload {
  const ToolboxSteganographyDecryptedPayload({
    required this.payloadKind,
    required this.bytes,
    required this.fileName,
    required this.mediaType,
    required this.encryption,
    required this.strength,
    required this.payloadBytes,
    required this.carrierDetail,
  });

  final ToolboxSteganographyPayloadKind payloadKind;
  final Uint8List bytes;
  final String? fileName;
  final String? mediaType;
  final ToolboxCryptoAlgorithm encryption;
  final ToolboxCryptoStrength strength;
  final int payloadBytes;
  final String carrierDetail;

  void wipe() => wipeSensitiveListBestEffort(bytes);
}

class ToolboxSteganographyFileRevealResult {
  const ToolboxSteganographyFileRevealResult({
    required this.bytes,
    required this.fileName,
    required this.mediaType,
    required this.encryption,
    required this.strength,
    required this.payloadBytes,
    required this.carrierDetail,
  });

  final Uint8List bytes;
  final String? fileName;
  final String? mediaType;
  final ToolboxCryptoAlgorithm encryption;
  final ToolboxCryptoStrength strength;
  final int payloadBytes;
  final String carrierDetail;

  void wipe() => wipeSensitiveListBestEffort(bytes);
}

class ToolboxSteganographySanitizeResult {
  const ToolboxSteganographySanitizeResult({
    required this.bytes,
    required this.outputExtension,
    required this.removed,
  });

  final Uint8List bytes;
  final String outputExtension;
  final bool removed;
}

/// File-backed sanitize output. Successful dense-channel sanitization removes
/// the complete app-created terminal box and restores the original byte size.
final class ToolboxSteganographyFileSanitizeResult {
  const ToolboxSteganographyFileSanitizeResult({
    required this.outputPath,
    required this.outputExtension,
    required this.sourceBytes,
    required this.outputBytes,
    required this.removed,
  });

  final String outputPath;
  final String outputExtension;
  final int sourceBytes;
  final int outputBytes;
  final bool removed;
}

/// Content-derived WAV facts used to present the exact write output contract.
///
/// Codec identifiers are stable protocol-facing identifiers rather than
/// localized labels. Presentation code maps them to reviewed UI text.
final class ToolboxSteganographyWavOutputFacts {
  ToolboxSteganographyWavOutputFacts({
    required this.sourceCodecId,
    required this.outputCodecId,
    required this.sourceBytes,
    required this.estimatedOutputBytes,
    required this.sourceBitsPerSample,
    required this.outputBitsPerSample,
    required this.channelCount,
    required this.sampleRate,
    required this.sourceExtensible,
    required this.normalizesInput,
    required this.lossy,
  }) {
    final hasInvalidScalar =
        sourceCodecId.isEmpty ||
        outputCodecId.isEmpty ||
        sourceBytes <= 0 ||
        estimatedOutputBytes <= 0 ||
        sourceBitsPerSample <= 0 ||
        outputBitsPerSample <= 0 ||
        channelCount <= 0 ||
        sampleRate <= 0;
    final invalidNormalization = normalizesInput
        ? !lossy || outputCodecId != 'wav-pcm' || outputBitsPerSample != 16
        : lossy ||
              sourceCodecId != outputCodecId ||
              sourceBitsPerSample != outputBitsPerSample ||
              sourceBytes != estimatedOutputBytes;
    if (hasInvalidScalar || invalidNormalization) {
      throw ArgumentError('WAV output facts are inconsistent.');
    }
  }

  final String sourceCodecId;
  final String outputCodecId;
  final int sourceBytes;
  final int estimatedOutputBytes;
  final int sourceBitsPerSample;
  final int outputBitsPerSample;
  final int channelCount;
  final int sampleRate;
  final bool sourceExtensible;
  final bool normalizesInput;
  final bool lossy;

  double get outputByteRatio => estimatedOutputBytes / sourceBytes;
}

class ToolboxSteganographyCapacityCheck {
  const ToolboxSteganographyCapacityCheck({
    required this.dualLayer,
    required this.width,
    required this.height,
    required this.capacityBytes,
    required this.requiredBytes,
    required this.minimumPixels,
    this.mediaKind = ToolboxSteganographyMediaKind.image,
    this.carrierLabel,
    this.minimumCarrierBytes,
    this.coverCapacityBytes,
    this.hiddenCapacityBytes,
    this.coverRequiredBytes,
    this.hiddenRequiredBytes,
    this.wavOutputFacts,
    this.embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    this.embeddingChannel,
    this.sourceFingerprint,
    this.requiresCapacityModeConfirmation = false,
    this.estimatedOutputBytes,
  }) : assert(
         wavOutputFacts == null ||
             mediaKind == ToolboxSteganographyMediaKind.audio,
       );

  final bool dualLayer;
  final ToolboxSteganographyMediaKind mediaKind;
  final int width;
  final int height;
  final int capacityBytes;
  final int requiredBytes;
  final int minimumPixels;
  final String? carrierLabel;
  final int? minimumCarrierBytes;
  final int? coverCapacityBytes;
  final int? hiddenCapacityBytes;
  final int? coverRequiredBytes;
  final int? hiddenRequiredBytes;
  final ToolboxSteganographyWavOutputFacts? wavOutputFacts;
  final ToolboxSteganographyEmbeddingPreference embeddingPreference;
  final ToolboxSteganographyEmbeddingChannel? embeddingChannel;

  /// Exact source identity used for this capacity decision. File-backed
  /// callers must revalidate it before starting any payload or locator KDF.
  final ToolboxSteganographyCarrierFingerprint? sourceFingerprint;

  /// Capacity mode changes container structure and can be detected or removed
  /// by remuxing. Product callers must obtain explicit confirmation before a
  /// write starts.
  final bool requiresCapacityModeConfirmation;
  final int? estimatedOutputBytes;

  ToolboxSteganographyCapacityCheck bindToSource(
    ToolboxSteganographyCarrierFingerprint fingerprint,
  ) {
    return ToolboxSteganographyCapacityCheck(
      dualLayer: dualLayer,
      mediaKind: mediaKind,
      width: width,
      height: height,
      capacityBytes: capacityBytes,
      requiredBytes: requiredBytes,
      minimumPixels: minimumPixels,
      carrierLabel: carrierLabel,
      minimumCarrierBytes: minimumCarrierBytes,
      coverCapacityBytes: coverCapacityBytes,
      hiddenCapacityBytes: hiddenCapacityBytes,
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
      wavOutputFacts: wavOutputFacts,
      embeddingPreference: embeddingPreference,
      embeddingChannel: embeddingChannel,
      sourceFingerprint: fingerprint,
      requiresCapacityModeConfirmation: requiresCapacityModeConfirmation,
      estimatedOutputBytes: estimatedOutputBytes,
    );
  }

  bool get fits {
    if (!dualLayer) {
      return requiredBytes <= capacityBytes;
    }
    final coverCapacity = coverCapacityBytes;
    final hiddenCapacity = hiddenCapacityBytes;
    final coverRequired = coverRequiredBytes;
    final hiddenRequired = hiddenRequiredBytes;
    if (coverCapacity == null ||
        hiddenCapacity == null ||
        coverRequired == null ||
        hiddenRequired == null) {
      return false;
    }
    return coverRequired <= coverCapacity && hiddenRequired <= hiddenCapacity;
  }
}
