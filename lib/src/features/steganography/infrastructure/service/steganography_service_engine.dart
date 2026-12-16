import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import '../../domain/steganography_limits.dart';
import '../../domain/steganography_models.dart';
import '../image_carrier_inspector.dart';
import '../image_carrier/image_carrier_buffer_wiper.dart';
import '../image_lsb_engine.dart';
import '../image_lsb_protocol.dart';
import '../iso_bmff_carrier.dart';
import '../iso_bmff_dense_engine.dart';
import '../iso_bmff_file_parser.dart';
import '../iso_bmff_file_dense_engine.dart';
import '../iso_bmff_file_lsb_engine.dart';
import '../iso_bmff_lsb_engine.dart';
import '../jpeg_coefficient_carrier.dart';
import '../media_lsb_protocol.dart';
import '../steganography_binary_codec.dart';
import '../steganography_block_codec.dart';
import '../steganography_locator_header_codec.dart';
import '../steganography_payload_envelope_codec.dart';
import '../steganography_private_payload_codec.dart';
import '../steganography_prf_suite.dart';
import '../steganography_protocol_suite.dart';
import '../wav_carrier.dart';
import '../wav_lsb_engine.dart';
import '../wav_write_input.dart';
import '../../../../services/toolbox_crypto_service.dart';

export 'dart:convert';
export 'dart:typed_data';

export 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

export '../../application/media_reveal_budget.dart';
export '../../domain/steganography_limits.dart';
export '../../domain/steganography_models.dart';
export '../image_carrier_inspector.dart';
export '../image_carrier/image_carrier_buffer_wiper.dart';
export '../image_lsb_engine.dart';
export '../image_carrier/image_carrier_normalization.dart';
export '../image_lsb_protocol.dart';
export '../iso_bmff_carrier.dart';
export '../iso_bmff_file_parser.dart';
export '../iso_bmff_file_dense_engine.dart';
export '../iso_bmff_file_lsb_engine.dart';
export '../iso_bmff_dense_engine.dart';
export '../iso_bmff_lsb_engine.dart';
export '../jpeg_coefficient_carrier.dart';
export '../media_format_detector.dart';
export '../media_lsb_protocol.dart';
export '../position_sequences.dart';
export '../steganography_binary_codec.dart';
export '../steganography_block_codec.dart';
export '../steganography_locator_header_codec.dart';
export '../steganography_payload_envelope_codec.dart';
export '../steganography_private_payload_codec.dart';
export '../steganography_prf_suite.dart';
export '../steganography_protocol_suite.dart';
export '../steganography_wire_format.dart';
export '../wav_carrier.dart';
export '../wav_lsb_engine.dart';
export '../wav_write_input.dart';
export '../../../../services/toolbox_crypto_service.dart';

const int currentPayloadVersion =
    SteganographyPayloadEnvelopeCodec.currentVersion;
const int maxExtensionLength = 12;
const int maxImageCarrierBytes = SteganographyLimits.maxImageCarrierBytes;
const int maxFingerprintFileBytes = SteganographyLimits.maxFingerprintFileBytes;
const int maxTextPayloadUtf8Bytes = SteganographyLimits.maxTextPayloadUtf8Bytes;
const int maxSecretFileBytes = SteganographyLimits.maxSecretFileBytes;
const int maxDenseMediaPayloadBytes =
    SteganographyLimits.maxDenseMediaPayloadBytes;
const int maxImagePixels = SteganographyLimits.maxImagePixels;
// Hard input and per-operation work ceilings. These are parser/resource
// safety limits, not password-strength policy, so they remain fail-closed.
const int maxTailCarrierBytes = maxSteganographyTailCarrierBytes;
const int maxMediaFileCarrierBytes =
    SteganographyLimits.maxMediaFileCarrierBytes;
const int maxMediaRevealScanMultiplier =
    SteganographyLimits.maxMediaRevealScanMultiplier;
const int maxMediaRevealScanBytes = SteganographyLimits.maxMediaRevealScanBytes;
const int maxMediaRevealPositionProbes =
    SteganographyLimits.maxMediaRevealPositionProbes;
const int maxImageRevealPositionProbeFloor =
    SteganographyLimits.maxImageRevealPositionProbeFloor;
const int maxMediaRevealCandidateRegions =
    SteganographyLimits.maxMediaRevealCandidateRegions;
const int maxMediaLocatorKdfAttempts =
    SteganographyLimits.maxMediaLocatorKdfAttempts;
const Duration maxMediaRevealWallWork =
    SteganographyLimits.maxMediaRevealWallWork;
const int maxWavChunkScanCount = SteganographyLimits.maxWavChunkScanCount;
const int maxMp4TopLevelBoxes = SteganographyLimits.maxMp4TopLevelBoxes;
const int maxMp4StructureBoxScanCount =
    SteganographyLimits.maxMp4StructureBoxScanCount;
const int maxImageStructureEntryCount =
    SteganographyLimits.maxImageStructureEntryCount;
const int maxGifDataSubBlockCount = SteganographyLimits.maxGifDataSubBlockCount;
const int maxImageMetadataChunkBytes =
    SteganographyLimits.maxImageMetadataChunkBytes;
const int maxImageMetadataTotalBytes =
    SteganographyLimits.maxImageMetadataTotalBytes;
const int maxEmbeddedCryptoEnvelopeBytes =
    ToolboxCryptoService.maxEnvelopeBytes;
const SteganographyBlockCodec blockCodec = SteganographyBlockCodec();
const SteganographyLocatorHeaderCodec locatorHeaderCodec =
    SteganographyLocatorHeaderCodec();
const SteganographyPayloadEnvelopeCodec payloadEnvelopeCodec =
    SteganographyPayloadEnvelopeCodec(
      maxCryptoEnvelopeBytes: maxEmbeddedCryptoEnvelopeBytes,
      maxAdditionalAuthenticatedDataBytes:
          ToolboxCryptoService.maxAdditionalAuthenticatedDataBytes,
    );
const SteganographyPrivatePayloadCodec privatePayloadCodec =
    SteganographyPrivatePayloadCodec();
const SteganographyPrfSuite prfSuite = SteganographyPrfSuite();
final SteganographyImageCarrierInspector imageCarrierInspector =
    SteganographyImageCarrierInspector();
const SteganographyImageCarrierBufferWiper imageCarrierBufferWiper =
    SteganographyImageCarrierBufferWiper();
const SteganographyWavCarrierAdapter wavCarrierAdapter =
    SteganographyWavCarrierAdapter();
final SteganographyWavWriteInputAdapter wavWriteInputAdapter =
    SteganographyWavWriteInputAdapter();
const SteganographyIsoBmffCarrierParser isoBmffCarrierParser =
    SteganographyIsoBmffCarrierParser();
const SteganographyJpegCoefficientCarrier jpegCoefficientCarrier =
    SteganographyJpegCoefficientCarrier();
const String unsupportedAudioFormatMessage =
    'Unsupported audio format. Use WAV/PCM audio or ISO BMFF audio with existing free-space padding.';
const String unsupportedCompressedAudioMessage =
    'Compressed audio bitstreams cannot be written safely. Use WAV/PCM audio or ISO BMFF audio with existing free-space padding.';
const String unsupportedVideoFormatMessage =
    'Unsupported video format. Use ISO BMFF video with existing free-space padding.';
const String unsupportedComplexVideoMessage =
    'Compressed or complex video containers cannot be written safely. Use ISO BMFF video with existing free-space padding.';

/// Bounded UTF-8 sizing for text payload admission. It intentionally rejects
/// unpaired UTF-16 surrogates instead of letting `utf8.encode` replace them
/// with U+FFFD and silently change the user's secret.

const String isoBmffFreePaddingRequiredMessage =
    'ISO BMFF carrier needs an existing free-space padding box.';
const int imageMagicLength = SteganographyImageProtocolSuite.magicLength;
const int imageNonceLength = 16;
const int imageHeaderLength = imageMagicLength + imageNonceLength + 4;
const int imagePolicyHeaderLength =
    SteganographyLocatorHeaderCodec.imageHeaderLength;
const int locatorSaltLength = SteganographyLocatorHeaderCodec.saltLength;
const int mediaPolicyHeaderLength =
    SteganographyLocatorHeaderCodec.mediaHeaderLength;
const int mediaMagicLength = SteganographyMediaProtocolSuite.magicLength;
const int mediaNonceLength = 16;
const int mediaHeaderLength = mediaMagicLength + mediaNonceLength + 4;
const double wavMaxStegoSampleRatio = 0.15;
const double mp4FreeBoxMaxStegoByteRatio = 0.25;
const int mp4MinimumFreeBoxDataBytes = 1024;
const SteganographyImageLsbEngine imageLsbEngine = SteganographyImageLsbEngine(
  policyHeaderLength: imagePolicyHeaderLength,
  payloadHeaderLength: imageHeaderLength,
  magicLength: imageMagicLength,
  nonceLength: imageNonceLength,
);
const SteganographyWavLsbEngine wavLsbEngine = SteganographyWavLsbEngine(
  policyHeaderLength: mediaPolicyHeaderLength,
  payloadHeaderLength: mediaHeaderLength,
  magicLength: mediaMagicLength,
  nonceLength: mediaNonceLength,
  maximumSampleRatio: wavMaxStegoSampleRatio,
);
const SteganographyIsoBmffLsbEngine isoBmffLsbEngine =
    SteganographyIsoBmffLsbEngine(
      policyHeaderLength: mediaPolicyHeaderLength,
      payloadHeaderLength: mediaHeaderLength,
      magicLength: mediaMagicLength,
      nonceLength: mediaNonceLength,
      maximumByteRatio: mp4FreeBoxMaxStegoByteRatio,
      minimumFreeBoxDataBytes: mp4MinimumFreeBoxDataBytes,
    );
const SteganographyIsoBmffDenseEngine isoBmffDenseEngine =
    SteganographyIsoBmffDenseEngine();
const SteganographyIsoBmffFileParser isoBmffFileParser =
    SteganographyIsoBmffFileParser();
const SteganographyIsoBmffFileDenseEngine isoBmffFileDenseEngine =
    SteganographyIsoBmffFileDenseEngine();
const SteganographyIsoBmffFileLsbEngine isoBmffFileLsbEngine =
    SteganographyIsoBmffFileLsbEngine(lsb: isoBmffLsbEngine);
final math.Random secureRandom = CryptoNativeRandom();

/// Shared state and cryptographic dependencies for steganography operations.
///
/// This type is internal to the public service facade. Feature modules extend
/// it with cohesive operation groups without exposing implementation helpers
/// through [ToolboxSteganographyService].
final class SteganographyServiceEngine {
  SteganographyServiceEngine({
    ToolboxCryptoService? cryptoService,
    this.onSensitiveBytesWiped,
    int Function()? revealClockMicros,
  }) : cryptoService = cryptoService ?? ToolboxCryptoService(),
       revealClockMicros =
           revealClockMicros ?? (() => DateTime.now().microsecondsSinceEpoch);

  final ToolboxCryptoService cryptoService;
  final int Function() revealClockMicros;
  final void Function(String label, Uint8List bytes)? onSensitiveBytesWiped;

  late final SteganographyMediaLsbProtocol mediaLsbProtocol =
      SteganographyMediaProtocolSuite(
        randomBytesSource: randomBytes,
        prfSuite: prfSuite,
      );
  late final SteganographyImageLsbProtocol imageLsbProtocol =
      SteganographyImageProtocolSuite(
        randomBytesSource: randomBytes,
        randomBoolSource: secureRandom.nextBool,
        prfSuite: prfSuite,
      );

  Uint8List randomBytes(int length) {
    final bytes = Uint8List(length);
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = secureRandom.nextInt(256);
    }
    return bytes;
  }

  int writeValidatedUtf8(String value, Uint8List output, {int offset = 0}) {
    var outputOffset = offset;
    for (var index = 0; index < value.length; index += 1) {
      final codeUnit = value.codeUnitAt(index);
      if (codeUnit <= 0x7f) {
        output[outputOffset++] = codeUnit;
      } else if (codeUnit <= 0x7ff) {
        output[outputOffset++] = 0xc0 | (codeUnit >> 6);
        output[outputOffset++] = 0x80 | (codeUnit & 0x3f);
      } else if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
        final next = value.codeUnitAt(++index);
        final scalar = 0x10000 + ((codeUnit - 0xd800) << 10) + (next - 0xdc00);
        output[outputOffset++] = 0xf0 | (scalar >> 18);
        output[outputOffset++] = 0x80 | ((scalar >> 12) & 0x3f);
        output[outputOffset++] = 0x80 | ((scalar >> 6) & 0x3f);
        output[outputOffset++] = 0x80 | (scalar & 0x3f);
      } else {
        output[outputOffset++] = 0xe0 | (codeUnit >> 12);
        output[outputOffset++] = 0x80 | ((codeUnit >> 6) & 0x3f);
        output[outputOffset++] = 0x80 | (codeUnit & 0x3f);
      }
    }
    return outputOffset;
  }

  void wipeSensitive(String label, Uint8List? bytes) {
    if (bytes == null) {
      return;
    }
    wipeSensitiveListBestEffort(bytes);
    onSensitiveBytesWiped?.call(label, bytes);
  }
}

/// Bounded UTF-8 sizing for text payload admission. It intentionally rejects
/// unpaired UTF-16 surrogates instead of letting `utf8.encode` replace them
/// with U+FFFD and silently change the user's secret.
int validateTextPayloadResource(
  String value, {
  int maximumBytes = maxTextPayloadUtf8Bytes,
}) {
  if (maximumBytes <= 0 || maximumBytes > maxTextPayloadUtf8Bytes) {
    throw ArgumentError.value(maximumBytes, 'maximumBytes');
  }
  if (value.length > maximumBytes) {
    throw const ToolboxSteganographyException(
      'Secret text exceeds the UTF-8 resource limit.',
    );
  }
  var utf8Bytes = 0;
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    var encodedBytes = 3;
    if (codeUnit <= 0x7f) {
      encodedBytes = 1;
    } else if (codeUnit <= 0x7ff) {
      encodedBytes = 2;
    } else if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      if (index + 1 >= value.length) {
        throw const ToolboxSteganographyException(
          'Secret text contains invalid Unicode.',
        );
      }
      final next = value.codeUnitAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw const ToolboxSteganographyException(
          'Secret text contains invalid Unicode.',
        );
      }
      encodedBytes = 4;
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw const ToolboxSteganographyException(
        'Secret text contains invalid Unicode.',
      );
    }
    if (utf8Bytes > maximumBytes - encodedBytes) {
      throw const ToolboxSteganographyException(
        'Secret text exceeds the UTF-8 resource limit.',
      );
    }
    utf8Bytes += encodedBytes;
  }
  return utf8Bytes;
}

String? cleanExtension(String? extension) {
  final value = extension?.replaceFirst('.', '').trim().toLowerCase();
  if (value == null || value.isEmpty || value.length > maxExtensionLength) {
    return null;
  }
  final cleaned = value.replaceAll(RegExp(r'[^a-z0-9]'), '');
  return cleaned.isEmpty ? null : cleaned;
}

ToolboxSteganographyCarrierFingerprint carrierFingerprint(Uint8List bytes) {
  final sha256Bytes = sha256.convert(bytes).bytes;
  return ToolboxSteganographyCarrierFingerprint(
    version: 1,
    byteLength: bytes.length,
    sha256Hex: hexBytes(sha256Bytes),
  );
}

ToolboxSteganographyCarrierFingerprint parseFingerprintBytes(Uint8List bytes) {
  if (bytes.isEmpty || bytes.length > maxFingerprintFileBytes) {
    throw const ToolboxSteganographyException('Fingerprint file is invalid.');
  }
  String text;
  try {
    text = utf8.decode(bytes).trim();
  } on FormatException {
    throw const ToolboxSteganographyException('Fingerprint file is invalid.');
  }
  if (text.startsWith('{')) {
    Object? decoded;
    try {
      decoded = jsonDecode(text);
    } on FormatException {
      throw const ToolboxSteganographyException('Fingerprint file is invalid.');
    }
    if (decoded is! Map<String, Object?>) {
      throw const ToolboxSteganographyException('Fingerprint file is invalid.');
    }
    return ToolboxSteganographyCarrierFingerprint.fromJson(decoded);
  }
  final lines = const LineSplitter().convert(text);
  if (lines.length != 3 ||
      lines[0] != 'CVTFP1' ||
      !lines[1].startsWith('bytes=') ||
      !lines[2].startsWith('sha256=')) {
    throw const ToolboxSteganographyException('Fingerprint file is invalid.');
  }
  return ToolboxSteganographyCarrierFingerprint.fromJson(<String, Object?>{
    'type': 'cipher_vault_stego_fingerprint',
    'version': 1,
    'byteLength': int.tryParse(lines[1].substring('bytes='.length)),
    'sha256': lines[2].substring('sha256='.length),
  });
}

/// Non-blocking security advisories (i18n keys) for a planned embed.
///
/// Returns an empty list when there is nothing to warn about. The UI renders
/// these as soft reminders; the service never blocks on them.
List<String> stegoSecurityAdvisoryKeys({
  required ToolboxCryptoStrength strength,
  required Uint8List? keyFileBytes,
}) {
  final advisories = <String>[];
  final hasKeyFile = keyFileBytes != null && keyFileBytes.isNotEmpty;
  if (strength == ToolboxCryptoStrength.extreme && !hasKeyFile) {
    advisories.add('toolbox.crypto.stego.advisory.extreme_keyfile_recommended');
  }
  return advisories;
}

final class SteganographyEnvelopeBuildResult {
  const SteganographyEnvelopeBuildResult({required this.bodyBytes});

  final Uint8List bodyBytes;
}

final class SteganographySealedEnvelopeBlock {
  const SteganographySealedEnvelopeBlock({required this.blockBytes});

  final Uint8List blockBytes;
}

final class SteganographyLocatorCandidate {
  const SteganographyLocatorCandidate({
    required this.algorithm,
    required this.strength,
    required this.salt,
  });

  final ToolboxSteganographyLocatorAlgorithm algorithm;
  final ToolboxSteganographyLocatorStrength strength;
  final Uint8List salt;
}

typedef SteganographyServiceImageBlockReadResult =
    SteganographyImageBlockReadResult;

typedef SteganographyServiceWavCarrierInfo = SteganographyWavCarrier;

typedef SteganographyServiceWavStegoProfile = SteganographyWavProfile;

typedef SteganographyServiceAudioBlockReadResult =
    SteganographyWavBlockReadResult;

final class SteganographyServiceAudioCarrier {
  const SteganographyServiceAudioCarrier._({this.wav, this.isoBmff});

  const SteganographyServiceAudioCarrier.wav(
    SteganographyServiceWavCarrierInfo wav,
  ) : this._(wav: wav);

  const SteganographyServiceAudioCarrier.isoBmff(
    SteganographyServiceIsoBmffCarrierInfo isoBmff,
  ) : this._(isoBmff: isoBmff);

  final SteganographyServiceWavCarrierInfo? wav;
  final SteganographyServiceIsoBmffCarrierInfo? isoBmff;
}

typedef SteganographyServiceIsoBmffCarrierInfo = SteganographyIsoBmffCarrier;

typedef SteganographyServiceIsoBmffFreeRegion = SteganographyIsoBmffFreeRegion;

typedef SteganographyServiceVideoBlockReadResult =
    SteganographyIsoBmffBlockReadResult;

final class SteganographyPreparedLocatorReadAttempt {
  const SteganographyPreparedLocatorReadAttempt({
    required this.locator,
    required this.slots,
  });

  final ToolboxSteganographyPreparedLocator locator;
  final List<int?> slots;
}

final class SteganographyDigestSink implements Sink<Digest> {
  Digest? _value;

  Digest get value => _value!;

  @override
  void add(Digest data) {
    if (_value != null) {
      throw StateError('Digest added more than once.');
    }
    _value = data;
  }

  @override
  void close() {
    if (_value == null) {
      throw StateError('Digest was not added.');
    }
  }
}
