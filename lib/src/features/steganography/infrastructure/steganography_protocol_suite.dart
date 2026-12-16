import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/crypto_native/crypto_native.dart';

import '../domain/steganography_models.dart';
import 'image_lsb_protocol.dart';
import 'media_lsb_protocol.dart';
import 'position_sequences.dart';
import 'steganography_binary_codec.dart';
import 'steganography_prf_suite.dart';
import 'steganography_wire_format.dart';

typedef SteganographyNativePositionSessionFactory =
    CryptoNativeStegoPositionSession Function({
      required CryptoNativeKeyHandle key,
      required int algorithmCode,
      required String domain,
      required Uint8List context,
      required int total,
      required int count,
    });

/// Image wire primitives supplied to the image LSB engine.
///
/// All locator suites use the same versioned keyed PRF framing. CVT's new
/// format intentionally has no legacy unkeyed SHA-256 branch.
final class SteganographyImageProtocolSuite
    implements SteganographyImageLsbProtocol {
  SteganographyImageProtocolSuite({
    required this.randomBytesSource,
    required this.randomBoolSource,
    this.prfSuite = const SteganographyPrfSuite(),
    SteganographyNativePositionSessionFactory? nativePositionSessionFactory,
  }) : nativePositionSessionFactory =
           nativePositionSessionFactory ??
           CryptoNativeProtectedKey.createStegoPositionSession;

  static const int magicLength = 16;

  final Uint8List Function(int length) randomBytesSource;
  final bool Function() randomBoolSource;
  final SteganographyPrfSuite prfSuite;
  final SteganographyNativePositionSessionFactory nativePositionSessionFactory;

  @override
  Uint8List randomBytes(int length) => randomBytesSource(length);

  @override
  bool randomBool() => randomBoolSource();

  @override
  PublicPolicyRoundMaterial publicPolicyRoundMaterial(
    Uint8List seed,
    ToolboxSteganographyLocatorAlgorithm algorithm,
  ) => prfSuite.publicPolicyRoundMaterial(seed, algorithm);

  @override
  Uint8List magic({
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required int width,
    required int height,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    return prfSuite.derive(
      algorithm: locatorAlgorithm,
      key: locatorSecret,
      domain: 'image-signal/v${SteganographyWireFormat.signalVersion}/magic',
      context: Uint8List.fromList(<int>[
        ...nonce,
        ...encodeUint32BigEndian(width),
        ...encodeUint32BigEndian(height),
      ]),
      length: magicLength,
    );
  }

  @override
  int lengthMask({
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required int width,
    required int height,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    final output = prfSuite.derive(
      algorithm: locatorAlgorithm,
      key: locatorSecret,
      domain: 'image-signal/v${SteganographyWireFormat.signalVersion}/length',
      context: Uint8List.fromList(<int>[
        ...nonce,
        ...encodeUint32BigEndian(width),
        ...encodeUint32BigEndian(height),
      ]),
      length: 4,
    );
    try {
      return readUint32BigEndian(output, 0);
    } finally {
      wipeSensitiveListBestEffort(output);
    }
  }

  @override
  SteganographyPositionSequence positionSequence({
    required CryptoNativeKeyHandle locatorSecret,
    required String purpose,
    required int width,
    required int height,
    Uint8List? nonce,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required int total,
    required int count,
  }) {
    final context = Uint8List.fromList(<int>[
      ...encodeUint32BigEndian(width),
      ...encodeUint32BigEndian(height),
      ...?nonce,
    ]);
    return NativePrpPositionSequence(
      createSession: () => nativePositionSessionFactory(
        key: locatorSecret,
        domain:
            'image-signal/v${SteganographyWireFormat.signalVersion}/position/$purpose',
        context: context,
        algorithmCode: locatorAlgorithm.formatCode,
        total: total,
        count: count,
      ),
      length: count,
    );
  }
}

/// Audio/video wire primitives supplied to the carrier-specific LSB engines.
final class SteganographyMediaProtocolSuite
    implements SteganographyMediaLsbProtocol {
  SteganographyMediaProtocolSuite({
    required this.randomBytesSource,
    this.prfSuite = const SteganographyPrfSuite(),
    SteganographyNativePositionSessionFactory? nativePositionSessionFactory,
  }) : nativePositionSessionFactory =
           nativePositionSessionFactory ??
           CryptoNativeProtectedKey.createStegoPositionSession;

  static const int magicLength = 16;

  final Uint8List Function(int length) randomBytesSource;
  final SteganographyPrfSuite prfSuite;
  final SteganographyNativePositionSessionFactory nativePositionSessionFactory;

  @override
  Uint8List randomBytes(int length) => randomBytesSource(length);

  @override
  PublicPolicyRoundMaterial publicPolicyRoundMaterial(
    Uint8List seed,
    ToolboxSteganographyLocatorAlgorithm algorithm,
  ) => prfSuite.publicPolicyRoundMaterial(seed, algorithm);

  @override
  Uint8List magic({
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required Uint8List carrierDigest,
    required String purpose,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    return prfSuite.derive(
      algorithm: locatorAlgorithm,
      key: locatorSecret,
      domain:
          'media-signal/v${SteganographyWireFormat.signalVersion}/${mediaKind.name}/magic/$purpose',
      context: Uint8List.fromList(<int>[
        ...nonce,
        ...carrierDigest,
        mediaKind.formatCode,
      ]),
      length: magicLength,
    );
  }

  @override
  int lengthMask({
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required Uint8List nonce,
    required Uint8List carrierDigest,
    required String purpose,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    final output = prfSuite.derive(
      algorithm: locatorAlgorithm,
      key: locatorSecret,
      domain:
          'media-signal/v${SteganographyWireFormat.signalVersion}/${mediaKind.name}/length/$purpose',
      context: Uint8List.fromList(<int>[
        ...nonce,
        ...carrierDigest,
        mediaKind.formatCode,
      ]),
      length: 4,
    );
    try {
      return readUint32BigEndian(output, 0);
    } finally {
      wipeSensitiveListBestEffort(output);
    }
  }

  @override
  SteganographyPositionSequence positionSequence({
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required String purpose,
    required Uint8List carrierDigest,
    Uint8List? nonce,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required int total,
    required int count,
  }) {
    final context = Uint8List.fromList(<int>[
      ...carrierDigest,
      mediaKind.formatCode,
      ...?nonce,
    ]);
    return NativePrpPositionSequence(
      createSession: () => nativePositionSessionFactory(
        key: locatorSecret,
        domain:
            'media-signal/v${SteganographyWireFormat.signalVersion}/${mediaKind.name}/position/$purpose',
        context: context,
        algorithmCode: locatorAlgorithm.formatCode,
        total: total,
        count: count,
      ),
      length: count,
    );
  }
}
