import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_block_codec.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_locator_header_codec.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_payload_envelope_codec.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_wire_format.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _testBlockCodec();
  _testPayloadEnvelopeCodec();
  _testLocatorHeaderCodec();
}

void _testBlockCodec() {
  group('SteganographyBlockCodec', () {
    const codec = SteganographyBlockCodec();
    _registerBlockRoundTripTests(codec);
    _registerBlockRejectionTests(codec);
  });
}

void _registerBlockRoundTripTests(SteganographyBlockCodec codec) {
  test('round-trips the versioned checksum-framed binary block', () {
    final bodyBytes = Uint8List.fromList(<int>[1, 2, 3, 4, 5]);
    final block = codec.encode(bodyBytes);

    expect(block.sublist(0, 4), <int>[0x43, 0x56, 0x53, 0x42]);
    expect(block[4], SteganographyWireFormat.blockVersion);
    expect(block[5], SteganographyWireFormat.blockFlags);
    expect(block.sublist(6, 10), <int>[0, 0, 0, bodyBytes.length]);
    final prefix = block.sublist(
      0,
      block.length - SteganographyBlockCodec.formatChecksumLength,
    );
    expect(
      block.sublist(
        block.length - SteganographyBlockCodec.formatChecksumLength,
      ),
      _publicBlockFormatChecksum(prefix),
    );
    expect(codec.bodyBytesView(block), bodyBytes);
  });

  test('does not treat the public format checksum as authentication', () {
    final block = codec.encode(Uint8List.fromList(<int>[1, 2, 3]));
    block[SteganographyBlockCodec.headerLength + 1] ^= 0xff;
    final checksumOffset =
        block.length - SteganographyBlockCodec.formatChecksumLength;
    block.setRange(
      checksumOffset,
      block.length,
      _publicBlockFormatChecksum(block.sublist(0, checksumOffset)),
    );

    expect(codec.bodyBytesView(block), <int>[1, 0xfd, 3]);
  });
}

void _registerBlockRejectionTests(SteganographyBlockCodec codec) {
  test('rejects a modified public format checksum', () {
    final block = codec.encode(Uint8List.fromList(<int>[1, 2, 3]));
    block[block.length - 1] ^= 1;

    expect(
      () => codec.bodyBytesView(block),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.message,
          'message',
          'Hidden payload format checksum failed.',
        ),
      ),
    );
  });

  test('rejects the unpublished legacy magic and unknown header values', () {
    final oldBlock = Uint8List.fromList(<int>[
      0x56,
      0x53,
      0x53,
      0x47,
      0x34,
      ...List<int>.filled(24, 0),
    ]);
    expect(
      () => codec.bodyBytesView(oldBlock),
      throwsA(isA<ToolboxSteganographyException>()),
    );

    final version = codec.encode(Uint8List.fromList(<int>[1]));
    version[4] += 1;
    expect(
      () => codec.bodyBytesView(version),
      throwsA(isA<ToolboxSteganographyException>()),
    );

    final flags = codec.encode(Uint8List.fromList(<int>[1]));
    flags[5] = 1;
    expect(
      () => codec.bodyBytesView(flags),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });

  test('rejects empty, over-limit, truncated, and trailing blocks', () {
    expect(
      () => codec.encode(Uint8List(0)),
      throwsA(isA<ToolboxSteganographyException>()),
    );

    final empty = codec.encode(Uint8List.fromList(<int>[1]));
    _writeUint32(empty, 6, 0);
    expect(
      () => codec.bodyBytesView(empty),
      throwsA(isA<ToolboxSteganographyException>()),
    );

    final overLimit = codec.encode(Uint8List.fromList(<int>[1]));
    _writeUint32(overLimit, 6, SteganographyBlockCodec.maximumBodyBytes + 1);
    expect(
      () => codec.bodyBytesView(overLimit),
      throwsA(isA<ToolboxSteganographyException>()),
    );

    final truncated = Uint8List.fromList(<int>[
      ...ascii.encode(SteganographyWireFormat.blockMagic),
      SteganographyWireFormat.blockVersion,
      SteganographyWireFormat.blockFlags,
    ]);
    expect(
      () => codec.bodyBytesView(truncated),
      throwsA(isA<ToolboxSteganographyException>()),
    );

    final valid = codec.encode(Uint8List.fromList(<int>[1]));
    final trailing = Uint8List.fromList(<int>[...valid, 0]);
    expect(
      () => codec.bodyBytesView(trailing),
      throwsA(isA<ToolboxSteganographyException>()),
    );
  });
}

Uint8List _publicBlockFormatChecksum(List<int> prefix) {
  return Uint8List.fromList(
    sha256
        .convert(<int>[
          ...ascii.encode(SteganographyWireFormat.blockChecksumDomain),
          0,
          ...prefix,
        ])
        .bytes
        .sublist(0, SteganographyBlockCodec.formatChecksumLength),
  );
}

void _writeUint32(Uint8List bytes, int offset, int value) {
  bytes[offset] = (value >> 24) & 0xff;
  bytes[offset + 1] = (value >> 16) & 0xff;
  bytes[offset + 2] = (value >> 8) & 0xff;
  bytes[offset + 3] = value & 0xff;
}

void _testPayloadEnvelopeCodec() {
  group('SteganographyPayloadEnvelopeCodec', () {
    const codec = SteganographyPayloadEnvelopeCodec(
      maxCryptoEnvelopeBytes: 1024,
      maxAdditionalAuthenticatedDataBytes: 8192,
    );

    test('keeps the outer block opaque', () {
      final cryptoEnvelope = Uint8List.fromList(<int>[1, 2, 3, 4]);
      final bodyBytes = codec.encode(cryptoEnvelopeBytes: cryptoEnvelope);
      expect(bodyBytes, cryptoEnvelope);
      expect(codec.decode(bodyBytes).cryptoEnvelopeBytes, cryptoEnvelope);
      expect(codec.decode(bodyBytes).payloadKind, isNull);
      expect(codec.decode(bodyBytes).fileName, isNull);
      expect(codec.decode(bodyBytes).mediaType, isNull);
      expect(codec.buildOpaqueAad(), isNotEmpty);
      expect(
        codec.estimateSealedBlockLength(cryptoEnvelopeBytes: 4),
        const SteganographyBlockCodec().encode(cryptoEnvelope).length,
      );
    });

    test('rejects empty and oversized crypto envelopes', () {
      expect(
        () => codec.encode(cryptoEnvelopeBytes: Uint8List(0)),
        throwsA(isA<ToolboxSteganographyException>()),
      );
      expect(
        () => codec.decode(Uint8List(1025)),
        throwsA(isA<ToolboxSteganographyException>()),
      );
    });
  });
}

void _testLocatorHeaderCodec() {
  group('SteganographyLocatorHeaderCodec', () {
    const codec = SteganographyLocatorHeaderCodec();
    final salt = Uint8List.fromList(List<int>.generate(16, (index) => index));
    _registerLocatorDeniableRoundTrip(codec, salt);
    _registerLocatorAllSettingsRoundTrip(codec, salt);
    _registerLocatorGuardedBinding(codec, salt);
    _registerLocatorRejections(codec, salt);
  });
}

void _registerLocatorDeniableRoundTrip(
  SteganographyLocatorHeaderCodec codec,
  Uint8List salt,
) {
  test('encodes a deterministic deniable header and restores settings', () {
    final ancillary = Uint8List.fromList(<int>[1, 2, 3, 4, 5, 6]);
    final header = codec.encodeImage(
      locatorSalt: salt,
      algorithm: ToolboxSteganographyLocatorAlgorithm.sha512Sm3,
      strength: ToolboxSteganographyLocatorStrength.extreme,
      protectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      hintSearchStart: 10,
      deniableAncillary: ancillary,
    );

    expect(header, <int>[...salt, 17, ...ancillary]);
    final inspection = codec.inspectImage(header)!;
    expect(inspection.salt, salt);
    expect(inspection.mediaKind, ToolboxSteganographyMediaKind.image);
    expect(
      inspection.algorithm,
      ToolboxSteganographyLocatorAlgorithm.sha512Sm3,
    );
    expect(inspection.strength, ToolboxSteganographyLocatorStrength.extreme);
    expect(
      inspection.confidence,
      ToolboxSteganographyHeaderConfidence.ambiguous,
    );
  });
}

void _registerLocatorAllSettingsRoundTrip(
  SteganographyLocatorHeaderCodec codec,
  Uint8List salt,
) {
  test('round-trips every bounded setting in both carrier layouts', () {
    for (final algorithm in ToolboxSteganographyLocatorAlgorithm.values) {
      for (final strength in ToolboxSteganographyLocatorStrength.values) {
        for (final mode in ToolboxSteganographyCarrierProtectionMode.values) {
          _expectImageLocatorRoundTrip(codec, salt, algorithm, strength, mode);
          for (final mediaKind in const <ToolboxSteganographyMediaKind>[
            ToolboxSteganographyMediaKind.audio,
            ToolboxSteganographyMediaKind.video,
          ]) {
            _expectMediaLocatorRoundTrip(
              codec,
              salt,
              algorithm,
              strength,
              mode,
              mediaKind,
            );
          }
        }
      }
    }
  });
}

void _expectImageLocatorRoundTrip(
  SteganographyLocatorHeaderCodec codec,
  Uint8List salt,
  ToolboxSteganographyLocatorAlgorithm algorithm,
  ToolboxSteganographyLocatorStrength strength,
  ToolboxSteganographyCarrierProtectionMode mode,
) {
  final ancillary = Uint8List.fromList(<int>[6, 5, 4, 3, 2, 1]);
  final header = codec.encodeImage(
    locatorSalt: salt,
    algorithm: algorithm,
    strength: strength,
    protectionMode: mode,
    hintSearchStart: 251,
    deniableAncillary:
        mode == ToolboxSteganographyCarrierProtectionMode.deniable
        ? ancillary
        : null,
  );
  _expectLocatorSettings(
    codec.inspectImage(header)!,
    algorithm,
    strength,
    mode,
    ToolboxSteganographyMediaKind.image,
  );
}

void _expectMediaLocatorRoundTrip(
  SteganographyLocatorHeaderCodec codec,
  Uint8List salt,
  ToolboxSteganographyLocatorAlgorithm algorithm,
  ToolboxSteganographyLocatorStrength strength,
  ToolboxSteganographyCarrierProtectionMode mode,
  ToolboxSteganographyMediaKind mediaKind,
) {
  final ancillary = Uint8List.fromList(<int>[6, 5, 4, 3, 2, 1]);
  final header = codec.encodeMedia(
    locatorSalt: salt,
    algorithm: algorithm,
    strength: strength,
    protectionMode: mode,
    mediaKind: mediaKind,
    hintSearchStart: 251,
    deniableAncillary:
        mode == ToolboxSteganographyCarrierProtectionMode.deniable
        ? ancillary
        : null,
  );
  _expectLocatorSettings(
    codec.inspectMedia(header, mediaKind: mediaKind)!,
    algorithm,
    strength,
    mode,
    mediaKind,
  );
}

void _registerLocatorGuardedBinding(
  SteganographyLocatorHeaderCodec codec,
  Uint8List salt,
) {
  test('guarded marker binds locator version and media kind', () {
    final header = _guardedAudioLocator(codec, salt);
    expect(header.sublist(0, 6), <int>[
      ...ascii.encode(SteganographyWireFormat.locatorGuardedMagic),
      SteganographyWireFormat.locatorVersion,
      ToolboxSteganographyMediaKind.audio.formatCode,
    ]);
    expect(
      codec.inspectMedia(
        header,
        mediaKind: ToolboxSteganographyMediaKind.audio,
      ),
      isNotNull,
    );
    expect(
      codec.inspectMedia(
        header,
        mediaKind: ToolboxSteganographyMediaKind.video,
      ),
      isNull,
    );
  });
}

void _registerLocatorRejections(
  SteganographyLocatorHeaderCodec codec,
  Uint8List salt,
) {
  test('rejects invalid salt, legacy markers, and guarded header changes', () {
    _expectInvalidLocatorSalt(codec);
    _expectLegacyLocatorMarkersRejected(codec);

    final guarded = _guardedAudioLocator(codec, salt);
    final version = Uint8List.fromList(guarded)..[4] += 1;
    expect(
      codec.inspectMedia(
        version,
        mediaKind: ToolboxSteganographyMediaKind.audio,
      ),
      isNull,
    );
    final kind = Uint8List.fromList(guarded)..[5] = 3;
    expect(
      codec.inspectMedia(kind, mediaKind: ToolboxSteganographyMediaKind.audio),
      isNull,
    );
    expect(codec.inspectImage(Uint8List(22)), isNull);
  });
}

Uint8List _guardedAudioLocator(
  SteganographyLocatorHeaderCodec codec,
  Uint8List salt,
) {
  return codec.encodeMedia(
    locatorSalt: salt,
    algorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    strength: ToolboxSteganographyLocatorStrength.standard,
    protectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
    mediaKind: ToolboxSteganographyMediaKind.audio,
    hintSearchStart: 0,
  );
}

void _expectInvalidLocatorSalt(SteganographyLocatorHeaderCodec codec) {
  final zeroSalt = Uint8List(16);
  expect(codec.isValidDeniableImageSalt(zeroSalt), isFalse);
  expect(
    () => codec.encodeImage(
      locatorSalt: zeroSalt,
      algorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      strength: ToolboxSteganographyLocatorStrength.standard,
      protectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
      hintSearchStart: 0,
    ),
    throwsA(isA<ToolboxSteganographyException>()),
  );
  final currentPrefix = Uint8List.fromList(<int>[
    ...ascii.encode(SteganographyWireFormat.locatorGuardedMagic),
    ...List<int>.filled(12, 1),
  ]);
  expect(codec.isValidDeniableMediaSalt(currentPrefix), isFalse);
}

void _expectLegacyLocatorMarkersRejected(
  SteganographyLocatorHeaderCodec codec,
) {
  for (final marker in const <String>['VSSGO2', 'CVSMG1']) {
    final header = Uint8List.fromList(<int>[
      ...ascii.encode(marker),
      ...List<int>.filled(17, 1),
    ]);
    expect(codec.inspectImage(header), isNull);
    expect(
      codec.inspectMedia(
        header,
        mediaKind: ToolboxSteganographyMediaKind.audio,
      ),
      isNull,
    );
    expect(
      codec.isValidDeniableImageSalt(Uint8List.sublistView(header, 0, 16)),
      isFalse,
    );
  }
}

void _expectLocatorSettings(
  SteganographyLocatorHeaderInspection inspection,
  ToolboxSteganographyLocatorAlgorithm algorithm,
  ToolboxSteganographyLocatorStrength strength,
  ToolboxSteganographyCarrierProtectionMode mode,
  ToolboxSteganographyMediaKind mediaKind,
) {
  expect(inspection.mediaKind, mediaKind);
  expect(inspection.algorithm, algorithm);
  expect(inspection.strength, strength);
  expect(
    inspection.confidence,
    mode == ToolboxSteganographyCarrierProtectionMode.guarded
        ? ToolboxSteganographyHeaderConfidence.guarded
        : ToolboxSteganographyHeaderConfidence.ambiguous,
  );
}
