import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_wav_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_input_inspector.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _testFixedWidthRecognition();
  _testAdpcmRecognition();
  _testExtensibleRecognition();
  _testStructuralRejections();
  _testLayoutRejections();
  _testImaBlockHeaderRejections();
  _testMicrosoftAdpcmBlockHeaderRejections();
  _testResourceBudgets();
  _testCurrentProbeMatches();
  _testCurrentProbeRejections();
}

void _testFixedWidthRecognition() {
  group('strict WAV inspector fixed-width codecs', () {
    for (final bits in <int>[8, 16, 24, 32]) {
      test('recognizes $bits-bit PCM', () {
        final descriptor = _inspect(
          _makeFixedWidthWav(formatTag: _pcmTag, bitsPerSample: bits),
        );

        expect(descriptor.codecId, SteganographyWavCodecId.pcm);
        expect(descriptor.bitsPerSample, bits);
        expect(descriptor.decodedFrames, _fixedFrames);
        expect(descriptor.decodedPcm16Bytes, _fixedFrames * 2 * 2);
        expect(descriptor.requiresPcm16Normalization, isFalse);
        expect(descriptor.outputBitsPerSample, bits);
      });
    }

    for (final bits in <int>[32, 64]) {
      test('recognizes $bits-bit IEEE float', () {
        final descriptor = _inspect(
          _makeFixedWidthWav(formatTag: _floatTag, bitsPerSample: bits),
        );

        expect(descriptor.codecId, SteganographyWavCodecId.ieeeFloat);
        expect(descriptor.decodedFrames, _fixedFrames);
        expect(descriptor.requiresPcm16Normalization, isTrue);
        expect(descriptor.outputBitsPerSample, 16);
      });
    }

    for (final entry in <(int, SteganographyWavCodecId)>[
      (_aLawTag, SteganographyWavCodecId.aLaw),
      (_muLawTag, SteganographyWavCodecId.muLaw),
    ]) {
      test('recognizes ${entry.$2.value}', () {
        final descriptor = _inspect(
          _makeFixedWidthWav(
            formatTag: entry.$1,
            bitsPerSample: 8,
            factFrames: _fixedFrames,
          ),
        );

        expect(descriptor.codecId, entry.$2);
        expect(descriptor.factSampleFrames, _fixedFrames);
        expect(descriptor.decodedPcm16Bytes, _fixedFrames * 2 * 2);
      });
    }
  });
}

void _testAdpcmRecognition() {
  group('strict WAV inspector block codecs', () {
    test('recognizes IMA ADPCM blocks', () {
      final wav = _makeAdpcmWav(formatTag: _imaAdpcmTag);
      final descriptor = _inspect(wav.bytes);

      expect(descriptor.codecId, SteganographyWavCodecId.imaAdpcm);
      expect(descriptor.samplesPerBlock, wav.samplesPerBlock);
      expect(descriptor.factSampleFrames, wav.factFrames);
      expect(descriptor.decodedFrames, wav.factFrames);
      expect(descriptor.coefficientCount, isNull);
    });

    test('recognizes Microsoft ADPCM blocks and coefficient count', () {
      final wav = _makeAdpcmWav(formatTag: _microsoftAdpcmTag);
      final descriptor = _inspect(wav.bytes);

      expect(descriptor.codecId, SteganographyWavCodecId.microsoftAdpcm);
      expect(descriptor.samplesPerBlock, wav.samplesPerBlock);
      expect(descriptor.coefficientCount, _standardMsCoefficients.length);
      expect(
        descriptor.microsoftAdpcmCoefficients!.map(
          (pair) => (pair.first, pair.second),
        ),
        _standardMsCoefficients,
      );
      expect(descriptor.decodedFrames, wav.factFrames);
    });
  });
}

void _testExtensibleRecognition() {
  _testExtensibleFixedWidthRecognition();
  _testExtensibleAdpcmRecognition();
  _testExtensibleRejections();
}

void _testExtensibleFixedWidthRecognition() {
  group('strict WAV inspector extensible subformats', () {
    test('recognizes extensible PCM', () {
      final descriptor = _inspect(
        _makeExtensibleWav(subformatTag: _pcmTag, bitsPerSample: 24),
      );

      expect(descriptor.extensible, isTrue);
      expect(descriptor.containerFormatTag, _extensibleTag);
      expect(descriptor.effectiveFormatTag, _pcmTag);
      expect(descriptor.codecId, SteganographyWavCodecId.pcm);
      expect(descriptor.validBitsPerSample, 24);
      expect(descriptor.channelMask, 3);
    });

    test('recognizes extensible IEEE float with an unspecified mask', () {
      final descriptor = _inspect(
        _makeExtensibleWav(
          subformatTag: _floatTag,
          bitsPerSample: 32,
          channelMask: 0,
        ),
      );

      expect(descriptor.extensible, isTrue);
      expect(descriptor.codecId, SteganographyWavCodecId.ieeeFloat);
      expect(descriptor.channelMask, 0);
      expect(descriptor.requiresPcm16Normalization, isTrue);
    });

    for (final entry in <(int, SteganographyWavCodecId)>[
      (_aLawTag, SteganographyWavCodecId.aLaw),
      (_muLawTag, SteganographyWavCodecId.muLaw),
    ]) {
      test('recognizes extensible ${entry.$2.value}', () {
        final descriptor = _inspect(
          _makeExtensibleWav(
            subformatTag: entry.$1,
            bitsPerSample: 8,
            unionValue: 1,
            factFrames: _fixedFrames,
          ),
        );

        expect(descriptor.codecId, entry.$2);
        expect(descriptor.validBitsPerSample, isNull);
        expect(descriptor.factSampleFrames, _fixedFrames);
      });
    }
  });
}

void _testExtensibleAdpcmRecognition() {
  group('strict WAV inspector extensible block subformats', () {
    for (final tag in <int>[_imaAdpcmTag, _microsoftAdpcmTag]) {
      test('recognizes extensible ADPCM tag $tag', () {
        final wav = _makeAdpcmWav(formatTag: tag, extensible: true);
        final descriptor = _inspect(wav.bytes);

        expect(descriptor.extensible, isTrue);
        expect(descriptor.effectiveFormatTag, tag);
        expect(descriptor.samplesPerBlock, wav.samplesPerBlock);
        expect(descriptor.decodedFrames, wav.factFrames);
        if (tag == _microsoftAdpcmTag) {
          expect(descriptor.coefficientCount, _standardMsCoefficients.length);
          expect(
            descriptor.microsoftAdpcmCoefficients!.map(
              (pair) => (pair.first, pair.second),
            ),
            _standardMsCoefficients,
          );
        }
      });
    }
  });
}

void _testExtensibleRejections() {
  group('strict WAV inspector extensible rejection', () {
    test('rejects invalid valid-bits and fixed compressed union values', () {
      final cases = <Uint8List>[
        _makeExtensibleWav(
          subformatTag: _pcmTag,
          bitsPerSample: 24,
          unionValue: 20,
        ),
        _makeExtensibleWav(
          subformatTag: _aLawTag,
          bitsPerSample: 8,
          unionValue: 8,
          factFrames: _fixedFrames,
        ),
        _makeExtensibleWav(
          subformatTag: _muLawTag,
          bitsPerSample: 8,
          unionValue: 1,
        ),
      ];
      for (final wav in cases) {
        _expectInspectError(wav, ToolboxSteganographyErrorCode.invalidFormat);
      }
    });

    test('rejects ADPCM samples-per-block union mismatches', () {
      for (final tag in <int>[_imaAdpcmTag, _microsoftAdpcmTag]) {
        final valid = _makeAdpcmWav(formatTag: tag);
        _expectInspectError(
          _makeAdpcmWav(
            formatTag: tag,
            extensible: true,
            samplesPerBlockOverride: valid.samplesPerBlock - 1,
          ).bytes,
          ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
    });

    test('rejects ambiguous extensions, GUIDs, and channel masks', () {
      final badGuidTail = _replaceByte(
        _makeExtensibleWav(subformatTag: _pcmTag, bitsPerSample: 16),
        48,
        0xff,
      );
      final cases = <Uint8List>[
        _makeExtensibleWav(
          subformatTag: _pcmTag,
          bitsPerSample: 16,
          extraExtensionBytes: 1,
        ),
        _makeExtensibleWav(subformatTag: 0x10000, bitsPerSample: 16),
        _makeExtensibleWav(
          subformatTag: _pcmTag,
          bitsPerSample: 16,
          channelMask: 1,
        ),
        _makeExtensibleWav(
          subformatTag: _pcmTag,
          bitsPerSample: 16,
          channelMask: 0x80000003,
        ),
        badGuidTail,
      ];
      for (final wav in cases) {
        _expectInspectError(wav, ToolboxSteganographyErrorCode.invalidFormat);
      }
    });
  });
}

void _testStructuralRejections() {
  group('strict WAV inspector structural rejection', () {
    test('rejects inconsistent RIFF size', () {
      final wav = _makeFixedWidthWav(formatTag: _pcmTag, bitsPerSample: 16);
      _expectInspectError(
        _replaceUint32(wav, 4, wav.length - 7),
        ToolboxSteganographyErrorCode.invalidFormat,
      );
    });

    test('rejects truncated chunks and missing odd-byte padding', () {
      final truncated = _riff(<Uint8List>[
        _chunk('fmt ', _pcmFormatPayload()),
        _chunk('data', Uint8List(2), declaredSize: 64),
      ]);
      final missingPadding = _riff(<Uint8List>[
        _chunk('fmt ', _pcmFormatPayload()),
        _chunk('data', Uint8List(3), includePadding: false),
      ]);

      _expectInspectError(
        truncated,
        ToolboxSteganographyErrorCode.invalidFormat,
      );
      _expectInspectError(
        missingPadding,
        ToolboxSteganographyErrorCode.invalidFormat,
      );
    });

    test('rejects duplicate fmt, fact, and data chunks', () {
      final format = _pcmFormatPayload();
      final fact = _uint32(_fixedFrames);
      final data = Uint8List(_fixedFrames * 4);
      final cases = <Uint8List>[
        _riff(<Uint8List>[
          _chunk('fmt ', format),
          _chunk('fmt ', format),
          _chunk('data', data),
        ]),
        _riff(<Uint8List>[
          _chunk('fmt ', format),
          _chunk('fact', fact),
          _chunk('fact', fact),
          _chunk('data', data),
        ]),
        _riff(<Uint8List>[
          _chunk('fmt ', format),
          _chunk('data', data),
          _chunk('data', data),
        ]),
      ];

      for (final wav in cases) {
        _expectInspectError(wav, ToolboxSteganographyErrorCode.invalidFormat);
      }
    });

    test('rejects inconsistent fmt extension length and trailing bytes', () {
      final invalidExtension = _riff(<Uint8List>[
        _chunk(
          'fmt ',
          _formatPayload(
            formatTag: _floatTag,
            channels: 2,
            sampleRate: 44100,
            byteRate: 352800,
            blockAlign: 8,
            bitsPerSample: 32,
            extension: Uint8List(0),
            declaredExtensionSize: 1,
          ),
        ),
        _chunk('data', Uint8List(_fixedFrames * 8)),
      ]);
      final trailing = _riff(<Uint8List>[
        _chunk('fmt ', _pcmFormatPayload()),
        _chunk('data', Uint8List(_fixedFrames * 4)),
      ], trailingBytes: Uint8List.fromList(<int>[0xaa]));

      _expectInspectError(
        invalidExtension,
        ToolboxSteganographyErrorCode.invalidFormat,
      );
      _expectInspectError(
        trailing,
        ToolboxSteganographyErrorCode.invalidFormat,
      );
    });

    test('rejects unknown WAVE codec tags', () {
      _expectInspectError(
        _makeFixedWidthWav(formatTag: 0x1234, bitsPerSample: 16),
        ToolboxSteganographyErrorCode.invalidFormat,
      );
    });
  });
}

void _testLayoutRejections() {
  group('strict WAV inspector layout rejection', () {
    test('rejects channel and sample-rate values outside admission bounds', () {
      final cases = <Uint8List>[
        _makeFixedWidthWav(formatTag: _pcmTag, bitsPerSample: 16, channels: 33),
        _makeFixedWidthWav(
          formatTag: _pcmTag,
          bitsPerSample: 16,
          sampleRate: 768001,
        ),
      ];

      for (final wav in cases) {
        _expectInspectError(wav, ToolboxSteganographyErrorCode.invalidFormat);
      }
    });

    test('rejects fixed-width block alignment and byte rate mismatches', () {
      final cases = <Uint8List>[
        _makeFixedWidthWav(
          formatTag: _pcmTag,
          bitsPerSample: 16,
          blockAlignOverride: 5,
        ),
        _makeFixedWidthWav(
          formatTag: _pcmTag,
          bitsPerSample: 16,
          byteRateOverride: 1,
        ),
      ];

      for (final wav in cases) {
        _expectInspectError(wav, ToolboxSteganographyErrorCode.invalidFormat);
      }
    });

    test('rejects fact/data disagreement for companded audio', () {
      _expectInspectError(
        _makeFixedWidthWav(
          formatTag: _aLawTag,
          bitsPerSample: 8,
          factFrames: _fixedFrames - 1,
        ),
        ToolboxSteganographyErrorCode.invalidFormat,
      );
    });

    test('rejects invalid ADPCM samples-per-block and fact bounds', () {
      final valid = _makeAdpcmWav(formatTag: _imaAdpcmTag);
      final cases = <Uint8List>[
        _makeAdpcmWav(
          formatTag: _imaAdpcmTag,
          samplesPerBlockOverride: valid.samplesPerBlock - 1,
        ).bytes,
        _makeAdpcmWav(
          formatTag: _imaAdpcmTag,
          factFramesOverride: valid.samplesPerBlock,
        ).bytes,
        _makeAdpcmWav(
          formatTag: _imaAdpcmTag,
          factFramesOverride: valid.factFrames + 1,
        ).bytes,
      ];

      for (final wav in cases) {
        _expectInspectError(wav, ToolboxSteganographyErrorCode.invalidFormat);
      }
    });

    test('rejects unsafe Microsoft ADPCM coefficient tables', () {
      final cases = <Uint8List>[
        _makeAdpcmWav(
          formatTag: _microsoftAdpcmTag,
          microsoftExtension: _msExtension(declaredCount: 0, pairs: const []),
        ).bytes,
        _makeAdpcmWav(
          formatTag: _microsoftAdpcmTag,
          microsoftExtension: _msExtension(
            declaredCount: 33,
            pairs: List<(int, int)>.filled(33, (0, 0)),
          ),
        ).bytes,
        _makeAdpcmWav(
          formatTag: _microsoftAdpcmTag,
          microsoftExtension: _msExtension(
            declaredCount: 7,
            pairs: _standardMsCoefficients.take(6).toList(),
          ),
        ).bytes,
      ];

      for (final wav in cases) {
        _expectInspectError(wav, ToolboxSteganographyErrorCode.invalidFormat);
      }
    });
  });
}

void _testImaBlockHeaderRejections() {
  group('strict IMA ADPCM block-header rejection', () {
    test('rejects invalid step indexes and reserved bytes', () {
      final valid = _makeAdpcmWav(formatTag: _imaAdpcmTag).bytes;
      final descriptor = _inspect(valid);
      final badIndex = Uint8List.fromList(valid)
        ..[descriptor.dataOffset + 2] = 89;
      final badReserved = Uint8List.fromList(valid)
        ..[descriptor.dataOffset + 3] = 1;

      for (final wav in <Uint8List>[badIndex, badReserved]) {
        _expectInspectError(wav, ToolboxSteganographyErrorCode.invalidFormat);
      }
    });
  });
}

void _testMicrosoftAdpcmBlockHeaderRejections() {
  group('strict Microsoft ADPCM block-header rejection', () {
    test('rejects unknown predictors and zero initial delta', () {
      final valid = _makeAdpcmWav(formatTag: _microsoftAdpcmTag).bytes;
      final descriptor = _inspect(valid);
      final badPredictor = Uint8List.fromList(valid)
        ..[descriptor.dataOffset] = _standardMsCoefficients.length;
      final badDelta = Uint8List.fromList(valid)
        ..[descriptor.dataOffset + descriptor.channels] = 0
        ..[descriptor.dataOffset + descriptor.channels + 1] = 0;

      for (final wav in <Uint8List>[badPredictor, badDelta]) {
        _expectInspectError(wav, ToolboxSteganographyErrorCode.invalidFormat);
      }
    });
  });
}

void _testResourceBudgets() {
  group('strict WAV inspector resource budgets', () {
    test('rejects decoded PCM16 expansion before output allocation', () {
      final wav = _makeFixedWidthWav(formatTag: _floatTag, bitsPerSample: 64);

      _expectInspectError(
        wav,
        ToolboxSteganographyErrorCode.resourceLimit,
        maxDecodedBytes: (_fixedFrames * 2 * 2) - 1,
      );
    });

    test('rejects chunk fan-out beyond the structure budget', () {
      final wav = _riff(<Uint8List>[
        _chunk('JNK1', Uint8List(0)),
        _chunk('JNK2', Uint8List(0)),
        _chunk('fmt ', _pcmFormatPayload()),
        _chunk('data', Uint8List(_fixedFrames * 4)),
      ]);

      _expectInspectError(
        wav,
        ToolboxSteganographyErrorCode.resourceLimit,
        maxChunkScanCount: 2,
      );
    });

    test('rejects non-positive caller budgets', () {
      final wav = _makeFixedWidthWav(formatTag: _pcmTag, bitsPerSample: 16);
      expect(
        () => _inspector.inspect(wav, maxDecodedBytes: 0),
        throwsArgumentError,
      );
      expect(
        () => _inspector.inspect(wav, maxChunkScanCount: 0),
        throwsArgumentError,
      );
    });
  });
}

void _testCurrentProbeMatches() {
  group('current WAV carrier supported routing', () {
    test(
      'keeps admitted PCM operations supported with content metadata',
      () async {
        final wav = _makeFixedWidthWav(formatTag: _pcmTag, bitsPerSample: 24);
        final result = await _probe(wav, extensionHint: 'mp4');
        final match = (result as SteganographyCarrierRoutingMatch).match;

        expect(match.codecId, SteganographyCarrierCodecId.pcmWavLsbV1);
        expect(match.metadata.audioCodec!.value, 'wav-pcm');
        expect(match.metadata.durationMicros, greaterThan(0));
        expect(
          SteganographyCarrierOperation.values.every(
            match.capabilities.supports,
          ),
          isTrue,
        );
      },
    );

    test('routes IEEE float through lossy PCM16 normalization', () async {
      final wav = _makeFixedWidthWav(formatTag: _floatTag, bitsPerSample: 32);
      final result = await _probe(
        wav,
        extensionHint: 'wav',
        maxExpandedBytes: (_fixedFrames * 2 * 2) + 44,
      );
      final match = (result as SteganographyCarrierRoutingMatch).match;
      final profile = match.capabilities.outputProfile!;

      expect(match.codecId, SteganographyCarrierCodecId.pcmWavLsbV1);
      expect(match.metadata.audioCodec!.value, 'wav-ieee-float');
      expect(match.metadata.bitsPerSample, 32);
      expect(profile.id.value, 'wav-pcm-lsb-v1');
      expect(profile.format.value, 'wav');
      expect(profile.extension, 'wav');
      expect(profile.encodingLabel, 'WAV/PCM16 from wav-ieee-float');
      expect(profile.normalizesInput, isTrue);
      expect(profile.lossy, isTrue);
      expect(
        match.capabilities.supports(SteganographyCarrierOperation.capacity),
        isTrue,
      );
      expect(
        match.capabilities.supports(SteganographyCarrierOperation.embed),
        isTrue,
      );
      expect(
        match.capabilities.supports(SteganographyCarrierOperation.reveal),
        isFalse,
      );
      expect(
        match.capabilities.supports(SteganographyCarrierOperation.sanitize),
        isFalse,
      );
    });

    test('routes decodable non-PCM WAV through PCM16 normalization', () async {
      final inputs = <SteganographyWavCodecId, Uint8List>{
        SteganographyWavCodecId.aLaw: _makeFixedWidthWav(
          formatTag: _aLawTag,
          bitsPerSample: 8,
          factFrames: _fixedFrames,
        ),
        SteganographyWavCodecId.muLaw: _makeFixedWidthWav(
          formatTag: _muLawTag,
          bitsPerSample: 8,
          factFrames: _fixedFrames,
        ),
        SteganographyWavCodecId.imaAdpcm: _makeAdpcmWav(formatTag: _imaAdpcmTag)
            .bytes,
        SteganographyWavCodecId.microsoftAdpcm: _makeAdpcmWav(
          formatTag: _microsoftAdpcmTag,
        ).bytes,
      };

      for (final entry in inputs.entries) {
        final result = await _probe(entry.value, extensionHint: 'wav');
        final match = (result as SteganographyCarrierRoutingMatch).match;
        final profile = match.capabilities.outputProfile!;
        expect(match.metadata.audioCodec!.value, entry.key.value);
        expect(profile.encodingLabel, 'WAV/PCM16 from ${entry.key.value}');
        expect(profile.normalizesInput, isTrue);
        expect(profile.lossy, isTrue);
        expect(
          match.capabilities.supports(SteganographyCarrierOperation.embed),
          isTrue,
        );
        expect(
          match.capabilities.supports(SteganographyCarrierOperation.reveal),
          isFalse,
        );
      }
    });
  });
}

void _testCurrentProbeRejections() {
  group('current WAV carrier rejected routing', () {
    test('extension hints cannot manufacture support', () async {
      final result = await _probe(
        Uint8List.fromList(List<int>.filled(64, 0x41)),
        extensionHint: 'wav',
      );

      expect(result, isA<SteganographyCarrierRoutingNoMatch>());
    });

    test('malformed recognized WAV stops codec fallback', () async {
      final wav = _makeFixedWidthWav(formatTag: _pcmTag, bitsPerSample: 16);
      final result = await _probe(
        _replaceUint32(wav, 4, wav.length),
        extensionHint: 'wav',
      );
      final rejection = result as SteganographyCarrierRoutingRejection;

      expect(rejection.attemptedCodecIds, <SteganographyCarrierCodecId>[
        SteganographyCarrierCodecId.pcmWavLsbV1,
      ]);
      expect(
        rejection.reason,
        SteganographyCarrierUnavailableReason.unsupportedVariant,
      );
    });

    test('probe includes canonical PCM16 header in expansion budget', () async {
      final wav = _makeFixedWidthWav(formatTag: _floatTag, bitsPerSample: 64);
      final result = await _probe(
        wav,
        extensionHint: 'wav',
        maxExpandedBytes: (_fixedFrames * 2 * 2) + 43,
      );

      expect(result, isA<SteganographyCarrierRoutingRejection>());
      expect(
        (result as SteganographyCarrierRoutingRejection).reason,
        SteganographyCarrierUnavailableReason.resourceLimit,
      );
    });
  });
}

Future<SteganographyCarrierRoutingResult> _probe(
  Uint8List bytes, {
  String? extensionHint,
  int maxExpandedBytes = 1024 * 1024,
}) {
  return ToolboxSteganographyService.probeCarrierCapabilities(
    mediaKind: ToolboxSteganographyMediaKind.audio,
    carrierBytes: bytes,
    extensionHint: extensionHint,
    budget: SteganographyCarrierProbeBudget(
      maxBytesToInspect: bytes.length + 64,
      maxStructureEntries: 64,
      maxExpandedBytes: maxExpandedBytes,
    ),
  );
}

SteganographyWavInputDescriptor _inspect(Uint8List bytes) {
  return _inspector.inspect(bytes, maxDecodedBytes: 1024 * 1024);
}

void _expectInspectError(
  Uint8List bytes,
  ToolboxSteganographyErrorCode code, {
  int maxChunkScanCount = 64,
  int maxDecodedBytes = 1024 * 1024,
}) {
  expect(
    () => _inspector.inspect(
      bytes,
      maxChunkScanCount: maxChunkScanCount,
      maxDecodedBytes: maxDecodedBytes,
    ),
    throwsA(
      isA<ToolboxSteganographyException>().having(
        (error) => error.code,
        'code',
        code,
      ),
    ),
  );
}

Uint8List _makeFixedWidthWav({
  required int formatTag,
  required int bitsPerSample,
  int channels = 2,
  int sampleRate = 44100,
  int? factFrames,
  int? blockAlignOverride,
  int? byteRateOverride,
}) {
  final blockAlign = blockAlignOverride ?? channels * (bitsPerSample ~/ 8);
  final byteRate = byteRateOverride ?? sampleRate * blockAlign;
  final extension = formatTag == _pcmTag ? null : Uint8List(0);
  final format = _formatPayload(
    formatTag: formatTag,
    channels: channels,
    sampleRate: sampleRate,
    byteRate: byteRate,
    blockAlign: blockAlign,
    bitsPerSample: bitsPerSample,
    extension: extension,
  );
  final chunks = <Uint8List>[_chunk('fmt ', format)];
  if (factFrames != null) {
    chunks.add(_chunk('fact', _uint32(factFrames)));
  }
  chunks.add(_chunk('data', Uint8List(_fixedFrames * blockAlign)));
  return _riff(chunks);
}

Uint8List _makeExtensibleWav({
  required int subformatTag,
  required int bitsPerSample,
  int? unionValue,
  int channelMask = 3,
  int? factFrames,
  int extraExtensionBytes = 0,
}) {
  const channels = 2;
  const sampleRate = 48000;
  final blockAlign = channels * (bitsPerSample ~/ 8);
  final extension = _extensibleExtension(
    subformatTag: subformatTag,
    unionValue: unionValue ?? bitsPerSample,
    channelMask: channelMask,
    extraBytes: extraExtensionBytes,
  );
  final format = _formatPayload(
    formatTag: _extensibleTag,
    channels: channels,
    sampleRate: sampleRate,
    byteRate: sampleRate * blockAlign,
    blockAlign: blockAlign,
    bitsPerSample: bitsPerSample,
    extension: extension,
  );
  final chunks = <Uint8List>[_chunk('fmt ', format)];
  if (factFrames != null) {
    chunks.add(_chunk('fact', _uint32(factFrames)));
  }
  chunks.add(_chunk('data', Uint8List(_fixedFrames * blockAlign)));
  return _riff(chunks);
}

_AdpcmFixture _makeAdpcmWav({
  required int formatTag,
  int? samplesPerBlockOverride,
  int? factFramesOverride,
  Uint8List? microsoftExtension,
  bool extensible = false,
}) {
  const channels = 2;
  const sampleRate = 22050;
  const blockAlign = 256;
  const blocks = 2;
  final headerBytes = formatTag == _imaAdpcmTag ? 4 * channels : 7 * channels;
  final baseFrames = formatTag == _imaAdpcmTag ? 1 : 2;
  final samplesPerBlock =
      baseFrames + (((blockAlign - headerBytes) * 2) ~/ channels);
  final declaredSamples = samplesPerBlockOverride ?? samplesPerBlock;
  final codecExtension = formatTag == _imaAdpcmTag
      ? _uint16(declaredSamples)
      : microsoftExtension ??
            _msExtension(
              declaredCount: _standardMsCoefficients.length,
              pairs: _standardMsCoefficients,
              samplesPerBlock: declaredSamples,
            );
  final byteRate = (sampleRate * blockAlign) ~/ declaredSamples;
  final factFrames = factFramesOverride ?? blocks * samplesPerBlock;
  final format = extensible
      ? _formatPayload(
          formatTag: _extensibleTag,
          channels: channels,
          sampleRate: sampleRate,
          byteRate: byteRate,
          blockAlign: blockAlign,
          bitsPerSample: 4,
          extension: _extensibleExtension(
            subformatTag: formatTag,
            unionValue: declaredSamples,
            channelMask: 3,
          ),
        )
      : _formatPayload(
          formatTag: formatTag,
          channels: channels,
          sampleRate: sampleRate,
          byteRate: byteRate,
          blockAlign: blockAlign,
          bitsPerSample: 4,
          extension: codecExtension,
        );
  final sampleData = formatTag == _microsoftAdpcmTag
      ? _emptyMicrosoftAdpcmData(
          channels: channels,
          blockAlign: blockAlign,
          blocks: blocks,
        )
      : Uint8List(blockAlign * blocks);
  final bytes = _riff(<Uint8List>[
    _chunk('fmt ', format),
    _chunk('fact', _uint32(factFrames)),
    _chunk('data', sampleData),
  ]);
  return _AdpcmFixture(
    bytes: bytes,
    samplesPerBlock: samplesPerBlock,
    factFrames: factFrames,
  );
}

Uint8List _emptyMicrosoftAdpcmData({
  required int channels,
  required int blockAlign,
  required int blocks,
}) {
  final bytes = Uint8List(blockAlign * blocks);
  final data = ByteData.sublistView(bytes);
  for (var block = 0; block < blocks; block += 1) {
    final blockOffset = block * blockAlign;
    for (var channel = 0; channel < channels; channel += 1) {
      data.setUint16(blockOffset + channels + (channel * 2), 16, Endian.little);
    }
  }
  return bytes;
}

Uint8List _msExtension({
  required int declaredCount,
  required List<(int, int)> pairs,
  int samplesPerBlock = 244,
}) {
  final data = ByteData(4 + (pairs.length * 4));
  data.setUint16(0, samplesPerBlock, Endian.little);
  data.setUint16(2, declaredCount, Endian.little);
  for (var index = 0; index < pairs.length; index += 1) {
    data.setInt16(4 + (index * 4), pairs[index].$1, Endian.little);
    data.setInt16(6 + (index * 4), pairs[index].$2, Endian.little);
  }
  return data.buffer.asUint8List();
}

Uint8List _extensibleExtension({
  required int subformatTag,
  required int unionValue,
  required int channelMask,
  int extraBytes = 0,
}) {
  if (extraBytes < 0) {
    throw ArgumentError.value(extraBytes, 'extraBytes');
  }
  final data = ByteData(22 + extraBytes)
    ..setUint16(0, unionValue, Endian.little)
    ..setUint32(2, channelMask, Endian.little)
    ..setUint32(6, subformatTag, Endian.little);
  data.buffer.asUint8List().setRange(10, 22, _waveSubformatTail);
  return data.buffer.asUint8List();
}

Uint8List _pcmFormatPayload() {
  return _formatPayload(
    formatTag: _pcmTag,
    channels: 2,
    sampleRate: 44100,
    byteRate: 176400,
    blockAlign: 4,
    bitsPerSample: 16,
  );
}

Uint8List _formatPayload({
  required int formatTag,
  required int channels,
  required int sampleRate,
  required int byteRate,
  required int blockAlign,
  required int bitsPerSample,
  Uint8List? extension,
  int? declaredExtensionSize,
}) {
  final hasExtension = extension != null || declaredExtensionSize != null;
  final extensionBytes = extension ?? Uint8List(0);
  final data = ByteData(16 + (hasExtension ? 2 + extensionBytes.length : 0));
  data.setUint16(0, formatTag, Endian.little);
  data.setUint16(2, channels, Endian.little);
  data.setUint32(4, sampleRate, Endian.little);
  data.setUint32(8, byteRate, Endian.little);
  data.setUint16(12, blockAlign, Endian.little);
  data.setUint16(14, bitsPerSample, Endian.little);
  if (hasExtension) {
    data.setUint16(
      16,
      declaredExtensionSize ?? extensionBytes.length,
      Endian.little,
    );
    data.buffer.asUint8List().setRange(
      18,
      18 + extensionBytes.length,
      extensionBytes,
    );
  }
  return data.buffer.asUint8List();
}

Uint8List _riff(List<Uint8List> chunks, {Uint8List? trailingBytes}) {
  final body = BytesBuilder(copy: false)..add(ascii.encode('WAVE'));
  for (final chunk in chunks) {
    body.add(chunk);
  }
  if (trailingBytes != null) {
    body.add(trailingBytes);
  }
  final bodyBytes = body.takeBytes();
  return (BytesBuilder(copy: false)
        ..add(ascii.encode('RIFF'))
        ..add(_uint32(bodyBytes.length))
        ..add(bodyBytes))
      .takeBytes();
}

Uint8List _chunk(
  String id,
  Uint8List data, {
  int? declaredSize,
  bool includePadding = true,
}) {
  final size = declaredSize ?? data.length;
  final builder = BytesBuilder(copy: false)
    ..add(ascii.encode(id))
    ..add(_uint32(size))
    ..add(data);
  if (data.length.isOdd && includePadding) {
    builder.addByte(0);
  }
  return builder.takeBytes();
}

Uint8List _replaceUint32(Uint8List source, int offset, int value) {
  final copy = Uint8List.fromList(source);
  ByteData.sublistView(copy).setUint32(offset, value, Endian.little);
  return copy;
}

Uint8List _replaceByte(Uint8List source, int offset, int value) {
  final copy = Uint8List.fromList(source);
  copy[offset] = value;
  return copy;
}

Uint8List _uint16(int value) {
  final data = ByteData(2)..setUint16(0, value, Endian.little);
  return data.buffer.asUint8List();
}

Uint8List _uint32(int value) {
  final data = ByteData(4)..setUint32(0, value, Endian.little);
  return data.buffer.asUint8List();
}

final class _AdpcmFixture {
  const _AdpcmFixture({
    required this.bytes,
    required this.samplesPerBlock,
    required this.factFrames,
  });

  final Uint8List bytes;
  final int samplesPerBlock;
  final int factFrames;
}

const SteganographyWavInputInspector _inspector =
    SteganographyWavInputInspector();
const int _fixedFrames = 64;
const int _pcmTag = 0x0001;
const int _microsoftAdpcmTag = 0x0002;
const int _floatTag = 0x0003;
const int _aLawTag = 0x0006;
const int _muLawTag = 0x0007;
const int _imaAdpcmTag = 0x0011;
const int _extensibleTag = 0xfffe;
const List<int> _waveSubformatTail = <int>[
  0x00,
  0x00,
  0x10,
  0x00,
  0x80,
  0x00,
  0x00,
  0xaa,
  0x00,
  0x38,
  0x9b,
  0x71,
];
const List<(int, int)> _standardMsCoefficients = <(int, int)>[
  (256, 0),
  (512, -256),
  (0, 0),
  (192, 64),
  (240, 0),
  (460, -208),
  (392, -232),
];
