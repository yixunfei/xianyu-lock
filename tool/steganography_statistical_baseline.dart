import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/image_lsb_engine.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/position_sequences.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_locator_header_codec.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_prf_suite.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_protocol_suite.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_carrier.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_lsb_engine.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_write_input.dart';
import 'package:image/image.dart' as img;

import '../test/support/steganography_wav_container_test_support.dart';
import 'support/steganography_analysis_metrics.dart';

const _imageWidth = 512;
const _imageHeight = 512;
const _wavFrames = 480000;
const _imageDensities = <double>[0, 0.01, 0.05, 0.15, 0.50];
const _wavDensities = <double>[0, 0.01, 0.05, 0.15];

Future<void> main(List<String> arguments) async {
  final outputDirectory = Directory(
    _argument(arguments, '--output-directory') ??
        '.r/benchmarks/steganography_statistical',
  );
  await outputDirectory.create(recursive: true);
  final report = <String, Object?>{
    'schema': 'cipher-vault/steganography-statistical-baseline/v1',
    'generatedUtc': DateTime.now().toUtc().toIso8601String(),
    'host': <String, Object>{
      'operatingSystem': Platform.operatingSystem,
      'operatingSystemVersion': Platform.operatingSystemVersion,
      'dartVersion': Platform.version,
    },
    'rasterRgb': _rasterCases(),
    'wavPcm16': _wavCases(),
    'jpegCoefficientEvidence': <String, Object>{
      'artifact': '../steganography_jpeg_windows_20260728.md',
      'caseCount': 32,
      'signChanges': 0,
      'zeroOrOneTransitions': 0,
      'scope': 'luma AC coefficient histograms and parity L1 deltas',
    },
    'limitations': <String>[
      'Pair chi-square and RS counts are comparative indicators, not a proof of payload presence or absence.',
      'Raster and WAV fixtures are deterministic synthetic signals and do not replace a representative corpus.',
      'The JPEG evidence covers the coefficient codec; it does not claim resistance to modern steganalysis.',
    ],
  };
  final jsonText = const JsonEncoder.withIndent('  ').convert(report);
  await File(
    '${outputDirectory.path}/report.json',
  ).writeAsString('$jsonText\n', flush: true);
  await File(
    '${outputDirectory.path}/report.md',
  ).writeAsString(_markdown(report), flush: true);
  stdout.writeln(jsonText);
}

List<Map<String, Object?>> _rasterCases() {
  final cover = _rasterCover();
  final coverSamples = _rgbSamples(cover);
  return _imageDensities
      .map((density) {
        final stego = img.Image.from(cover);
        final totalPositions = cover.width * cover.height * 3;
        final payload = _payloadForDensity(totalPositions, density, 0x51);
        if (payload.isNotEmpty) {
          _imageEngine.writeBytesAtPositions(
            stego,
            payload,
            _positions(totalPositions, payload.length * 8, 0x61),
            protocol: _imageProtocol,
            match: false,
          );
        }
        return _caseReport(
          density: payload.length * 8 / totalPositions,
          coverSamples: coverSamples,
          stegoSamples: _rgbSamples(stego),
        );
      })
      .toList(growable: false);
}

List<Map<String, Object?>> _wavCases() {
  final source = _pcm16Source();
  final cover = _wavInputAdapter.prepare(source);
  late final List<int> coverSamples;
  late final int usableSamples;
  try {
    coverSamples = _pcmSamples(cover.bytes, cover.carrier);
    usableSamples = _wavEngine
        .createProfile(cover.bytes, cover.carrier)
        .usableSamples;
  } finally {
    cover.dispose();
  }
  return _wavDensities
      .map((density) {
        final prepared = _wavInputAdapter.prepare(source);
        try {
          final profile = _wavEngine.createProfile(
            prepared.bytes,
            prepared.carrier,
          );
          final payload = _payloadForDensity(usableSamples, density, 0x71);
          if (payload.isNotEmpty) {
            final samples = _wavEngine.selectSamples(
              wav: prepared.carrier,
              profile: profile,
              count: payload.length * 8,
              permutation: _positions(
                prepared.carrier.sampleCount,
                prepared.carrier.sampleCount,
                0x81,
              ),
            );
            _wavEngine.writeBytesAtSamples(
              prepared.bytes,
              prepared.carrier,
              payload,
              samples,
            );
          }
          return _caseReport(
            density: payload.length * 8 / usableSamples,
            coverSamples: coverSamples,
            stegoSamples: _pcmSamples(prepared.bytes, prepared.carrier),
          );
        } finally {
          prepared.dispose();
        }
      })
      .toList(growable: false);
}

Map<String, Object?> _caseReport({
  required double density,
  required List<int> coverSamples,
  required List<int> stegoSamples,
}) {
  var changed = 0;
  for (var index = 0; index < coverSamples.length; index += 1) {
    changed += coverSamples[index] == stegoSamples[index] ? 0 : 1;
  }
  return <String, Object?>{
    'selectedDensity': density,
    'changedSamples': changed,
    'changedSampleRatio': changed / coverSamples.length,
    'cover': analyzeSteganographySamples(coverSamples).toJson(),
    'stego': analyzeSteganographySamples(stegoSamples).toJson(),
  };
}

img.Image _rasterCover() {
  final image = img.Image(width: _imageWidth, height: _imageHeight);
  var state = 0x13579bdf;
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      state = (1664525 * state + 1013904223) & 0xffffffff;
      final noise = ((state >> 27) & 31) - 15;
      final texture = (x * 3 + y * 5 + (x ~/ 16) * (y ~/ 16) * 11) & 255;
      final base = 32 + (texture * 191 ~/ 255);
      image.setPixelRgba(
        x,
        y,
        _boundedChannel(base + noise + 7),
        _boundedChannel(base - noise),
        _boundedChannel(base + noise ~/ 2 - 9),
        255,
      );
    }
  }
  return image;
}

Uint8List _pcm16Source() {
  const channels = 2;
  const sampleRate = 48000;
  const blockAlign = channels * 2;
  final samples = Uint8List(_wavFrames * blockAlign);
  final data = ByteData.sublistView(samples);
  var noiseState = 0x2468ace1;
  for (var frame = 0; frame < _wavFrames; frame += 1) {
    noiseState = (1664525 * noiseState + 1013904223) & 0xffffffff;
    final noise = ((noiseState >> 22) & 1023) - 512;
    for (var channel = 0; channel < channels; channel += 1) {
      final shifted = frame + channel * 53;
      final phase = shifted % 480;
      final triangle = phase < 240 ? phase : 480 - phase;
      final saw = shifted % 137;
      final value = ((triangle - 120) * 120 + (saw - 68) * 72 + noise)
          .clamp(-30000, 30000)
          .toInt();
      data.setInt16((frame * channels + channel) * 2, value, Endian.little);
    }
  }
  return steganographyTestBuildRiffWav(
    formatPayload: steganographyTestWavFormatPayload(
      formatTag: 1,
      channels: channels,
      sampleRate: sampleRate,
      blockAlign: blockAlign,
      bitsPerSample: 16,
      extension: Uint8List(0),
    ),
    sampleData: samples,
    includeMetadata: true,
  );
}

List<int> _rgbSamples(img.Image image) {
  final output = List<int>.filled(image.width * image.height * 3, 0);
  var offset = 0;
  for (final pixel in image) {
    output[offset++] = pixel.r.toInt();
    output[offset++] = pixel.g.toInt();
    output[offset++] = pixel.b.toInt();
  }
  return output;
}

List<int> _pcmSamples(Uint8List bytes, SteganographyWavCarrier wav) {
  return List<int>.generate(wav.sampleCount, (sample) {
    final offset = wav.dataOffset + sample * wav.bytesPerSample;
    final unsigned = bytes[offset] | (bytes[offset + 1] << 8);
    return unsigned & 0x8000 == 0 ? unsigned : unsigned - 0x10000;
  }, growable: false);
}

Uint8List _payloadForDensity(int positions, double density, int seed) {
  final byteCount = (positions * density).floor() ~/ 8;
  var state = seed;
  return Uint8List.fromList(
    List<int>.generate(byteCount, (_) {
      state = (1103515245 * state + 12345) & 0x7fffffff;
      return state >> 15 & 0xff;
    }),
  );
}

SteganographyPositionSequence _positions(int total, int count, int seed) {
  final seedBytes = Uint8List.fromList(
    List<int>.generate(32, (index) => (seed + index * 29) & 0xff),
  );
  final rounds = const SteganographyPrfSuite().publicPolicyRoundMaterial(
    seedBytes,
    ToolboxSteganographyLocatorAlgorithm.sha256,
  );
  return PublicPolicyPrpPositionSequence(
    total: total,
    count: count,
    permutation: PublicPolicyCycleWalkingPermutation(
      total: total,
      roundMaterial: rounds,
    ),
  );
}

String _markdown(Map<String, Object?> report) {
  final raster = (report['rasterRgb']! as List).cast<Map<String, Object?>>();
  final wav = (report['wavPcm16']! as List).cast<Map<String, Object?>>();
  final lines = <String>[
    '# Steganography statistical baseline',
    '',
    'Generated: ${report['generatedUtc']}',
    '',
    '## Raster RGB',
    '',
    _tableHeader,
    ...raster.map(_tableRow),
    '',
    '## PCM16 WAV',
    '',
    _tableHeader,
    ...wav.map(_tableRow),
    '',
    '## Scope',
    '',
    '- Pair chi-square and RS values are comparative indicators, not authentication or a detector verdict.',
    '- JPEG coefficient evidence is recorded in `../steganography_jpeg_windows_20260728.md`.',
    '- Synthetic fixtures do not replace a representative image/audio corpus.',
    '',
  ];
  return lines.join('\n');
}

String _tableRow(Map<String, Object?> value) {
  final cover = value['cover']! as Map<String, Object?>;
  final stego = value['stego']! as Map<String, Object?>;
  final coverPair = cover['pairChiSquare']! as Map<String, Object?>;
  final stegoPair = stego['pairChiSquare']! as Map<String, Object?>;
  final coverRs =
      (cover['rs']! as Map<String, Object?>)['positiveMask']!
          as Map<String, Object?>;
  final stegoRs =
      (stego['rs']! as Map<String, Object?>)['positiveMask']!
          as Map<String, Object?>;
  return '| ${_percent(value['selectedDensity']! as double)} | '
      '${_percent(value['changedSampleRatio']! as double)} | '
      '${_fixed(coverPair['normalizedChiSquare'])} | '
      '${_fixed(stegoPair['normalizedChiSquare'])} | '
      '${coverRs['regularMinusSingularBasisPoints']} | '
      '${stegoRs['regularMinusSingularBasisPoints']} |';
}

String? _argument(List<String> arguments, String name) {
  final prefix = '$name=';
  for (final argument in arguments) {
    if (argument.startsWith(prefix)) return argument.substring(prefix.length);
  }
  return null;
}

int _boundedChannel(int value) => value.clamp(8, 247).toInt();
String _percent(double value) => '${(value * 100).toStringAsFixed(3)}%';
String _fixed(Object? value) => (value! as double).toStringAsFixed(4);

const _tableHeader =
    '| selected | changed | cover pair-chi2/dof | stego pair-chi2/dof | cover RS R-S bp | stego RS R-S bp |\n'
    '|---:|---:|---:|---:|---:|---:|';

final _imageProtocol = SteganographyImageProtocolSuite(
  randomBytesSource: Uint8List.new,
  randomBoolSource: () => false,
);
const _imageEngine = SteganographyImageLsbEngine(
  policyHeaderLength: SteganographyLocatorHeaderCodec.mediaHeaderLength,
  payloadHeaderLength: SteganographyMediaProtocolSuite.magicLength + 20,
  magicLength: SteganographyMediaProtocolSuite.magicLength,
  nonceLength: 16,
);
final _wavInputAdapter = SteganographyWavWriteInputAdapter();
const _wavEngine = SteganographyWavLsbEngine(
  policyHeaderLength: SteganographyLocatorHeaderCodec.mediaHeaderLength,
  payloadHeaderLength: SteganographyMediaProtocolSuite.magicLength + 20,
  magicLength: SteganographyMediaProtocolSuite.magicLength,
  nonceLength: 16,
  maximumSampleRatio: 0.15,
);
