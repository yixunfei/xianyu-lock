import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_jpeg_probe.dart';
import 'package:image/image.dart' as img;

const _defaultWidth = 768;
const _defaultHeight = 768;
const _defaultPayloadBytes = 256;
const _defaultWarmups = 1;
const _defaultRuns = 5;

Future<void> main(List<String> arguments) async {
  if (arguments.contains('--worker')) {
    await _runWorker(arguments);
    return;
  }
  await _runCoordinator(arguments);
}

Future<void> _runCoordinator(List<String> arguments) async {
  final config = _BenchmarkConfig.fromArguments(arguments);
  final temporary = await Directory.systemTemp.createTemp(
    'cvt-jpeg-benchmark-',
  );
  try {
    final artifacts = await _buildNativeTools();
    await _generateFixtures(artifacts.helper, temporary, config);
    final sources = await _fixtureFiles(temporary);
    final cases = <Map<String, Object?>>[];
    for (final source in sources) {
      cases.add(await _launchWorker(source, artifacts, config));
    }
    final report = <String, Object?>{
      'schema': 'cipher-vault/jpeg-benchmark/v1',
      'timestampUtc': DateTime.now().toUtc().toIso8601String(),
      'host': <String, Object?>{
        'operatingSystem': Platform.operatingSystem,
        'operatingSystemVersion': Platform.operatingSystemVersion,
        'dartVersion': Platform.version,
        'logicalProcessors': Platform.numberOfProcessors,
      },
      'configuration': config.toJson(),
      'measurementNotes': <String>[
        'Fixture generation, native builds, file IO, and quality analysis are excluded from elapsed timings.',
        'Each case runs in a fresh Dart worker after the native library and source JPEG are loaded.',
        'Embed/extract timings use the production ABI 27 coefficient codec with a protected key handle.',
        'PSNR uses decoded RGB samples; SSIM is the mean 8x8-window luminance SSIM.',
        'Coefficient histograms cover luma AC coefficients and are inspected outside the timed region.',
      ],
      'cases': cases,
    };
    _printMarkdown(report);
    stdout.writeln('JSON_RESULT_BEGIN');
    stdout.writeln(const JsonEncoder.withIndent('  ').convert(report));
    stdout.writeln('JSON_RESULT_END');
  } finally {
    if (await temporary.exists()) {
      await temporary.delete(recursive: true);
    }
  }
}

Future<_NativeArtifacts> _buildNativeTools() async {
  final result = await Process.run('cargo', <String>[
    'build',
    '--manifest-path',
    'rust/Cargo.toml',
    '--bin',
    'steganography_jpeg_fixture',
    '--message-format=json-render-diagnostics',
  ], workingDirectory: Directory.current.path);
  if (result.exitCode != 0) {
    throw StateError('Native JPEG benchmark build failed: ${result.stderr}');
  }
  String? helper;
  for (final line in const LineSplitter().convert(result.stdout.toString())) {
    final message = _tryJsonObject(line);
    if (message?['reason'] != 'compiler-artifact') {
      continue;
    }
    final target = message!['target'] as Map<String, dynamic>;
    if (target['name'] == 'steganography_jpeg_fixture') {
      helper = message['executable'] as String? ?? helper;
    }
  }
  if (helper == null) {
    throw StateError(
      'Cargo did not report the JPEG benchmark helper artifact.',
    );
  }
  return _NativeArtifacts(helper: helper);
}

Map<String, dynamic>? _tryJsonObject(String line) {
  try {
    return (jsonDecode(line) as Map<String, dynamic>);
  } on FormatException {
    return null;
  }
}

Future<void> _generateFixtures(
  String helper,
  Directory output,
  _BenchmarkConfig config,
) async {
  final result = await Process.run(helper, <String>[
    'generate',
    output.path,
    '${config.width}',
    '${config.height}',
  ]);
  if (result.exitCode != 0) {
    throw StateError('JPEG fixture generation failed: ${result.stderr}');
  }
}

Future<List<File>> _fixtureFiles(Directory directory) async {
  final files = await directory
      .list()
      .where(
        (entry) => entry is File && entry.path.toLowerCase().endsWith('.jpg'),
      )
      .cast<File>()
      .toList();
  files.sort((left, right) => left.path.compareTo(right.path));
  if (files.length != 32) {
    throw StateError(
      'Expected 32 JPEG benchmark fixtures, found ${files.length}.',
    );
  }
  return files;
}

Future<Map<String, Object?>> _launchWorker(
  File source,
  _NativeArtifacts artifacts,
  _BenchmarkConfig config,
) async {
  final result = await Process.run(Platform.resolvedExecutable, <String>[
    'run',
    Platform.script.toFilePath(),
    '--worker',
    '--source=${source.path}',
    '--helper=${artifacts.helper}',
    '--payload-bytes=${config.payloadBytes}',
    '--warmups=${config.warmups}',
    '--runs=${config.runs}',
  ], workingDirectory: Directory.current.path);
  if (result.exitCode != 0) {
    throw StateError(
      'JPEG benchmark worker failed for ${source.path}: ${result.stderr}',
    );
  }
  final lines = const LineSplitter()
      .convert(result.stdout.toString())
      .where((line) => line.trim().isNotEmpty)
      .toList(growable: false);
  if (lines.isEmpty) {
    throw StateError('JPEG benchmark worker returned no data.');
  }
  return (jsonDecode(lines.last) as Map<String, dynamic>)
      .cast<String, Object?>();
}

Future<void> _runWorker(List<String> arguments) async {
  final sourcePath = _requiredArgument(arguments, '--source');
  final helper = _requiredArgument(arguments, '--helper');
  final payloadBytes = _integerArgument(
    arguments,
    '--payload-bytes',
    _defaultPayloadBytes,
  );
  final warmups = _integerArgument(arguments, '--warmups', _defaultWarmups);
  final runs = _integerArgument(arguments, '--runs', _defaultRuns);
  if (payloadBytes < 26 || warmups < 0 || runs <= 0) {
    throw ArgumentError('Benchmark payload/runs are outside supported bounds.');
  }
  if (!CryptoNativeJpegProbe.isCodecSupported) {
    throw StateError('Native JPEG coefficient codec ABI is unavailable.');
  }
  final source = await File(sourcePath).readAsBytes();
  final keyResult = _deriveBenchmarkKey();
  try {
    final fixture = _FixtureIdentity.fromPath(sourcePath);
    final locator = _locatorDescriptor();
    final payload = _payloadBlock(payloadBytes);
    final peakAtStart = ProcessInfo.maxRss;
    for (var index = 0; index < warmups; index += 1) {
      _runIteration(source, keyResult.key, locator, payload);
    }
    final measured = <_IterationResult>[];
    for (var index = 0; index < runs; index += 1) {
      measured.add(_runIteration(source, keyResult.key, locator, payload));
    }
    final qualityIteration = _runIteration(
      source,
      keyResult.key,
      locator,
      payload,
    );
    final quality = await _analyzeQuality(
      helper: helper,
      sourcePath: sourcePath,
      source: source,
      embedded: qualityIteration.embedded.bytes,
      expectedChanges: qualityIteration.modifiedCoefficients,
    );
    stdout.writeln(
      jsonEncode(
        _workerReport(
          fixture: fixture,
          sourceBytes: source.length,
          payloadBytes: payloadBytes,
          warmups: warmups,
          measured: measured,
          qualityIteration: qualityIteration,
          quality: quality,
          peakAtStart: peakAtStart,
          peakAfter: ProcessInfo.maxRss,
          keyProtection: keyResult.key.protection.name,
          workspaceProtection: keyResult.workspaceProtection.name,
        ),
      ),
    );
  } finally {
    keyResult.key.dispose();
  }
}

CryptoNativeArgon2idKeyResult _deriveBenchmarkKey() {
  return CryptoNativeProtectedKey.deriveCryptoRootKey(
    credential: null,
    keyFileBytes: Uint8List.fromList(
      utf8.encode('cvt-jpeg-benchmark-key-file'),
    ),
    salt: Uint8List.fromList(utf8.encode('jpeg-bench-salt!')),
    context: Uint8List.fromList(utf8.encode('cvt/jpeg-benchmark/v1')),
    memoryKib: 32,
    iterations: 1,
    parallelism: 1,
    outputLength: 32,
  );
}

_IterationResult _runIteration(
  Uint8List source,
  CryptoNativeKeyHandle key,
  Uint8List locator,
  Uint8List payload,
) {
  final probeWatch = Stopwatch()..start();
  final probe = CryptoNativeJpegProbe.probe(source);
  probeWatch.stop();
  final capacityWatch = Stopwatch()..start();
  final capacity = CryptoNativeJpegProbe.scanProtocolCapacity(source);
  capacityWatch.stop();
  if (!capacity.locatorSupported ||
      capacity.payloadCapacityBytes < payload.length) {
    throw StateError(
      'Fixture capacity ${capacity.payloadCapacityBytes} B is too small.',
    );
  }
  final embedWatch = Stopwatch()..start();
  final embedded = CryptoNativeJpegProbe.embedSingle(
    input: source,
    key: key,
    locatorDescriptor: locator,
    payloadBlock: payload,
  );
  embedWatch.stop();
  final locatorWatch = Stopwatch()..start();
  final extractedLocator = CryptoNativeJpegProbe.extractLocator(embedded.bytes);
  locatorWatch.stop();
  final payloadWatch = Stopwatch()..start();
  final extractedPayload = CryptoNativeJpegProbe.extractPayloadBlock(
    input: embedded.bytes,
    key: key,
  );
  payloadWatch.stop();
  if (!_bytesEqual(locator, extractedLocator) ||
      !_bytesEqual(payload, extractedPayload.bytes)) {
    throw StateError('JPEG benchmark round-trip verification failed.');
  }
  return _IterationResult(
    probe: probe,
    capacity: capacity,
    embedded: embedded,
    probeMicros: probeWatch.elapsedMicroseconds,
    capacityMicros: capacityWatch.elapsedMicroseconds,
    embedMicros: embedWatch.elapsedMicroseconds,
    locatorExtractMicros: locatorWatch.elapsedMicroseconds,
    payloadExtractMicros: payloadWatch.elapsedMicroseconds,
  );
}

Future<_QualityResult> _analyzeQuality({
  required String helper,
  required String sourcePath,
  required Uint8List source,
  required Uint8List embedded,
  required int expectedChanges,
}) async {
  final output = File('$sourcePath.embedded.jpg');
  await output.writeAsBytes(embedded, flush: true);
  try {
    final process = await Process.run(helper, <String>[
      'inspect',
      sourcePath,
      output.path,
    ]);
    if (process.exitCode != 0) {
      throw StateError('Coefficient inspection failed: ${process.stderr}');
    }
    final coefficients = _CoefficientFacts.parse(
      process.stdout.toString().trim(),
    );
    if (coefficients.allChanged != expectedChanges ||
        coefficients.lumaAcChanged != expectedChanges ||
        coefficients.pairStableChanges != expectedChanges ||
        coefficients.signChanges != 0 ||
        coefficients.zeroOneTransitions != 0) {
      throw StateError(
        'Coefficient invariants diverged from native embed statistics.',
      );
    }
    final pixels = _pixelQuality(source, embedded);
    return _QualityResult(pixels: pixels, coefficients: coefficients);
  } finally {
    if (await output.exists()) {
      await output.delete();
    }
  }
}

_PixelQuality _pixelQuality(Uint8List sourceBytes, Uint8List embeddedBytes) {
  final source = img.decodeJpg(sourceBytes);
  final embedded = img.decodeJpg(embeddedBytes);
  if (source == null ||
      embedded == null ||
      source.width != embedded.width ||
      source.height != embedded.height) {
    throw StateError('JPEG pixel decode or geometry comparison failed.');
  }
  var squaredError = 0.0;
  final samples = source.width * source.height * 3;
  for (var y = 0; y < source.height; y += 1) {
    for (var x = 0; x < source.width; x += 1) {
      final left = source.getPixel(x, y);
      final right = embedded.getPixel(x, y);
      squaredError += math.pow(left.r - right.r, 2).toDouble();
      squaredError += math.pow(left.g - right.g, 2).toDouble();
      squaredError += math.pow(left.b - right.b, 2).toDouble();
    }
  }
  final mse = squaredError / samples;
  final psnr = mse == 0 ? double.infinity : 10 * _log10(255 * 255 / mse);
  return _PixelQuality(
    meanSquaredError: mse,
    peakSignalToNoiseDb: psnr,
    structuralSimilarity: _windowedSsim(source, embedded),
  );
}

double _windowedSsim(img.Image source, img.Image embedded) {
  const blockSize = 8;
  const c1 = 6.5025;
  const c2 = 58.5225;
  var sum = 0.0;
  var blocks = 0;
  for (var top = 0; top < source.height; top += blockSize) {
    for (var left = 0; left < source.width; left += blockSize) {
      final width = math.min(blockSize, source.width - left);
      final height = math.min(blockSize, source.height - top);
      final count = width * height;
      var sourceMean = 0.0;
      var embeddedMean = 0.0;
      for (var y = top; y < top + height; y += 1) {
        for (var x = left; x < left + width; x += 1) {
          sourceMean += _luma(source.getPixel(x, y));
          embeddedMean += _luma(embedded.getPixel(x, y));
        }
      }
      sourceMean /= count;
      embeddedMean /= count;
      var sourceVariance = 0.0;
      var embeddedVariance = 0.0;
      var covariance = 0.0;
      for (var y = top; y < top + height; y += 1) {
        for (var x = left; x < left + width; x += 1) {
          final sourceDelta = _luma(source.getPixel(x, y)) - sourceMean;
          final embeddedDelta = _luma(embedded.getPixel(x, y)) - embeddedMean;
          sourceVariance += sourceDelta * sourceDelta;
          embeddedVariance += embeddedDelta * embeddedDelta;
          covariance += sourceDelta * embeddedDelta;
        }
      }
      final divisor = math.max(1, count - 1);
      sourceVariance /= divisor;
      embeddedVariance /= divisor;
      covariance /= divisor;
      sum +=
          ((2 * sourceMean * embeddedMean + c1) * (2 * covariance + c2)) /
          ((sourceMean * sourceMean + embeddedMean * embeddedMean + c1) *
              (sourceVariance + embeddedVariance + c2));
      blocks += 1;
    }
  }
  return sum / blocks;
}

double _luma(img.Pixel pixel) =>
    0.299 * pixel.r + 0.587 * pixel.g + 0.114 * pixel.b;

double _log10(num value) => math.log(value) / math.ln10;

Map<String, Object?> _workerReport({
  required _FixtureIdentity fixture,
  required int sourceBytes,
  required int payloadBytes,
  required int warmups,
  required List<_IterationResult> measured,
  required _IterationResult qualityIteration,
  required _QualityResult quality,
  required int peakAtStart,
  required int peakAfter,
  required String keyProtection,
  required String workspaceProtection,
}) {
  final sample = measured.first;
  return <String, Object?>{
    ...fixture.toJson(),
    'width': sample.probe.width,
    'height': sample.probe.height,
    'sourceBytes': sourceBytes,
    'outputBytes': qualityIteration.embedded.bytes.length,
    'outputByteRatio': qualityIteration.embedded.bytes.length / sourceBytes,
    'payloadBytes': payloadBytes,
    'payloadCapacityBytes': sample.capacity.payloadCapacityBytes,
    'texturedCandidateCount': sample.capacity.texturedCandidateCount,
    'orderedCandidateLimit': sample.capacity.orderedCandidateLimit,
    'locatorModifiedCoefficients':
        qualityIteration.embedded.locatorModifiedCoefficients,
    'payloadModifiedCoefficients':
        qualityIteration.embedded.payloadModifiedCoefficients,
    'warmups': warmups,
    'runs': measured.length,
    'timingMicros': <String, Object?>{
      'probe': _timingSummary(measured.map((item) => item.probeMicros)),
      'capacity': _timingSummary(measured.map((item) => item.capacityMicros)),
      'embed': _timingSummary(measured.map((item) => item.embedMicros)),
      'locatorExtract': _timingSummary(
        measured.map((item) => item.locatorExtractMicros),
      ),
      'payloadExtract': _timingSummary(
        measured.map((item) => item.payloadExtractMicros),
      ),
      'total': _timingSummary(measured.map((item) => item.totalMicros)),
    },
    'quality': quality.toJson(),
    'peakRssIncreaseBytes': math.max(0, peakAfter - peakAtStart),
    'keyProtection': keyProtection,
    'workspaceProtection': workspaceProtection,
  };
}

Map<String, Object?> _timingSummary(Iterable<int> values) {
  final sorted = values.toList()..sort();
  final median = sorted[sorted.length ~/ 2];
  final p95Index = ((sorted.length * 0.95).ceil() - 1).clamp(
    0,
    sorted.length - 1,
  );
  return <String, Object?>{'median': median, 'p95': sorted[p95Index]};
}

void _printMarkdown(Map<String, Object?> report) {
  final cases = (report['cases'] as List<dynamic>).cast<Map<String, dynamic>>();
  stdout.writeln('# JPEG coefficient benchmark');
  stdout.writeln();
  stdout.writeln(
    '| texture | quality | process | sampling | capacity B | output ratio | embed median/p95 ms | extract median/p95 ms | PSNR dB | SSIM | changed coeffs |',
  );
  stdout.writeln('|---|---:|---|---|---:|---:|---:|---:|---:|---:|---:|');
  for (final item in cases) {
    final timing = item['timingMicros'] as Map<String, dynamic>;
    final embed = timing['embed'] as Map<String, dynamic>;
    final extract = timing['payloadExtract'] as Map<String, dynamic>;
    final quality = item['quality'] as Map<String, dynamic>;
    final coefficients = quality['coefficients'] as Map<String, dynamic>;
    stdout.writeln(
      '| ${item['texture']} | ${item['qualitySetting']} | ${item['process']} | ${item['sampling']} | '
      '${item['payloadCapacityBytes']} | ${(item['outputByteRatio'] as num).toStringAsFixed(3)}x | '
      '${_milliseconds(embed['median'])}/${_milliseconds(embed['p95'])} | '
      '${_milliseconds(extract['median'])}/${_milliseconds(extract['p95'])} | '
      '${(quality['psnrDb'] as num).toStringAsFixed(2)} | '
      '${(quality['ssim'] as num).toStringAsFixed(6)} | ${coefficients['allChanged']} |',
    );
  }
}

String _milliseconds(Object? micros) =>
    ((micros as num) / 1000).toStringAsFixed(3);

Uint8List _locatorDescriptor() {
  return Uint8List.fromList(<int>[
    ...ascii.encode('CVSL'),
    1,
    1,
    ...List<int>.generate(16, (index) => index + 1),
    0x6d,
  ]);
}

Uint8List _payloadBlock(int totalLength) {
  final bodyLength = totalLength - 26;
  final bytes = Uint8List(totalLength);
  bytes.setRange(0, 4, ascii.encode('CVSB'));
  bytes[4] = 1;
  bytes[5] = 0;
  bytes[6] = (bodyLength >> 24) & 0xff;
  bytes[7] = (bodyLength >> 16) & 0xff;
  bytes[8] = (bodyLength >> 8) & 0xff;
  bytes[9] = bodyLength & 0xff;
  for (var index = 0; index < bodyLength; index += 1) {
    bytes[10 + index] = (index * 37 + 11) & 0xff;
  }
  return bytes;
}

bool _bytesEqual(Uint8List left, Uint8List right) {
  if (left.length != right.length) {
    return false;
  }
  var difference = 0;
  for (var index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}

String _requiredArgument(List<String> arguments, String name) {
  final prefix = '$name=';
  return arguments
      .firstWhere(
        (argument) => argument.startsWith(prefix),
        orElse: () => throw ArgumentError('Missing $name.'),
      )
      .substring(prefix.length);
}

int _integerArgument(List<String> arguments, String name, int fallback) {
  final prefix = '$name=';
  final value = arguments
      .where((argument) => argument.startsWith(prefix))
      .firstOrNull;
  return value == null ? fallback : int.parse(value.substring(prefix.length));
}

final class _BenchmarkConfig {
  const _BenchmarkConfig({
    required this.width,
    required this.height,
    required this.payloadBytes,
    required this.warmups,
    required this.runs,
  });

  factory _BenchmarkConfig.fromArguments(List<String> arguments) {
    final config = _BenchmarkConfig(
      width: _integerArgument(arguments, '--width', _defaultWidth),
      height: _integerArgument(arguments, '--height', _defaultHeight),
      payloadBytes: _integerArgument(
        arguments,
        '--payload-bytes',
        _defaultPayloadBytes,
      ),
      warmups: _integerArgument(arguments, '--warmups', _defaultWarmups),
      runs: _integerArgument(arguments, '--runs', _defaultRuns),
    );
    if (config.width < 64 ||
        config.width > 4096 ||
        config.height < 64 ||
        config.height > 4096 ||
        config.payloadBytes < 26 ||
        config.warmups < 0 ||
        config.runs <= 0) {
      throw ArgumentError(
        'JPEG benchmark configuration is outside supported bounds.',
      );
    }
    return config;
  }

  final int width;
  final int height;
  final int payloadBytes;
  final int warmups;
  final int runs;

  Map<String, Object?> toJson() => <String, Object?>{
    'width': width,
    'height': height,
    'payloadBytes': payloadBytes,
    'warmups': warmups,
    'runs': runs,
    'fixtureCount': 32,
  };
}

final class _NativeArtifacts {
  const _NativeArtifacts({required this.helper});

  final String helper;
}

final class _FixtureIdentity {
  const _FixtureIdentity({
    required this.texture,
    required this.quality,
    required this.process,
    required this.sampling,
  });

  factory _FixtureIdentity.fromPath(String path) {
    final name = path.replaceAll('\\', '/').split('/').last;
    final match = RegExp(
      r'^(noise|structured)-q(\d+)-(baseline|progressive)-(grayscale|444|422|420)\.jpg$',
    ).firstMatch(name);
    if (match == null) {
      throw StateError('Unexpected JPEG fixture name: $name');
    }
    return _FixtureIdentity(
      texture: match.group(1)!,
      quality: int.parse(match.group(2)!),
      process: match.group(3)!,
      sampling: match.group(4)!,
    );
  }

  final String texture;
  final int quality;
  final String process;
  final String sampling;

  Map<String, Object?> toJson() => <String, Object?>{
    'texture': texture,
    'qualitySetting': quality,
    'process': process,
    'sampling': sampling,
  };
}

final class _IterationResult {
  const _IterationResult({
    required this.probe,
    required this.capacity,
    required this.embedded,
    required this.probeMicros,
    required this.capacityMicros,
    required this.embedMicros,
    required this.locatorExtractMicros,
    required this.payloadExtractMicros,
  });

  final CryptoNativeJpegProbeFacts probe;
  final CryptoNativeJpegProtocolFacts capacity;
  final CryptoNativeJpegEmbedResult embedded;
  final int probeMicros;
  final int capacityMicros;
  final int embedMicros;
  final int locatorExtractMicros;
  final int payloadExtractMicros;

  int get modifiedCoefficients =>
      embedded.locatorModifiedCoefficients +
      embedded.payloadModifiedCoefficients;

  int get totalMicros =>
      probeMicros +
      capacityMicros +
      embedMicros +
      locatorExtractMicros +
      payloadExtractMicros;
}

final class _PixelQuality {
  const _PixelQuality({
    required this.meanSquaredError,
    required this.peakSignalToNoiseDb,
    required this.structuralSimilarity,
  });

  final double meanSquaredError;
  final double peakSignalToNoiseDb;
  final double structuralSimilarity;
}

final class _QualityResult {
  const _QualityResult({required this.pixels, required this.coefficients});

  final _PixelQuality pixels;
  final _CoefficientFacts coefficients;

  Map<String, Object?> toJson() => <String, Object?>{
    'mse': pixels.meanSquaredError,
    'psnrDb': pixels.peakSignalToNoiseDb,
    'ssim': pixels.structuralSimilarity,
    'coefficients': coefficients.toJson(),
  };
}

final class _CoefficientFacts {
  const _CoefficientFacts({
    required this.allChanged,
    required this.lumaAcChanged,
    required this.pairStableChanges,
    required this.signChanges,
    required this.zeroOneTransitions,
    required this.parityBefore,
    required this.parityAfter,
    required this.magnitudeBefore,
    required this.magnitudeAfter,
  });

  factory _CoefficientFacts.parse(String line) {
    final values = <String, String>{};
    for (final field in line.split(';')) {
      final separator = field.indexOf('=');
      if (separator <= 0) {
        throw StateError('Invalid coefficient inspection field.');
      }
      values[field.substring(0, separator)] = field.substring(separator + 1);
    }
    List<int> list(String name) =>
        values[name]!.split(',').map(int.parse).toList();
    return _CoefficientFacts(
      allChanged: int.parse(values['allChanged']!),
      lumaAcChanged: int.parse(values['lumaAcChanged']!),
      pairStableChanges: int.parse(values['pairStableChanges']!),
      signChanges: int.parse(values['signChanges']!),
      zeroOneTransitions: int.parse(values['zeroOneTransitions']!),
      parityBefore: list('parityBefore'),
      parityAfter: list('parityAfter'),
      magnitudeBefore: list('magnitudeBefore'),
      magnitudeAfter: list('magnitudeAfter'),
    );
  }

  final int allChanged;
  final int lumaAcChanged;
  final int pairStableChanges;
  final int signChanges;
  final int zeroOneTransitions;
  final List<int> parityBefore;
  final List<int> parityAfter;
  final List<int> magnitudeBefore;
  final List<int> magnitudeAfter;

  Map<String, Object?> toJson() => <String, Object?>{
    'allChanged': allChanged,
    'lumaAcChanged': lumaAcChanged,
    'pairStableChanges': pairStableChanges,
    'signChanges': signChanges,
    'zeroOneTransitions': zeroOneTransitions,
    'parityBefore': parityBefore,
    'parityAfter': parityAfter,
    'parityDistributionDelta': _distributionDelta(parityBefore, parityAfter),
    'magnitudeBins': <String>['0', '1', '2-3', '4-7', '8-15', '16-31', '32+'],
    'magnitudeBefore': magnitudeBefore,
    'magnitudeAfter': magnitudeAfter,
    'magnitudeDistributionDelta': _distributionDelta(
      magnitudeBefore,
      magnitudeAfter,
    ),
  };
}

double _distributionDelta(List<int> before, List<int> after) {
  final total = before.fold<int>(0, (sum, value) => sum + value);
  if (total == 0 || before.length != after.length) {
    return 0;
  }
  var distance = 0;
  for (var index = 0; index < before.length; index += 1) {
    distance += (before[index] - after[index]).abs();
  }
  return distance / total;
}
