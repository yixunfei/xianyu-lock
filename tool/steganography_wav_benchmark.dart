import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/position_sequences.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_locator_header_codec.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_prf_suite.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_protocol_suite.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_carrier.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_lsb_engine.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/wav_write_input.dart';

import '../test/support/steganography_float_wav_test_support.dart';
import '../test/support/steganography_g711_wav_test_support.dart';
import '../test/support/steganography_ima_adpcm_wav_test_support.dart';
import '../test/support/steganography_ms_adpcm_wav_test_support.dart';
import '../test/support/steganography_wav_container_test_support.dart';

const _defaultFrames = 480000;
const _defaultPayloadBytes = 8192;
const _defaultWarmups = 2;
const _defaultRuns = 7;

Future<void> main(List<String> arguments) async {
  if (arguments.contains('--worker')) {
    await _runWorker(arguments);
    return;
  }
  await _runCoordinator(arguments);
}

Future<void> _runCoordinator(List<String> arguments) async {
  final config = _BenchmarkConfig.fromArguments(arguments);
  final temporary = await Directory.systemTemp.createTemp('cvt-wav-benchmark-');
  try {
    final sources = await _writeSources(temporary, config.frames);
    final results = <Map<String, Object?>>[];
    for (final entry in sources.entries) {
      results.add(await _launchWorker(entry.key, entry.value, config));
    }
    final report = <String, Object?>{
      'schema': 'cipher-vault/wav-benchmark/v1',
      'timestampUtc': DateTime.now().toUtc().toIso8601String(),
      'host': <String, Object?>{
        'operatingSystem': Platform.operatingSystem,
        'operatingSystemVersion': Platform.operatingSystemVersion,
        'dartVersion': Platform.version,
        'logicalProcessors': Platform.numberOfProcessors,
      },
      'configuration': config.toJson(),
      'measurementNotes': <String>[
        'Source generation and file IO are excluded from elapsed timings.',
        'Peak RSS is the fresh worker process high-water increase after source load.',
        'Warm-ups, measured repetitions, JIT/native setup, and one quality pass share that RSS high-water.',
        'SNR compares PCM samples before and after the production WAV LSB byte writer.',
        'The LSB timing includes eligibility scan, bounded PRP selection, and mutation, but excludes payload KDF/AEAD.',
      ],
      'cases': results,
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

Future<Map<String, File>> _writeSources(Directory directory, int frames) async {
  final fixtures = <String, Uint8List>{
    'pcm16': steganographyTestMakePcmWav(
      bitsPerSample: 16,
      sampleFrames: frames,
      includeMetadata: true,
    ),
    'float32': steganographyTestMakeFloatWav(
      bitsPerSample: 32,
      sampleFrames: frames,
      includeMetadata: true,
    ),
    'g711-alaw': steganographyTestMakeG711Wav(
      codec: SteganographyTestG711Codec.aLaw,
      sampleFrames: frames,
      includeMetadata: true,
    ),
    'ima-adpcm': steganographyTestMakeImaAdpcmWav(
      sampleFrames: frames,
      includeMetadata: true,
    ).bytes,
    'ms-adpcm': steganographyTestMakeMsAdpcmWav(
      sampleFrames: frames,
      includeMetadata: true,
    ).bytes,
  };
  final files = <String, File>{};
  for (final entry in fixtures.entries) {
    final file = File(
      '${directory.path}${Platform.pathSeparator}${entry.key}.wav',
    );
    await file.writeAsBytes(entry.value, flush: true);
    files[entry.key] = file;
  }
  return files;
}

Future<Map<String, Object?>> _launchWorker(
  String benchmarkCase,
  File source,
  _BenchmarkConfig config,
) async {
  final result = await Process.run(Platform.resolvedExecutable, <String>[
    'run',
    Platform.script.toFilePath(),
    '--worker',
    '--case=$benchmarkCase',
    '--source=${source.path}',
    '--payload-bytes=${config.payloadBytes}',
    '--warmups=${config.warmups}',
    '--runs=${config.runs}',
  ], workingDirectory: Directory.current.path);
  if (result.exitCode != 0) {
    throw StateError(
      'WAV benchmark worker $benchmarkCase failed: ${result.stderr}',
    );
  }
  final lines = const LineSplitter()
      .convert(result.stdout.toString())
      .where((line) => line.trim().isNotEmpty)
      .toList(growable: false);
  if (lines.isEmpty) {
    throw StateError('WAV benchmark worker $benchmarkCase returned no data.');
  }
  return (jsonDecode(lines.last) as Map<String, dynamic>)
      .cast<String, Object?>();
}

Future<void> _runWorker(List<String> arguments) async {
  final benchmarkCase = _requiredArgument(arguments, '--case');
  final sourcePath = _requiredArgument(arguments, '--source');
  final payloadBytes = _integerArgument(
    arguments,
    '--payload-bytes',
    _defaultPayloadBytes,
  );
  final warmups = _integerArgument(arguments, '--warmups', _defaultWarmups);
  final runs = _integerArgument(arguments, '--runs', _defaultRuns);
  if (payloadBytes <= 0 || warmups < 0 || runs <= 0) {
    throw ArgumentError('Benchmark payload/runs are outside supported bounds.');
  }
  final source = await File(sourcePath).readAsBytes();
  final payload = _payload(payloadBytes);
  final peakAtStart = ProcessInfo.maxRss;
  for (var index = 0; index < warmups; index += 1) {
    _runIteration(source, payload, collectQuality: false);
  }
  final measured = <_IterationResult>[];
  for (var index = 0; index < runs; index += 1) {
    measured.add(_runIteration(source, payload, collectQuality: false));
  }
  final quality = _runIteration(source, payload, collectQuality: true);
  final peakAfter = ProcessInfo.maxRss;
  stdout.writeln(
    jsonEncode(
      _workerReport(
        benchmarkCase: benchmarkCase,
        sourceBytes: source.length,
        payloadBytes: payloadBytes,
        warmups: warmups,
        measured: measured,
        quality: quality,
        peakAtStart: peakAtStart,
        peakAfter: peakAfter,
      ),
    ),
  );
}

_IterationResult _runIteration(
  Uint8List sourceTemplate,
  Uint8List payload, {
  required bool collectQuality,
}) {
  final source = Uint8List.fromList(sourceTemplate);
  final prepareWatch = Stopwatch()..start();
  final prepared = _writeInputAdapter.prepare(source);
  prepareWatch.stop();
  try {
    final signalEnergy = collectQuality
        ? _signalEnergy(prepared.bytes, prepared.carrier)
        : null;
    final lsbWatch = Stopwatch()..start();
    final profile = _wavLsbEngine.createProfile(
      prepared.bytes,
      prepared.carrier,
    );
    final selected = _selectedSamples(
      prepared.carrier,
      profile,
      payload.length * 8,
    );
    final tracker = collectQuality
        ? _QualityTracker(
            bytes: prepared.bytes,
            wav: prepared.carrier,
            payload: payload,
          )
        : null;
    final samples = tracker == null
        ? selected
        : _QualityPositionSequence(selected, tracker);
    _wavLsbEngine.writeBytesAtSamples(
      prepared.bytes,
      prepared.carrier,
      payload,
      samples,
    );
    lsbWatch.stop();
    return _IterationResult(
      prepareMicros: prepareWatch.elapsedMicroseconds,
      lsbMicros: lsbWatch.elapsedMicroseconds,
      sourceCodec: prepared.sourceDescriptor.codecId.value,
      normalized: prepared.normalized,
      outputBytes: prepared.bytes.length,
      channels: prepared.carrier.channels,
      sampleRate: prepared.carrier.sampleRate,
      sampleFrames: prepared.carrier.sampleCount ~/ prepared.carrier.channels,
      bitsPerSample: prepared.carrier.bitsPerSample,
      signalToNoiseDb: tracker == null
          ? null
          : _signalToNoiseDb(signalEnergy!, tracker.changedSamples),
      changedSamples: tracker?.changedSamples,
      totalSamples: prepared.carrier.sampleCount,
    );
  } finally {
    prepared.dispose();
  }
}

SteganographyPositionSequence _selectedSamples(
  SteganographyWavCarrier wav,
  SteganographyWavProfile profile,
  int count,
) {
  final maximumPositions = (profile.usableSamples * _wavMaxStegoSampleRatio)
      .floor();
  if (count > maximumPositions) {
    throw StateError(
      'Benchmark payload exceeds the production WAV density cap.',
    );
  }
  final seed = Uint8List.fromList(
    List<int>.generate(32, (index) => (index * 29 + 17) & 0xff),
  );
  final permutation = PublicPolicyPrpPositionSequence(
    total: wav.sampleCount,
    count: wav.sampleCount,
    permutation: PublicPolicyCycleWalkingPermutation(
      total: wav.sampleCount,
      roundMaterial: const SteganographyPrfSuite().publicPolicyRoundMaterial(
        seed,
        ToolboxSteganographyLocatorAlgorithm.sha256,
      ),
    ),
  );
  return _wavLsbEngine.selectSamples(
        wav: wav,
        profile: profile,
        count: count,
        permutation: permutation,
      )
      as SteganographyPositionSequence;
}

Map<String, Object?> _workerReport({
  required String benchmarkCase,
  required int sourceBytes,
  required int payloadBytes,
  required int warmups,
  required List<_IterationResult> measured,
  required _IterationResult quality,
  required int peakAtStart,
  required int peakAfter,
}) {
  final first = measured.first;
  final prepare = measured.map((item) => item.prepareMicros).toList();
  final lsb = measured.map((item) => item.lsbMicros).toList();
  final total = measured.map((item) => item.totalMicros).toList();
  return <String, Object?>{
    'case': benchmarkCase,
    'sourceCodec': first.sourceCodec,
    'normalized': first.normalized,
    'channels': first.channels,
    'sampleRate': first.sampleRate,
    'sampleFrames': first.sampleFrames,
    'outputBitsPerSample': first.bitsPerSample,
    'sourceBytes': sourceBytes,
    'outputBytes': first.outputBytes,
    'outputToSourceRatio': first.outputBytes / sourceBytes,
    'payloadBytes': payloadBytes,
    'warmups': warmups,
    'runs': measured.length,
    'prepareMicros': _statistics(prepare),
    'lsbMicros': _statistics(lsb),
    'totalMicros': _statistics(total),
    'peakRssAtSourceLoadBytes': peakAtStart,
    'peakRssAfterBytes': peakAfter,
    'peakRssIncreaseBytes': math.max(0, peakAfter - peakAtStart),
    'currentRssAfterBytes': ProcessInfo.currentRss,
    'snrDb': quality.signalToNoiseDb,
    'changedSamples': quality.changedSamples,
    'totalSamples': quality.totalSamples,
    'changedSampleRatio': quality.changedSamples! / quality.totalSamples,
  };
}

Map<String, int> _statistics(List<int> values) {
  final sorted = List<int>.from(values)..sort();
  final p95Index = math.max(0, (sorted.length * 0.95).ceil() - 1);
  return <String, int>{
    'minimum': sorted.first,
    'median': sorted[sorted.length ~/ 2],
    'p95': sorted[p95Index],
    'maximum': sorted.last,
  };
}

double _signalEnergy(Uint8List bytes, SteganographyWavCarrier wav) {
  var energy = 0.0;
  for (var sample = 0; sample < wav.sampleCount; sample += 1) {
    final value = _readPcmSample(bytes, wav, sample).toDouble();
    energy += value * value;
  }
  return energy;
}

int _readPcmSample(Uint8List bytes, SteganographyWavCarrier wav, int sample) {
  final offset = wav.dataOffset + (sample * wav.bytesPerSample);
  if (wav.bitsPerSample == 8) {
    return bytes[offset] - 128;
  }
  var value = 0;
  for (var index = 0; index < wav.bytesPerSample; index += 1) {
    value |= bytes[offset + index] << (index * 8);
  }
  final signBit = 1 << (wav.bitsPerSample - 1);
  return value & signBit == 0 ? value : value - (1 << wav.bitsPerSample);
}

double _signalToNoiseDb(double signalEnergy, int changedSamples) {
  if (signalEnergy <= 0 || changedSamples <= 0) {
    throw StateError('Benchmark signal or LSB mutation noise is empty.');
  }
  return 10 * (math.log(signalEnergy / changedSamples) / math.ln10);
}

Uint8List _payload(int length) {
  return Uint8List.fromList(
    List<int>.generate(length, (index) => (index * 73 + 41) & 0xff),
  );
}

void _printMarkdown(Map<String, Object?> report) {
  final config = report['configuration']! as Map<String, Object?>;
  final cases = report['cases']! as List<Map<String, Object?>>;
  stdout.writeln(
    'WAV benchmark: ${config['frames']} frames, ${config['payloadBytes']} payload bytes, '
    '${config['warmups']} warm-ups, ${config['runs']} measured runs',
  );
  stdout.writeln(
    '| case | normalized | source MiB | output MiB | ratio | prepare median ms | LSB median ms | total p95 ms | peak RSS increase MiB | SNR dB | changed samples |',
  );
  stdout.writeln('|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|');
  for (final item in cases) {
    final prepare = item['prepareMicros']! as Map<String, dynamic>;
    final lsb = item['lsbMicros']! as Map<String, dynamic>;
    final total = item['totalMicros']! as Map<String, dynamic>;
    stdout.writeln(
      '| ${item['case']} | ${item['normalized']} | '
      '${_mib(item['sourceBytes']! as int)} | ${_mib(item['outputBytes']! as int)} | '
      '${(item['outputToSourceRatio']! as double).toStringAsFixed(3)} | '
      '${_milliseconds(prepare['median']! as int)} | '
      '${_milliseconds(lsb['median']! as int)} | '
      '${_milliseconds(total['p95']! as int)} | '
      '${_mib(item['peakRssIncreaseBytes']! as int)} | '
      '${(item['snrDb']! as double).toStringAsFixed(2)} | '
      '${((item['changedSampleRatio']! as double) * 100).toStringAsFixed(3)}% |',
    );
  }
}

String _mib(int bytes) => (bytes / (1024 * 1024)).toStringAsFixed(2);

String _milliseconds(int micros) => (micros / 1000).toStringAsFixed(2);

String _requiredArgument(List<String> arguments, String name) {
  final value = _argument(arguments, name);
  if (value == null || value.isEmpty) {
    throw ArgumentError('Missing required benchmark argument $name.');
  }
  return value;
}

int _integerArgument(List<String> arguments, String name, int fallback) {
  final value = _argument(arguments, name);
  return value == null ? fallback : int.parse(value);
}

String? _argument(List<String> arguments, String name) {
  final prefix = '$name=';
  for (final argument in arguments) {
    if (argument.startsWith(prefix)) {
      return argument.substring(prefix.length);
    }
  }
  return null;
}

final class _BenchmarkConfig {
  const _BenchmarkConfig({
    required this.frames,
    required this.payloadBytes,
    required this.warmups,
    required this.runs,
  });

  factory _BenchmarkConfig.fromArguments(List<String> arguments) {
    final config = _BenchmarkConfig(
      frames: _integerArgument(arguments, '--frames', _defaultFrames),
      payloadBytes: _integerArgument(
        arguments,
        '--payload-bytes',
        _defaultPayloadBytes,
      ),
      warmups: _integerArgument(arguments, '--warmups', _defaultWarmups),
      runs: _integerArgument(arguments, '--runs', _defaultRuns),
    );
    if (config.frames <= 0 ||
        config.payloadBytes <= 0 ||
        config.warmups < 0 ||
        config.runs <= 0) {
      throw ArgumentError('WAV benchmark configuration is invalid.');
    }
    return config;
  }

  final int frames;
  final int payloadBytes;
  final int warmups;
  final int runs;

  Map<String, Object?> toJson() => <String, Object?>{
    'frames': frames,
    'payloadBytes': payloadBytes,
    'warmups': warmups,
    'runs': runs,
  };
}

final class _IterationResult {
  const _IterationResult({
    required this.prepareMicros,
    required this.lsbMicros,
    required this.sourceCodec,
    required this.normalized,
    required this.outputBytes,
    required this.channels,
    required this.sampleRate,
    required this.sampleFrames,
    required this.bitsPerSample,
    required this.signalToNoiseDb,
    required this.changedSamples,
    required this.totalSamples,
  });

  final int prepareMicros;
  final int lsbMicros;
  final String sourceCodec;
  final bool normalized;
  final int outputBytes;
  final int channels;
  final int sampleRate;
  final int sampleFrames;
  final int bitsPerSample;
  final double? signalToNoiseDb;
  final int? changedSamples;
  final int totalSamples;

  int get totalMicros => prepareMicros + lsbMicros;
}

final class _QualityTracker {
  _QualityTracker({
    required this.bytes,
    required this.wav,
    required this.payload,
  });

  final Uint8List bytes;
  final SteganographyWavCarrier wav;
  final Uint8List payload;
  int changedSamples = 0;

  void observe(int sample, int bitIndex) {
    final offset = wav.dataOffset + (sample * wav.bytesPerSample);
    final expected = (payload[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1;
    if (bytes[offset] & 1 != expected) {
      changedSamples += 1;
    }
  }
}

final class _QualityPositionSequence extends SteganographyPositionSequence {
  const _QualityPositionSequence(this.source, this.tracker);

  final SteganographyPositionSequence source;
  final _QualityTracker tracker;

  @override
  int get length => source.length;

  @override
  Iterator<int> get iterator =>
      _QualityPositionIterator(source.iterator, tracker);
}

final class _QualityPositionIterator implements Iterator<int> {
  _QualityPositionIterator(this.source, this.tracker);

  final Iterator<int> source;
  final _QualityTracker tracker;
  var _bitIndex = 0;
  var _current = 0;

  @override
  int get current => _current;

  @override
  bool moveNext() {
    if (!source.moveNext()) {
      return false;
    }
    _current = source.current;
    tracker.observe(_current, _bitIndex);
    _bitIndex += 1;
    return true;
  }
}

final SteganographyWavWriteInputAdapter _writeInputAdapter =
    SteganographyWavWriteInputAdapter();
const double _wavMaxStegoSampleRatio = 0.15;
const SteganographyWavLsbEngine _wavLsbEngine = SteganographyWavLsbEngine(
  policyHeaderLength: SteganographyLocatorHeaderCodec.mediaHeaderLength,
  payloadHeaderLength: SteganographyMediaProtocolSuite.magicLength + 16 + 4,
  magicLength: SteganographyMediaProtocolSuite.magicLength,
  nonceLength: 16,
  maximumSampleRatio: _wavMaxStegoSampleRatio,
);
