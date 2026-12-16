import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_ports.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_carrier_admission.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_carrier_importer.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native_payload.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_output_writer.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';

const String _carrierEnvironment = 'CVT_TEXT_STEGO_REAL_CARRIER';
const String _definedCarrierPath = String.fromEnvironment(_carrierEnvironment);
const TextSteganographyProfileId _profile =
    TextSteganographyProfileId.chineseLongform;

void main() {
  final environmentPath = Platform.environment[_carrierEnvironment];
  final carrierPath = _definedCarrierPath.isNotEmpty
      ? _definedCarrierPath
      : environmentPath;
  test(
    'real Chinese long-form carrier survives save, re-import, and native decode',
    () => _runRealCarrierRoundTrip(carrierPath!),
    skip: carrierPath == null || carrierPath.isEmpty
        ? 'Set $_carrierEnvironment to an explicit UTF-8 carrier file.'
        : false,
    timeout: const Timeout(Duration(minutes: 2)),
  );
  test(
    'native oversized pool selects complete trailing usable windows',
    _runOversizedTechnicalRoundTrip,
    timeout: const Timeout(Duration(minutes: 3)),
  );
  test(
    'generated Chinese long-form pool preserves an oversized passthrough row',
    () async {
      final saved = await _runGeneratedChineseLongformRoundTrip();
      final oversized = '　${'汉' * 132}xx';
      expect((await saved.readAsLines()).last, oversized);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );
}

Future<File> _runGeneratedChineseLongformRoundTrip() async {
  final temporaryDirectory = await Directory.systemTemp.createTemp(
    'cvt-text-stego-longform-',
  );
  addTearDown(() async {
    if (await temporaryDirectory.exists()) {
      await temporaryDirectory.delete(recursive: true);
    }
  });
  final oversized = '　${'汉' * 132}xx';
  expect(utf8.encode(oversized).length, 401);
  final source = File('${temporaryDirectory.path}/source.txt');
  await source.writeAsString(
    <String>[
      for (var index = 0; index < 12_800; index += 1)
        '　宝玉走到第$index处，抬眼看见庭前花木，便驻足听众人说话。',
      oversized,
    ].join('\n'),
  );
  return _runRealCarrierRoundTrip(source.path);
}

Future<void> _runOversizedTechnicalRoundTrip() async {
  expect(CryptoNativeTextSteganography.isSupported, isTrue);
  const profile = TextSteganographyProfileId.technicalStatus;
  final carriers = List<String>.generate(
    TextSteganographyProfile.maximumCarriers +
        TextSteganographyBucket.small.requiredCarriers,
    (index) => index < TextSteganographyProfile.maximumCarriers
        ? 'fix(api): 修复 API解析边界逻辑'
        : 'API、SDK：第$index批接口已经完成验证',
  );
  final plan = await _planOversizedTechnicalCarriers(carriers);
  const planner = DeterministicTextSteganographyCarrierAdmissionPlanner();
  final keyCredential = CryptoNative.createDisplayCredential(
    'oversized-carrier-round-trip-key',
  );
  final payload = NativeTextSteganographyPayloadHandle.adopt(
    CryptoNative.createDisplayCredential('oversized'),
  );
  CryptoNativeKeyHandle? key;
  TextSteganographySession? encoder;
  TextSteganographySession? decoder;
  TextSteganographyPayloadHandle? restored;
  final temporaryDirectory = await Directory.systemTemp.createTemp(
    'cvt-text-stego-oversized-',
  );
  addTearDown(() async {
    if (await temporaryDirectory.exists()) {
      await temporaryDirectory.delete(recursive: true);
    }
  });
  try {
    final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
      credential: keyCredential,
      keyFileBytes: null,
      salt: Uint8List.fromList('text-stego-large!'.codeUnits),
      context: Uint8List.fromList('oversized-round-trip-v1'.codeUnits),
      memoryKib: 32,
      iterations: 1,
      parallelism: 1,
      outputLength: 32,
    );
    key = derived.key;
    encoder = CryptoNativeTextSteganography.createSession(
      key,
      profile: profile,
    );
    decoder = CryptoNativeTextSteganography.createSession(
      key,
      profile: profile,
    );
    key.dispose();
    key = null;
    final encoded = await _consumeEncode(
      encoder.startEncode(
        carriers: plan.select(carriers),
        payload: payload,
        bucket: TextSteganographyBucket.small,
      ),
    );
    final merged = plan.merge(carriers, encoded.carriers);
    final outputPath = '${temporaryDirectory.path}/encoded.txt';
    final writer = TextSteganographyFileOutputWriter(
      choosePath: () async => outputPath,
    );
    expect(await writer.save(merged), outputPath);
    const importer = StreamingTextSteganographyCarrierImporter();
    final imported = await importer.read(
      TextSteganographyCarrierImportRequest(
        path: outputPath,
        displayName: 'encoded.txt',
        declaredBytes: await File(outputPath).length(),
      ),
      cancellation: TextSteganographyCancellationSignal(),
    );
    final restoredPlan = await planner.plan(
      imported.carriers,
      profile: profile,
      oversizedCarrierCount: imported.oversizedCarrierCount,
      cancellation: TextSteganographyCancellationSignal(),
    );
    expect(restoredPlan.admittedIndices, plan.admittedIndices);
    final decoded = await _consumeDecode(
      decoder.startDecode(restoredPlan.select(imported.carriers)),
    );
    restored = decoded.payload;
    expect(
      requireNativeTextSteganographyPayload(restored)
          .equals(requireNativeTextSteganographyPayload(payload)),
      isTrue,
    );
  } finally {
    restored?.dispose();
    decoder?.dispose();
    encoder?.dispose();
    key?.dispose();
    payload.dispose();
    keyCredential.dispose();
  }
}

Future<TextSteganographyCarrierAdmissionPlan> _planOversizedTechnicalCarriers(
  List<String> carriers,
) async {
  const profile = TextSteganographyProfileId.technicalStatus;
  final inspection = CryptoNativeTextSteganography.inspectCarriers(<String>[
    ...carriers.sublist(0, 512),
    ...carriers.sublist(TextSteganographyProfile.maximumCarriers),
  ], profile);
  const required =
      (TextSteganographyProfile.probabilityAdmissionBits +
          TextSteganographyProfile.probabilityAdmissionSafetyBits) <<
      16;
  final prefixCapacity = inspection
      .take(512)
      .fold<int>(0, (total, value) => total + value);
  expect(prefixCapacity, lessThan(required));
  for (var start = 512; start < inspection.length; start += 512) {
    final trailingCapacity = inspection
        .skip(start)
        .take(512)
        .fold<int>(0, (total, value) => total + value);
    expect(trailingCapacity, greaterThanOrEqualTo(required));
  }
  const planner = DeterministicTextSteganographyCarrierAdmissionPlanner();
  final plan = await planner.plan(
    carriers,
    profile: profile,
    oversizedCarrierCount: 0,
    cancellation: TextSteganographyCancellationSignal(),
  );
  expect(
    plan.admittedIndices,
    List<int>.generate(
      TextSteganographyBucket.small.requiredCarriers,
      (index) => TextSteganographyProfile.maximumCarriers + index,
    ),
  );
  return plan;
}

Future<File> _runRealCarrierRoundTrip(String carrierPath) async {
  expect(CryptoNativeTextSteganography.isSupported, isTrue);
  final source = File(carrierPath);
  expect(await source.exists(), isTrue, reason: carrierPath);
  final temporaryDirectory = await Directory.systemTemp.createTemp(
    'cvt-text-stego-real-',
  );
  final outputPath = '${temporaryDirectory.path}/encoded.txt';
  addTearDown(() async {
    if (await temporaryDirectory.exists()) {
      await temporaryDirectory.delete(recursive: true);
    }
  });

  const importer = StreamingTextSteganographyCarrierImporter();
  const planner = DeterministicTextSteganographyCarrierAdmissionPlanner();
  final imported = await _import(importer, source);
  final encodePlan = await _admit(planner, imported);
  expect(
    encodePlan.admittedCount,
    greaterThanOrEqualTo(TextSteganographyBucket.medium.requiredCarriers),
  );

  final keyCredential = CryptoNative.createDisplayCredential(
    'real-carrier-round-trip-key',
  );
  final payload = NativeTextSteganographyPayloadHandle.adopt(
    CryptoNative.createDisplayCredential('红楼梦真实往返'),
  );
  CryptoNativeKeyHandle? key;
  TextSteganographySession? encoder;
  TextSteganographySession? decoder;
  TextSteganographyPayloadHandle? restored;
  try {
    final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
      credential: keyCredential,
      keyFileBytes: null,
      salt: Uint8List.fromList('text-stego-real!'.codeUnits),
      context: Uint8List.fromList('longform-real-round-trip-v1'.codeUnits),
      memoryKib: 32,
      iterations: 1,
      parallelism: 1,
      outputLength: 32,
    );
    key = derived.key;
    encoder = CryptoNativeTextSteganography.createSession(
      key,
      profile: _profile,
    );
    decoder = CryptoNativeTextSteganography.createSession(
      key,
      profile: _profile,
    );
    key.dispose();
    key = null;

    final encodeJob = encoder.startEncode(
      carriers: encodePlan.select(imported.carriers),
      payload: payload,
      bucket: TextSteganographyBucket.medium,
    );
    final encoded = await _consumeEncode(encodeJob);
    expect(encoded.bucket, TextSteganographyBucket.medium);
    expect(encoded.eligibleCarriers, encodePlan.admittedCount);
    final merged = encodePlan.merge(imported.carriers, encoded.carriers);

    final writer = TextSteganographyFileOutputWriter(
      choosePath: () async => outputPath,
    );
    expect(await writer.save(merged), outputPath);
    final saved = File(outputPath);
    final reimported = await _import(importer, saved);
    final decodePlan = await _admit(planner, reimported);
    expect(decodePlan.admittedIndices, encodePlan.admittedIndices);

    final decodeJob = decoder.startDecode(
      decodePlan.select(reimported.carriers),
    );
    final decoded = await _consumeDecode(decodeJob);
    restored = decoded.payload;
    expect(decoded.bucket, TextSteganographyBucket.medium);
    expect(
      requireNativeTextSteganographyPayload(restored)
          .equals(requireNativeTextSteganographyPayload(payload)),
      isTrue,
    );
    return saved;
  } finally {
    restored?.dispose();
    decoder?.dispose();
    encoder?.dispose();
    key?.dispose();
    payload.dispose();
    keyCredential.dispose();
  }
}

Future<TextSteganographyCarrierBatch> _import(
  StreamingTextSteganographyCarrierImporter importer,
  File file,
) async {
  return importer.read(
    TextSteganographyCarrierImportRequest(
      path: file.path,
      displayName: file.uri.pathSegments.last,
      declaredBytes: await file.length(),
    ),
    cancellation: TextSteganographyCancellationSignal(),
  );
}

Future<TextSteganographyCarrierAdmissionPlan> _admit(
  DeterministicTextSteganographyCarrierAdmissionPlanner planner,
  TextSteganographyCarrierBatch batch,
) {
  return planner.plan(
    batch.carriers,
    profile: _profile,
    oversizedCarrierCount: batch.oversizedCarrierCount,
    cancellation: TextSteganographyCancellationSignal(),
  );
}

Future<TextSteganographyEncodeResult> _consumeEncode(
  TextSteganographyEncodeJob job,
) async {
  try {
    await _waitForSuccess(job);
    return job.consume();
  } finally {
    job.dispose();
  }
}

Future<TextSteganographyDecodeResult> _consumeDecode(
  TextSteganographyDecodeJob job,
) async {
  try {
    await _waitForSuccess(job);
    return job.consume();
  } finally {
    job.dispose();
  }
}

Future<void> _waitForSuccess(TextSteganographyJob job) async {
  final stopwatch = Stopwatch()..start();
  while (stopwatch.elapsed < const Duration(seconds: 90)) {
    final snapshot = job.poll();
    if (snapshot.status == TextSteganographyJobStatus.succeeded) {
      return;
    }
    if (snapshot.status.isTerminal) {
      throw StateError(
        'Native job ended as ${snapshot.status.name} with '
        'code ${snapshot.errorCode}.',
      );
    }
    await Future<void>.delayed(const Duration(milliseconds: 2));
  }
  job.cancel();
  throw TimeoutException('Native real-carrier operation timed out.');
}
