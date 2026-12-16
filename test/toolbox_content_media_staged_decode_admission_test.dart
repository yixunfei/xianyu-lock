import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_content_media_codec_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

late ToolboxContentMediaCodecService service;
late ToolboxContentMediaEncodeResult encoded;
late ToolboxContentMediaDecodeDescriptor standardDescriptor;

void main() {
  group('Content Media staged decode admission', () {
    setUpAll(() {
      service = ToolboxContentMediaCodecService();
      encoded = service.encryptToPngImage(
        plainBytes: Uint8List.fromList(utf8.encode('staged secret')),
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: createAutoDisposedNativeTestCredential('staged-passphrase'),
        minimumImageWidth: 64,
        minimumImageHeight: 64,
      );
      standardDescriptor = service.inspectMediaForDecode(
        mediaBytes: encoded.bytes,
        extension: 'png',
      );
    });

    _registerCodecInspectionIsCPUOnlyAndDecryptsOnlyInStageTwo();

    _registerNativeMaximumCarrierCountsTheThirdComputeCopyAndRejectsBeforeWorker();

    _registerSmallActualExtremeDescriptorFitsThe320MiBWebBudget();

    _registerContentMediaDecodeConsumerKeyFileCapRejectsCapPlusOneBeforeWorker();

    _registerDescriptorKDFMismatchFailsBeforeAdmissionOrWorkerWork();

    _registerRetiredWebCodecWorkspaceIsCountedAndCanFailClosed();
  });
}

void _registerCodecInspectionIsCPUOnlyAndDecryptsOnlyInStageTwo() {
  test('codec inspection is CPU-only and decrypts only in stage two', () {
    final extraction = buildContentMediaDecodeExtractionWorkSpecForTesting(
      operationId: 'content-stage-one',
      mediaBytes: encoded.bytes,
      webRuntime: true,
      extension: 'png',
    );
    expect(extraction.memoryHardBytes, 0);
    expect(extraction.cpuSlots, 1);
    expect(
      standardDescriptor.kdfMemoryBytes,
      ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
    );

    final decoded = service.decryptDecodeDescriptor(
      descriptor: standardDescriptor,
      credential: createAutoDisposedNativeTestCredential('staged-passphrase'),
    );
    expect(utf8.decode(decoded.plainBytes), 'staged secret');
    expect(decoded.envelopeSha256, encoded.envelopeSha256);
  });
}

void
_registerNativeMaximumCarrierCountsTheThirdComputeCopyAndRejectsBeforeWorker() {
  test('native maximum carrier counts the third compute copy and rejects before worker', () {
    final carrier = _maximumBoundaryPngCarrier();
    addTearDown(() => carrier.fillRange(0, carrier.length, 0));
    final web = buildContentMediaDecodeExtractionWorkSpecForTesting(
      operationId: 'content-stage-one-web-boundary',
      mediaBytes: carrier,
      webRuntime: true,
      extension: 'png',
    );
    final native = buildContentMediaDecodeExtractionWorkSpecForTesting(
      operationId: 'content-stage-one-native-boundary',
      mediaBytes: carrier,
      webRuntime: false,
      extension: 'png',
    );
    expect(
      native.estimatedAdditionalPeakBytes - web.estimatedAdditionalPeakBytes,
      carrier.length,
    );
    expect(web.estimatedAdditionalPeakBytes, lessThanOrEqualTo(320 * _mib));
    expect(native.estimatedAdditionalPeakBytes, greaterThan(320 * _mib));

    final controller = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 320 * _mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    var workerCalls = 0;
    expect(
      () =>
          controller.schedule<void>(spec: native, body: () => workerCalls += 1),
      throwsA(isA<ToolboxSecurityWorkResourceLimitException>()),
    );
    expect(workerCalls, 0);
  });
}

void _registerSmallActualExtremeDescriptorFitsThe320MiBWebBudget() {
  test('small actual Extreme descriptor fits the 320 MiB Web budget', () async {
    final descriptor = _descriptorWithStrength(
      standardDescriptor,
      ToolboxCryptoStrength.extreme,
    );
    final spec = buildContentMediaDecodeKdfWorkSpecForTesting(
      operationId: 'content-web-extreme-fit',
      descriptor: descriptor,
      webRuntime: true,
    );
    expect(
      spec.memoryHardBytes,
      ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes,
    );
    expect(spec.estimatedAdditionalPeakBytes, lessThanOrEqualTo(320 * _mib));

    final controller = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 320 * _mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    var workerCalls = 0;
    await controller.schedule<void>(spec: spec, body: () => workerCalls += 1);
    expect(workerCalls, 1);
  });
}

void
_registerContentMediaDecodeConsumerKeyFileCapRejectsCapPlusOneBeforeWorker() {
  test('Content Media decode consumer key-file cap rejects cap plus one before worker', () {
    const cap = ToolboxCryptoService.maxKeyFileBytes;
    final accepted = buildContentMediaDecodeKdfWorkSpecForTesting(
      operationId: 'content-key-cap',
      descriptor: standardDescriptor,
      keyFileBytes: cap,
      webRuntime: true,
    );
    expect(accepted.cpuSlots, 1);

    final controller = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 320 * _mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    var workerCalls = 0;
    expect(() {
      final spec = buildContentMediaDecodeKdfWorkSpecForTesting(
        operationId: 'content-key-over-cap',
        descriptor: standardDescriptor,
        keyFileBytes: cap + 1,
        webRuntime: true,
      );
      unawaited(
        controller.schedule<void>(spec: spec, body: () => workerCalls += 1),
      );
    }, throwsA(isA<ToolboxContentMediaException>()));
    expect(workerCalls, 0);
    expect(controller.runningCount, 0);
    expect(controller.queuedCount, 0);
  });
}

void _registerDescriptorKDFMismatchFailsBeforeAdmissionOrWorkerWork() {
  test('descriptor KDF mismatch fails before admission or worker work', () {
    final extreme = _descriptorWithStrength(
      standardDescriptor,
      ToolboxCryptoStrength.extreme,
    );
    final malicious = _copyDescriptor(
      extreme,
      kdfMemoryKib: ToolboxCryptoStrength.standard.argon2MemoryKib,
      kdfParallelism: ToolboxCryptoStrength.standard.argon2Parallelism,
      kdfMemoryBytes: ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
    );
    var workerCalls = 0;

    expect(() {
      final spec = buildContentMediaDecodeKdfWorkSpecForTesting(
        operationId: 'content-malicious-kdf',
        descriptor: malicious,
        webRuntime: true,
      );
      final controller = ToolboxSecurityWorkAdmissionController(
        totalTransientBudgetBytes: 320 * _mib,
        memoryHardLaneCount: 1,
        totalCpuSlots: 1,
      );
      controller.schedule<void>(spec: spec, body: () => workerCalls += 1);
    }, throwsA(isA<ToolboxContentMediaException>()));
    expect(workerCalls, 0);
  });
}

void _registerRetiredWebCodecWorkspaceIsCountedAndCanFailClosed() {
  test('retired Web codec workspace is counted and can fail closed', () {
    final extreme = _descriptorWithStrength(
      standardDescriptor,
      ToolboxCryptoStrength.extreme,
    );
    const width = 4096;
    const height = ToolboxContentMediaCodecService.maxImagePixels ~/ width;
    final workset = ToolboxContentMediaCodecService.estimatePngWorkingSet(
      encodedBytes: extreme.mediaBytes,
      width: width,
      height: height,
      kdfWorkingMemoryBytes:
          ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
    );
    final codecHeavy = _copyDescriptor(
      extreme,
      imageWidth: width,
      imageHeight: height,
      stageOneWorkingSetBytes: workset.mediaPhaseBytes,
      stageOneCodecBytes: workset.codecBytes,
    );
    final spec = buildContentMediaDecodeKdfWorkSpecForTesting(
      operationId: 'content-web-codec-residue',
      descriptor: codecHeavy,
      webRuntime: true,
    );
    expect(spec.estimatedAdditionalPeakBytes, greaterThan(320 * _mib));

    final controller = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 320 * _mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    var workerCalls = 0;
    expect(
      () => controller.schedule<void>(spec: spec, body: () => workerCalls += 1),
      throwsA(isA<ToolboxSecurityWorkResourceLimitException>()),
    );
    expect(workerCalls, 0);
  });
}

const int _mib = 1024 * 1024;

Uint8List _maximumBoundaryPngCarrier() {
  final bytes = Uint8List(ToolboxContentMediaCodecService.maxEncodedMediaBytes);
  bytes.setRange(0, 8, const <int>[137, 80, 78, 71, 13, 10, 26, 10]);
  final header = ByteData.sublistView(bytes);
  header.setUint32(8, 13, Endian.big);
  bytes.setRange(12, 16, ascii.encode('IHDR'));
  header.setUint32(16, 2048, Endian.big);
  header.setUint32(20, 1024, Endian.big);
  return bytes;
}

ToolboxContentMediaDecodeDescriptor _descriptorWithStrength(
  ToolboxContentMediaDecodeDescriptor source,
  ToolboxCryptoStrength strength,
) {
  final envelope = Uint8List.fromList(source.envelopeBytes);
  const kdfOffset = 9; // CVTENC01 (8 bytes) + version (1 byte).
  _writeUint32(envelope, kdfOffset, strength.argon2MemoryKib);
  _writeUint32(envelope, kdfOffset + 4, strength.argon2Iterations);
  _writeUint32(envelope, kdfOffset + 8, strength.argon2Parallelism);
  return _copyDescriptor(
    source,
    envelopeBytes: envelope,
    envelopeSha256: crypto.sha256.convert(envelope).toString(),
    kdfMemoryKib: strength.argon2MemoryKib,
    kdfIterations: strength.argon2Iterations,
    kdfParallelism: strength.argon2Parallelism,
    kdfMemoryBytes: strength.argon2WorkingMemoryBytes,
  );
}

ToolboxContentMediaDecodeDescriptor _copyDescriptor(
  ToolboxContentMediaDecodeDescriptor source, {
  Uint8List? envelopeBytes,
  String? envelopeSha256,
  int? kdfMemoryKib,
  int? kdfIterations,
  int? kdfParallelism,
  int? kdfMemoryBytes,
  int? stageOneWorkingSetBytes,
  int? stageOneCodecBytes,
  int? imageWidth,
  int? imageHeight,
}) {
  return ToolboxContentMediaDecodeDescriptor(
    format: source.format,
    mediaBytes: source.mediaBytes,
    envelopeBytes: envelopeBytes ?? source.envelopeBytes,
    envelopeSha256: envelopeSha256 ?? source.envelopeSha256,
    kdfMemoryKib: kdfMemoryKib ?? source.kdfMemoryKib,
    kdfIterations: kdfIterations ?? source.kdfIterations,
    kdfParallelism: kdfParallelism ?? source.kdfParallelism,
    kdfMemoryBytes: kdfMemoryBytes ?? source.kdfMemoryBytes,
    stageOneWorkingSetBytes:
        stageOneWorkingSetBytes ?? source.stageOneWorkingSetBytes,
    stageOneCodecBytes: stageOneCodecBytes ?? source.stageOneCodecBytes,
    imageWidth: imageWidth ?? source.imageWidth,
    imageHeight: imageHeight ?? source.imageHeight,
  );
}

void _writeUint32(Uint8List bytes, int offset, int value) {
  bytes[offset] = (value >> 24) & 255;
  bytes[offset + 1] = (value >> 16) & 255;
  bytes[offset + 2] = (value >> 8) & 255;
  bytes[offset + 3] = value & 255;
}
