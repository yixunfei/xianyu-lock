import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';

const int _mib = 1024 * 1024;

void registerFileCryptoWebPermanentFitTests() {
  group('File Crypto Web permanent fit', () {
    _registerStandardBoundary();
    _registerStrongBoundary();
    _registerExtremeBoundary();
    _registerResidentResourcesReduceTheCap();
    _registerImpossibleSelectionPerformsZeroRead();
    _registerDecryptInspectsOnlyThePrefix();
  });
}

void _registerStandardBoundary() {
  test(
    'File Crypto Web Standard permanent-fit boundary is exactly 40 MiB',
    () async {
      await _expectExactWebBoundary(
        strength: ToolboxCryptoStrength.standard,
        expectedMaximumBytes: 40 * _mib,
      );
    },
  );
}

void _registerStrongBoundary() {
  test(
    'File Crypto Web Strong permanent-fit boundary is exactly 30758229 bytes',
    () async {
      await _expectExactWebBoundary(
        strength: ToolboxCryptoStrength.strong,
        expectedMaximumBytes: 30758229,
      );
    },
  );
}

void _registerExtremeBoundary() {
  test(
    'File Crypto Web Extreme permanent-fit boundary is exactly 8 MiB',
    () async {
      await _expectExactWebBoundary(
        strength: ToolboxCryptoStrength.extreme,
        expectedMaximumBytes: 8 * _mib,
      );
    },
  );
}

void _registerResidentResourcesReduceTheCap() {
  test('resident output and key file reduce the Web cap exactly', () {
    final controller = _controller();
    final maximum = maximumFileCryptoWebSourceBytesForTesting(
      controller: controller,
      strength: ToolboxCryptoStrength.standard,
      formatMaximumBytes: ToolboxCryptoService.maxPlainBytes,
      residentOutputBytes: 6 * _mib,
      keyFileBytes: 1 * _mib,
    );

    // 320 - 64 MiB KDF - 16 MiB reserve - 6 MiB output -
    // (3 * 1 MiB key-file copies), divided across six source copies.
    expect(maximum, 77 * _mib ~/ 2);
    expect(maximum, 40370176);
  });
}

void _registerImpossibleSelectionPerformsZeroRead() {
  test(
    'permanently impossible known-KDF Web selection performs zero stream read',
    () async {
      final controller = _controller();
      final maximum = maximumFileCryptoWebSourceBytesForTesting(
        controller: controller,
        strength: ToolboxCryptoStrength.standard,
        formatMaximumBytes: ToolboxCryptoService.maxPlainBytes,
      );
      var listens = 0;
      var reads = 0;
      var requests = 0;
      var workers = 0;
      final stream = StreamController<List<int>>.broadcast(
        onListen: () {
          listens += 1;
        },
      );
      addTearDown(stream.close);

      await expectLater(
        readFileCryptoWebSourceForTesting(
          controller: controller,
          stream: stream.stream,
          declaredLength: maximum + 1,
          encrypting: true,
          strength: ToolboxCryptoStrength.standard,
          hooks: FileCryptoAdmissionHooksForTesting(
            onWebStreamRead: () => reads += 1,
            onRequestConstructed: () => requests += 1,
            onWorkerInvoked: () => workers += 1,
          ),
        ),
        throwsA(
          isA<ToolboxSecurityWorkResourceLimitException>().having(
            (error) => error.limit,
            'limit',
            ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
          ),
        ),
      );

      expect(listens, 0);
      expect(reads, 0);
      expect(requests, 0);
      expect(workers, 0);
      _expectIdle(controller);
    },
  );
}

void _registerDecryptInspectsOnlyThePrefix() {
  test('decrypt inspects only the prefix before rejecting the actual Extreme KDF cap', () async {
    final controller = _controller();
    final providerPrefix = _fileCryptoHeaderPrefix(
      ToolboxCryptoStrength.extreme,
    );
    var listens = 0;
    var resumes = 0;
    late StreamController<List<int>> stream;
    stream = StreamController<List<int>>(
      sync: true,
      onListen: () {
        listens += 1;
        stream.add(providerPrefix);
      },
      onResume: () {
        resumes += 1;
      },
    );
    addTearDown(stream.close);
    Uint8List? ownedPrefix;

    await expectLater(
      readFileCryptoWebSourceForTesting(
        controller: controller,
        stream: stream.stream,
        declaredLength: 8 * _mib + 1,
        encrypting: false,
        strength: ToolboxCryptoStrength.standard,
        hooks: FileCryptoAdmissionHooksForTesting(
          onWebOwnedChunk: (owned) => ownedPrefix = owned,
        ),
      ),
      throwsA(
        isA<ToolboxSecurityWorkResourceLimitException>().having(
          (error) => error.limit,
          'limit',
          ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
        ),
      ),
    );

    expect(listens, 1);
    expect(resumes, 0, reason: 'the full-read phase must never resume');
    expect(ownedPrefix, isNotNull);
    expect(ownedPrefix!, everyElement(0));
    expect(providerPrefix, everyElement(0));
    _expectIdle(controller);
  });
}

Future<void> _expectExactWebBoundary({
  required ToolboxCryptoStrength strength,
  required int expectedMaximumBytes,
}) async {
  final controller = _controller();
  final maximum = maximumFileCryptoWebSourceBytesForTesting(
    controller: controller,
    strength: strength,
    formatMaximumBytes: ToolboxCryptoService.maxPlainBytes,
  );
  expect(maximum, expectedMaximumBytes);

  final fits = buildFileCryptoWorkSpecForTesting(
    operationId: 'boundary-${strength.name}-fits',
    strength: strength,
    sourceLength: maximum,
    memoryFallback: true,
  );
  await scheduleFileCryptoOperationForTesting<void>(
    controller: controller,
    spec: fits,
    operation: () {},
  );

  final rejects = buildFileCryptoWorkSpecForTesting(
    operationId: 'boundary-${strength.name}-rejects',
    strength: strength,
    sourceLength: maximum + 1,
    memoryFallback: true,
  );
  expect(
    () => scheduleFileCryptoOperationForTesting<void>(
      controller: controller,
      spec: rejects,
      operation: () => fail('one byte past the cap must never run'),
    ),
    throwsA(
      isA<ToolboxSecurityWorkResourceLimitException>().having(
        (error) => error.limit,
        'limit',
        ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
      ),
    ),
  );
  _expectIdle(controller);
}

ToolboxSecurityWorkAdmissionController _controller() {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: 320 * _mib,
    memoryHardLaneCount: 1,
    totalCpuSlots: 1,
  );
}

void _expectIdle(ToolboxSecurityWorkAdmissionController controller) {
  expect(controller.queuedCount, 0);
  expect(controller.runningCount, 0);
  expect(controller.transientBytesInUse, 0);
  expect(controller.memoryHardBytesInUse, 0);
  expect(controller.memoryHardLanesInUse, 0);
  expect(controller.cpuSlotsInUse, 0);
}

Uint8List _fileCryptoHeaderPrefix(ToolboxCryptoStrength strength) {
  final prefix = Uint8List(
    ToolboxCryptoFileStreamService.headerInspectionBytes,
  );
  prefix.setRange(0, 8, 'CVFILE01'.codeUnits);
  prefix[8] = ToolboxCryptoFileStreamService.formatVersion;
  prefix[9] = switch (strength) {
    ToolboxCryptoStrength.standard => 0x01,
    ToolboxCryptoStrength.strong => 0x02,
    ToolboxCryptoStrength.extreme => 0x03,
  };
  return prefix;
}
