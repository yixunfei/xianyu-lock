@Tags(<String>['slow'])
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/creation/veracrypt_volume_layout.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/creation/veracrypt_create_worker.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/creation/veracrypt_hidden_volume_layout.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_crypto.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  _registerStreamingContainerTest();
  _registerFat32PlanningTest();
  _registerShortNameCasePlanningTest();
  _registerQuickFormatTest();
  _registerHiddenVolumeStreamingTest();
  _registerHiddenVolumeLayoutTest();
  _registerHiddenVolumeCreationValidationTest();
  _registerCancellationTest();
  _registerCreateWorkerTest();
  _registerNativeJobTest();
}

void _registerNativeJobTest() {
  test('native session jobs own credentials through completion and support XTS round trips', () async {
    final outer = createAutoDisposedNativeTestCredential('async operation');
    final reopen = outer.duplicate();
    addTearDown(reopen.dispose);
    final creation = createVeraCryptSessionAsync(
      credential: outer,
      keyFilePool: null,
      pim: 0,
      kdfId: 0,
      cipherChainId: 0,
      hiddenVolumeSize: 0,
      volumeSize: 65536,
      encryptedAreaStart: 131072,
      encryptedAreaLength: 65536,
      sectorSize: 512,
    );
    outer.dispose();
    final created = await creation;
    addTearDown(created.session.dispose);
    final opening = openVeraCryptSessionAsync(
      credential: reopen,
      keyFilePool: null,
      header: created.primaryHeader,
      pim: 0,
      kdfMask: 1,
      cipherChainMask: 1,
    );
    reopen.dispose();
    final opened = await opening;
    addTearDown(opened.session.dispose);
    expect(opened.metadata.volumeSize, 65536);
    final block = Uint8List(65536);
    await cryptVeraCryptNativeSessionAsync(
      created.session,
      block,
      dataUnitStart: 256,
      encrypt: true,
    );
    expect(block.any((value) => value != 0), isTrue);
    await cryptVeraCryptNativeSessionAsync(
      opened.session,
      block,
      dataUnitStart: 256,
      encrypt: false,
    );
    expect(block.every((value) => value == 0), isTrue);
  });

  test(
    'cancellation during header derivation drains before disposing leases',
    () async {
      final root = await Directory.systemTemp.createTemp('cvt-job-cancel-');
      addTearDown(() => root.delete(recursive: true));
      late VeraCryptCreateWorkerOperation operation;
      final stages = <ToolboxVeraCryptCreateStage>[];
      operation = await const VeraCryptCreateWorker().start(
        request: ToolboxVeraCryptCreateFileRequest(
          destinationPath: '${root.path}${Platform.pathSeparator}out.hc',
          totalSize: 8 * 1024 * 1024,
          credential: createAutoDisposedNativeTestCredential(
            'async cancellation',
          ),
          files: const [],
          pim: 1,
        ),
        onProgress: (progress) {
          stages.add(progress.stage);
          if (progress.stage ==
              ToolboxVeraCryptCreateStage.derivingPrimaryHeader) {
            Future<void>.delayed(Duration.zero, operation.cancel);
          }
        },
      );
      await expectLater(
        operation.result,
        throwsA(isA<ToolboxVeraCryptCreateCancelledException>()),
      );
      expect(
        stages,
        contains(ToolboxVeraCryptCreateStage.derivingPrimaryHeader),
      );
      expect(stages, isNot(contains(ToolboxVeraCryptCreateStage.committing)));
      expect(await root.list().toList(), isEmpty);
    },
  );
}

void _registerHiddenVolumeLayoutTest() {
  test('matches VeraCrypt hidden-volume reserve and offset rules', () {
    final outer = const VeraCryptVolumeLayoutPlanner().plan(
      containerSize: 8 * 1024 * 1024,
      files: const <ToolboxVeraCryptCreateFileSource>[],
    );
    const planner = VeraCryptHiddenVolumeLayoutPlanner();
    final small = planner.plan(
      outerPlan: outer,
      request: ToolboxVeraCryptHiddenVolumeCreateRequest(
        size: 1024 * 1024,
        credential: createAutoDisposedNativeTestCredential('hidden-small'),
        files: <ToolboxVeraCryptCreateFileSource>[],
      ),
    );
    expect(small.reservedEndArea, 4096);
    expect(small.encryptedAreaLength, 1024 * 1024 - 4096);
    expect(
      small.encryptedAreaStart,
      outer.containerSize - 128 * 1024 - 1024 * 1024,
    );
    final large = planner.plan(
      outerPlan: outer,
      request: ToolboxVeraCryptHiddenVolumeCreateRequest(
        size: 2 * 1024 * 1024,
        credential: createAutoDisposedNativeTestCredential('hidden-large'),
        files: <ToolboxVeraCryptCreateFileSource>[],
      ),
    );
    expect(large.reservedEndArea, 128 * 1024);
    expect(large.encryptedAreaLength, 2 * 1024 * 1024 - 128 * 1024);
  });
}

void _registerHiddenVolumeStreamingTest() {
  test(
    'creates and auto-unlocks independent outer and hidden volumes',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt_veracrypt_hidden_create_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      final outerPayload = Uint8List.fromList(utf8.encode('outer decoy'));
      final hiddenPayload = Uint8List.fromList(utf8.encode('hidden secret'));
      final separator = Platform.pathSeparator;
      final outerSource = File('${directory.path}${separator}outer.txt');
      final hiddenSource = File('${directory.path}${separator}hidden.txt');
      await outerSource.writeAsBytes(outerPayload, flush: true);
      await hiddenSource.writeAsBytes(hiddenPayload, flush: true);
      final destination = '${directory.path}${separator}hidden-volume.hc';
      final service = ToolboxVeraCryptService();

      final result = await service.createContainerFile(
        request: ToolboxVeraCryptCreateFileRequest(
          destinationPath: destination,
          totalSize: 32 * 1024 * 1024,
          credential: createAutoDisposedNativeTestCredential('outer-password'),
          files: <ToolboxVeraCryptCreateFileSource>[
            _sourceDescriptor(outerSource, 'decoy.txt', outerPayload),
          ],
          cipherChain: ToolboxVeraCryptCipherChain.aesTwofishSerpent,
          pim: 1,
          hiddenVolume: ToolboxVeraCryptHiddenVolumeCreateRequest(
            size: 8 * 1024 * 1024,
            credential: createAutoDisposedNativeTestCredential(
              'hidden-password',
            ),
            files: <ToolboxVeraCryptCreateFileSource>[
              _sourceDescriptor(hiddenSource, 'secret.txt', hiddenPayload),
            ],
            cipherChain: ToolboxVeraCryptCipherChain.serpent,
            pim: 1,
          ),
        ),
      );

      expect(result.hiddenVolume, isNotNull);
      expect(result.hiddenVolume!.requestedSize, 8 * 1024 * 1024);
      expect(result.hiddenVolume!.files.single.storedName, 'secret.txt');
      await _expectAutoOpenedFile(
        service: service,
        container: File(destination),
        credential: createAutoDisposedNativeTestCredential('outer-password'),
        target: ToolboxVeraCryptVolumeTarget.normal,
        name: 'decoy.txt',
        payload: outerPayload,
      );
      await _expectAutoOpenedFile(
        service: service,
        container: File(destination),
        credential: createAutoDisposedNativeTestCredential('hidden-password'),
        target: ToolboxVeraCryptVolumeTarget.hidden,
        name: 'secret.txt',
        payload: hiddenPayload,
      );
      final wrong = await service.openAutoSession(
        file: File(destination),
        credential: createAutoDisposedNativeTestCredential('wrong-password'),
        pim: 1,
      );
      expect(wrong.success, isFalse);
      expect(
        wrong.headerUnlockResult.headerWindowKind,
        ToolboxVeraCryptHeaderWindowKind.primary,
      );

      await _expectBackupHeaderFallbacks(
        service: service,
        container: File(destination),
      );
    },
  );
}

Future<void> _expectBackupHeaderFallbacks({
  required ToolboxVeraCryptService service,
  required File container,
}) async {
  final corrupted = await container.readAsBytes();
  corrupted.fillRange(0, 512, 0xa5);
  corrupted.fillRange(64 * 1024, 64 * 1024 + 512, 0x5a);
  await container.writeAsBytes(corrupted, flush: true);
  final outerBackup = await service.openAutoSession(
    file: container,
    credential: createAutoDisposedNativeTestCredential('outer-password'),
    pim: 1,
  );
  expect(outerBackup.success, isTrue);
  expect(
    outerBackup.headerUnlockResult.headerWindowKind,
    ToolboxVeraCryptHeaderWindowKind.backup,
  );
  await outerBackup.session!.close();
  final hiddenBackup = await service.openAutoSession(
    file: container,
    credential: createAutoDisposedNativeTestCredential('hidden-password'),
    pim: 1,
  );
  expect(hiddenBackup.success, isTrue);
  expect(
    hiddenBackup.headerUnlockResult.headerWindowKind,
    ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate,
  );
  await hiddenBackup.session!.close();
}

void _registerHiddenVolumeCreationValidationTest() {
  test(
    'hidden creation requires full format and distinct credentials',
    () async {
      final quickFormatRequest = ToolboxVeraCryptCreateFileRequest(
        destinationPath: 'unused.hc',
        totalSize: 8 * 1024 * 1024,
        credential: createAutoDisposedNativeTestCredential('outer'),
        files: const <ToolboxVeraCryptCreateFileSource>[],
        format: ToolboxVeraCryptCreateFormat.quick,
        pim: 1,
        hiddenVolume: ToolboxVeraCryptHiddenVolumeCreateRequest(
          size: 2 * 1024 * 1024,
          credential: createAutoDisposedNativeTestCredential('hidden'),
          files: <ToolboxVeraCryptCreateFileSource>[],
          pim: 1,
        ),
      );
      await expectLater(
        ToolboxVeraCryptService().createContainerFile(
          request: quickFormatRequest,
        ),
        throwsA(
          isA<ArgumentError>()
              .having((error) => error.name, 'name', 'format')
              .having(
                (error) => error.invalidValue,
                'invalidValue',
                ToolboxVeraCryptCreateFormat.quick,
              )
              .having(
                (error) => error.toString(),
                'message',
                contains(
                  'hidden volumes require full outer-volume randomization',
                ),
              ),
        ),
      );

      final outerCredential = createAutoDisposedNativeTestCredential('same');
      final hiddenCredential = createAutoDisposedNativeTestCredential('same');
      final hiddenHandle = hiddenCredential.handleForNativePlatformUse;
      final sameCredentialRequest = ToolboxVeraCryptCreateFileRequest(
        destinationPath: 'unused.hc',
        totalSize: 8 * 1024 * 1024,
        credential: outerCredential,
        files: const <ToolboxVeraCryptCreateFileSource>[],
        pim: 1,
        hiddenVolume: ToolboxVeraCryptHiddenVolumeCreateRequest(
          size: 2 * 1024 * 1024,
          credential: hiddenCredential,
          files: <ToolboxVeraCryptCreateFileSource>[],
          pim: 1,
        ),
      );
      await expectLater(
        ToolboxVeraCryptService().createContainerFile(
          request: sameCredentialRequest,
        ),
        throwsA(
          isA<ArgumentError>()
              .having((error) => error.invalidValue, 'invalidValue', isNull)
              .having(
                (error) => error.toString(),
                'message',
                allOf(
                  contains('hiddenVolume.credential'),
                  isNot(contains(hiddenHandle.toString())),
                ),
              ),
        ),
      );
    },
  );
}

ToolboxVeraCryptCreateFileSource _sourceDescriptor(
  File file,
  String name,
  Uint8List payload,
) {
  return ToolboxVeraCryptCreateFileSource(
    path: file.absolute.path,
    name: name,
    size: payload.length,
    expectedSha256: Uint8List.fromList(sha256.convert(payload).bytes),
  );
}

Future<void> _expectAutoOpenedFile({
  required ToolboxVeraCryptService service,
  required File container,
  required CryptoNativeCredentialHandle credential,
  required ToolboxVeraCryptVolumeTarget target,
  required String name,
  required Uint8List payload,
}) async {
  final opened = await service.openAutoSession(
    file: container,
    credential: credential,
    pim: 1,
  );
  expect(opened.success, isTrue);
  expect(opened.headerUnlockResult.headerWindowKind.volumeTarget, target);
  final session = opened.session!;
  try {
    final volume = await session.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final entry = root.entries.singleWhere((item) => item.displayName == name);
    expect((await volume.readFile(entry: entry)).bytes, payload);
  } finally {
    await session.close();
  }
}

void _registerStreamingContainerTest() {
  test(
    'streams a fixed-size VeraCrypt FAT container without returning bytes',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt_veracrypt_stream_create_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      final payload = Uint8List.fromList(utf8.encode('streamed payload'));
      final source = File(
        '${directory.path}${Platform.pathSeparator}source.txt',
      );
      await source.writeAsBytes(payload, flush: true);
      final destination =
          '${directory.path}${Platform.pathSeparator}fixed-size.hc';
      final progress = <ToolboxVeraCryptCreateStage>[];
      final service = ToolboxVeraCryptService();

      final result = await service.createContainerFile(
        request: ToolboxVeraCryptCreateFileRequest(
          destinationPath: destination,
          totalSize: 8 * 1024 * 1024,
          credential: createAutoDisposedNativeTestCredential(
            'streaming create',
          ),
          files: <ToolboxVeraCryptCreateFileSource>[
            ToolboxVeraCryptCreateFileSource(
              path: source.path,
              name: 'Long document name.txt',
              size: payload.length,
              expectedSha256: Uint8List.fromList(sha256.convert(payload).bytes),
            ),
          ],
          pim: 1,
        ),
        onProgress: (event) => progress.add(event.stage),
      );

      expect(result.path, destination);
      expect(result.containerSize, 8 * 1024 * 1024);
      expect(await File(destination).length(), result.containerSize);
      expect(
        progress,
        contains(ToolboxVeraCryptCreateStage.randomizingFreeSpace),
      );
      expect(progress.last, ToolboxVeraCryptCreateStage.completed);

      final opened = await service.openSession(
        file: File(destination),
        credential: createAutoDisposedNativeTestCredential('streaming create'),
        pim: 1,
      );
      expect(opened.success, isTrue);
      final session = opened.session!;
      addTearDown(session.close);
      final volume = await session.openFat32Volume();
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      final entry = root.entries.single;
      expect(entry.displayName, 'Long document name.txt');
      expect((await volume.readFile(entry: entry)).bytes, payload);
    },
  );
}

void _registerFat32PlanningTest() {
  test('plans FAT32 from the requested final container capacity', () {
    final plan = const VeraCryptVolumeLayoutPlanner().plan(
      containerSize: 3 * 1024 * 1024 * 1024,
      files: const <ToolboxVeraCryptCreateFileSource>[],
    );

    expect(plan.containerSize, 3 * 1024 * 1024 * 1024);
    expect(plan.fatType, ToolboxVeraCryptFatType.fat32);
    expect(plan.encryptedAreaLength, plan.containerSize - 256 * 1024);
    expect(plan.usableBytes, greaterThan(2 * 1024 * 1024 * 1024));
  });
}

void _registerShortNameCasePlanningTest() {
  test(
    'preserves representable short-name case and uses LFN for mixed case',
    () {
      final plan = const VeraCryptVolumeLayoutPlanner().plan(
        containerSize: 8 * 1024 * 1024,
        files: <ToolboxVeraCryptCreateFileSource>[
          ToolboxVeraCryptCreateFileSource(
            path: 'lowercase-source',
            name: 'external.pdf',
            size: 0,
            expectedSha256: Uint8List(32),
          ),
          ToolboxVeraCryptCreateFileSource(
            path: 'mixed-source',
            name: 'Mixed.txt',
            size: 0,
            expectedSha256: Uint8List(32),
          ),
        ],
      );

      expect(plan.files[0].longName, isEmpty);
      expect(plan.files[0].shortNameCaseInfo, 0x18);
      expect(plan.files[1].longName, 'Mixed.txt');
      expect(plan.files[1].shortNameCaseInfo, 0);
    },
  );
}

void _registerQuickFormatTest() {
  test('quick format leaves uninitialized free sectors sparse', () async {
    final directory = await Directory.systemTemp.createTemp(
      'cvt_veracrypt_quick_create_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final destination =
        '${directory.path}${Platform.pathSeparator}quick-format.hc';

    await ToolboxVeraCryptService().createContainerFile(
      request: ToolboxVeraCryptCreateFileRequest(
        destinationPath: destination,
        totalSize: 8 * 1024 * 1024,
        credential: createAutoDisposedNativeTestCredential('quick format'),
        files: const <ToolboxVeraCryptCreateFileSource>[],
        format: ToolboxVeraCryptCreateFormat.quick,
        pim: 1,
      ),
    );

    final reader = await File(destination).open(mode: FileMode.read);
    addTearDown(reader.close);
    await reader.setPosition(4 * 1024 * 1024);
    final freeSector = await reader.read(512);
    expect(freeSector, everyElement(0));
  });
}

void _registerCancellationTest() {
  test('full format cancellation removes pending output', () async {
    final directory = await Directory.systemTemp.createTemp(
      'cvt_veracrypt_cancel_create_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final destination = '${directory.path}${Platform.pathSeparator}cancel.hc';
    final cancellation = ToolboxVeraCryptCreateCancellationToken();

    await expectLater(
      ToolboxVeraCryptService().createContainerFile(
        request: ToolboxVeraCryptCreateFileRequest(
          destinationPath: destination,
          totalSize: 64 * 1024 * 1024,
          credential: createAutoDisposedNativeTestCredential('cancel format'),
          files: const <ToolboxVeraCryptCreateFileSource>[],
          pim: 1,
        ),
        cancellationToken: cancellation,
        onProgress: (progress) {
          if (progress.stage ==
              ToolboxVeraCryptCreateStage.randomizingFreeSpace) {
            cancellation.cancel();
          }
        },
      ),
      throwsA(isA<ToolboxVeraCryptCreateCancelledException>()),
    );
    expect(await File(destination).exists(), isFalse);
    expect(
      await directory
          .list(followLinks: false)
          .where((entry) => entry.path.endsWith('.partial'))
          .isEmpty,
      isTrue,
    );
  });
}

void _registerCreateWorkerTest() {
  test(
    'cancelled worker drains before returning and removes its pending output',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt_worker_cancel_',
      );
      addTearDown(() => directory.delete(recursive: true));
      final credential = createAutoDisposedNativeTestCredential(
        'worker cancellation',
      );
      final destination = '${directory.path}${Platform.pathSeparator}cancel.hc';
      final operation = await const VeraCryptCreateWorker().start(
        request: ToolboxVeraCryptCreateFileRequest(
          destinationPath: destination,
          totalSize: 32 * 1024 * 1024,
          credential: credential,
          files: [],
          pim: 1,
        ),
      );
      credential.dispose(); // Worker owns a duplicate until it exits.
      operation.cancel();
      await expectLater(
        operation.result,
        throwsA(isA<ToolboxVeraCryptCreateCancelledException>()),
      );
      expect(await directory.list().toList(), isEmpty);
    },
  );
  test(
    'create worker reports progress and returns only file metadata',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt_veracrypt_create_worker_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      final destination = '${directory.path}${Platform.pathSeparator}worker.hc';
      final progress = <ToolboxVeraCryptCreateProgress>[];
      final operation = await const VeraCryptCreateWorker().start(
        request: ToolboxVeraCryptCreateFileRequest(
          destinationPath: destination,
          totalSize: 8 * 1024 * 1024,
          credential: createAutoDisposedNativeTestCredential('worker create'),
          files: const <ToolboxVeraCryptCreateFileSource>[],
          format: ToolboxVeraCryptCreateFormat.quick,
          pim: 1,
        ),
        onProgress: progress.add,
      );

      final result = await operation.result;
      expect(result.path, destination);
      expect(result.containerSize, 8 * 1024 * 1024);
      expect(progress.last.stage, ToolboxVeraCryptCreateStage.completed);
    },
  );
}
