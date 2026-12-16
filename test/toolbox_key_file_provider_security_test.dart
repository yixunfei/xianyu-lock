import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerKeyFileInputWipeClearsOwnedBytesAndPrivateDigestBytes();

  group('shared single-file provider ownership', () {
    _registerHostileSingleFileNameWipesResidentBytesBeforeProviderRead();
  });

  group('provider-controlled key-file materialization', () {
    _registerUsesActualBytesAndIgnoresMaliciousReportedSizes();

    _registerRejectsCountBeforeReadingAndWipesProviderBytes();

    _registerRejectsUTF8OverflowAndMalformedUnicodeBeforeReading();

    _registerActualAggregateOverflowWipesRawAndPriorOwnedEntries();

    _registerMidStreamProviderFailureWipesChunksAndPriorEntries();

    _registerCancellationWipesProviderBytesAndMaterializedEntries();

    _registerPreCancellationSubscribesToNoProviderStream();

    _registerBoundedBytesWinWithoutSubscribingToASecondStreamSource();

    _registerCancellationFutureRacesAStalledMoveNextWithoutIdleDelay();

    _registerAChunkCompletingAfterCancellationIsStillWiped();

    _registerStalledProviderHasBoundedIdleAndCleanupWaits();

    _registerProviderEventBudgetRejectsNonProgressChunkFloods();
  });

  group('purpose-bound key-file picker orchestration', () {
    _registerInactiveReturnWaitsForResumeBeforeReadingProviderBytes();

    _registerUnfocusedReturnWaitsForTheSameViewToRefocus();

    _registerHiddenBoundaryRejectsAndWipesALatePickerResult();

    _registerAReplacementPickerRevokesAndWipesTheFirstLateResult();

    _registerPickerDeadlineIsBoundedAndWipesItsEventualByteResult();
  });

  group('key-file service boundary and bundle preflight', () {
    _registerStrictlyBoundsNamesBeforeInputCopies();

    _registerComputesExactBundleSizeBeforeAllocation();

    _registerRejectsCountAndMetadataBeforeBundleAllocation();

    _registerAccepts8MiBRawAggregateButRejectsAnAdditionalKey();

    _registerRejectsMutableInputChangesBeforeBundleAllocation();

    _registerStegoBundleHashesTheExactCanonicalTranscript();

    _registerStegoCaseOnlyNameTiesUseADeterministicTotalOrder();
  });
}

void _registerKeyFileInputWipeClearsOwnedBytesAndPrivateDigestBytes() {
  test('key-file input wipe clears owned bytes and private digest bytes', () {
    final source = _bytes(32, 0x17);
    final input = ToolboxCryptoKeyFileInput(name: 'wipe.key', bytes: source);
    source.fillRange(0, source.length, 0);

    input.wipe();
    final digestBytes = input.copySha256Bytes();
    addTearDown(() => digestBytes.fillRange(0, digestBytes.length, 0));

    expect(input.bytes, everyElement(0));
    expect(digestBytes, everyElement(0));
  });
}

void _registerHostileSingleFileNameWipesResidentBytesBeforeProviderRead() {
  test(
    'hostile single-file name wipes resident bytes before provider read',
    () async {
      final hostileNames = <String>[
        'bidi\u202Egnp.bin',
        'control\u0085.bin',
        String.fromCharCode(0xd800),
      ];
      for (final name in hostileNames) {
        final providerBytes = _bytes(32, 0x19);
        var streamListens = 0;
        final stream = Stream<List<int>>.multi((controller) {
          streamListens += 1;
          controller.close();
        });
        await expectLater(
          materializeCryptoPickedFileForTesting(
            PlatformFile(
              name: name,
              size: providerBytes.length,
              bytes: providerBytes,
              readStream: stream,
            ),
            maxBytes: 64,
          ),
          throwsA(isA<ToolboxCryptoException>()),
        );
        expect(streamListens, 0, reason: name);
        expect(providerBytes, everyElement(0), reason: name);
      }
    },
  );
}

void _registerUsesActualBytesAndIgnoresMaliciousReportedSizes() {
  test('uses actual bytes and ignores malicious reported sizes', () async {
    final underreported = _bytes(32, 0x21);
    final overreported = _bytes(32, 0x31);
    final entries = await materializeCryptoKeyFileInputsForTesting(
      <PlatformFile>[
        PlatformFile(name: 'underreported.key', size: 1, bytes: underreported),
        PlatformFile(
          name: 'overreported.key',
          size: ToolboxCryptoService.maxKeyFileBytes * 4,
          bytes: overreported,
        ),
      ],
      maximumCombinedBytes: 64,
    );
    addTearDown(() => _wipeInputs(entries));

    expect(entries, hasLength(2));
    expect(entries[0].bytes, isNot(everyElement(0)));
    expect(entries[1].bytes, isNot(everyElement(0)));
    expect(underreported, everyElement(0));
    expect(overreported, everyElement(0));
  });
}

void _registerRejectsCountBeforeReadingAndWipesProviderBytes() {
  test('rejects count before reading and wipes provider bytes', () async {
    var materialized = 0;
    final buffers = <Uint8List>[
      for (
        var index = 0;
        index < ToolboxCryptoService.maxCombinedKeyFileCount + 1;
        index += 1
      )
        _bytes(32, index),
    ];
    final files = <PlatformFile>[
      for (var index = 0; index < buffers.length; index += 1)
        PlatformFile(name: 'entry_$index.key', size: 1, bytes: buffers[index]),
    ];

    await expectLater(
      materializeCryptoKeyFileInputsForTesting(
        files,
        onEntryMaterialized: (_) => materialized += 1,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    expect(materialized, 0);
    for (final buffer in buffers) {
      expect(buffer, everyElement(0));
    }
  });
}

void _registerRejectsUTF8OverflowAndMalformedUnicodeBeforeReading() {
  test('rejects UTF-8 overflow and malformed Unicode before reading', () async {
    for (final invalidName in <String>[
      List<String>.filled(128, '\u00e9').join(),
      String.fromCharCode(0xd800),
    ]) {
      final providerBytes = _bytes(32, 0x41);
      await expectLater(
        materializeCryptoKeyFileInputsForTesting(<PlatformFile>[
          PlatformFile(name: invalidName, size: 1, bytes: providerBytes),
        ]),
        throwsA(isA<ToolboxCryptoException>()),
      );
      expect(providerBytes, everyElement(0));
    }
  });
}

void _registerActualAggregateOverflowWipesRawAndPriorOwnedEntries() {
  test('actual aggregate overflow wipes raw and prior owned entries', () async {
    final firstProviderBytes = _bytes(40, 0x51);
    final secondProviderBytes = _bytes(40, 0x61);
    final materialized = <ToolboxCryptoKeyFileInput>[];

    await expectLater(
      materializeCryptoKeyFileInputsForTesting(
        <PlatformFile>[
          PlatformFile(name: 'first.key', size: 1, bytes: firstProviderBytes),
          PlatformFile(name: 'second.key', size: 1, bytes: secondProviderBytes),
        ],
        maximumCombinedBytes: 64,
        onEntryMaterialized: materialized.add,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    expect(materialized, hasLength(1));
    expect(materialized.single.bytes, everyElement(0));
    expect(firstProviderBytes, everyElement(0));
    expect(secondProviderBytes, everyElement(0));
  });
}

void _registerMidStreamProviderFailureWipesChunksAndPriorEntries() {
  test('mid-stream provider failure wipes chunks and prior entries', () async {
    final firstProviderBytes = _bytes(32, 0x71);
    final failingChunk = _bytes(32, 0x81);
    final materialized = <ToolboxCryptoKeyFileInput>[];
    late StreamController<List<int>> controller;
    controller = StreamController<List<int>>(
      onListen: () {
        controller.add(failingChunk);
        controller.addError(StateError('provider stream failed'));
        unawaited(controller.close());
      },
    );

    await expectLater(
      materializeCryptoKeyFileInputsForTesting(<PlatformFile>[
        PlatformFile(name: 'first.key', size: 1, bytes: firstProviderBytes),
        PlatformFile(
          name: 'failing.key',
          size: 1,
          readStream: controller.stream,
        ),
      ], onEntryMaterialized: materialized.add),
      throwsA(isA<StateError>()),
    );

    expect(materialized, hasLength(1));
    expect(materialized.single.bytes, everyElement(0));
    expect(firstProviderBytes, everyElement(0));
    expect(failingChunk, everyElement(0));
  });
}

void _registerCancellationWipesProviderBytesAndMaterializedEntries() {
  test('cancellation wipes provider bytes and materialized entries', () async {
    final providerBytes = _bytes(32, 0x89);
    ToolboxCryptoKeyFileInput? materialized;

    await expectLater(
      materializeCryptoKeyFileInputsForTesting(
        <PlatformFile>[
          PlatformFile(name: 'cancelled.key', size: 1, bytes: providerBytes),
        ],
        onEntryMaterialized: (entry) {
          materialized = entry;
          throw const ToolboxSecurityWorkCancelledException();
        },
      ),
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );

    expect(materialized, isNotNull);
    expect(materialized!.bytes, everyElement(0));
    expect(providerBytes, everyElement(0));
  });
}

void _registerPreCancellationSubscribesToNoProviderStream() {
  test('pre-cancellation subscribes to no provider stream', () async {
    var subscribed = false;
    final controller = StreamController<List<int>>(
      onListen: () => subscribed = true,
    );
    // A single-subscription controller that was intentionally never
    // listened to may leave close() pending forever. Do not turn the
    // zero-subscription security assertion into a teardown timeout.
    addTearDown(() => unawaited(controller.close()));

    await expectLater(
      materializeCryptoKeyFileInputsForTesting(<PlatformFile>[
        PlatformFile(
          name: 'cancel-before-listen.key',
          size: 1,
          readStream: controller.stream,
        ),
      ], isCancelled: () => true),
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );

    expect(subscribed, isFalse);
  });
}

void _registerBoundedBytesWinWithoutSubscribingToASecondStreamSource() {
  test(
    'bounded bytes win without subscribing to a second stream source',
    () async {
      var subscribed = false;
      final controller = StreamController<List<int>>(
        onListen: () => subscribed = true,
      );
      addTearDown(() => unawaited(controller.close()));
      final providerBytes = _bytes(32, 0x8b);

      final entries = await materializeCryptoKeyFileInputsForTesting(
        <PlatformFile>[
          PlatformFile(
            name: 'dual-source.key',
            size: 1,
            bytes: providerBytes,
            readStream: controller.stream,
          ),
        ],
      );
      addTearDown(() => _wipeInputs(entries));

      expect(subscribed, isFalse);
      expect(providerBytes, everyElement(0));
      expect(entries.single.bytes, isNot(everyElement(0)));
    },
  );
}

void _registerCancellationFutureRacesAStalledMoveNextWithoutIdleDelay() {
  test(
    'cancellation Future races a stalled moveNext without idle delay',
    () async {
      final cancellation = Completer<void>();
      final listened = Completer<void>();
      final neverCancel = Completer<void>();
      var cancelled = false;
      final controller = StreamController<List<int>>(
        onListen: listened.complete,
        onCancel: () => neverCancel.future,
      );
      addTearDown(() {
        if (!neverCancel.isCompleted) {
          neverCancel.complete();
        }
        unawaited(controller.close());
      });
      final stopwatch = Stopwatch()..start();
      final operation = materializeCryptoKeyFileInputsForTesting(
        <PlatformFile>[
          PlatformFile(
            name: 'cancel-race.key',
            size: 1,
            readStream: controller.stream,
          ),
        ],
        providerIdleTimeout: const Duration(seconds: 5),
        providerTotalTimeout: const Duration(seconds: 10),
        providerCancelCleanupTimeout: const Duration(milliseconds: 20),
        isCancelled: () => cancelled,
        whenCancelled: cancellation.future,
      );
      await listened.future;

      cancelled = true;
      cancellation.complete();

      await expectLater(
        operation,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      stopwatch.stop();
      expect(stopwatch.elapsed, lessThan(const Duration(milliseconds: 500)));
    },
  );
}

void _registerAChunkCompletingAfterCancellationIsStillWiped() {
  test('a chunk completing after cancellation is still wiped', () async {
    final cancellation = Completer<void>();
    final listened = Completer<void>();
    var cancelled = false;
    final controller = StreamController<List<int>>(
      sync: true,
      onListen: listened.complete,
    );
    addTearDown(controller.close);
    final lateChunk = _bytes(32, 0x8d);
    final operation = materializeCryptoKeyFileInputsForTesting(
      <PlatformFile>[
        PlatformFile(
          name: 'late-chunk.key',
          size: 1,
          readStream: controller.stream,
        ),
      ],
      providerIdleTimeout: const Duration(seconds: 5),
      providerTotalTimeout: const Duration(seconds: 10),
      providerCancelCleanupTimeout: const Duration(milliseconds: 20),
      isCancelled: () => cancelled,
      whenCancelled: cancellation.future,
    );
    await listened.future;

    cancelled = true;
    cancellation.complete();
    controller.add(lateChunk);

    await expectLater(
      operation,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    await Future<void>.delayed(Duration.zero);
    expect(lateChunk, everyElement(0));
  });
}

void _registerStalledProviderHasBoundedIdleAndCleanupWaits() {
  test('stalled provider has bounded idle and cleanup waits', () async {
    var cancelled = false;
    final controller = StreamController<List<int>>(
      onCancel: () => cancelled = true,
    );
    addTearDown(controller.close);

    await expectLater(
      materializeCryptoKeyFileInputsForTesting(
        <PlatformFile>[
          PlatformFile(
            name: 'stalled.key',
            size: 1,
            readStream: controller.stream,
          ),
        ],
        providerIdleTimeout: const Duration(milliseconds: 20),
        providerTotalTimeout: const Duration(milliseconds: 100),
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );

    expect(cancelled, isTrue);
  });
}

void _registerProviderEventBudgetRejectsNonProgressChunkFloods() {
  test('provider event budget rejects non-progress chunk floods', () async {
    final finalChunk = _bytes(32, 0x9a);
    addTearDown(() => finalChunk.fillRange(0, finalChunk.length, 0));

    await expectLater(
      materializeCryptoKeyFileInputsForTesting(<PlatformFile>[
        PlatformFile(
          name: 'event-flood.key',
          size: 1,
          readStream: Stream<List<int>>.fromIterable(<List<int>>[
            Uint8List(0),
            Uint8List(0),
            Uint8List(0),
            Uint8List(0),
            finalChunk,
          ]),
        ),
      ], maximumProviderEvents: 4),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(finalChunk, everyElement(0));
  });
}

void _registerInactiveReturnWaitsForResumeBeforeReadingProviderBytes() {
  test(
    'inactive return waits for resume before reading provider bytes',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      final interaction = coordinator.begin(purpose: 'text-key-files');
      final picker = Completer<List<PlatformFile>?>();
      final providerBytes = _bytes(32, 0xa3);
      final operation = pickCryptoKeyFileInputsForTesting(
        interactionCoordinator: coordinator,
        interaction: interaction,
        picker: () => picker.future,
      );

      coordinator.updateLifecycle(ToolboxPickerHostLifecycle.inactive);
      picker.complete(<PlatformFile>[
        PlatformFile(name: 'inactive.key', size: 1, bytes: providerBytes),
      ]);
      await Future<void>.delayed(Duration.zero);
      expect(providerBytes, isNot(everyElement(0)));

      coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
      final entries = await operation;
      addTearDown(() => _wipeInputs(entries));
      expect(providerBytes, everyElement(0));
      expect(entries.single.bytes, isNot(everyElement(0)));
    },
  );
}

void _registerUnfocusedReturnWaitsForTheSameViewToRefocus() {
  test('unfocused return waits for the same view to refocus', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final interaction = coordinator.begin(purpose: 'manager-key-files');
    final picker = Completer<List<PlatformFile>?>();
    final providerBytes = _bytes(32, 0xa5);
    final operation = pickCryptoKeyFileInputsForTesting(
      interactionCoordinator: coordinator,
      interaction: interaction,
      picker: () => picker.future,
    );

    coordinator.updateViewFocused(false);
    picker.complete(<PlatformFile>[
      PlatformFile(name: 'unfocused.key', size: 1, bytes: providerBytes),
    ]);
    await Future<void>.delayed(Duration.zero);
    expect(providerBytes, isNot(everyElement(0)));

    coordinator.updateViewFocused(true);
    final entries = await operation;
    addTearDown(() => _wipeInputs(entries));
    expect(providerBytes, everyElement(0));
  });
}

void _registerHiddenBoundaryRejectsAndWipesALatePickerResult() {
  test('hidden boundary rejects and wipes a late picker result', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final interaction = coordinator.begin(purpose: 'hidden-key-files');
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = _bytes(32, 0xa7);
    final operation = pickCryptoKeyFileInputsForTesting(
      interactionCoordinator: coordinator,
      interaction: interaction,
      picker: () => picker.future,
    );

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.hidden);
    await expectLater(
      operation,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    picker.complete(<PlatformFile>[
      PlatformFile(name: 'late-hidden.key', size: 1, bytes: lateBytes),
    ]);
    await Future<void>.delayed(Duration.zero);

    expect(lateBytes, everyElement(0));
  });
}

void _registerAReplacementPickerRevokesAndWipesTheFirstLateResult() {
  test(
    'a replacement picker revokes and wipes the first late result',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      final first = coordinator.begin(purpose: 'first-key-files');
      final firstPicker = Completer<List<PlatformFile>?>();
      final firstOperation = pickCryptoKeyFileInputsForTesting(
        interactionCoordinator: coordinator,
        interaction: first,
        picker: () => firstPicker.future,
      );

      final second = coordinator.begin(purpose: 'second-key-files');
      final secondBytes = _bytes(32, 0xa9);
      final secondOperation = pickCryptoKeyFileInputsForTesting(
        interactionCoordinator: coordinator,
        interaction: second,
        picker: () async => <PlatformFile>[
          PlatformFile(name: 'second.key', size: 1, bytes: secondBytes),
        ],
      );
      await expectLater(
        firstOperation,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );

      final lateFirstBytes = _bytes(32, 0xab);
      firstPicker.complete(<PlatformFile>[
        PlatformFile(name: 'late-first.key', size: 1, bytes: lateFirstBytes),
      ]);
      final secondEntries = await secondOperation;
      addTearDown(() => _wipeInputs(secondEntries));
      await Future<void>.delayed(Duration.zero);

      expect(lateFirstBytes, everyElement(0));
      expect(secondBytes, everyElement(0));
      expect(secondEntries.single.bytes, isNot(everyElement(0)));
    },
  );
}

void _registerPickerDeadlineIsBoundedAndWipesItsEventualByteResult() {
  test(
    'picker deadline is bounded and wipes its eventual byte result',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      final interaction = coordinator.begin(purpose: 'stalled-picker');
      final picker = Completer<List<PlatformFile>?>();
      final operation = pickCryptoKeyFileInputsForTesting(
        interactionCoordinator: coordinator,
        interaction: interaction,
        picker: () => picker.future,
        pickerTimeout: const Duration(milliseconds: 20),
      );

      await expectLater(operation, throwsA(isA<ToolboxCryptoException>()));
      expect(
        interaction.cancellationReason,
        ToolboxPickerCancellationReason.pickerTimedOut,
      );

      final lateBytes = _bytes(32, 0xad);
      picker.complete(<PlatformFile>[
        PlatformFile(name: 'late-timeout.key', size: 1, bytes: lateBytes),
      ]);
      await Future<void>.delayed(Duration.zero);
      expect(lateBytes, everyElement(0));
    },
  );
}

void _registerStrictlyBoundsNamesBeforeInputCopies() {
  test('strictly bounds names before input copies', () {
    final source = _bytes(32, 0x91);
    addTearDown(() => source.fillRange(0, source.length, 0));

    final exactAscii = ToolboxCryptoKeyFileInput(
      name: List<String>.filled(
        ToolboxCryptoService.maxKeyFileNameUtf8Bytes,
        'a',
      ).join(),
      bytes: source,
    );
    addTearDown(
      () => exactAscii.bytes.fillRange(0, exactAscii.bytes.length, 0),
    );
    expect(exactAscii.bytes, hasLength(32));

    for (final invalidName in <String>[
      List<String>.filled(
        ToolboxCryptoService.maxKeyFileNameUtf8Bytes + 1,
        'a',
      ).join(),
      List<String>.filled(128, '\u00e9').join(),
      String.fromCharCode(0xdc00),
      'unsafe/path.key',
      'unsafe\\path.key',
    ]) {
      expect(
        () => ToolboxCryptoKeyFileInput(name: invalidName, bytes: source),
        throwsA(isA<ToolboxCryptoException>()),
      );
    }
  });
}

void _registerComputesExactBundleSizeBeforeAllocation() {
  test('computes exact bundle size before allocation', () {
    var allocatedBytes = 0;
    final service = ToolboxCryptoService(
      onKeyFileBundleAllocation: (bytes) => allocatedBytes = bytes,
    );
    final source = _bytes(32, 0xa1);
    final entries = <ToolboxCryptoKeyFileInput>[
      ToolboxCryptoKeyFileInput(name: 'alpha.key', bytes: source),
      ToolboxCryptoKeyFileInput(name: '\u03b2.key', bytes: source),
    ];
    addTearDown(() {
      source.fillRange(0, source.length, 0);
      _wipeInputs(entries);
    });

    final estimate = service.inspectKeyFileBundleResource(entries);
    final expectedMetadata =
        utf8.encode('cipher_vault_keyfile_bundle_v1').length +
        1 +
        8 +
        utf8.encode(entries[0].name).length +
        32 +
        8 +
        utf8.encode(entries[1].name).length +
        32;
    expect(estimate.rawBytes, 64);
    expect(estimate.metadataBytes, expectedMetadata);
    expect(estimate.canonicalBytes, 64 + expectedMetadata);
    expect(
      estimate.outputBytes,
      ToolboxCryptoService.combinedKeyFileDigestBytes,
    );

    final combined = service.combineKeyFiles(entries);
    addTearDown(() => combined.bytes.fillRange(0, combined.bytes.length, 0));
    expect(allocatedBytes, estimate.outputBytes);
    expect(combined.length, estimate.outputBytes);
  });
}

void _registerRejectsCountAndMetadataBeforeBundleAllocation() {
  test('rejects count and metadata before bundle allocation', () {
    var allocations = 0;
    final service = ToolboxCryptoService(
      onKeyFileBundleAllocation: (_) => allocations += 1,
    );
    final source = _bytes(32, 0xb1);
    final tooMany = <ToolboxCryptoKeyFileInput>[
      for (
        var index = 0;
        index < ToolboxCryptoService.maxCombinedKeyFileCount + 1;
        index += 1
      )
        ToolboxCryptoKeyFileInput(name: 'entry_$index.key', bytes: source),
    ];
    final metadataHeavy = <ToolboxCryptoKeyFileInput>[
      for (var index = 0; index < 16; index += 1)
        ToolboxCryptoKeyFileInput(
          name: _fixedLengthName(index, 255),
          bytes: source,
        ),
    ];
    addTearDown(() {
      source.fillRange(0, source.length, 0);
      _wipeInputs(tooMany);
      _wipeInputs(metadataHeavy);
    });

    expect(
      () => service.combineKeyFiles(tooMany),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => service.combineKeyFiles(metadataHeavy),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(allocations, 0);
  });
}

void _registerAccepts8MiBRawAggregateButRejectsAnAdditionalKey() {
  test('accepts 8 MiB raw aggregate but rejects an additional key', () {
    var allocations = 0;
    final service = ToolboxCryptoService(
      onKeyFileBundleAllocation: (_) => allocations += 1,
    );
    final source = _bytes(ToolboxCryptoService.maxKeyFileBytes, 0xc1);
    final entries = <ToolboxCryptoKeyFileInput>[
      for (var index = 0; index < 9; index += 1)
        ToolboxCryptoKeyFileInput(name: 'large_$index.key', bytes: source),
    ];
    addTearDown(() {
      source.fillRange(0, source.length, 0);
      _wipeInputs(entries);
    });

    final exact = service.combineKeyFiles(entries.take(8).toList());
    addTearDown(() => exact.bytes.fillRange(0, exact.bytes.length, 0));
    expect(exact.length, ToolboxCryptoService.combinedKeyFileDigestBytes);
    expect(allocations, 1);

    expect(
      () => service.combineKeyFiles(entries),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(allocations, 1);
  });
}

void _registerRejectsMutableInputChangesBeforeBundleAllocation() {
  test('rejects mutable input changes before bundle allocation', () {
    var allocations = 0;
    final service = ToolboxCryptoService(
      onKeyFileBundleAllocation: (_) => allocations += 1,
    );
    final source = _bytes(32, 0xc9);
    final entry = ToolboxCryptoKeyFileInput(name: 'mutable.key', bytes: source);
    addTearDown(() {
      source.fillRange(0, source.length, 0);
      entry.bytes.fillRange(0, entry.bytes.length, 0);
    });
    entry.bytes[0] ^= 0xff;

    expect(
      () => service.combineKeyFiles(<ToolboxCryptoKeyFileInput>[entry]),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(allocations, 0);
  });
}

void _registerStegoBundleHashesTheExactCanonicalTranscript() {
  test('Stego bundle hashes the exact canonical transcript', () {
    var allocatedBytes = 0;
    final source = _bytes(32, 0xd1);
    final entries = <ToolboxCryptoKeyFileInput>[
      ToolboxCryptoKeyFileInput(name: 'one.key', bytes: source),
      ToolboxCryptoKeyFileInput(name: 'two.key', bytes: source),
    ];
    addTearDown(() {
      source.fillRange(0, source.length, 0);
      _wipeInputs(entries);
    });

    final combined = combineStegoKeyFilesForTesting(
      entries,
      onAllocation: (bytes) => allocatedBytes = bytes,
    );
    addTearDown(() => combined.fillRange(0, combined.length, 0));
    expect(allocatedBytes, combined.length);
    expect(combined.length, ToolboxCryptoService.combinedKeyFileDigestBytes);

    var rejectedAllocations = 0;
    final metadataHeavy = <ToolboxCryptoKeyFileInput>[
      for (var index = 0; index < 16; index += 1)
        ToolboxCryptoKeyFileInput(
          name: _fixedLengthName(index, 255),
          bytes: source,
        ),
    ];
    addTearDown(() => _wipeInputs(metadataHeavy));
    expect(
      () => combineStegoKeyFilesForTesting(
        metadataHeavy,
        onAllocation: (_) => rejectedAllocations += 1,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    expect(rejectedAllocations, 0);
  });
}

void _registerStegoCaseOnlyNameTiesUseADeterministicTotalOrder() {
  test('Stego case-only name ties use a deterministic total order', () {
    final source = _bytes(32, 0xe1);
    final upper = ToolboxCryptoKeyFileInput(name: 'Stego.key', bytes: source);
    final lower = ToolboxCryptoKeyFileInput(name: 'stego.key', bytes: source);
    source.fillRange(0, source.length, 0);
    final forward = combineStegoKeyFilesForTesting(<ToolboxCryptoKeyFileInput>[
      upper,
      lower,
    ]);
    final reverse = combineStegoKeyFilesForTesting(<ToolboxCryptoKeyFileInput>[
      lower,
      upper,
    ]);
    addTearDown(() {
      upper.bytes.fillRange(0, upper.bytes.length, 0);
      lower.bytes.fillRange(0, lower.bytes.length, 0);
      forward.fillRange(0, forward.length, 0);
      reverse.fillRange(0, reverse.length, 0);
    });

    expect(forward, reverse);
  });
}

Uint8List _bytes(int length, int seed) {
  return Uint8List.fromList(
    List<int>.generate(length, (index) => (seed + index) & 0xff),
  );
}

String _fixedLengthName(int index, int length) {
  final prefix = 'entry_$index';
  return '$prefix${List<String>.filled(length - prefix.length, 'x').join()}';
}

void _wipeInputs(Iterable<ToolboxCryptoKeyFileInput> entries) {
  for (final entry in entries) {
    entry.bytes.fillRange(0, entry.bytes.length, 0);
  }
}
