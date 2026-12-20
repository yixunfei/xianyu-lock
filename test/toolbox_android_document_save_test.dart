import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_android_document_save.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  for (final returnBeforeFocus in [true, false]) {
    test(
      'verified save waits for resumed focus ($returnBeforeFocus)',
      () async {
        final host = _SaveHost();
        final pending = host.save();
        await host.pickStarted.future;
        host.leave();
        if (returnBeforeFocus) {
          host.selection.complete('selected');
          await Future<void>.delayed(Duration.zero);
          expect(host.writes, 0);
          host.resume();
        } else {
          host.resume();
          expect(host.writes, 0);
          host.selection.complete('selected');
        }
        await host.writeStarted.future;
        host.written.complete('verified');
        final result = await pending;
        expect(result.outcome, ToolboxPickerSaveOutcome.committed);
        expect(result.displayedName, 'renamed.bin');
        expect(host.coordinator.active, isNull);
        expect(host.cancels, 1);
      },
    );
  }

  _testPickerCancellation();
  _testWriteOutcomes();
  test(
    'a saved source lost before writing reports failure, not cancellation',
    () async {
      final host = _SaveHost();
      final pending = host.save(stream: true);
      await host.pickStarted.future;
      host.selection.complete('selected');
      await host.writeStarted.future;
      host.written.complete('failedBeforeWrite');
      await expectLater(pending, throwsA(isA<ToolboxCryptoException>()));
      expect(host.coordinator.active, isNull);
    },
  );
  test(
    'saved output streams only after adoption, without sending a path or bytes',
    () async {
      final host = _SaveHost();
      final pending = host.save(stream: true);
      await host.pickStarted.future;
      host.leave();
      host.selection.complete('selected');
      await Future<void>.delayed(Duration.zero);
      expect(host.writes, 0);
      host.resume();
      await host.writeStarted.future;
      host.written.complete('verified');
      expect((await pending).outcome, ToolboxPickerSaveOutcome.committed);
    },
  );
}

void _testPickerCancellation() {
  for (final trigger in [
    'cancel',
    'error',
    'timeout',
    'replace',
    'dispose',
    'hard',
  ]) {
    test('Android save cannot write after $trigger during selection', () async {
      final host = _SaveHost();
      final pending = host.save(
        pickerTimeout: trigger == 'timeout'
            ? const Duration(milliseconds: 20)
            : const Duration(seconds: 2),
      );
      final checked = expectLater(
        pending,
        trigger == 'error'
            ? throwsA(isA<ToolboxCryptoException>())
            : completion(
                isA<ToolboxPickerSaveResult>().having(
                  (result) => result.outcome,
                  'outcome',
                  ToolboxPickerSaveOutcome.cancelledBeforeCommit,
                ),
              ),
      );
      await host.pickStarted.future;
      ToolboxPickerInteraction? replacement;
      switch (trigger) {
        case 'cancel':
          host.leave();
          host.selection.complete('cancelled');
          await Future<void>.delayed(Duration.zero);
          expect(host.coordinator.active, isNotNull);
          host.resume();
        case 'error':
          host.selection.complete('unavailable');
        case 'replace':
          replacement = host.coordinator.begin(purpose: 'new-export');
        case 'dispose':
          host.coordinator.dispose();
        case 'hard':
          host.leave();
          host.coordinator.updateLifecycle(ToolboxPickerHostLifecycle.detached);
        case 'timeout':
          break;
      }
      await checked;
      if (trigger == 'cancel') {
        expect(host.interaction.phase, ToolboxPickerInteractionPhase.completed);
      }
      if (!host.selection.isCompleted) host.selection.complete('selected');
      await Future<void>.delayed(Duration.zero);
      expect(host.writes, 0);
      expect(host.cancels, 1);
      expect(host.coordinator.active, same(replacement));
    });
  }
}

void _testWriteOutcomes() {
  for (final outcome in ['cancelled', 'indeterminate', 'timeout', 'focus']) {
    test('Android save distinguishes write outcome $outcome', () async {
      final host = _SaveHost();
      final pending = host.save(
        writeTimeout: outcome == 'timeout'
            ? const Duration(milliseconds: 20)
            : const Duration(seconds: 2),
      );
      host.selection.complete('selected');
      await host.writeStarted.future;
      if (outcome == 'focus') {
        host.leave();
      } else if (outcome != 'timeout') {
        host.written.complete(outcome);
      }
      final result = await pending;
      if (!host.written.isCompleted) host.written.complete('verified');
      expect(
        result.outcome,
        outcome == 'cancelled'
            ? ToolboxPickerSaveOutcome.cancelledBeforeCommit
            : ToolboxPickerSaveOutcome.indeterminate,
      );
      expect(result.displayedName, isNull);
      expect(host.cancels, 1);
      expect(host.coordinator.active, isNull);
    });
  }
}

class _SaveHost {
  _SaveHost() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, _handle);
    addTearDown(() {
      coordinator.dispose();
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(_channel, null);
    });
  }

  static const _channel = MethodChannel('test/document-save');
  final coordinator = ToolboxPickerInteractionCoordinator(
    allowHostSuspensionWhilePickerOwnsUi: true,
  );
  final pickStarted = Completer<void>();
  final writeStarted = Completer<void>();
  final selection = Completer<String>();
  final written = Completer<String>();
  late final ToolboxPickerInteraction interaction;
  int? _requestId;
  int writes = 0;
  int cancels = 0;

  Future<ToolboxPickerSaveResult> save({
    bool stream = false,
    Duration pickerTimeout = const Duration(seconds: 2),
    Duration writeTimeout = const Duration(seconds: 2),
  }) {
    interaction = coordinator.begin(purpose: 'export');
    return CryptoAndroidDocumentSave(
      channel: _channel,
      writeTimeout: writeTimeout,
    ).save(
      coordinator: coordinator,
      interaction: interaction,
      fileName: 'proposed.bin',
      bytes: stream ? null : Uint8List.fromList([4, 5]),
      savedOutput: stream
          ? (
              folder: 'files',
              sourceName: 'local.bin',
              size: 5000000000,
              modifiedMs: 1000,
            )
          : null,
      isCurrent: () => true,
      pickerTimeout: pickerTimeout,
      adoptionTimeout: const Duration(seconds: 2),
    );
  }

  void leave() {
    coordinator.updateViewFocused(false);
    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.paused);
  }

  void resume() {
    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
    coordinator.updateViewFocused(true);
  }

  Future<Object?> _handle(MethodCall call) async {
    final arguments = call.arguments as Map<Object?, Object?>;
    final id = arguments['requestId'] as int;
    expect(id, greaterThan(0));
    expect(arguments['protocolVersion'], 1);
    _requestId ??= id;
    expect(id, _requestId);
    final String status;
    switch (call.method) {
      case 'pickSaveDestination':
        expect(
          arguments.keys,
          unorderedEquals(['protocolVersion', 'requestId', 'name']),
        );
        pickStarted.complete();
        status = await selection.future;
      case 'writeSavedOutput':
        expect(coordinator.hostReady, isTrue);
        expect(
          arguments.keys,
          unorderedEquals([
            'protocolVersion',
            'requestId',
            'folder',
            'sourceName',
            'size',
            'modifiedMs',
          ]),
        );
        expect(arguments['size'], 5000000000);
        expect(arguments['sourceName'], 'local.bin');
        writes++;
        writeStarted.complete();
        status = await written.future;
      case 'writeSaveDestination':
        expect(coordinator.hostReady, isTrue);
        expect(arguments['bytes'], [4, 5]);
        writes++;
        writeStarted.complete();
        status = await written.future;
      case 'cancelSaveDestination':
        cancels++;
        status = 'cancelled';
      default:
        fail('Unexpected method ${call.method}');
    }
    return {
      'protocolVersion': 1,
      'requestId': id,
      'status': status,
      'name': status == 'verified' ? 'renamed.bin' : null,
    };
  }
}
