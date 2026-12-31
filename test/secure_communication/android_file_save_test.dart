import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_recorded_file_save.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_android_file_save.dart';

import 'channel_session_support.dart';
import 'provider_file_send_support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(
    () => messenger.setMockMethodCallHandler(
      SecureCommunicationAndroidFileSave.channel,
      null,
    ),
  );
  for (final outcome in [
    'verified',
    'digest',
    'length',
    'identity',
    'indeterminate',
    'cancelled',
  ]) {
    test(
      'SAF $outcome preserves the appropriate durable send barrier',
      () async {
        final store = ProviderRecordStore();
        var probes = 0;
        var writes = 0;
        final coordinator = ToolboxPickerInteractionCoordinator();
        final session = channelSession(
          sendRecordStore: store,
          revalidate: () async {
            probes++;
          },
        );
        addTearDown(coordinator.dispose);
        addTearDown(session.dispose);
        messenger.setMockMethodCallHandler(
          SecureCommunicationAndroidFileSave.channel,
          (call) async {
            final args = call.arguments as Map;
            final id = args['id'];
            if (call.method == 'pick') {
              expect(args.containsKey('bytes'), isFalse);
              expect(
                (await store.list()).single.transportOperationId,
                isNotNull,
              );
              return {'id': id, 'status': 'selected'};
            }
            if (call.method == 'cancel') {
              return {'id': id, 'status': 'cancelled'};
            }
            writes++;
            expect(probes, 2);
            final bytes = args['bytes'] as Uint8List;
            expect(bytes, (await store.list()).single.capsule);
            if (outcome == 'cancelled' || outcome == 'indeterminate') {
              return {'id': id, 'status': outcome};
            }
            return {
              'id': outcome == 'identity' ? 'wrong-id' : id,
              'status': 'verified',
              'length': bytes.length + (outcome == 'length' ? 1 : 0),
              'digest': outcome == 'digest'
                  ? Uint8List(32)
                  : communicationFileDigest(bytes),
            };
          },
        );
        final result = session.saveProviderFile(
          artifact: channelArtifact(),
          operation: SecureCommunicationAndroidFileSave(
            coordinator: coordinator,
            kind: 'message',
          ),
        );
        if (outcome == 'verified') {
          expect((await result).outcome, ToolboxPickerSaveOutcome.committed);
        } else {
          await expectLater(result, throwsA(isA<Exception>()));
        }
        expect(writes, 1);
        final record = (await store.list()).single;
        expect(
          record.status,
          outcome == 'verified'
              ? SecureCommunicationSendRecordStatus.accepted
              : outcome == 'cancelled'
              ? SecureCommunicationSendRecordStatus.failed
              : SecureCommunicationSendRecordStatus.indeterminate,
        );
      },
    );
  }
  _selectionFailures(messenger);
  _selectionBoundary(messenger);
  _writeTimeout(messenger);
}

void _selectionFailures(TestDefaultBinaryMessenger messenger) {
  test(
    'an occupied picker gate reports busy before native selection',
    () async {
      final gate = ToolboxPickerInteractionGate()..tryAcquire();
      addTearDown(gate.release);
      final coordinator = ToolboxPickerInteractionCoordinator(gate: gate);
      addTearDown(coordinator.dispose);
      final operation = SecureCommunicationAndroidFileSave(
        coordinator: coordinator,
        kind: 'message',
      );
      await expectLater(
        operation.save(channelArtifact().encode(), isCurrent: () => true),
        throwsA(DocumentSelectionFailure.busy),
      );
      expect(gate.hasActiveOperation, isTrue);
    },
  );
  for (final failure in [
    DocumentSelectionFailure.busy,
    DocumentSelectionFailure.invalid,
  ]) {
    test('SAF picker reports $failure without claiming a write', () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      addTearDown(coordinator.dispose);
      messenger.setMockMethodCallHandler(
        SecureCommunicationAndroidFileSave.channel,
        (call) async {
          if (call.method == 'pick') {
            throw PlatformException(code: failure.name);
          }
          expect(call.method, 'cancel');
          return {'id': (call.arguments as Map)['id'], 'status': 'cancelled'};
        },
      );
      final operation = SecureCommunicationAndroidFileSave(
        coordinator: coordinator,
        kind: 'message',
      );
      await expectLater(
        operation.save(channelArtifact().encode(), isCurrent: () => true),
        throwsA(failure),
      );
    });
  }
}

void _selectionBoundary(TestDefaultBinaryMessenger messenger) {
  for (final revoke in [false, true]) {
    test(
      'SAF picker ${revoke ? 'revocation' : 'suspension'} never writes before adoption',
      () async {
        final coordinator = ToolboxPickerInteractionCoordinator(
          allowHostSuspensionWhilePickerOwnsUi: true,
        );
        addTearDown(coordinator.dispose);
        final selected = Completer<Map<String, Object>>();
        final opened = Completer<String>();
        var writes = 0;
        messenger.setMockMethodCallHandler(
          SecureCommunicationAndroidFileSave.channel,
          (call) async {
            final id = (call.arguments as Map)['id'] as String;
            if (call.method == 'pick') {
              opened.complete(id);
              return selected.future;
            }
            if (call.method == 'save') writes++;
            return {'id': id, 'status': 'cancelled'};
          },
        );
        final operation = SecureCommunicationAndroidFileSave(
          coordinator: coordinator,
          kind: 'message',
        );
        final saving = operation.save(
          channelArtifact().encode(),
          isCurrent: () => coordinator.hostReady,
          revalidate: () async {
            if (revoke) throw StateError('Revoked');
          },
        );
        final id = await opened.future;
        coordinator.updateLifecycle(ToolboxPickerHostLifecycle.paused);
        selected.complete({'id': id, 'status': 'selected'});
        await Future<void>.delayed(const Duration(milliseconds: 10));
        expect(writes, 0);
        coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
        expect(
          (await saving).outcome,
          ToolboxPickerSaveOutcome.cancelledBeforeCommit,
        );
        expect(writes, revoke ? 0 : 1);
      },
    );
  }
}

void _writeTimeout(TestDefaultBinaryMessenger messenger) {
  test('SAF write timeout ignores a late verified result', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final late = Completer<Map<String, Object>>();
    String? id;
    var cancellations = 0;
    messenger.setMockMethodCallHandler(
      SecureCommunicationAndroidFileSave.channel,
      (call) async {
        id = (call.arguments as Map)['id'] as String;
        if (call.method == 'save') return late.future;
        if (call.method == 'cancel') cancellations++;
        return {
          'id': id,
          'status': call.method == 'pick' ? 'selected' : 'cancelled',
        };
      },
    );
    final bytes = channelArtifact().encode();
    final result = await SecureCommunicationAndroidFileSave(
      coordinator: coordinator,
      kind: 'message',
      writeTimeout: const Duration(milliseconds: 20),
    ).save(bytes, isCurrent: () => true);
    expect(result.outcome, ToolboxPickerSaveOutcome.indeterminate);
    expect(cancellations, 1);
    late.complete({
      'id': id!,
      'status': 'verified',
      'length': bytes.length,
      'digest': communicationFileDigest(bytes),
    });
    await Future<void>.delayed(Duration.zero);
    expect(coordinator.active, isNull);
  });
}
