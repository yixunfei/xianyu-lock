import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_task.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_recorded_file_save.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';

import 'channel_session_support.dart';
import 'provider_file_send_support.dart';
import 'send_origin_support.dart';
import 'send_record_support.dart';

void main() {
  _barriers();
  _outcomes();
  _recovery();
  _cancellation();
  _bindingCancellation();
  _providerTimeout();
}

void _barriers() {
  test(
    'provider receives exact bytes only after both durable barriers',
    () async {
      final store = ProviderRecordStore();
      var probes = 0;
      final session = channelSession(
        sendRecordStore: store,
        revalidate: () async {
          probes++;
        },
      );
      addTearDown(session.dispose);
      final operation = ProviderFileOperation(
        write: (bytes, current) async {
          final pending = (await store.list()).single;
          expect(pending.status, SecureCommunicationSendRecordStatus.pending);
          expect(pending.transportOperationId, isNotNull);
          expect(pending.capsule, bytes);
          expect(current(), isTrue);
          return providerCommitted;
        },
      );
      final result = await session.saveProviderFile(
        artifact: channelArtifact(),
        operation: operation,
      );
      final accepted = (await store.list()).single;
      expect(result, providerCommitted);
      expect(probes, 2);
      expect(accepted.receipt!.capsuleDigest, accepted.capsuleDigest);
      expect(accepted.receipt!.operationId, accepted.transportOperationId);
      expect(accepted.canRetry, isFalse);
      await expectLater(
        session.saveProviderFile(
          artifact: channelArtifact(),
          operation: operation,
        ),
        throwsA(isA<SecureCommunicationDuplicateSendException>()),
      );
      expect(operation.calls, 1);
    },
  );

  for (final boundary in ['claim', 'binding', 'receipt', 'terminal']) {
    test(
      'provider $boundary persistence failure preserves the send barrier',
      () async {
        final store = ProviderRecordStore();
        store.beforeWrite = (record) async {
          final pending =
              record.status == SecureCommunicationSendRecordStatus.pending;
          if ((boundary == 'claim' &&
                  pending &&
                  record.transportOperationId == null) ||
              (boundary == 'binding' &&
                  pending &&
                  record.transportOperationId != null) ||
              (boundary == 'receipt' && record.receipt != null) ||
              (boundary == 'terminal' && !pending)) {
            throw const FileSystemException('Injected record write failure');
          }
        };
        final session = channelSession(sendRecordStore: store);
        addTearDown(session.dispose);
        final operation = ProviderFileOperation();
        final exposed = boundary == 'receipt' || boundary == 'terminal';
        await expectLater(
          session.saveProviderFile(
            artifact: channelArtifact(),
            operation: operation,
          ),
          throwsA(
            exposed
                ? isA<SecureTransportIndeterminateException>()
                : isA<FileSystemException>(),
          ),
        );
        expect(operation.calls, exposed ? 1 : 0);
        if (exposed) {
          final retained = (await store.list()).single;
          expect(retained.canRetry, isFalse);
          expect(session.requiresReopen, isTrue);
        }
      },
    );
  }
}

void _outcomes() {
  test(
    'explicit precommit cancellation keeps the original record retryable',
    () async {
      final store = ProviderRecordStore();
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      await expectLater(
        session.saveProviderFile(
          artifact: channelArtifact(),
          operation: ProviderFileOperation(
            write: (_, _) async => providerCancelled,
          ),
        ),
        throwsA(isA<SecureTransportCancelledException>()),
      );
      expect((await store.list()).single.canRetry, isTrue);
      expect(session.phase, SecureCommunicationChannelPhase.cancelled);
      expect(session.requiresReopen, isFalse);
    },
  );

  for (final outcome in ['unknown', 'error', 'contradictory', 'admission']) {
    test(
      'provider $outcome result stays uncertain and cannot be retried',
      () async {
        final store = ProviderRecordStore();
        var probes = 0;
        final session = channelSession(
          sendRecordStore: store,
          revalidate: () async {
            if (++probes == 2 && outcome == 'admission') {
              throw StateError('Revoked');
            }
          },
        );
        addTearDown(session.dispose);
        final operation = ProviderFileOperation(
          write: (_, _) async {
            return switch (outcome) {
              'error' => throw const SecureTransportCancelledException(),
              'contradictory' => const ToolboxPickerSaveResult(
                outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
                displayedName: null,
                platformCopyIrrevocable: true,
              ),
              'admission' => providerCommitted,
              _ => providerIndeterminate,
            };
          },
        );
        await expectLater(
          session.saveProviderFile(
            artifact: channelArtifact(),
            operation: operation,
          ),
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        final record = (await store.list()).single;
        expect(
          record.status,
          SecureCommunicationSendRecordStatus.indeterminate,
        );
        final reopened = channelSession(sendRecordStore: store);
        addTearDown(reopened.dispose);
        await expectLater(
          reopened.resumeProviderFile(
            logicalOperationId: record.logicalOperationId,
            operation: operation,
          ),
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        expect(operation.calls, 1);
      },
    );
  }
}

void _recovery() {
  test(
    'provider retry preserves whitespace and native origin after reopening',
    () async {
      final store = ProviderRecordStore();
      final bytes = Uint8List.fromList(
        utf8.encode(' ${utf8.decode(channelArtifact().encode())}\n'),
      );
      final origin = originFixture(wire: channelArtifact().bytes);
      final original = recordFixture(
        capsule: OpaqueDeliveryCapsule(bytes),
        origin: origin,
      );
      await store.write(original);
      await store.write(
        original.settle(SecureCommunicationSendRecordStatus.failed),
      );
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final operation = ProviderFileOperation();
      await session.resumeProviderFile(
        logicalOperationId: original.logicalOperationId,
        operation: operation,
      );
      final saved = (await store.list()).single;
      expect(operation.bytes, bytes);
      expect(saved.nativeOrigin!.bytes, origin.bytes);
      expect(saved.attemptNumber, 2);
      expect(saved.logicalOperationId, original.logicalOperationId);
      expect(saved.selection, isNot(original.selection));
      expect(saved.status, SecureCommunicationSendRecordStatus.accepted);
    },
  );

  test('accepted and pending records never open a provider', () async {
    for (final accepted in [false, true]) {
      final store = ProviderRecordStore();
      final pending = recordFixture();
      await store.write(pending);
      if (accepted) {
        final bound = pending.bindTransport('original-operation');
        await store.write(bound);
        await store.write(
          bound.settle(
            SecureCommunicationSendRecordStatus.accepted,
            receipt: recordReceipt(bound),
          ),
        );
      }
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final operation = ProviderFileOperation();
      await expectLater(
        session.resumeProviderFile(
          logicalOperationId: pending.logicalOperationId,
          operation: operation,
        ),
        throwsA(
          accepted
              ? isA<StateError>()
              : isA<SecureTransportIndeterminateException>(),
        ),
      );
      expect(operation.calls, 0);
    }
  });
}

void _cancellation() {
  for (final committed in [false, true]) {
    test(
      'cancel while provider is open preserves ${committed ? 'late commit' : 'precommit'} outcome',
      () async {
        final store = ProviderRecordStore();
        final gate = Completer<ToolboxPickerSaveResult>();
        final opened = Completer<void>();
        final operation = ProviderFileOperation(
          write: (_, _) {
            opened.complete();
            return gate.future;
          },
          abort: () async {
            gate.complete(committed ? providerCommitted : providerCancelled);
          },
        );
        final session = channelSession(sendRecordStore: store);
        addTearDown(session.dispose);
        final assertion = expectLater(
          session.saveProviderFile(
            artifact: channelArtifact(),
            operation: operation,
          ),
          throwsA(
            committed
                ? isA<SecureTransportIndeterminateException>()
                : isA<SecureTransportCancelledException>(),
          ),
        );
        await opened.future.timeout(const Duration(seconds: 2));
        await session.cancel();
        await assertion;
        expect((await store.list()).single.canRetry, !committed);
        expect(operation.cancellations, 1);
      },
    );
  }
}

void _bindingCancellation() {
  test('cancel during pending binding never opens a provider', () async {
    final store = ProviderRecordStore();
    final reached = Completer<void>();
    final release = Completer<void>();
    store.beforeWrite = (record) async {
      if (record.transportOperationId != null &&
          record.status == SecureCommunicationSendRecordStatus.pending) {
        reached.complete();
        await release.future;
      }
    };
    final session = channelSession(sendRecordStore: store);
    addTearDown(session.dispose);
    final operation = ProviderFileOperation();
    final assertion = expectLater(
      session.saveProviderFile(
        artifact: channelArtifact(),
        operation: operation,
      ),
      throwsA(isA<SecureTransportCancelledException>()),
    );
    await reached.future.timeout(const Duration(seconds: 2));
    await session.cancel();
    release.complete();
    await assertion;
    expect(operation.calls, 0);
    expect((await store.list()).single.canRetry, isTrue);
  });
}

void _providerTimeout() {
  test('provider timeout retains its input until late completion and never accepts it', () async {
    final store = ProviderRecordStore();
    final gate = Completer<ToolboxPickerSaveResult>();
    Uint8List? input;
    final operation = ProviderFileOperation(
      write: (bytes, _) {
        input = bytes;
        return gate.future;
      },
    );
    final capsule = OpaqueDeliveryCapsule(channelArtifact().encode());
    await expectLater(
      SecureCommunicationRecordedFileSave(store).run(
        capsule: capsule,
        logicalOperationId: 'bounded-provider',
        operation: operation,
        task: SecureCommunicationChannelTask(),
        isCurrent: () => true,
        revalidate: () async {},
        onPrepared: (_) {},
        timeout: const Duration(milliseconds: 20),
      ),
      throwsA(isA<SecureTransportIndeterminateException>()),
    );
    expect(input, capsule.bytes);
    expect(operation.cancellations, 1);
    gate.complete(providerCommitted);
    await Future<void>.delayed(Duration.zero);
    expect(input!.every((byte) => byte == 0), isTrue);
    expect(
      (await store.list()).single.status,
      SecureCommunicationSendRecordStatus.indeterminate,
    );
  });
}
