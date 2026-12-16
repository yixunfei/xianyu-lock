import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

import 'send_record_support.dart';

void main() {
  _immutableTests();
  _identityTests();
  _receiptTests();
}

void _immutableTests() {
  for (final retry in [false, true]) {
    test(
      'original bytes cannot change during ${retry ? 'retry' : 'settlement'}',
      () async {
        final store = InMemorySecureCommunicationSendRecordStore();
        final original = recordFixture();
        await store.write(original);
        if (retry) {
          await store.write(
            original.settle(SecureCommunicationSendRecordStatus.failed),
          );
        }
        final changed = recordFixture(
          slot: 13,
          attemptId: retry ? 'attempt-2' : original.attemptId,
          attemptNumber: retry ? 2 : 1,
        );
        await expectLater(
          store.write(
            retry
                ? changed
                : changed.settle(SecureCommunicationSendRecordStatus.failed),
          ),
          throwsStateError,
        );
        expect((await store.list()).single.capsule, original.capsule);
      },
    );
  }
  test(
    'failed retry preserves raw bytes while allowing explicit channel change',
    () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final original = recordFixture(
        capsule: OpaqueDeliveryCapsule(
          Uint8List.fromList(
            utf8.encode(' ${utf8.decode(recordFixture().capsule)}\n'),
          ),
        ),
      );
      await store.write(original);
      await store.write(
        original.settle(SecureCommunicationSendRecordStatus.failed),
      );
      final retry = recordFixture(
        attemptId: 'attempt-2',
        attemptNumber: 2,
        capsule: OpaqueDeliveryCapsule(original.capsule),
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.airGap,
          explicitUserChoice: true,
        ),
      );
      await store.write(retry);
      expect((await store.list()).single.capsule, original.capsule);
      await expectLater(
        store.write(
          original.settle(SecureCommunicationSendRecordStatus.failed),
        ),
        throwsStateError,
      );
    },
  );
}

void _identityTests() {
  for (final status in SecureCommunicationSendRecordStatus.values) {
    test('new logical id cannot bypass a ${status.name} envelope', () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      var original = recordFixture();
      await store.write(original);
      if (status == SecureCommunicationSendRecordStatus.accepted) {
        original = original.bindTransport('transport-1');
        await store.write(original);
      }
      if (status != SecureCommunicationSendRecordStatus.pending) {
        await store.write(
          original.settle(
            status,
            receipt: status == SecureCommunicationSendRecordStatus.accepted
                ? recordReceipt(original)
                : null,
          ),
        );
      }
      final duplicate = recordFixture(
        logicalId: 'logical-2',
        attemptId: 'attempt-2',
      );
      await expectLater(
        store.write(duplicate),
        throwsA(isA<SecureCommunicationDuplicateSendException>()),
      );
      expect(await store.list(), hasLength(1));
    });
  }
  test(
    'equivalent envelope with different JSON layout is still a duplicate',
    () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final original = recordFixture();
      await store.write(original);
      final pretty = const JsonEncoder.withIndent('  ')
          .convert(jsonDecode(utf8.decode(original.capsule)));
      await expectLater(
        store.write(
          recordFixture(
            logicalId: 'logical-2',
            attemptId: 'attempt-2',
            capsule: OpaqueDeliveryCapsule(
              Uint8List.fromList(utf8.encode(pretty)),
            ),
          ),
        ),
        throwsA(isA<SecureCommunicationDuplicateSendException>()),
      );
    },
  );
  test('attempt sequence and transport ownership reject stale or conflicting writers', () async {
    final store = InMemorySecureCommunicationSendRecordStore();
    final original = recordFixture();
    await store.write(original);
    await store.write(original.bindTransport('transport-1'));
    final other = recordFixture(
      logicalId: 'logical-2',
      attemptId: 'attempt-2',
      slot: 13,
    );
    await store.write(other);
    await expectLater(
      store.write(other.bindTransport('transport-1')),
      throwsStateError,
    );
    await expectLater(
      store.write(original.bindTransport('transport-2')),
      throwsA(anything),
    );
    await store.write(other.settle(SecureCommunicationSendRecordStatus.failed));
    await expectLater(
      store.write(
        recordFixture(logicalId: 'logical-2', attemptId: 'attempt-3', slot: 13),
      ),
      throwsStateError,
    );
  });
}

void _receiptTests() {
  test('exhausted attempt capacity is not advertised as retryable', () {
    final record = recordFixture(
      attemptNumber: SecureCommunicationSendRecord.maxAttempts,
    ).settle(SecureCommunicationSendRecordStatus.failed);
    expect(record.canRetry, isFalse);
  });
  test('accepted receipt must name the pre-bound transport operation', () {
    final original = recordFixture().bindTransport('transport-1');
    expect(
      () => original.settle(
        SecureCommunicationSendRecordStatus.accepted,
        receipt: recordReceipt(original, operationId: 'another-transport'),
      ),
      throwsFormatException,
    );
  });
  test('restored receipt retains independent capsule digest and length', () {
    final bound = recordFixture().bindTransport('transport-1');
    final accepted = bound.settle(
      SecureCommunicationSendRecordStatus.accepted,
      receipt: recordReceipt(bound),
    );
    final json = accepted.toJson();
    final restored = SecureCommunicationSendRecord.fromJson(json);
    expect(restored.receipt!.capsuleDigest, accepted.receipt!.capsuleDigest);
    (json['receipt'] as Map)['capsuleDigest'] = base64Url.encode(
      List.filled(32, 0),
    );
    expect(
      () => SecureCommunicationSendRecord.fromJson(json),
      throwsFormatException,
    );
  });
  test('capsule replacement is rejected even when it is a valid envelope', () {
    final json = recordFixture().toJson();
    json['capsule'] = base64Url.encode(recordFixture(slot: 13).capsule);
    expect(
      () => SecureCommunicationSendRecord.fromJson(json),
      throwsFormatException,
    );
  });
}
