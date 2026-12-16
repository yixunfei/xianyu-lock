import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/send_origin.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_send_origin.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

import 'send_origin_support.dart';
import 'send_record_support.dart';

void main() {
  _artifactTests();
  _recordTests();
  _nativeBoundaryTests();
}

void _artifactTests() {
  test(
    'local origin is immutable and never exported with the wire envelope',
    () {
      final wire = Uint8List.fromList([1, 4, 9, 16]);
      final origin = originFixture(wire: wire);
      final artifact = SecureCommunicationArtifact(
        kind: 'message',
        generation: Uint8List.fromList(List.filled(16, 7)),
        senderRole: 1,
        slot: 12,
        bytes: wire,
        nativeOrigin: origin,
      );
      expect(() => origin.bytes[0] = 0, throwsUnsupportedError);
      expect(jsonDecode(utf8.decode(artifact.encode())), hasLength(6));
      expect(
        SecureCommunicationArtifact.decode(artifact.encode()).nativeOrigin,
        isNull,
      );
      expect(artifact.nativeOrigin, same(origin));
      for (final field in [
        'kind',
        'generation',
        'senderRole',
        'slot',
        'wire',
      ]) {
        expect(
          () => SecureCommunicationArtifact(
            kind: field == 'kind' ? 'invitation' : 'message',
            generation: Uint8List.fromList(
              List.filled(16, field == 'generation' ? 8 : 7),
            ),
            senderRole: field == 'senderRole' ? 2 : 1,
            slot: field == 'slot' ? 13 : 12,
            bytes: field == 'wire' ? Uint8List.fromList([5]) : wire,
            nativeOrigin: origin,
          ),
          throwsFormatException,
          reason: field,
        );
      }
    },
  );
  test('origin encoding requires canonical bounded base64', () {
    final origin = originFixture(wire: Uint8List.fromList([1]));
    final encoded = base64Url.encode(origin.bytes);
    expect(SecureCommunicationSendOrigin.decode(encoded).bytes, origin.bytes);
    for (final invalid in [
      encoded.replaceAll('=', ''),
      '$encoded ',
      'A' * 217,
    ]) {
      expect(
        () => SecureCommunicationSendOrigin.decode(invalid),
        throwsFormatException,
      );
    }
  });
}

void _recordTests() {
  test(
    'v1 round trip and exact retry preserve origin through settlement',
    () async {
      final origin = originFixture(wire: Uint8List.fromList([1, 4, 9, 16]));
      final first = recordFixture(origin: origin);
      final decoded = SecureCommunicationSendRecord.fromJson(first.toJson());
      expect(decoded.nativeOrigin!.bytes, origin.bytes);
      final store = InMemorySecureCommunicationSendRecordStore();
      await store.write(decoded);
      final bound = decoded.bindTransport('first-transport');
      await store.write(bound);
      await store.write(
        bound.settle(SecureCommunicationSendRecordStatus.failed),
      );
      final retry = recordFixture(
        origin: decoded.nativeOrigin,
        attemptId: 'retry',
        attemptNumber: 2,
      );
      await store.write(retry);
      final retryBound = retry.bindTransport('retry-transport');
      await store.write(retryBound);
      await store.write(
        retryBound.settle(
          SecureCommunicationSendRecordStatus.accepted,
          receipt: recordReceipt(retryBound),
        ),
      );
      final saved = (await store.list()).single;
      expect(saved.nativeOrigin!.bytes, origin.bytes);
      expect(saved.capsule, first.capsule);
      expect(saved.attemptNumber, 2);
      final legacy = first.toJson()..['version'] = 3;
      expect(
        () => SecureCommunicationSendRecord.fromJson(legacy),
        throwsFormatException,
      );
    },
  );
  test(
    'recovered outbox at a new slot cannot bypass logical send barriers',
    () async {
      final wire = Uint8List.fromList([1, 4, 9, 16]);
      final first = recordFixture(origin: originFixture(wire: wire));
      final later = recordFixture(
        logicalId: 'later',
        attemptId: 'later',
        slot: 13,
        origin: originFixture(wire: wire, slot: 13),
      );
      expect(later.artifactDigest, isNot(first.artifactDigest));
      final store = InMemorySecureCommunicationSendRecordStore();
      await store.write(first);
      await expectLater(
        store.write(later),
        throwsA(isA<SecureCommunicationDuplicateSendException>()),
      );
      expect((await store.list()).single.capsule, first.capsule);
    },
  );
  test(
    'another token cannot replace origin during settlement or retry',
    () async {
      final wire = Uint8List.fromList([1, 4, 9, 16]);
      final first = recordFixture(origin: originFixture(wire: wire));
      final store = InMemorySecureCommunicationSendRecordStore();
      await store.write(first);
      final changed = recordFixture(
        origin: originFixture(wire: wire, command: 4),
      );
      await expectLater(
        store.write(changed.settle(SecureCommunicationSendRecordStatus.failed)),
        throwsStateError,
      );
      await store.write(
        first.settle(SecureCommunicationSendRecordStatus.failed),
      );
      await expectLater(
        store.write(
          recordFixture(
            origin: changed.nativeOrigin,
            attemptId: 'retry',
            attemptNumber: 2,
          ),
        ),
        throwsStateError,
      );
    },
  );
}

void _nativeBoundaryTests() {
  test('result binding rejects absent, mismatched and unrelated origins', () {
    final wire = Uint8List.fromList([1, 4, 9, 16]);
    final origin = originFixture(wire: wire);
    for (final operation in [5, 12, 13, 15]) {
      validateNativeJobSendOrigin(origin, operation, wire);
      expect(
        () => validateNativeJobSendOrigin(null, operation, wire),
        throwsFormatException,
      );
    }
    expect(
      () => validateNativeJobSendOrigin(origin, 7, wire),
      throwsFormatException,
    );
    expect(
      () => validateNativeJobSendOrigin(origin, 5, Uint8List(1)),
      throwsFormatException,
    );
    expect(
      () => validateNativeJobSendOrigin(origin, 10, wire),
      throwsFormatException,
    );
    validateNativeJobSendOrigin(null, 13, Uint8List(0));
    validateNativeJobSendOrigin(null, 10, Uint8List(128));
  });
  test('built origin ABI rejects an invalid native job handle', () {
    expect(
      () => readNativeJobSendOrigin(0),
      throwsA(
        isA<SecureCommunicationNativeException>().having(
          (e) => e.code,
          'code',
          anyOf(9, 12),
        ),
      ),
    );
  });
}
