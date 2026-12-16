import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/public_carrier_reference.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

import 'channel_session_support.dart';
import 'public_carrier_test_support.dart';

/// A confirmed upload whose read-back fails leaves remote bytes behind. These
/// cases pin the recovery hint: it is recorded, it never becomes a receipt, and
/// it never unlocks a retry.
void main() {
  _adapterTests();
  _recordTests();
  _redactionTests();
}

void _adapterTests() {
  test(
    'readback failure exposes the confirmed upload as an unverified location',
    () async {
      final session = TestPublicSession()..tamper = true;
      final adapter = publicAdapter(TestPublicCarrier(), () => session);
      addTearDown(adapter.close);
      final id = adapter.operationIdFor(publicCapsule);
      await expectLater(sendPublic(adapter), throwsA(isA<Exception>()));
      final hint = adapter.unverifiedPublicationFor(id);
      expect(hint, isNotNull);
      expect(hint!.verified, isFalse);
      expect(hint.uri, TestPublicSession.uri);
      expect(
        hint.carrierFingerprint,
        crypto.sha256.convert(session.uploadedCopy!).bytes,
      );
      expect(adapter.publicationFor(id), isNull);
    },
  );

  test('a failure before any upload exposes no recovery hint', () async {
    final carrier = TestPublicCarrier()..wrongReveal = true;
    final adapter = publicAdapter(carrier, TestPublicSession.new);
    addTearDown(adapter.close);
    final id = adapter.operationIdFor(publicCapsule);
    await expectLater(sendPublic(adapter), throwsA(isA<Exception>()));
    expect(adapter.unverifiedPublicationFor(id), isNull);
    expect(adapter.latestUnverifiedPublication, isNull);
  });

  test(
    'a later verified publication clears the earlier recovery hint',
    () async {
      var tamper = true;
      final sessions = <TestPublicSession>[];
      final adapter = publicAdapter(TestPublicCarrier(), () {
        final session = TestPublicSession()..tamper = tamper;
        sessions.add(session);
        return session;
      });
      addTearDown(adapter.close);
      final firstId = adapter.operationIdFor(publicCapsule);
      await expectLater(sendPublic(adapter), throwsA(isA<Exception>()));
      expect(adapter.unverifiedPublicationFor(firstId), isNotNull);
      tamper = false;
      final secondId = adapter.operationIdFor(publicCapsule);
      await sendPublic(adapter);
      expect(adapter.publicationFor(secondId), isNotNull);
      expect(adapter.unverifiedPublicationFor(secondId), isNull);
      expect(adapter.unverifiedPublicationFor(firstId), isNull);
      expect(sessions, hasLength(2));
    },
  );
}

void _recordTests() {
  test(
    'a failed public send persists the unverified location without a receipt',
    () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final provider = TestPublicSession()..tamper = true;
      final adapter = publicAdapter(TestPublicCarrier(), () => provider);
      addTearDown(adapter.close);
      await expectLater(
        session.send(
          artifact: channelArtifact(),
          selection: publicSelection,
          publicCarrier: adapter,
        ),
        throwsA(isA<Exception>()),
      );
      final record = (await store.list()).single;
      expect(record.status, SecureCommunicationSendRecordStatus.indeterminate);
      expect(record.receipt, isNull);
      expect(record.publicCarrierVerified, isFalse);
      expect(record.publicCarrier!.uri, TestPublicSession.uri);
      expect(
        record.publicCarrier!.fingerprint,
        crypto.sha256.convert(provider.uploadedCopy!).bytes,
      );
      expect(record.canRetry, isFalse);
    },
  );

  test('an accepted receipt cannot carry an unverified carrier reference', () {
    final pending = SecureCommunicationSendRecord(
      logicalOperationId: 'public-recovery',
      attemptId: 'attempt-1',
      selection: publicSelection,
      capsule: OpaqueDeliveryCapsule(channelArtifact().encode()),
      status: SecureCommunicationSendRecordStatus.pending,
      updatedAt: DateTime.utc(2026, 9, 14),
    );
    final bound = pending.bindTransport('transport-1');
    expect(
      () => bound.settle(
        SecureCommunicationSendRecordStatus.accepted,
        receipt: TransportDispatchReceipt(
          operationId: 'transport-1',
          transport: SecureTransportKind.publicCarrier,
          accepted: true,
          capsuleDigest: bound.capsuleDigest,
          capsuleLength: bound.capsuleLength,
        ),
        publicCarrier: _unverifiedReference(),
      ),
      throwsFormatException,
    );
  });

  test('an unverified reference cannot be attached to an accepted attempt', () {
    expect(
      () => SecureCommunicationSendRecord(
        logicalOperationId: 'public-recovery',
        attemptId: 'attempt-1',
        selection: publicSelection,
        capsule: OpaqueDeliveryCapsule(channelArtifact().encode()),
        status: SecureCommunicationSendRecordStatus.accepted,
        updatedAt: DateTime.utc(2026, 9, 14),
        receipt: null,
        publicCarrier: _unverifiedReference(),
      ),
      throwsFormatException,
    );
  });
}

void _redactionTests() {
  test('a reference never prints its location or fingerprint', () {
    expect(_unverifiedReference().toString(), isNot(contains('filebin')));
    expect(_unverifiedReference().toString(), isNot(contains('https')));
    expect(_unverifiedReference().toString(), contains('unverified'));
  });
}

SecurePublicCarrierReference _unverifiedReference() =>
    SecurePublicCarrierReference(
      uri: TestPublicSession.uri,
      fingerprint: Uint8List.fromList(List.filled(32, 8)),
      verified: false,
    );
