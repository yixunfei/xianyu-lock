import 'file_send_record_store.dart';

import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_public_download.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

import 'channel_session_support.dart';
import 'public_carrier_test_support.dart';
import 'public_carrier_tls_support.dart';

void main() {
  _publicationTests();
  _receptionTests();
  _downloadFailureTests();
}

void _publicationTests() {
  test(
    'public URL and fingerprint survive store reopen with exact capsule',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'cvt-public-record-',
      );
      addTearDown(() => directory.delete(recursive: true));
      final file = '${directory.path}/sends.json';
      final store = FileSecureCommunicationSendRecordStore(file);
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final provider = TestPublicSession();
      final adapter = publicAdapter(TestPublicCarrier(), () => provider);
      addTearDown(adapter.close);
      final artifact = channelArtifact();
      final receipt = await session.send(
        artifact: artifact,
        selection: publicSelection,
        publicCarrier: adapter,
      );
      final records = await FileSecureCommunicationSendRecordStore(file).list();
      final record = records.single;
      expect(record.status, SecureCommunicationSendRecordStatus.accepted);
      expect(record.receipt!.operationId, receipt.operationId);
      expect(record.capsule, artifact.encode());
      expect(record.publicCarrier!.uri, TestPublicSession.uri);
      expect(
        record.publicCarrier!.fingerprint,
        crypto.sha256.convert(provider.uploadedCopy!).bytes,
      );
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  test(
    'public receipt persistence failure stays indeterminate without retry',
    () async {
      final store = _FailPublicReceiptStore();
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final provider = TestPublicSession();
      final adapter = publicAdapter(TestPublicCarrier(), () => provider);
      addTearDown(adapter.close);
      await expectLater(
        session.send(
          artifact: channelArtifact(),
          selection: publicSelection,
          publicCarrier: adapter,
        ),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      expect(session.requiresReopen, isTrue);
      expect((await store.list()).single.canRetry, isFalse);
      expect(provider.uploads, 1);
    },
  );
}

void _receptionTests() {
  test('independent public receiver verifies and cleans up before protocol ingress', () async {
    final fixture = await PublicCarrierTlsFixture.start();
    addTearDown(fixture.close);
    final artifact = channelArtifact();
    fixture.objects['/bin/carrier.png'] = artifact.encode();
    final received = <SecureCommunicationArtifact>[];
    final session = channelSession(
      receive: (value) async {
        expect(await fixture.root.list().toList(), isEmpty);
        received.add(value);
      },
    );
    addTearDown(session.dispose);
    await session.receivePublicCarrier(
      uri: TestPublicSession.uri,
      download: SecureCommunicationPublicDownload(
        service: fixture.services().downloads,
      ),
      reveal: (bytes) async => OpaqueDeliveryCapsule(bytes),
    );
    expect(received.single.encode(), artifact.encode());
    expect(session.pendingPublic, isFalse);
    expect(fixture.requests, 1);
  }, timeout: const Timeout(Duration(seconds: 30)));

  test('routing rejection retains ciphertext for explicit verification without another GET', () async {
    final fixture = await PublicCarrierTlsFixture.start();
    addTearDown(fixture.close);
    fixture.objects['/bin/carrier.png'] = channelArtifact().encode();
    var accepts = 0;
    final session = channelSession(
      prepareDurableReceive: (_) async {
        if (++accepts == 1) throw StateError('Session not selected.');
      },
    );
    addTearDown(session.dispose);
    await expectLater(
      session.receivePublicCarrier(
        uri: TestPublicSession.uri,
        download: SecureCommunicationPublicDownload(
          service: fixture.services().downloads,
        ),
        reveal: (bytes) async => OpaqueDeliveryCapsule(bytes),
      ),
      throwsStateError,
    );
    expect(session.pendingPublic, isTrue);
    await session.continuePublicReception();
    expect(session.pendingPublic, isFalse);
    expect(accepts, 2);
    expect(fixture.requests, 1);
  }, timeout: const Timeout(Duration(seconds: 30)));

  test('remote snapshot is rejected before protocol ingress', () async {
    final fixture = await PublicCarrierTlsFixture.start();
    addTearDown(fixture.close);
    fixture.objects['/bin/carrier.png'] = channelArtifact(kind: 'snapshot')
        .encode();
    var accepts = 0;
    final session = channelSession(
      receive: (_) async {
        accepts++;
      },
    );
    addTearDown(session.dispose);
    await expectLater(
      session.receivePublicCarrier(
        uri: TestPublicSession.uri,
        download: SecureCommunicationPublicDownload(
          service: fixture.services().downloads,
        ),
        reveal: (bytes) async => OpaqueDeliveryCapsule(bytes),
      ),
      throwsFormatException,
    );
    expect(accepts, 0);
    expect(session.pendingPublic, isFalse);
    expect(await fixture.root.list().toList(), isEmpty);
  }, timeout: const Timeout(Duration(seconds: 30)));
}

void _downloadFailureTests() {
  for (final failure in ['disk', 'fingerprint', 'cleanup']) {
    test('public reception rejects $failure failure before reveal', () async {
      final fixture = await PublicCarrierTlsFixture.start();
      addTearDown(fixture.close);
      fixture.objects['/bin/carrier.png'] = Uint8List.fromList([1, 2, 3]);
      fixture.wrongDiskBytes = failure == 'disk';
      fixture.retainTempFile = failure == 'cleanup';
      final session = channelSession();
      addTearDown(session.dispose);
      var reveals = 0;
      await expectLater(
        session.receivePublicCarrier(
          uri: TestPublicSession.uri,
          expectedSha256: failure == 'fingerprint' ? '0' * 64 : null,
          download: SecureCommunicationPublicDownload(
            service: fixture.services().downloads,
          ),
          reveal: (bytes) async {
            reveals++;
            return OpaqueDeliveryCapsule(bytes);
          },
        ),
        throwsA(isA<Exception>()),
      );
      expect(reveals, 0);
      expect(session.pendingPublic, isFalse);
      expect(session.requiresReopen, failure == 'cleanup');
    }, timeout: const Timeout(Duration(seconds: 30)));
  }

  test('cancelling a held download never reaches reveal', () async {
    final fixture = await PublicCarrierTlsFixture.start();
    addTearDown(fixture.close);
    fixture.holdDownload = true;
    final session = channelSession();
    addTearDown(session.dispose);
    var reveals = 0;
    final result = expectLater(
      session.receivePublicCarrier(
        uri: TestPublicSession.uri,
        download: SecureCommunicationPublicDownload(
          service: fixture.services().downloads,
        ),
        reveal: (bytes) async {
          reveals++;
          return OpaqueDeliveryCapsule(bytes);
        },
      ),
      throwsA(isA<Exception>()),
    );
    await fixture.downloadArrived.future.timeout(const Duration(seconds: 5));
    await session.cancel().timeout(const Duration(seconds: 5));
    await result;
    expect(reveals, 0);
    expect(session.pendingPublic, isFalse);
  }, timeout: const Timeout(Duration(seconds: 15)));
}

final class _FailPublicReceiptStore
    implements SecureCommunicationSendRecordStore {
  final inner = InMemorySecureCommunicationSendRecordStore();
  @override
  Future<List<SecureCommunicationSendRecord>> list() => inner.list();
  @override
  Future<SecureCommunicationSendRecord?> read(String id) => inner.read(id);
  @override
  Future<void> write(SecureCommunicationSendRecord record) {
    if (record.publicCarrier != null) throw const FileSystemException('Full');
    return inner.write(record);
  }
}
