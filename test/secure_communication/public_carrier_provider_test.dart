import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';

import 'public_carrier_test_support.dart';
import 'public_carrier_tls_support.dart';

void main() {
  _ProviderTests().register();
}

final class _ProviderTests {
  late PublicCarrierTlsFixture fixture;
  void register() {
    setUp(() async => fixture = await PublicCarrierTlsFixture.start());
    tearDown(() => fixture.close());
    _registerReadbackTests();
    _registerCancellationTests();
    _registerBoundaryTests();
  }

  void _registerReadbackTests() {
    test('Filebin wire upload and disk readback preserve exact carrier bytes over TLS', () async {
      final service = fixture.services();
      final carrier = TestPublicCarrier();
      final adapter = publicAdapter(carrier, service.openSession);
      addTearDown(adapter.close);
      final result = await sendPublic(adapter);
      expect(result.accepted, isTrue);
      expect(fixture.objects.values.single, [42, 3, 4, 5]);
      expect(fixture.discards, 1);
      expect(await fixture.root.list().toList(), isEmpty);
      expect(fixture.clients.every((client) => client.closed), isTrue);
    });

    for (final diskOnly in [false, true]) {
      test(
        '${diskOnly ? 'disk mutation' : 'provider rewrite'} rejects the public result',
        () async {
          fixture.tamperDownload = !diskOnly;
          fixture.wrongDiskBytes = diskOnly;
          final adapter = publicAdapter(
            TestPublicCarrier(),
            fixture.services().openSession,
          );
          addTearDown(adapter.close);
          final id = adapter.operationIdFor(publicCapsule);
          await expectLater(sendPublic(adapter), throwsStateError);
          expect(adapter.publicationFor(id), isNull);
          expect(fixture.discards, 1);
          expect(await fixture.root.list().toList(), isEmpty);
        },
      );
    }

    test('retained provider temp file is unconfirmed cleanup and disables transport', () async {
      fixture.retainTempFile = true;
      final adapter = publicAdapter(
        TestPublicCarrier(),
        fixture.services().openSession,
      );
      addTearDown(adapter.close);
      await expectLater(
        sendPublic(adapter),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      expect(
        (await adapter.capability()).state,
        SecureCapabilityState.unavailable,
      );
      expect(await fixture.root.list().toList(), hasLength(1));
    });
  }

  void _registerCancellationTests() {
    for (final upload in [true, false]) {
      test(
        'real public TLS ${upload ? 'upload' : 'download'} cancellation releases I/O',
        () async {
          fixture.holdUpload = upload;
          fixture.holdDownload = !upload;
          final adapter = publicAdapter(
            TestPublicCarrier(),
            fixture.services().openSession,
          );
          addTearDown(adapter.close);
          final id = adapter.operationIdFor(publicCapsule);
          final pending = sendPublic(adapter);
          final result = expectLater(
            pending,
            throwsA(isA<SecureTransportCancelledException>()),
          );
          await (upload
                  ? fixture.uploadArrived.future
                  : fixture.downloadArrived.future)
              .timeout(const Duration(seconds: 1));
          await adapter.cancel(id).timeout(const Duration(seconds: 1));
          await result;
          expect(fixture.clients.every((client) => client.closed), isTrue);
          expect(await fixture.root.list().toList(), isEmpty);
          expect((await adapter.capability()).usable, isTrue);
        },
      );
    }
  }

  void _registerBoundaryTests() {
    test('download cleanup failure before a result disables the communication adapter', () async {
      fixture.failBeforeReadback = true;
      final adapter = publicAdapter(
        TestPublicCarrier(),
        fixture.services().openSession,
      );
      addTearDown(adapter.close);
      await expectLater(
        sendPublic(adapter),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      expect((await adapter.capability()).usable, isFalse);
    });

    test('a public provider session cannot upload without consent or replay publication', () async {
      final session = fixture.services().openSession();
      addTearDown(session.close);
      final bytes = Uint8List.fromList([42, 3, 4, 5]);
      expect(
        () => session.upload(carrier: bytes, currentOperationConfirmed: false),
        throwsStateError,
      );
      final uri = await session.upload(
        carrier: bytes,
        currentOperationConfirmed: true,
      );
      expect(
        () => session.upload(carrier: bytes, currentOperationConfirmed: true),
        throwsStateError,
      );
      expect(
        () => session.download(
          uri: uri.replace(path: '/other/file.png'),
          maximumBytes: 4,
          timeout: const Duration(seconds: 1),
        ),
        throwsStateError,
      );
      expect(fixture.requests, 1);
    });
  }
}
