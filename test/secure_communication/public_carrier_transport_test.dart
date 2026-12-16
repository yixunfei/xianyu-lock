import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/secure_artifact_composition.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_public_carrier_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';

import 'public_carrier_test_support.dart';

void main() {
  _registerVerificationTests();
  _registerCancellationTests();
  _registerLateCompletionTests();
  _registerAdmissionTests();
  _registerStageBudgetTests();
  _slowPublication();
}

void _registerVerificationTests() {
  test(
    'publishes only verified embed bytes and retains the bound public result',
    () async {
      final carrier = TestPublicCarrier();
      final session = TestPublicSession();
      final adapter = publicAdapter(carrier, () => session);
      addTearDown(adapter.close);
      final receipt = await sendPublic(adapter);
      expect(session.uploadedCopy, [42, 3, 4, 5]);
      expect(carrier.reveals, 2);
      expect(receipt.capsuleDigest, publicCapsule.sha256Digest);
      final publication = adapter.publicationFor(receipt.operationId)!;
      expect(publication.uri, TestPublicSession.uri);
      expect(
        publication.carrierFingerprint,
        crypto.sha256.convert(session.uploadedCopy!).bytes,
      );
      expect(carrier.embedded, everyElement(0));
      expect(session.downloaded, everyElement(0));
      expect(carrier.source, everyElement(0));
      expect(session.closed, isTrue);
    },
  );

  test('mutated provider readback fails before a success receipt', () async {
    final carrier = TestPublicCarrier();
    final session = TestPublicSession()..tamper = true;
    final adapter = publicAdapter(carrier, () => session);
    addTearDown(adapter.close);
    final id = adapter.operationIdFor(publicCapsule);
    await expectLater(
      sendPublic(adapter),
      throwsA(
        isA<SecureArtifactCompositionException>().having(
          (e) => e.failure,
          'failure',
          SecureArtifactCompositionFailure.publicReadbackFingerprintMismatch,
        ),
      ),
    );
    expect(carrier.reveals, 1);
    expect(adapter.publicationFor(id), isNull);
    expect(session.downloaded, everyElement(0));
    expect(carrier.embedded, everyElement(0));
  });

  test('a carrier revealing different bytes cannot reach the upload', () async {
    final carrier = TestPublicCarrier()..wrongReveal = true;
    final session = TestPublicSession();
    final adapter = publicAdapter(carrier, () => session);
    addTearDown(adapter.close);
    await expectLater(
      sendPublic(adapter),
      throwsA(isA<SecureArtifactCompositionException>()),
    );
    expect(session.uploads, 0);
    expect(carrier.embedded, everyElement(0));
  });

  test('provider close failure isolates the adapter after otherwise valid readback', () async {
    final session = TestPublicSession()..failCleanup = true;
    final adapter = publicAdapter(TestPublicCarrier(), () => session);
    addTearDown(adapter.close);
    await expectLater(
      sendPublic(adapter),
      throwsA(isA<SecureTransportIndeterminateException>()),
    );
    expect(
      (await adapter.capability()).state,
      SecureCapabilityState.unavailable,
    );
  });
}

void _registerCancellationTests() {
  for (final duringUpload in [true, false]) {
    test(
      'registry cancellation during ${duringUpload ? 'upload' : 'download'} settles ownership',
      () async {
        final session = TestPublicSession();
        if (duringUpload) {
          session.uploadResult = Completer<Uri>();
        } else {
          session.downloadResult = Completer<Object>();
        }
        final adapter = publicAdapter(TestPublicCarrier(), () => session);
        addTearDown(adapter.close);
        final registry = SecureTransportRegistry([adapter]);
        late String id;
        final pending = registry.sendExact(
          capsule: publicCapsule,
          selection: publicSelection,
          totalTimeout: const Duration(seconds: 2),
          idleTimeout: const Duration(seconds: 1),
          onOperationStarted: (value) => id = value,
        );
        final result = expectLater(
          pending,
          throwsA(isA<SecureTransportCancelledException>()),
        );
        await (duringUpload
            ? session.uploadEntered.future
            : session.downloadEntered.future);
        await registry.cancel(id);
        await result;
        expect(session.cancelled, isTrue);
        expect(session.closed, isTrue);
        expect(adapter.publicationFor(id), isNull);
        expect(session.downloads, duringUpload ? 0 : 1);
      },
    );
  }

  test(
    'paused progress and stale cancellation do not retain a later attempt',
    () async {
      final sessions = <TestPublicSession>[];
      final adapter = publicAdapter(TestPublicCarrier(), () {
        final session = TestPublicSession();
        sessions.add(session);
        return session;
      });
      addTearDown(adapter.close);
      final firstId = adapter.operationIdFor(publicCapsule);
      final first = sendPublic(adapter);
      final progress = adapter.watchProgress(firstId).listen((_) {})..pause();
      await first.timeout(const Duration(seconds: 1));
      final second = sendPublic(adapter);
      await adapter.cancel(firstId);
      final receipt = await second;
      expect(receipt.operationId, isNot(firstId));
      expect(sessions.last.cancelled, isFalse);
      await progress.cancel();
    },
  );
}

void _registerLateCompletionTests() {
  test('late embed after cancellation is wiped and never uploaded', () async {
    final carrier = TestPublicCarrier()..embedding = Completer<Object>();
    final session = TestPublicSession();
    final adapter = publicAdapter(carrier, () => session);
    addTearDown(adapter.close);
    final id = adapter.operationIdFor(publicCapsule);
    final pending = sendPublic(adapter);
    final result = expectLater(
      pending,
      throwsA(isA<SecureTransportIndeterminateException>()),
    );
    await adapter.cancel(id).timeout(const Duration(seconds: 1));
    await result;
    final late = Uint8List.fromList([42, 3, 4, 5]);
    carrier.embedding!.complete(late);
    await session.closedSignal.future.timeout(const Duration(seconds: 1));
    expect(late, everyElement(0));
    expect(session.uploads, 0);
    expect(session.closed, isTrue);
    expect((await adapter.capability()).usable, isFalse);
  });

  test('total timeout cancels provider work without counting status bytes as payload', () async {
    final session = TestPublicSession()..uploadResult = Completer<Uri>();
    final adapter = publicAdapter(TestPublicCarrier(), () => session);
    addTearDown(adapter.close);
    await expectLater(
      sendPublic(
        adapter,
        total: const Duration(milliseconds: 100),
        idle: const Duration(milliseconds: 40),
      ),
      throwsA(isA<TimeoutException>()),
    );
    expect(session.cancelled, isTrue);
    expect(session.downloads, 0);
  });
}

void _registerAdmissionTests() {
  test(
    'product adapter remains unverified without opening the provider',
    () async {
      var opened = false;
      final adapter = SecurePublicCarrierTransportAdapter(
        carrierPort: TestPublicCarrier(),
        locatorHandle: publicLocator(),
        carrierSource: Uint8List.fromList([8, 8, 8]),
        openSession: () {
          opened = true;
          return TestPublicSession();
        },
      );
      addTearDown(adapter.close);
      expect(
        (await adapter.capability()).state,
        SecureCapabilityState.unverified,
      );
      await expectLater(sendPublic(adapter), throwsStateError);
      expect(opened, isFalse);
    },
  );

  test(
    'public route cannot be selected automatically or without current consent',
    () async {
      final session = TestPublicSession();
      final adapter = publicAdapter(TestPublicCarrier(), () => session);
      addTearDown(adapter.close);
      for (final kind in [
        SecureTransportKind.publicCarrier,
        SecureTransportKind.automatic,
      ]) {
        await expectLater(
          adapter.sendExact(
            capsule: publicCapsule,
            selection: SecureTransportSelection(
              kind: kind,
              explicitUserChoice: false,
            ),
            totalTimeout: const Duration(seconds: 1),
            idleTimeout: const Duration(seconds: 1),
          ),
          throwsStateError,
        );
      }
      expect(session.uploads, 0);
    },
  );
}

void _registerStageBudgetTests() {
  test(
    'synchronous encoding exceeding the total deadline cannot start an upload',
    () async {
      final session = TestPublicSession();
      final carrier = TestPublicCarrier()
        ..onEmbed = () => sleep(const Duration(milliseconds: 60));
      final adapter = publicAdapter(carrier, () => session);
      addTearDown(adapter.close);
      await expectLater(
        sendPublic(
          adapter,
          total: const Duration(milliseconds: 30),
          idle: const Duration(milliseconds: 30),
        ),
        throwsA(isA<TimeoutException>()),
      );
      expect(session.uploads, 0);
    },
  );

  test(
    'late upload success after unconfirmed cancellation cannot start readback',
    () async {
      final session = TestPublicSession()
        ..ignoreCancellation = true
        ..uploadResult = Completer<Uri>();
      final carrier = TestPublicCarrier();
      final adapter = publicAdapter(carrier, () => session);
      addTearDown(adapter.close);
      final id = adapter.operationIdFor(publicCapsule);
      final pending = sendPublic(adapter);
      final result = expectLater(
        pending,
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      await session.uploadEntered.future;
      await adapter.cancel(id);
      await result;
      session.uploadResult!.complete(TestPublicSession.uri);
      await session.closedSignal.future.timeout(const Duration(seconds: 1));
      expect(session.downloads, 0);
      expect(carrier.embedded, everyElement(0));
      expect(adapter.publicationFor(id), isNull);
    },
  );
}

void _slowPublication() {
  test('opaque upload may exceed idle budget and still verify before total deadline', () async {
    final session = TestPublicSession()..uploadResult = Completer<Uri>();
    final adapter = publicAdapter(TestPublicCarrier(), () => session);
    addTearDown(adapter.close);
    final pending = sendPublic(adapter, idle: const Duration(milliseconds: 20));
    await session.uploadEntered.future;
    await Future<void>.delayed(const Duration(milliseconds: 100));
    session.uploadResult!.complete(TestPublicSession.uri);
    final receipt = await pending;
    expect(receipt.accepted, isTrue);
    expect(session.downloads, 1);
    expect(session.cancelled, isFalse);
  }, timeout: const Timeout(Duration(seconds: 5)));
}
