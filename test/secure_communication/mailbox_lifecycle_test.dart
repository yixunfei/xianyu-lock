import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';

import 'mailbox_lifecycle_support.dart';

void main() {
  test(
    'mailbox size mismatch never reserves an operation or starts PUT',
    () async {
      final client = LifecycleMailboxClient((_) async => mailboxResponse(201));
      final adapter = await admittedMailbox(client);
      addTearDown(adapter.close);
      final registry = SecureTransportRegistry([adapter]);
      var reserved = 0;
      var started = 0;
      Future<TransportDispatchReceipt> send(int length) => registry.sendExact(
        capsule: OpaqueDeliveryCapsule(Uint8List(length)),
        selection: mailboxSelection,
        totalTimeout: const Duration(seconds: 2),
        idleTimeout: const Duration(seconds: 1),
        beforeOperationStarted: (_) async {
          reserved++;
        },
        onOperationStarted: (_) {
          started++;
        },
      );
      for (final size in [3, 5]) {
        await expectLater(
          send(size),
          throwsA(isA<SecureTransportLengthMismatch>()),
        );
        expect((reserved, started, client.calls), (0, 0, 0));
      }
      expect((await send(4)).accepted, isTrue);
      expect((reserved, started, client.calls), (1, 1, 1));
    },
  );
  _registerCancellationTests();
  _registerCleanupTests();
  _registerBudgetTests();
  _registerUnconfirmedResponseTests();
  _registerReservationTest();
}

void _registerCancellationTests() {
  test(
    'registry cancellation aborts the owned request before headers',
    () async {
      final entered = Completer<void>();
      final aborted = Completer<void>();
      final client = LifecycleMailboxClient((request) async {
        entered.complete();
        await (request as http.Abortable).abortTrigger;
        aborted.complete();
        throw http.RequestAbortedException();
      });
      final adapter = await admittedMailbox(client);
      addTearDown(adapter.close);
      final registry = SecureTransportRegistry([adapter]);
      late String operationId;
      final pending = registry.sendExact(
        capsule: mailboxCapsule,
        selection: mailboxSelection,
        totalTimeout: const Duration(seconds: 2),
        idleTimeout: const Duration(seconds: 1),
        onOperationStarted: (id) => operationId = id,
      );
      final result = expectLater(
        pending,
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await entered.future;
      await registry.cancel(operationId);
      await result;
      expect(aborted.isCompleted, isTrue);
      expect((await adapter.capability()).usable, isTrue);
      expect(client.closed, isFalse);
    },
  );

  test(
    'cancelled response releases paused progress and permits a fresh attempt',
    () async {
      final listening = Completer<void>();
      final released = Completer<void>();
      final body = StreamController<List<int>>(
        onListen: listening.complete,
        onCancel: released.complete,
      );
      var attempts = 0;
      final adapter = await admittedMailbox(
        LifecycleMailboxClient((_) async {
          if (++attempts == 1) return http.StreamedResponse(body.stream, 201);
          return mailboxResponse(201);
        }),
      );
      addTearDown(adapter.close);
      final firstId = adapter.operationIdFor(mailboxCapsule);
      final first = dispatchMailbox(adapter);
      final result = expectLater(
        first,
        throwsA(isA<SecureTransportCancelledException>()),
      );
      final subscription = adapter.watchProgress(firstId).listen((_) {})
        ..pause();
      await listening.future;
      await adapter.cancel(firstId).timeout(const Duration(seconds: 1));
      await result;
      expect(released.isCompleted, isTrue);
      final secondId = adapter.operationIdFor(mailboxCapsule);
      expect(secondId, isNot(firstId));
      final second = dispatchMailbox(adapter);
      await adapter.cancel(firstId);
      expect((await second).accepted, isTrue);
      await subscription.cancel();
      await body.close();
    },
  );
}

void _registerCleanupTests() {
  test(
    'ignored abort is bounded, isolated, and its late response is discarded',
    () async {
      final headers = Completer<http.StreamedResponse>();
      final aborted = Completer<void>();
      final client = LifecycleMailboxClient((request) {
        unawaited(
          (request as http.Abortable).abortTrigger!.then(
            (_) => aborted.complete(),
          ),
        );
        return headers.future;
      });
      final adapter = await admittedMailbox(client);
      addTearDown(adapter.close);
      final id = adapter.operationIdFor(mailboxCapsule);
      final pending = dispatchMailbox(adapter);
      final result = expectLater(
        pending,
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      await adapter.cancel(id).timeout(const Duration(seconds: 1));
      await result;
      expect(aborted.isCompleted, isTrue);
      expect(
        (await adapter.capability()).state,
        SecureCapabilityState.unavailable,
      );
      final released = Completer<void>();
      final body = StreamController<List<int>>(onCancel: released.complete);
      headers.complete(http.StreamedResponse(body.stream, 201));
      await released.future.timeout(const Duration(seconds: 1));
      await body.close();
      await expectLater(
        dispatchMailbox(adapter),
        throwsA(isA<SecureMailboxException>()),
      );
      expect(client.calls, 1);
    },
  );

  test(
    'close aborts an active take without waiting on progress consumers',
    () async {
      final entered = Completer<void>();
      final adapter = await admittedMailbox(
        LifecycleMailboxClient((request) async {
          entered.complete();
          await (request as http.Abortable).abortTrigger;
          throw http.RequestAbortedException();
        }),
      );
      final result = expectLater(
        adapter.take(
          mailboxCapability: mailboxCapability,
          maximumBytes: 4,
          timeout: const Duration(seconds: 2),
        ),
        throwsA(
          isA<SecureMailboxException>().having(
            (e) => e.code,
            'code',
            SecureMailboxFailureCode.cancelled,
          ),
        ),
      );
      await entered.future;
      await adapter.close().timeout(const Duration(seconds: 1));
      await result;
      expect((await adapter.capability()).usable, isFalse);
    },
  );
}

void _registerBudgetTests() {
  test('PUT total timeout aborts the pending header request', () async {
    final aborted = Completer<void>();
    final adapter = await admittedMailbox(
      LifecycleMailboxClient((request) async {
        await (request as http.Abortable).abortTrigger;
        aborted.complete();
        throw http.RequestAbortedException();
      }),
    );
    addTearDown(adapter.close);
    await expectLater(
      dispatchMailbox(
        adapter,
        total: const Duration(milliseconds: 100),
        idle: const Duration(milliseconds: 40),
      ),
      throwsA(isA<TimeoutException>()),
    );
    expect(aborted.isCompleted, isTrue);
    expect((await adapter.capability()).usable, isTrue);
  });

  test('GET total deadline remains fixed during a slow response', () async {
    Timer? drip;
    final released = Completer<void>();
    late final StreamController<List<int>> body;
    body = StreamController<List<int>>(
      onListen: () => drip = Timer.periodic(
        const Duration(milliseconds: 20),
        (_) => body.add([1]),
      ),
      onCancel: () {
        drip?.cancel();
        released.complete();
      },
    );
    final adapter = await admittedMailbox(
      LifecycleMailboxClient(
        (_) async => http.StreamedResponse(
          body.stream,
          200,
          headers: {'content-type': 'application/octet-stream'},
        ),
      ),
    );
    addTearDown(adapter.close);
    await expectLater(
      adapter.take(
        mailboxCapability: mailboxCapability,
        maximumBytes: 4,
        timeout: const Duration(milliseconds: 75),
      ),
      throwsA(
        isA<SecureMailboxException>().having(
          (e) => e.code,
          'code',
          SecureMailboxFailureCode.timeout,
        ),
      ),
    );
    expect(released.isCompleted, isTrue);
    await body.close();
  });

  test('single request ownership rejects overlapping GET and DELETE', () async {
    final headers = Completer<http.StreamedResponse>();
    final adapter = await admittedMailbox(
      LifecycleMailboxClient((_) => headers.future),
    );
    addTearDown(adapter.close);
    final pending = dispatchMailbox(adapter);
    await expectLater(
      adapter.take(
        mailboxCapability: mailboxCapability,
        maximumBytes: 4,
        timeout: const Duration(seconds: 1),
      ),
      throwsStateError,
    );
    await expectLater(adapter.deleteBestEffort(), throwsStateError);
    headers.complete(mailboxResponse(201));
    expect((await pending).accepted, isTrue);
  });
}

void _registerUnconfirmedResponseTests() {
  for (final fails in [false, true]) {
    test(
      'response cleanup ${fails ? 'failure' : 'stall'} isolates the adapter',
      () async {
        final listening = Completer<void>();
        final cleanup = Completer<void>();
        final body = StreamController<List<int>>(
          onListen: listening.complete,
          onCancel: () => fails
              ? Future<void>.error(StateError('cleanup failed'))
              : cleanup.future,
        );
        final adapter = await admittedMailbox(
          LifecycleMailboxClient(
            (_) async => http.StreamedResponse(body.stream, 201),
          ),
        );
        addTearDown(adapter.close);
        final id = adapter.operationIdFor(mailboxCapsule);
        final pending = dispatchMailbox(adapter);
        final result = expectLater(
          pending,
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        await listening.future;
        await adapter.cancel(id).timeout(const Duration(seconds: 1));
        await result;
        expect((await adapter.capability()).usable, isFalse);
        cleanup.complete();
        await body.close();
      },
    );
  }
}

void _registerReservationTest() {
  test(
    'a receive owns the request slot before a send can reserve an ID',
    () async {
      final headers = Completer<http.StreamedResponse>();
      final adapter = await admittedMailbox(
        LifecycleMailboxClient((request) async {
          return request.method == 'GET'
              ? headers.future
              : mailboxResponse(201);
        }),
      );
      addTearDown(adapter.close);
      final incoming = adapter.take(
        mailboxCapability: mailboxCapability,
        maximumBytes: 4,
        timeout: const Duration(seconds: 1),
      );
      expect(() => adapter.operationIdFor(mailboxCapsule), throwsStateError);
      headers.complete(mailboxResponse(404));
      expect(await incoming, isNull);
      expect((await dispatchMailbox(adapter)).accepted, isTrue);
    },
  );
}
