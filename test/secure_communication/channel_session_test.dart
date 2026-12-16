import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_atomic_file_target.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';

import 'channel_session_support.dart';

import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

void main() {
  _mailboxTests();
  _fileTests();
  _cancellationTests();
  test('channel send persists an accepted barrier and exact capsule', () async {
    final store = InMemorySecureCommunicationSendRecordStore();
    final client = ChannelMailboxClient();
    final session = channelSession(client: client, sendRecordStore: store);
    addTearDown(session.dispose);
    await session.configureMailbox(channelSettings());
    final artifact = channelArtifact();
    await session.send(artifact: artifact, selection: channelMailboxSelection);
    final records = await session.listSendRecords();
    expect(records, hasLength(1));
    expect(records.single.status.name, 'accepted');
    expect(records.single.capsule, orderedEquals(artifact.encode()));
    await expectLater(
      session.resumeSend(
        records.single.logicalOperationId,
        selection: channelMailboxSelection,
      ),
      throwsA(isA<StateError>()),
    );
  });
}

void _mailboxTests() {
  test(
    'configured mailbox sends exact envelope and receives through verifier',
    () async {
      final client = ChannelMailboxClient();
      final received = <String>[];
      final session = channelSession(
        client: client,
        receive: (artifact) async => received.add(artifact.kind),
      );
      addTearDown(session.dispose);
      await session.configureMailbox(channelSettings());
      final artifact = channelArtifact();
      final receipt = await session.send(
        artifact: artifact,
        selection: channelMailboxSelection,
      );
      expect(receipt.accepted, isTrue);
      expect(client.stored, orderedEquals(artifact.encode()));
      await session.receiveMailbox();
      expect(received, ['message']);
      expect(session.pending, isFalse);
      expect(client.deletes, 0);
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );

  test('preflight rejection retains one object without another GET', () async {
    final client = ChannelMailboxClient()..stored = channelArtifact().encode();
    var reject = true;
    final session = channelSession(
      client: client,
      prepareDurableReceive: (_) async {
        if (reject) throw StateError('Native recovery required');
      },
    );
    addTearDown(session.dispose);
    await session.configureMailbox(channelSettings());
    await expectLater(session.receiveMailbox(), throwsStateError);
    expect(session.pending, isTrue);
    await expectLater(
      session.configureMailbox(channelSettings()),
      throwsStateError,
    );
    reject = false;
    await session.receiveMailbox();
    expect(client.gets, 1);
    expect(session.pending, isFalse);
  });

  test('network snapshot is rejected before native receive', () async {
    final artifact = channelArtifact(kind: 'snapshot');
    final client = ChannelMailboxClient()..stored = artifact.encode();
    var received = false;
    final session = channelSession(
      client: client,
      receive: (_) async => received = true,
    );
    addTearDown(session.dispose);
    await session.configureMailbox(channelSettings(artifact: artifact));
    await expectLater(session.receiveMailbox(), throwsFormatException);
    expect(received, isFalse);
    expect(session.pending, isFalse);
    await expectLater(
      session.send(artifact: artifact, selection: channelMailboxSelection),
      throwsFormatException,
    );
    expect(client.puts, 0);
  });

  test(
    'cancelled read closes configuration and never invokes native receive',
    () async {
      final client = ChannelMailboxClient()..holdRead = Completer<void>();
      var received = false;
      final session = channelSession(
        client: client,
        receive: (_) async => received = true,
      );
      addTearDown(session.dispose);
      await session.configureMailbox(channelSettings());
      final operation = session.receiveMailbox();
      final failure = expectLater(operation, throwsA(anything));
      await _until(() => client.gets == 1);
      await session.cancel();
      await failure;
      expect(client.readCancelled, isTrue);
      expect(session.mailboxConfigured, isFalse);
      expect(received, isFalse);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}

void _fileTests() {
  test(
    'file channel writes real exact bytes and admits snapshots only explicitly',
    () async {
      final dir = await Directory.systemTemp.createTemp('cvt-channel-test-');
      addTearDown(() => dir.delete(recursive: true));
      final session = channelSession();
      addTearDown(session.dispose);
      final artifact = channelArtifact(kind: 'snapshot');
      final destination = File('${dir.path}/recovery.cvtcomm');
      final receipt = await session.send(
        artifact: artifact,
        selection: channelFileSelection,
        fileTarget: AtomicSecureFileDeliveryTarget(
          destinationPath: destination.path,
        ),
      );
      expect(receipt.accepted, isTrue);
      expect(await destination.readAsBytes(), orderedEquals(artifact.encode()));
      expect(await dir.list().length, 1);
    },
  );

  test('file progress and cancel share one owned dispatch', () async {
    final target = WaitingChannelFile();
    final session = channelSession();
    addTearDown(session.dispose);
    final operation = session.send(
      artifact: channelArtifact(),
      selection: channelFileSelection,
      fileTarget: target,
    );
    final failure = expectLater(
      operation,
      throwsA(isA<SecureTransportCancelledException>()),
    );
    await target.started.future;
    await _until(() => session.progress != null);
    expect(session.progress!.bytesTransferred, 1);
    await session.cancel();
    await failure;
    expect(target.cancels, 1);
    expect(session.phase, SecureCommunicationChannelPhase.cancelled);
    expect(session.busy, isFalse);
  }, timeout: const Timeout(Duration(seconds: 5)));
}

void _cancellationTests() {
  test(
    'cancellation during runtime validation never starts file I/O',
    () async {
      final gate = Completer<void>();
      final session = channelSession(revalidate: () => gate.future);
      final target = WaitingChannelFile();
      addTearDown(session.dispose);
      final operation = session.send(
        artifact: channelArtifact(),
        selection: channelFileSelection,
        fileTarget: target,
      );
      final failure = expectLater(
        operation,
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await session.cancel();
      gate.complete();
      await failure;
      expect(target.writes, 0);
    },
  );

  test('cancelled late mailbox handshake cannot configure the page', () async {
    final gate = Completer<void>();
    final client = ChannelMailboxClient()..holdStatus = gate;
    final session = channelSession(client: client);
    addTearDown(session.dispose);
    final operation = session.configureMailbox(channelSettings());
    final failure = expectLater(operation, throwsA(anything));
    await _until(() => client.handshakes == 1);
    await session.cancel();
    gate.complete();
    await failure;
    expect(session.mailboxConfigured, isFalse);
    expect(client.puts, 0);
  }, timeout: const Timeout(Duration(seconds: 5)));

  test(
    'new channel work is rejected while another operation is active',
    () async {
      final gate = Completer<void>();
      final session = channelSession(revalidate: () => gate.future);
      addTearDown(session.dispose);
      final operation = session.refreshChannels();
      await expectLater(session.receiveMailbox(), throwsStateError);
      gate.complete();
      await operation;
      expect(session.capabilities.length, 7);
    },
  );
}

Future<void> _until(bool Function() ready) async {
  final watch = Stopwatch()..start();
  while (!ready()) {
    if (watch.elapsed > const Duration(seconds: 2)) {
      throw TimeoutException('Test callback missing');
    }
    await Future<void>.delayed(const Duration(milliseconds: 1));
  }
}
