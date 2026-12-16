import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_file_transport.dart';

import 'channel_session_support.dart';

void main() {
  test(
    'unconfirmed cleanup blocks fresh channel attempts in the page session',
    () async {
      final target = _UnconfirmedFile();
      final session = channelSession();
      addTearDown(session.dispose);
      final operation = session.send(
        artifact: channelArtifact(),
        selection: channelFileSelection,
        fileTarget: target,
      );
      final failure = expectLater(
        operation,
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      await target.started.future;
      await session.cancel();
      await failure;
      expect(session.requiresReopen, isTrue);
      expect(session.capabilities.every((value) => !value.usable), isTrue);
      final secondTarget = WaitingChannelFile();
      await expectLater(
        session.send(
          artifact: channelArtifact(),
          selection: channelFileSelection,
          fileTarget: secondTarget,
        ),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      expect(secondTarget.writes, 0);
      target.finish.complete();
      await Future<void>.delayed(Duration.zero);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );

  test('background boundary during native adoption reports uncertainty and retains pending bytes', () async {
    final client = ChannelMailboxClient()..stored = channelArtifact().encode();
    final entered = Completer<void>();
    final complete = Completer<void>();
    final session = channelSession(
      client: client,
      receive: (_) async {
        entered.complete();
        await complete.future;
      },
    );
    addTearDown(session.dispose);
    await session.configureMailbox(channelSettings());
    final operation = session.receiveMailbox();
    final failure = expectLater(
      operation,
      throwsA(isA<SecureTransportIndeterminateException>()),
    );
    await entered.future;
    expect(session.canCancel, isFalse);
    await session.suspend();
    complete.completeError(StateError('Native outcome requires recovery'));
    await failure;
    expect(session.pending, isTrue);
    expect(session.requiresReopen, isTrue);
    expect(client.gets, 1);
  });
}

final class _UnconfirmedFile implements SecureFileDeliveryTarget {
  final started = Completer<void>();
  final finish = Completer<void>();
  @override
  Future<void> writeExact(
    Uint8List bytes,
    String id, {
    required void Function(int) onProgress,
  }) async {
    started.complete();
    await finish.future;
  }

  @override
  Future<void> cancelWrite(String id) async =>
      throw StateError('Cleanup cannot be confirmed');
}
