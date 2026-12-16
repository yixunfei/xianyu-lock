import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/software_ephemeral_tcp.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _admissionTests();
  _framingTests();
}

void _admissionTests() {
  test(
    'wrong and stalled tokens do not consume the legitimate pairing slot',
    () async {
      final transport = EphemeralTcpTransport.withTimeouts(
        acceptTimeout: const Duration(seconds: 2),
        frameTimeout: const Duration(milliseconds: 100),
      );
      final listener = await transport.listen(0);
      addTearDown(listener.dispose);
      final accepting = listener.accept();
      final stalled = await Socket.connect('127.0.0.1', listener.port);
      addTearDown(stalled.destroy);
      final wrong = await Socket.connect('127.0.0.1', listener.port);
      wrong.add(List.filled(32, 0));
      await wrong.flush();
      expect(await wrong.toList().timeout(const Duration(seconds: 1)), isEmpty);
      final valid = await transport.connect(
        '127.0.0.1',
        listener.port,
        token: listener.connectionToken,
      );
      addTearDown(valid.dispose);
      final channel = await accepting;
      addTearDown(channel.dispose);
      final frame = channel.frames.first;
      await valid.write(
        EphemeralFrame(EphemeralFrameKind.ready, Uint8List.fromList([7])),
      );
      expect((await frame).bytes, [7]);
      expect(
        await stalled.toList().timeout(const Duration(seconds: 1)),
        isEmpty,
      );
    },
  );

  test('accept timeout closes the listener and releases its port', () async {
    final listener = await _transport().listen(0);
    final port = listener.port;
    addTearDown(listener.dispose);
    await expectLater(listener.accept(), throwsA(isA<TimeoutException>()));
    final replacement = await ServerSocket.bind(InternetAddress.anyIPv4, port);
    await replacement.close();
    await expectLater(listener.accept(), throwsStateError);
  });
}

void _framingTests() {
  for (final payload in [
    <int>[EphemeralFrameKind.message.index],
    <int>[EphemeralFrameKind.message.index, 0, 0, 0, 4, 1],
  ]) {
    test(
      'incomplete ${payload.length == 1 ? 'header' : 'body'} closes socket',
      () async {
        final pair = await _rawPair();
        final result = expectLater(
          pair.channel.frames.toList(),
          throwsA(isA<TimeoutException>()),
        );
        pair.socket.add(payload);
        await pair.socket.flush();
        await result;
        expect(
          await pair.socket.toList().timeout(const Duration(seconds: 1)),
          isEmpty,
        );
      },
    );
  }

  test('idle is allowed and fragmented frames preserve exact bytes', () async {
    final pair = await _rawPair();
    final frames = StreamIterator(pair.channel.frames);
    addTearDown(frames.cancel);
    final first = frames.moveNext();
    await Future<void>.delayed(const Duration(milliseconds: 200));
    pair.socket.add([EphemeralFrameKind.message.index, 0]);
    await pair.socket.flush();
    pair.socket.add([
      0,
      0,
      3,
      11,
      22,
      33,
      EphemeralFrameKind.ready.index,
      0,
      0,
      0,
      0,
    ]);
    await pair.socket.flush();
    expect(await first, isTrue);
    expect(frames.current.kind, EphemeralFrameKind.message);
    expect(frames.current.bytes, [11, 22, 33]);
    expect(await frames.moveNext(), isTrue);
    expect(frames.current.kind, EphemeralFrameKind.ready);
    expect(frames.current.bytes, isEmpty);
  });

  test(
    'invalid kind and oversized declaration fail before reading a body',
    () async {
      for (final bytes in [
        Uint8List.fromList([255]),
        Uint8List(5)..[0] = EphemeralFrameKind.message.index,
      ]) {
        if (bytes.length == 5) ByteData.sublistView(bytes).setUint32(1, 524417);
        final pair = await _rawPair();
        final rejected = expectLater(
          pair.channel.frames.toList(),
          throwsFormatException,
        );
        pair.socket.add(bytes);
        await pair.socket.flush();
        await rejected;
      }
    },
  );
}

EphemeralTcpTransport _transport() => EphemeralTcpTransport.withTimeouts(
  acceptTimeout: const Duration(milliseconds: 100),
  frameTimeout: const Duration(milliseconds: 100),
);

Future<({EphemeralChannel channel, Socket socket})> _rawPair() async {
  final listener = await _transport().listen(0);
  addTearDown(listener.dispose);
  final accepted = listener.accept();
  final socket = await Socket.connect('127.0.0.1', listener.port);
  addTearDown(socket.destroy);
  socket.add(listener.connectionToken.codeUnits);
  await socket.flush();
  final channel = await accepted;
  addTearDown(channel.dispose);
  return (channel: channel, socket: socket);
}
