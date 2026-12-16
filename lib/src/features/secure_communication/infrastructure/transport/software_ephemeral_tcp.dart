import 'dart:async';
import 'dart:io';
import 'dart:math';

import 'package:flutter/foundation.dart';

import '../../application/software_ephemeral_ports.dart';

/// TCP is an untrusted byte carrier. Peer authentication and every message
/// admission happen in the native signed-invitation/SAS/OpenMLS boundary.
/// There is no TLS, rendezvous, relay receipt, persistence or delivery claim.
final class EphemeralTcpTransport implements EphemeralTransport {
  const EphemeralTcpTransport()
    : acceptTimeout = const Duration(seconds: 120),
      frameTimeout = const Duration(seconds: 15);

  @visibleForTesting
  EphemeralTcpTransport.withTimeouts({
    required this.acceptTimeout,
    required this.frameTimeout,
  }) {
    if (acceptTimeout <= Duration.zero ||
        acceptTimeout > const Duration(seconds: 120) ||
        frameTimeout <= Duration.zero ||
        frameTimeout > const Duration(seconds: 15)) {
      throw ArgumentError('Invalid ephemeral transport timeouts.');
    }
  }

  final Duration acceptTimeout;
  final Duration frameTimeout;

  @override
  Future<EphemeralListener> listen(int port) async => _TcpListener(
    await ServerSocket.bind(InternetAddress.anyIPv4, port),
    acceptTimeout,
    frameTimeout,
  );

  @override
  Future<EphemeralChannel> connect(
    String host,
    int port, {
    required String token,
  }) async {
    if (!RegExp(r'^[0-9a-fA-F]{32}$').hasMatch(token)) {
      throw const FormatException('Invalid connection token.');
    }
    final socket = await Socket.connect(
      host,
      port,
      timeout: const Duration(seconds: 10),
    );
    try {
      socket.add(token.toLowerCase().codeUnits);
      await socket.flush().timeout(frameTimeout);
      return _TcpChannel(socket, frameTimeout);
    } on Object {
      socket.destroy();
      rethrow;
    }
  }
}

/// An off-path peer cannot consume the pairing slot without the separately
/// exchanged random token. It is an admission gate, not peer authentication:
/// the signed invitation and safety-code ceremony remain mandatory.
final class _TcpListener implements EphemeralListener {
  _TcpListener(this.server, this.acceptTimeout, this.frameTimeout)
    : connectionToken = List.generate(
        16,
        (_) => Random.secure().nextInt(256),
      ).map((value) => value.toRadixString(16).padLeft(2, '0')).join();
  final ServerSocket server;
  final Duration acceptTimeout;
  final Duration frameTimeout;
  @override
  final String connectionToken;
  final _accepted = Completer<EphemeralChannel>();
  final _pending = <Socket>{};
  StreamSubscription<Socket>? _subscription;
  Timer? _timer;
  bool disposed = false;
  bool accepting = false;
  @override
  int get port => server.port;

  @override
  Future<EphemeralChannel> accept() async {
    if (disposed || accepting) throw StateError('Listener already consumed.');
    accepting = true;
    _timer = Timer(acceptTimeout, () {
      if (!_accepted.isCompleted) {
        _accepted.completeError(TimeoutException('Pairing window expired.'));
      }
      dispose();
    });
    _subscription = server.listen(
      (socket) {
        if (disposed || _pending.length >= 8) {
          socket.destroy();
          return;
        }
        _pending.add(socket);
        unawaited(_admit(socket));
      },
      onError: (Object error, StackTrace stack) {
        if (!_accepted.isCompleted) _accepted.completeError(error, stack);
        dispose();
      },
    );
    return _accepted.future;
  }

  Future<void> _admit(Socket socket) async {
    final reader = StreamIterator<Uint8List>(socket);
    try {
      final remainder = await _readToken(reader).timeout(
        frameTimeout < const Duration(seconds: 2)
            ? frameTimeout
            : const Duration(seconds: 2),
      );
      if (disposed || _accepted.isCompleted) {
        throw StateError('Listener revoked.');
      }
      _pending.remove(socket);
      _accepted.complete(
        _TcpChannel(
          socket,
          frameTimeout,
          ownedReader: reader,
          initialBytes: remainder,
        ),
      );
      dispose();
    } on Object {
      socket.destroy();
      await reader.cancel();
    } finally {
      _pending.remove(socket);
    }
  }

  Future<Uint8List> _readToken(StreamIterator<Uint8List> reader) async {
    var position = 0;
    var mismatch = 0;
    while (await reader.moveNext()) {
      final chunk = reader.current;
      var offset = 0;
      while (offset < chunk.length && position < 32) {
        mismatch |= chunk[offset++] ^ connectionToken.codeUnitAt(position++);
      }
      if (position == 32) {
        if (mismatch != 0) {
          throw const FormatException('Connection token rejected.');
        }
        return Uint8List.sublistView(chunk, offset);
      }
    }
    throw const FormatException('Incomplete connection token.');
  }

  @override
  void dispose() {
    if (disposed) return;
    disposed = true;
    _timer?.cancel();
    if (accepting && !_accepted.isCompleted) {
      _accepted.completeError(StateError('Listener revoked.'));
    }
    for (final socket in _pending) {
      socket.destroy();
    }
    unawaited(_subscription?.cancel());
    unawaited(server.close());
  }
}

final class _TcpChannel implements EphemeralChannel {
  // Public names describe the private owned stream cursor.
  // ignore: prefer_initializing_formals
  _TcpChannel(
    this.socket,
    this.frameTimeout, {
    this.ownedReader,
    this.initialBytes,
  });
  final StreamIterator<Uint8List>? ownedReader;
  final Uint8List? initialBytes;
  final Socket socket;
  final Duration frameTimeout;
  static const _maximum = 524416;

  @override
  Stream<EphemeralFrame> get frames async* {
    final iterator = ownedReader ?? StreamIterator<Uint8List>(socket);
    var chunk = initialBytes ?? Uint8List(0);
    var offset = 0;
    Future<Uint8List> read(int length) async {
      final result = Uint8List(length);
      var position = 0;
      while (position < length) {
        if (offset == chunk.length) {
          if (!await iterator.moveNext()) {
            throw StateError('Peer disconnected.');
          }
          chunk = iterator.current;
          offset = 0;
        }
        final count = (length - position).clamp(0, chunk.length - offset);
        result.setRange(position, position + count, chunk, offset);
        offset += count;
        position += count;
      }
      return result;
    }

    try {
      while (true) {
        // An idle conversation may wait for a message. Once a peer starts a
        // frame, one total budget covers the remaining header and payload;
        // dripping header bytes cannot retain a connection indefinitely.
        final kind = (await read(1)).single;
        yield await _readFrame(kind, read).timeout(frameTimeout);
      }
    } finally {
      socket.destroy();
      await iterator.cancel();
    }
  }

  Future<EphemeralFrame> _readFrame(
    int kind,
    Future<Uint8List> Function(int) read,
  ) async {
    if (kind >= EphemeralFrameKind.values.length) {
      throw const FormatException('Invalid temporary frame.');
    }
    final length = await read(4);
    final size = ByteData.sublistView(length).getUint32(0);
    if (size > _maximum) {
      throw const FormatException('Invalid temporary frame.');
    }
    return EphemeralFrame(EphemeralFrameKind.values[kind], await read(size));
  }

  @override
  Future<void> write(EphemeralFrame frame) async {
    if (frame.bytes.length > _maximum) {
      throw const FormatException('Frame too large.');
    }
    final header = Uint8List(5)..[0] = frame.kind.index;
    ByteData.sublistView(header).setUint32(1, frame.bytes.length);
    socket.add(header);
    socket.add(frame.bytes);
    await socket.flush().timeout(const Duration(seconds: 10));
  }

  @override
  void dispose() => socket.destroy();
}
