import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_ports.dart';

/// Test oracle only. Ciphertext is intentionally not simulated or called MLS.
final class SimulatedEndpointFactory implements EphemeralEndpointFactory {
  SimulatedEndpointFactory(this.id);
  final int id;
  SimulatedEndpoint? last;
  @override
  bool get supported => true;
  @override
  EphemeralEndpoint create(int slot) => last = SimulatedEndpoint(id);
}

final class SimulatedEndpoint implements EphemeralEndpoint {
  SimulatedEndpoint(this.id);
  final int id;
  int phase = 0;
  int epoch = 1;
  bool disposed = false;
  bool inspected = false;
  bool due = false;
  bool dueAfterReceive = false;
  int requestReceiveCalls = 0;
  @override
  Uint8List execute(
    EphemeralOperation operation,
    int slot, [
    Uint8List? input,
  ]) {
    if (disposed) throw StateError('Disposed oracle.');
    switch (operation) {
      case EphemeralOperation.invitation:
        return Uint8List.fromList([id]);
      case EphemeralOperation.inspectPeer:
        if (inspected || input!.single == id) {
          throw StateError('Peer mismatch.');
        }
        inspected = true;
        return Uint8List.fromList(List.filled(16, id));
      case EphemeralOperation.confirmPeer:
        if (!inspected || input!.any((b) => b != 3 - id)) {
          throw StateError('Wrong code.');
        }
        phase = 1;
        return Uint8List.fromList([id]);
      case EphemeralOperation.welcome:
        phase = 2;
        return Uint8List.fromList([1]);
      case EphemeralOperation.join:
        phase = 2;
        return Uint8List.fromList([2]);
      case EphemeralOperation.ackWritten:
      case EphemeralOperation.acceptAck:
        phase = 3;
      case EphemeralOperation.send:
        if (phase != 3 || due) throw StateError('Barrier or update due.');
        return Uint8List.fromList(input!);
      case EphemeralOperation.receive:
        if (phase != 3) throw StateError('Barrier.');
        if (dueAfterReceive) due = true;
        return Uint8List.fromList(input!);
      case EphemeralOperation.update:
        phase = 4;
        return Uint8List.fromList([epoch + 1]);
      case EphemeralOperation.commitWritten:
        phase = 5;
        epoch++;
        due = false;
      case EphemeralOperation.acceptCommit:
        phase = 5;
        epoch = input!.single;
        due = false;
        return Uint8List.fromList([epoch]);
      case EphemeralOperation.commitAckWritten:
      case EphemeralOperation.acceptCommitAck:
        phase = 3;
      case EphemeralOperation.status:
        final bytes = Uint8List(11)
          ..[0] = phase
          ..[1] = (epoch % 2 == id % 2) ? 1 : 0;
        ByteData.sublistView(bytes).setUint64(2, epoch, Endian.little);
        bytes[10] = due ? 1 : 0;
        return bytes;
      case EphemeralOperation.requestSend:
        return Uint8List.fromList([id]);
      case EphemeralOperation.requestReceive:
        requestReceiveCalls++;
        if (phase != 3) throw StateError('Request after old epoch was erased.');
        if (input!.single != 3 - id) throw StateError('Wrong request peer.');
        due = true;
        return Uint8List(0);
      default:
        throw StateError('Unsupported oracle operation.');
    }
    return Uint8List(0);
  }

  @override
  void dispose() => disposed = true;
}

final class SimulatedTransport implements EphemeralTransport {
  final connected = Completer<EphemeralChannel>();
  final accepted = Completer<EphemeralChannel>();
  final left = SimulatedChannel();
  final right = SimulatedChannel();
  bool listenerDisposed = false;
  bool failListen = false;
  bool failConnect = false;
  int? requestedPort;
  String? requestedHost;
  SimulatedTransport() {
    left.peer = right;
    right.peer = left;
  }
  void establish() {
    accepted.complete(left);
    connected.complete(right);
  }

  @override
  Future<EphemeralListener> listen(int port) async {
    requestedPort = port;
    if (failListen) throw StateError('listen failed');
    return _Listener(this);
  }

  @override
  Future<EphemeralChannel> connect(
    String host,
    int port, {
    required String token,
  }) {
    requestedPort = port;
    requestedHost = host;
    if (failConnect) throw StateError('connect failed');
    return connected.future;
  }
}

final class _Listener implements EphemeralListener {
  @override
  String get connectionToken => '11111111111111111111111111111111';
  _Listener(this.transport);
  final SimulatedTransport transport;
  @override
  int get port => 43131;
  @override
  Future<EphemeralChannel> accept() => transport.accepted.future;
  @override
  void dispose() => transport.listenerDisposed = true;
}

final class SimulatedChannel implements EphemeralChannel {
  final controller = StreamController<EphemeralFrame>();
  late SimulatedChannel peer;
  bool disposed = false;
  bool failNextWrite = false;
  final Set<EphemeralFrameKind> droppedFrames = {};
  Completer<void>? pendingWrite;
  @override
  Stream<EphemeralFrame> get frames => controller.stream;
  @override
  Future<void> write(EphemeralFrame frame) async {
    if (disposed) throw StateError('Closed.');
    if (failNextWrite) {
      failNextWrite = false;
      throw StateError('write failed');
    }
    if (droppedFrames.contains(frame.kind)) return;
    peer.controller.add(
      EphemeralFrame(frame.kind, Uint8List.fromList(frame.bytes)),
    );
    if (pendingWrite != null) await pendingWrite!.future;
  }

  @override
  void dispose() {
    if (disposed) return;
    disposed = true;
    unawaited(controller.close());
  }
}
