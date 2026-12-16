import 'dart:typed_data';

/// This protocol has no durable enqueue, snapshot or recovery operation.
enum EphemeralOperation {
  create,
  invitation,
  inspectPeer,
  confirmPeer,
  welcome,
  join,
  ackWritten,
  acceptAck,
  send,
  receive,
  update,
  commitWritten,
  acceptCommit,
  commitAckWritten,
  acceptCommitAck,
  status,
  destroy,
  requestSend,
  requestReceive,
}

abstract interface class EphemeralEndpoint {
  Uint8List execute(EphemeralOperation operation, int slot, [Uint8List? input]);
  void dispose();
}

abstract interface class EphemeralEndpointFactory {
  bool get supported;
  EphemeralEndpoint create(int slot);
}

enum EphemeralFrameKind {
  invitation,
  ready,
  welcome,
  bootstrapAck,
  message,
  commit,
  commitAck,
  updateRequest,
}

final class EphemeralFrame {
  EphemeralFrame(this.kind, this.bytes);
  final EphemeralFrameKind kind;
  final Uint8List bytes;
}

abstract interface class EphemeralChannel {
  Stream<EphemeralFrame> get frames;
  Future<void> write(EphemeralFrame frame);
  void dispose();
}

abstract interface class EphemeralListener {
  int get port;
  String get connectionToken;
  Future<EphemeralChannel> accept();
  void dispose();
}

abstract interface class EphemeralTransport {
  Future<EphemeralListener> listen(int port);
  Future<EphemeralChannel> connect(
    String host,
    int port, {
    required String token,
  });
}
