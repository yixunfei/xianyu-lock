import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';

import '../../application/communication_direct_ports.dart';
import '../../application/communication_lan_ports.dart';
import '../../application/durable_pairing_ports.dart';
import 'secure_communication_lan_sender.dart';
import 'secure_communication_quic_abi.dart';

Future<CommunicationDirectEndpoint> createCommunicationDirectEndpoint(
  CommunicationDirectConfiguration configuration,
) async {
  if (!(Platform.isWindows ||
      Platform.isAndroid ||
      Platform.isIOS ||
      Platform.isMacOS)) {
    throw const CommunicationLanException(
      12,
      reason: CommunicationLanFailureReason.unsupportedPlatform,
    );
  }
  final admission = configuration.admission;
  if (admission is! NativeSecureCommunicationDurablePairingHandle) {
    throw ArgumentError('Direct QUIC requires a native durable admission.');
  }
  final nativeAdmission =
      admission as NativeSecureCommunicationDurablePairingHandle;
  final input = Uint8List.fromList(
    utf8.encode(
      jsonEncode({
        'generation': configuration.generation,
        'listen': configuration.listen,
        'advertised': configuration.advertisedAddress,
        'stun_servers': configuration.explicitStunServers,
      }),
    ),
  );
  final result = await openNativeDirect(nativeAdmission, input);
  try {
    return _NativeDirectEndpoint(result.handle, utf8.decode(result.bytes));
  } on Object {
    closeNativeQuic(result.handle, direct: true);
    rethrow;
  }
}

/// The shared sender owns cancellation/poll acknowledgements; direct uses a
/// distinct ABI symbol and the native ABI independently validates every route.
final class _NativeDirectEndpoint
    implements CommunicationDirectEndpoint, NativeLanSendPort {
  _NativeDirectEndpoint(this._handle, this.connectionCode);
  int _handle;
  int _sequence = 0;
  late final _sender = NativeCommunicationLanSender(this);
  @override
  final String connectionCode;

  @override
  Future<CommunicationDirectStatus> status() async {
    final result = await _asyncCall(2);
    return CommunicationDirectStatus(
      queued: result.queued,
      remaining: Duration(seconds: result.seconds),
    );
  }

  @override
  Future<void> verifyPeer(String peerCode) async {
    await _asyncCall(3, peer: peerCode);
  }

  @override
  Future<Uint8List> rendezvousBinding() async {
    final bytes = (await _asyncCall(10)).bytes;
    if (bytes.length != 32 || bytes.every((byte) => byte == 0)) {
      close();
      throw const CommunicationLanException(4);
    }
    return bytes;
  }

  @override
  Future<void> probePeer(String peerCode) => _sender.send(
    Uint8List(0),
    peerCode,
    operationId: 'direct-probe-${++_sequence}',
    idleTimeout: const Duration(seconds: 5),
    onProgress: (_) {},
  );
  @override
  Future<void> sendExactWithProgress(
    Uint8List bytes,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  }) {
    if (bytes.isEmpty) {
      throw ArgumentError('A delivery capsule cannot be empty.');
    }
    return _sender.send(
      bytes,
      peerCode,
      operationId: operationId,
      idleTimeout: idleTimeout,
      totalTimeout: totalTimeout,
      onProgress: onProgress,
    );
  }

  @override
  Future<void> cancelSend(String peerCode, {required String operationId}) =>
      _sender.cancel(peerCode, operationId: operationId);
  @override
  int startSend(
    Uint8List bytes,
    String peer,
    Duration idleTimeout, [
    Duration totalTimeout = const Duration(minutes: 30),
  ]) => _call(
    4,
    input: bytes,
    peer: peer,
    idleTimeoutMs: idleTimeout.inMilliseconds.clamp(1, 1800000),
    totalTimeoutMs: totalTimeout.inMilliseconds,
  ).send.id;
  @override
  NativeLanSendSnapshot pollSend(int id) => _call(7, sendId: id).send;
  @override
  void requestSendCancellation(int id) => _call(8, sendId: id);
  @override
  void releaseSend(int id) => _call(9, sendId: id);
  @override
  Future<Uint8List?> take() async {
    final bytes = (await _asyncCall(5)).bytes;
    return bytes.isEmpty ? null : bytes;
  }

  @override
  void close() {
    final handle = _handle;
    _handle = 0;
    if (handle != 0) closeNativeQuic(handle, direct: true);
  }

  NativeQuicResult _call(
    int operation, {
    Uint8List? input,
    String? peer,
    int sendId = 0,
    int idleTimeoutMs = 0,
    int totalTimeoutMs = 0,
  }) {
    if (_handle == 0) throw const CommunicationLanException(9);
    return invokeNativeDirect((
      operation: operation,
      handle: _handle,
      input: input,
      peer: peer,
      sendId: sendId,
      idleTimeoutMs: idleTimeoutMs,
      totalTimeoutMs: totalTimeoutMs,
    ));
  }

  Future<NativeQuicResult> _asyncCall(int operation, {String? peer}) async {
    if (_handle == 0) throw const CommunicationLanException(9);
    final handle = _handle;
    try {
      final result = await compute(invokeNativeDirect, (
        operation: operation,
        handle: handle,
        input: null,
        peer: peer,
        sendId: 0,
        idleTimeoutMs: 0,
        totalTimeoutMs: 0,
      )).timeout(const Duration(seconds: 15));
      if (_handle != handle) throw const CommunicationLanException(9);
      return result;
    } on TimeoutException {
      close();
      rethrow;
    }
  }
}
