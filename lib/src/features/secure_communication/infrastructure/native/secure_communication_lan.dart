import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';

import '../../application/communication_lan_ports.dart';
import 'secure_communication_lan_sender.dart';
import 'secure_communication_quic_abi.dart';
import '../platform/secure_communication_lan_multicast.dart';

Future<CommunicationLanEndpoint> createCommunicationLanEndpoint(
  String address,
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
  if (address.length > 128) {
    throw const CommunicationLanException(
      12,
      reason: CommunicationLanFailureReason.addressTooLong,
    );
  }
  var abandoned = false;
  final pending =
      compute(invokeNativeQuic, (
        operation: 1,
        handle: 0,
        input: Uint8List.fromList(utf8.encode(address)),
        peer: null,
        sendId: 0,
        idleTimeoutMs: 0,
        totalTimeoutMs: 0,
      )).then((result) {
        if (abandoned && result.handle != 0) _close(result.handle);
        return result;
      });
  try {
    final result = await pending.timeout(const Duration(seconds: 10));
    return _NativeLanEndpoint(result.handle, utf8.decode(result.bytes));
  } finally {
    abandoned = true;
  }
}

@visibleForTesting
CommunicationLanEndpoint createCommunicationLanEndpointForTesting({
  required Future<NativeQuicResult> Function(NativeQuicSpec) invokeAsync,
  required NativeQuicResult Function(NativeQuicSpec) invoke,
  required Future<CommunicationLanMulticastLease> Function() acquireMulticast,
}) => _NativeLanEndpoint(
  1,
  'test',
  invokeAsync: invokeAsync,
  invoke: invoke,
  acquireMulticast: acquireMulticast,
);

final class _NativeLanEndpoint
    implements
        CommunicationLanEndpoint,
        CommunicationLanEndpointLifecycleProvider,
        NativeLanSendPort {
  _NativeLanEndpoint(
    this._handle,
    this.connectionCode, {
    Future<NativeQuicResult> Function(NativeQuicSpec)? invokeAsync,
    NativeQuicResult Function(NativeQuicSpec)? invoke,
    Future<CommunicationLanMulticastLease> Function()? acquireMulticast,
  }) : _invoke = invoke ?? invokeNativeQuic,
       _invokeAsync =
           invokeAsync ?? ((spec) => compute(invokeNativeQuic, spec)),
       _acquireMulticast =
           acquireMulticast ??
           (Platform.isAndroid ? CommunicationLanMulticastLease.acquire : null);
  final NativeQuicResult Function(NativeQuicSpec) _invoke;
  final Future<NativeQuicResult> Function(NativeQuicSpec) _invokeAsync;
  final Future<CommunicationLanMulticastLease> Function()? _acquireMulticast;
  int _handle;
  int _standaloneSequence = 0;
  late final _sender = NativeCommunicationLanSender(this);
  CommunicationLanMulticastLease? _multicast;
  Future<void>? _discovery;
  @override
  final String connectionCode;

  @override
  CommunicationLanStatus status({String? peerCode}) {
    final result = _call(2, peer: peerCode);
    return CommunicationLanStatus(
      queued: result.queued,
      remaining: Duration(seconds: result.seconds),
      discovering: result.discovering,
      matchingPeers: result.matching,
    );
  }

  @override
  Future<void> discover() {
    if (_handle == 0) return Future.error(const CommunicationLanException(9));
    return _discovery ??= _discover();
  }

  Future<void> _discover() async {
    CommunicationLanMulticastLease? acquired;
    try {
      // Yield before starting so a synchronous failure cannot leave a failed
      // future installed by the caller's ??= assignment.
      await Future<void>.value();
      acquired = await _acquireMulticast?.call();
      if (_handle == 0) throw const CommunicationLanException(9);
      await _asyncCall(3);
      if (_handle == 0) throw const CommunicationLanException(9);
      _multicast = acquired;
    } on Object {
      _discovery = null;
      await acquired?.release();
      rethrow;
    }
  }

  @override
  Future<void> sendExact(Uint8List ciphertext, String peerCode) async {
    await sendExactWithProgress(
      ciphertext,
      peerCode,
      operationId: 'native-send-${++_standaloneSequence}',
      idleTimeout: const Duration(seconds: 15),
      onProgress: (_) {},
    );
  }

  @override
  Future<void> sendExactWithProgress(
    Uint8List ciphertext,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  }) async {
    await _sender.send(
      ciphertext,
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
  Uint8List? take() {
    final bytes = _call(5).bytes;
    return bytes.isEmpty ? null : bytes;
  }

  @override
  void close() {
    final handle = _handle;
    _handle = 0;
    if (handle != 0) {
      try {
        _invoke((
          operation: 6,
          handle: handle,
          input: null,
          peer: null,
          sendId: 0,
          idleTimeoutMs: 0,
          totalTimeoutMs: 0,
        ));
      } on Object {
        // Native revocation may already have destroyed the endpoint.
      }
    }
    final multicast = _multicast;
    _multicast = null;
    if (multicast != null) unawaited(multicast.release());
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
    return _invoke((
      operation: operation,
      handle: _handle,
      input: input,
      peer: peer,
      sendId: sendId,
      idleTimeoutMs: idleTimeoutMs,
      totalTimeoutMs: totalTimeoutMs,
    ));
  }

  Future<NativeQuicResult> _asyncCall(
    int operation, {
    Uint8List? input,
    String? peer,
  }) async {
    if (_handle == 0) throw const CommunicationLanException(9);
    try {
      return await _invokeAsync((
        operation: operation,
        handle: _handle,
        input: input,
        peer: peer,
        sendId: 0,
        idleTimeoutMs: 0,
        totalTimeoutMs: 0,
      )).timeout(const Duration(seconds: 35));
    } on TimeoutException {
      close();
      rethrow;
    }
  }
}

void _close(int handle) {
  try {
    invokeNativeQuic((
      operation: 6,
      handle: handle,
      input: null,
      peer: null,
      sendId: 0,
      idleTimeoutMs: 0,
      totalTimeoutMs: 0,
    ));
  } on Object {
    /* Native revocation may already have destroyed this endpoint. */
  }
}
