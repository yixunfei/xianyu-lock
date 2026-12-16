import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../application/communication_lan_ports.dart';
import '../../application/durable_pairing_ports.dart';
import '../../domain/communication_artifact.dart';
import 'secure_communication_lan_sender.dart';

final class _Request extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint32()
  external int operation;
  @Uint32()
  external int reserved;
  @Uint64()
  external int handle;
  external Pointer<Uint8> input;
  @UintPtr()
  external int inputLength;
  external Pointer<Uint8> peer;
  @UintPtr()
  external int peerLength;
  external Pointer<Uint8> output;
  @UintPtr()
  external int capacity;
  @Uint64()
  external int sendId;
  @Uint32()
  external int idleTimeoutMs;
  @Uint32()
  external int totalTimeoutMs;
}

final class _Output extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint64()
  external int handle;
  @UintPtr()
  external int length;
  @Uint32()
  external int queued;
  @Uint32()
  external int seconds;
  @Uint32()
  external int discovering;
  @Uint32()
  external int matching;
  @Uint64()
  external int sendId;
  @Uint64()
  external int transferred;
  @Uint32()
  external int sendStatus;
  @Uint32()
  external int sendPhase;
  @Uint32()
  external int sendError;
  @Uint32()
  external int reserved;
}

@Native<Int32 Function(Pointer<_Request>, Pointer<_Output>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_secure_communication_lan',
)
external int _lan(Pointer<_Request> request, Pointer<_Output> output);

typedef NativeQuicSpec = ({
  int operation,
  int handle,
  Uint8List? input,
  String? peer,
  int sendId,
  int idleTimeoutMs,
  int totalTimeoutMs,
});
typedef NativeQuicResult = ({
  int handle,
  Uint8List bytes,
  int queued,
  int seconds,
  bool discovering,
  int matching,
  NativeLanSendSnapshot send,
});

@Native<Int32 Function(Pointer<_Request>, Pointer<_Output>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_secure_communication_direct',
)
external int _direct(Pointer<_Request> request, Pointer<_Output> output);

NativeQuicResult invokeNativeDirect(NativeQuicSpec spec) =>
    invokeNativeQuic(spec, direct: true);

Future<NativeQuicResult> openNativeDirect(
  NativeSecureCommunicationDurablePairingHandle admission,
  Uint8List configuration,
) async {
  NativeQuicResult invoke(int operation, int handle, [Uint8List? input]) =>
      invokeNativeDirect((
        operation: operation,
        handle: handle,
        input: input,
        peer: null,
        sendId: 0,
        idleTimeoutMs: 0,
        totalTimeoutMs: 0,
      ));
  final job = invoke(
    13,
    admission.nativeReference.handleForNativePlatformUse,
    configuration,
  ).handle;
  if (job == 0) throw const CommunicationLanException(4);
  final elapsed = Stopwatch()..start();
  try {
    while (elapsed.elapsed < const Duration(seconds: 15)) {
      final result = invoke(11, job);
      if (result.handle != 0) return result;
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    throw TimeoutException('Direct endpoint startup timed out.');
  } finally {
    invoke(12, job);
  }
}

void closeNativeQuic(int handle, {bool direct = false}) {
  try {
    invokeNativeQuic((
      operation: 6,
      handle: handle,
      input: null,
      peer: null,
      sendId: 0,
      idleTimeoutMs: 0,
      totalTimeoutMs: 0,
    ), direct: direct);
  } on Object {
    /* Revocation may already have destroyed the endpoint. */
  }
}

NativeQuicResult invokeNativeQuic(NativeQuicSpec spec, {bool direct = false}) {
  final input = spec.input ?? Uint8List(0);
  if (input.length > SecureCommunicationArtifact.maximumFileBytes ||
      (spec.peer?.length ?? 0) > 4096) {
    throw const CommunicationLanException(2);
  }
  final peer = utf8.encode(spec.peer ?? '');
  if (peer.length > 4096) throw const CommunicationLanException(2);
  final capacity =
      (!direct && spec.operation == 1) || (direct && spec.operation == 11)
      ? 4096
      : spec.operation == 5
      ? SecureCommunicationArtifact.maximumFileBytes
      : direct && spec.operation == 10
      ? 32
      : 0;
  return using((arena) {
    final request = arena<_Request>();
    final output = arena<_Output>();
    final source = arena<Uint8>(input.length + 1);
    source.asTypedList(input.length).setAll(0, input);
    final peerBuffer = arena<Uint8>(peer.length + 1);
    peerBuffer.asTypedList(peer.length).setAll(0, peer);
    final buffer = arena<Uint8>(capacity + 1);
    request.ref
      ..size = sizeOf<_Request>()
      ..version = 1
      ..operation = spec.operation
      ..reserved = 0
      ..handle = spec.handle
      ..input = source
      ..inputLength = input.length
      ..peer = peerBuffer
      ..peerLength = peer.length
      ..output = buffer
      ..capacity = capacity
      ..sendId = spec.sendId
      ..idleTimeoutMs = spec.idleTimeoutMs
      ..totalTimeoutMs = spec.totalTimeoutMs;
    final code = direct ? _direct(request, output) : _lan(request, output);
    if (code != 0) throw CommunicationLanException(code);
    final result = output.ref;
    if (result.size != sizeOf<_Output>() ||
        result.version != 1 ||
        result.length > capacity ||
        result.queued > 8 ||
        result.seconds > 120 ||
        result.discovering > 1 ||
        result.matching > 64 ||
        result.reserved != 0) {
      if (((!direct && spec.operation == 1) ||
              (direct && spec.operation == 11)) &&
          result.handle != 0) {
        closeNativeQuic(result.handle, direct: direct);
      }
      throw const CommunicationLanException(4);
    }
    return (
      handle: result.handle,
      bytes: Uint8List.fromList(buffer.asTypedList(result.length)),
      queued: result.queued,
      seconds: result.seconds,
      discovering: result.discovering == 1,
      matching: result.matching,
      send: NativeLanSendSnapshot(
        id: result.sendId,
        status: result.sendStatus,
        phase: result.sendPhase,
        transferred: result.transferred,
        error: result.sendError,
      ),
    );
  });
}
