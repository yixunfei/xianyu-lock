import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../../../services/crypto_native/native_background_call.dart';

import '../../application/durable_pairing_ports.dart';
import '../../application/identity_use_cases.dart';
import 'secure_communication_native_bindings.dart';
import 'secure_communication_native_models.dart';

const _capacity = 128 * 1024;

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
  external int identity;
  @Uint64()
  external int invitation;
  @Uint64()
  external int slot;
  @Array(16)
  external Array<Uint8> entry;
  external Pointer<Uint8> context;
  @Size()
  external int contextLength;
  external Pointer<Uint8> input;
  @Size()
  external int inputLength;
  external Pointer<Uint8> output;
  @Size()
  external int capacity;
}

final class _Result extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint64()
  external int invitation;
  @Size()
  external int outputLength;
}

@Native<Int32 Function(Pointer<_Request>, Pointer<_Result>, Pointer<Int32>)>(
  symbol: 'cvt_communication_return_start',
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
)
external int _exchange(
  Pointer<_Request> request,
  Pointer<_Result> result,
  Pointer<Int32> status,
);

typedef _Spec = ({
  int operation,
  int identity,
  int invitation,
  int slot,
  Uint8List entry,
  Uint8List context,
  Uint8List? sealed,
});
typedef _Output = ({int handle, Uint8List bytes});

final class NativeOnlineReturn {
  const NativeOnlineReturn();

  Future<Uint8List> seal({
    required SecureCommunicationDurableInvitationHandle invitation,
    required Uint8List card,
    required Uint8List entry,
    required int slot,
  }) async {
    if (invitation is! NativeSecureCommunicationDurablePairingHandle) {
      throw StateError('Native invitation required.');
    }
    return (await _run((
      operation: 1,
      identity: 0,
      invitation: (invitation as NativeSecureCommunicationDurablePairingHandle)
          .nativeReference
          .handleForNativePlatformUse,
      slot: slot,
      entry: entry,
      context: card,
      sealed: null,
    ))).bytes;
  }

  Future<PrivateInvitationHandle> open({
    required CommunicationIdentityHandle identity,
    required String databasePath,
    required Uint8List entry,
    required Uint8List sealed,
    required int slot,
  }) async {
    if (identity is! NativeCommunicationIdentityHandle) {
      throw StateError('Native identity required.');
    }
    return _Invitation(
      (await _run((
        operation: 2,
        identity: identity.nativeReference.handleForNativePlatformUse,
        invitation: 0,
        slot: slot,
        entry: entry,
        context: Uint8List.fromList(utf8.encode(databasePath)),
        sealed: sealed,
      ))).handle,
    );
  }

  Future<_Output> _run(_Spec spec) async {
    if (spec.entry.length != 16 ||
        spec.context.isEmpty ||
        spec.context.length > _capacity ||
        (spec.sealed != null &&
            (spec.sealed!.isEmpty || spec.sealed!.length > _capacity)) ||
        spec.slot < 0) {
      throw const FormatException('Invalid return invitation.');
    }
    var abandoned = false;
    final pending = _invoke(spec).then((result) {
      if (abandoned && result.handle > 0) _destroy(result.handle);
      return result;
    });
    try {
      return await pending.timeout(const Duration(seconds: 15));
    } finally {
      abandoned = true;
    }
  }
}

Future<_Output> _invoke(_Spec spec) async {
  final request = calloc<_Request>();
  final result = calloc<_Result>();
  final context = calloc<Uint8>(spec.context.length);
  final input = spec.sealed == null
      ? nullptr.cast<Uint8>()
      : calloc<Uint8>(spec.sealed!.length);
  final output = calloc<Uint8>(_capacity);
  var adopted = false;
  try {
    context.asTypedList(spec.context.length).setAll(0, spec.context);
    if (spec.sealed != null) {
      input.asTypedList(spec.sealed!.length).setAll(0, spec.sealed!);
    }
    request.ref
      ..size = sizeOf<_Request>()
      ..version = 1
      ..operation = spec.operation
      ..identity = spec.identity
      ..invitation = spec.invitation
      ..slot = spec.slot
      ..context = context
      ..contextLength = spec.context.length
      ..input = input
      ..inputLength = spec.sealed?.length ?? 0
      ..output = output
      ..capacity = _capacity;
    for (var i = 0; i < 16; i++) {
      request.ref.entry[i] = spec.entry[i];
    }
    result.ref
      ..size = sizeOf<_Result>()
      ..version = 1;
    final code = await runNativeBackgroundCall(
      (status) => _exchange(request, result, status),
    );
    if (code != 0) {
      throw SecureCommunicationNativeException(
        operation: 'online_return',
        code: code,
      );
    }
    if (result.ref.size != sizeOf<_Result>() ||
        result.ref.version != 1 ||
        result.ref.outputLength > _capacity ||
        (spec.operation == 1 &&
            (result.ref.outputLength == 0 || result.ref.invitation != 0)) ||
        (spec.operation == 2 &&
            (result.ref.invitation == 0 || result.ref.outputLength != 0))) {
      throw StateError('Invalid native return result.');
    }
    final value = (
      handle: result.ref.invitation,
      bytes: Uint8List.fromList(output.asTypedList(result.ref.outputLength)),
    );
    adopted = true;
    return value;
  } finally {
    if (!adopted && result.ref.invitation > 0) _destroy(result.ref.invitation);
    calloc.free(output);
    calloc.free(context);
    if (spec.sealed != null) calloc.free(input);
    calloc.free(result);
    calloc.free(request);
  }
}

void _destroy(int handle) {
  final request = calloc<CvtSecureCommunicationInvitationDestroyRequestV1>();
  try {
    request.ref.header
      ..structSize = sizeOf<CvtSecureCommunicationInvitationDestroyRequestV1>()
      ..abiVersion = 1;
    request.ref.handle = handle;
    cvtSecureCommunicationInvitationDestroy(request);
  } finally {
    calloc.free(request);
  }
}

final class _Invitation
    implements PrivateInvitationHandle, NativePrivateInvitationHandle {
  _Invitation(this._handle) {
    _finalizer.attach(this, _handle, detach: this);
  }
  static final Finalizer<int> _finalizer = Finalizer<int>(_destroy);
  int _handle;
  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(() {
        if (_handle == 0) throw StateError('Invitation disposed.');
        return _handle;
      });

  @override
  void dispose() {
    final handle = _handle;
    _handle = 0;
    _finalizer.detach(this);
    if (handle != 0) _destroy(handle);
  }
}
