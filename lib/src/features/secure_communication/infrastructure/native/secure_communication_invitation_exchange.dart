import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import 'dart:ffi';

import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../../../services/crypto_native/native_background_call.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/crypto_native/crypto_native_credential_handle_ffi.dart';
import '../../application/identity_use_cases.dart';
import '../../application/durable_pairing_ports.dart';
import 'secure_communication_native_bindings.dart';
import 'secure_communication_native_models.dart';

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
  external int invitation;
  @Uint64()
  external int exchangeKey;
  @Uint64()
  external int slot;
  external Pointer<Uint8> input;
  @IntPtr()
  external int inputLength;
  external Pointer<Uint8> output;
  @IntPtr()
  external int capacity;
}

final class _Result extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint64()
  external int invitation;
  @Uint64()
  external int exchangeKey;
  @IntPtr()
  external int outputLength;
}

@Native<Int32 Function(Pointer<_Request>, Pointer<_Result>, Pointer<Int32>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_communication_invitation_start',
)
external int _exchange(
  Pointer<_Request> request,
  Pointer<_Result> result,
  Pointer<Int32> status,
);

@Native<Int32 Function(Uint64)>(
  symbol: 'cvt_crypto_protected_secret_destroy',
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
)
external int _destroyKey(int handle);

typedef _ExchangeOutput = ({int handle, int key, Uint8List bytes});

/// Native workers receive only FFI buffers. Export keys are always
/// generated natively; import borrows a handle populated by native input.
final class SecureCommunicationInvitationExchange {
  static const maximumBytes = 64 * 1024 + 64;

  Future<({Uint8List bytes, CryptoNativeCredentialHandle exchangeKey})> seal({
    required PrivateInvitationHandle invitation,
    required int slot,
  }) async {
    if (invitation is! NativePrivateInvitationHandle) {
      throw StateError('Native invitation required.');
    }
    final handle = invitation.nativeReference.handleForNativePlatformUse;
    final result = await _run(1, handle, null, slot, null);
    return (
      bytes: result.bytes,
      exchangeKey: CryptoNativeCredentialHandleFfi.adopt(result.key),
    );
  }

  Future<PrivateInvitationHandle> open({
    required Uint8List sealed,
    required CryptoNativeCredentialHandle exchangeKey,
    required int slot,
  }) async {
    if (sealed.length <= 64 || sealed.length > maximumBytes) {
      throw const FormatException('Invalid invitation artifact.');
    }
    return _ImportedInvitation(
      (await _run(2, 0, exchangeKey, slot, sealed)).handle,
    );
  }

  Future<({Uint8List bytes, CryptoNativeCredentialHandle exchangeKey})>
  sealStored({
    required SecureCommunicationDurableInvitationHandle invitation,
    required int slot,
  }) async {
    if (invitation is! NativeSecureCommunicationDurablePairingHandle) {
      throw StateError('Native durable invitation required.');
    }
    final handle = (invitation as NativeSecureCommunicationDurablePairingHandle)
        .nativeReference
        .handleForNativePlatformUse;
    final result = await _run(3, handle, null, slot, null);
    return (
      bytes: result.bytes,
      exchangeKey: CryptoNativeCredentialHandleFfi.adopt(result.key),
    );
  }

  Future<_ExchangeOutput> _run(
    int operation,
    int invitation,
    CryptoNativeCredentialHandle? exchangeKey,
    int slot,
    Uint8List? input,
  ) async {
    final lease = exchangeKey?.duplicate();
    final secret = lease?.handleForNativePlatformUse ?? 0;
    var abandoned = false;
    final pending = _invoke(operation, invitation, secret, slot, input)
        .then((value) {
          if (abandoned && value.handle > 0) _destroy(value.handle);
          if (abandoned && value.key > 0) _destroyKey(value.key);
          return value;
        })
        .whenComplete(() => lease?.dispose());
    try {
      return await pending.timeout(const Duration(seconds: 10));
    } finally {
      abandoned = true;
    }
  }
}

Future<_ExchangeOutput> _invoke(
  int operation,
  int invitation,
  int exchangeKey,
  int slot,
  Uint8List? input,
) async {
  final request = calloc<_Request>();
  final result = calloc<_Result>();
  final source = input == null
      ? nullptr.cast<Uint8>()
      : calloc<Uint8>(input.length);
  final output = operation != 2
      ? calloc<Uint8>(SecureCommunicationInvitationExchange.maximumBytes)
      : nullptr.cast<Uint8>();
  var adopted = false;
  try {
    if (input != null) source.asTypedList(input.length).setAll(0, input);
    request.ref
      ..size = sizeOf<_Request>()
      ..version = 1
      ..operation = operation
      ..invitation = invitation
      ..exchangeKey = exchangeKey
      ..slot = slot
      ..input = source
      ..inputLength = input?.length ?? 0
      ..output = output
      ..capacity = operation != 2
          ? SecureCommunicationInvitationExchange.maximumBytes
          : 0;
    result.ref
      ..size = sizeOf<_Result>()
      ..version = 1;
    final code = await runNativeBackgroundCall(
      (status) => _exchange(request, result, status),
    );
    if (code != 0 ||
        result.ref.outputLength < 0 ||
        result.ref.outputLength > request.ref.capacity ||
        (operation != 2 &&
            (result.ref.exchangeKey <= 0 || result.ref.invitation != 0)) ||
        (operation == 2 &&
            (result.ref.invitation <= 0 || result.ref.exchangeKey != 0))) {
      throw SecureCommunicationNativeException(
        operation: 'invitation_exchange',
        code: code == 0 ? 4 : code,
      );
    }
    final value = (
      handle: result.ref.invitation,
      key: result.ref.exchangeKey,
      bytes: result.ref.outputLength == 0
          ? Uint8List(0)
          : Uint8List.fromList(output.asTypedList(result.ref.outputLength)),
    );
    adopted = true;
    return value;
  } finally {
    if (!adopted && result.ref.invitation > 0) _destroy(result.ref.invitation);
    if (!adopted && result.ref.exchangeKey > 0) {
      _destroyKey(result.ref.exchangeKey);
    }
    calloc.free(source);
    calloc.free(output);
    calloc.free(request);
    calloc.free(result);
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

final class _ImportedInvitation implements NativePrivateInvitationHandle {
  _ImportedInvitation(this._handle) {
    _finalizer.attach(this, _handle, detach: this);
  }
  static final Finalizer<int> _finalizer = Finalizer<int>(_destroy);
  int _handle;
  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(() {
        if (_handle <= 0) throw StateError('Invitation is closed.');
        return _handle;
      });

  @override
  void dispose() {
    final handle = _handle;
    _handle = 0;
    _finalizer.detach(this);
    if (handle > 0) _destroy(handle);
  }
}
