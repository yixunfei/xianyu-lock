import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../../../services/crypto_native/native_background_call.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/crypto_native/crypto_native_credential_handle_ffi.dart';
import '../../application/durable_identity_ports.dart';
import '../../application/identity_recovery_ports.dart';
import '../../application/protected_identity_recovery.dart';
import '../../domain/secure_communication_limits.dart';
import 'secure_communication_native_bindings.dart';
import 'secure_communication_native_durable_identity.dart';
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
  external int identity;
  @Uint64()
  external int recoveryKey;
  external Pointer<Uint8> directory;
  @IntPtr()
  external int directoryLength;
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
  external int recoveryKey;
  @IntPtr()
  external int outputLength;
  external CvtSecureCommunicationDurableIdentityResultV1 identity;
}

const _asset =
    'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';

@Native<Int32 Function(Pointer<_Request>, Pointer<_Result>, Pointer<Int32>)>(
  assetId: _asset,
  symbol: 'cvt_communication_recovery_start',
)
external int _recover(
  Pointer<_Request> request,
  Pointer<_Result> result,
  Pointer<Int32> status,
);

@Native<Int32 Function(Uint64)>(
  assetId: _asset,
  symbol: 'cvt_crypto_protected_secret_destroy',
)
external int _destroyKey(int handle);

typedef _Output = ({
  int key,
  int identity,
  SecureCommunicationDurableIdentityFacts? facts,
  Uint8List bytes,
});
typedef _Spec = (int, int, int, String?, Uint8List?);

final class NativeIdentityRecoveryKey implements ProtectedIdentityRecoveryKey {
  const NativeIdentityRecoveryKey(this.credential);
  final CryptoNativeCredentialHandle credential;
  @override
  void dispose() => credential.dispose();
}

/// Bounded native work. Only public facts, ciphertext and opaque handles cross
/// isolates. A late completion disposes handles and never adopts an identity.
final class SecureCommunicationNativeProtectedIdentityRecovery
    implements SecureCommunicationProtectedIdentityRecoveryGateway {
  const SecureCommunicationNativeProtectedIdentityRecovery();

  @override
  Future<ProtectedIdentityRecoveryExport> exportProtected({
    required SecureCommunicationDurableIdentityHandle identity,
  }) async {
    final output = await _run((
      1,
      identity.nativeReference.handleForNativePlatformUse,
      0,
      null,
      null,
    ));
    return ProtectedIdentityRecoveryExport(
      artifact: IdentityRecoveryArtifact(output.bytes),
      recoveryKey: NativeIdentityRecoveryKey(
        CryptoNativeCredentialHandleFfi.adopt(output.key),
      ),
    );
  }

  @override
  Future<SecureCommunicationDurableIdentityHandle> importProtected({
    required String directoryPath,
    required IdentityRecoveryArtifact artifact,
    required ProtectedIdentityRecoveryKey recoveryKey,
  }) async {
    if (directoryPath.isEmpty ||
        directoryPath.contains('\u0000') ||
        utf8.encode(directoryPath).length > 4096) {
      throw ArgumentError.value(directoryPath, 'directoryPath');
    }
    if (recoveryKey is! NativeIdentityRecoveryKey) {
      throw ArgumentError('Recovery requires a protected native key.');
    }
    final borrowed = recoveryKey.credential.duplicate();
    final output = await _run((
      2,
      0,
      borrowed.handleForNativePlatformUse,
      directoryPath,
      artifact.bytes,
    ), borrowed: borrowed);
    return adoptNativeDurableIdentity(
      handle: output.identity,
      facts: output.facts!,
    );
  }

  Future<_Output> _run(
    _Spec spec, {
    CryptoNativeCredentialHandle? borrowed,
  }) async {
    var abandoned = false;
    final pending = _invoke(spec)
        .then((value) {
          if (abandoned) _disposeOutput(value);
          return value;
        })
        .whenComplete(() => borrowed?.dispose());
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
  final directoryBytes = spec.$4 == null ? null : utf8.encode(spec.$4!);
  final directory = _copy(directoryBytes);
  final source = _copy(spec.$5);
  final capacity = spec.$1 == 1
      ? SecureCommunicationLimits.maxIdentityRecoveryBytes
      : 0;
  final output = capacity == 0
      ? nullptr.cast<Uint8>()
      : calloc<Uint8>(capacity);
  var adopted = false;
  try {
    request.ref
      ..size = sizeOf<_Request>()
      ..version = 1
      ..operation = spec.$1
      ..identity = spec.$2
      ..recoveryKey = spec.$3
      ..directory = directory
      ..directoryLength = directoryBytes?.length ?? 0
      ..input = source
      ..inputLength = spec.$5?.length ?? 0
      ..output = output
      ..capacity = capacity;
    result.ref
      ..size = sizeOf<_Result>()
      ..version = 1;
    final code = await runNativeBackgroundCall(
      (status) => _recover(request, result, status),
    );
    _validateResult(code, spec.$1, result.ref);
    final identity = result.ref.identity;
    final value = (
      key: result.ref.recoveryKey,
      identity: identity.identityHandle,
      facts: spec.$1 == 1
          ? null
          : SecureCommunicationDurableIdentityFacts.fromNative(
              recoveryGeneration: identity.recoveryGeneration,
              certificateSerial: identity.certificateSerial,
              rootPublicKey: _array(identity.rootPublicKey),
              mlsLeafSignaturePublicKey: _array(
                identity.mlsLeafSignaturePublicKey,
              ),
              certificateHash: _array(identity.certificateHash),
            ),
      bytes: capacity == 0
          ? Uint8List(0)
          : Uint8List.fromList(output.asTypedList(result.ref.outputLength)),
    );
    adopted = true;
    return value;
  } finally {
    if (!adopted) {
      if (result.ref.recoveryKey > 0) _destroyKey(result.ref.recoveryKey);
      if (result.ref.identity.identityHandle > 0) {
        _closeIdentity(result.ref.identity.identityHandle);
      }
    }
    calloc.free(directory);
    calloc.free(source);
    calloc.free(output);
    calloc.free(request);
    calloc.free(result);
  }
}

void _validateResult(int code, int operation, _Result result) {
  final valid =
      result.size == sizeOf<_Result>() &&
      result.version == 1 &&
      (operation == 1
          ? result.recoveryKey > 0 &&
                result.identity.identityHandle == 0 &&
                result.outputLength > 0 &&
                result.outputLength <=
                    SecureCommunicationLimits.maxIdentityRecoveryBytes
          : result.recoveryKey == 0 &&
                result.identity.identityHandle > 0 &&
                result.outputLength == 0 &&
                result.identity.header.structSize ==
                    sizeOf<CvtSecureCommunicationDurableIdentityResultV1>() &&
                result.identity.header.abiVersion == 1 &&
                result.identity.header.reserved == 0);
  if (code != 0 || !valid) {
    throw SecureCommunicationNativeException(
      operation: 'protected_identity_recovery',
      code: code == 0 ? 4 : code,
    );
  }
}

Pointer<Uint8> _copy(List<int>? bytes) {
  if (bytes == null) return nullptr;
  final pointer = calloc<Uint8>(bytes.length);
  pointer.asTypedList(bytes.length).setAll(0, bytes);
  return pointer;
}

Uint8List _array(Array<Uint8> value) =>
    Uint8List.fromList(List.generate(32, (index) => value[index]));

void _disposeOutput(_Output value) {
  if (value.key > 0) _destroyKey(value.key);
  if (value.identity > 0) _closeIdentity(value.identity);
}

void _closeIdentity(int handle) {
  final request = calloc<CvtSecureCommunicationDurableIdentityRequestV1>();
  try {
    request.ref.header
      ..structSize = sizeOf<CvtSecureCommunicationDurableIdentityRequestV1>()
      ..abiVersion = 1;
    request.ref.identityHandle = handle;
    cvtSecureCommunicationDurableIdentityClose(request);
  } finally {
    calloc.free(request);
  }
}
