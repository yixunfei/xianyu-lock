import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../application/software_ephemeral_ports.dart';
import 'secure_communication_native_symbols_core.dart';

const _capacity = 524417;

@Native<
  Int32 Function(
    Uint32,
    Pointer<Uint64>,
    Uint64,
    Pointer<Uint8>,
    Size,
    Pointer<Uint8>,
    Size,
    Pointer<Size>,
  )
>(
  symbol: 'cvt_secure_communication_ephemeral_execute_v1',
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
)
external int _execute(
  int operation,
  Pointer<Uint64> handle,
  int slot,
  Pointer<Uint8> input,
  int length,
  Pointer<Uint8> output,
  int capacity,
  Pointer<Size> outputLength,
);

final class NativeEphemeralEndpointFactory implements EphemeralEndpointFactory {
  const NativeEphemeralEndpointFactory();
  @override
  bool get supported {
    try {
      return cvtSecureCommunicationSoftwareEphemeralAvailable() == 1 &&
          cvtSecureCommunicationEphemeralAbiVersion() == 1;
    } on Object {
      return false;
    }
  }

  @override
  EphemeralEndpoint create(int slot) {
    final endpoint = _NativeEndpoint();
    endpoint.execute(EphemeralOperation.create, slot);
    return endpoint;
  }
}

final class _NativeEndpoint implements EphemeralEndpoint {
  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    _destroyEphemeralHandle(handle);
  });

  int _handle = 0;
  bool _disposed = false;

  _NativeEndpoint() {
    _attachFinalizer();
  }

  void _attachFinalizer() {
    _finalizer.detach(this);
    if (!_disposed) _finalizer.attach(this, _handle, detach: this);
  }

  @override
  Uint8List execute(
    EphemeralOperation operation,
    int slot, [
    Uint8List? input,
  ]) {
    if (_disposed || slot < 0 || (input?.length ?? 0) > _capacity) {
      throw StateError('Temporary endpoint is unavailable.');
    }
    final length = input?.length ?? 0;
    final handle = calloc<Uint64>()..value = _handle;
    final bytes = calloc<Uint8>(length == 0 ? 1 : length);
    final output = calloc<Uint8>(_capacity);
    final outputLength = calloc<Size>();
    try {
      if (input != null) bytes.asTypedList(length).setAll(0, input);
      final result = _execute(
        operation.index,
        handle,
        slot,
        bytes,
        length,
        output,
        _capacity,
        outputLength,
      );
      _handle = handle.value;
      _attachFinalizer();
      if (result != 0 || outputLength.value > _capacity) {
        throw StateError(
          'Temporary MLS operation ${operation.name} failed ($result).',
        );
      }
      return Uint8List.fromList(output.asTypedList(outputLength.value));
    } finally {
      bytes.asTypedList(length).fillRange(0, length, 0);
      output.asTypedList(_capacity).fillRange(0, _capacity, 0);
      calloc.free(bytes);
      calloc.free(output);
      calloc.free(outputLength);
      calloc.free(handle);
    }
  }

  @override
  void dispose() {
    if (_disposed) return;
    _finalizer.detach(this);
    try {
      if (_handle != 0) execute(EphemeralOperation.destroy, 0);
    } finally {
      _finalizer.detach(this);
      _disposed = true;
      _handle = 0;
    }
  }
}

void _destroyEphemeralHandle(int handleValue) {
  if (handleValue == 0) return;
  final handle = calloc<Uint64>()..value = handleValue;
  final input = calloc<Uint8>();
  final output = calloc<Uint8>(_capacity);
  final outputLength = calloc<Size>();
  try {
    _execute(
      EphemeralOperation.destroy.index,
      handle,
      0,
      input,
      0,
      output,
      _capacity,
      outputLength,
    );
  } on Object {
    // Finalizers cannot report a destruction failure.
  } finally {
    output.asTypedList(_capacity).fillRange(0, _capacity, 0);
    calloc.free(input);
    calloc.free(output);
    calloc.free(outputLength);
    calloc.free(handle);
  }
}
