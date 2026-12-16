import 'dart:ffi';

import 'package:ffi/ffi.dart';

@Native<Int32 Function(Pointer<Int32>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_communication_call_poll',
)
external int _poll(Pointer<Int32> status);

/// Callers must keep the request, outputs and leases alive until this future
/// settles. A user-visible timeout may abandon the result, never this drain.
Future<int> runNativeBackgroundCall(int Function(Pointer<Int32>) start) async {
  final status = calloc<Int32>();
  try {
    // Resolve the poll symbol before lending buffers to a background thread.
    if (_poll(status) != 0) throw StateError('Invalid native worker status.');
    final code = start(status);
    if (code != 0) throw StateError('Native worker unavailable.');
    var delay = 1;
    while (true) {
      final value = _poll(status);
      if (value != -2147483648) return value;
      await Future<void>.delayed(Duration(milliseconds: delay));
      if (delay < 16) delay *= 2;
    }
  } finally {
    calloc.free(status);
  }
}
