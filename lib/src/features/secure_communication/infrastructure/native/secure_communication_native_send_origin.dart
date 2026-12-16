import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../domain/send_origin.dart';
import 'secure_communication_native_models.dart';

@Native<Int32 Function(Uint64, Pointer<Uint8>, UintPtr, Pointer<UintPtr>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_secure_communication_durable_job_send_origin',
)
external int _readOrigin(
  int job,
  Pointer<Uint8> output,
  int capacity,
  Pointer<UintPtr> length,
);

void validateNativeJobSendOrigin(
  SecureCommunicationSendOrigin? origin,
  int operation,
  Uint8List output,
) {
  final expected =
      output.isNotEmpty &&
      (SecureCommunicationSendOrigin.kinds.containsKey(operation) ||
          operation == 12 ||
          operation == 13 ||
          operation == 15);
  if (expected != (origin != null) ||
      (origin != null &&
          (!origin.matchesWire(output) ||
              (operation != 12 &&
                  operation != 13 &&
                  operation != 15 &&
                  operation != origin.operation)))) {
    throw const FormatException('Native job origin does not bind its result.');
  }
}

SecureCommunicationSendOrigin? readNativeJobSendOrigin(int handle) {
  final output = calloc<Uint8>(SecureCommunicationSendOrigin.byteLength);
  final length = calloc<UintPtr>();
  try {
    final code = _readOrigin(
      handle,
      output,
      SecureCommunicationSendOrigin.byteLength,
      length,
    );
    if (code != 0) {
      throw SecureCommunicationNativeException(
        operation: 'job_send_origin',
        code: code,
      );
    }
    if (length.value == 0) return null;
    if (length.value != SecureCommunicationSendOrigin.byteLength) {
      throw const FormatException('Invalid native send origin length.');
    }
    return SecureCommunicationSendOrigin(
      Uint8List.fromList(output.asTypedList(length.value)),
    );
  } finally {
    calloc.free(length);
    calloc.free(output);
  }
}
