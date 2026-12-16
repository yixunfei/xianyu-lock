import 'dart:convert';
import 'dart:ffi';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../application/send_catalog_port.dart';
import 'secure_communication_native_models.dart';
import 'secure_communication_native_symbols_zero.dart';

final class _Request extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint32()
  external int operation;
  @Uint32()
  external int reserved;
  external Pointer<Uint8> directory;
  @UintPtr()
  external int directoryLength;
  @Uint64()
  external int expectedGeneration;
  external Pointer<Uint8> input;
  @UintPtr()
  external int inputLength;
  external Pointer<Uint8> output;
  @UintPtr()
  external int outputCapacity;
}

final class _Result extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint64()
  external int generation;
  @UintPtr()
  external int outputLength;
}

@Native<Int32 Function(Pointer<_Request>, Pointer<_Result>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_secure_communication_send_catalog',
)
external int _catalog(Pointer<_Request> request, Pointer<_Result> result);

@Native<Int32 Function(Pointer<_Request>, Pointer<_Result>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_secure_communication_inbox_catalog',
)
external int _inbox(Pointer<_Request> request, Pointer<_Result> result);

@Native<Int32 Function(Pointer<_Request>, Pointer<_Result>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_secure_communication_public_reception_catalog',
)
external int _publicReception(
  Pointer<_Request> request,
  Pointer<_Result> result,
);

enum SecureCommunicationCatalogKind { send, inbox, publicReception }

final class SecureCommunicationNativeCatalogIo {
  const SecureCommunicationNativeCatalogIo(this.kind);
  final SecureCommunicationCatalogKind kind;

  Future<SecureCommunicationStoredCatalog> read(String directory) async {
    final value = await Isolate.run(() => _invoke(directory, 0, null, kind));
    return SecureCommunicationStoredCatalog(
      generation: value.generation,
      bytes: value.bytes,
    );
  }

  Future<int> compareAndWrite({
    required String directory,
    required int expectedGeneration,
    required Uint8List bytes,
  }) async {
    if (bytes.isEmpty ||
        bytes.length > SecureCommunicationStoredCatalog.maximumBytes ||
        expectedGeneration < 0 ||
        expectedGeneration > 0x7fffffffffffffff) {
      throw ArgumentError('Invalid catalog write.');
    }
    final copy = Uint8List.fromList(bytes);
    return (await Isolate.run(
      () => _invoke(directory, expectedGeneration, copy, kind),
    )).generation;
  }
}

({int generation, Uint8List bytes}) _invoke(
  String directory,
  int generation,
  Uint8List? input,
  SecureCommunicationCatalogKind kind,
) {
  final encodedPath = utf8.encode(directory);
  if (encodedPath.isEmpty ||
      encodedPath.length > 4096 ||
      directory.contains('\u0000')) {
    throw ArgumentError('Invalid native catalog directory.');
  }
  final request = calloc<_Request>();
  final result = calloc<_Result>();
  final pathBuffer = calloc<Uint8>(encodedPath.length);
  final inputBuffer = input == null
      ? nullptr.cast<Uint8>()
      : calloc<Uint8>(input.length);
  final outputBuffer = input == null
      ? calloc<Uint8>(SecureCommunicationStoredCatalog.maximumBytes)
      : nullptr.cast<Uint8>();
  var outputClearLength = SecureCommunicationStoredCatalog.maximumBytes;
  try {
    pathBuffer.asTypedList(encodedPath.length).setAll(0, encodedPath);
    if (input != null) inputBuffer.asTypedList(input.length).setAll(0, input);
    request.ref
      ..size = sizeOf<_Request>()
      ..version = 1
      ..operation = input == null ? 1 : 2
      ..directory = pathBuffer
      ..directoryLength = encodedPath.length
      ..expectedGeneration = generation
      ..input = inputBuffer
      ..inputLength = input?.length ?? 0
      ..output = outputBuffer
      ..outputCapacity = input == null
          ? SecureCommunicationStoredCatalog.maximumBytes
          : 0;
    result.ref
      ..size = sizeOf<_Result>()
      ..version = 1;
    final code = switch (kind) {
      SecureCommunicationCatalogKind.send => _catalog(request, result),
      SecureCommunicationCatalogKind.inbox => _inbox(request, result),
      SecureCommunicationCatalogKind.publicReception => _publicReception(
        request,
        result,
      ),
    };
    if (code != 0) {
      throw SecureCommunicationNativeException(
        operation: '${kind.name}_catalog',
        code: code,
      );
    }
    _validateResult(result.ref, generation, reading: input == null);
    final length = result.ref.outputLength;
    outputClearLength = length;
    return (
      generation: result.ref.generation,
      bytes: length == 0
          ? Uint8List(0)
          : Uint8List.fromList(outputBuffer.asTypedList(length)),
    );
  } finally {
    calloc.free(pathBuffer);
    if (inputBuffer != nullptr) {
      cvtSecureCommunicationZero(inputBuffer, input!.length);
      calloc.free(inputBuffer);
    }
    if (outputBuffer != nullptr) {
      cvtSecureCommunicationZero(outputBuffer, outputClearLength);
      calloc.free(outputBuffer);
    }
    calloc.free(request);
    calloc.free(result);
  }
}

void _validateResult(_Result result, int expected, {required bool reading}) {
  if (result.size != sizeOf<_Result>() ||
      result.version != 1 ||
      result.generation < 0 ||
      result.generation > 0x7fffffffffffffff ||
      result.outputLength < 0 ||
      result.outputLength > SecureCommunicationStoredCatalog.maximumBytes ||
      (reading
          ? (result.generation == 0) != (result.outputLength == 0)
          : result.outputLength != 0 || result.generation <= expected)) {
    throw const FormatException('Invalid native catalog result.');
  }
}
