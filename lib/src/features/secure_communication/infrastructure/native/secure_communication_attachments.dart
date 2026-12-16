import 'dart:async';
import 'dart:convert';
import 'dart:ffi';

import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import '../../application/attachment_transfer_ports.dart';
import 'secure_communication_native_models.dart';
import 'secure_communication_native_protected_message.dart';
import '../../../../services/crypto_native/native_background_call.dart';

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
  @Uint64()
  external int message;
  @Uint64()
  external int index;
  external Pointer<Uint8> directory;
  @IntPtr()
  external int directoryLength;
  external Pointer<Uint8> path;
  @IntPtr()
  external int pathLength;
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
  external int handle;
  @Uint64()
  external int message;
  @Uint64()
  external int length;
  @Uint64()
  external int chunks;
  @Uint64()
  external int next;
  @Uint32()
  external int state;
  @Uint32()
  external int reserved;
  @IntPtr()
  external int outputLength;
}

@Native<Int32 Function(Pointer<_Request>, Pointer<_Result>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_secure_communication_attachment',
)
external int _attachment(Pointer<_Request> request, Pointer<_Result> result);

@Native<Int32 Function(Pointer<_Request>, Pointer<_Result>, Pointer<Int32>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_communication_attachment_start',
)
external int _start(
  Pointer<_Request> request,
  Pointer<_Result> result,
  Pointer<Int32> status,
);

typedef _Spec = ({
  int operation,
  int handle,
  int message,
  String? directory,
  String? path,
  int index,
  Uint8List? input,
});
typedef AttachmentProgress = ({
  int length,
  int chunks,
  int next,
  bool receiving,
});
typedef _Output = ({
  int handle,
  int message,
  int length,
  int chunks,
  int next,
  int state,
  Uint8List bytes,
});

/// Owns a native file source/receiver. Paths and nonsecret progress are the
/// only Dart metadata; file plaintext and manifest keys stay inside Rust.
final class SecureCommunicationAttachment implements AttachmentChunkPort {
  SecureCommunicationAttachment.allocate() : _handle = _invoke(_spec(1)).handle;
  int _handle;
  bool _busy = false;

  static bool isManifest(SecureCommunicationNativeProtectedMessage message) =>
      _invoke(
        _spec(12, message: message.nativeReference.handleForNativePlatformUse),
      ).state ==
      1;

  static Uint8List manifestIdentifier(
    SecureCommunicationNativeProtectedMessage message,
  ) => _invoke(
    _spec(15, message: message.nativeReference.handleForNativePlatformUse),
  ).bytes;

  Future<void> prepare({required String directory, required String source}) =>
      _run(2, directory: directory, path: source);

  Future<void> receive({
    required String directory,
    required SecureCommunicationNativeProtectedMessage manifest,
  }) => _run(3, directory: directory, manifest: manifest);

  Future<void> recover(String directory) => _run(4, directory: directory);

  Future<bool> manifestPending() async =>
      (await _chunkOperation(22)).state == 1;

  Future<void> setManifestPending(bool pending) async {
    await _chunkOperation(pending ? 23 : 24);
  }

  static Future<bool> reclaimInactive(String directory) async {
    final result = await _runNative(_spec(25, directory: directory))
        .timeout(const Duration(minutes: 1));
    return result.state == 1;
  }

  @override
  Future<AttachmentMetadata> metadata() async {
    final value = await _chunkOperation(16);
    return AttachmentMetadata(
      fileId: Uint8List.sublistView(value.bytes, 0, 16),
      plaintextBytes: value.length,
      chunkBytes: ByteData.sublistView(value.bytes).getUint32(16),
      chunkCount: value.chunks,
      receiving: value.state == 2,
    );
  }

  @override
  Future<Uint8List> readCiphertext(int index) async =>
      (await _chunkOperation(7, index: index)).bytes;
  @override
  Future<void> acceptCiphertext(int index, Uint8List ciphertext) async {
    await _chunkOperation(8, index: index, input: ciphertext);
  }

  @override
  Future<int> nextMissingChunk() async => (await progress()).next;
  @override
  Future<bool> hasReceivedChunk(int index) async =>
      (await _chunkOperation(20, index: index)).state == 1;
  @override
  Future<AttachmentUploadState> uploadState(Uint8List binding) async {
    final value = await _chunkOperation(17, input: binding);
    return (next: value.next, pending: value.state == 1);
  }

  @override
  Future<void> beginUpload(Uint8List binding, int index) async {
    await _chunkOperation(18, index: index, input: binding);
  }

  @override
  Future<void> abandonUnsentUpload(Uint8List binding, int index) async {
    await _chunkOperation(21, index: index, input: binding);
  }

  @override
  Future<void> confirmUpload(Uint8List binding, int index) async {
    await _chunkOperation(19, index: index, input: binding);
  }

  Future<_Output> _chunkOperation(
    int operation, {
    int index = 0,
    Uint8List? input,
  }) async {
    if (_busy || index < 0 || (input?.length ?? 0) > 262104) {
      throw StateError('Attachment operation is invalid or busy.');
    }
    final handle = _active;
    _busy = true;
    try {
      return await _runNative(
        _spec(operation, handle: handle, index: index, input: input),
      ).timeout(
        const Duration(seconds: 15),
        onTimeout: () {
          if (_handle == handle) {
            dispose();
          }
          throw TimeoutException(
            'Attachment chunk operation exceeded its deadline.',
          );
        },
      );
    } finally {
      _busy = false;
    }
  }

  Future<AttachmentProgress> progress() async {
    if (_busy) {
      throw StateError('Attachment operation is already running.');
    }
    final handle = _active;
    _busy = true;
    try {
      final value = await _runNative(_spec(5, handle: handle)).timeout(
        const Duration(minutes: 5),
        onTimeout: () {
          if (_handle == handle) {
            dispose();
          }
          throw TimeoutException(
            'Attachment inspection exceeded its deadline.',
          );
        },
      );
      return (
        length: value.length,
        chunks: value.chunks,
        next: value.next,
        receiving: value.state == 2,
      );
    } finally {
      _busy = false;
    }
  }

  SecureCommunicationNativeProtectedMessage manifestSource() {
    final result = _invoke(_spec(6, handle: _active));
    return SecureCommunicationNativeProtectedMessage.adoptOwnedCredential(
      CryptoNative.adoptNativeCredentialHandle(result.message),
    );
  }

  Future<void> exportPlaintext(String destination) =>
      _run(9, path: destination);
  Future<void> exportCiphertext(String destination) =>
      _run(13, path: destination);
  Future<void> importCiphertext(String source) => _run(14, path: source);

  void cancel() => _invoke(_spec(10, handle: _active));

  void dispose() {
    if (_handle == 0) {
      return;
    }
    final handle = _handle;
    _handle = 0;
    _invoke(_spec(11, handle: handle));
  }

  int get _active {
    if (_handle == 0) {
      throw StateError('Attachment is closed.');
    }
    return _handle;
  }

  Future<void> _run(
    int operation, {
    String? directory,
    String? path,
    SecureCommunicationNativeProtectedMessage? manifest,
  }) async {
    if (_busy) {
      throw StateError('Attachment operation is already running.');
    }
    final handle = _active;
    _busy = true;
    // At 1 GiB, a bounded five-minute operation supports slow local media.
    // The cancellation flag is checked in native code every <=256 KiB.
    final timer = Timer(const Duration(minutes: 5), () {
      if (_handle == handle) {
        cancel();
      }
    });
    try {
      Future<void> completeTransfer() async {
        final lease = manifest?.credentialForNativeUse.duplicate();
        try {
          await _runNative(
            _spec(
              operation,
              handle: handle,
              directory: directory,
              path: path,
              message: lease?.handleForNativePlatformUse ?? 0,
            ),
          );
        } finally {
          lease?.dispose();
        }
      }

      await completeTransfer().timeout(
        const Duration(minutes: 5),
        onTimeout: () {
          if (_handle == handle) {
            dispose();
          }
          throw TimeoutException('Attachment operation exceeded its deadline.');
        },
      );
    } finally {
      timer.cancel();
      _busy = false;
    }
  }
}

_Spec _spec(
  int operation, {
  int handle = 0,
  int message = 0,
  String? directory,
  String? path,
  int index = 0,
  Uint8List? input,
}) => (
  operation: operation,
  handle: handle,
  message: message,
  directory: directory,
  path: path,
  index: index,
  input: input,
);

_Output _invoke(_Spec spec) => _invokeBound(spec, background: false) as _Output;

Future<_Output> _runNative(_Spec spec) async =>
    await _invokeBound(spec, background: true);

FutureOr<_Output> _invokeBound(_Spec spec, {required bool background}) {
  final request = calloc<_Request>();
  final result = calloc<_Result>();
  final directoryBytes = spec.directory == null
      ? <int>[]
      : utf8.encode(spec.directory!);
  final pathBytes = spec.path == null ? <int>[] : utf8.encode(spec.path!);
  final directory = directoryBytes.isEmpty
      ? nullptr.cast<Uint8>()
      : calloc<Uint8>(directoryBytes.length);
  final path = pathBytes.isEmpty
      ? nullptr.cast<Uint8>()
      : calloc<Uint8>(pathBytes.length);
  final capacity = switch (spec.operation) {
    7 => 262104,
    15 => 16,
    16 => 20,
    _ => 0,
  };
  final output = capacity == 0
      ? nullptr.cast<Uint8>()
      : calloc<Uint8>(capacity);
  final input = spec.input == null
      ? nullptr.cast<Uint8>()
      : calloc<Uint8>(spec.input!.length);
  void release() {
    calloc.free(directory);
    calloc.free(path);
    calloc.free(output);
    calloc.free(input);
    calloc.free(request);
    calloc.free(result);
  }

  _Output decode(int code) {
    if (code != 0) {
      throw SecureCommunicationNativeException(
        operation: 'attachment',
        code: code,
      );
    }
    if (result.ref.outputLength < 0 ||
        result.ref.outputLength > capacity ||
        (spec.operation != 7 && result.ref.outputLength != capacity)) {
      throw const FormatException('Invalid attachment output.');
    }
    return (
      handle: result.ref.handle,
      message: result.ref.message,
      length: result.ref.length,
      chunks: result.ref.chunks,
      next: result.ref.next,
      state: result.ref.state,
      bytes: capacity == 0
          ? Uint8List(0)
          : Uint8List.fromList(output.asTypedList(result.ref.outputLength)),
    );
  }

  var deferred = false;
  try {
    if (spec.input != null) {
      input.asTypedList(spec.input!.length).setAll(0, spec.input!);
    }
    if (directoryBytes.isNotEmpty) {
      directory.asTypedList(directoryBytes.length).setAll(0, directoryBytes);
    }
    if (pathBytes.isNotEmpty) {
      path.asTypedList(pathBytes.length).setAll(0, pathBytes);
    }
    request.ref
      ..size = sizeOf<_Request>()
      ..version = 1
      ..operation = spec.operation
      ..handle = spec.handle
      ..message = spec.message
      ..index = spec.index
      ..input = input
      ..inputLength = spec.input?.length ?? 0
      ..directory = directory
      ..directoryLength = directoryBytes.length
      ..path = path
      ..pathLength = pathBytes.length
      ..output = output
      ..capacity = capacity;
    result.ref
      ..size = sizeOf<_Result>()
      ..version = 1;
    if (!background) return decode(_attachment(request, result));
    final pending = runNativeBackgroundCall(
      (cell) => _start(request, result, cell),
    ).then(decode).whenComplete(release);
    deferred = true;
    return pending;
  } finally {
    if (!deferred) release();
  }
}
