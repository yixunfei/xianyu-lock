import 'dart:ffi';
import 'dart:convert';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../core/security/sensitive_bytes.dart';
import 'crypto_native_bindings.dart';
import 'crypto_native_models.dart';

/// Native-only operations whose key material remains in Rust SecureRegion
/// allocations for the entire KDF/HKDF/AEAD/HMAC chain.
final class CryptoNativeProtectedKey {
  const CryptoNativeProtectedKey._();

  static CryptoNativeArgon2idKeyResult deriveCryptoRootKey({
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required Uint8List salt,
    required Uint8List context,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    int outputLength = 64,
  }) {
    final keyFile = _NativeBuffer.fromBytes(keyFileBytes ?? Uint8List(0));
    final saltBuffer = _NativeBuffer.fromBytes(salt);
    final contextBuffer = _NativeBuffer.fromBytes(context);
    final outputHandle = calloc<Uint64>();
    final outputKeyProtection = calloc<Uint8>();
    final outputWorkspaceProtection = calloc<Uint8>();
    try {
      _check(
        cvtCryptoProtectedSecretCryptoArgon2idDerive(
          credential?.handleForNativePlatformUse ?? 0,
          keyFile.pointer,
          keyFile.length,
          saltBuffer.pointer,
          saltBuffer.length,
          contextBuffer.pointer,
          contextBuffer.length,
          memoryKib,
          iterations,
          parallelism,
          outputLength,
          outputHandle,
          outputKeyProtection,
          outputWorkspaceProtection,
        ),
        'protected_secret_crypto_argon2id_derive',
      );
      return CryptoNativeArgon2idKeyResult(
        key: FfiCryptoNativeKeyHandle.adoptDerived(
          outputHandle.value,
          length: outputLength,
          protection: CryptoNativeMemoryProtection.fromCode(
            outputKeyProtection.value,
          ),
        ),
        workspaceProtection: CryptoNativeMemoryProtection.fromCode(
          outputWorkspaceProtection.value,
        ),
      );
    } finally {
      keyFile.dispose();
      saltBuffer.dispose();
      contextBuffer.dispose();
      calloc.free(outputHandle);
      calloc.free(outputKeyProtection);
      calloc.free(outputWorkspaceProtection);
    }
  }

  static CryptoNativeKeyHandle deriveHkdfSha256Key({
    required CryptoNativeKeyHandle key,
    required Uint8List salt,
    required Uint8List info,
    required int outputLength,
  }) {
    final saltBuffer = _NativeBuffer.fromBytes(salt);
    final infoBuffer = _NativeBuffer.fromBytes(info);
    final outputHandle = calloc<Uint64>();
    final outputProtection = calloc<Uint8>();
    try {
      _check(
        cvtCryptoProtectedSecretHkdfSha256Derive(
          key.handleForNativePlatformUse,
          saltBuffer.pointer,
          saltBuffer.length,
          infoBuffer.pointer,
          infoBuffer.length,
          outputLength,
          outputHandle,
          outputProtection,
        ),
        'protected_secret_hkdf_sha256_derive',
      );
      return FfiCryptoNativeKeyHandle.adoptDerived(
        outputHandle.value,
        length: outputLength,
        protection: CryptoNativeMemoryProtection.fromCode(
          outputProtection.value,
        ),
      );
    } finally {
      saltBuffer.dispose();
      infoBuffer.dispose();
      calloc.free(outputHandle);
      calloc.free(outputProtection);
    }
  }

  static Uint8List processAead({
    required CryptoNativeKeyHandle key,
    int keyOffset = 0,
    required CryptoNativeAeadAlgorithm algorithm,
    required bool encrypt,
    required Uint8List nonce,
    required Uint8List associatedData,
    required Uint8List input,
  }) {
    if (keyOffset < 0 || keyOffset > key.length - algorithm.keyBytes) {
      throw ArgumentError.value(keyOffset, 'keyOffset');
    }
    if (nonce.length != algorithm.nonceBytes) {
      throw ArgumentError.value(nonce.length, 'nonce.length');
    }
    if (!encrypt && input.length < 16) {
      throw ArgumentError.value(input.length, 'input.length');
    }
    final outputLength = encrypt ? input.length + 16 : input.length - 16;
    final nonceBuffer = _NativeBuffer.fromBytes(nonce);
    final aadBuffer = _NativeBuffer.fromBytes(associatedData);
    final inputBuffer = _NativeBuffer.fromBytes(input);
    final output = _NativeBuffer(outputLength);
    final actualOutputLength = calloc<IntPtr>();
    try {
      _check(
        cvtCryptoProtectedSecretAeadProcess(
          key.handleForNativePlatformUse,
          keyOffset,
          algorithm.id,
          encrypt ? 1 : 0,
          nonceBuffer.pointer,
          nonceBuffer.length,
          aadBuffer.pointer,
          aadBuffer.length,
          inputBuffer.pointer,
          inputBuffer.length,
          output.pointer,
          output.length,
          actualOutputLength,
        ),
        'protected_secret_aead_process',
      );
      if (actualOutputLength.value != outputLength) {
        throw const CryptoNativeException(
          operation: 'protected_secret_aead_length',
          code: 2,
        );
      }
      return Uint8List.fromList(output.bytes);
    } finally {
      nonceBuffer.dispose();
      aadBuffer.dispose();
      inputBuffer.dispose();
      output.dispose();
      calloc.free(actualOutputLength);
    }
  }

  static Uint8List hmac({
    required CryptoNativeKeyHandle key,
    required CryptoNativeHmacAlgorithm algorithm,
    required Uint8List input,
  }) {
    final inputBuffer = _NativeBuffer.fromBytes(input);
    final output = _NativeBuffer(algorithm.outputBytes);
    try {
      _check(
        cvtCryptoProtectedSecretHmac(
          key.handleForNativePlatformUse,
          algorithm.id,
          inputBuffer.pointer,
          inputBuffer.length,
          output.pointer,
          output.length,
        ),
        'protected_secret_hmac',
      );
      return Uint8List.fromList(output.bytes);
    } finally {
      inputBuffer.dispose();
      output.dispose();
    }
  }

  static CryptoNativeStegoPositionSession createStegoPositionSession({
    required CryptoNativeKeyHandle key,
    required int algorithmCode,
    required String domain,
    required Uint8List context,
    required int total,
    required int count,
  }) {
    if (algorithmCode < 1 || algorithmCode > 6) {
      throw ArgumentError.value(algorithmCode, 'algorithmCode');
    }
    if (domain.isEmpty || total <= 0 || count < 0 || count > total) {
      throw ArgumentError('Invalid steganography position session bounds.');
    }
    final domainBytes = Uint8List.fromList(utf8.encode(domain));
    final domainBuffer = _NativeBuffer.fromBytes(domainBytes);
    final contextBuffer = _NativeBuffer.fromBytes(context);
    final outputHandle = calloc<Uint64>();
    final outputProtection = calloc<Uint8>();
    try {
      _check(
        cvtCryptoStegoPositionSessionCreate(
          key.handleForNativePlatformUse,
          algorithmCode,
          domainBuffer.pointer,
          domainBuffer.length,
          contextBuffer.pointer,
          contextBuffer.length,
          total,
          count,
          outputHandle,
          outputProtection,
        ),
        'stego_position_session_create',
      );
      return FfiCryptoNativeStegoPositionSession.adopt(
        outputHandle.value,
        length: count,
        protection: CryptoNativeMemoryProtection.fromCode(
          outputProtection.value,
        ),
      );
    } finally {
      wipeSensitiveBytes(domainBytes);
      domainBuffer.dispose();
      contextBuffer.dispose();
      calloc.free(outputHandle);
      calloc.free(outputProtection);
    }
  }
}

final class FfiCryptoNativeStegoPositionSession
    implements CryptoNativeStegoPositionSession {
  FfiCryptoNativeStegoPositionSession._(
    this._handle, {
    required this.length,
    required this.protection,
  }) {
    _finalizer.attach(this, _handle, detach: this);
  }

  factory FfiCryptoNativeStegoPositionSession.adopt(
    int handle, {
    required int length,
    required CryptoNativeMemoryProtection protection,
  }) {
    if (handle == 0 || length < 0) {
      if (handle != 0) {
        cvtCryptoStegoPositionSessionDestroy(handle);
      }
      throw ArgumentError.value(handle, 'handle');
    }
    return FfiCryptoNativeStegoPositionSession._(
      handle,
      length: length,
      protection: protection,
    );
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtCryptoStegoPositionSessionDestroy(handle);
  });

  int _handle;
  bool _disposed = false;

  @override
  final int length;

  @override
  final CryptoNativeMemoryProtection protection;

  @override
  Uint32List readBatch({required int start, int maximumPositions = 4096}) {
    _requireActive();
    if (start < 0 || start > length) {
      throw ArgumentError.value(start, 'start');
    }
    if (maximumPositions <= 0 || maximumPositions > 64 * 1024) {
      throw ArgumentError.value(maximumPositions, 'maximumPositions');
    }
    final remaining = length - start;
    if (remaining == 0) {
      return Uint32List(0);
    }
    final capacity = remaining < maximumPositions
        ? remaining
        : maximumPositions;
    final output = calloc<Uint32>(capacity);
    final outputCount = calloc<IntPtr>();
    try {
      _check(
        cvtCryptoStegoPositionSessionNext(
          _handle,
          start,
          output,
          capacity,
          outputCount,
        ),
        'stego_position_session_next',
      );
      final actual = outputCount.value;
      if (actual <= 0 || actual > capacity) {
        throw const CryptoNativeException(
          operation: 'stego_position_session_batch_length',
          code: 2,
        );
      }
      return Uint32List.fromList(output.asTypedList(actual));
    } finally {
      calloc.free(output);
      calloc.free(outputCount);
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    _check(
      cvtCryptoStegoPositionSessionDestroy(handle),
      'stego_position_session_destroy',
    );
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Native steganography position session is disposed.');
    }
  }
}

final class FfiCryptoNativeKeyHandle implements CryptoNativeKeyHandle {
  FfiCryptoNativeKeyHandle._(this._handle, this.length, this.protection) {
    _finalizer.attach(this, _handle, detach: this);
  }

  factory FfiCryptoNativeKeyHandle.adoptDerived(
    int handle, {
    required int length,
    required CryptoNativeMemoryProtection protection,
  }) {
    try {
      final metadata = _readMetadata(handle);
      if (metadata.kind != 2 || metadata.length != length) {
        throw ArgumentError.value(
          handle,
          'handle',
          'Not the expected binary-key handle.',
        );
      }
      return FfiCryptoNativeKeyHandle._(handle, length, protection);
    } catch (_) {
      cvtCryptoProtectedSecretDestroy(handle);
      rethrow;
    }
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtCryptoProtectedSecretDestroy(handle);
  });

  int _handle;
  @override
  final int length;
  @override
  final CryptoNativeMemoryProtection protection;
  bool _disposed = false;

  @override
  int get handleForNativePlatformUse {
    _requireActive();
    return _handle;
  }

  @override
  CryptoNativeKeyHandle duplicate() {
    _requireActive();
    final outputHandle = calloc<Uint64>();
    final outputProtection = calloc<Uint8>();
    try {
      _check(
        cvtCryptoProtectedSecretDuplicate(
          _handle,
          outputHandle,
          outputProtection,
        ),
        'protected_secret_duplicate',
      );
      return FfiCryptoNativeKeyHandle.adoptDerived(
        outputHandle.value,
        length: length,
        protection: CryptoNativeMemoryProtection.fromCode(
          outputProtection.value,
        ),
      );
    } finally {
      calloc.free(outputHandle);
      calloc.free(outputProtection);
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    _check(cvtCryptoProtectedSecretDestroy(handle), 'protected_secret_destroy');
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Native key handle is disposed.');
    }
  }
}

({int kind, int length}) _readMetadata(int handle) {
  final kind = calloc<Uint8>();
  final utf8Length = calloc<IntPtr>();
  final utf16Length = calloc<IntPtr>();
  final scalarLength = calloc<IntPtr>();
  final protection = calloc<Uint8>();
  try {
    _check(
      cvtCryptoProtectedSecretMetadata(
        handle,
        kind,
        utf8Length,
        utf16Length,
        scalarLength,
        protection,
      ),
      'protected_secret_metadata',
    );
    return (kind: kind.value, length: utf8Length.value);
  } finally {
    calloc.free(kind);
    calloc.free(utf8Length);
    calloc.free(utf16Length);
    calloc.free(scalarLength);
    calloc.free(protection);
  }
}

void _check(int code, String operation) {
  if (code != 0) {
    throw CryptoNativeException(operation: operation, code: code);
  }
}

final class _NativeBuffer {
  _NativeBuffer(this.length)
    : pointer = calloc<Uint8>(length == 0 ? 1 : length);

  factory _NativeBuffer.fromBytes(Uint8List bytes) {
    final buffer = _NativeBuffer(bytes.length);
    if (bytes.isNotEmpty) {
      buffer.bytes.setAll(0, bytes);
    }
    return buffer;
  }

  final int length;
  final Pointer<Uint8> pointer;

  Uint8List get bytes => pointer.asTypedList(length);

  void dispose() {
    if (length > 0) {
      bytes.fillRange(0, length, 0);
    }
    calloc.free(pointer);
  }
}
