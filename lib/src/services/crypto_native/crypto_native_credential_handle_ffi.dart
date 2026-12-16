import 'dart:ffi';

import 'package:ffi/ffi.dart';

import 'crypto_native_bindings.dart';
import 'crypto_native_models.dart';

final class CryptoNativeCredentialHandleFfi
    implements CryptoNativeCredentialHandle {
  CryptoNativeCredentialHandleFfi._(this._handle, this._metadata) {
    _finalizer.attach(this, _handle, detach: this);
  }

  factory CryptoNativeCredentialHandleFfi.adopt(int handle) {
    try {
      final metadata = _readProtectedSecretMetadata(handle);
      if (metadata.kind != 1) {
        throw ArgumentError('Native result does not own a credential.');
      }
      return CryptoNativeCredentialHandleFfi._(handle, metadata);
    } catch (_) {
      cvtCryptoProtectedSecretDestroy(handle);
      rethrow;
    }
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtCryptoProtectedSecretDestroy(handle);
  });

  int _handle;
  final _ProtectedSecretMetadata _metadata;
  bool _disposed = false;

  @override
  int get handleForNativePlatformUse {
    _requireActive();
    return _handle;
  }

  void requireActiveForFfi() => _requireActive();

  @override
  int get utf8Length {
    _requireActive();
    return _metadata.utf8Length;
  }

  @override
  int get utf16Length {
    _requireActive();
    return _metadata.utf16Length;
  }

  @override
  int get unicodeScalarLength {
    _requireActive();
    return _metadata.scalarLength;
  }

  @override
  CryptoNativeMemoryProtection get protection {
    _requireActive();
    return _metadata.protection;
  }

  @override
  CryptoNativeCredentialHandle duplicate() {
    _requireActive();
    final outputHandle = calloc<Uint64>();
    final outputProtection = calloc<Uint8>();
    try {
      _checkNativeCredentialResult(
        cvtCryptoProtectedSecretDuplicate(
          _handle,
          outputHandle,
          outputProtection,
        ),
        'protected_secret_duplicate',
      );
      return CryptoNativeCredentialHandleFfi.adopt(outputHandle.value);
    } finally {
      calloc.free(outputHandle);
      calloc.free(outputProtection);
    }
  }

  @override
  bool equals(CryptoNativeCredentialHandle other) {
    _requireActive();
    if (other is! CryptoNativeCredentialHandleFfi) {
      return false;
    }
    other._requireActive();
    final output = calloc<Uint8>();
    try {
      _checkNativeCredentialResult(
        cvtCryptoProtectedSecretEquals(_handle, other._handle, output),
        'protected_secret_equals',
      );
      return output.value == 1;
    } finally {
      calloc.free(output);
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
    _checkNativeCredentialResult(
      cvtCryptoProtectedSecretDestroy(handle),
      'protected_secret_destroy',
    );
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Native credential handle is disposed.');
    }
  }
}

final class _ProtectedSecretMetadata {
  const _ProtectedSecretMetadata({
    required this.kind,
    required this.utf8Length,
    required this.utf16Length,
    required this.scalarLength,
    required this.protection,
  });

  final int kind;
  final int utf8Length;
  final int utf16Length;
  final int scalarLength;
  final CryptoNativeMemoryProtection protection;
}

_ProtectedSecretMetadata _readProtectedSecretMetadata(int handle) {
  final kind = calloc<Uint8>();
  final utf8Length = calloc<IntPtr>();
  final utf16Length = calloc<IntPtr>();
  final scalarLength = calloc<IntPtr>();
  final protection = calloc<Uint8>();
  try {
    _checkNativeCredentialResult(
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
    return _ProtectedSecretMetadata(
      kind: kind.value,
      utf8Length: utf8Length.value,
      utf16Length: utf16Length.value,
      scalarLength: scalarLength.value,
      protection: CryptoNativeMemoryProtection.fromCode(protection.value),
    );
  } finally {
    calloc.free(kind);
    calloc.free(utf8Length);
    calloc.free(utf16Length);
    calloc.free(scalarLength);
    calloc.free(protection);
  }
}

void _checkNativeCredentialResult(int code, String operation) {
  if (code != 0) {
    throw CryptoNativeException(operation: operation, code: code);
  }
}
