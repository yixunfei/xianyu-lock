import 'dart:ffi';

import 'package:ffi/ffi.dart';

import '../crypto_native/crypto_native_bindings.dart';
import '../crypto_native/crypto_native_credential_handle_ffi.dart';
import '../crypto_native/crypto_native_models.dart';
import 'secure_input_models.dart';
import 'secure_input_session.dart';

SecureInputSession createSecureInputSession({
  required SensitiveValueKind kind,
  required int maximumUtf8Bytes,
}) => _FfiSecureInputSession.create(
  kind: kind,
  maximumUtf8Bytes: maximumUtf8Bytes,
);

final class _FfiSecureInputSession implements SecureInputSession {
  _FfiSecureInputSession._({
    required this.kind,
    required this.maximumUtf8Bytes,
    required int handle,
    required CryptoNativeMemoryProtection protection,
  }) : _handle = handle,
       _snapshot = SecureInputSnapshot(
         utf8Length: 0,
         utf16Length: 0,
         unicodeScalarLength: 0,
         cursorScalarOffset: 0,
         epoch: 0,
         protection: protection,
         lifecycle: SecureInputSessionLifecycle.active,
       ) {
    _finalizer.attach(this, handle, detach: this);
  }

  factory _FfiSecureInputSession.create({
    required SensitiveValueKind kind,
    required int maximumUtf8Bytes,
  }) {
    if (maximumUtf8Bytes <= 0 || maximumUtf8Bytes > 64 * 1024) {
      throw ArgumentError.value(maximumUtf8Bytes, 'maximumUtf8Bytes');
    }
    final outputHandle = calloc<Uint64>();
    final outputProtection = calloc<Uint8>();
    var createdHandle = 0;
    try {
      _check(
        cvtCryptoProtectedSecretCreateUtf16(
          nullptr.cast<Uint16>(),
          0,
          maximumUtf8Bytes,
          outputHandle,
          outputProtection,
        ),
        'secure_input_session_create',
      );
      createdHandle = outputHandle.value;
      if (createdHandle == 0) {
        throw const CryptoNativeException(
          operation: 'secure_input_session_handle',
          code: 5,
        );
      }
      final session = _FfiSecureInputSession._(
        kind: kind,
        maximumUtf8Bytes: maximumUtf8Bytes,
        handle: createdHandle,
        protection: CryptoNativeMemoryProtection.fromCode(
          outputProtection.value,
        ),
      );
      createdHandle = 0;
      return session;
    } finally {
      if (createdHandle != 0) {
        cvtCryptoProtectedSecretDestroy(createdHandle);
      }
      outputHandle.value = 0;
      outputProtection.value = 0;
      calloc.free(outputHandle);
      calloc.free(outputProtection);
    }
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtCryptoProtectedSecretDestroy(handle);
  });

  @override
  final SensitiveValueKind kind;

  @override
  final int maximumUtf8Bytes;

  int _handle;
  SecureInputSnapshot _snapshot;

  @override
  SecureInputSnapshot get snapshot => _snapshot;

  @override
  bool get isActive =>
      _snapshot.lifecycle == SecureInputSessionLifecycle.active;

  @override
  int get opaqueHandleForPlatformUse {
    _requireActive();
    return _handle;
  }

  @override
  void insertScalar(int scalar) {
    _requireActive();
    if (!_isUnicodeScalar(scalar)) {
      throw ArgumentError.value(scalar, 'scalar');
    }
    _editScalar(
      start: _snapshot.cursorScalarOffset,
      end: _snapshot.cursorScalarOffset,
      scalar: scalar,
    );
  }

  @override
  void deleteRange(int startScalarOffset, int endScalarOffset) {
    _requireActive();
    _validateRange(startScalarOffset, endScalarOffset);
    final outputUtf16Length = calloc<IntPtr>();
    final outputScalarLength = calloc<IntPtr>();
    final outputCursor = calloc<IntPtr>();
    try {
      _check(
        cvtCryptoProtectedCredentialEditScalarRange(
          _handle,
          startScalarOffset,
          endScalarOffset,
          nullptr.cast<Uint16>(),
          0,
          outputUtf16Length,
          outputScalarLength,
          outputCursor,
        ),
        'secure_input_delete_range',
      );
      _refreshAfterEdit(
        outputUtf16Length: outputUtf16Length.value,
        outputScalarLength: outputScalarLength.value,
        outputCursor: outputCursor.value,
      );
    } on CryptoNativeException catch (error) {
      if (error.code == 11) dispose();
      rethrow;
    } finally {
      _clearEditOutputs(outputUtf16Length, outputScalarLength, outputCursor);
      calloc.free(outputUtf16Length);
      calloc.free(outputScalarLength);
      calloc.free(outputCursor);
    }
  }

  @override
  void backspace() {
    _requireActive();
    final cursor = _snapshot.cursorScalarOffset;
    if (cursor > 0) {
      deleteRange(cursor - 1, cursor);
    }
  }

  @override
  void moveCursor(int scalarOffset) {
    _requireActive();
    if (scalarOffset < 0 || scalarOffset > _snapshot.unicodeScalarLength) {
      throw RangeError.range(
        scalarOffset,
        0,
        _snapshot.unicodeScalarLength,
        'scalarOffset',
      );
    }
    if (scalarOffset == _snapshot.cursorScalarOffset) {
      return;
    }
    _snapshot = _copySnapshot(cursor: scalarOffset, epoch: _snapshot.epoch + 1);
  }

  @override
  void clear() {
    _requireActive();
    if (!_snapshot.isEmpty) {
      deleteRange(0, _snapshot.unicodeScalarLength);
    }
  }

  @override
  void synchronizeExternalEdit(SecureInputExternalEdit edit) {
    _requireActive();
    _synchronizeNativeEdit(
      SecureInputNativeEditResult(
        utf16Length: edit.utf16Length,
        unicodeScalarLength: edit.unicodeScalarLength,
        cursorScalarOffset: edit.cursorScalarOffset,
      ),
      expectedUtf8Length: edit.utf8Length,
      failureOperation: 'secure_input_external_edit_metadata',
    );
  }

  @override
  void synchronizeNativeEditResult(SecureInputNativeEditResult edit) {
    _requireActive();
    _synchronizeNativeEdit(
      edit,
      failureOperation: 'secure_input_native_edit_metadata',
    );
  }

  @override
  CryptoNativeCredentialHandle submit({required bool allowEmpty}) {
    _requireActive();
    if (!allowEmpty && _snapshot.isEmpty) {
      throw StateError('A non-empty secure input value is required.');
    }
    final status = cvtCryptoProtectedCredentialCompact(_handle);
    if (status == 11) dispose();
    _check(status, 'secure_input_compact');
    final handle = _handle;
    _handle = 0;
    _finalizer.detach(this);
    _snapshot = _closedSnapshot(SecureInputSessionLifecycle.submitted);
    return CryptoNativeCredentialHandleFfi.adopt(handle);
  }

  @override
  void cancel() => dispose();

  @override
  void dispose() {
    if (_handle == 0) {
      return;
    }
    if (isActive) {
      _snapshot = _closedSnapshot(SecureInputSessionLifecycle.disposed);
    }
    _destroyNativeHandle();
  }

  void _editScalar({
    required int start,
    required int end,
    required int scalar,
  }) {
    _validateRange(start, end);
    final outputUtf16Length = calloc<IntPtr>();
    final outputScalarLength = calloc<IntPtr>();
    final outputCursor = calloc<IntPtr>();
    try {
      _check(
        cvtCryptoProtectedCredentialEditScalar(
          _handle,
          start,
          end,
          scalar,
          outputUtf16Length,
          outputScalarLength,
          outputCursor,
        ),
        'secure_input_edit_scalar',
      );
      _refreshAfterEdit(
        outputUtf16Length: outputUtf16Length.value,
        outputScalarLength: outputScalarLength.value,
        outputCursor: outputCursor.value,
      );
    } on CryptoNativeException catch (error) {
      if (error.code == 11) dispose();
      rethrow;
    } finally {
      _clearEditOutputs(outputUtf16Length, outputScalarLength, outputCursor);
      calloc.free(outputUtf16Length);
      calloc.free(outputScalarLength);
      calloc.free(outputCursor);
    }
  }

  void _refreshAfterEdit({
    required int outputUtf16Length,
    required int outputScalarLength,
    required int outputCursor,
  }) {
    _synchronizeNativeEdit(
      SecureInputNativeEditResult(
        utf16Length: outputUtf16Length,
        unicodeScalarLength: outputScalarLength,
        cursorScalarOffset: outputCursor,
      ),
      failureOperation: 'secure_input_edit_metadata',
    );
  }

  void _synchronizeNativeEdit(
    SecureInputNativeEditResult edit, {
    int? expectedUtf8Length,
    required String failureOperation,
  }) {
    try {
      final metadata = _readMetadata();
      if ((expectedUtf8Length != null &&
              metadata.utf8Length != expectedUtf8Length) ||
          metadata.utf16Length != edit.utf16Length ||
          metadata.scalarLength != edit.unicodeScalarLength ||
          edit.cursorScalarOffset < 0 ||
          edit.cursorScalarOffset > edit.unicodeScalarLength ||
          metadata.utf8Length > maximumUtf8Bytes) {
        throw CryptoNativeException(operation: failureOperation, code: 5);
      }
      _snapshot = SecureInputSnapshot(
        utf8Length: metadata.utf8Length,
        utf16Length: edit.utf16Length,
        unicodeScalarLength: edit.unicodeScalarLength,
        cursorScalarOffset: edit.cursorScalarOffset,
        epoch: _snapshot.epoch + 1,
        protection: metadata.protection,
        lifecycle: SecureInputSessionLifecycle.active,
      );
    } on Object catch (error, stackTrace) {
      _invalidateAfterMutationFailure();
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  void _invalidateAfterMutationFailure() {
    if (isActive) {
      _snapshot = _closedSnapshot(SecureInputSessionLifecycle.disposed);
    }
    try {
      _destroyNativeHandle();
    } on Object {
      // Keep the finalizer attached so native ownership is not abandoned.
    }
  }

  void _destroyNativeHandle() {
    final handle = _handle;
    if (handle == 0) {
      return;
    }
    final code = cvtCryptoProtectedSecretDestroy(handle);
    if (code != 0 && code != 9) {
      throw CryptoNativeException(
        operation: 'secure_input_dispose',
        code: code,
      );
    }
    _handle = 0;
    _finalizer.detach(this);
  }

  _SecureInputMetadata _readMetadata() {
    final kind = calloc<Uint8>();
    final utf8Length = calloc<IntPtr>();
    final utf16Length = calloc<IntPtr>();
    final scalarLength = calloc<IntPtr>();
    final protection = calloc<Uint8>();
    try {
      _check(
        cvtCryptoProtectedSecretMetadata(
          _handle,
          kind,
          utf8Length,
          utf16Length,
          scalarLength,
          protection,
        ),
        'secure_input_metadata',
      );
      if (kind.value != 1) {
        throw const CryptoNativeException(
          operation: 'secure_input_handle_kind',
          code: 9,
        );
      }
      return _SecureInputMetadata(
        utf8Length: utf8Length.value,
        utf16Length: utf16Length.value,
        scalarLength: scalarLength.value,
        protection: CryptoNativeMemoryProtection.fromCode(protection.value),
      );
    } finally {
      kind.value = 0;
      utf8Length.value = 0;
      utf16Length.value = 0;
      scalarLength.value = 0;
      protection.value = 0;
      calloc.free(kind);
      calloc.free(utf8Length);
      calloc.free(utf16Length);
      calloc.free(scalarLength);
      calloc.free(protection);
    }
  }

  void _validateRange(int start, int end) {
    if (start < 0 || start > end || end > _snapshot.unicodeScalarLength) {
      throw RangeError('Invalid secure input scalar range [$start, $end).');
    }
  }

  SecureInputSnapshot _copySnapshot({
    int? cursor,
    int? epoch,
    SecureInputSessionLifecycle? lifecycle,
  }) => SecureInputSnapshot(
    utf8Length: _snapshot.utf8Length,
    utf16Length: _snapshot.utf16Length,
    unicodeScalarLength: _snapshot.unicodeScalarLength,
    cursorScalarOffset: cursor ?? _snapshot.cursorScalarOffset,
    epoch: epoch ?? _snapshot.epoch,
    protection: _snapshot.protection,
    lifecycle: lifecycle ?? _snapshot.lifecycle,
  );

  SecureInputSnapshot _closedSnapshot(SecureInputSessionLifecycle lifecycle) =>
      SecureInputSnapshot(
        utf8Length: 0,
        utf16Length: 0,
        unicodeScalarLength: 0,
        cursorScalarOffset: 0,
        epoch: _snapshot.epoch + 1,
        protection: _snapshot.protection,
        lifecycle: lifecycle,
      );

  void _requireActive() {
    if (!isActive || _handle == 0) {
      throw StateError('Secure input session is no longer active.');
    }
  }
}

void _clearEditOutputs(
  Pointer<IntPtr> utf16Length,
  Pointer<IntPtr> scalarLength,
  Pointer<IntPtr> cursor,
) {
  utf16Length.value = 0;
  scalarLength.value = 0;
  cursor.value = 0;
}

final class _SecureInputMetadata {
  const _SecureInputMetadata({
    required this.utf8Length,
    required this.utf16Length,
    required this.scalarLength,
    required this.protection,
  });

  final int utf8Length;
  final int utf16Length;
  final int scalarLength;
  final CryptoNativeMemoryProtection protection;
}

bool _isUnicodeScalar(int value) =>
    value >= 0 && value <= 0x10ffff && (value < 0xd800 || value > 0xdfff);

void _check(int code, String operation) {
  if (code != 0) {
    throw CryptoNativeException(operation: operation, code: code);
  }
}
