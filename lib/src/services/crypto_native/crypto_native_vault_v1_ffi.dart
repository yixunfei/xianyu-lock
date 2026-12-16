import 'dart:convert';

import 'crypto_native_error_codes.dart';
import 'crypto_native_vault_jobs.dart';
import 'crypto_native_vault_jobs_ffi.dart';

import 'dart:ffi';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../core/crypto/strict_utf8_validation.dart';
import '../../core/security/sensitive_bytes.dart';
import 'crypto_native_bindings.dart';
import 'crypto_native_credential_handle_ffi.dart';
import 'crypto_native_models.dart';

final class CryptoNativeVaultV1Ffi {
  const CryptoNativeVaultV1Ffi._();

  static Future<CryptoNativeVaultV1ImportPlan> importPlan(String path) async {
    final bytes = await CryptoNativeVaultJobs.run(
      kind: 5,
      first: 0,
      input: Uint8List.fromList(utf8.encode(path)),
    );
    return CryptoNativeVaultV1Ffi.adoptImportPlan(
      ByteData.sublistView(bytes).getUint64(0, Endian.little),
    );
  }

  static CryptoNativeVaultV1OpenResult adopt(Uint8List bytes) {
    if (bytes.length != 11) {
      throw const CryptoNativeException(
        operation: 'vault_job_open',
        code: CryptoNativeErrorCodes.invalidLength,
      );
    }
    final session = CryptoNativeVaultV1Ffi.adoptSession(
      ByteData.sublistView(bytes).getUint64(0, Endian.little),
    );
    try {
      return CryptoNativeVaultV1OpenResult(
        session: session,
        viewIndex: bytes[8],
        keyProtection: CryptoNativeMemoryProtection.fromCode(bytes[9]),
        workspaceProtection: CryptoNativeMemoryProtection.fromCode(bytes[10]),
      );
    } catch (_) {
      session.dispose();
      rethrow;
    }
  }

  static Future<CryptoNativeVaultV1OpenResult> openJob({
    required CryptoNativeCredentialHandle primary,
    CryptoNativeCredentialHandle? decoy,
    required int kind,
    required Uint8List input,
    int memory = 0,
    int iterations = 0,
    int parallelism = 0,
  }) async => adopt(
    await CryptoNativeVaultJobs.run(
      kind: kind,
      first: primary.handleForNativePlatformUse,
      second: decoy?.handleForNativePlatformUse ?? 0,
      input: input,
      memory: memory,
      iterations: iterations,
      parallelism: parallelism,
    ),
  );

  static CryptoNativeVaultV1ImportPlan createImportPlan({
    required String path,
  }) {
    if (path.isEmpty) {
      throw ArgumentError.value(path, 'path');
    }
    final outputHandle = calloc<Uint64>();
    try {
      _withVaultV1TransientUtf8(path, (buffer, length) {
        _checkVaultV1NativeResult(
          cvtVault1ImportPlanCreate(buffer.pointer, length, outputHandle),
          'vault1_import_plan_create',
        );
      });
      return _FfiCryptoNativeVaultV1ImportPlan(outputHandle.value);
    } finally {
      calloc.free(outputHandle);
    }
  }

  static CryptoNativeVaultV1ImportPlan adoptImportPlan(int handle) =>
      _FfiCryptoNativeVaultV1ImportPlan(handle);

  static CryptoNativePasswordVaultV1Session adoptSession(int handle) =>
      _FfiCryptoNativePasswordVaultV1Session(handle);
}

const int _vaultV1BufferTooSmallCode = 8;

final class _FfiCryptoNativeVaultV1ImportPlan
    implements CryptoNativeVaultV1ImportPlan, CryptoNativeVaultAsyncImportPlan {
  _FfiCryptoNativeVaultV1ImportPlan(this._handle) {
    if (_handle <= 0) {
      throw const CryptoNativeException(
        operation: 'vault1_import_plan_handle',
        code: 9,
      );
    }
    _finalizer.attach(this, _handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtVault1ImportPlanDestroy(handle);
  });

  int _handle;
  bool _disposed = false;

  @override
  Future<Uint8List> previewAsync(CryptoNativeVaultV1ImportMapping mapping) {
    _requireActive();
    return CryptoNativeVaultJobs.run(
      kind: 6,
      first: _handle,
      input: encodeVaultImportMapping(mapping),
    );
  }

  @override
  Uint8List previewBytes(CryptoNativeVaultV1ImportMapping mapping) {
    _requireActive();
    final outputLength = calloc<IntPtr>();
    try {
      final query = _preview(
        mapping,
        Pointer<Uint8>.fromAddress(0),
        0,
        outputLength,
      );
      if (query != _vaultV1BufferTooSmallCode) {
        _checkVaultV1NativeResult(query, 'vault1_import_plan_preview_length');
      }
      final length = outputLength.value;
      if (length <= 0 || length > 1024 * 1024) {
        throw const CryptoNativeException(
          operation: 'vault1_import_plan_preview_length',
          code: 2,
        );
      }
      final output = _VaultV1AllocatedBuffer(length);
      try {
        _checkVaultV1NativeResult(
          _preview(mapping, output.pointer, output.length, outputLength),
          'vault1_import_plan_preview',
        );
        if (outputLength.value != length) {
          throw const CryptoNativeException(
            operation: 'vault1_import_plan_preview_length',
            code: 5,
          );
        }
        return Uint8List.fromList(output.bytes);
      } finally {
        output.dispose();
      }
    } finally {
      calloc.free(outputLength);
    }
  }

  int _preview(
    CryptoNativeVaultV1ImportMapping mapping,
    Pointer<Uint8> output,
    int capacity,
    Pointer<IntPtr> outputLength,
  ) => cvtVault1ImportPlanPreview(
    _handle,
    mapping.titleColumn,
    mapping.usernameColumn,
    mapping.urlColumn,
    mapping.hintColumn,
    mapping.notesColumn,
    mapping.passwordColumn,
    output,
    capacity,
    outputLength,
  );

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    _checkVaultV1NativeResult(
      cvtVault1ImportPlanDestroy(handle),
      'vault1_import_plan_destroy',
    );
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Native Password Vault v1 import plan is disposed.');
    }
  }

  int get handleForNativeUse {
    _requireActive();
    return _handle;
  }
}

final class _FfiCryptoNativePasswordVaultV1Session
    implements
        CryptoNativePasswordVaultV1Session,
        CryptoNativeVaultAsyncSession {
  _FfiCryptoNativePasswordVaultV1Session(this._handle) {
    if (_handle <= 0) {
      throw CryptoNativeException(operation: 'vault1_session_handle', code: 9);
    }
    _finalizer.attach(this, _handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>((handle) {
    cvtVault1SessionDestroy(handle);
  });

  int _handle;
  bool _disposed = false;

  @override
  Future<Uint8List> serializeAsync() {
    _requireActive();
    return CryptoNativeVaultJobs.run(kind: 3, first: _handle);
  }

  @override
  Future<CryptoNativeMemoryProtection> rewrapAsync(
    CryptoNativeCredentialHandle credential,
  ) async {
    _requireActive();
    final lease = credential.duplicate();
    try {
      final bytes = await CryptoNativeVaultJobs.run(
        kind: 4,
        first: _handle,
        second: lease.handleForNativePlatformUse,
      );
      return CryptoNativeMemoryProtection.fromCode(bytes.single);
    } finally {
      lease.dispose();
    }
  }

  @override
  Uint8List indexBytes() => _readBytes(
    cvtVault1SessionIndex,
    maximumLength: 8 * 1024 * 1024,
    operation: 'vault1_session_index',
  );

  @override
  Uint8List authenticatorIndexBytes() => _readBytes(
    cvtVault1AuthenticatorIndex,
    maximumLength: 512 * 1024,
    operation: 'vault1_authenticator_index',
  );

  @override
  Uint8List authenticatorExtendedV1IndexBytes() => _readBytes(
    cvtVault1AuthenticatorExtendedV1Index,
    maximumLength: 1024 * 1024,
    operation: 'vault1_authenticator_extended_v1_index',
  );

  @override
  Uint8List authenticatorExtendedV1CodeBytes({
    required Uint8List recordId,
    required int counter,
  }) {
    if (counter < 0 || counter > 0x7fffffffffffffff) {
      throw ArgumentError.value(counter, 'counter');
    }
    return _withRecordId(recordId, (buffer) {
      final outputLength = calloc<IntPtr>();
      try {
        final query = cvtVault1AuthenticatorExtendedV1Code(
          _handle,
          buffer.pointer,
          counter,
          Pointer<Uint8>.fromAddress(0),
          0,
          outputLength,
        );
        if (query != _vaultV1BufferTooSmallCode) {
          _checkVaultV1NativeResult(
            query,
            'vault1_authenticator_extended_v1_code_length',
          );
        }
        final length = outputLength.value;
        if (length < 6 || length > 8) {
          throw const CryptoNativeException(
            operation: 'vault1_authenticator_extended_v1_code_length',
            code: 2,
          );
        }
        final output = _VaultV1AllocatedBuffer(length);
        try {
          _checkVaultV1NativeResult(
            cvtVault1AuthenticatorExtendedV1Code(
              _handle,
              buffer.pointer,
              counter,
              output.pointer,
              output.length,
              outputLength,
            ),
            'vault1_authenticator_extended_v1_code',
          );
          if (outputLength.value != length) {
            throw const CryptoNativeException(
              operation: 'vault1_authenticator_extended_v1_code',
              code: 5,
            );
          }
          return Uint8List.fromList(output.bytes);
        } finally {
          output.dispose();
        }
      } finally {
        calloc.free(outputLength);
      }
    });
  }

  @override
  Uint8List serialize() => _readBytes(
    cvtVault1SessionSerialize,
    maximumLength: 16 * 1024 * 1024,
    operation: 'vault1_session_serialize',
  );

  @override
  Uint8List lineageBytes() => _readBytes(
    cvtVault1SessionLineage,
    maximumLength: 160,
    operation: 'vault1_session_lineage',
  );

  @override
  Uint8List upsertRecord({
    Uint8List? recordId,
    CryptoNativeCredentialHandle? title,
    CryptoNativeCredentialHandle? username,
    CryptoNativeCredentialHandle? url,
    CryptoNativeCredentialHandle? hint,
    CryptoNativeCredentialHandle? notes,
    required CryptoNativeCredentialHandle secret,
  }) {
    _requireActive();
    if (recordId != null && recordId.length != 16) {
      throw ArgumentError.value(recordId.length, 'recordId');
    }
    final detailHandles = <int>[
      _optionalHandle(title, 'title'),
      _optionalHandle(username, 'username'),
      _optionalHandle(url, 'url'),
      _optionalHandle(hint, 'hint'),
      _optionalHandle(notes, 'notes'),
    ];
    final nativeSecret = _requireVaultV1Credential(secret, 'secret');
    final recordIdBuffer = recordId == null
        ? null
        : _VaultV1AllocatedBuffer.fromBytes(recordId);
    final outputId = _VaultV1AllocatedBuffer(16);
    try {
      _checkVaultV1NativeResult(
        cvtVault1SessionUpsert(
          _handle,
          recordIdBuffer?.pointer ?? Pointer<Uint8>.fromAddress(0),
          detailHandles[0],
          detailHandles[1],
          detailHandles[2],
          detailHandles[3],
          detailHandles[4],
          nativeSecret.handleForNativePlatformUse,
          outputId.pointer,
        ),
        'vault1_session_upsert',
      );
      return Uint8List.fromList(outputId.bytes);
    } finally {
      recordIdBuffer?.dispose();
      outputId.dispose();
    }
  }

  @override
  Uint8List upsertAuthenticatorRecord({
    Uint8List? recordId,
    required CryptoNativeAuthenticatorV1RecordInput input,
  }) {
    _requireActive();
    if (recordId != null && recordId.length != 16) {
      throw ArgumentError.value(recordId.length, 'recordId');
    }
    final issuerHandle = _optionalHandle(input.issuer, 'input.issuer');
    final accountName = _requireVaultV1Credential(
      input.accountName,
      'input.accountName',
    );
    final secret = _requireVaultV1Credential(input.secret, 'input.secret');
    final recordIdBuffer = recordId == null
        ? null
        : _VaultV1AllocatedBuffer.fromBytes(recordId);
    final outputId = _VaultV1AllocatedBuffer(16);
    try {
      _checkVaultV1NativeResult(
        cvtVault1AuthenticatorUpsert(
          _handle,
          recordIdBuffer?.pointer ?? Pointer<Uint8>.fromAddress(0),
          issuerHandle,
          accountName.handleForNativePlatformUse,
          input.accountType,
          input.algorithmId,
          input.digits,
          input.movingFactor,
          input.createdAtUnixMicros,
          input.updatedAtUnixMicros,
          secret.handleForNativePlatformUse,
          outputId.pointer,
        ),
        'vault1_authenticator_upsert',
      );
      return Uint8List.fromList(outputId.bytes);
    } finally {
      recordIdBuffer?.dispose();
      outputId.dispose();
    }
  }

  @override
  Uint8List upsertAuthenticatorExtendedV1Record({
    Uint8List? recordId,
    required CryptoNativeAuthenticatorExtendedV1RecordInput input,
  }) {
    _requireActive();
    if (recordId != null && recordId.length != 16) {
      throw ArgumentError.value(recordId.length, 'recordId');
    }
    final issuerHandle = _optionalHandle(input.issuer, 'input.issuer');
    final accountName = _requireVaultV1Credential(
      input.accountName,
      'input.accountName',
    );
    final groupHandle = _optionalHandle(input.group, 'input.group');
    final iconKeyHandle = _optionalHandle(input.iconKey, 'input.iconKey');
    final secret = _requireVaultV1Credential(input.secret, 'input.secret');
    final recordIdBuffer = recordId == null
        ? null
        : _VaultV1AllocatedBuffer.fromBytes(recordId);
    final outputId = _VaultV1AllocatedBuffer(16);
    try {
      _checkVaultV1NativeResult(
        cvtVault1AuthenticatorExtendedV1Upsert(
          _handle,
          recordIdBuffer?.pointer ?? Pointer<Uint8>.fromAddress(0),
          issuerHandle,
          accountName.handleForNativePlatformUse,
          input.accountType,
          input.algorithmId,
          input.digits,
          input.movingFactor,
          input.createdAtUnixMicros,
          input.updatedAtUnixMicros,
          groupHandle,
          iconKeyHandle,
          input.favorite ? 1 : 0,
          secret.handleForNativePlatformUse,
          outputId.pointer,
        ),
        'vault1_authenticator_extended_v1_upsert',
      );
      return Uint8List.fromList(outputId.bytes);
    } finally {
      recordIdBuffer?.dispose();
      outputId.dispose();
    }
  }

  int _optionalHandle(
    CryptoNativeCredentialHandle? credential,
    String argumentName,
  ) => credential == null
      ? 0
      : _requireVaultV1Credential(
          credential,
          argumentName,
        ).handleForNativePlatformUse;

  @override
  void removeRecord(Uint8List recordId) {
    _withRecordId(recordId, (buffer) {
      _checkVaultV1NativeResult(
        cvtVault1SessionRemove(_handle, buffer.pointer),
        'vault1_session_remove',
      );
    });
  }

  @override
  CryptoNativeCredentialHandle revealField(
    Uint8List recordId,
    CryptoNativeVaultV1RecordField field,
  ) => _withRecordId(recordId, (buffer) {
    final outputHandle = calloc<Uint64>();
    final outputProtection = calloc<Uint8>();
    try {
      _checkVaultV1NativeResult(
        cvtVault1SessionRevealField(
          _handle,
          buffer.pointer,
          field.id,
          outputHandle,
          outputProtection,
        ),
        'vault1_session_reveal_field',
      );
      final credential = CryptoNativeCredentialHandleFfi.adopt(
        outputHandle.value,
      );
      final reported = CryptoNativeMemoryProtection.fromCode(
        outputProtection.value,
      );
      if (credential.protection != reported) {
        credential.dispose();
        throw const CryptoNativeException(
          operation: 'vault1_field_protection',
          code: 5,
        );
      }
      return credential;
    } finally {
      calloc.free(outputHandle);
      calloc.free(outputProtection);
    }
  });

  @override
  CryptoNativeMemoryProtection rewrapCredential(
    CryptoNativeCredentialHandle credential,
  ) {
    _requireActive();
    final nativeCredential = _requireVaultV1Credential(
      credential,
      'credential',
    );
    final workspaceProtection = calloc<Uint8>();
    try {
      _checkVaultV1NativeResult(
        cvtVault1SessionRewrap(
          _handle,
          nativeCredential.handleForNativePlatformUse,
          workspaceProtection,
        ),
        'vault1_session_rewrap',
      );
      return CryptoNativeMemoryProtection.fromCode(workspaceProtection.value);
    } finally {
      calloc.free(workspaceProtection);
    }
  }

  @override
  Future<CryptoNativeVaultV1ImportResult> applyImportAsync(
    CryptoNativeVaultV1ImportPlan plan,
    CryptoNativeVaultV1ImportMapping mapping,
  ) async {
    _requireActive();
    if (plan is! _FfiCryptoNativeVaultV1ImportPlan) {
      throw ArgumentError.value(plan, 'plan');
    }
    final bytes = await CryptoNativeVaultJobs.run(
      kind: 7,
      first: _handle,
      second: plan.handleForNativeUse,
      input: encodeVaultImportMapping(mapping),
    );
    return _decodeImportResult(bytes);
  }

  @override
  CryptoNativeVaultV1ImportResult applyImportPlan(
    CryptoNativeVaultV1ImportPlan plan,
    CryptoNativeVaultV1ImportMapping mapping,
  ) {
    _requireActive();
    if (plan is! _FfiCryptoNativeVaultV1ImportPlan) {
      throw ArgumentError.value(plan, 'plan');
    }
    final imported = calloc<Uint32>();
    final duplicates = calloc<Uint32>();
    final invalid = calloc<Uint32>();
    try {
      _checkVaultV1NativeResult(
        cvtVault1ImportPlanApply(
          _handle,
          plan.handleForNativeUse,
          mapping.titleColumn,
          mapping.usernameColumn,
          mapping.urlColumn,
          mapping.hintColumn,
          mapping.notesColumn,
          mapping.passwordColumn,
          imported,
          duplicates,
          invalid,
        ),
        'vault1_import_plan_apply',
      );
      return CryptoNativeVaultV1ImportResult(
        imported: imported.value,
        duplicates: duplicates.value,
        invalid: invalid.value,
      );
    } finally {
      calloc.free(imported);
      calloc.free(duplicates);
      calloc.free(invalid);
    }
  }

  T _withRecordId<T>(
    Uint8List recordId,
    T Function(_VaultV1AllocatedBuffer buffer) operation,
  ) {
    _requireActive();
    if (recordId.length != 16) {
      throw ArgumentError.value(recordId.length, 'recordId');
    }
    final buffer = _VaultV1AllocatedBuffer.fromBytes(recordId);
    try {
      return operation(buffer);
    } finally {
      buffer.dispose();
    }
  }

  Uint8List _readBytes(
    int Function(int, Pointer<Uint8>, int, Pointer<IntPtr>) reader, {
    required int maximumLength,
    required String operation,
  }) {
    _requireActive();
    final outputLength = calloc<IntPtr>();
    try {
      final queryStatus = reader(
        _handle,
        Pointer<Uint8>.fromAddress(0),
        0,
        outputLength,
      );
      if (queryStatus != _vaultV1BufferTooSmallCode) {
        _checkVaultV1NativeResult(queryStatus, '${operation}_length');
      }
      final length = outputLength.value;
      if (length <= 0 || length > maximumLength) {
        throw CryptoNativeException(operation: operation, code: 2);
      }
      final output = _VaultV1AllocatedBuffer(length);
      try {
        _checkVaultV1NativeResult(
          reader(_handle, output.pointer, output.length, outputLength),
          operation,
        );
        if (outputLength.value != length) {
          throw CryptoNativeException(operation: operation, code: 5);
        }
        return Uint8List.fromList(output.bytes);
      } finally {
        output.dispose();
      }
    } finally {
      calloc.free(outputLength);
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
    _checkVaultV1NativeResult(
      cvtVault1SessionDestroy(handle),
      'vault1_session_destroy',
    );
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Native Password Vault v1 session is disposed.');
    }
  }
}

T _withVaultV1TransientUtf8<T>(
  String value,
  T Function(_VaultV1AllocatedBuffer buffer, int length) operation,
) {
  StrictUtf8Validation.encodedLength(value);
  final encoded = Uint8List.fromList(utf8.encode(value));
  final buffer = _VaultV1AllocatedBuffer.fromBytes(encoded);
  try {
    return operation(buffer, encoded.length);
  } finally {
    wipeSensitiveListBestEffort(encoded);
    buffer.dispose();
  }
}

CryptoNativeCredentialHandleFfi _requireVaultV1Credential(
  CryptoNativeCredentialHandle credential,
  String argumentName,
) {
  if (credential is! CryptoNativeCredentialHandleFfi) {
    throw ArgumentError.value(credential, argumentName);
  }
  credential.requireActiveForFfi();
  return credential;
}

void _checkVaultV1NativeResult(int code, String operation) {
  if (code != 0) {
    throw CryptoNativeException(operation: operation, code: code);
  }
}

final class _VaultV1AllocatedBuffer {
  _VaultV1AllocatedBuffer(this.length)
    : pointer = calloc<Uint8>(math.max(1, length)) {
    if (length < 0) {
      calloc.free(pointer);
      throw ArgumentError.value(length, 'length');
    }
  }

  factory _VaultV1AllocatedBuffer.fromBytes(Uint8List source) {
    final buffer = _VaultV1AllocatedBuffer(source.length);
    buffer.bytes.setAll(0, source);
    return buffer;
  }

  final int length;
  final Pointer<Uint8> pointer;
  bool _disposed = false;

  Uint8List get bytes {
    if (_disposed) {
      throw StateError('Native Password Vault v1 buffer is disposed.');
    }
    return pointer.asTypedList(length);
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    try {
      _checkVaultV1NativeResult(
        cvtCryptoSecureZero(pointer, length),
        'secure_zero',
      );
    } finally {
      calloc.free(pointer);
    }
  }
}

CryptoNativeVaultV1ImportResult _decodeImportResult(Uint8List bytes) {
  final data = ByteData.sublistView(bytes);
  return CryptoNativeVaultV1ImportResult(
    imported: data.getUint32(0, Endian.little),
    duplicates: data.getUint32(4, Endian.little),
    invalid: data.getUint32(8, Endian.little),
  );
}
