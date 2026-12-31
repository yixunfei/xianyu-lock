import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';
import 'password_vault_v1_async_session.dart';
import '../crypto_native/crypto_native_vault_jobs.dart';

import 'package:meta/meta.dart';

import '../crypto_native/crypto_native.dart';
import 'password_vault_v1_index_codec.dart';
import 'password_vault_v1_import.dart';
import 'password_vault_v1_lineage_codec.dart';
import 'password_vault_v1_models.dart';

/// Adopts native open results into the domain-facing session contract.
@internal
final class PasswordVaultV1OpenResultAdapter {
  const PasswordVaultV1OpenResultAdapter._();

  static PasswordVaultV1OpenResult adopt(
    CryptoNativeVaultV1OpenResult result,
    PasswordVaultV1CryptoSuite cryptoSuite,
  ) {
    try {
      final view = switch (result.viewIndex) {
        0 => PasswordVaultV1View.primary,
        1 => PasswordVaultV1View.decoy,
        _ => throw CryptoNativeException(
          operation: 'vault1_view_index',
          code: result.viewIndex,
        ),
      };
      return PasswordVaultV1OpenResult(
        session: _NativePasswordVaultV1Session(result.session),
        view: view,
        keyProtection: result.keyProtection,
        workspaceProtection: result.workspaceProtection,
        cryptoSuite: cryptoSuite,
      );
    } catch (_) {
      result.session.dispose();
      rethrow;
    }
  }
}

final class _NativePasswordVaultV1Session
    implements PasswordVaultV1Session, PasswordVaultV1AsyncSession {
  _NativePasswordVaultV1Session(this._native);

  final CryptoNativePasswordVaultV1Session _native;

  @override
  Future<Uint8List> serializeAsync() =>
      (_native as CryptoNativeVaultAsyncSession).serializeAsync();

  @override
  Future<CryptoNativeMemoryProtection> rewrapAsync(
    CryptoNativeCredentialHandle credential,
  ) => (_native as CryptoNativeVaultAsyncSession).rewrapAsync(credential);

  @override
  List<PasswordVaultV1RecordMetadata> records() {
    final bytes = _native.indexBytes();
    try {
      return decodePasswordVaultV1Index(bytes);
    } finally {
      wipeSensitiveBytes(bytes);
    }
  }

  @override
  Uint8List authenticatorIndexBytes() => _native.authenticatorIndexBytes();

  @override
  Uint8List authenticatorExtendedV1IndexBytes() =>
      _native.authenticatorExtendedV1IndexBytes();

  @override
  Uint8List authenticatorExtendedV1CodeBytes({
    required Uint8List recordId,
    required int counter,
  }) => _native.authenticatorExtendedV1CodeBytes(
    recordId: recordId,
    counter: counter,
  );

  @override
  Uint8List serializeEncryptedContainer() => _native.serialize();

  @override
  PasswordVaultV1Lineage lineage() =>
      decodePasswordVaultV1Lineage(_native.lineageBytes());

  @override
  Uint8List upsertRecord({
    Uint8List? recordId,
    CryptoNativeCredentialHandle? title,
    CryptoNativeCredentialHandle? username,
    CryptoNativeCredentialHandle? url,
    CryptoNativeCredentialHandle? hint,
    CryptoNativeCredentialHandle? notes,
    required CryptoNativeCredentialHandle secret,
  }) => _native.upsertRecord(
    recordId: recordId,
    title: title,
    username: username,
    url: url,
    hint: hint,
    notes: notes,
    secret: secret,
  );

  @override
  Uint8List upsertAuthenticatorRecord({
    Uint8List? recordId,
    required PasswordVaultV1AuthenticatorRecordInput input,
  }) => _native.upsertAuthenticatorRecord(
    recordId: recordId,
    input: CryptoNativeAuthenticatorV1RecordInput(
      issuer: input.issuer,
      accountName: input.accountName,
      accountType: input.accountType,
      algorithmId: input.algorithmId,
      digits: input.digits,
      movingFactor: input.movingFactor,
      createdAtUnixMicros: input.createdAtUnixMicros,
      updatedAtUnixMicros: input.updatedAtUnixMicros,
      secret: input.secret,
    ),
  );

  @override
  Uint8List upsertAuthenticatorExtendedV1Record({
    Uint8List? recordId,
    required PasswordVaultV1AuthenticatorExtendedV1RecordInput input,
  }) => _native.upsertAuthenticatorExtendedV1Record(
    recordId: recordId,
    input: CryptoNativeAuthenticatorExtendedV1RecordInput(
      issuer: input.issuer,
      accountName: input.accountName,
      accountType: input.accountType,
      algorithmId: input.algorithmId,
      digits: input.digits,
      movingFactor: input.movingFactor,
      createdAtUnixMicros: input.createdAtUnixMicros,
      updatedAtUnixMicros: input.updatedAtUnixMicros,
      group: input.group,
      iconKey: input.iconKey,
      favorite: input.favorite,
      secret: input.secret,
    ),
  );

  @override
  void removeRecord(Uint8List recordId) => _native.removeRecord(recordId);

  @override
  CryptoNativeCredentialHandle revealField(
    Uint8List recordId,
    PasswordVaultV1RecordField field,
  ) => _native.revealField(
    recordId,
    CryptoNativeVaultV1RecordField.values[field.index],
  );

  @override
  CryptoNativeMemoryProtection rewrapCredential(
    CryptoNativeCredentialHandle credential,
  ) => _native.rewrapCredential(credential);

  @override
  Future<PasswordVaultV1ImportResult> applyImportAsync(
    PasswordVaultV1ImportPlan plan,
    PasswordVaultV1ImportMapping mapping,
  ) async {
    final result = await (_native as CryptoNativeVaultAsyncSession)
        .applyImportAsync(plan.nativePlan, mapping.toNative());
    return PasswordVaultV1ImportResult(
      imported: result.imported,
      duplicates: result.duplicates,
      invalid: result.invalid,
    );
  }

  @override
  PasswordVaultV1ImportResult applyImportPlan(
    PasswordVaultV1ImportPlan plan,
    PasswordVaultV1ImportMapping mapping,
  ) {
    final result = _native.applyImportPlan(plan.nativePlan, mapping.toNative());
    return PasswordVaultV1ImportResult(
      imported: result.imported,
      duplicates: result.duplicates,
      invalid: result.invalid,
    );
  }

  @override
  void dispose() => _native.dispose();
}
