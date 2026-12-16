import 'dart:typed_data';

import '../crypto_native/crypto_native.dart';
import 'password_vault_v1_models.dart';
import 'password_vault_v1_import.dart';

abstract interface class PasswordVaultV1AsyncSession {
  Future<Uint8List> serializeAsync();
  Future<PasswordVaultV1ImportResult> applyImportAsync(
    PasswordVaultV1ImportPlan plan,
    PasswordVaultV1ImportMapping mapping,
  );
  Future<CryptoNativeMemoryProtection> rewrapAsync(
    CryptoNativeCredentialHandle credential,
  );
}

extension PasswordVaultV1SessionJobs on PasswordVaultV1Session {
  Future<PasswordVaultV1ImportResult> applyImportPlanAsync(
    PasswordVaultV1ImportPlan plan,
    PasswordVaultV1ImportMapping mapping,
  ) async {
    final session = this;
    return session is PasswordVaultV1AsyncSession
        ? (session as PasswordVaultV1AsyncSession).applyImportAsync(
            plan,
            mapping,
          )
        : applyImportPlan(plan, mapping);
  }

  Future<Uint8List> serializeEncryptedContainerAsync() async {
    final session = this;
    return session is PasswordVaultV1AsyncSession
        ? (session as PasswordVaultV1AsyncSession).serializeAsync()
        : serializeEncryptedContainer();
  }

  Future<CryptoNativeMemoryProtection> rewrapCredentialAsync(
    CryptoNativeCredentialHandle credential,
  ) async {
    final session = this;
    return session is PasswordVaultV1AsyncSession
        ? (session as PasswordVaultV1AsyncSession).rewrapAsync(credential)
        : rewrapCredential(credential);
  }
}
