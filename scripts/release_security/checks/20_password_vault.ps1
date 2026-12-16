# Password Vault format, lifecycle, persistence, and hostile-runtime checks.

$passwordVaultV1RustSessionPath = 'rust/src/vault_v1/session.rs'
if (Test-Path -LiteralPath $passwordVaultV1RustSessionPath) {
  $passwordVaultV1NativePath = 'lib/src/services/password_vault_v1/password_vault_v1_native.dart'
  $passwordVaultV1ModelsPath = 'lib/src/services/password_vault_v1/password_vault_v1_models.dart'
  $passwordVaultV1AdapterPath = 'lib/src/services/password_vault_v1/password_vault_v1_open_result_adapter.dart'
  $passwordVaultV1PagePath = 'lib/src/ui/features/password_vault_v1/password_vault_v1_page.dart'
  $passwordVaultV1RecordsPath = 'lib/src/ui/features/password_vault_v1/password_vault_v1_page_records.dart'
  $passwordVaultV1DetailPath = 'lib/src/ui/features/password_vault_v1/password_vault_v1_record_detail_page.dart'
  $passwordVaultV1StorePath = 'lib/src/features/password_vault/infrastructure/password_vault_v1_store_base.dart'
  $passwordVaultV1RollbackPath = 'lib/src/ui/features/password_vault_v1/password_vault_v1_rollback_coordinator.dart'
  $passwordVaultV1Checks = @(
    @{ Path = $passwordVaultV1RustSessionPath; Text = 'use crate::secure_memory::{MemoryProtection, SecureRegion};' },
    @{ Path = $passwordVaultV1RustSessionPath; Text = 'pub(crate) fn reveal_field(' },
    @{ Path = $passwordVaultV1RustSessionPath; Text = 'RecordField::Secret' },
    @{ Path = $passwordVaultV1RustSessionPath; Text = 'snapshot.zeroize();' },
    @{ Path = $passwordVaultV1RustSessionPath; Text = 'mod tests;' },
    @{ Path = 'rust/src/vault_v1/session/tests.rs'; Text = 'fn create_mutate_serialize_and_unlock_never_exposes_password_bytes()' },
    @{ Path = $passwordVaultV1NativePath; Text = 'required CryptoNativeCredentialHandle credential,' },
    @{ Path = $passwordVaultV1ModelsPath; Text = 'required CryptoNativeCredentialHandle secret,' },
    @{ Path = $passwordVaultV1ModelsPath; Text = 'CryptoNativeCredentialHandle revealField(' },
    @{ Path = $passwordVaultV1AdapterPath; Text = 'secret: secret,' },
    @{ Path = $passwordVaultV1AdapterPath; Text = '_native.revealField(' },
    @{ Path = $passwordVaultV1RecordsPath; Text = 'onReveal: () => passwordVaultV1RevealRecord(record),' },
    @{ Path = $passwordVaultV1RecordsPath; Text = 'onCopy: () => passwordVaultV1CopyRecord(record),' },
    @{ Path = $passwordVaultV1RecordsPath; Text = 'passwordVaultV1SecureSecret.revealCredential(' },
    @{ Path = $passwordVaultV1RecordsPath; Text = '.copyCredentialToClipboardWithExitAuthorization(' },
    @{ Path = $passwordVaultV1RecordsPath; Text = 'secret?.dispose();' },
    @{ Path = $passwordVaultV1DetailPath; Text = 'PasswordVaultV1RecordDetailPage' },
    @{ Path = $passwordVaultV1DetailPath; Text = 'final Future<void> Function() onReveal;' },
    @{ Path = $passwordVaultV1DetailPath; Text = 'final Future<void> Function() onCopy;' },
    @{ Path = $passwordVaultV1StorePath; Text = 'final before = await _fileStore.vaultInspectVersionUnlocked(managed.file);' },
    @{ Path = $passwordVaultV1StorePath; Text = 'final result = await _writeAtomically(' },
    @{ Path = $passwordVaultV1StorePath; Text = 'return _fileStore.writeAtomically(' },
    @{ Path = $passwordVaultV1RollbackPath; Text = 'final lineage = session.lineage();' },
    @{ Path = 'test/password_vault_v1_record_detail_page_test.dart'; Text = 'record details expose metadata and native actions without a password editor' },
    @{ Path = 'test/password_vault_v1_record_detail_page_test.dart'; Text = 'record details close as soon as the vault session locks' },
    @{ Path = 'test/password_vault_v1_production_entry_test.dart'; Text = 'production entry uses v1 and fails closed without native input' },
    @{ Path = 'README.md'; Text = 'Password Vault v1' }
  )
  foreach ($passwordVaultV1Check in $passwordVaultV1Checks) {
    Require-Text `
      -Path $passwordVaultV1Check.Path `
      -Text $passwordVaultV1Check.Text `
      -Message "Password Vault v1 security invariant is missing: $($passwordVaultV1Check.Text)"
  }
  foreach ($passwordVaultV1DartRoot in @(
      'lib/src/services/password_vault_v1',
      'lib/src/ui/features/password_vault_v1'
    )) {
    Forbid-RegexUnderPath `
      -Path $passwordVaultV1DartRoot `
      -Filter '*.dart' `
      -Pattern '\bString\??\s+(?:password|passphrase)\b' `
      -Message 'Password Vault v1 must not reintroduce Dart String password or passphrase values.'
  }
  Forbid-RegexUnderPath `
    -Path 'lib/src/services/password_vault_v1' `
    -Filter '*.dart' `
    -Pattern '\bjson(?:Encode|Decode)\s*\(' `
    -Message 'Password Vault v1 secret/index codecs must not reintroduce Dart JSON plaintext copies.'
  Forbid-RegexUnderPath `
    -Path (Split-Path $passwordVaultV1DetailPath -Parent) `
    -Filter (Split-Path $passwordVaultV1DetailPath -Leaf) `
    -Pattern '\bText(?:Form)?Field\s*\(' `
    -Message 'Password Vault v1 details must not embed a Flutter password editor.'
  if (Get-ChildItem `
      -LiteralPath 'lib/src/services/password_vault_v3_crypto' `
      -Filter '*.dart' `
      -File `
      -ErrorAction SilentlyContinue) {
    throw 'Retired Password Vault v3 crypto sources must not coexist with the v1 production format.'
  }
} else {
  throw 'Missing Password Vault v1 native session.'
}
