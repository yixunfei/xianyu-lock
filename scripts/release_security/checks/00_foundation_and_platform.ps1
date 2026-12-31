# Foundational workflow, platform storage, and shared crypto checks.

  Assert-TestAllWorkflow -Path 'scripts/test_all.ps1'
  Assert-ReleaseValidationBranches `
    -BuildPath 'scripts/build_release.ps1' `
    -PackagePath 'scripts/package_release.ps1'
  Forbid-TextUnderPath `
    -Path 'lib' `
    -Filter '*.dart' `
    -Text 'FileMode.writeOnly' `
    -Message 'Production Dart must never reopen a filesystem path in truncating FileMode.writeOnly.'
  Assert-TransactionalWriterTargetValidation `
    -WriteNewPath 'lib/src/features/file_crypto/infrastructure/file_store/crypto_transactional_writer_write_new.dart' `
    -ValidationPath 'lib/src/features/file_crypto/infrastructure/file_store/crypto_transactional_writer_validation.dart' `
    -TestPath 'test/toolbox_transactional_file_writer_test.dart'

  # Default KDF/strength preferences are not secret, but corruption or a
  # redirected truncating write could silently weaken the next operation. Keep
  # the unpublished app on the bounded two-slot store with last-good fallback.
  $settingsStorePath = 'lib/src/services/cipher_vault_settings_store.dart'
  $settingsControllerPath = 'lib/src/app/cipher_vault_settings_controller.dart'
  $settingsStoreTestPath = 'test/cipher_vault_settings_store_test.dart'
  foreach ($settingsStoreToken in @(
      'cipher_vault_settings.a.cvs',
      'cipher_vault_settings.b.cvs',
      'maximumPayloadBytes = 32 * 1024',
      'maximumGeneration = 0x1fffffffffffff',
      'Future<void> _writeTail = Future<void>.value()',
      'target.create(exclusive: true)',
      'target.open(mode: FileMode.append)',
      'followLinks: false',
      'crypto.sha256',
      '_selectNewest(',
      'initialLength > maximumFileBytes'
    )) {
    Require-Text `
      -Path $settingsStorePath `
      -Text $settingsStoreToken `
      -Message "Settings store lost bounded two-slot safety token: $settingsStoreToken"
  }
  foreach ($legacySettingsToken in @(
      'cipher_vault_settings.json',
      'readAsString(',
      'writeAsString('
    )) {
    Forbid-Text `
      -Path $settingsControllerPath `
      -Text $legacySettingsToken `
      -Message "Settings controller must not restore legacy direct file I/O: $legacySettingsToken"
  }
  foreach ($settingsControllerToken in @(
      'CipherVaultSettingsStore',
      'await _settingsStore.read()',
      'await _settingsStore.write(data)'
    )) {
    Require-Text `
      -Path $settingsControllerPath `
      -Text $settingsControllerToken `
      -Message "Settings controller lost two-slot integration: $settingsControllerToken"
  }
  foreach ($settingsTestName in @(
      'two-slot generations round-trip and retain the previous commit',
      'a corrupt newest slot falls back to the last complete generation',
      'concurrent saves are serialized in invocation order',
      'oversized payload is rejected before any slot is created',
      'inactive symlink is replaced without modifying its victim',
      'settings controller persists security defaults through the store'
    )) {
    Require-Text `
      -Path $settingsStoreTestPath `
      -Text $settingsTestName `
      -Message "Settings store regression coverage is missing: $settingsTestName"
  }

  & node 'scripts/audit_ios_protected_storage.js'
  if ($LASTEXITCODE -ne 0) {
    throw 'iOS protected-storage security audit failed.'
  }

  & node 'scripts/audit_ios_privacy_cover.js'
  if ($LASTEXITCODE -ne 0) {
    throw 'iOS privacy-cover security audit failed.'
  }

  & node 'scripts/audit_android_obscured_touches.js'
  if ($LASTEXITCODE -ne 0) {
    throw 'Android obscured-touch security audit failed.'
  }

  & node 'scripts/audit_secure_session_boundary.js'
  if ($LASTEXITCODE -ne 0) {
    throw 'Secure session-boundary audit failed.'
  }

  & node 'scripts/audit_secure_clipboard.js'
  if ($LASTEXITCODE -ne 0) {
    throw 'Native secure-clipboard security audit failed.'
  }

  Require-Text `
    -Path 'pubspec.yaml' `
    -Text '- lib/l10n/catalog/app_texts.csv' `
    -Message 'Runtime assets must include the localization CSV explicitly.'
  $pubspecContent = Read-TextFile -Path 'pubspec.yaml'
  if ([regex]::IsMatch($pubspecContent, '(?m)^\s*-\s+lib/l10n/catalog/\s*$')) {
    throw 'Runtime assets must not package maintenance-only catalog registry and retirement metadata.'
  }
  Forbid-Text `
    -Path 'android/app/build.gradle.kts' `
    -Text 'signingConfigs.getByName("debug")' `
    -Message 'Android release build must not use debug signing.'
  Require-Text `
    -Path 'android/app/build.gradle.kts' `
    -Text 'CVT_ANDROID_KEYSTORE' `
    -Message 'Android release signing must support explicit keystore configuration.'
  Require-Text `
    -Path 'scripts/build_release.ps1' `
    -Text 'Assert-AndroidReleaseSigning' `
    -Message 'Android release script must fail closed when signing is not configured.'
  Require-Text `
    -Path 'scripts/build_release.ps1' `
    -Text 'Invoke-FlutterChecked' `
    -Message 'Release build script must propagate native flutter command failures.'
  Require-Text `
    -Path 'scripts/build_release.ps1' `
    -Text 'Initialize-CvtAndroidBuild' `
    -Message 'Android release builds must run the shared deterministic build preparation.'
  Require-Text `
    -Path 'scripts/android_apk_common.ps1' `
    -Text 'Clear-CvtAndroidKotlinBuildCaches' `
    -Message 'Android release builds must clear stale Kotlin incremental caches before packaging.'
  Require-Text `
    -Path 'android/gradle.properties' `
    -Text 'org.gradle.workers.max=4' `
    -Message 'Android builds must bound Gradle workers to avoid Windows NDK process-launch contention.'
  Require-Text `
    -Path 'android/gradle.properties' `
    -Text 'kotlin.incremental=false' `
    -Message 'Android release builds must disable Kotlin incremental caches for cross-drive Windows stability.'
  Require-Text `
    -Path 'scripts/cvt.ps1' `
    -Text '@releaseParams' `
    -Message 'Unified cvt release dispatcher must use hashtable splatting for named package_release.ps1 parameters.'
  Forbid-Text `
    -Path 'scripts/cvt.ps1' `
    -Text '@argsList' `
    -Message 'Unified cvt dispatcher must not pass script named parameters through array splatting.'
  Forbid-Text `
    -Path 'scripts/build_release.ps1' `
    -Text '--no-codesign' `
    -Message 'iOS release script must not force unsigned builds.'

  Require-Text `
    -Path 'android/app/src/main/AndroidManifest.xml' `
    -Text 'android:allowBackup="false"' `
    -Message 'Android backups must be disabled or explicitly excluded.'
  Require-Text `
    -Path 'android/app/src/main/AndroidManifest.xml' `
    -Text 'android:dataExtractionRules="@xml/data_extraction_rules"' `
    -Message 'Android data extraction rules must be configured.'
  Require-Text `
    -Path 'android/app/src/main/AndroidManifest.xml' `
    -Text 'android:fullBackupContent="@xml/backup_rules"' `
    -Message 'Android full backup rules must be configured.'
  Require-Text `
    -Path 'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/MainActivity.kt' `
    -Text 'FLAG_SECURE' `
    -Message 'Android sensitive UI must set FLAG_SECURE.'
  $androidSecureMaskPath = 'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/SecureMaskEditText.kt'
  Require-Text `
    -Path $androidSecureMaskPath `
    -Text 'handler(start, end, characters)' `
    -Message 'Android mask-only editor must forward scalar edits without adopting cleartext into Editable.'
  Require-Text `
    -Path 'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/SecureSecretNativeCredential.kt' `
    -Text 'SecureSecretNative.editCredentialScalarRange(' `
    -Message 'Android secure credential owner must forward mask-editor edits into Rust-owned protected storage.'
  Require-Text `
    -Path $androidSecureMaskPath `
    -Text 'MASK.toString().repeat(scalarLength)' `
    -Message 'Android secure input must keep only a non-secret scalar mask in Editable.'
  Forbid-Text `
    -Path 'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/SecureSecretDialog.kt' `
    -Text 'editor.text' `
    -Message 'Android secure prompt submission must never recover a credential from the UI text buffer.'

  $iosSecurePromptPath = 'ios/Runner/SecureSecretPromptSession.swift'
  Require-Text `
    -Path $iosSecurePromptPath `
    -Text 'credential.editScalarRange' `
    -Message 'iOS secure input must edit the Rust-owned credential by scalar range.'
  Require-Text `
    -Path $iosSecurePromptPath `
    -Text 'textField.text = mask' `
    -Message 'iOS secure input must replace UIKit text with a non-secret mask.'
  Forbid-Text `
    -Path $iosSecurePromptPath `
    -Text 'return true' `
    -Message 'iOS secure input must not allow UIKit to commit the real replacement string.'

  $windowsSecureSecretPath = 'windows/runner/secure_secret_channel.cpp'
  Require-Text `
    -Path $windowsSecureSecretPath `
    -Text 'edit_credential_scalar_range' `
    -Message 'Windows secure input must edit the Rust-owned credential by scalar range.'
  Forbid-Text `
    -Path $windowsSecureSecretPath `
    -Text 'GetWindowTextW(editor_' `
    -Message 'Windows secure prompt submission must never recover a credential from the EDIT control.'

  Require-Text `
    -Path 'macos/Runner/SecureSecretPromptSession.swift' `
    -Text 'credential.editScalarRange' `
    -Message 'macOS secure input must edit the Rust-owned credential by scalar range.'
  Require-Text `
    -Path 'linux/runner/secure_secret_channel.cc' `
    -Text 'edit_credential_scalar_range' `
    -Message 'Linux secure input must edit the Rust-owned credential by scalar range.'

  $vaultV1FormatPath = 'rust/src/vault_v1/format.rs'
  $vaultV1LineagePath = 'rust/src/vault_v1/lineage.rs'
  $vaultV1SessionPath = 'rust/src/vault_v1/session.rs'
  foreach ($vaultV1LineageToken in @(
      'CVT1SNP1',
      'CVT1LIN1',
      'pub(crate) struct Lineage',
      'encode_lineage_output('
    )) {
    Require-Text `
      -Path $vaultV1FormatPath `
      -Text $vaultV1LineageToken `
      -Message "Password Vault v1 authenticated lineage is missing: $vaultV1LineageToken"
  }
  foreach ($vaultV1LineageToken in @(
      'PARTITION_DOMAIN',
      'COMMIT_DOMAIN',
      'validate_authenticated(',
      'parent_commit_id'
    )) {
    Require-Text `
      -Path $vaultV1LineagePath `
      -Text $vaultV1LineageToken `
      -Message "Password Vault v1 lineage validation is missing: $vaultV1LineageToken"
  }
  foreach ($vaultV1SessionToken in @(
      'lineage::validate_authenticated(',
      'state.data_dirty',
      'state.credential_dirty',
      'format::encode_lineage_output('
    )) {
    Require-Text `
      -Path $vaultV1SessionPath `
      -Text $vaultV1SessionToken `
      -Message "Password Vault v1 session lineage integration is missing: $vaultV1SessionToken"
  }
  Require-Text `
    -Path 'rust/src/lib.rs' `
    -Text 'cvt_vault1_session_lineage' `
    -Message 'Password Vault v1 must export authenticated lineage through Rust FFI.'
  Require-Text `
    -Path 'lib/src/ui/features/password_vault_v1/password_vault_v1_page.dart' `
    -Text 'passwordVaultV1RollbackCoordinator.synchronizeCommitted(' `
    -Message 'Password Vault v1 creation commits must synchronize the device rollback anchor.'
  Require-Text `
    -Path 'lib/src/ui/features/password_vault_v1/password_vault_v1_page_mutations.dart' `
    -Text 'passwordVaultV1RollbackCoordinator.synchronizeCommitted(' `
    -Message 'Password Vault v1 mutation commits must synchronize the device rollback anchor.'
  Require-Text `
    -Path 'lib/src/ui/features/password_vault_v1/password_vault_v1_page.dart' `
    -Text 'passwordVaultV1RollbackCoordinator.admitUnlock(' `
    -Message 'Password Vault v1 password unlock must classify authenticated rollback lineage.'
  Require-Text `
    -Path 'lib/src/ui/features/password_vault_v1/password_vault_v1_page_biometrics.dart' `
    -Text 'passwordVaultV1RollbackCoordinator.admitUnlock(' `
    -Message 'Password Vault v1 biometric unlock must classify authenticated rollback lineage.'
  $androidRollbackAnchorPath = 'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/PasswordVaultRollbackAnchorPlugin.kt'
  Require-Text `
    -Path $androidRollbackAnchorPath `
    -Text 'AndroidKeyStore' `
    -Message 'Android Password Vault rollback anchors must use Android Keystore.'
  Require-Text `
    -Path $androidRollbackAnchorPath `
    -Text 'SecureCommunicationStorageDirectory.privateChild(' `
    -Message 'Android Password Vault rollback anchors must remain in the no-backup domain.'
  Require-Text `
    -Path 'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/SecureCommunicationStorageDirectory.kt' `
    -Text 'context.noBackupFilesDir' `
    -Message 'Android private storage must resolve beneath the framework no-backup directory.'
  Require-Text `
    -Path $androidRollbackAnchorPath `
    -Text 'MAX_STORAGE_ENTRIES = 4096' `
    -Message 'Android rollback-anchor tombstones must retain a fixed capacity bound.'
  $androidSecureFileHandlePath = 'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/PasswordVaultSecureFileHandlePlugin.kt'
  foreach ($androidSecureFileHandleToken in @(
      'ParcelFileDescriptor.adoptFd(',
      'openTrustedDescriptor(',
      'verifyTrustedIdentity(',
      'resolveTrustedPath(',
      'rootAbsolutePath',
      'relativePath',
      'Os.write(',
      'Os.fsync(handle.descriptor)',
      'Os.fstat(handle.descriptor)',
      'MessageDigest.getInstance("SHA-256")',
      'MessageDigest.isEqual(actualDigest, expectedDigest)',
      'capturedFiles[captureId] = CapturedFile(',
      'Os.fstat(capture.descriptor)',
      'METHOD_CAPTURE_EXISTING_METADATA',
      'METHOD_RENAME_CAPTURED_NO_REPLACE',
      'METHOD_UNLINK_CAPTURED',
      'METHOD_RELEASE_CAPTURED',
      'argumentBytes?.fill(0)',
      'handle.offset += written',
      'newUniqueOpaqueId()',
      'isValidOpaqueId(handleId)',
      "character in 'a'..'z'",
      'MAXIMUM_CHUNK_BYTES = 64 * 1024',
      'MAXIMUM_FILE_BYTES = 16 * 1024 * 1024',
      'MAXIMUM_OPEN_HANDLES = 4'
    )) {
    Require-Text `
      -Path $androidSecureFileHandlePath `
      -Text $androidSecureFileHandleToken `
      -Message "Android secure pending-file handle invariant is missing: $androidSecureFileHandleToken"
  }
  Forbid-Text `
    -Path $androidSecureFileHandlePath `
    -Text 'isLetterOrDigit()' `
    -Message 'Android secure file-handle IDs must remain strict protocol ASCII.'
  $androidSecureDirectoryNativePath = 'android/app/src/main/cpp/secure_file_transaction.cpp'
  foreach ($androidSecureDirectoryNativeToken in @(
      '__NR_renameat2',
      'RENAME_NOREPLACE',
      'split_absolute_components(',
      'split_relative_leaf(',
      'open_trusted_directory(',
      'openat(directory, component.c_str()',
      'O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC',
      'fstatat(directory.get(), source_leaf.c_str()',
      'AT_SYMLINK_NOFOLLOW',
      'same_identity(source_stat',
      'unlinkat(directory.get(), leaf.c_str(), 0)',
      'fsync(directory.get())',
      'kMutationIndeterminate',
      'GetByteArrayRegion('
    )) {
    Require-Text `
      -Path $androidSecureDirectoryNativePath `
      -Text $androidSecureDirectoryNativeToken `
      -Message "Android dirfd rename invariant is missing: $androidSecureDirectoryNativeToken"
  }
  foreach ($androidSecureDirectoryBridgeToken in @(
      'System.loadLibrary("cvt_secure_file_transaction")',
      'external fun openTrustedExclusive(',
      'external fun openTrustedExisting(',
      'external fun verifyTrustedIdentity(',
      'external fun closeTrustedDescriptor(',
      'external fun renameNoReplace(',
      'external fun unlinkIdentity(',
      '@Keep'
    )) {
    Require-Text `
      -Path 'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/PasswordVaultSecureDirectoryNative.kt' `
      -Text $androidSecureDirectoryBridgeToken `
      -Message "Android dirfd JNI bridge invariant is missing: $androidSecureDirectoryBridgeToken"
  }
  Require-Text `
    -Path 'android/app/build.gradle.kts' `
    -Text 'path = file("src/main/cpp/CMakeLists.txt")' `
    -Message 'Android secure dirfd helper must remain in the native build.'
  foreach ($androidSecureFileHandleLifecycleToken in @(
      'secureFileHandlePlugin.register(',
      'secureFileHandlePlugin.close()'
    )) {
    Require-Text `
      -Path 'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/MainActivity.kt' `
      -Text $androidSecureFileHandleLifecycleToken `
      -Message "Android secure file-handle lifecycle hook is missing: $androidSecureFileHandleLifecycleToken"
  }
  # Both native authenticator QR endpoints currently report unsupported.
  # A transitive Flutter plugin can still register Android startup providers.
  foreach ($dependencyFile in @('pubspec.yaml', 'pubspec.lock')) {
    Forbid-Text -Path $dependencyFile -Text 'mobile_scanner:' `
      -Message 'The scanner-free app must not include the mobile_scanner plugin.'
  }
  foreach ($cameraEntry in @('android.permission.CAMERA', 'android.hardware.camera')) {
    Forbid-TextUnderPath -Path 'android/app/src' -Filter 'AndroidManifest.xml' `
      -Text $cameraEntry -Message 'Camera access is unused in this app.'
  }
  Forbid-Text -Path 'ios/Runner/Info.plist' -Text 'NSCameraUsageDescription' `
    -Message 'The unsupported iOS scanner must not request camera access.'
  foreach ($privacyGuard in @(
      'variant.runtimeConfiguration.resolutionStrategy.eachDependency',
      'com.google.mlkit', 'com.google.android.datatransport',
      'play-services-measurement', 'firebase-analytics',
      'SingleArtifact.MERGED_MANIFEST', 'android.permission.CAMERA',
      'dependsOn(verifyPrivacy)', 'testInstrumentationRunnerArguments["disableAnalytics"] = "true"'
    )) {
    Require-Text -Path 'android/app/build.gradle.kts' -Text $privacyGuard `
      -Message "Android dependency or privacy check is missing: $privacyGuard"
  }
  Require-Text -Path 'scripts/test_secure_communication_android_runtime.ps1' `
    -Text "'-e', 'disableAnalytics', 'true'" `
    -Message 'Direct Android instrumentation runs must also disable test analytics.'
  Require-Text `
    -Path 'android/gradle/wrapper/gradle-wrapper.properties' `
    -Text 'distributionUrl=https\://services.gradle.org/distributions/gradle-9.9.4-bin.zip' `
    -Message 'Use the reviewed Gradle distribution from the official repository.'
  Require-Text `
    -Path 'android/gradle/wrapper/gradle-wrapper.properties' `
    -Text 'distributionSha256Sum=b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b' `
    -Message 'Gradle wrapper distribution checksum must match the reviewed release.'
  # https://services.gradle.org/distributions/gradle-9.9.4-wrapper.jar.sha256
  Assert-FileSha256 `
    -Path 'android/gradle/wrapper/gradle-wrapper.jar' `
    -ExpectedSha256 '621008AFC4F5D59357FCF06FFA644DD5AADE5E091BDC363742710445F73CDAF8' `
    -Message 'Gradle wrapper jar SHA256 must match the reviewed trusted wrapper binary.'
  Assert-FileSha256 `
    -Path 'android/gradlew' `
    -ExpectedSha256 'EC56C02543666D92D9AC5AE7FCC48F88CE4DE0DEB8B7F9B39928CA46F68C1B2B' `
    -Message 'Gradle wrapper shell script SHA256 must match the reviewed wrapper entry point.'
  Assert-FileSha256 `
    -Path 'android/gradlew.bat' `
    -ExpectedSha256 'C13C6E91B9A517783976DE213D46398C661EA9E17651376D7301E839EAEDCC62' `
    -Message 'Gradle wrapper batch script SHA256 must match the reviewed wrapper entry point.'

  $securityAdmissionPath = 'lib/src/services/toolbox_security_work_admission_controller.dart'
  $cryptoToolboxLibraryPath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_security_work_admission.dart'
  $fileCryptoFacadePath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_file_crypto.dart'
  $fileCryptoUiRoot = 'lib/src/ui/features/file_crypto'
  $fileCryptoUiFilter = 'file_crypto_*.dart'
  $fileCryptoPageEncryptionPath = Join-Path $fileCryptoUiRoot 'file_crypto_page_encryption.dart'
  $fileCryptoPageLifecyclePath = Join-Path $fileCryptoUiRoot 'file_crypto_page_lifecycle.dart'
  $fileCryptoPagePickerIoPath = Join-Path $fileCryptoUiRoot 'file_crypto_page_picker_io.dart'
  $fileCryptoPageSessionPath = Join-Path $fileCryptoUiRoot 'file_crypto_page_session.dart'
  $fileCryptoPageOutputExportPath = Join-Path $fileCryptoUiRoot 'file_crypto_page_output_export.dart'
  $fileCryptoSourceIoPath = Join-Path $fileCryptoUiRoot 'file_crypto_source_io.dart'
  $fileCryptoSecurityWorkPath = Join-Path $fileCryptoUiRoot 'file_crypto_security_work.dart'
  $fileCryptoOutputExportPath = Join-Path $fileCryptoUiRoot 'file_crypto_output_export.dart'
  $fileCryptoExportTransactionPath = Join-Path $fileCryptoUiRoot 'file_crypto_export_transaction.dart'
  $fileCryptoWorkersPath = 'lib/src/features/file_crypto/infrastructure/file_crypto_workers.dart'
  $fileCryptoWorkSpecsPath = 'lib/src/features/file_crypto/infrastructure/file_crypto_work_specs.dart'
  $fileCryptoAdmissionTestPath = 'test/toolbox_file_crypto_web_export_admission_test.dart'
  $fileCryptoPermanentFitTestPath = 'test/support/file_crypto_web_permanent_fit_tests.dart'
  $keyFileUiRoot = 'lib/src/ui/features/key_files'
  $keyFileDerivationUiPath = Join-Path $keyFileUiRoot 'key_files_page_derivation.dart'
  $cryptoSharedUiPath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_shared.dart'
  $cryptoPickerRoot = 'lib/src/ui/shared/crypto_picker'
  $cryptoOpenPickerPath = Join-Path $cryptoPickerRoot 'crypto_open_picker.dart'
  $cryptoSaveSupportPath = Join-Path $cryptoPickerRoot 'crypto_save_support.dart'
  $cryptoServiceFacadePath = 'lib/src/services/toolbox_crypto_service.dart'
  $cryptoServicePath = 'lib/src/services/toolbox_crypto_core_service.dart'
  $cryptoServiceRoot = 'lib/src/features/crypto_tools/infrastructure/service'
  $cryptoServiceContractsPath = Join-Path $cryptoServiceRoot 'crypto_service_contracts.dart'
  $cryptoServiceKeyFilesPath = Join-Path $cryptoServiceRoot 'crypto_service_key_files.dart'
  $rootKeyDerivationPath = 'lib/src/features/crypto_tools/infrastructure/root_key_derivation.dart'
  $cryptoExtraServiceRoot = 'lib/src/features/crypto_tools/infrastructure/extra'
  $cryptoExtraPrimitivesPath = Join-Path $cryptoExtraServiceRoot 'crypto_extra_primitives.dart'
  $veraCryptHeaderUnlockCorePath = 'lib/src/features/veracrypt/infrastructure/service/veracrypt_header_unlock_core.dart'
  $steganographyServiceRoot = 'lib/src/features/steganography/infrastructure/service'
  $steganographyUiRoot = 'lib/src/ui/features/steganography'
  $steganographyUiFilter = 'steganography_page_*.dart'
  $steganographyFacadePath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_steganography.dart'
  $steganographyResourceExecutionPath = Join-Path $steganographyUiRoot 'steganography_page_resource_execution.dart'
  $steganographyFileOperationsPath = Join-Path $steganographyUiRoot 'steganography_page_file_operations.dart'
  $steganographyCapacityPath = Join-Path $steganographyUiRoot 'steganography_page_capacity.dart'
  $steganographyKeyFilesPath = Join-Path $steganographyUiRoot 'steganography_page_key_files.dart'
  foreach ($cryptoFacadeExport in @(
      "export 'toolbox_crypto_core_service.dart';",
      "export 'toolbox_crypto_file_stream.dart';"
    )) {
    Require-Text `
      -Path $cryptoServiceFacadePath `
      -Text $cryptoFacadeExport `
      -Message "Crypto service compatibility facade is missing: $cryptoFacadeExport"
  }
  Forbid-RegexUnderPath `
    -Path 'lib/src' `
    -Filter '*.dart' `
    -Pattern 'utf8\.encode\(\s*(?:passphrase|password|secret)\s*\)' `
    -Message 'Sensitive credential Strings must pass strict bounds and encode directly into one owned wipeable buffer.'
  foreach ($cryptoSensitiveLifetimeToken in @(
      'cryptoHmacBytesSegments(',
      'cryptoDisposeKeyHandle(state.rootKey);',
      'cryptoDisposeKeyHandle(rootKey);',
      'final cipherBytes = state.cipherBytes!;',
      'final cipherBytes = Uint8List.sublistView(envelopeBytes, offset);'
    )) {
    Require-RegexUnderPath `
      -Path $cryptoServiceRoot `
      -Filter '*.dart' `
      -Pattern ([regex]::Escape($cryptoSensitiveLifetimeToken)) `
      -Message "Core crypto sensitive-buffer hardening is missing: $cryptoSensitiveLifetimeToken"
  }
  foreach ($rootKdfLifetimeToken in @(
      'required CryptoNativeCredentialHandle? credential,',
      'CryptoNativeProtectedKey.deriveCryptoRootKey(',
      'CryptoNativeProtectedKey.deriveHkdfSha256Key('
    )) {
    Require-Text `
      -Path $rootKeyDerivationPath `
      -Text $rootKdfLifetimeToken `
      -Message "Root-KDF sensitive-buffer hardening is missing: $rootKdfLifetimeToken"
  }
  Require-Text `
    -Path 'test/root_key_derivation_test.dart' `
    -Text 'root derivation and expansion remain native handle-only' `
    -Message 'Root-KDF must retain native-handle and ownership coverage.'
  Require-Text `
    -Path 'test/toolbox_crypto_service/envelope_tests.dart' `
    -Text 'wipes Dart transients while key material remains native-owned' `
    -Message 'Core crypto must retain Dart-transient wiping and native-key ownership coverage.'
  foreach ($stegoSensitiveLifetimeToken in @(
      'required CryptoNativeCredentialHandle? credential,',
      'cryptoService.deriveSteganographyLocatorKey(',
      'locatorKey: derived.key,',
      'derived?.key.dispose();'
    )) {
    Require-RegexUnderPath `
      -Path $steganographyServiceRoot `
      -Filter '*.dart' `
      -Pattern ([regex]::Escape($stegoSensitiveLifetimeToken)) `
      -Message "Steganography sensitive-buffer hardening is missing: $stegoSensitiveLifetimeToken"
  }
  Require-Text `
    -Path 'test/toolbox_steganography_service/permutation_preparation_tests.dart' `
    -Text 'wipes owned locator secrets while preserving returned ownership' `
    -Message 'Steganography must retain owned-versus-borrowed locator zeroization coverage.'
  Require-Text `
    -Path $cryptoExtraPrimitivesPath `
    -Text 'cryptoExtraEncodeValidatedUtf8Owned(' `
    -Message 'HMAC and salted-password credentials must encode into owned wipeable buffers.'
  Require-Text `
    -Path 'lib/src/services/password_vault_v1/password_vault_v1_native.dart' `
    -Text 'required CryptoNativeCredentialHandle credential,' `
    -Message 'Password Vault v1 credentials must remain opaque native handles.'
  Require-Text `
    -Path $veraCryptHeaderUnlockCorePath `
    -Text 'required CryptoNativeCredentialHandle? credential,' `
    -Message 'VeraCrypt passphrases must remain opaque native handles.'
  foreach ($guard in @(
      'final open = background',
      '? openVeraCryptSessionAsync',
      ': CryptoNative.openVeraCryptSession;',
      'final native = open(',
      'native.then(adopt)'
    )) {
    Require-Text -Path $veraCryptHeaderUnlockCorePath -Text $guard -Message "VeraCrypt native unlock guard missing: $guard"
  }
  Require-Text -Path 'lib/src/services/crypto_native/veracrypt_background_bindings.dart' `
    -Text 'cvt_crypto_veracrypt_session_open_start' -Message 'VeraCrypt must use native background unlock.'
  Require-Text -Path 'rust/src/veracrypt_background.rs' `
    -Text 'crate::cvt_crypto_veracrypt_session_open(' -Message 'Background unlock must retain the native session ABI.'
  Require-Text `
    -Path $securityAdmissionPath `
    -Text 'final Queue<_ToolboxSecurityWorkEntry> _queue' `
    -Message 'Expensive security work must retain a shared FIFO admission queue.'
  Require-Text `
    -Path $securityAdmissionPath `
    -Text 'ToolboxSecurityWorkCancellationToken' `
    -Message 'Security-work admission must retain queued and running cancellation semantics.'
  Require-Text `
    -Path $cryptoToolboxLibraryPath `
    -Text 'toolboxSecurityWorkAdmissionController' `
    -Message 'Crypto pages must share one root-isolate security-work admission controller.'
  Require-Text `
    -Path $cryptoToolboxLibraryPath `
    -Text 'memoryHardLaneCount: 1' `
    -Message 'Web and mobile security work must retain a single memory-hard lane.'
  Forbid-RegexUnderPath `
    -Path 'lib' `
    -Filter '*.dart' `
    -Pattern '\bcalibrateScryptForDevice\s*\(' `
    -Message 'Production code must not restore the unused scrypt calibration path outside shared admission.'
  Require-Text `
    -Path $fileCryptoPageEncryptionPath `
    -Text 'fileCryptoAdmissionController.schedule' `
    -Message 'File Crypto must acquire shared admission before request and worker construction.'
  Forbid-TextUnderPath `
    -Path $fileCryptoUiRoot `
    -Filter $fileCryptoUiFilter `
    -Text '_FileCryptoProcessScheduler' `
    -Message 'File Crypto must not restore its retired private scheduler beside shared admission.'
  Require-Text `
    -Path $fileCryptoWorkersPath `
    -Text 'return error is ToolboxCryptoAuthenticationException;' `
    -Message 'File Crypto destructive thresholds must count only stable authentication/tag failures.'
  Require-Text `
    -Path 'test/toolbox_file_crypto_scheduler_test.dart' `
    -Text 'only stable authentication failures count toward destructive attempts' `
    -Message 'File Crypto must retain fail-closed destructive-threshold classification coverage.'
  Forbid-TextUnderPath `
    -Path $fileCryptoUiRoot `
    -Filter $fileCryptoUiFilter `
    -Text '_overwriteSourceOnThreshold' `
    -Message 'File Crypto must not restore path-based automatic source overwrite/delete.'
  Require-Text `
    -Path $fileCryptoSourceIoPath `
    -Text 'requireFileCryptoWebPermanentFit' `
    -Message 'File Crypto Web selection must prove permanent final-operation fit before a full read.'
  Require-Text `
    -Path $fileCryptoSourceIoPath `
    -Text 'buildFileCryptoWebReadWorkSpec' `
    -Message 'File Crypto Web reads must retain root CPU/transient admission.'
  Require-Text `
    -Path $fileCryptoSourceIoPath `
    -Text 'pickFileCryptoSourceDescriptor' `
    -Message 'File Crypto selection must retain descriptor-first preflight instead of eager provider reads.'
  foreach ($fileCryptoPickerToken in @(
      "purpose: 'file-crypto-source'",
      'fileCryptoPickerCoordinator.updateLifecycle(',
      'fileCryptoPickerCoordinator.updateViewFocused(',
      'pickerTimeout: widget.sourcePickerTimeout',
      'adoptionTimeout: widget.sourceAdoptionTimeout',
      '!fileCryptoPickerCoordinator.isCurrentMaterialization(interaction) ||',
      '!fileCryptoPickerCoordinator.complete(interaction)',
      'fileCryptoInvalidateFileCryptoOperation();'
    )) {
    Require-RegexUnderPath `
      -Path $fileCryptoUiRoot `
      -Filter $fileCryptoUiFilter `
      -Pattern ([regex]::Escape($fileCryptoPickerToken)) `
      -Message "File Crypto purpose-bound source hardening is missing: $fileCryptoPickerToken"
  }
  foreach ($guard in @(
      'return hostReady &&',
      'identical(_active, interaction) &&',
      'interaction._externalOperationLease.isCurrent &&',
      'interaction._phase == phase;',
      'interaction._phase = ToolboxPickerInteractionPhase.cancelled;',
      '_active = null;'
    )) {
    Require-Text -Path 'lib/src/services/toolbox_picker_interaction.dart' -Text $guard -Message "Picker materialization guard missing: $guard"
  }
  foreach ($fileCryptoPickerTest in @(
      'File Crypto adopts inactive source only after resume and refocus',
      'second File Crypto picker wins and wipes stale provider bytes',
      'stale File Crypto picker error cannot replace current state',
      'File Crypto mode change revokes a pending source picker',
      'hidden boundary rejects late File Crypto source material',
      'File Crypto rejects hostile names before provider reads',
      'File Crypto picker timeout is bounded and wipes late bytes'
    )) {
    Require-Text `
      -Path 'test/toolbox_file_crypto_picker_interaction_test.dart' `
      -Text $fileCryptoPickerTest `
      -Message "File Crypto must retain source-picker coverage: $fileCryptoPickerTest"
  }
  Forbid-TextUnderPath `
    -Path $fileCryptoUiRoot `
    -Filter $fileCryptoUiFilter `
    -Text 'FilePicker.platform.saveFile(' `
    -Message 'File Crypto exports must not bypass the purpose-bound typed save helpers.'
  Forbid-TextUnderPath `
    -Path $fileCryptoUiRoot `
    -Filter $fileCryptoUiFilter `
    -Text '_cryptoSavePathWasCancelled(' `
    -Message 'File Crypto exports must keep typed cancellation distinct from fallback.'
  foreach ($fileCryptoSaveToken in @(
      "purpose: 'file-crypto-key-file-export'",
      "purpose: 'file-crypto-memory-output-export'",
      "purpose: 'file-crypto-temporary-output-export'",
      'saveCryptoBytesPurposeBound(',
      'pickCryptoSavePathPurposeBound(',
      'Future<ToolboxPickerSavePathResult> resolveFileCryptoTemporaryExportTarget(',
      'ToolboxPickerSaveOutcome.cancelledBeforeCommit',
      'ToolboxPickerSaveOutcome.indeterminate',
      'ToolboxPickerSavePathOutcome.cancelledBeforeCommit',
      'ToolboxPickerSavePathOutcome.fallbackRequired',
      'pickerTimeout: widget.savePickerTimeout',
      'adoptionTimeout: widget.saveAdoptionTimeout',
      'path.isAbsolute(selectedPath)',
      'FileSystemEntity.type(',
      'followLinks: false'
    )) {
    Require-RegexUnderPath `
      -Path $fileCryptoUiRoot `
      -Filter $fileCryptoUiFilter `
      -Pattern ([regex]::Escape($fileCryptoSaveToken)) `
      -Message "File Crypto typed save hardening is missing: $fileCryptoSaveToken"
  }
  foreach ($fileCryptoSaveTest in @(
      'File Crypto path-only cancellation never becomes a fallback export',
      'File Crypto path-only picker waits for resume and refocus',
      'File Crypto hidden boundary rejects a late path without filesystem I/O',
      'second File Crypto save-path picker replaces a stale provider error',
      'File Crypto save-path timeout rejects its late platform result',
      'File Crypto uses a unique app-owned fallback only for unimplemented',
      'File Crypto rejects relative save paths before export work',
      'File Crypto current-state loss cancels before fallback directory work'
    )) {
    Require-Text `
      -Path 'test/toolbox_file_crypto_save_interaction_test.dart' `
      -Text $fileCryptoSaveTest `
      -Message "File Crypto must retain save interaction coverage: $fileCryptoSaveTest"
  }
  Require-Text `
    -Path $fileCryptoSourceIoPath `
    -Text 'readAdmittedFileCryptoWebSource' `
    -Message 'File Crypto Web provider streams must retain bounded admitted reads and cancellation cleanup.'
  Require-Text `
    -Path $fileCryptoSourceIoPath `
    -Text 'cancellationToken.whenCancelled.then' `
    -Message 'File Crypto Web provider waits must race the direct cancellation signal without periodic polling.'
  Require-Text `
    -Path $fileCryptoSourceIoPath `
    -Text 'await _subscription?.cancel().timeout(cleanupTimeout);' `
    -Message 'File Crypto Web provider cleanup must remain bounded before releasing admission.'
  Require-Text `
    -Path $fileCryptoPermanentFitTestPath `
    -Text 'File Crypto Web Standard permanent-fit boundary is exactly 40 MiB' `
    -Message 'File Crypto must retain the exact 320 MiB Standard Web-fit boundary regression.'
  Require-Text `
    -Path $fileCryptoPermanentFitTestPath `
    -Text 'File Crypto Web Strong permanent-fit boundary is exactly 30758229 bytes' `
    -Message 'File Crypto must retain the exact 320 MiB Strong Web-fit boundary regression.'
  Require-Text `
    -Path $fileCryptoPermanentFitTestPath `
    -Text 'File Crypto Web Extreme permanent-fit boundary is exactly 8 MiB' `
    -Message 'File Crypto must retain the exact 320 MiB Extreme Web-fit boundary regression.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'declared size within cap but actual stream exceeds computed cap' `
    -Message 'File Crypto must distrust declared provider size and bound actual Web stream bytes.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'queued Web cancellation performs zero stream listen or read' `
    -Message 'Queued File Crypto Web cancellation must retain zero-read coverage.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'cancellation interrupts a never-event provider and bounds hostile onCancel before successor' `
    -Message 'File Crypto must retain hostile never-event/onCancel and successor-release coverage.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'decrypt prefix is wiped before bounded cleanup when provider stalls' `
    -Message 'File Crypto must wipe an inspected prefix before hostile provider cleanup.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'cancellation after moveNext settles still wipes current' `
    -Message 'File Crypto must retain the cancellation/current-event wipe regression.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'generated RNG buffer is admitted and wiped on success' `
    -Message 'File Crypto generated key material must be created under admission and wipe the original RNG buffer.'
  Require-Text `
    -Path 'test/toolbox_sensitive_ui_lifecycle_test.dart' `
    -Text 'file crypto view-focus cancellation wipes a running Web read before release' `
    -Message 'File Crypto Web reads must remain cancelled and wiped at lifecycle/view-focus boundaries.'
  Require-Text `
    -Path $fileCryptoWorkSpecsPath `
    -Text 'const int _fixedReserveBytes = 16 * 1024 * 1024;' `
    -Message 'File Crypto native export must retain its fixed 16 MiB transient reservation.'
  Require-Text `
    -Path $fileCryptoOutputExportPath `
    -Text 'scheduleFileCryptoExportCopy' `
    -Message 'File Crypto native export copy, verification, commit, and abort must remain admitted.'
  Require-Text `
    -Path $fileCryptoExportTransactionPath `
    -Text '_checkCancelled();' `
    -Message 'File Crypto native export must retain cooperative cancellation checkpoints.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'cancellation before commit restores the old target before release' `
    -Message 'File Crypto export abort/restore must remain covered through permit release.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'cancellation after real commit preserves commit through disposer' `
    -Message 'File Crypto export must retain commit-aware late-cancellation coverage.'
  Forbid-TextUnderPath `
    -Path $fileCryptoUiRoot `
    -Filter $fileCryptoUiFilter `
    -Text 'FileMode.writeOnly' `
    -Message 'File Crypto must not reopen an exclusively-created or deletion-failed path in truncating mode.'
  Require-Text `
    -Path $fileCryptoExportTransactionPath `
    -Text 'pending.open(mode: FileMode.append)' `
    -Message 'File Crypto pending export reopen must remain non-truncating.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'pending symlink exchange cannot truncate a non-empty victim' `
    -Message 'File Crypto must retain the exclusive-create-to-reopen symlink victim regression.'
  Require-Text `
    -Path $fileCryptoSecurityWorkPath `
    -Text 'buildCryptoKeyFileCombineWorkSpec' `
    -Message 'File Crypto key-file combines must use the shared CPU-only resource model.'
  Require-Text `
    -Path $fileCryptoPagePickerIoPath `
    -Text 'picked-keyfile-combine' `
    -Message 'Picked File Crypto key files must retain shared admitted combination.'
  Require-Text `
    -Path $fileCryptoPagePickerIoPath `
    -Text 'generated-keyfile-combine' `
    -Message 'Generated File Crypto key files must retain shared admitted combination.'
  Forbid-TextUnderPath `
    -Path $fileCryptoUiRoot `
    -Filter $fileCryptoUiFilter `
    -Text '_service.combineKeyFiles' `
    -Message 'File Crypto must not bypass root admission with direct UI-isolate key-file combination.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'late combined key-file result is wiped before CPU release' `
    -Message 'File Crypto key-file combination must wipe late cancelled results before permit release.'
  Require-Text `
    -Path $cryptoServiceContractsPath `
    -Text 'const int cryptoCombinedKeyFileDigestBytes = 32;' `
    -Message 'Multi-file key combination must retain its fixed 32-byte consumer output contract.'
  Require-Text `
    -Path $cryptoServiceContractsPath `
    -Text 'const int cryptoMaxKeyFileBytes = 1024 * 1024;' `
    -Message 'Crypto key-file consumers must retain the reviewed one-MiB single-result cap.'
  $fileCryptoConsumerCapCount = [regex]::Matches(
    (Read-TextFile -Path $fileCryptoWorkSpecsPath),
    'keyFileBytes\s*<\s*0\s*\|\|\s*keyFileBytes\s*>\s*ToolboxCryptoService\.maxKeyFileBytes'
  ).Count
  if ($fileCryptoConsumerCapCount -lt 3) {
    throw 'All File Crypto operation, Web-fit, and Web-read consumers must reject key material above maxKeyFileBytes.'
  }
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'combined multi-file key output stays fixed at 32 bytes within consumer cap' `
    -Message 'Release must compare the fixed 32-byte multi-file output with the consumer key-file cap.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'File Crypto consumer key-file cap rejects cap plus one before worker' `
    -Message 'File Crypto consumer caps must retain max and max-plus-one zero-worker coverage.'
  Require-Text `
    -Path $fileCryptoPageOutputExportPath `
    -Text 'fileCryptoDisplayedSavePath(' `
    -Message 'File Crypto success UI must reduce saved paths to a basename before display.'
  Require-Text `
    -Path $fileCryptoAdmissionTestPath `
    -Text 'save-path display retains only the basename' `
    -Message 'File Crypto must retain screen-capture-safe save-path display coverage.'
  Forbid-TextUnderPath `
    -Path $cryptoPickerRoot `
    -Filter '*.dart' `
    -Text '_bestEffortOverwriteAndDeleteFile' `
    -Message 'Pure Dart must not claim safe physical erasure through a path-racy overwrite helper.'
  Require-Text `
    -Path $keyFileDerivationUiPath `
    -Text 'buildKeyFileGenerationWorkSpec' `
    -Message 'Passphrase-derived key files must use shared memory-hard admission.'
  Require-Text `
    -Path 'test/toolbox_key_file_derivation_security_test.dart' `
    -Text 'File Crypto and Key Files share one memory-hard lane' `
    -Message 'Cross-module memory-hard serialization must retain regression coverage.'
  Forbid-Text `
    -Path $cryptoOpenPickerPath `
    -Text 'file.size' `
    -Message 'Provider-reported PlatformFile.size must never authorize key-file reads or aggregate limits.'
  Require-Text `
    -Path $cryptoOpenPickerPath `
    -Text 'materializeCryptoPickedFile(file, maxBytes: maxBytes)' `
    -Message 'Shared single-file picks must retain a guarded metadata-and-provider materializer.'
  Require-Text `
    -Path 'test/toolbox_key_file_provider_security_test.dart' `
    -Text 'hostile single-file name wipes resident bytes before provider read' `
    -Message 'Shared single-file hostile metadata must retain zero-read resident-buffer wipe coverage.'
  Require-Text `
    -Path $cryptoOpenPickerPath `
    -Text 'files.length > maximumFiles' `
    -Message 'Key-file provider entry count must be bounded before iteration and reads.'
  Require-Text `
    -Path $cryptoOpenPickerPath `
    -Text 'rawBytes.length > maximumCombinedBytes - actualTotalBytes' `
    -Message 'Key-file provider aggregate limits must checked-add actual bytes, never reported metadata.'
  Require-Text `
    -Path $cryptoOpenPickerPath `
    -Text 'wipeCryptoPlatformFileBytes(file);' `
    -Message 'Key-file provider buffers must be wiped on success, cancellation, limit, and read failures.'
  Require-Text `
    -Path $cryptoServiceContractsPath `
    -Text 'const int cryptoMaxCombinedKeyFileCount = 64;' `
    -Message 'Key-file aggregation must retain a hard entry-count bound.'
  Require-Text `
    -Path $cryptoServicePath `
    -Text 'static int validateKeyFileNameResource(' `
    -Message 'Key-file names must retain strict code-unit, Unicode, and UTF-8 resource validation.'
  Require-Text `
    -Path $cryptoServiceContractsPath `
    -Text 'const int cryptoMaxCombinedKeyFileMetadataBytes = 4096;' `
    -Message 'Combined key-file bundle metadata must retain an independent hard bound.'
  Require-Text `
    -Path $cryptoServiceKeyFilesPath `
    -Text 'final resource = inspectKeyFileBundleResource(' `
    -Message 'Combined key files must complete exact resource preflight before bundle construction.'
  $cryptoKeyFilesContent = Read-TextFile -Path $cryptoServiceKeyFilesPath
  $keyFileCombineStart = $cryptoKeyFilesContent.IndexOf(
    'ToolboxCryptoCombinedKeyFileResult combineKeyFiles('
  )
  if ($keyFileCombineStart -lt 0) {
    throw 'Combined key-file release-audit scope is missing.'
  }
  $keyFileCombineContent = $cryptoKeyFilesContent.Substring($keyFileCombineStart)
  $keyFilePreflightIndex = $keyFileCombineContent.IndexOf(
    'inspectKeyFileBundleResource('
  )
  $keyFileAllocationIndex = $keyFileCombineContent.IndexOf(
    'onKeyFileBundleAllocation?.call(bytes.length);'
  )
  if (
    $keyFilePreflightIndex -lt 0 -or
    $keyFileAllocationIndex -lt 0 -or
    $keyFilePreflightIndex -ge $keyFileAllocationIndex
  ) {
    throw 'Combined key-file count, name, metadata, and output preflight must precede bundle allocation.'
  }
  Require-Text `
    -Path 'test/toolbox_key_file_provider_security_test.dart' `
    -Text 'uses actual bytes and ignores malicious reported sizes' `
    -Message 'Key-file provider size-confusion coverage must remain enabled.'
  Require-Text `
    -Path 'test/toolbox_key_file_provider_security_test.dart' `
    -Text 'mid-stream provider failure wipes chunks and prior entries' `
    -Message 'Key-file provider partial-read cleanup coverage must remain enabled.'
  Require-Text `
    -Path 'test/toolbox_key_file_provider_security_test.dart' `
    -Text 'cancellation wipes provider bytes and materialized entries' `
    -Message 'Key-file provider cancellation cleanup coverage must remain enabled.'
  Require-Text `
    -Path 'test/toolbox_key_file_provider_security_test.dart' `
    -Text 'rejects count and metadata before bundle allocation' `
    -Message 'Combined key-file allocation must retain count and metadata preflight coverage.'
  Forbid-TextUnderPath `
    -Path $steganographyUiRoot `
    -Filter $steganographyUiFilter `
    -Text 'totalSize += file.size' `
    -Message 'Steganography key-file aggregation must not trust provider-reported sizes.'
  Require-Text `
    -Path $steganographyKeyFilesPath `
    -Text 'materializedInputs = await pickCryptoKeyFileInputs(' `
    -Message 'Steganography key-file selection must reuse the purpose-bound hardened provider materializer.'
