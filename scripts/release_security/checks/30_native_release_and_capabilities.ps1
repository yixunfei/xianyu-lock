# Native storage, release-wrapper, picker-capability, and temporary-store checks.

  $vaultFileStoreRoot = 'lib/src/features/password_vault/infrastructure/file_store'
  $vaultFileStoreContractsPath = Join-Path $vaultFileStoreRoot 'password_vault_file_store_contracts.dart'
  $vaultFileStoreDeletionPath = Join-Path $vaultFileStoreRoot 'password_vault_file_store_deletion.dart'
  $secureFileHandlePath = 'lib/src/services/toolbox_secure_file_handle.dart'
  $secureFileHandleRoot = 'lib/src/services/secure_file_handle'
  $secureFileHandleSource = (Read-TextFile -Path $secureFileHandlePath) +
    ((Get-ChildItem -Path $secureFileHandleRoot -File -Filter '*.dart' |
      ForEach-Object { Read-TextFile -Path $_.FullName }) -join "`n")
  foreach ($secureFileHandleToken in @(
      'maximumChunkBytes = 64 * 1024',
      'maximumFileBytes = 16 * 1024 * 1024',
      'protocolVersion = 1',
      'Future<ToolboxSecureFileHandleSupport> support()',
      'Future<ToolboxSecureFileHandleWriter> createExclusive({',
      "'getCapabilities'",
      "'createExclusive'",
      "_invoke('write'",
      "_invoke('finalize'",
      "_invoke('abort'",
      "'renameFinalizedNoReplace'",
      "'releaseFinalized'",
      "'captureExisting'",
      "'captureExistingMetadata'",
      "'renameCapturedNoReplace'",
      "'unlinkCaptured'",
      "'releaseCaptured'",
      'Future<ToolboxSecureFileCapture> captureExisting({',
      'Future<ToolboxSecureFileCapture> captureExistingMetadata({',
      'Future<ToolboxSecureFileRenameOutcome> renameCapturedNoReplace({',
      'Future<ToolboxSecureFileUnlinkOutcome> unlinkCaptured({',
      'ToolboxSecureFileRenameOutcome.renamedIndeterminate',
      'ToolboxSecureFileUnlinkOutcome.unlinkedIndeterminate',
      'on MissingPluginException',
      'requireExactKeys(',
      '_requireResponseKeys(',
      '_offset += writtenBytes'
    )) {
    if (-not $secureFileHandleSource.Contains($secureFileHandleToken)) {
      throw "Dart secure file-handle boundary is missing: $secureFileHandleToken"
    }
  }
  $windowsSecureFileHandlePath = 'windows/runner/secure_file_handle_channel.cpp'
  foreach ($windowsSecureFileHandleToken in @(
      'kProtocolVersion = 1',
      'kMaximumChunkBytes = 64 * 1024',
      'kMaximumFileBytes = 16 * 1024 * 1024',
      'kMaximumOpenHandles = 4',
      'kMaximumQueuedTasks = 8',
      'kTrustedDirectoryShareAccess =',
      'FILE_SHARE_READ | FILE_SHARE_WRITE',
      'NtCreateFile',
      'NtSetInformationFile',
      'kObjDontReparse',
      'FILE_OPEN_REPARSE_POINT',
      'FILE_ID_INFO',
      'FILE_CREATE',
      'FILE_SHARE_DELETE',
      'kFileRenameInformation',
      'ReplaceIfExists = FALSE',
      'kFileDispositionInfoEx',
      'kFileDispositionFlagPosixSemantics',
      'SetFileInformationByHandle',
      'FlushFileBuffers',
      'VerifyPathIdentity',
      'SecureZeroMemory',
      'std::thread worker_thread_',
      'std::condition_variable worker_condition_',
      'worker_tasks_.size() < kMaximumQueuedTasks',
      'QueuePlatformTask(',
      'PostMessageW(',
      'SendNotifyMessageW('
    )) {
    Require-Text `
      -Path $windowsSecureFileHandlePath `
      -Text $windowsSecureFileHandleToken `
      -Message "Windows secure file-handle invariant is missing: $windowsSecureFileHandleToken"
  }
  if (-not $secureFileHandleSource.Contains('Platform.isWindows')) {
    throw 'Dart secure file-handle capability negotiation must include Windows.'
  }
  Require-Text `
    -Path 'windows/runner/CMakeLists.txt' `
    -Text '"secure_file_handle_channel.cpp"' `
    -Message 'Windows runner must compile the secure file-handle channel.'
  Require-Text `
    -Path 'windows/runner/flutter_window.cpp' `
    -Text 'std::make_unique<SecureFileHandleChannel>(' `
    -Message 'Windows runner must register the secure file-handle channel.'
  Require-Text `
    -Path 'windows/runner/secure_file_handle_channel.h' `
    -Text 'kPlatformDispatchMessage = WM_APP +' `
    -Message 'Windows secure file-handle completions must use a private platform dispatch message.'
  Require-Text `
    -Path 'windows/runner/flutter_window.cpp' `
    -Text 'secure_file_handle_channel_->DrainPlatformTasks();' `
    -Message 'Windows secure file-handle results must drain on the platform window thread.'
  Forbid-Text `
    -Path $windowsSecureFileHandlePath `
    -Text 'store_->Handle(call);' `
    -Message 'Windows secure file-handle operations must not run synchronously in the MethodChannel handler.'
  foreach ($windowsSecureFileHandleIntegrationTest in @(
      'Windows secure file-handle v1 binds native identities',
      'Windows native worker keeps the platform channel responsive during SHA',
      'Windows trusted traversal rejects an intermediate symlink'
    )) {
    Require-Text `
      -Path 'integration_test/windows_secure_file_handle_test.dart' `
      -Text $windowsSecureFileHandleIntegrationTest `
      -Message "Windows secure file-handle integration coverage is missing: $windowsSecureFileHandleIntegrationTest"
  }
  $windowsRollbackAnchorPath = 'windows/runner/rollback_anchor_channel.cpp'
  $windowsRollbackAnchorStorePath = 'windows/runner/rollback_anchor_store.cpp'
  $windowsCheckpointHostPath =
    'windows/runner/secure_communication_checkpoint_host.cpp'
  foreach ($windowsRollbackAnchorToken in @(
      'FOLDERID_LocalAppData',
      'CryptProtectData(',
      'CryptUnprotectData(',
      'CRYPTPROTECT_UI_FORBIDDEN',
      'kMaximumStorageEntries = 4096',
      'kTrustedDirectoryShareAccess =',
      'FILE_SHARE_READ | FILE_SHARE_WRITE',
      'NtCreateFile',
      'kObjDontReparse',
      'FILE_OPEN_REPARSE_POINT',
      'FILE_CREATE',
      'FlushFileBuffers',
      'NtSetInformationFile',
      'PendingSlotFileName',
      'current.generation - previous.generation != 1',
      'marker.payload.size() == descriptor.payload_bytes',
      'ReserveCreationCapacity()',
      'WriteSlot(descriptor, 1, 0, payload, nullptr)',
      'if (create_disposition == FILE_OPEN)',
      'cvt_windows_rollback_anchor_context()',
      'cvt_windows_rollback_anchor_read(',
      'cvt_windows_rollback_anchor_compare_and_write('
    )) {
    Require-Text `
      -Path $windowsRollbackAnchorStorePath `
      -Text $windowsRollbackAnchorToken `
      -Message "Windows rollback-anchor store invariant is missing: $windowsRollbackAnchorToken"
  }
  Forbid-Text `
    -Path $windowsRollbackAnchorStorePath `
    -Text 'FILE_OVERWRITE_IF' `
    -Message 'Windows rollback-anchor pending leaves must be opened and validated before reuse.'
  foreach ($windowsRollbackAnchorChannelToken in @(
      'kMaximumQueuedTasks = 8',
      'std::thread worker_thread_',
      'worker_tasks_.size() < kMaximumQueuedTasks',
      'PostMessageW(',
      'SendNotifyMessageW(',
      'method != "read" && method != "compareAndWrite"'
    )) {
    Require-Text `
      -Path $windowsRollbackAnchorPath `
      -Text $windowsRollbackAnchorChannelToken `
      -Message "Windows rollback-anchor channel invariant is missing: $windowsRollbackAnchorChannelToken"
  }
  Forbid-Text `
    -Path $windowsRollbackAnchorStorePath `
    -Text 'CRYPTPROTECT_LOCAL_MACHINE' `
    -Message 'Windows rollback anchors must remain bound to the current user, not the whole machine.'
  foreach ($windowsCheckpointHostToken in @(
      'LoadTrustedApplicationCore()',
      'cvt_secure_communication_checkpoint_host_abi_version',
      'cvt_secure_communication_checkpoint_host_register',
      'cvt_secure_communication_checkpoint_operation_create',
      'cvt_secure_communication_checkpoint_operation_execute',
      'cvt_secure_communication_checkpoint_read_operation_create',
      'cvt_secure_communication_checkpoint_read_operation_execute',
      'cvt_secure_communication_checkpoint_operation_destroy',
      'static_assert(sizeof(HostRegistrationV1) == 40)',
      'static_assert(sizeof(WriteOperationCreateRequestV1) == 80)',
      'static_assert(sizeof(ReadOperationExecuteResultV1) == 32)',
      'ReadExact(',
      'RejectForgedCapability(',
      'g_functions.execute_write_operation(&execute, &replay)',
      'g_functions.execute_read_operation(&execute, &replay)',
      'kNativeInvalidHandle'
    )) {
    Require-Text `
      -Path $windowsCheckpointHostPath `
      -Text $windowsCheckpointHostToken `
      -Message "Windows checkpoint-host invariant is missing: $windowsCheckpointHostToken"
  }
  foreach ($windowsCheckpointCallbackToken in @(
      'cvt_windows_rollback_anchor_read(',
      'cvt_windows_rollback_anchor_compare_and_write(',
      'context != store.NativeContext()',
      'kRollbackAnchorReadUnavailable',
      'kRollbackAnchorWriteIndeterminate',
      'kRollbackAnchorWriteWritten'
    )) {
    Require-Text `
      -Path $windowsRollbackAnchorStorePath `
      -Text $windowsCheckpointCallbackToken `
      -Message "Windows reverse-checkpoint callback invariant is missing: $windowsCheckpointCallbackToken"
  }
  Require-Text `
    -Path 'windows/runner/CMakeLists.txt' `
    -Text '"rollback_anchor_channel.cpp"' `
    -Message 'Windows runner must compile the DPAPI rollback-anchor channel.'
  Require-Text `
    -Path 'windows/runner/CMakeLists.txt' `
    -Text '"rollback_anchor_store.cpp"' `
    -Message 'Windows runner must compile the shared DPAPI rollback-anchor store.'
  Require-Text `
    -Path 'windows/runner/CMakeLists.txt' `
    -Text '"secure_communication_checkpoint_host.cpp"' `
    -Message 'Windows runner must compile the native checkpoint-host adapter.'
  Require-Text `
    -Path 'windows/runner/CMakeLists.txt' `
    -Text '"crypt32.lib"' `
    -Message 'Windows rollback anchors must link the DPAPI implementation library.'
  Require-Text `
    -Path 'windows/runner/flutter_window.cpp' `
    -Text 'std::make_unique<RollbackAnchorChannel>(' `
    -Message 'Windows runner must register the rollback-anchor channel.'
  Require-Text `
    -Path 'windows/runner/flutter_window.cpp' `
    -Text 'rollback_anchor_channel_->DrainPlatformTasks();' `
    -Message 'Windows rollback-anchor results must drain on the platform window thread.'
  Forbid-Text `
    -Path 'lib/src/features/secure_communication/infrastructure/native/secure_communication_native_bindings.dart' `
    -Text 'checkpoint_host' `
    -Message 'The native checkpoint-host ABI must not be exposed through Dart bindings.'
  Forbid-Text `
    -Path 'lib/src/features/secure_communication/infrastructure/native/secure_communication_native_bindings.dart' `
    -Text 'checkpoint_operation' `
    -Message 'Native checkpoint operation handles must not be exposed through Dart bindings.'
  Forbid-Text `
    -Path 'lib/src/features/secure_communication/infrastructure/native/secure_communication_native_bindings.dart' `
    -Text 'checkpoint_read_operation' `
    -Message 'Native checkpoint read handles must not be exposed through Dart bindings.'
  if (Test-Path -LiteralPath 'lib/src/ui/features/authenticator_v1/authenticator_v1_rollback_coordinator.dart') {
    Require-Text `
      -Path 'lib/src/ui/features/authenticator_v1/authenticator_v1_rollback_coordinator.dart' `
      -Text 'toolbox.crypto.otp.auth_rollback_unavailable_body' `
      -Message 'Authenticator v1 must disclose protected rollback-anchor limits in the UI.'
  } else {
    Require-Text `
      -Path $authenticatorPresentationUiPath `
      -Text 'toolbox.crypto.otp.auth_windows_rollback_anchor_boundary' `
      -Message 'Authenticator must disclose Windows DPAPI rollback-anchor limits in the UI.'
  }
  foreach ($windowsRollbackAnchorIntegrationTest in @(
      'Windows DPAPI anchor enforces bounded exact CAS persistence',
      'Windows DPAPI stores exact secure-communication checkpoint journals',
      'Windows Rust core owns the native checkpoint operation capability',
      'Windows DPAPI worker leaves the Flutter platform thread responsive',
      'Windows DPAPI slots fail closed on replay and corruption',
      'Windows DPAPI anchor rejects a reparse-point slot leaf',
      'Windows DPAPI anchor rejects a reparse-point pending leaf'
    )) {
    Require-Text `
      -Path 'integration_test/windows_rollback_anchor_test.dart' `
      -Text $windowsRollbackAnchorIntegrationTest `
      -Message "Windows rollback-anchor integration coverage is missing: $windowsRollbackAnchorIntegrationTest"
  }
  foreach ($windowsProcessProbeToken in @(
      'features = ["secure-communication-durable-provider"]',
      'secure-communication-windows-process-probe'
    )) {
    Require-Text `
      -Path 'verification/secure_communication_windows_process_probe/Cargo.toml' `
      -Text $windowsProcessProbeToken `
      -Message "Windows process-probe manifest invariant is missing: $windowsProcessProbeToken"
  }
  Require-Text `
    -Path 'verification/secure_communication_windows_process_probe/build.rs' `
    -Text 'rollback_anchor_store.cpp' `
    -Message 'Windows process probe must compile the production DPAPI store source.'
  Require-Text `
    -Path 'verification/secure_communication_windows_process_probe/build.rs' `
    -Text '.define("CVT_ROLLBACK_ANCHOR_PROCESS_PROBE", None)' `
    -Message 'Windows process fault injection must be explicitly enabled only by the probe build.'
  Require-Text `
    -Path $windowsRollbackAnchorStorePath `
    -Text '#ifdef CVT_ROLLBACK_ANCHOR_PROCESS_PROBE' `
    -Message 'Windows process fault injection must remain compile-gated in the production store source.'
  Forbid-Text `
    -Path 'windows/runner/CMakeLists.txt' `
    -Text 'CVT_ROLLBACK_ANCHOR_PROCESS_PROBE' `
    -Message 'The product Windows runner must never compile process fault injection.'
  foreach ($windowsProcessProbeEvidenceToken in @(
      'same_process_recovery=1',
      'cross_process_recovery=1',
      'crash-after-pending',
      'crash-before-promote',
      'crash-after-promote',
      'crash-direct-count-partial',
      'crash-direct-count-marker',
      'crash-direct-anchor-marker',
      'crash-direct-anchor-publish',
      'crash-pending-slot-open',
      'crash-pending-slot-partial',
      'crash-pending-slot-flush',
      'crash-pending-slot-rename',
      'crash-promote-slot-partial',
      'crash-promote-slot-flush',
      'crash-promote-slot-rename',
      'ClearUncommittedPending',
      'PromoteCommittedPending'
    )) {
    Require-Text `
      -Path 'verification/secure_communication_windows_process_probe/verify_process_matrix_windows_20260830.ps1' `
      -Text $windowsProcessProbeEvidenceToken `
      -Message "Windows process-level durable evidence is missing: $windowsProcessProbeEvidenceToken"
  }
  Require-Text `
    -Path 'verification/secure_communication_durable_provider_probe/evidence/verify_windows_20260830.ps1' `
    -Text 'windows-process-kill-matrix' `
    -Message 'Durable release evidence must execute the Windows process-kill matrix.'
  Require-Text `
    -Path 'verification/secure_communication_durable_provider_probe/evidence/verify_windows_20260830.ps1' `
    -Text 'windows-process-feature-audit' `
    -Message 'Durable release evidence must audit the active Windows process-probe feature graph.'
  foreach ($vaultSecurePendingToken in @(
      'if (await vaultUsesSecureFileHandle()) {',
      'vaultCreateAndWriteSecurePendingBytes(',
      'vaultOpenSecurePendingHandle(',
      'vaultSettleIncompleteSecureHandle(',
      'await pending.writer.write(chunk);',
      'await writer.finalize(expectedLength: writer.offset);',
      'vaultRenameSecureFinalizedNoReplace(',
      'vaultReleaseSecureFinalized(',
      'vaultCaptureSecureExisting(',
      'vaultCaptureSecureExistingMetadata(',
      'vaultRenameSecureCapturedNoReplace(',
      'vaultUnlinkSecureCaptured(',
      'vaultReleaseSecureCapture(',
      'vaultMoveSecureExistingNoReplace(',
      'useSecureMove: state.securePendingWriter != null',
      'final useSecureMove = await vaultUsesSecureFileHandle();',
      'await writer.abort();'
    )) {
    Require-RegexUnderPath `
      -Path $vaultFileStoreRoot `
      -Filter '*.dart' `
      -Pattern ([regex]::Escape($vaultSecurePendingToken)) `
      -Message "Password Vault secure pending-file integration is missing: $vaultSecurePendingToken"
  }
  foreach ($secureFileHandleTest in @(
      'capability negotiation uses an exact versioned schema',
      'capability and operation responses reject schema drift',
      'missing mobile plugin fails closed before opening a path',
      'unsupported platform path never invokes the native channel',
      'partial native progress is retained for exact settlement',
      'finalized rename is no-replace, identity-bound, and one-shot',
      'rename conflict retains its seal and indeterminate consumes it',
      'existing capture binds exact version and moves no-replace once',
      'existing capture version mismatch fails as conflict',
      'metadata capture permits empty files and unlinks one-shot',
      'indeterminate unlink consumes capture and is never retried',
      'supported-platform capability failure never falls back to Dart reopen',
      'supported store retries native conflict without Dart path fallback',
      'empty native failure aborts and removes the exact pending leaf',
      'partial native failure fsyncs and preserves the owned sidecar',
      'indeterminate native rename quarantines the committed candidate',
      'native no-replace conflict restores the exact displaced source',
      'changed source is rejected by native capture before displacement',
      'indeterminate source displacement restores exact source and stops commit',
      'authenticated recovery promotion uses captured no-replace moves',
      'recovery promotion conflict restores captured target exactly',
      'mobile delete uses SHA target and metadata sidecar captured unlinks',
      'indeterminate captured target unlink is surfaced without retry',
      'captured sidecar conflict preserves authenticated target',
      'mobile bulk sidecar purge retains exact target',
      'mobile single candidate purge uses exact SHA capture'
    )) {
    Require-RegexUnderPath `
      -Path 'test/toolbox_secure_file_handle' `
      -Filter '*.dart' `
      -Pattern ([regex]::Escape($secureFileHandleTest)) `
      -Message "Password Vault must retain secure file-handle coverage: $secureFileHandleTest"
  }
  Require-Text `
    -Path $vaultFileStoreContractsPath `
    -Text 'canonicalInventorySha256' `
    -Message 'Password Vault destructive scope must bind the exact canonical sidecar inventory.'
  Require-Text `
    -Path $vaultFileStoreDeletionPath `
    -Text 'required ToolboxPasswordVaultDeleteScope expectedScope' `
    -Message 'Password Vault deletion and purge must require the exact user-confirmed scope.'
  Require-Text `
    -Path $vaultFileStoreDeletionPath `
    -Text 'purgeRecoverySidecarsWithCas({' `
    -Message 'Password Vault must expose a bounded authenticated bulk sidecar purge for capacity recovery.'
  if (Test-Path -LiteralPath 'lib/src/ui/features/password_vault_v1/password_vault_v1_page.dart') {
    $vaultV1ManagementPath = 'lib/src/ui/features/password_vault_v1/password_vault_v1_page_records.dart'
    Require-Text `
      -Path $vaultV1ManagementPath `
      -Text 'passwordVaultV1Store.inspectDeleteScope(' `
      -Message 'Password Vault v1 UI must inspect the exact destructive scope before confirmation.'
    Require-Text `
      -Path $vaultV1ManagementPath `
      -Text 'passwordVaultV1ConfirmVaultDeletion(entry, scope)' `
      -Message 'Password Vault v1 UI confirmation must receive the authenticated destructive scope.'
    Require-Text `
      -Path $vaultV1ManagementPath `
      -Text 'passwordVaultV1Store.delete(' `
      -Message 'Password Vault v1 UI deletion must bind the authenticated scope.'
    Require-Text `
      -Path $vaultV1ManagementPath `
      -Text 'expectedScope: scope,' `
      -Message 'Password Vault v1 UI deletion must pass the exact authenticated scope.'
    Forbid-Text `
      -Path $vaultV1ManagementPath `
      -Text 'expectedSha256: sha256.convert(bytes).toString(),' `
      -Message 'Password Vault v1 deletion must not fall back to target-only SHA confirmation.'
    Require-Text `
      -Path 'test/password_vault_v1_store_test.dart' `
      -Text 'delete authenticates the exact v1 file version before removal' `
      -Message 'Password Vault v1 must retain exact-version deletion coverage.'
  } else {
    Require-Text `
      -Path $vaultDestructiveManagementPath `
      -Text 'passwordVaultFileStore.inspectDeleteScope(' `
      -Message 'Password Vault UI must inspect the exact destructive scope before confirmation.'
    Require-Text `
      -Path $vaultDestructiveManagementPath `
      -Text 'passwordVaultConfirmPasswordVaultCanonicalCopyRemoval(' `
      -Message 'Password Vault UI must explicitly confirm canonical recovery-copy removal.'
    Require-Text `
      -Path $vaultDestructiveManagementPath `
      -Text '.purgeRecoverySidecarsWithCas(' `
      -Message 'Password Vault UI must provide the authenticated recovery-sidecar purge path.'
    Forbid-Text `
      -Path $vaultDestructiveManagementPath `
      -Text 'expectedSha256: sha256.convert(bytes).toString(),' `
      -Message 'Password Vault deletion must not fall back to target-only SHA confirmation.'
  }
  Require-Text `
    -Path 'test/toolbox_password_vault_file_store/recovery_purge_tests.dart' `
    -Text 'new canonical residual fails before target deletion' `
    -Message 'Password Vault must retain a regression that residual sidecars preserve the target.'
  Require-Text `
    -Path 'test/toolbox_password_vault_file_store/deletion_tests.dart' `
    -Text 'repeated cancellation keeps writes available and allows batch purge' `
    -Message 'Password Vault must retain end-to-end coverage that recovery sidecars do not block writes and remain purgeable.'
  if (-not (Test-Path -LiteralPath 'lib/src/ui/features/password_vault_v1/password_vault_v1_page.dart')) {
    Require-Text `
      -Path 'test/toolbox_password_vault_canonical_copy_removal_dialog_test.dart' `
      -Text 'canonical-copy removal is explicit, scrollable, and 48dp on 375dp' `
      -Message 'Password Vault must retain mobile destructive-scope confirmation coverage.'
  }

  Require-Text `
    -Path 'macos/Runner/Release.entitlements' `
    -Text 'com.apple.security.files.user-selected.read-write' `
    -Message 'macOS release entitlement must permit user-selected files.'
  Require-Text `
    -Path 'macos/Runner/Release.entitlements' `
    -Text 'com.apple.security.network.client' `
    -Message 'macOS release entitlement must permit outbound network access.'
  Require-Text `
    -Path 'macos/Runner/Release.entitlements' `
    -Text 'com.apple.security.network.server' `
    -Message 'macOS release entitlement must permit inbound secure LAN and direct communication.'
  Forbid-Text `
    -Path 'macos/Runner/Release.entitlements' `
    -Text 'com.apple.security.cs.allow-jit' `
    -Message 'macOS release entitlements must not include debug-only JIT permissions.'

  Forbid-Text `
    -Path 'linux/runner/my_application.cc' `
    -Text 'G_APPLICATION_NON_UNIQUE' `
    -Message 'Linux runner must not explicitly permit multiple app instances.'
  Require-Text `
    -Path 'windows/runner/main.cpp' `
    -Text 'CreateMutexW' `
    -Message 'Windows runner must use a single-instance mutex.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'SHA256SUMS.txt' `
    -Message 'Release packaging must generate a SHA256 manifest.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'Release build failed for target' `
    -Message 'Release packaging must stop immediately when the build step fails.'
  Forbid-Text `
    -Path 'scripts/package_release.ps1' `
    -Text "-File', 'scripts/build_release.ps1" `
    -Message 'Release packaging must not spawn build_release.ps1 through a nested powershell.exe process.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'ChecksumSignaturePath' `
    -Message 'Release packaging must require a detached checksum signature.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'ChecksumSignaturePublicKeyPath' `
    -Message 'Release packaging must require a checksum signature public key.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'CVT_RELEASE_CHECKSUM_SIGNATURE_PUBLIC_KEY' `
    -Message 'Release packaging must support a checksum signature public key environment override.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'CVT_RELEASE_CHECKSUM_SIGNING_KEY_FINGERPRINT' `
    -Message 'Release packaging must support signing the generated manifest through a pinned GPG key.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text "'--detach-sign'" `
    -Message 'Release packaging must create a detached signature after generating the checksum manifest.'
  Require-PowerShellCommand `
    -Path 'scripts/package_release.ps1' `
    -Name 'New-DetachedChecksumSignature' `
    -Message 'Release packaging must invoke the controlled checksum signing path.'
  Require-PowerShellCommand `
    -Path 'scripts/package_release.ps1' `
    -Name 'Assert-PublisherTrustPreflight' `
    -Message 'Publisher trust tools and inputs must fail before an expensive release build.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'Assert-DetachedChecksumSignature' `
    -Message 'Release packaging must verify the detached checksum signature.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text '--verify' `
    -Message 'Release packaging must call gpg detached signature verification.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'SbomPath' `
    -Message 'Release packaging must require an SBOM artifact.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text '-SkipBuild is forbidden for publisher-authenticated releases' `
    -Message 'Publisher-authenticated releases must rebuild in the validated packaging invocation.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'Assert-CleanReleaseSource -ExpectedIdentity $sourceIdentity' `
    -Message 'Release packaging must bind validation and artifacts to one clean Git source identity.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text "schema = 'cipher-vault-toolbox-build-provenance-v1'" `
    -Message 'Release packaging must emit source, lockfile, and toolchain provenance.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text '$releaseArtifacts += $packagedSbomPath' `
    -Message 'The packaged SBOM must be covered by the signed SHA256 manifest.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text '$releaseArtifacts += $provenancePath' `
    -Message 'Build provenance must be covered by the signed SHA256 manifest.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'AllowUnsignedDevelopmentRelease' `
    -Message 'Unsigned release packages must require an explicit development override.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'Get-AuthenticodeSignature' `
    -Message 'Windows release packaging must verify Authenticode signatures.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'stapler validate' `
    -Message 'macOS release packaging must verify stapled notarization.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'apksigner' `
    -Message 'Android APK release packaging must verify APK signatures.'
  Require-Text `
    -Path 'scripts/package_release.ps1' `
    -Text 'jarsigner' `
    -Message 'Android App Bundle release packaging must verify AAB signatures.'
  Forbid-Text `
    -Path 'scripts/package_release.ps1' `
    -Text '-verify -strict -certs' `
    -Message 'Android App Bundle signature verification must not require a public CA trust chain.'
  Require-PowerShellCommand `
    -Path 'scripts/package_release.ps1' `
    -Name 'Get-AuthenticodeSignature' `
    -Message 'Windows release packaging must verify Authenticode signatures as executable code, not comments.'
  Require-PowerShellCommand `
    -Path 'scripts/package_release.ps1' `
    -Name 'Assert-AndroidApkSignature' `
    -Message 'Android APK release packaging must invoke APK signature verification.'
  Require-PowerShellCommand `
    -Path 'scripts/package_release.ps1' `
    -Name 'Assert-AndroidAppBundleSignature' `
    -Message 'Android App Bundle release packaging must invoke AAB signature verification.'
  Require-PowerShellCommand `
    -Path 'scripts/package_release.ps1' `
    -Name 'Assert-MacosNotarizedApp' `
    -Message 'macOS release packaging must invoke notarization verification.'
  Require-PowerShellCommand `
    -Path 'scripts/package_release.ps1' `
    -Name 'Assert-IosCodesign' `
    -Message 'iOS release packaging must invoke TeamIdentifier code-signature verification.'
  Require-PowerShellCommand `
    -Path 'scripts/package_release.ps1' `
    -Name 'Assert-LinuxChecksumOnlyTrustAccepted' `
    -Message 'Linux release packaging must explicitly acknowledge checksum-only publisher trust.'
  Require-PowerShellCommand `
    -Path 'scripts/package_release.ps1' `
    -Name 'Assert-DetachedChecksumSignature' `
    -Message 'Release packaging must invoke detached checksum signature verification.'
  Require-Text `
    -Path 'scripts/release_common.ps1' `
    -Text 'cvt.ps1' `
    -Message 'Platform release wrappers must delegate through scripts/cvt.ps1.'
  Require-Text `
    -Path 'scripts/release_common.ps1' `
    -Text "'release'" `
    -Message 'Platform release wrappers must invoke the release task.'
  Require-Text `
    -Path 'scripts/release_common.ps1' `
    -Text '@releaseParams' `
    -Message 'Platform release wrappers must use hashtable splatting for named cvt.ps1 parameters.'
  Require-Text `
    -Path 'scripts/release_common.ps1' `
    -Text 'ChecksumSignaturePublicKeyPath' `
    -Message 'Platform release wrappers must forward checksum public key configuration.'
  Require-Text `
    -Path 'scripts/release_common.ps1' `
    -Text 'ChecksumSigningKeyFingerprint' `
    -Message 'Platform release wrappers must forward controlled checksum signing configuration.'
  Require-Text `
    -Path 'scripts/release_common.ps1' `
    -Text 'if ($AllowUnsignedDevelopmentRelease)' `
    -Message 'Platform release wrappers must keep unsigned development packages explicit.'
  Forbid-Text `
    -Path 'scripts/release_common.ps1' `
    -Text '@argsList' `
    -Message 'Platform release wrappers must not pass cvt.ps1 named parameters through array splatting.'

  Require-ReleaseWrapper -Path 'scripts/release_windows.ps1' -Target 'windows'
  Require-ReleaseWrapper -Path 'scripts/release_android_apk.ps1' -Target 'android-apk'
  Require-ReleaseWrapper -Path 'scripts/release_android_appbundle.ps1' -Target 'android-appbundle'
  Require-Text `
    -Path 'scripts/release_android_apk.ps1' `
    -Text '-AllowUnsignedDevelopmentRelease:$false' `
    -Message 'Android APK release wrapper must always use the publisher-authenticated path.'
  Forbid-Text `
    -Path 'scripts/release_android_apk.ps1' `
    -Text '[switch]$TrustedRelease' `
    -Message 'Android APK release wrapper must not expose a redundant trust-mode switch.'
  Forbid-Text `
    -Path 'scripts/release_android_apk.ps1' `
    -Text '[switch]$AllowUnsignedDevelopmentRelease' `
    -Message 'Android APK release wrapper must not expose a development-package bypass.'
  Require-Text `
    -Path 'scripts/build_android_test_apk.ps1' `
    -Text '[string]$BuildMode =' `
    -Message 'Android device-test APK builds must use a non-release mode by default.'
  Require-PowerShellCommand `
    -Path 'scripts/build_android_test_apk.ps1' `
    -Name 'Assert-CvtAndroidApkSignatures' `
    -Message 'Android device-test APKs must be signature-verified before packaging.'
  Require-Text `
    -Path 'scripts/build_android_test_apk.ps1' `
    -Text "'--split-per-abi'" `
    -Message 'Android device-test APKs must default to optimized per-ABI artifacts.'
  Require-Text `
    -Path 'scripts/build_android_test_apk.ps1' `
    -Text 'DEVELOPMENT_BUILD.txt' `
    -Message 'Android device-test packages must carry an explicit non-release marker.'
  Require-Text `
    -Path 'scripts/release_android_apk.ps1' `
    -Text 'SplitAndroidApkPerAbi = (-not $UniversalApk)' `
    -Message 'Android publisher APKs must default to per-ABI artifacts.'
  Require-Text `
    -Path 'scripts/release_android_apk.ps1' `
    -Text 'split-debug-info' `
    -Message 'Android publisher APKs must separate Dart symbols from distributed artifacts.'
  Require-PowerShellAssignment `
    -Path 'scripts/release_android_appbundle.ps1' `
    -VariableName 'allowUnsignedPackage' `
    -ExpectedValue '$AllowUnsignedDevelopmentRelease' `
    -Message 'Android App Bundle wrapper must not default to unsigned development packages.'
  Require-PowerShellIfConditionText `
    -Path 'scripts/release_android_appbundle.ps1' `
    -RequiredText '(-not $TrustedRelease) -and (-not $AllowUnsignedDevelopmentRelease)' `
    -Message 'Android App Bundle wrapper must require either -TrustedRelease or -AllowUnsignedDevelopmentRelease.'
  Require-ReleaseWrapper -Path 'scripts/release_linux.ps1' -Target 'linux'
  Require-ReleaseWrapper -Path 'scripts/release_macos.ps1' -Target 'macos'
  Require-ReleaseWrapper -Path 'scripts/release_ios.ps1' -Target 'ios'

  if (Test-Path -LiteralPath 'lib/src/ui/features/authenticator_v1/authenticator_v1_page.dart') {
    foreach ($authenticatorV1ReleaseCheck in @(
        @{ Path = 'lib/src/ui/features/authenticator_v1/authenticator_v1_page.dart'; Text = 'Future<CryptoNativeCredentialHandle?> _promptCredential({' },
        @{ Path = 'lib/src/ui/features/authenticator_v1/authenticator_v1_rollback_coordinator.dart'; Text = 'namespace: ToolboxRollbackAnchorNamespace.authenticator' },
        @{ Path = 'lib/src/ui/features/authenticator_v1/authenticator_v1_rollback_coordinator.dart'; Text = 'ToolboxPasswordVaultRollbackVerdict.unavailable' },
        @{ Path = 'test/authenticator_v1_production_entry_test.dart'; Text = 'production Authenticator entry uses v1 and fails closed without native input' },
        @{ Path = 'test/authenticator_v1_hotp_commit_test.dart'; Text = 'HOTP handle is returned only after the increment is committed' },
        @{ Path = 'test/authenticated_lineage_rollback_namespace_test.dart'; Text = 'Password Vault and Authenticator use independent records and magic' }
      )) {
      Require-Text `
        -Path $authenticatorV1ReleaseCheck.Path `
        -Text $authenticatorV1ReleaseCheck.Text `
        -Message "Authenticator v1 release invariant is missing: $($authenticatorV1ReleaseCheck.Text)"
    }
    $authenticatorPersistenceSource = Remove-CStyleComments -Text (
      Read-TextFile -Path 'lib/src/ui/features/authenticator_v1/authenticator_v1_persistence_coordinator.dart'
    )
    if ($authenticatorPersistenceSource -notmatch 'final\s+encrypted\s*=\s*await\s+workspace\.session\s*\.serializeEncryptedContainerAsync\(\)\s*;') {
      throw 'Authenticator v1 must await serialization of the current workspace session before persistence.'
    }
  } else {
  # Authenticator backup pickers must preserve the exact interaction identity,
  # stage provider bytes before credential/KDF waits, and never collapse an
  # irreversible provider race into an ordinary cancellation.
  $authenticatorAccountsUi = Remove-CStyleComments -Text (
    Read-TextFile -Path $authenticatorAccountsUiPath
  )
  $authenticatorExportScope = Get-TextScopeBetween `
    -Text $authenticatorAccountsUi `
    -StartToken 'Future<void> authenticatorExportBackup() async {' `
    -EndToken 'void authenticatorUpdateState(VoidCallback action)' `
    -Message 'Authenticator backup export scope is missing.'
  foreach ($requiredAuthenticatorExportToken in @(
      'saveCryptoBytesPurposeBound(',
      "purpose: 'authenticator-backup-export'",
      'ToolboxPickerSaveOutcome.cancelledBeforeCommit',
      'ToolboxPickerSaveOutcome.indeterminate',
      'result.displayedName',
      'bytes.fillRange(0, bytes.length, 0)'
    )) {
    if (-not $authenticatorExportScope.Contains($requiredAuthenticatorExportToken)) {
      throw "Authenticator backup export is missing a typed save invariant: $requiredAuthenticatorExportToken"
    }
  }
  foreach ($forbiddenAuthenticatorExportToken in @(
      '_pickCryptoSavePath(',
      '_saveCryptoBytesWithFallback('
    )) {
    if ($authenticatorExportScope.Contains($forbiddenAuthenticatorExportToken)) {
      throw "Authenticator backup export restored a legacy save path: $forbiddenAuthenticatorExportToken"
    }
  }

  $authenticatorBackupImportUi = Remove-CStyleComments -Text (
    Read-TextFile -Path $authenticatorBackupImportUiPath
  )
  $authenticatorImportScope = Get-TextScopeBetween `
    -Text $authenticatorBackupImportUi `
    -StartToken 'Future<void> authenticatorImportBackup() async {' `
    -EndToken 'Future<void> authenticatorCommitStagedBackup({' `
    -Message 'Authenticator backup import scope is missing.'
  foreach ($requiredAuthenticatorImportToken in @(
      'pickCryptoFilePurposeBound(',
      "purpose: 'authenticator-backup-import'",
      '.stageProviderBytes<AuthenticatorImportStaging>(',
      'AuthenticatorImportStaging.create(',
      'flowCancellation.whenCancelled',
      'await stagedImport.dispose()'
    )) {
    if (-not $authenticatorImportScope.Contains($requiredAuthenticatorImportToken)) {
      throw "Authenticator backup import is missing a picker/staging invariant: $requiredAuthenticatorImportToken"
    }
  }
  $authenticatorPickerIndex = $authenticatorImportScope.IndexOf(
    'pickCryptoFilePurposeBound(',
    [StringComparison]::Ordinal
  )
  $authenticatorStagingIndex = $authenticatorImportScope.IndexOf(
    'AuthenticatorImportStaging.create(',
    [StringComparison]::Ordinal
  )
  $authenticatorPasswordIndex = $authenticatorImportScope.IndexOf(
    'authenticatorRequestImportPassword();',
    [StringComparison]::Ordinal
  )
  if (
    $authenticatorPickerIndex -lt 0 -or
    $authenticatorStagingIndex -le $authenticatorPickerIndex -or
    $authenticatorPasswordIndex -le $authenticatorStagingIndex
  ) {
    throw 'Authenticator import must purpose-bind the picker, stage ciphertext, wipe provider memory, and only then request the credential.'
  }
  $authenticatorBackupRecoveryCoordinator = Remove-CStyleComments -Text (
    Read-TextFile -Path $authenticatorBackupRecoveryCoordinatorPath
  )
  $authenticatorProviderStagingScope = Get-TextScopeBetween `
    -Text $authenticatorBackupRecoveryCoordinator `
    -StartToken 'Future<T> stageProviderBytes<T>({' `
    -EndToken 'Future<AuthenticatorImportPasswordOutcome> awaitImportPassword({' `
    -Message 'Authenticator provider staging scope is missing.'
  foreach ($requiredAuthenticatorStagingToken in @(
      'disposeRejectedStaging(staging)',
      'finally {',
      'providerBytes.fillRange(0, providerBytes.length, 0)'
    )) {
    if (-not $authenticatorProviderStagingScope.Contains($requiredAuthenticatorStagingToken)) {
      throw "Authenticator provider staging is missing a cleanup invariant: $requiredAuthenticatorStagingToken"
    }
  }
  foreach ($authenticatorPickerTest in @(
      'Authenticator import adopts inactive picker only after resume',
      'hidden boundary wipes and rejects late Authenticator import',
      'second Authenticator import atomically replaces first picker',
      'Authenticator picker timeout is bounded and wipes late bytes'
    )) {
    Require-Text `
      -Path 'test/toolbox_authenticator_picker_interaction_test.dart' `
      -Text $authenticatorPickerTest `
      -Message "Authenticator must retain picker regression coverage: $authenticatorPickerTest"
  }

  $authenticatorTrustChecks = @(
    @{ Path = $authenticatorBaseUiPath; Text = 'continueWithoutTrust' },
    @{ Path = $authenticatorBaseUiPath; Text = 'freshnessUnavailable' },
    @{ Path = $authenticatorBaseUiPath; Text = 'platformUnsupported' },
    @{ Path = $authenticatorTrustUiPath; Text = 'authenticatorAuthorizeHighImpactAction()' }
  )
  foreach ($authenticatorTrustCheck in $authenticatorTrustChecks) {
    Require-Text `
      -Path $authenticatorTrustCheck.Path `
      -Text $authenticatorTrustCheck.Text `
      -Message "Authenticator rollback trust state is missing: $($authenticatorTrustCheck.Text)"
  }
  $authenticatorTrustDialogsPath = 'lib/src/ui/features/authenticator/authenticator_trust_dialogs.dart'
  foreach ($authenticatorTrustDialogToken in @(
      'authenticator_repository_untrusted_banner',
      'authenticator_untrusted_high_impact_dialog'
    )) {
    Require-Text `
      -Path $authenticatorTrustDialogsPath `
      -Text $authenticatorTrustDialogToken `
      -Message "Authenticator rollback trust dialog is missing: $authenticatorTrustDialogToken"
  }
  foreach ($authenticatorTrustTest in @(
      'desktop unsupported confirmation rejects implicit pop and late continue',
      '375dp unsupported session keeps a banner and confirms every action attempt',
      'mobile continue-without-trust retains the reviewed replacement verdict',
      'mobile secure-store failure stays freshness unavailable rather than trusted',
      'trusted session does not show or invoke the risk guard'
    )) {
    Require-Text `
      -Path 'test/toolbox_authenticator_rollback_open_policy_test.dart' `
      -Text $authenticatorTrustTest `
      -Message "Authenticator must retain persistent trust-state coverage: $authenticatorTrustTest"
  }

  $authenticatorAnchorPath = 'lib/src/services/toolbox_authenticator_rollback_anchor.dart'
  foreach ($authenticatorAnchorToken in @(
      "'CVT/Authenticator/rollback-anchor/identity/v1'",
      "'CVT/Authenticator/rollback-anchor/active-installation-slot/v1'",
      'static const int persistentRecordBytes = 136',
      "ascii.encode('CVTAA001')",
      'Future<ToolboxAuthenticatorRollbackAnchorResult> check(',
      'Future<ToolboxAuthenticatorRollbackAnchorResult> checkAndAdvance(',
      'replaceAfterExplicitAuthorization(',
      'expectedTrustedAnchor'
    )) {
    Require-Text `
      -Path $authenticatorAnchorPath `
      -Text $authenticatorAnchorToken `
      -Message "Authenticator rollback anchor format/CAS invariant is missing: $authenticatorAnchorToken"
  }
  foreach ($authenticatorAnchorTest in @(
      'fixed record and slot do not expose raw repository/view/parent ids',
      'writes a direct successor but never auto-writes unsafe verdicts',
      'CAS conflict rereads and cannot overwrite the competing state',
      'explicit rebuild is exact-CAS scoped and separate from normal advance',
      'malformed, platform failure, and total timeout fail unavailable',
      'an old authenticated file resurrects a deleted seed and rewinds HOTP',
      'a committed direct successor recovers the pre-anchor crash window',
      'explicit replacement cannot overwrite a concurrent direct successor'
    )) {
    $authenticatorAnchorTestPath = if (
      $authenticatorAnchorTest -in @(
        'an old authenticated file resurrects a deleted seed and rewinds HOTP',
        'a committed direct successor recovers the pre-anchor crash window',
        'explicit replacement cannot overwrite a concurrent direct successor'
      )
    ) {
      'test/toolbox_authenticator_rollback_integration_test.dart'
    } else {
      'test/toolbox_authenticator_rollback_anchor_test.dart'
    }
    Require-Text `
      -Path $authenticatorAnchorTestPath `
      -Text $authenticatorAnchorTest `
      -Message "Authenticator must retain rollback-anchor coverage: $authenticatorAnchorTest"
  }
  }

  # Shared temporary leases are security boundaries for plaintext/ciphertext
  # staging. Their one-byte marker must never be written through a truncating
  # path reopen after an exclusive create.
  $tempSessionStorePath = 'lib/src/services/toolbox_crypto_temp_session_store.dart'
  Forbid-Text `
    -Path $tempSessionStorePath `
    -Text 'leaseFile.writeAsBytes' `
    -Message 'Temporary session leases must not write their marker through a raced path reopen.'
  foreach ($tempSessionLeaseToken in @(
      'leaseFile.create(exclusive: true)',
      'leaseFile.open(mode: FileMode.append)',
      'await handle.length() != 0',
      'await handle.position() != 0',
      'await handle.writeByte(1)',
      'followLinks: false',
      '_deleteRejectedNewSession('
    )) {
    Require-Text `
      -Path $tempSessionStorePath `
      -Text $tempSessionLeaseToken `
      -Message "Temporary session lease hardening is missing: $tempSessionLeaseToken"
  }
  Require-Text `
    -Path 'test/toolbox_crypto_temp_session_store_test.dart' `
    -Text 'lease create-to-open symlink race fails without touching victim' `
    -Message 'Temporary session leases must retain a real non-empty symlink-victim regression.'

  # Steganography exports share one typed, purpose-bound save path. Reintroducing
  # a page-local direct writer would bypass provider commit semantics and the
  # transactional desktop writer.
  Forbid-TextUnderPath `
    -Path $steganographyUiRoot `
    -Filter $steganographyUiFilter `
    -Text 'writeAsBytes(' `
    -Message 'Steganography exports must not restore path-based direct writes.'
  foreach ($stegoSaveToken in @(
      'steganographySaveStegoBytesPurposeBound(',
      'saveCryptoBytesPurposeBound(',
      "'steganography-key-file-export'",
      "'steganography-text-carrier-export'",
      "'steganography-file-carrier-export'",
      "'steganography-revealed-file-export'",
      "'steganography-fingerprint-export'",
      'ToolboxPickerSaveOutcome.cancelledBeforeCommit',
      'ToolboxPickerSaveOutcome.indeterminate',
      'result.displayedName'
    )) {
    Require-RegexUnderPath `
      -Path $steganographyUiRoot `
      -Filter $steganographyUiFilter `
      -Pattern ([regex]::Escape($stegoSaveToken)) `
      -Message "Steganography typed save hardening is missing: $stegoSaveToken"
  }
  foreach ($stegoSaveTest in @(
      'desktop Stego save exposes basename and wipes export copy',
      'mobile Stego save timeout is indeterminate and wipes submitted copy',
      'hidden boundary rejects a late desktop Stego save path',
      'second Stego save replaces the first without stale adoption'
    )) {
    Require-Text `
      -Path 'test/toolbox_steganography_save_interaction_test.dart' `
      -Text $stegoSaveTest `
      -Message "Steganography must retain save interaction coverage: $stegoSaveTest"
  }

  # Every Steganography open path must bind the provider result to one picker
  # purpose. A direct page-local picker would permit reset/replacement races and
  # bypass the shared metadata, deadline, provider-read, and wipe contract.
  foreach ($directOpenPicker in @('FilePicker.platform.pickFiles(', 'FilePicker.pickFiles(')) {
    Forbid-TextUnderPath `
      -Path $steganographyUiRoot `
      -Filter $steganographyUiFilter `
      -Text $directOpenPicker `
      -Message 'Steganography open paths must not restore direct platform pickers.'
  }
  foreach ($stegoOpenToken in @(
      'steganographyPickStegoFilePurposeBound(',
      'pickCryptoFilePurposeBound(',
      'pickCryptoKeyFileInputs(',
      "purpose: 'steganography-key-files'",
      '''steganography-media-${mediaKind.name}''',
      "purpose: 'steganography-secret-file'",
      "purpose: 'steganography-cover-file'",
      "purpose: 'steganography-hash-file'",
      "purpose: 'steganography-fingerprint-import'",
      'steganographyOpenPickerCoordinator.updateLifecycle(',
      'steganographyOpenPickerCoordinator.updateViewFocused(',
      'steganographyOpenPickerCoordinator.reset()',
      'steganographyOpenPickerCoordinator.dispose()'
    )) {
    Require-RegexUnderPath `
      -Path $steganographyUiRoot `
      -Filter $steganographyUiFilter `
      -Pattern ([regex]::Escape($stegoOpenToken)) `
      -Message "Steganography purpose-bound open hardening is missing: $stegoOpenToken"
  }
  foreach ($stegoOpenTest in @(
      'Stego adopts an inactive media picker only after resume and refocus',
      'Stego reset revokes and wipes a late media picker result',
      'second Stego media picker wins and wipes the stale result',
      'Stego key-file picker adopts multiple bounded provider files',
      'Stego rejects hostile metadata before reading provider bytes',
      'Stego picker timeout wipes its eventual late result'
    )) {
    Require-RegexUnderPath `
      -Path 'test/toolbox_steganography_picker_interaction' `
      -Filter '*.dart' `
      -Pattern ([regex]::Escape($stegoOpenTest)) `
      -Message "Steganography must retain open-picker coverage: $stegoOpenTest"
  }

  # Image Capacity must not accept a provider descriptor outside the exact
  # current picker capability or subscribe to a redundant hostile stream.
  foreach ($imagePickerToken in @(
      'runPurposeBoundCryptoOpenPicker<ImageUpscalePickedProduct>',
      "purpose: 'image-capacity-source'"
    )) {
    Require-Text `
      -Path $imageUpscalePickerUiPath `
      -Text $imagePickerToken `
      -Message "Image Capacity picker hardening is missing: $imagePickerToken"
  }
  Require-Text `
    -Path $imageUpscaleBaseUiPath `
    -Text 'imageCapacityPickerCoordinator' `
    -Message 'Image Capacity must retain one owned picker coordinator.'
  foreach ($imagePickerLifecycleToken in @(
      'cryptoPickerHostLifecycle(state)',
      'imageCapacityPickerCoordinator.updateViewFocused(',
      'imageCapacityPickerCoordinator.reset()',
      'imageCapacityPickerCoordinator.dispose()'
    )) {
    Require-Text `
      -Path $imageUpscaleLifecycleUiPath `
      -Text $imagePickerLifecycleToken `
      -Message "Image Capacity picker lifecycle hardening is missing: $imagePickerLifecycleToken"
  }
  foreach ($imagePickerTest in @(
      'Image Capacity adopts inactive picker only after resume and refocus',
      'hidden boundary rejects and wipes a late Image Capacity result',
      'Image Capacity reset revokes the pending picker identity',
      'second picker wins and resident bytes suppress a hostile stream source',
      'hostile image metadata is rejected before provider reads',
      'Image Capacity picker timeout is bounded and wipes late bytes'
    )) {
    Require-Text `
      -Path 'test/toolbox_image_capacity_picker_interaction_test.dart' `
      -Text $imagePickerTest `
      -Message "Image Capacity must retain picker interaction coverage: $imagePickerTest"
  }
  foreach ($imageSavePlanningToken in @(
      'buildImageCapacitySaveWorkSpec(',
      'imageCapacitySaveTransientCopyCount = 3'
    )) {
    Require-Text `
      -Path $imageUpscaleContractsUiPath `
      -Text $imageSavePlanningToken `
      -Message "Image Capacity save planning is missing: $imageSavePlanningToken"
  }
  foreach ($imageSaveToken in @(
      "purpose: 'image-capacity-upscaled-result-export'",
      'pickerForTesting: widget.savePickerForTesting',
      'localSaveForTesting: widget.localSaveForTesting',
      'platformWritesBytesForTesting:',
      'webDownloadForTesting: widget.webDownloadForTesting',
      'pickerTimeout: widget.savePickerTimeoutForTesting',
      'adoptionTimeout: widget.saveAdoptionTimeoutForTesting',
      'final exportBytes = Uint8List.fromList(result);',
      'wipeCryptoBytes(exportBytes);',
      'onSaveExportCopyCreated'
    )) {
    Require-Text `
      -Path $imageUpscaleSaveUiPath `
      -Text $imageSaveToken `
      -Message "Image Capacity typed save hardening is missing: $imageSaveToken"
  }
  foreach ($imageSaveForbiddenToken in @(
      'ImageUpscaleSaveForTesting',
      'saverForTesting',
      'FilePicker.platform.saveFile(',
      'FilePicker.saveFile('
    )) {
    Forbid-TextUnderPath `
      -Path $imageUpscaleUiRoot `
      -Filter '*.dart' `
      -Text $imageSaveForbiddenToken `
      -Message "Image Capacity must not restore a legacy save bypass: $imageSaveForbiddenToken"
  }
  foreach ($imageSaveTest in @(
      'desktop Image Capacity save exposes basename and wipes export copy',
      'mobile Image Capacity save timeout is indeterminate and wipes submitted copy',
      'Image Capacity save adopts inactive picker only after resume and refocus',
      'hidden boundary makes Image Capacity provider save indeterminate and isolates late result',
      'second Image Capacity save replaces the first and isolates its late error',
      'Image Capacity reset revokes queued save before export copy admission'
    )) {
    Require-Text `
      -Path 'test/toolbox_image_capacity_save_interaction_test.dart' `
      -Text $imageSaveTest `
      -Message "Image Capacity must retain save interaction coverage: $imageSaveTest"
  }

  # Hash Check retains a stream/path capability instead of materializing the
  # whole file during selection, but the descriptor still belongs to one
  # purpose-bound picker identity and hostile resident bytes must be wiped.
  $hashCheckBaseUiPath = Join-Path $hashCheckUiRoot 'hash_check_page_base.dart'
  $hashCheckLifecycleUiPath = Join-Path $hashCheckUiRoot 'hash_check_page_lifecycle.dart'
  $hashCheckPickerUiPath = Join-Path $hashCheckUiRoot 'hash_check_page_picker.dart'
  $hashCheckPickerSupportPath = Join-Path $hashCheckUiRoot 'hash_check_picker_support.dart'
  $hashCheckSessionUiPath = Join-Path $hashCheckUiRoot 'hash_check_page_session.dart'
  foreach ($hashPickerExpectation in @(
      @($hashCheckBaseUiPath, 'hashCheckFilePickerCoordinator ='),
      @($hashCheckPickerUiPath, 'runPurposeBoundCryptoOpenPicker<HashPickedFile>('),
      @($hashCheckPickerUiPath, "purpose: 'hash-check-source-file'"),
      @($hashCheckPickerUiPath, 'pickerTimeout: widget.pickerTimeoutForTesting'),
      @($hashCheckLifecycleUiPath, 'hashCheckFilePickerCoordinator.updateLifecycle('),
      @($hashCheckLifecycleUiPath, 'hashCheckFilePickerCoordinator.updateViewFocused('),
      @($hashCheckSessionUiPath, 'hashCheckFilePickerCoordinator.reset()'),
      @($hashCheckLifecycleUiPath, 'hashCheckFilePickerCoordinator.dispose()'),
      @($hashCheckContractsUiPath, 'ToolboxCryptoService.validateKeyFileNameResource(file.name);'),
      @($hashCheckContractsUiPath, 'validateCryptoProviderPathResource(file.path);'),
      @($hashCheckContractsUiPath, 'wipeCryptoPlatformFileBytes(file);')
    )) {
    Require-Text `
      -Path $hashPickerExpectation[0] `
      -Text $hashPickerExpectation[1] `
      -Message "Hash Check purpose-bound picker hardening is missing: $($hashPickerExpectation[1])"
  }
  Forbid-Text `
    -Path $hashCheckPickerSupportPath `
    -Text 'withData: true' `
    -Message 'Hash Check must not request a provider whole-file copy during selection.'
  foreach ($hashPickerTest in @(
      'Hash Check adopts inactive picker only after resume and refocus',
      'second Hash Check picker wins and wipes stale resident bytes',
      'hidden boundary rejects and wipes late Hash Check result',
      'Hash Check rejects hostile metadata before retaining provider sources',
      'Hash Check picker timeout is bounded and wipes late bytes'
    )) {
    Require-Text `
      -Path 'test/toolbox_hash_picker_interaction_test.dart' `
      -Text $hashPickerTest `
      -Message "Hash Check must retain picker interaction coverage: $hashPickerTest"
  }

  # VeraCrypt container, key-file, and create-source descriptors must cross one
  # non-reusable open capability. Exactly three platform calls are allowed: the
  # centralized single-file, create-source, and management helper bodies below.
  $veraCryptOpenPickerCallCount = 0
  foreach ($veraCryptUiFile in Get-ChildItem -Path $veraCryptUiRoot -Recurse -File -Filter '*.dart') {
    $veraCryptOpenPickerCallCount += ([regex]::Matches(
        (Read-TextFile -Path $veraCryptUiFile.FullName),
        '\bFilePicker\s*\.\s*(?:platform\s*\.\s*)?pickFiles\s*\('
      )).Count
  }
  if ($veraCryptOpenPickerCallCount -ne 3) {
    throw "VeraCrypt must retain exactly three centralized platform open-picker calls; found $veraCryptOpenPickerCallCount."
  }
  $veraCryptOpenChecks = @(
    @{ Path = $veraCryptSourcePickerUiPath; Text = 'pickVeraCryptOpenFilePurposeBound(' },
    @{ Path = $veraCryptSourcePickerUiPath; Text = 'pickVeraCryptCreateSourcesPurposeBound(' },
    @{ Path = $veraCryptManagementPickerUiPath; Text = 'pickVeraCryptManagementFilesPurposeBound({' },
    @{ Path = $veraCryptSourcePickerUiPath; Text = 'runPurposeBoundCryptoOpenPicker<VeraCryptOpenFileDescriptor>(' },
    @{ Path = $veraCryptSourcePickerUiPath; Text = 'runPurposeBoundCryptoOpenPicker<VeraCryptCreateSourceSelection>(' },
    @{ Path = $veraCryptManagementPickerUiPath; Text = 'runPurposeBoundCryptoOpenPicker<List<VeraCryptManagementPickedFile>>(' },
    @{ Path = $veraCryptSelectionUiPath; Text = "purpose: 'veracrypt-container-open'" },
    @{ Path = $veraCryptKeyFileUiPath; Text = "'veracrypt-key-file-open'" },
    @{ Path = $veraCryptKeyFileUiPath; Text = "'veracrypt-hidden-create-key-file-open'" },
    @{ Path = $veraCryptSelectionUiPath; Text = "'veracrypt-create-source-open'" },
    @{ Path = $veraCryptSelectionUiPath; Text = "'veracrypt-hidden-create-source-open'" },
    @{ Path = $veraCryptSourcePickerUiPath; Text = 'withData: false' },
    @{ Path = $veraCryptSourcePickerUiPath; Text = 'withReadStream: false' },
    @{ Path = $veraCryptManagementPickerUiPath; Text = 'withData: false' },
    @{ Path = $veraCryptManagementPickerUiPath; Text = 'withReadStream: false' },
    @{ Path = $veraCryptSourcePickerUiPath; Text = 'FileSystemEntity.type(absolutePath, followLinks: false)' },
    @{ Path = $veraCryptSourcePickerUiPath; Text = 'File(absolutePath).length()' },
    @{ Path = $veraCryptSourcePickerUiPath; Text = 'ToolboxCryptoService.validateKeyFileNameResource(file.name)' },
    @{ Path = $veraCryptLifecycleUiPath; Text = 'veraCryptOpenPickerCoordinator.updateLifecycle(' },
    @{ Path = $veraCryptLifecycleUiPath; Text = 'veraCryptOpenPickerCoordinator.updateViewFocused(' },
    @{ Path = $veraCryptSensitiveLifecycleUiPath; Text = 'veraCryptOpenPickerTrustEpoch' },
    @{ Path = $veraCryptSensitiveLifecycleUiPath; Text = 'veraCryptCancelOpenPickerInteraction()' },
    @{ Path = $veraCryptLifecycleUiPath; Text = 'veraCryptOpenPickerCoordinator.dispose()' },
    @{ Path = $veraCryptSelectionUiPath; Text = 'on ToolboxSecurityWorkCancelledException' }
  )
  foreach ($veraCryptOpenCheck in $veraCryptOpenChecks) {
    Require-Text `
      -Path $veraCryptOpenCheck.Path `
      -Text $veraCryptOpenCheck.Text `
      -Message "VeraCrypt purpose-bound open hardening is missing: $($veraCryptOpenCheck.Text)"
  }
  foreach ($veraCryptOpenTest in @(
      'VeraCrypt container picker waits for resume and refocus before adoption',
      'second VeraCrypt picker wins over a stale provider error',
      'hidden boundary rejects a late VeraCrypt container result',
      'VeraCrypt rejects hostile names before filesystem metadata I/O',
      'VeraCrypt picker timeout is bounded and wipes a late result',
      'VeraCrypt key file selection can be explicitly cleared',
      'VeraCrypt create source picker adopts multiple path descriptors',
      'VeraCrypt create source count is rejected before path adoption',
      'VeraCrypt create source rejects relative and changed paths'
    )) {
    Require-Text `
      -Path 'test/toolbox_veracrypt_picker_interaction_test.dart' `
      -Text $veraCryptOpenTest `
      -Message "VeraCrypt must retain open-picker coverage: $veraCryptOpenTest"
  }

  # VeraCrypt create and provider FAT export use the owned-byte save protocol.
  # Desktop FAT export remains path-only and streams verified chunks directly
  # into a no-overwrite transaction after the picker capability is adopted.
  foreach ($veraCryptForbiddenSaveToken in @(
      'writeAsBytes(',
      'FilePicker.platform.saveFile(',
      'FilePicker.saveFile(',
      '_cryptoSavePathWasCancelled('
    )) {
    Forbid-TextUnderPath `
      -Path $veraCryptUiRoot `
      -Filter '*.dart' `
      -Text $veraCryptForbiddenSaveToken `
      -Message "VeraCrypt modular UI must not bypass typed save handling: $veraCryptForbiddenSaveToken"
    Forbid-Text `
      -Path $veraCryptUiFacadePath `
      -Text $veraCryptForbiddenSaveToken `
      -Message "VeraCrypt facade must not bypass typed save handling: $veraCryptForbiddenSaveToken"
  }
  $veraCryptSaveChecks = @(
    @{ Path = $veraCryptOutputExportUiPath; Text = 'saveCryptoBytesPurposeBound(' },
    @{ Path = $veraCryptOutputExportUiPath; Text = 'pickCryptoSavePathPurposeBound(' },
    @{ Path = $veraCryptOutputExportUiPath; Text = 'resolveVeraCryptNativeFatExportDestination(' },
    @{ Path = $veraCryptLifecycleUiPath; Text = 'veraCryptSavePickerCoordinator' },
    @{ Path = $veraCryptCreationUiPath; Text = "purpose: 'veracrypt-create-container-save'" },
    @{ Path = $veraCryptExportUiPath; Text = "purpose: 'veracrypt-fat-provider-export'" },
    @{ Path = $veraCryptExportUiPath; Text = "purpose: 'veracrypt-fat-native-export'" },
    @{ Path = $veraCryptCreationUiPath; Text = 'ToolboxPickerSaveOutcome.cancelledBeforeCommit' },
    @{ Path = $veraCryptCreationUiPath; Text = 'ToolboxPickerSaveOutcome.indeterminate' },
    @{ Path = $veraCryptExportUiPath; Text = 'ToolboxPickerSaveOutcome.cancelledBeforeCommit' },
    @{ Path = $veraCryptExportUiPath; Text = 'ToolboxPickerSaveOutcome.indeterminate' },
    @{ Path = $veraCryptOutputExportUiPath; Text = 'ToolboxPickerSavePathOutcome.cancelledBeforeCommit' },
    @{ Path = $veraCryptOutputExportUiPath; Text = 'ToolboxPickerSavePathOutcome.fallbackRequired' },
    @{ Path = $veraCryptOutputExportUiPath; Text = 'path.isAbsolute(selectedPath)' },
    @{ Path = $veraCryptOutputExportUiPath; Text = 'FileSystemEntity.type(' },
    @{ Path = $veraCryptOutputExportUiPath; Text = 'followLinks: false' },
    @{ Path = $veraCryptOutputExportUiPath; Text = 'wipeSensitiveListBestEffort(ownedBytes);' },
    @{ Path = $veraCryptExportUiPath; Text = 'sameVeraCryptExportPath(sourcePath, destination.path)' }
  )
  foreach ($veraCryptSaveCheck in $veraCryptSaveChecks) {
    Require-Text `
      -Path $veraCryptSaveCheck.Path `
      -Text $veraCryptSaveCheck.Text `
      -Message "VeraCrypt typed save hardening is missing: $($veraCryptSaveCheck.Text)"
  }
  foreach ($veraCryptSaveTest in @(
      'VeraCrypt desktop save commits transactionally, exposes basename',
      'VeraCrypt inactive and unfocused picker waits for the same host',
      'VeraCrypt mobile provider timeout is indeterminate',
      'VeraCrypt provider adoption timeout is indeterminate while inactive',
      'VeraCrypt second save replaces and wipes the first interaction',
      'VeraCrypt path-only FAT export waits for resume and refocus',
      'VeraCrypt path-only FAT export rejects a late hidden picker path',
      'VeraCrypt path-only FAT export uses a unique app-owned fallback',
      'VeraCrypt path-only FAT export keeps cancellation distinct from fallback',
      'VeraCrypt create actions remain usable at 375dp and 48dp'
    )) {
    Require-Text `
      -Path 'test/toolbox_veracrypt_save_interaction_test.dart' `
      -Text $veraCryptSaveTest `
      -Message "VeraCrypt must retain save interaction coverage: $veraCryptSaveTest"
  }

  # Audio source providers and local fallbacks must be bounded independently
  # of native/plugin cooperation and must never allocate an unbounded file.
  $audioSourceFacadePath = 'lib/src/services/audio_player_source_helper.dart'
  $audioSourcePolicyPath = 'lib/src/services/audio_player_source/audio_player_source_deadline_policy.dart'
  $audioSourceDeadlinePath = 'lib/src/services/audio_player_source/audio_player_source_deadline_runner.dart'
  $audioSourceStrategyPath = 'lib/src/services/audio_player_source/audio_player_source_strategy_runner.dart'
  $audioSourceReaderPath = 'lib/src/services/audio_player_source/audio_player_local_file_reader.dart'
  $audioSourceSetterPath = 'lib/src/services/audio_player_source/audio_player_local_source_setter.dart'
  Forbid-Text `
    -Path $audioSourceReaderPath `
    -Text 'readAsBytes(' `
    -Message 'Audio source fallback must retain its bounded streaming reader.'
  foreach ($audioSourceCheck in @(
      @{
        Path = $audioSourceFacadePath
        Text = 'maximumInMemoryAudioBytes ='
      },
      @{
        Path = $audioSourcePolicyPath
        Text = 'audioPlayerMaximumInMemoryAudioBytes = 32 * 1024 * 1024'
      },
      @{
        Path = $audioSourcePolicyPath
        Text = 'final class AudioPlayerSourceDeadlinePolicy'
      },
      @{
        Path = $audioSourceDeadlinePath
        Text = 'runProviderStages('
      },
      @{
        Path = $audioSourceStrategyPath
        Text = 'Future<void> attempt('
      },
      @{
        Path = $audioSourceReaderPath
        Text = 'FileSystemEntity.type(file.path, followLinks: false)'
      },
      @{
        Path = $audioSourceReaderPath
        Text = 'operationCancellation.whenCancelled'
      },
      @{
        Path = $audioSourceSetterPath
        Text = 'cancelPlatformSourceSet('
      }
    )) {
    Require-Text `
      -Path $audioSourceCheck.Path `
      -Text $audioSourceCheck.Text `
      -Message "Audio source deadline/read hardening is missing: $($audioSourceCheck.Text)"
  }
  foreach ($audioSourceTest in @(
      'creation wait has a deadline and invokes direct cancellation',
      'late platform error is absorbed after timeout',
      'hung cancellation barrier remains bounded before fallback',
      'strategy total deadline spans all fallback attempts',
      'rejects declared oversize before opening the stream',
      'rejects a post-metadata symlink replacement',
      'idle read timeout directly cancels its stream subscription',
      'external cancellation stops an active file stream'
    )) {
    Require-Text `
      -Path 'test/audio_player_source_helper_test.dart' `
      -Text $audioSourceTest `
      -Message "Audio source helper must retain hostile-provider coverage: $audioSourceTest"
  }

  $audioTempSessionPath = 'lib/src/services/audio_player_temp_store/audio_player_temp_session_manager.dart'
  $audioTempWriterPath = 'lib/src/services/audio_player_temp_store/audio_player_temp_file_writer.dart'
  $audioTempFileSystemPath = 'lib/src/services/audio_player_temp_store/audio_player_temp_file_system.dart'
  foreach ($audioTempStoreCheck in @(
      @{
        Path = $audioTempSessionPath
        Text = 'create(exclusive: true)'
      },
      @{
        Path = $audioTempSessionPath
        Text = 'open(mode: FileMode.append)'
      },
      @{
        Path = $audioTempWriterPath
        Text = 'create(exclusive: true)'
      },
      @{
        Path = $audioTempWriterPath
        Text = 'open(mode: FileMode.append)'
      },
      @{
        Path = $audioTempFileSystemPath
        Text = 'followLinks: false'
      },
      @{
        Path = $audioTempFileSystemPath
        Text = 'await handle.length()'
      },
      @{
        Path = $audioTempFileSystemPath
        Text = 'await handle.position()'
      }
    )) {
    Require-Text `
      -Path $audioTempStoreCheck.Path `
      -Text $audioTempStoreCheck.Text `
      -Message "Audio temporary store hardening is missing: $($audioTempStoreCheck.Text)"
  }
  foreach ($audioTempStoreTest in @(
      'lease replacement link fails closed without modifying its victim',
      'partial replacement link fails closed without modifying its victim'
    )) {
    Require-Text `
      -Path 'test/audio_player_temp_store_test.dart' `
      -Text $audioTempStoreTest `
      -Message "Audio temporary store must retain symlink-victim coverage: $audioTempStoreTest"
  }
