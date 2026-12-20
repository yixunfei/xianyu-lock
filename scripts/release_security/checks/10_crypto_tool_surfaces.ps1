# Crypto tool UI, picker, persistence, and content-media checks.

  $contentMediaUiRoot = 'lib/src/ui/features/content_media'
  $contentMediaAudioUiPath = Join-Path $contentMediaUiRoot 'content_media_page_audio.dart'
  $contentMediaDamageShareUiPath = Join-Path $contentMediaUiRoot 'content_media_page_damage_share.dart'
  $contentMediaDecodeUiPath = Join-Path $contentMediaUiRoot 'content_media_page_decode.dart'
  $contentMediaEncodeUiPath = Join-Path $contentMediaUiRoot 'content_media_page_encode.dart'
  $contentMediaIngressUiPath = Join-Path $contentMediaUiRoot 'content_media_page_ingress.dart'
  $contentMediaLifecycleUiPath = Join-Path $contentMediaUiRoot 'content_media_page_lifecycle.dart'
  $contentMediaOutputUiPath = Join-Path $contentMediaUiRoot 'content_media_page_output.dart'
  $contentMediaOutputExportUiPath = Join-Path $contentMediaUiRoot 'content_media_output_export.dart'
  $contentMediaPickerUiPath = Join-Path $contentMediaUiRoot 'content_media_page_picker.dart'
  $contentMediaSessionUiPath = Join-Path $contentMediaUiRoot 'content_media_page_session.dart'
  $contentMediaSourceManagementUiPath = Join-Path $contentMediaUiRoot 'content_media_page_source_management.dart'
  $contentMediaStageOverviewUiPath = Join-Path $contentMediaUiRoot 'content_media_page_stage_overview.dart'
  $contentMediaCodecRoot = 'lib/src/features/content_media/infrastructure/codec'
  $contentMediaDecodePath = Join-Path $contentMediaCodecRoot 'content_media_decode.dart'
  $contentMediaEnvelopePath = Join-Path $contentMediaCodecRoot 'content_media_envelope_codec.dart'
  $contentMediaResourcePolicyPath = 'lib/src/features/content_media/infrastructure/content_media_resource_policy.dart'
  $contentMediaWorkflowsPath = 'lib/src/features/content_media/infrastructure/content_media_workflows.dart'
  $contentMediaNativeExportPath = 'lib/src/features/content_media/infrastructure/content_media_native_export.dart'
  $contentMediaLimitsPath = 'lib/src/features/content_media/domain/content_media_limits.dart'
  $contentMediaLifecyclePath = 'lib/src/features/content_media/application/content_media_lifecycle.dart'
  $contentMediaAudioPreviewPath = 'lib/src/features/content_media/infrastructure/content_media_audio_preview.dart'
  $textCryptoUiRoot = 'lib/src/ui/features/text_crypto'
  $textCryptoUiFacadePath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_text_crypto.dart'
  $textCryptoEncryptUiPath = Join-Path $textCryptoUiRoot 'text_crypto_page_encrypt.dart'
  $textCryptoDecryptUiPath = Join-Path $textCryptoUiRoot 'text_crypto_page_decrypt.dart'
  $authenticatorUiRoot = 'lib/src/ui/features/authenticator'
  $authenticatorUiFacadePath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_authenticator.dart'
  $authenticatorAccountsUiPath = Join-Path $authenticatorUiRoot 'authenticator_page_accounts.dart'
  $authenticatorBackupImportUiPath = Join-Path $authenticatorUiRoot 'authenticator_page_backup_import.dart'
  $authenticatorBaseUiPath = Join-Path $authenticatorUiRoot 'authenticator_page_base.dart'
  $authenticatorPresentationUiPath = Join-Path $authenticatorUiRoot 'authenticator_page_presentation.dart'
  $authenticatorRecoveryUiPath = Join-Path $authenticatorUiRoot 'authenticator_page_recovery.dart'
  $authenticatorRepositoryUiPath = Join-Path $authenticatorUiRoot 'authenticator_page_repository.dart'
  $authenticatorTrustUiPath = Join-Path $authenticatorUiRoot 'authenticator_page_trust.dart'
  $authenticatorBackupRecoveryCoordinatorPath = 'lib/src/ui/features/authenticator/authenticator_backup_recovery_coordinator.dart'
  $authenticatorRepositoryRoot = 'lib/src/features/authenticator/infrastructure/repository'
  $authenticatorFileStoreRoot = 'lib/src/features/authenticator/infrastructure/file_store'
  $veraCryptUiRoot = 'lib/src/ui/features/veracrypt'
  $veraCryptUiFacadePath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_veracrypt.dart'
  $veraCryptCreationUiPath = Join-Path $veraCryptUiRoot 'veracrypt_page_creation.dart'
  $veraCryptExportUiPath = Join-Path $veraCryptUiRoot 'veracrypt_page_export.dart'
  $veraCryptFilesystemUiPath = Join-Path $veraCryptUiRoot 'veracrypt_page_filesystem.dart'
  $veraCryptKeyFileUiPath = Join-Path $veraCryptUiRoot 'veracrypt_page_key_file.dart'
  $veraCryptLifecycleUiPath = Join-Path $veraCryptUiRoot 'veracrypt_page_lifecycle.dart'
  $veraCryptSensitiveLifecycleUiPath = Join-Path $veraCryptUiRoot 'veracrypt_page_sensitive_lifecycle.dart'
  $veraCryptManagementPickerUiPath = Join-Path $veraCryptUiRoot 'veracrypt_management_picker.dart'
  $veraCryptOutputExportUiPath = Join-Path $veraCryptUiRoot 'veracrypt_output_export.dart'
  $veraCryptSelectionUiPath = Join-Path $veraCryptUiRoot 'veracrypt_page_selection.dart'
  $veraCryptSecurityWorkUiPath = Join-Path $veraCryptUiRoot 'veracrypt_security_work.dart'
  $veraCryptSourcePickerUiPath = Join-Path $veraCryptUiRoot 'veracrypt_source_picker.dart'
  $veraCryptUnlockUiPath = Join-Path $veraCryptUiRoot 'veracrypt_page_unlock.dart'
  $veraCryptServiceRoot = 'lib/src/features/veracrypt/infrastructure/service'
  $veraCryptPolicyPath = Join-Path $veraCryptServiceRoot 'veracrypt_policy.dart'
  $veraCryptContainerCreationPath = Join-Path $veraCryptServiceRoot 'veracrypt_container_creation.dart'
  $veraCryptFatServicePath = 'lib/src/features/veracrypt/infrastructure/fat32/veracrypt_unlocked_session.dart'
  $shamirUiRoot = 'lib/src/ui/features/shamir'
  $shamirUiFacadePath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_shamir.dart'
  $shamirContractsUiPath = Join-Path $shamirUiRoot 'shamir_page_contracts.dart'
  $shamirRecoverUiPath = Join-Path $shamirUiRoot 'shamir_page_recover.dart'
  $shamirSplitUiPath = Join-Path $shamirUiRoot 'shamir_page_split.dart'
  $asymmetricUiRoot = 'lib/src/ui/features/asymmetric'
  $asymmetricUiFacadePath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_asymmetric.dart'
  $asymmetricGenerateUiPath = Join-Path $asymmetricUiRoot 'asymmetric_page_generate.dart'
  $asymmetricSignUiPath = Join-Path $asymmetricUiRoot 'asymmetric_page_sign.dart'
  $asymmetricVerifyUiPath = Join-Path $asymmetricUiRoot 'asymmetric_page_verify.dart'
  $asymmetricEncryptUiPath = Join-Path $asymmetricUiRoot 'asymmetric_page_encrypt.dart'
  $asymmetricDecryptUiPath = Join-Path $asymmetricUiRoot 'asymmetric_page_decrypt.dart'
  $hmacUiRoot = 'lib/src/ui/features/hmac'
  $hmacUiFacadePath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_hmac.dart'
  $hmacCalculationUiPath = Join-Path $hmacUiRoot 'hmac_page_calculation.dart'
  $hmacContractsUiPath = Join-Path $hmacUiRoot 'hmac_page_contracts.dart'
  $hashCheckUiRoot = 'lib/src/ui/features/hash_check'
  $hashCheckUiFacadePath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_hash_check.dart'
  $hashCheckCalculationUiPath = Join-Path $hashCheckUiRoot 'hash_check_page_calculation.dart'
  $hashCheckContractsUiPath = Join-Path $hashCheckUiRoot 'hash_check_page_contracts.dart'
  $imageUpscaleUiRoot = 'lib/src/ui/features/image_capacity'
  $imageUpscaleUiFacadePath = 'lib/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_image_capacity.dart'
  $imageUpscaleBaseUiPath = Join-Path $imageUpscaleUiRoot 'image_capacity_page_base.dart'
  $imageUpscaleContractsUiPath = Join-Path $imageUpscaleUiRoot 'image_capacity_page_contracts.dart'
  $imageUpscaleLifecycleUiPath = Join-Path $imageUpscaleUiRoot 'image_capacity_page_lifecycle.dart'
  $imageUpscalePickerUiPath = Join-Path $imageUpscaleUiRoot 'image_capacity_page_picker.dart'
  $imageUpscaleSaveUiPath = Join-Path $imageUpscaleUiRoot 'image_capacity_page_save.dart'
  $imageUpscaleSessionUiPath = Join-Path $imageUpscaleUiRoot 'image_capacity_page_session.dart'
  $imageUpscaleWorkUiPath = Join-Path $imageUpscaleUiRoot 'image_capacity_page_upscale.dart'
  $imageUpscaleServicePath = 'lib/src/services/image_upscale/image_upscale_preflight.dart'
  $steganographyWorkersPath = 'lib/src/features/steganography/infrastructure/steganography_workers.dart'
  $cryptoExtraResourceValidationPath = 'lib/src/features/crypto_tools/infrastructure/extra/crypto_extra_resource_validation.dart'

  Require-Text `
    -Path $contentMediaEncodeUiPath `
    -Text 'contentMediaAdmissionController.schedule' `
    -Message 'Content Media KDF work must use shared security-work admission.'
  Require-Text `
    -Path $contentMediaEnvelopePath `
    -Text 'inspectEnvelopeKdfResource' `
    -Message 'Content Media decrypt must inspect bounded KDF resource fields before scrypt.'
  Require-Text `
    -Path 'test/toolbox_security_work_admission_controller_test.dart' `
    -Text 'mobile memory-hard lane count one serializes KDF work' `
    -Message 'Content Media must retain shared memory-hard serialization coverage.'
  Require-Text `
    -Path $contentMediaResourcePolicyPath `
    -Text 'return error is ToolboxCryptoAuthenticationException;' `
    -Message 'Content Media thresholds must count only stable authentication/tag failures.'
  Forbid-TextUnderPath `
    -Path $contentMediaUiRoot `
    -Filter '*.dart' `
    -Text '_overwriteMediaOnThreshold' `
    -Message 'Content Media must not restore path-based automatic media overwrite/delete.'
  Require-Text `
    -Path $contentMediaWorkflowsPath `
    -Text 'ToolboxContentMediaCodecService.maxPngMediaWorkingSetBytes' `
    -Message 'PNG damage simulation must reserve the codec service complete working-set cap.'
  Require-Text `
    -Path $contentMediaDamageShareUiPath `
    -Text "nextContentMediaAdmissionOperationId('damage')" `
    -Message 'PNG damage simulation must run through shared CPU and transient-memory admission.'
  Require-Text `
    -Path 'test/toolbox_content_media_damage_admission_test.dart' `
    -Text 'queued lifecycle cancellation invokes zero damage worker' `
    -Message 'PNG damage must retain queued zero-worker cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_content_media_damage_admission_test.dart' `
    -Text 'running cancellation wipes damage input and result before CPU release' `
    -Message 'PNG damage must wipe late input/output before releasing the CPU slot.'
  Require-Text `
    -Path 'test/toolbox_content_media_damage_admission_test.dart' `
    -Text 'permanent damage resource rejection invokes zero worker' `
    -Message 'PNG damage must fail before worker construction when the codec cap cannot fit.'
  Require-Text `
    -Path $contentMediaDecodePath `
    -Text 'ToolboxContentMediaDecodeDescriptor inspectMediaForDecode' `
    -Message 'Content Media decode must retain a codec-only bounded descriptor stage.'
  Require-Text `
    -Path $contentMediaDecodeUiPath `
    -Text "nextContentMediaAdmissionOperationId('decode-inspect')" `
    -Message 'Content Media decode inspection must retain CPU-only stage-one admission.'
  Require-Text `
    -Path $contentMediaDecodeUiPath `
    -Text "nextContentMediaAdmissionOperationId('decode-kdf')" `
    -Message 'Content Media decode must separately admit the actual descriptor KDF.'
  Require-Text `
    -Path 'test/toolbox_content_media_staged_decode_admission_test.dart' `
    -Text 'small actual Extreme descriptor fits the 320 MiB Web budget' `
    -Message 'Content Media must retain the 320 MiB Web staged-fit regression.'
  Require-Text `
    -Path 'test/toolbox_content_media_staged_decode_admission_test.dart' `
    -Text 'descriptor KDF mismatch fails before admission or worker work' `
    -Message 'Malicious Content Media KDF descriptors must fail before worker/KDF work.'
  Require-Text `
    -Path 'test/toolbox_content_media_staged_decode_admission_test.dart' `
    -Text 'native maximum carrier counts the third compute copy and rejects before worker' `
    -Message 'Native Content Media decode admission must retain the third encoded-input copy regression.'
  Require-Text `
    -Path $contentMediaWorkflowsPath `
    -Text 'keyFileBytes > ToolboxCryptoService.maxKeyFileBytes' `
    -Message 'Content Media decode must reject combined key material above the real consumer cap.'
  Require-Text `
    -Path 'test/toolbox_content_media_staged_decode_admission_test.dart' `
    -Text 'Content Media decode consumer key-file cap rejects cap plus one before worker' `
    -Message 'Content Media decode must retain max and max-plus-one zero-worker key-file coverage.'
  Require-Text `
    -Path 'test/toolbox_content_media_ingress_admission_test.dart' `
    -Text 'queued cancellation performs zero stream reads' `
    -Message 'Content Media ingress must retain queued zero-read cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_content_media_ingress_admission_test.dart' `
    -Text 'owned chunks are wiped before stalled-provider cleanup' `
    -Message 'Content Media ingress must wipe owned chunks before hostile provider cleanup.'
  Require-Text `
    -Path 'test/toolbox_content_media_ingress_admission_test.dart' `
    -Text 'cancellation wipes before hostile cleanup, releases successor, and wipes late onData' `
    -Message 'Content Media ingress must retain hostile onCancel, successor, and late-event coverage.'
  Require-Text `
    -Path 'lib/src/services/toolbox_image_to_web_service.dart' `
    -Text 'class ToolboxImageToWebCancellationToken' `
    -Message 'Content Media public upload must retain active-request cancellation.'
  Require-Text `
    -Path 'test/toolbox_image_to_web_service_test.dart' `
    -Text 'running cancellation aborts response consumption and wipes chunks' `
    -Message 'Content Media upload must retain running cancellation cleanup coverage.'
  Require-Text `
    -Path $contentMediaNativeExportPath `
    -Text 'path.basename(savedPath)' `
    -Message 'Content Media save success must not display full local paths.'
  Require-Text `
    -Path $contentMediaNativeExportPath `
    -Text 'return savedPath == null ? null : path.basename(savedPath);' `
    -Message 'Content Media export outcomes must not retain a full local save path.'
  Require-Text `
    -Path $contentMediaWorkflowsPath `
    -Text '_exportReserveBytes = 16 * 1024 * 1024' `
    -Message 'Content Media exports must retain their conservative transient-I/O reserve.'
  Require-Text `
    -Path $contentMediaWorkflowsPath `
    -Text '_exportCopies = 3' `
    -Message 'Content Media exports must reserve owned, platform, and writer/browser copies.'
  Require-Text `
    -Path $contentMediaOutputUiPath `
    -Text 'scheduleContentMediaExport(' `
    -Message 'Content Media output copies and writes must remain under root admission.'
  Require-Text `
    -Path $contentMediaSourceManagementUiPath `
    -Text 'scheduleContentMediaExport(' `
    -Message 'Content Media key-file copies and writes must remain under root admission.'
  foreach ($contentMediaTypedSaveToken in @(
      'saveCryptoBytesPurposeBound(',
      'ToolboxPickerSaveOutcome.cancelledBeforeCommit',
      'ToolboxPickerSaveOutcome.indeterminate',
      'ToolboxPickerSaveOutcome.committed'
    )) {
    Require-Text `
      -Path $contentMediaOutputExportUiPath `
      -Text $contentMediaTypedSaveToken `
      -Message "Content Media typed save hardening is missing: $contentMediaTypedSaveToken"
  }
  Require-Text `
    -Path $contentMediaOutputUiPath `
    -Text "purpose: 'content-media-output-export'" `
    -Message 'Content Media output export must retain its purpose-bound save interaction.'
  Require-Text `
    -Path $contentMediaSourceManagementUiPath `
    -Text "purpose: 'content-media-key-file-export'" `
    -Message 'Content Media key-file export must retain its purpose-bound save interaction.'
  foreach ($contentMediaLegacySaveToken in @(
      '_pickCryptoSavePath(',
      '_cryptoSavePathWasCancelled('
    )) {
    Forbid-TextUnderPath `
      -Path $contentMediaUiRoot `
      -Filter '*.dart' `
      -Text $contentMediaLegacySaveToken `
      -Message "Content Media must not restore legacy save semantics: $contentMediaLegacySaveToken"
  }
  Require-Text `
    -Path $contentMediaOutputUiPath `
    -Text "nextContentMediaAdmissionOperationId('output-export')" `
    -Message 'Content Media ordinary output export must remain admitted.'
  Require-Text `
    -Path $contentMediaSourceManagementUiPath `
    -Text "nextContentMediaAdmissionOperationId('keyfile-export')" `
    -Message 'Content Media key-file export must remain admitted.'
  Forbid-TextUnderPath `
    -Path $contentMediaUiRoot `
    -Filter '*.dart' `
    -Text 'final exportBytes = Uint8List.fromList(bytes);' `
    -Message 'Content Media output export must not allocate its copy before admission.'
  Forbid-TextUnderPath `
    -Path $contentMediaUiRoot `
    -Filter '*.dart' `
    -Text 'final exportBytes = Uint8List.fromList(keyFile.bytes);' `
    -Message 'Content Media key-file export must not allocate its copy before admission.'
  Forbid-TextUnderPath `
    -Path $contentMediaUiRoot `
    -Filter '*.dart' `
    -Text '_saveCryptoBytesWithFallback(' `
    -Message 'Content Media native export must not restore the shared direct path-following writer.'
  Require-Text `
    -Path $contentMediaNativeExportPath `
    -Text '_exportPathMaxCodeUnits = 4096' `
    -Message 'Content Media export paths must retain a raw code-unit cap before trim or filesystem work.'
  Require-Text `
    -Path $contentMediaNativeExportPath `
    -Text 'pending.create(exclusive: true)' `
    -Message 'Content Media native export must retain unpredictable exclusive pending creation.'
  Forbid-Text `
    -Path $contentMediaNativeExportPath `
    -Text 'FileMode.writeOnly' `
    -Message 'Content Media must not reopen its exclusively-created pending path in truncating mode.'
  Require-Text `
    -Path $contentMediaNativeExportPath `
    -Text 'pending.open(mode: FileMode.append)' `
    -Message 'Content Media pending export reopen must remain non-truncating.'
  Require-Text `
    -Path $contentMediaNativeExportPath `
    -Text 'followLinks: false' `
    -Message 'Content Media export path and pending checks must not intentionally follow links.'
  Require-Text `
    -Path $contentMediaNativeExportPath `
    -Text 'final expectedDigest = await _writePendingChunks(' `
    -Message 'Content Media native export must derive the admitted source digest while writing.'
  Require-Text `
    -Path $contentMediaNativeExportPath `
    -Text 'final digestInput = sha256.startChunkedConversion(sink);' `
    -Message 'Content Media native export must retain incremental SHA-256 state.'
  Require-Text `
    -Path $contentMediaNativeExportPath `
    -Text 'digestInput.add(Uint8List.sublistView(bytes, offset, end));' `
    -Message 'Content Media native export must bind every admitted source chunk into its digest.'
  Require-Text `
    -Path $contentMediaNativeExportPath `
    -Text '_hashExportFile(' `
    -Message 'Content Media native export must reread and hash the persisted pending file before commit.'
  Require-Text `
    -Path $contentMediaLimitsPath `
    -Text 'contentMediaPickerInteractionTimeout = Duration(seconds: 60)' `
    -Message 'Content Media picker interaction must not retain a secret copy and permit forever.'
  foreach ($contentMediaPickerToken in @(
      'runPurposeBoundCryptoOpenPicker<',
      'ContentMediaPickerMaterialization',
      "'content-media-encoded-source'",
      "'content-media-plain-source'",
      'pickerTimeout: widget.pickerTimeoutForTesting',
      'adoptionTimeout: widget.pickerAdoptionTimeoutForTesting',
      'final pickerCancelled = providerReadBudget.whenCancelled;',
      'providerReadBudget.throwIfCancelled();'
    )) {
    Require-Text `
      -Path $contentMediaIngressUiPath `
      -Text $contentMediaPickerToken `
      -Message "Content Media purpose-bound picker hardening is missing: $contentMediaPickerToken"
  }
  Require-Text `
    -Path $contentMediaPickerUiPath `
    -Text 'on ToolboxSecurityWorkCancelledException' `
    -Message 'Content Media picker cancellation must remain a silent, explicit control-flow outcome.'
  Require-Text `
    -Path $contentMediaSourceManagementUiPath `
    -Text 'void contentMediaResetContentMediaSourceInteraction()' `
    -Message 'Content Media must retain explicit source-picker revocation.'
  Require-Text `
    -Path $contentMediaStageOverviewUiPath `
    -Text 'contentMediaResetContentMediaSourceInteraction();' `
    -Message 'Content Media mode changes must revoke a pending source picker interaction.'
  foreach ($contentMediaPickerTest in @(
      'Content Media adopts inactive picker only after resume and refocus',
      'second Content Media picker wins and wipes the stale result',
      'stale Content Media picker error cannot replace current state',
      'Content Media input-mode change revokes a pending file picker',
      'hidden boundary rejects late Content Media picker material',
      'Content Media rejects hostile metadata before provider subscription',
      'Content Media picker timeout is bounded and wipes late bytes'
    )) {
    Require-Text `
      -Path 'test/toolbox_content_media_picker_interaction_test.dart' `
      -Text $contentMediaPickerTest `
      -Message "Content Media must retain picker interaction coverage: $contentMediaPickerTest"
  }
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'queued cancellation performs zero copy and zero export work' `
    -Message 'Queued Content Media export cancellation must retain zero-copy and zero-write coverage.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'permanent rejection performs zero copy and zero export work' `
    -Message 'Content Media export must fail before copying when its reservation can never fit.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'late native or Web commit survives cancellation after wipe and cleanup' `
    -Message 'Content Media export must retain commit-aware late-cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'stalled picker cancellation wipes copy and releases permit' `
    -Message 'A stalled Content Media picker must not pin a secret copy or root permit.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'real native running cancel deletes pending before permit release' `
    -Message 'Content Media native export must retain real pending cleanup-before-release coverage.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'real native late commit remains success and blocks successor' `
    -Message 'Content Media native writer must retain real commit-aware cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'native writer rejects oversized and existing targets before pending open' `
    -Message 'Content Media native writer must fail closed before opening unsafe targets.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'native pending symlink exchange cannot truncate a non-empty victim' `
    -Message 'Content Media must retain the exclusive-create-to-reopen symlink victim regression.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'screen-facing save path retains only the basename' `
    -Message 'Content Media must retain screen-capture-safe save-path display coverage.'
  Require-Text `
    -Path $contentMediaWorkflowsPath `
    -Text '_audioPreviewCopies = 3' `
    -Message 'Content Media audio preview must retain conservative copy/hash/temp-I/O admission.'
  Require-Text `
    -Path $contentMediaWorkflowsPath `
    -Text 'scheduleContentMediaAudioPreview(' `
    -Message 'Content Media audio source preparation must remain under root admission.'
  Require-Text `
    -Path $contentMediaAudioUiPath `
    -Text 'contentMediaStopAndReleaseAudioPreview(pendingPreview.handle)' `
    -Message 'Content Media audio cancellation must stop the decoder and release its temp lease.'
  Require-Text `
    -Path $contentMediaLifecyclePath `
    -Text 'final class ContentMediaAudioPreviewOwnershipGuard' `
    -Message 'Content Media audio preview must retain generation-bound ownership.'
  Require-Text `
    -Path $contentMediaAudioPreviewPath `
    -Text 'ContentMediaAudioPreviewHandle() : player = AudioPlayer();' `
    -Message 'Each Content Media preview must use an isolated player and lease identity.'
  Forbid-TextUnderPath `
    -Path $contentMediaUiRoot `
    -Filter '*.dart' `
    -Text '_previewPlayer = AudioPlayer();' `
    -Message 'Content Media must not restore one playerId shared across preview generations.'
  Require-Text `
    -Path $contentMediaAudioUiPath `
    -Text 'handle.completionObserved ||' `
    -Message 'Content Media must reject completion that races ahead of preview adoption.'
  Require-Text `
    -Path $contentMediaAudioPreviewPath `
    -Text 'return _cleanupFuture ??= _cleanupInternal();' `
    -Message 'Content Media preview cleanup must remain idempotent across lifecycle races.'
  Require-Text `
    -Path $contentMediaAudioPreviewPath `
    -Text 'cleanupStageTimeout = Duration(seconds: 3)' `
    -Message 'Content Media native preview cleanup must not hold shared admission forever.'
  Require-Text `
    -Path $contentMediaLimitsPath `
    -Text 'contentMediaAudioStartTimeout = Duration(seconds: 20)' `
    -Message 'Content Media native audio start must have a bounded interaction deadline.'
  Require-Text `
    -Path $contentMediaAudioUiPath `
    -Text 'cleanupAgainAfterLateStart' `
    -Message 'A late native audio start must trigger a second old-player cleanup pass.'
  Require-Text `
    -Path $contentMediaLifecycleUiPath `
    -Text 'void didChangeViewFocus(ui.ViewFocusEvent event)' `
    -Message 'Content Media audio work must retain current-View focus observation.'
  Require-Text `
    -Path $contentMediaSessionUiPath `
    -Text 'contentMediaActiveContentAdmissionCancellation?.cancel();' `
    -Message 'Content Media lifecycle and view-focus boundaries must cancel admitted work.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'queued cancellation performs zero copy and zero source setup' `
    -Message 'Queued Content Media audio cancellation must retain zero-copy and zero-temp-I/O coverage.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'maximum encoded audio fits the 320 MiB Web budget' `
    -Message 'Maximum Content Media audio preview must retain its reviewed Web-fit boundary.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'old completion cannot release successor preview ownership' `
    -Message 'Old Content Media completion callbacks must not release successor ownership.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'running cancellation wipes bytes and releases temp source before permit' `
    -Message 'Running Content Media audio cancellation must retain cleanup-before-release coverage.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'never-completing audio start cancels and releases permit' `
    -Message 'A stalled Content Media audio start must not pin a secret copy or root permit.'
  Require-Text `
    -Path 'test/toolbox_content_media_export_audio_admission_test.dart' `
    -Text 'source setup failure cleans its lease and wipes the owned copy' `
    -Message 'Failed Content Media audio setup must retain byte and temp-lease cleanup coverage.'

  Require-Text `
    -Path 'test/toolbox_crypto_service/cascade_keyfile_tests.dart' `
    -Text 'Whirlpool envelopes use one admitted scrypt root per operation' `
    -Message 'Current byte envelopes must retain one memory-hard root KDF for every MAC choice.'

  Require-Text `
    -Path $textCryptoUiFacadePath `
    -Text 'toolboxSecurityWorkAdmissionController' `
    -Message 'Text Crypto production KDF work must use the root shared admission controller.'
  Require-Text `
    -Path $textCryptoEncryptUiPath `
    -Text '.schedule<TextCryptoEncryptWorkProduct>' `
    -Message 'Text Crypto must acquire admission before encoding and encrypt request construction.'
  Require-Text `
    -Path $textCryptoDecryptUiPath `
    -Text 'inspectEnvelopeKdfResource' `
    -Message 'Text Crypto decrypt must inspect bounded KDF fields inside an Extreme reservation.'
  Require-Text `
    -Path 'test/toolbox_text_crypto_admission_test.dart' `
    -Text 'File Crypto lane queues Text Crypto and lifecycle cancel allocates zero' `
    -Message 'Text Crypto must retain cross-module queued zero-allocation cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_text_crypto_admission_test.dart' `
    -Text 'running lifecycle cancel wipes late result before releasing shared lane' `
    -Message 'Text Crypto must retain running late-result disposal coverage.'

  Require-Text `
    -Path $asymmetricUiFacadePath `
    -Text 'toolboxSecurityWorkAdmissionController' `
    -Message 'Asymmetric production work must use the root shared admission controller.'
  foreach ($asymmetricAdmissionPath in @(
      $asymmetricGenerateUiPath,
      $asymmetricSignUiPath,
      $asymmetricVerifyUiPath,
      $asymmetricEncryptUiPath,
      $asymmetricDecryptUiPath
    )) {
    Require-Text `
      -Path $asymmetricAdmissionPath `
      -Text 'await asymmetricAdmissionController.schedule' `
      -Message 'Every Asymmetric operation must reserve shared CPU and transient memory.'
  }
  Require-Text `
    -Path $asymmetricDecryptUiPath `
    -Text 'disposeCancelledResult: wipeCryptoBytes' `
    -Message 'Asymmetric decrypt must wipe a late plaintext result before releasing its permit.'
  Require-Text `
    -Path $asymmetricDecryptUiPath `
    -Text 'decodePlaintextUtf8(completedBytes)' `
    -Message 'Recipient text decrypt must use the strict plaintext decoder.'
  Forbid-Text `
    -Path 'lib/src/core/encoding/plaintext_utf8.dart' `
    -Text 'allowMalformed: true' `
    -Message 'The shared plaintext decoder must never replace malformed UTF-8.'
  Require-Text `
    -Path 'lib/src/core/encoding/plaintext_utf8.dart' `
    -Text 'utf8.decode(bytes, allowMalformed: false)' `
    -Message 'Recipient text decrypt must reject malformed UTF-8 instead of displaying replacement plaintext.'
  Forbid-Text `
    -Path $asymmetricDecryptUiPath `
    -Text 'allowMalformed: true' `
    -Message 'Asymmetric text paths must not silently replace malformed UTF-8.'
  Require-Text `
    -Path 'test/toolbox_asymmetric_admission_test.dart' `
    -Text 'queued lifecycle cancellation builds no input, request, or worker' `
    -Message 'Asymmetric queued cancellation must retain zero-materialization coverage.'
  Require-Text `
    -Path 'test/toolbox_asymmetric_admission_test.dart' `
    -Text 'running cancellation wipes late decrypt bytes before releasing CPU' `
    -Message 'Asymmetric running cancellation must retain late-plaintext disposal coverage.'
  Require-Text `
    -Path 'test/toolbox_asymmetric_admission_test.dart' `
    -Text 'shares the global CPU slot with another security module' `
    -Message 'Asymmetric work must retain cross-module CPU serialization coverage.'
  Require-Text `
    -Path 'test/toolbox_asymmetric_resource_preflight_test.dart' `
    -Text 'Recipient text decrypt rejects malformed UTF-8 and wipes bytes' `
    -Message 'Asymmetric text decrypt must retain strict UTF-8 and wipe regression coverage.'

  Require-Text `
    -Path $hmacUiFacadePath `
    -Text 'toolboxSecurityWorkAdmissionController' `
    -Message 'HMAC production work must use the root shared admission controller.'
  Require-Text `
    -Path $hmacCalculationUiPath `
    -Text 'return hmacAdmissionController.schedule' `
    -Message 'HMAC input copies and workers must start only after shared admission.'
  Require-Text `
    -Path $hmacContractsUiPath `
    -Text 'memoryHardBytes: 0' `
    -Message 'HMAC must reserve CPU and transient memory without consuming the KDF lane.'
  Require-Text `
    -Path 'test/toolbox_hmac_admission_test.dart' `
    -Text 'queued lifecycle cancellation performs no copy, request, or worker' `
    -Message 'HMAC queued cancellation must retain zero-copy and zero-worker coverage.'
  Require-Text `
    -Path 'test/toolbox_hmac_admission_test.dart' `
    -Text 'running cancellation wipes worker input before releasing the CPU slot' `
    -Message 'HMAC running cancellation must wipe worker input before permit release.'
  Require-Text `
    -Path 'test/toolbox_hmac_admission_test.dart' `
    -Text 'permanent resource rejection invokes no worker' `
    -Message 'HMAC must retain fail-fast permanent-resource rejection coverage.'
  Require-Text `
    -Path $cryptoExtraResourceValidationPath `
    -Text 'invalidUnicodeMessage' `
    -Message 'HMAC and Shamir text inputs must reject malformed UTF-16 before permissive UTF-8 encoding.'
  Require-Text `
    -Path 'test/toolbox_crypto_extra_service_test.dart' `
    -Text 'rejects malformed UTF-16 before HMAC or Shamir UTF-8 encoding' `
    -Message 'HMAC and Shamir must retain malformed-Unicode regression coverage.'

  Require-Text `
    -Path $hashCheckUiFacadePath `
    -Text 'toolboxSecurityWorkAdmissionController' `
    -Message 'Hash Check production work must use the root shared admission controller.'
  Require-Text `
    -Path $hashCheckCalculationUiPath `
    -Text 'return hashCheckAdmissionController.schedule' `
    -Message 'Hash Check must acquire shared CPU and transient-memory admission before exact validation, encoding, and service work.'
  Require-Text `
    -Path $hashCheckContractsUiPath `
    -Text 'hashCheckAdmissionReserveBytes = 64 * 1024 * 1024' `
    -Message 'Hash Check must retain its bounded 64 MiB stream and digest reserve.'
  Require-Text `
    -Path $hashCheckContractsUiPath `
    -Text 'memoryHardBytes: 0' `
    -Message 'Hash Check must reserve one CPU slot without consuming the memory-hard lane.'
  Require-Text `
    -Path $hashCheckContractsUiPath `
    -Text 'HashCheckMalformedUnicodeException' `
    -Message 'Hash Check must reject malformed UTF-16 before permissive UTF-8 encoding.'
  Require-Text `
    -Path 'test/toolbox_hash_admission_test.dart' `
    -Text 'cross-module queued lifecycle cancellation performs no validation' `
    -Message 'Hash Check must retain cross-module queued zero-work cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_hash_admission_test.dart' `
    -Text 'running cancellation wipes text bytes before releasing the CPU slot' `
    -Message 'Hash Check must wipe text bytes before releasing the shared CPU slot.'
  Require-Text `
    -Path 'test/toolbox_hash_admission_test.dart' `
    -Text 'permanent resource rejection invokes no hash service' `
    -Message 'Hash Check must fail before exact validation and service invocation when its reservation cannot fit.'
  Require-Text `
    -Path 'test/toolbox_hash_admission_test.dart' `
    -Text 'strict UTF-8 guard rejects every unpaired surrogate' `
    -Message 'Hash Check must retain strict malformed-Unicode regression coverage.'
  Require-Text `
    -Path 'lib/src/services/crypto_hash_stream/crypto_hash_stream_runtime.dart' `
    -Text 'cancellationToken.whenCancelled' `
    -Message 'Hash streams must interrupt a stalled provider wait when lifecycle or user cancellation fires.'
  Require-Text `
    -Path 'test/toolbox_crypto_hash_stream_service_test.dart' `
    -Text 'cancellation interrupts a stalled provider and bounds hostile cleanup' `
    -Message 'Hash streams must retain bounded cancellation coverage for hostile content providers.'

  Require-Text `
    -Path $imageUpscaleUiFacadePath `
    -Text 'toolboxSecurityWorkAdmissionController' `
    -Message 'Image Upscale production work must use the root shared admission controller.'
  Require-Text `
    -Path $imageUpscaleWorkUiPath `
    -Text 'imageCapacityAdmissionController.schedule' `
    -Message 'Image Upscale must acquire shared CPU and transient-memory admission before request and worker construction.'
  Require-Text `
    -Path $imageUpscaleContractsUiPath `
    -Text 'estimatedAdditionalPeakBytes: preflight.estimatedPeakBytes' `
    -Message 'Image Upscale admission must reserve the exact fail-closed preflight peak.'
  Require-Text `
    -Path $imageUpscaleLifecycleUiPath `
    -Text 'void didChangeViewFocus(ui.ViewFocusEvent event)' `
    -Message 'Image Upscale must clear owned images and cancel work when its view loses focus.'
  Require-Text `
    -Path $imageUpscaleServicePath `
    -Text 'info.numFrames != 1' `
    -Message 'Image Upscale must reject animated and multi-page inputs before full pixel decode.'
  Require-Text `
    -Path $imageUpscaleServicePath `
    -Text 'inputBytes * _estimatedInputCopies' `
    -Message 'Image Upscale resource planning must retain encoded-input copy accounting.'
  Require-Text `
    -Path $imageUpscaleServicePath `
    -Text 'estimatePreviewStagingPeakBytes' `
    -Message 'Image Upscale must reserve bounded picker read and preview-decode staging before materialization.'
  Require-Text `
    -Path 'test/toolbox_image_upscale_admission_test.dart' `
    -Text 'shares the mobile CPU lane with File Crypto work' `
    -Message 'Image Upscale must retain cross-module CPU serialization coverage.'
  Require-Text `
    -Path 'test/toolbox_image_upscale_admission_test.dart' `
    -Text 'queued lifecycle cancellation builds no request or worker' `
    -Message 'Image Upscale queued cancellation must retain zero-request and zero-worker coverage.'
  Require-Text `
    -Path 'test/toolbox_image_upscale_admission_test.dart' `
    -Text 'picker preview waits for shared CPU and cancellation decodes zero pixels' `
    -Message 'Image Upscale picker staging must retain queued zero-preview-decode cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_image_upscale_admission_test.dart' `
    -Text 'current picker result waits for lifecycle resume before safe adoption' `
    -Message 'Image Upscale must preserve a current mobile picker interaction without adopting it while unfocused.'
  Require-Text `
    -Path 'test/toolbox_image_upscale_admission_test.dart' `
    -Text 'view-focus loss cancels queued Image Upscale before request construction' `
    -Message 'Image Upscale must cancel and wipe queued work on view-focus loss.'
  Require-Text `
    -Path 'test/toolbox_image_upscale_admission_test.dart' `
    -Text 'running cancellation retains the permit through byte and preview disposal' `
    -Message 'Image Upscale must wipe late bytes and dispose its preview before releasing the CPU slot.'
  Require-Text `
    -Path 'test/toolbox_image_upscale_admission_test.dart' `
    -Text 'lifecycle boundary wipes owned source, result bytes and previews' `
    -Message 'Image Upscale must wipe owned source/results and dispose previews on background boundaries.'
  Require-Text `
    -Path 'test/toolbox_image_upscale_admission_test.dart' `
    -Text 'worker exceptions are redacted from rendered text' `
    -Message 'Image Upscale must retain provider and worker exception redaction coverage.'
  Require-Text `
    -Path 'test/toolbox_image_upscale_admission_test.dart' `
    -Text '375dp keeps Image Upscale actions usable without overflow' `
    -Message 'Image Upscale must retain 375dp action layout and 48dp target coverage.'

  if (Test-Path -LiteralPath 'lib/src/ui/features/authenticator_v1/authenticator_v1_page.dart') {
    foreach ($authenticatorV1Check in @(
        @{ Path = 'lib/src/features/authenticator/infrastructure/authenticator_v1_repository.dart'; Text = 'required CryptoNativeCredentialHandle credential,' },
        @{ Path = 'lib/src/features/authenticator/infrastructure/authenticator_v1_repository.dart'; Text = 'CryptoNativeCredentialHandle generateTotp(' },
        @{ Path = 'lib/src/features/authenticator/infrastructure/authenticator_v1_store.dart'; Text = 'return _fileStore.writeAtomically(' },
        @{ Path = 'lib/src/ui/features/authenticator_v1/authenticator_v1_page.dart'; Text = 'credential.dispose();' },
        @{ Path = 'lib/src/ui/features/authenticator_v1/authenticator_v1_rollback_coordinator.dart'; Text = 'final lineage = session.lineage();' },
        @{ Path = 'test/authenticator_v1_repository_test.dart'; Text = 'credential rewrap invalidates the previous credential' }
      )) {
      Require-Text `
        -Path $authenticatorV1Check.Path `
        -Text $authenticatorV1Check.Text `
        -Message "Authenticator v1 security invariant is missing: $($authenticatorV1Check.Text)"
    }
    Forbid-RegexUnderPath `
      -Path 'lib/src/ui/features/authenticator_v1' `
      -Filter '*.dart' `
      -Pattern '\bString\??\s+(?:password|passphrase)\b' `
      -Message 'Authenticator v1 must not reintroduce Dart String credentials.'
  } else {
  Require-Text `
    -Path $authenticatorRepositoryUiPath `
    -Text 'authenticatorRunAdmittedAuthenticatorKdf' `
    -Message 'Authenticator KDF entry points must retain one shared admission wrapper.'
  Require-Text `
    -Path $authenticatorUiFacadePath `
    -Text 'toolboxSecurityWorkAdmissionController' `
    -Message 'Authenticator production work must use the root shared admission controller.'
  Forbid-TextUnderPath `
    -Path $authenticatorRepositoryRoot `
    -Filter '*.dart' `
    -Text 'rotateCredentialAndDataKey(' `
    -Message 'Authenticator must not restore a same-worker old/new KDF rotation helper.'
  Forbid-TextUnderPath `
    -Path $authenticatorFileStoreRoot `
    -Filter '*.dart' `
    -Text 'readAuthenticatedWithCredentials' `
    -Message 'Authenticator file storage must not hide KDF work behind credential convenience APIs.'
  Forbid-TextUnderPath `
    -Path $authenticatorFileStoreRoot `
    -Filter '*.dart' `
    -Text 'writeAtomicallyWithCredentials' `
    -Message 'Authenticator persistence must require an already-authenticated session.'
  Require-Text `
    -Path 'test/toolbox_authenticator_admission_test.dart' `
    -Text 'queued Authenticator cancellation performs zero worker work' `
    -Message 'Authenticator must retain queued zero-worker cancellation coverage.'
  Require-Text `
    -Path $authenticatorRepositoryUiPath `
    -Text 'authenticatorRunAdmittedAuthenticatorCpu' `
    -Message 'Authenticator non-KDF repository workers must share the root CPU admission lane.'
  Require-Text `
    -Path $authenticatorRecoveryUiPath `
    -Text "operationKind: 'recovery-promotion'" `
    -Message 'Authenticator recovery promotion must acquire CPU admission before its worker starts.'
  Require-Text `
    -Path $authenticatorRecoveryUiPath `
    -Text 'disposeCancelledResult: (_)' `
    -Message 'Authenticator recovery promotion must preserve a successful late commit across running cancellation.'
  Require-Text `
    -Path 'test/toolbox_authenticator_admission_test.dart' `
    -Text 'Authenticator recovery CPU work reserves one slot without a KDF lane' `
    -Message 'Authenticator recovery promotion must retain a bounded CPU-only resource model.'
  Require-Text `
    -Path 'test/toolbox_authenticator_admission_test.dart' `
    -Text 'running recovery commit cancellation records commit before CPU release' `
    -Message 'Authenticator must retain commit-aware running-cancellation coverage for recovery promotion.'
  }

  foreach ($veraCryptAdmissionPath in @(
      $veraCryptCreationUiPath,
      $veraCryptFilesystemUiPath,
      $veraCryptSensitiveLifecycleUiPath,
      $veraCryptUnlockUiPath
    )) {
    Require-Text `
      -Path $veraCryptAdmissionPath `
      -Text 'controller: veraCryptAdmissionController' `
      -Message "VeraCrypt security work must use shared admission in $veraCryptAdmissionPath."
  }
  Forbid-TextUnderPath `
    -Path $veraCryptServiceRoot `
    -Filter '*.dart' `
    -Text '_VeraCryptKdfScheduler' `
    -Message 'VeraCrypt must not restore its retired private KDF scheduler.'
  Forbid-TextUnderPath `
    -Path $veraCryptServiceRoot `
    -Filter '*.dart' `
    -Text '_attemptHeaderUnlockParallel' `
    -Message 'VeraCrypt must not restore parallel header KDF fan-out.'
  Require-Text `
    -Path 'lib/src/features/veracrypt/infrastructure/service/veracrypt_header_unlock_core.dart' `
    -Text 'required CryptoNativeCredentialHandle? credential,' `
    -Message 'VeraCrypt core passphrase handling must retain the opaque native credential boundary.'
  Require-Text `
    -Path 'test/toolbox_veracrypt_unlock_interaction_test.dart' `
    -Text 'unlock passes only a native credential handle to its worker' `
    -Message 'VeraCrypt must retain native-handle-only unlock regression coverage.'
  Require-Text `
    -Path 'test/toolbox_veracrypt_admission_test.dart' `
    -Text 'shared memory-hard lane serializes VeraCrypt with File Crypto' `
    -Message 'VeraCrypt must retain cross-module memory-hard serialization coverage.'
  Require-Text `
    -Path $veraCryptSensitiveLifecycleUiPath `
    -Text 'veraCryptRunAdmittedVeraCryptFatIo' `
    -Message 'VeraCrypt FAT reads, decrypts, hashes, and exports must use root CPU admission.'
  $veraCryptFatAdmissionPaths = @{
    'open-fat' = $veraCryptFilesystemUiPath
    'fat-open-directory' = $veraCryptFilesystemUiPath
    'fat-preview' = $veraCryptFilesystemUiPath
    'fat-export-provider' = $veraCryptExportUiPath
    'fat-export-native' = $veraCryptExportUiPath
  }
  foreach ($fatAdmissionOperation in $veraCryptFatAdmissionPaths.Keys) {
    Require-Text `
      -Path $veraCryptFatAdmissionPaths[$fatAdmissionOperation] `
      -Text "'$fatAdmissionOperation'" `
      -Message "VeraCrypt FAT operation $fatAdmissionOperation must retain root admission."
  }
  Require-Text `
    -Path $veraCryptSecurityWorkUiPath `
    -Text '_veraCryptFatDirectoryAdmissionBytes = 32 * 1024 * 1024' `
    -Message 'VeraCrypt directory materialization must retain its conservative 32 MiB model.'
  Require-Text `
    -Path $veraCryptSecurityWorkUiPath `
    -Text '_veraCryptFatStreamAdmissionBytes = 24 * 1024 * 1024' `
    -Message 'VeraCrypt streamed FAT work must retain its conservative 24 MiB model.'
  Require-Text `
    -Path $veraCryptSecurityWorkUiPath `
    -Text 'readLength * _veraCryptFatWebMaterializedCopies' `
    -Message 'VeraCrypt Web FAT export must reserve three materialized file copies with checked arithmetic.'
  Require-Text `
    -Path $veraCryptSourcePickerUiPath `
    -Text 'final class VeraCryptFatIoCancellation' `
    -Message 'VeraCrypt FAT work must combine root-admission and service cancellation.'
  Require-Text `
    -Path $veraCryptSourcePickerUiPath `
    -Text 'admission.cancel();' `
    -Message 'VeraCrypt FAT lifecycle cancellation must remove queued root work synchronously.'
  Require-Text `
    -Path $veraCryptSourcePickerUiPath `
    -Text 'service.cancel();' `
    -Message 'VeraCrypt FAT lifecycle cancellation must stop bounded running service work.'
  Require-Text `
    -Path $veraCryptLifecycleUiPath `
    -Text 'void didChangeViewFocus(ui.ViewFocusEvent event)' `
    -Message 'VeraCrypt must lock sensitive state when its view loses focus.'
  Require-Text `
    -Path $veraCryptFatServicePath `
    -Text 'Future<ToolboxVeraCryptFat32Volume> openFat32Volume({' `
    -Message 'VeraCrypt FAT root-open must expose cooperative cancellation.'
  Require-Text `
    -Path $veraCryptFatServicePath `
    -Text 'cancellationToken?.throwIfCancelled();' `
    -Message 'VeraCrypt FAT service must check cancellation at bounded read/decrypt boundaries.'
  Require-Text `
    -Path $veraCryptPolicyPath `
    -Text 'const int veracryptMaxCreateFileCount = 512;' `
    -Message 'VeraCrypt create must retain the FAT root-entry hard cap.'
  Require-Text `
    -Path $veraCryptPolicyPath `
    -Text 'veracryptValidateCreateFileNameResource' `
    -Message 'VeraCrypt create must validate strict Unicode and UTF-8 basename resources.'
  Require-Text `
    -Path $veraCryptContainerCreationPath `
    -Text 'veracryptValidateCreateFileSetResource' `
    -Message 'VeraCrypt create service must revalidate count and names before container work.'
  Require-Text `
    -Path 'test/toolbox_veracrypt_admission_test.dart' `
    -Text 'queued FAT cancellation performs zero read decrypt and hash' `
    -Message 'VeraCrypt FAT admission must retain queued zero-work cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_veracrypt_admission_test.dart' `
    -Text 'running FAT cancellation settles wipe and abort before CPU release' `
    -Message 'VeraCrypt FAT running cancellation must retain cleanup-before-release coverage.'
  Require-Text `
    -Path 'test/toolbox_veracrypt_admission_test.dart' `
    -Text 'running FAT export cancellation records commit before CPU release' `
    -Message 'VeraCrypt FAT export must retain commit-aware late-cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_veracrypt_resource_preflight_test.dart' `
    -Text '513 create files are rejected before any name or file read' `
    -Message 'VeraCrypt create must retain O(1) 513-file rejection coverage.'
  Require-Text `
    -Path 'test/toolbox_veracrypt_resource_preflight_test.dart' `
    -Text 'create basenames use strict Unicode and a 255-byte UTF-8 cap' `
    -Message 'VeraCrypt create must retain hostile-name regression coverage.'
  Require-Text `
    -Path 'test/toolbox_veracrypt_save_interaction_test.dart' `
    -Text 'VeraCrypt focus loss during local materialization cancels before commit' `
    -Message 'VeraCrypt must retain view-focus sensitive-state invalidation coverage.'
  Require-Text `
    -Path 'test/toolbox_veracrypt_service/fat_session_tests.dart' `
    -Text 'cancelled FAT root open reads zero boot-sector plaintext' `
    -Message 'VeraCrypt FAT root-open must retain pre-read cooperative cancellation coverage.'

  Require-Text `
    -Path $shamirUiFacadePath `
    -Text 'toolboxSecurityWorkAdmissionController' `
    -Message 'Shamir production split and recovery must use the root shared admission controller.'
  Require-Text `
    -Path $shamirSplitUiPath `
    -Text 'scheduleShamirSecurityWork<void>' `
    -Message 'Shamir split workers must start only inside shared CPU admission bodies.'
  Require-Text `
    -Path $shamirRecoverUiPath `
    -Text 'scheduleShamirSecurityWork<void>' `
    -Message 'Shamir recovery workers must start only inside shared CPU admission bodies.'
  Require-Text `
    -Path $shamirContractsUiPath `
    -Text 'memoryHardBytes: 0' `
    -Message 'Shamir CPU work must not consume the memory-hard lane.'
  Require-Text `
    -Path $shamirContractsUiPath `
    -Text 'cpuSlots: 1' `
    -Message 'Shamir PBKDF2 and polynomial work must reserve one shared CPU slot.'
  Require-Text `
    -Path $shamirContractsUiPath `
    -Text 'shamirSecurityWorkErrorKeyForTesting' `
    -Message 'Shamir admission failures must retain stable redacted error mapping.'
  Require-Text `
    -Path 'test/toolbox_shamir_resource_preflight_test.dart' `
    -Text 'Shamir shares the global CPU slot with other security modules' `
    -Message 'Shamir must retain cross-module CPU serialization coverage.'
  Require-Text `
    -Path 'test/toolbox_shamir_resource_preflight_test.dart' `
    -Text 'queued split cancellation constructs zero request and invokes zero worker' `
    -Message 'Shamir split must retain queued zero-materialization cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_shamir_resource_preflight_test.dart' `
    -Text 'queued recover cancellation constructs zero share list and invokes zero worker' `
    -Message 'Shamir recovery must retain queued zero-list cancellation coverage.'
  Require-Text `
    -Path 'test/toolbox_shamir_resource_preflight_test.dart' `
    -Text 'running split cancellation releases CPU only after late shares are wiped' `
    -Message 'Shamir split must wipe late results before releasing the shared CPU slot.'
  Require-Text `
    -Path 'test/toolbox_shamir_resource_preflight_test.dart' `
    -Text 'running recover cancellation releases CPU only after late secret is wiped' `
    -Message 'Shamir recovery must wipe late secrets before releasing the shared CPU slot.'
  Require-Text `
    -Path 'test/toolbox_shamir_resource_preflight_test.dart' `
    -Text 'view-focus loss cancels queued Shamir before materialization' `
    -Message 'Shamir must cancel queued work when its view loses focus.'
  Require-Text `
    -Path 'test/toolbox_shamir_resource_preflight_test.dart' `
    -Text 'dispose cancels queued Shamir before materialization' `
    -Message 'Shamir dispose must cancel queued work before request construction.'

  Require-Text `
    -Path $steganographyWorkersPath `
    -Text 'checkFileWriteCapacityFromLengths' `
    -Message 'Steganography capacity previews must pass secret lengths instead of file bodies.'
  Require-Text `
    -Path 'test/toolbox_steganography_capacity_descriptor_test.dart' `
    -Text 'file preview accepts a length without owning the secret body' `
    -Message 'Steganography must retain descriptor-only capacity regression coverage.'
  Require-Text `
    -Path $steganographyFacadePath `
    -Text 'toolboxSecurityWorkAdmissionController' `
    -Message 'Steganography production work must use the root shared admission controller.'
  Require-Text `
    -Path $steganographyResourceExecutionPath `
    -Text 'steganographyScheduleStegoStage' `
    -Message 'Steganography KDF and carrier stages must run as separately admitted workers.'
  foreach ($retiredStegoCall in @(
      '.embedText(',
      '.embedDualText(',
      '.embedFile(',
      '.embedDualFile(',
      '.revealText(',
      '.revealFile('
    )) {
    Forbid-TextUnderPath `
      -Path $steganographyUiRoot `
      -Filter $steganographyUiFilter `
      -Text $retiredStegoCall `
      -Message "Steganography UI must not restore monolithic multi-KDF call $retiredStegoCall"
  }
  Require-Text `
    -Path 'test/toolbox_steganography_admission_test.dart' `
    -Text 'single write/reveal runs one scrypt in each prepared KDF stage only' `
    -Message 'Steganography must retain single-layer per-stage KDF counting coverage.'
  Require-Text `
    -Path 'test/toolbox_steganography_admission_test.dart' `
    -Text 'dual write uses two payload and two locator KDF stages' `
    -Message 'Steganography must retain dual-layer four-stage KDF coverage.'
  Require-Text `
    -Path 'test/toolbox_steganography_admission_test.dart' `
    -Text 'web retained-workspace sum rejects dual Extreme before worker' `
    -Message 'Steganography Web work must fail before the first worker when retained KDF peaks cannot fit.'
  Require-Text `
    -Path 'test/toolbox_steganography_admission_test.dart' `
    -Text 'queued cancel constructs no copy, request, or worker' `
    -Message 'Steganography queued cancellation must retain zero-materialization coverage.'
  Require-Text `
    -Path 'test/toolbox_steganography_admission_test.dart' `
    -Text 'running cancel holds permit through late-result wipe' `
    -Message 'Steganography running cancellation must retain late-result wipe coverage.'
  Require-Text `
    -Path 'test/toolbox_steganography_admission_test.dart' `
    -Text 'only stable authentication failures enter local throttling' `
    -Message 'Steganography throttling must count only typed authentication failures.'
  Require-Text `
    -Path $steganographyResourceExecutionPath `
    -Text 'steganographyRunAdmittedStegoCpuStage' `
    -Message 'Steganography fingerprint, hash, and capacity CPU work must use root admission.'
  Require-Text `
    -Path $steganographyResourceExecutionPath `
    -Text 'StegoSecurityWorkStage.fingerprintCarrier' `
    -Message 'Steganography carrier fingerprints must declare their transient CPU work.'
  Require-Text `
    -Path $steganographyFileOperationsPath `
    -Text 'StegoSecurityWorkStage.hashInput' `
    -Message 'Steganography whole-input hashing must declare its transient CPU work.'
  Require-Text `
    -Path $steganographyCapacityPath `
    -Text 'StegoSecurityWorkStage.capacityCarrier' `
    -Message 'Steganography capacity decoding must declare its transient CPU work.'
  Forbid-TextUnderPath `
    -Path $steganographyUiRoot `
    -Filter $steganographyUiFilter `
    -Text '() => compute(_runStegoCarrierFingerprint' `
    -Message 'Steganography carrier fingerprints must not bypass root CPU admission.'
  Forbid-TextUnderPath `
    -Path $steganographyUiRoot `
    -Filter $steganographyUiFilter `
    -Text '_StegoHashBytesRequest(bytes: source' `
    -Message 'Steganography hashing must not materialize a canonical source in an unadmitted worker request.'
  Require-Text `
    -Path 'test/toolbox_steganography_admission_test.dart' `
    -Text 'queued CPU-only carrier work makes no pre-permit copy request or worker' `
    -Message 'Steganography CPU-only queued cancellation must retain zero-materialization coverage.'
  Require-Text `
    -Path 'test/toolbox_steganography_admission_test.dart' `
    -Text 'running CPU-only cancel wipes owned input before permit release' `
    -Message 'Steganography CPU-only running cancellation must wipe owned input before release.'
  Forbid-TextUnderPath `
    -Path $steganographyUiRoot `
    -Filter $steganographyUiFilter `
    -Text "params: <String, Object?>{'error': error}" `
    -Message 'Steganography UI must not expose raw provider, path, or platform errors.'

  Require-Text `
    -Path 'lib/src/services/app_log_service.dart' `
    -Text "bool.fromEnvironment(" `
    -Message 'Persistent diagnostic logging must require an explicit build-time opt-in.'
  Require-Text `
    -Path 'lib/src/services/app_log_service.dart' `
    -Text "'CVT_ENABLE_DIAGNOSTIC_LOGS'" `
    -Message 'Persistent diagnostic logging must use the reviewed opt-in flag.'
  Require-Text `
    -Path 'lib/src/services/app_log_service.dart' `
    -Text 'kDebugMode &&' `
    -Message 'Persistent diagnostic logging must remain unavailable in release/profile builds.'

  Forbid-TextUnderPath `
    -Path 'lib' `
    -Filter '*.dart' `
    -Text 'borrowBytesForPersistence' `
    -Message 'Production Dart code must not expose raw Password Vault persistence bytes.'
