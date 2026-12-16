/// Explicit test-facing barrel for security page fixtures and ports.
///
/// This is intentionally the only broad security-page export surface. The
/// application shell uses [toolbox_crypto_security_runtime.dart] instead.
library;

export '../features/asymmetric/asymmetric_page_contracts.dart';
export '../../features/file_crypto/application/file_crypto_test_ports.dart';
export '../../features/file_crypto/infrastructure/file_crypto_temp_files.dart'
    show
        cleanupFileCryptoMobileExportPendingForTesting,
        fileCryptoMobilePendingFileForTesting,
        primeFileCryptoTempSessionsAtStartup;
export '../../features/content_media/application/content_media_lifecycle.dart';
export '../../features/content_media/domain/content_media_export_models.dart';
export '../../features/content_media/domain/content_media_limits.dart';
export '../../features/content_media/infrastructure/content_media_ingress.dart';
export '../../features/content_media/infrastructure/content_media_native_export.dart';
export '../../features/content_media/infrastructure/content_media_resource_policy.dart';
export '../../features/content_media/infrastructure/content_media_sensitive_buffers.dart';
export '../../features/content_media/infrastructure/content_media_workflows.dart';
export '../features/hash_check/hash_check_page_contracts.dart';
export '../features/hmac/hmac_page_contracts.dart';
export '../features/image_capacity/image_capacity_page_contracts.dart';
export '../features/key_files/key_files_page_contracts.dart';
export '../features/shamir/shamir_page_contracts.dart';
export '../features/text_crypto/text_crypto_page_contracts.dart';
export '../shared/crypto_picker/crypto_open_picker.dart'
    show
        CryptoKeyFilePickerForTesting,
        CryptoPlatformFilesPickerForTesting,
        materializeCryptoKeyFileInputsForTesting,
        materializeCryptoPickedFileForTesting,
        pickCryptoKeyFileInputsForTesting,
        sensitiveTextFieldContextMenuItemsForTesting;
export '../shared/crypto_picker/crypto_save_support.dart'
    show
        CryptoLocalSaveForTesting,
        CryptoSavePathPickerForTesting,
        CryptoSavePickerForTesting,
        pickCryptoSavePathPurposeBoundForTesting,
        saveCryptoBytesPurposeBoundForTesting;
export '../shared/crypto_picker/secure_private_key_picker.dart'
    show SecurePrivateKeyPathPickerForTesting;
export '../../features/password_vault/infrastructure/password_vault_identifiers.dart'
    show resolvePasswordVaultLocalFileName, resolvePasswordVaultLocalFilePath;
export '../../features/steganography/infrastructure/steganography_key_file_bundle.dart'
    show
        buildStegoKeyFileCombineWorkSpecForTesting,
        combineStegoKeyFilesForTesting;
export '../../features/steganography/infrastructure/steganography_security_work.dart'
    show
        StegoSecurityWorkStage,
        buildStegoWorkSpecForTesting,
        runStegoAdmittedStageForTesting,
        shouldCountStegoDecodeFailureForTesting,
        validateStegoPermanentFitForTesting;
export '../shared/sensitive_clipboard_coordinator.dart'
    show buildSensitiveClipboardHarnessForTesting;
export '../features/otp/otp_tool_page.dart'
    show OtpToolPage, buildOtpToolPageForTesting;
export '../features/password_generator/password_generator_page.dart'
    show buildPasswordGeneratorPageForTesting;
export '../features/file_crypto/file_crypto_output_export.dart'
    show resolveFileCryptoTemporaryExportTargetForTesting;
export '../features/file_crypto/file_crypto_security_work.dart'
    show
        parseFileCryptoDerivedKeyMaterialBitsForTesting,
        parseFileCryptoFixedTargetMiBForTesting,
        parseFileCryptoMaximumCoverChunksForTesting,
        runFileCryptoMemoryEncryptWorkerForTesting;
export '../features/file_crypto/file_crypto_source_io.dart'
    show readFileCryptoWebSourceForTesting;
export '../features/veracrypt/veracrypt_creation_risk.dart'
    show
        assessVeraCryptCreateRisk,
        showVeraCryptCreateRiskConfirmationForTesting,
        VeraCryptCreateRiskAssessment;
export '../features/veracrypt/veracrypt_output_export.dart'
    show
        resolveVeraCryptNativeFatExportDestinationForTesting,
        saveOwnedVeraCryptBytesPurposeBoundForTesting;
export '../features/veracrypt/veracrypt_page_base.dart'
    show VeraCryptPageSection;
export '../features/veracrypt/veracrypt_page_contracts.dart'
    show
        VeraCryptCreateWorkerForTesting,
        VeraCryptOpenPickerForTesting,
        VeraCryptOpenSessionWorkerForTesting;
export '../features/veracrypt/veracrypt_security_work.dart'
    show
        buildVeraCryptCreateWorkSpecForTesting,
        buildVeraCryptFatDirectoryWorkSpecForTesting,
        buildVeraCryptFatStreamWorkSpecForTesting,
        buildVeraCryptFatWebWorkSpecForTesting,
        buildVeraCryptUnlockWorkSpecForTesting,
        scheduleVeraCryptSecurityWorkForTesting;
export '../features/veracrypt/veracrypt_source_picker.dart'
    show
        bindVeraCryptCreateSourceDigestForTesting,
        readVeraCryptCreateSourceBoundedForTesting,
        validateVeraCryptCreateSourceMetadataForTesting;

export 'toolbox_crypto_security/toolbox_crypto_security_asymmetric.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_authenticator.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_content_media.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_file_crypto.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_hash_check.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_hmac.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_hub.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_image_capacity.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_key_files.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_password_vault.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_public_space.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_settings.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_shamir.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_shared.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_steganography.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_text_crypto.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_veracrypt.dart';
export 'toolbox_crypto_security/toolbox_crypto_security_veracrypt_widgets.dart';
