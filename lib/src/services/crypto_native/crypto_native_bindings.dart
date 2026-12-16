// Native asset bindings. Keep this file free of application policy.
import 'dart:ffi';

@Native<Uint32 Function()>(symbol: 'cvt_crypto_core_abi_version')
external int cvtCryptoCoreAbiVersion();

@Native<Uint64 Function()>(symbol: 'cvt_crypto_core_capabilities')
external int cvtCryptoCoreCapabilities();

@Native<UintPtr Function(UintPtr)>(symbol: 'cvt_crypto_credential_edit_reserve')
external int cvtCryptoCredentialEditReserve(int maximum);

@Native<Int32 Function(IntPtr, Pointer<Uint8>)>(
  symbol: 'cvt_crypto_secure_memory_probe',
)
external int cvtCryptoSecureMemoryProbe(
  int capacity,
  Pointer<Uint8> outputProtection,
);

@Native<
  Int32 Function(
    IntPtr,
    Pointer<Uint8>,
    Pointer<Uint8>,
    Pointer<Uint32>,
    Pointer<Uint64>,
    Pointer<Uint64>,
    Pointer<Uint64>,
    Pointer<Uint64>,
  )
>(symbol: 'cvt_crypto_secure_memory_probe_detailed')
external int cvtCryptoSecureMemoryProbeDetailed(
  int capacity,
  Pointer<Uint8> outputProtection,
  Pointer<Uint8> outputFailureReason,
  Pointer<Uint32> outputOsErrorCode,
  Pointer<Uint64> outputRequestedBytes,
  Pointer<Uint64> outputWorkingSetMinimumBytes,
  Pointer<Uint64> outputWorkingSetMaximumBytes,
  Pointer<Uint64> outputAttemptedMinimumBytes,
);

@Native<
  Int32 Function(
    IntPtr,
    Pointer<Uint8>,
    Pointer<Uint8>,
    Pointer<Uint32>,
    Pointer<Uint64>,
    Pointer<Uint64>,
    Pointer<Uint64>,
    Pointer<Uint64>,
  )
>(symbol: 'cvt_crypto_argon2_workspace_probe_detailed')
external int cvtCryptoArgon2WorkspaceProbeDetailed(
  int capacity,
  Pointer<Uint8> outputProtection,
  Pointer<Uint8> outputFailureReason,
  Pointer<Uint32> outputOsErrorCode,
  Pointer<Uint64> outputRequestedBytes,
  Pointer<Uint64> outputWorkingSetMinimumBytes,
  Pointer<Uint64> outputWorkingSetMaximumBytes,
  Pointer<Uint64> outputAttemptedMinimumBytes,
);

@Native<Int32 Function(Uint8)>(
  symbol: 'cvt_crypto_secure_memory_set_session_consent',
)
external int cvtCryptoSecureMemorySetSessionConsent(int allowUnlocked);

@Native<
  Int32 Function(
    Pointer<Uint16>,
    IntPtr,
    IntPtr,
    Pointer<Uint64>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_crypto_protected_secret_create_utf16')
external int cvtCryptoProtectedSecretCreateUtf16(
  Pointer<Uint16> input,
  int inputLength,
  int maxUtf8Bytes,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputProtection,
);

@Native<
  Int32 Function(
    Uint64,
    IntPtr,
    IntPtr,
    Uint32,
    Pointer<IntPtr>,
    Pointer<IntPtr>,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_crypto_protected_credential_edit_scalar')
external int cvtCryptoProtectedCredentialEditScalar(
  int handle,
  int start,
  int end,
  int scalar,
  Pointer<IntPtr> outputUtf16Length,
  Pointer<IntPtr> outputScalarLength,
  Pointer<IntPtr> outputCursorScalarOffset,
);

@Native<
  Int32 Function(
    Uint64,
    Uint8,
    Uint8,
    Uint8,
    Pointer<Uint64>,
    Pointer<IntPtr>,
    Pointer<Uint32>,
    Pointer<Uint64>,
    IntPtr,
  )
>(symbol: 'cvt_crypto_secure_keyboard_create')
external int cvtCryptoSecureKeyboardCreate(
  int credentialHandle,
  int page,
  int randomized,
  int layerCount,
  Pointer<Uint64> outputHandle,
  Pointer<IntPtr> outputCount,
  Pointer<Uint32> outputScalars,
  Pointer<Uint64> outputTokens,
  int outputCapacity,
);

@Native<
  Int32 Function(
    Uint64,
    Uint64,
    IntPtr,
    IntPtr,
    Pointer<IntPtr>,
    Pointer<IntPtr>,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_crypto_secure_keyboard_apply')
external int cvtCryptoSecureKeyboardApply(
  int keyboardHandle,
  int token,
  int start,
  int end,
  Pointer<IntPtr> outputUtf16Length,
  Pointer<IntPtr> outputScalarLength,
  Pointer<IntPtr> outputCursorScalarOffset,
);

@Native<Int32 Function(Uint64)>(symbol: 'cvt_crypto_secure_keyboard_destroy')
external int cvtCryptoSecureKeyboardDestroy(int keyboardHandle);

@Native<
  Int32 Function(
    Uint64,
    IntPtr,
    IntPtr,
    Pointer<Uint16>,
    IntPtr,
    Pointer<IntPtr>,
    Pointer<IntPtr>,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_crypto_protected_credential_edit_scalar_range')
external int cvtCryptoProtectedCredentialEditScalarRange(
  int handle,
  int start,
  int end,
  Pointer<Uint16> replacement,
  int replacementLength,
  Pointer<IntPtr> outputUtf16Length,
  Pointer<IntPtr> outputScalarLength,
  Pointer<IntPtr> outputCursorScalarOffset,
);

@Native<Int32 Function(Uint64)>(
  symbol: 'cvt_crypto_protected_credential_compact',
)
external int cvtCryptoProtectedCredentialCompact(int handle);

@Native<Int32 Function(Uint64, Pointer<Uint64>, Pointer<Uint8>)>(
  symbol: 'cvt_crypto_protected_secret_duplicate',
)
external int cvtCryptoProtectedSecretDuplicate(
  int handle,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputProtection,
);

@Native<Int32 Function(IntPtr, Pointer<Uint64>, Pointer<Uint8>)>(
  symbol: 'cvt_crypto_protected_credential_generate',
)
external int cvtCryptoProtectedCredentialGenerate(
  int scalarLength,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputProtection,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    Pointer<IntPtr>,
    Pointer<IntPtr>,
    Pointer<IntPtr>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_crypto_protected_secret_metadata')
external int cvtCryptoProtectedSecretMetadata(
  int handle,
  Pointer<Uint8> outputKind,
  Pointer<IntPtr> outputUtf8Length,
  Pointer<IntPtr> outputUtf16Length,
  Pointer<IntPtr> outputScalarLength,
  Pointer<Uint8> outputProtection,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>)>(
  symbol: 'cvt_crypto_protected_credential_strength',
)
external int cvtCryptoProtectedCredentialStrength(
  int handle,
  Pointer<Uint8> outputScore,
);

@Native<Int32 Function(Uint64, Uint64, Pointer<Uint8>)>(
  symbol: 'cvt_crypto_protected_secret_equals',
)
external int cvtCryptoProtectedSecretEquals(
  int leftHandle,
  int rightHandle,
  Pointer<Uint8> outputEqual,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Uint32,
    Uint32,
    IntPtr,
    Pointer<Uint64>,
    Pointer<Uint8>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_crypto_protected_secret_argon2id_derive')
external int cvtCryptoProtectedSecretArgon2idDerive(
  int credentialHandle,
  Pointer<Uint8> salt,
  int saltLength,
  int memoryKib,
  int iterations,
  int parallelism,
  int outputLength,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputKeyProtection,
  Pointer<Uint8> outputWorkspaceProtection,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Uint32,
    Uint32,
    IntPtr,
    Pointer<Uint64>,
    Pointer<Uint8>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_crypto_protected_secret_crypto_argon2id_derive')
external int cvtCryptoProtectedSecretCryptoArgon2idDerive(
  int credentialHandle,
  Pointer<Uint8> keyFile,
  int keyFileLength,
  Pointer<Uint8> salt,
  int saltLength,
  Pointer<Uint8> context,
  int contextLength,
  int memoryKib,
  int iterations,
  int parallelism,
  int outputLength,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputKeyProtection,
  Pointer<Uint8> outputWorkspaceProtection,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    IntPtr,
    Pointer<Uint64>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_crypto_protected_secret_hkdf_sha256_derive')
external int cvtCryptoProtectedSecretHkdfSha256Derive(
  int keyHandle,
  Pointer<Uint8> salt,
  int saltLength,
  Pointer<Uint8> info,
  int infoLength,
  int outputLength,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputProtection,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Uint32,
    Uint32,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_crypto_protected_credential_derive_key_file')
external int cvtCryptoProtectedCredentialDeriveKeyFile(
  int credentialHandle,
  Pointer<Uint8> saltText,
  int saltTextLength,
  int memoryKib,
  int iterations,
  int parallelism,
  int requestedOutputLength,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
  Pointer<Uint8> outputWorkspaceProtection,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Uint32,
    Uint32,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_crypto_protected_credential_derive_salted_password')
external int cvtCryptoProtectedCredentialDeriveSaltedPassword(
  int credentialHandle,
  Pointer<Uint8> salt,
  int saltLength,
  int memoryKib,
  int iterations,
  int parallelism,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
  Pointer<Uint8> outputWorkspaceProtection,
);

@Native<
  Int32 Function(
    Uint64,
    IntPtr,
    Uint32,
    Uint8,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_crypto_protected_secret_aead_process')
external int cvtCryptoProtectedSecretAeadProcess(
  int keyHandle,
  int keyOffset,
  int algorithmId,
  int encrypt,
  Pointer<Uint8> nonce,
  int nonceLength,
  Pointer<Uint8> associatedData,
  int associatedDataLength,
  Pointer<Uint8> input,
  int inputLength,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<
  Int32 Function(Uint64, Uint32, Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr)
>(symbol: 'cvt_crypto_protected_secret_hmac')
external int cvtCryptoProtectedSecretHmac(
  int keyHandle,
  int algorithmId,
  Pointer<Uint8> input,
  int inputLength,
  Pointer<Uint8> output,
  int outputLength,
);

@Native<
  Int32 Function(
    Uint64,
    Uint32,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    IntPtr,
    IntPtr,
    Pointer<Uint64>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_crypto_stego_position_session_create')
external int cvtCryptoStegoPositionSessionCreate(
  int keyHandle,
  int algorithm,
  Pointer<Uint8> domain,
  int domainLength,
  Pointer<Uint8> context,
  int contextLength,
  int total,
  int count,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputProtection,
);

@Native<
  Int32 Function(Uint64, IntPtr, Pointer<Uint32>, IntPtr, Pointer<IntPtr>)
>(symbol: 'cvt_crypto_stego_position_session_next')
external int cvtCryptoStegoPositionSessionNext(
  int handle,
  int start,
  Pointer<Uint32> output,
  int outputCapacity,
  Pointer<IntPtr> outputCount,
);

@Native<Int32 Function(Uint64)>(
  symbol: 'cvt_crypto_stego_position_session_destroy',
)
external int cvtCryptoStegoPositionSessionDestroy(int handle);

@Native<
  Int32 Function(Uint64, Uint32, Uint64, Uint8, Pointer<Uint64>, Pointer<Uint8>)
>(symbol: 'cvt_crypto_protected_credential_hotp_base32')
external int cvtCryptoProtectedCredentialHotpBase32(
  int credentialHandle,
  int algorithmId,
  int counter,
  int digits,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputProtection,
);

@Native<Int32 Function(Uint64)>(symbol: 'cvt_crypto_protected_secret_destroy')
external int cvtCryptoProtectedSecretDestroy(int handle);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
    Pointer<Uint64>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_authenticator_extended_v1_parse_otpauth')
external int cvtAuthenticatorExtendedV1ParseOtpAuth(
  int uriHandle,
  Pointer<Uint8> outputMetadata,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
  Pointer<Uint64> outputSeedHandle,
  Pointer<Uint8> outputSeedProtection,
);

@Native<
  Int32 Function(
    Uint64,
    Uint64,
    Uint32,
    Uint32,
    Uint32,
    Pointer<Uint32>,
    IntPtr,
    Pointer<Uint64>,
    Pointer<Uint8>,
    Pointer<Uint8>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_vault1_create')
external int cvtVault1Create(
  int primaryCredential,
  int decoyCredential,
  int memoryKib,
  int iterations,
  int parallelism,
  Pointer<Uint32> stageAlgorithmIds,
  int stageCount,
  Pointer<Uint64> outputSessionHandle,
  Pointer<Uint8> outputViewIndex,
  Pointer<Uint8> outputKeyProtection,
  Pointer<Uint8> outputWorkspaceProtection,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Uint64,
    Pointer<Uint64>,
    Pointer<Uint8>,
    Pointer<Uint8>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_vault1_unlock')
external int cvtVault1Unlock(
  Pointer<Uint8> container,
  int containerLength,
  int credential,
  Pointer<Uint64> outputSessionHandle,
  Pointer<Uint8> outputViewIndex,
  Pointer<Uint8> outputKeyProtection,
  Pointer<Uint8> outputWorkspaceProtection,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Pointer<IntPtr>)>(
  symbol: 'cvt_vault1_session_index',
)
external int cvtVault1SessionIndex(
  int sessionHandle,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Pointer<IntPtr>)>(
  symbol: 'cvt_vault1_session_serialize',
)
external int cvtVault1SessionSerialize(
  int sessionHandle,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Pointer<IntPtr>)>(
  symbol: 'cvt_vault1_session_lineage',
)
external int cvtVault1SessionLineage(
  int sessionHandle,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Pointer<IntPtr>)>(
  symbol: 'cvt_vault1_authenticator_index',
)
external int cvtVault1AuthenticatorIndex(
  int sessionHandle,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Pointer<IntPtr>)>(
  symbol: 'cvt_vault1_authenticator_extended_v1_index',
)
external int cvtVault1AuthenticatorExtendedV1Index(
  int sessionHandle,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_vault1_authenticator_extended_v1_code')
external int cvtVault1AuthenticatorExtendedV1Code(
  int sessionHandle,
  Pointer<Uint8> recordId,
  int counter,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<Int32 Function(Pointer<Uint8>, IntPtr, Pointer<Uint64>)>(
  symbol: 'cvt_vault1_import_plan_create',
)
external int cvtVault1ImportPlanCreate(
  Pointer<Uint8> pathUtf8,
  int pathLength,
  Pointer<Uint64> outputPlanHandle,
);

@Native<
  Int32 Function(
    Uint64,
    Int32,
    Int32,
    Int32,
    Int32,
    Int32,
    Int32,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_vault1_import_plan_preview')
external int cvtVault1ImportPlanPreview(
  int planHandle,
  int titleColumn,
  int usernameColumn,
  int urlColumn,
  int hintColumn,
  int notesColumn,
  int passwordColumn,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<
  Int32 Function(
    Uint64,
    Uint64,
    Int32,
    Int32,
    Int32,
    Int32,
    Int32,
    Int32,
    Pointer<Uint32>,
    Pointer<Uint32>,
    Pointer<Uint32>,
  )
>(symbol: 'cvt_vault1_import_plan_apply')
external int cvtVault1ImportPlanApply(
  int sessionHandle,
  int planHandle,
  int titleColumn,
  int usernameColumn,
  int urlColumn,
  int hintColumn,
  int notesColumn,
  int passwordColumn,
  Pointer<Uint32> outputImported,
  Pointer<Uint32> outputDuplicates,
  Pointer<Uint32> outputInvalid,
);

@Native<Int32 Function(Uint64)>(symbol: 'cvt_vault1_import_plan_destroy')
external int cvtVault1ImportPlanDestroy(int planHandle);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    Uint64,
    Uint64,
    Uint64,
    Uint64,
    Uint64,
    Uint64,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_vault1_session_upsert')
external int cvtVault1SessionUpsert(
  int sessionHandle,
  Pointer<Uint8> recordId,
  int titleHandle,
  int usernameHandle,
  int urlHandle,
  int hintHandle,
  int notesHandle,
  int secretHandle,
  Pointer<Uint8> outputRecordId,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    Uint64,
    Uint64,
    Uint8,
    Uint32,
    Uint8,
    Uint64,
    Uint64,
    Uint64,
    Uint64,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_vault1_authenticator_upsert')
external int cvtVault1AuthenticatorUpsert(
  int sessionHandle,
  Pointer<Uint8> recordId,
  int issuerHandle,
  int accountNameHandle,
  int accountType,
  int algorithmId,
  int digits,
  int movingFactor,
  int createdAtUnixMicros,
  int updatedAtUnixMicros,
  int secretHandle,
  Pointer<Uint8> outputRecordId,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    Uint64,
    Uint64,
    Uint8,
    Uint32,
    Uint8,
    Uint64,
    Uint64,
    Uint64,
    Uint64,
    Uint64,
    Uint8,
    Uint64,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_vault1_authenticator_extended_v1_upsert')
external int cvtVault1AuthenticatorExtendedV1Upsert(
  int sessionHandle,
  Pointer<Uint8> recordId,
  int issuerHandle,
  int accountNameHandle,
  int accountType,
  int algorithmId,
  int digits,
  int movingFactor,
  int createdAtUnixMicros,
  int updatedAtUnixMicros,
  int groupHandle,
  int iconKeyHandle,
  int favorite,
  int secretHandle,
  Pointer<Uint8> outputRecordId,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>)>(
  symbol: 'cvt_vault1_session_remove',
)
external int cvtVault1SessionRemove(int sessionHandle, Pointer<Uint8> recordId);

@Native<
  Int32 Function(Uint64, Pointer<Uint8>, Uint8, Pointer<Uint64>, Pointer<Uint8>)
>(symbol: 'cvt_vault1_session_reveal_field')
external int cvtVault1SessionRevealField(
  int sessionHandle,
  Pointer<Uint8> recordId,
  int fieldId,
  Pointer<Uint64> outputSecretHandle,
  Pointer<Uint8> outputProtection,
);

@Native<Int32 Function(Uint64, Uint64, Pointer<Uint8>)>(
  symbol: 'cvt_vault1_session_rewrap',
)
external int cvtVault1SessionRewrap(
  int sessionHandle,
  int credential,
  Pointer<Uint8> outputWorkspaceProtection,
);

@Native<Int32 Function(Uint64)>(symbol: 'cvt_vault1_session_destroy')
external int cvtVault1SessionDestroy(int sessionHandle);

@Native<Int32 Function(Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_crypto_random_fill',
)
external int cvtCryptoRandomFill(Pointer<Uint8> output, int outputLength);

@Native<Int32 Function(Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_crypto_secure_zero',
)
external int cvtCryptoSecureZero(Pointer<Uint8> data, int dataLength);

@Native<Int32 Function(Pointer<Uint8>, IntPtr, Uint8)>(
  symbol: 'cvt_crypto_secure_overwrite_delete',
)
external int cvtCryptoSecureOverwriteDelete(
  Pointer<Uint8> pathUtf8,
  int pathLength,
  int deleteAfterOverwrite,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
  )
>(symbol: 'cvt_crypto_hkdf_sha256')
external int cvtCryptoHkdfSha256(
  Pointer<Uint8> inputKeyMaterial,
  int inputKeyMaterialLength,
  Pointer<Uint8> salt,
  int saltLength,
  Pointer<Uint8> info,
  int infoLength,
  Pointer<Uint8> output,
  int outputLength,
);

@Native<
  Int32 Function(
    Uint32,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
  )
>(symbol: 'cvt_crypto_hmac')
external int cvtCryptoHmac(
  int algorithmId,
  Pointer<Uint8> key,
  int keyLength,
  Pointer<Uint8> input,
  int inputLength,
  Pointer<Uint8> output,
  int outputLength,
);

@Native<Int32 Function(Uint32, Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_crypto_hash',
)
external int cvtCryptoHash(
  int algorithmId,
  Pointer<Uint8> input,
  int inputLength,
  Pointer<Uint8> output,
  int outputLength,
);

@Native<Int32 Function(Uint32, Pointer<Uint64>)>(
  symbol: 'cvt_crypto_hash_session_create',
)
external int cvtCryptoHashSessionCreate(
  int algorithmId,
  Pointer<Uint64> outputHandle,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_crypto_hash_session_update',
)
external int cvtCryptoHashSessionUpdate(
  int handle,
  Pointer<Uint8> input,
  int inputLength,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_crypto_hash_session_finalize',
)
external int cvtCryptoHashSessionFinalize(
  int handle,
  Pointer<Uint8> output,
  int outputLength,
);

@Native<Int32 Function(Uint64)>(symbol: 'cvt_crypto_hash_session_destroy')
external int cvtCryptoHashSessionDestroy(int handle);

@Native<
  Int32 Function(
    Pointer<Uint32>,
    Pointer<Uint64>,
    Pointer<Uint8>,
    Pointer<Uint32>,
    Pointer<Uint32>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint32>,
    IntPtr,
  )
>(symbol: 'cvt_crypto_hotp_batch')
external int cvtCryptoHotpBatch(
  Pointer<Uint32> algorithmIds,
  Pointer<Uint64> counters,
  Pointer<Uint8> digits,
  Pointer<Uint32> secretOffsets,
  Pointer<Uint32> secretLengths,
  int itemCount,
  Pointer<Uint8> secrets,
  int secretsLength,
  Pointer<Uint32> outputCodes,
  int outputCount,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
  )
>(symbol: 'cvt_crypto_chacha20_keystream')
external int cvtCryptoChaCha20Keystream(
  Pointer<Uint8> key,
  int keyLength,
  Pointer<Uint8> nonce,
  int nonceLength,
  Pointer<Uint8> output,
  int outputLength,
);

@Native<
  Int32 Function(
    Uint32,
    Uint8,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_crypto_aead_process')
external int cvtCryptoAeadProcess(
  int algorithmId,
  int encrypt,
  Pointer<Uint8> key,
  int keyLength,
  Pointer<Uint8> nonce,
  int nonceLength,
  Pointer<Uint8> associatedData,
  int associatedDataLength,
  Pointer<Uint8> input,
  int inputLength,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<
  Int32 Function(
    Uint64,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint32>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint64>,
  )
>(symbol: 'cvt_crypto_file_session_create')
external int cvtCryptoFileSessionCreate(
  int payloadKeyHandle,
  int payloadKeyMaterialBits,
  Pointer<Uint8> fileSalt,
  int fileSaltLength,
  Pointer<Uint8> algorithmId,
  int algorithmIdLength,
  Pointer<Uint32> stageAlgorithmIds,
  int stageCount,
  Pointer<Uint8> nonceSeed,
  int nonceSeedLength,
  Pointer<Uint8> header,
  int headerLength,
  Pointer<Uint64> outputHandle,
);

@Native<
  Int32 Function(
    Uint64,
    Uint8,
    Uint64,
    Uint64,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_crypto_file_session_process')
external int cvtCryptoFileSessionProcess(
  int handle,
  int encrypt,
  int chunkIndex,
  int chunkCount,
  int expectedPlainLength,
  Pointer<Uint8> input,
  int inputLength,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<Int32 Function(Uint64)>(symbol: 'cvt_crypto_file_session_destroy')
external int cvtCryptoFileSessionDestroy(int handle);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_crypto_file_session_transcript_update',
)
external int cvtCryptoFileSessionTranscriptUpdate(
  int handle,
  Pointer<Uint8> input,
  int inputLength,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_crypto_file_session_transcript_finalize',
)
external int cvtCryptoFileSessionTranscriptFinalize(
  int handle,
  Pointer<Uint8> output,
  int outputLength,
);

@Native<Int32 Function(Uint32, Uint32, Pointer<Uint64>)>(
  symbol: 'cvt_crypto_asymmetric_key_generate',
)
external int cvtCryptoAsymmetricKeyGenerate(
  int algorithmId,
  int parameter,
  Pointer<Uint64> outputHandle,
);

@Native<Int32 Function(Pointer<Uint8>, IntPtr, Uint64, Pointer<Uint64>)>(
  symbol: 'cvt_crypto_asymmetric_key_parse',
)
external int cvtCryptoAsymmetricKeyParse(
  Pointer<Uint8> pem,
  int pemLength,
  int passphraseHandle,
  Pointer<Uint64> outputHandle,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Uint64,
    Pointer<Uint64>,
  )
>(symbol: 'cvt_crypto_asymmetric_key_parse_file')
external int cvtCryptoAsymmetricKeyParseFile(
  Pointer<Uint8> pathUtf8,
  int pathLength,
  Pointer<Uint8> expectedSha256,
  int expectedSha256Length,
  int passphraseHandle,
  Pointer<Uint64> outputHandle,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint32>,
    Pointer<Uint32>,
    Pointer<Uint8>,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_crypto_asymmetric_key_info')
external int cvtCryptoAsymmetricKeyInfo(
  int handle,
  Pointer<Uint32> algorithmId,
  Pointer<Uint32> bits,
  Pointer<Uint8> isPrivate,
  Pointer<Uint8> sourceWasEncrypted,
);

@Native<
  Int32 Function(Uint64, Uint8, Uint64, Pointer<Uint8>, IntPtr, Pointer<IntPtr>)
>(symbol: 'cvt_crypto_asymmetric_key_export')
external int cvtCryptoAsymmetricKeyExport(
  int handle,
  int privateKey,
  int passphraseHandle,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<
  Int32 Function(Uint64, Uint64, Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr)
>(symbol: 'cvt_crypto_asymmetric_key_export_private_file')
external int cvtCryptoAsymmetricKeyExportPrivateFile(
  int handle,
  int passphraseHandle,
  Pointer<Uint8> pathUtf8,
  int pathLength,
  Pointer<Uint8> outputSha256,
  int outputSha256Length,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_crypto_asymmetric_key_fingerprint',
)
external int cvtCryptoAsymmetricKeyFingerprint(
  int handle,
  Pointer<Uint8> output,
  int outputLength,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_crypto_asymmetric_key_sign')
external int cvtCryptoAsymmetricKeySign(
  int handle,
  Pointer<Uint8> message,
  int messageLength,
  Pointer<Uint8> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
  )
>(symbol: 'cvt_crypto_asymmetric_key_verify')
external int cvtCryptoAsymmetricKeyVerify(
  int handle,
  Pointer<Uint8> message,
  int messageLength,
  Pointer<Uint8> signature,
  int signatureLength,
  Pointer<Uint8> outputValid,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
  )
>(symbol: 'cvt_crypto_asymmetric_recipient_prepare')
external int cvtCryptoAsymmetricRecipientPrepare(
  int handle,
  Pointer<Uint8> outputSecret,
  int outputSecretLength,
  Pointer<Uint8> outputCapsule,
  int outputCapsuleCapacity,
  Pointer<IntPtr> outputCapsuleLength,
  Pointer<Uint8> outputSalt,
  int outputSaltCapacity,
  Pointer<IntPtr> outputSaltLength,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
  )
>(symbol: 'cvt_crypto_asymmetric_recipient_recover')
external int cvtCryptoAsymmetricRecipientRecover(
  int handle,
  Pointer<Uint8> capsule,
  int capsuleLength,
  Pointer<Uint8> derivationSalt,
  int derivationSaltLength,
  Pointer<Uint8> outputSecret,
  int outputSecretLength,
);

@Native<Int32 Function(Uint64)>(symbol: 'cvt_crypto_asymmetric_key_destroy')
external int cvtCryptoAsymmetricKeyDestroy(int handle);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Uint32,
    Uint32,
    Uint32,
    Uint32,
    Pointer<Uint64>,
    Pointer<Uint8>,
    IntPtr,
  )
>(symbol: 'cvt_crypto_veracrypt_session_open')
external int cvtCryptoVeraCryptSessionOpen(
  int credentialHandle,
  Pointer<Uint8> keyFilePool,
  int keyFilePoolLength,
  Pointer<Uint8> header,
  int headerLength,
  int pim,
  int kdfMask,
  int cipherChainMask,
  int iterationOverride,
  int argon2MemoryKibOverride,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputMetadata,
  int outputMetadataLength,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Uint32,
    Uint32,
    Uint32,
    Uint32,
    Uint64,
    Uint64,
    Uint64,
    Uint64,
    Uint32,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint64>,
    Pointer<Uint8>,
    IntPtr,
  )
>(symbol: 'cvt_crypto_veracrypt_session_create')
external int cvtCryptoVeraCryptSessionCreate(
  int credentialHandle,
  Pointer<Uint8> keyFilePool,
  int keyFilePoolLength,
  int pim,
  int kdfId,
  int cipherChainId,
  int iterationOverride,
  int argon2MemoryKibOverride,
  int hiddenVolumeSize,
  int volumeSize,
  int encryptedAreaStart,
  int encryptedAreaLength,
  int sectorSize,
  Pointer<Uint8> outputPrimaryHeader,
  int outputPrimaryHeaderLength,
  Pointer<Uint8> outputBackupHeader,
  int outputBackupHeaderLength,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputMetadata,
  int outputMetadataLength,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Uint64, Uint8)>(
  symbol: 'cvt_crypto_veracrypt_session_crypt',
)
external int cvtCryptoVeraCryptSessionCrypt(
  int handle,
  Pointer<Uint8> data,
  int dataLength,
  int dataUnitStart,
  int encrypt,
);

@Native<Int32 Function(Uint64)>(symbol: 'cvt_crypto_veracrypt_session_destroy')
external int cvtCryptoVeraCryptSessionDestroy(int handle);

@Native<Uint32 Function()>(symbol: 'cvt_vc_core_abi_version')
external int cvtVeraCryptCoreAbiVersion();

@Native<Int32 Function(Pointer<Uint8>, IntPtr)>(symbol: 'cvt_vc_random_fill')
external int cvtVeraCryptRandomFill(Pointer<Uint8> output, int outputLength);

@Native<Int32 Function(Pointer<Uint8>, IntPtr)>(symbol: 'cvt_vc_secure_zero')
external int cvtVeraCryptSecureZero(Pointer<Uint8> data, int dataLength);
