import 'dart:ffi';

@Native<
  Int32 Function(Pointer<Uint8>, IntPtr, Uint8, Uint64, Uint64, Pointer<Uint64>)
>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_fingerprint_mapping_start',
)
external int startMappingNative(
  Pointer<Uint8> salt,
  int size,
  int mode,
  int passphrase,
  int factor,
  Pointer<Uint64> outputJob,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, Pointer<Uint8>, IntPtr)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_fingerprint_mapping_poll',
)
external int pollMappingNative(
  int job,
  Pointer<Uint8> status,
  Pointer<Uint8> output,
  int capacity,
);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Uint64,
    Uint64,
    Uint64,
    Uint32,
    Pointer<Uint64>,
  )
>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_password_derivation_job_start',
)
external int startJobNative(
  Pointer<Uint8> config,
  int size,
  int shortHandle,
  int master,
  int factor,
  int count,
  Pointer<Uint64> outputJob,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    Pointer<Uint64>,
    IntPtr,
    Pointer<IntPtr>,
  )
>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_password_derivation_job_poll',
)
external int pollJobNative(
  int job,
  Pointer<Uint8> status,
  Pointer<Uint64> output,
  int capacity,
  Pointer<IntPtr> count,
);

@Native<Int32 Function(Uint64)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_password_derivation_job_destroy',
)
external int destroyJobNative(int job);

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Uint64,
    Uint64,
    Uint64,
    Uint32,
    Pointer<Uint64>,
    IntPtr,
  )
>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_password_derivation_generate',
)
external int deriveNative(
  Pointer<Uint8> config,
  int size,
  int shortHandle,
  int master,
  int factor,
  int count,
  Pointer<Uint64> output,
  int capacity,
);

@Native<Int32 Function(Pointer<Uint64>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_password_derivation_random_secret',
)
external int randomSecretNative(Pointer<Uint64> output);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<IntPtr>,
    Pointer<Uint64>,
  )
>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_password_derivation_export',
)
external int exportNative(
  int factor,
  Pointer<Uint8> salt,
  int saltLength,
  Pointer<Uint8> output,
  int capacity,
  Pointer<IntPtr> written,
  Pointer<Uint64> recovery,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint64>,
  )
>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_password_derivation_restore',
)
external int restoreNative(
  int recovery,
  Pointer<Uint8> salt,
  int saltLength,
  Pointer<Uint8> envelope,
  int size,
  Pointer<Uint64> output,
);
