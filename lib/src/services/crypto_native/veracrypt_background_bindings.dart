import 'dart:async';
import 'dart:ffi';
import 'dart:typed_data';

import 'crypto_native_bindings.dart';
import 'crypto_native_models.dart';
import 'native_background_call.dart';

const _asset =
    'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';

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
    Pointer<Int32>,
  )
>(assetId: _asset, symbol: 'cvt_crypto_veracrypt_session_open_start')
external int cryptoVeraCryptSessionOpenStart(
  int credentialHandle,
  Pointer<Uint8> keyfilePool,
  int keyfilePoolLen,
  Pointer<Uint8> header,
  int headerLen,
  int pim,
  int kdfMask,
  int chainMask,
  int iterationOverride,
  int argon2MemoryKibOverride,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputMetadata,
  int outputMetadataLen,
  Pointer<Int32> status,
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
    Pointer<Int32>,
  )
>(assetId: _asset, symbol: 'cvt_crypto_veracrypt_session_create_start')
external int cryptoVeraCryptSessionCreateStart(
  int credentialHandle,
  Pointer<Uint8> keyfilePool,
  int keyfilePoolLen,
  int pim,
  int kdfId,
  int chainId,
  int iterationOverride,
  int argon2MemoryKibOverride,
  int hiddenVolumeSize,
  int volumeSize,
  int encryptedAreaStart,
  int encryptedAreaLength,
  int sectorSize,
  Pointer<Uint8> outputPrimaryHeader,
  int outputPrimaryHeaderLen,
  Pointer<Uint8> outputBackupHeader,
  int outputBackupHeaderLen,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputMetadata,
  int outputMetadataLen,
  Pointer<Int32> status,
);

@Native<
  Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Uint64, Uint8, Pointer<Int32>)
>(assetId: _asset, symbol: 'cvt_crypto_veracrypt_session_crypt_start')
external int cryptoVeraCryptSessionCryptStart(
  int handle,
  Pointer<Uint8> data,
  int dataLen,
  int dataUnitStart,
  int encrypt,
  Pointer<Int32> status,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Pointer<Int32>)>(
  assetId: _asset,
  symbol: 'cvt_veracrypt_create_file_write_start',
)
external int veraCryptCreateFileWriteStart(
  int handle,
  Pointer<Uint8> bytes,
  int length,
  Pointer<Int32> status,
);

@Native<Int32 Function(Uint64, Uint64, Pointer<Int32>)>(
  assetId: _asset,
  symbol: 'cvt_veracrypt_create_file_seal_start',
)
external int veraCryptCreateFileSealStart(
  int handle,
  int length,
  Pointer<Int32> status,
);

@Native<Int32 Function(Uint64, Uint64, Pointer<Int32>)>(
  assetId: _asset,
  symbol: 'cvt_veracrypt_create_file_publish_start',
)
external int veraCryptCreateFilePublishStart(
  int handle,
  int length,
  Pointer<Int32> status,
);

@Native<Int32 Function(Pointer<Uint8>, IntPtr, Pointer<Int32>)>(
  assetId: _asset,
  symbol: 'cvt_vc_random_fill_start',
)
external int vcRandomFillStart(
  Pointer<Uint8> output,
  int outputLen,
  Pointer<Int32> status,
);

FutureOr<int> invokeVeraCryptSessionOpen(
  bool background,
  int credentialHandle,
  Pointer<Uint8> keyfilePool,
  int keyfilePoolLen,
  Pointer<Uint8> header,
  int headerLen,
  int pim,
  int kdfMask,
  int chainMask,
  int iterationOverride,
  int argon2MemoryKibOverride,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputMetadata,
  int outputMetadataLen,
) {
  if (!background) {
    return cvtCryptoVeraCryptSessionOpen(
      credentialHandle,
      keyfilePool,
      keyfilePoolLen,
      header,
      headerLen,
      pim,
      kdfMask,
      chainMask,
      iterationOverride,
      argon2MemoryKibOverride,
      outputHandle,
      outputMetadata,
      outputMetadataLen,
    );
  }
  return runNativeBackgroundCall(
    (status) => cryptoVeraCryptSessionOpenStart(
      credentialHandle,
      keyfilePool,
      keyfilePoolLen,
      header,
      headerLen,
      pim,
      kdfMask,
      chainMask,
      iterationOverride,
      argon2MemoryKibOverride,
      outputHandle,
      outputMetadata,
      outputMetadataLen,
      status,
    ),
  );
}

FutureOr<int> invokeVeraCryptSessionCreate(
  bool background,
  int credentialHandle,
  Pointer<Uint8> keyfilePool,
  int keyfilePoolLen,
  int pim,
  int kdfId,
  int chainId,
  int iterationOverride,
  int argon2MemoryKibOverride,
  int hiddenVolumeSize,
  int volumeSize,
  int encryptedAreaStart,
  int encryptedAreaLength,
  int sectorSize,
  Pointer<Uint8> outputPrimaryHeader,
  int outputPrimaryHeaderLen,
  Pointer<Uint8> outputBackupHeader,
  int outputBackupHeaderLen,
  Pointer<Uint64> outputHandle,
  Pointer<Uint8> outputMetadata,
  int outputMetadataLen,
) {
  if (!background) {
    return cvtCryptoVeraCryptSessionCreate(
      credentialHandle,
      keyfilePool,
      keyfilePoolLen,
      pim,
      kdfId,
      chainId,
      iterationOverride,
      argon2MemoryKibOverride,
      hiddenVolumeSize,
      volumeSize,
      encryptedAreaStart,
      encryptedAreaLength,
      sectorSize,
      outputPrimaryHeader,
      outputPrimaryHeaderLen,
      outputBackupHeader,
      outputBackupHeaderLen,
      outputHandle,
      outputMetadata,
      outputMetadataLen,
    );
  }
  return runNativeBackgroundCall(
    (status) => cryptoVeraCryptSessionCreateStart(
      credentialHandle,
      keyfilePool,
      keyfilePoolLen,
      pim,
      kdfId,
      chainId,
      iterationOverride,
      argon2MemoryKibOverride,
      hiddenVolumeSize,
      volumeSize,
      encryptedAreaStart,
      encryptedAreaLength,
      sectorSize,
      outputPrimaryHeader,
      outputPrimaryHeaderLen,
      outputBackupHeader,
      outputBackupHeaderLen,
      outputHandle,
      outputMetadata,
      outputMetadataLen,
      status,
    ),
  );
}

CryptoNativeVeraCryptSessionMetadata decodeVeraCryptSessionMetadata(
  Uint8List bytes,
) {
  if (bytes.length != 64 || bytes[0] != 1) {
    throw const CryptoNativeException(
      operation: 'veracrypt_session_metadata',
      code: 5,
    );
  }
  final data = ByteData.sublistView(bytes);
  return CryptoNativeVeraCryptSessionMetadata(
    kdfId: bytes[1],
    cipherChainId: bytes[2],
    keyProtection: CryptoNativeMemoryProtection.fromCode(bytes[3]),
    workspaceProtection: CryptoNativeMemoryProtection.fromCode(bytes[4]),
    iterations: data.getUint32(8, Endian.big),
    memoryKib: data.getUint32(12, Endian.big),
    headerVersion: data.getUint16(16, Endian.big),
    requiredProgramVersion: data.getUint16(18, Endian.big),
    sectorSize: data.getUint32(20, Endian.big),
    flags: data.getUint32(24, Endian.big),
    hiddenVolumeSize: data.getUint64(28, Endian.big),
    volumeSize: data.getUint64(36, Endian.big),
    encryptedAreaStart: data.getUint64(44, Endian.big),
    encryptedAreaLength: data.getUint64(52, Endian.big),
  );
}
