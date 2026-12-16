import 'dart:typed_data';

import '../crypto_native/crypto_native_vault_jobs_stub.dart'
    if (dart.library.ffi) '../crypto_native/crypto_native_vault_v1_ffi.dart';

import 'package:meta/meta.dart';

import '../crypto_native/crypto_native.dart';
import 'password_vault_v1_container_admission.dart';
import 'password_vault_v1_models.dart';
import 'password_vault_v1_open_result_adapter.dart';

/// Runs bounded native jobs while keeping all Dart handles on their owning isolate.
@internal
final class PasswordVaultV1KdfWorker {
  const PasswordVaultV1KdfWorker._();

  static Future<PasswordVaultV1OpenResult> create({
    required CryptoNativeCredentialHandle primaryCredential,
    CryptoNativeCredentialHandle? decoyCredential,
    required PasswordVaultV1KdfParameters kdf,
    required PasswordVaultV1CryptoSuite cryptoSuite,
  }) async {
    kdf.validateForCurrentDevice();
    final primaryLease = primaryCredential.duplicate();
    CryptoNativeCredentialHandle? decoyLease;
    try {
      decoyLease = decoyCredential?.duplicate();
      final native = await CryptoNativeVaultV1Ffi.openJob(
        kind: 1,
        primary: primaryLease,
        decoy: decoyLease,
        memory: kdf.memoryKib,
        iterations: kdf.iterations,
        parallelism: kdf.parallelism,
        input: Uint8List.fromList(cryptoSuite.stageIds),
      );
      return PasswordVaultV1OpenResultAdapter.adopt(native, cryptoSuite);
    } finally {
      decoyLease?.dispose();
      primaryLease.dispose();
    }
  }

  static Future<PasswordVaultV1OpenResult> unlock({
    required Uint8List encryptedContainer,
    required CryptoNativeCredentialHandle credential,
  }) async {
    PasswordVaultV1ContainerAdmission.requireSupportedHeader(
      encryptedContainer,
    );
    final cryptoSuite = _inspectCryptoSuite(encryptedContainer);
    final credentialLease = credential.duplicate();
    try {
      final native = await CryptoNativeVaultV1Ffi.openJob(
        kind: 2,
        primary: credentialLease,
        input: encryptedContainer,
      );
      return PasswordVaultV1OpenResultAdapter.adopt(native, cryptoSuite);
    } finally {
      credentialLease.dispose();
    }
  }
}

PasswordVaultV1CryptoSuite _inspectCryptoSuite(Uint8List encryptedContainer) {
  PasswordVaultV1ContainerAdmission.requireSupportedHeader(encryptedContainer);
  final stageCount =
      encryptedContainer[PasswordVaultV1ContainerAdmission.stageCountOffset];
  try {
    return PasswordVaultV1CryptoSuite(
      List<CryptoNativeAeadAlgorithm>.generate(
        stageCount,
        (index) => CryptoNativeAeadAlgorithm.fromId(
          encryptedContainer[PasswordVaultV1ContainerAdmission.stageIdsOffset +
              index],
        ),
        growable: false,
      ),
    );
  } on ArgumentError {
    throw const FormatException('Invalid Password Vault v1 cipher suite.');
  }
}
