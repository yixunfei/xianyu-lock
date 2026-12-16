import 'dart:typed_data';

import '../crypto_native/crypto_native.dart';
import 'password_vault_v1_container_admission.dart';
import 'password_vault_v1_kdf_worker.dart';
import 'password_vault_v1_models.dart';
import 'password_vault_v1_open_result_adapter.dart';

export 'password_vault_v1_models.dart';
export 'password_vault_v1_async_session.dart';
export 'password_vault_v1_import.dart';

final class ToolboxPasswordVaultV1 {
  const ToolboxPasswordVaultV1._();

  static const magic = PasswordVaultV1ContainerAdmission.magic;
  static const wireVersion = PasswordVaultV1ContainerAdmission.wireVersion;
  static const currentFormatRevision =
      PasswordVaultV1ContainerAdmission.currentFormatRevision;
  static const formatRevision =
      PasswordVaultV1ContainerAdmission.formatRevision;
  static const fixedHeaderBytes =
      PasswordVaultV1ContainerAdmission.fixedHeaderBytes;
  static const flagsOffset = PasswordVaultV1ContainerAdmission.flagsOffset;
  static const formatRevisionOffset =
      PasswordVaultV1ContainerAdmission.formatRevisionOffset;
  static const stageCountOffset =
      PasswordVaultV1ContainerAdmission.stageCountOffset;
  static const stageIdsOffset =
      PasswordVaultV1ContainerAdmission.stageIdsOffset;
  static const maximumSuiteStages =
      PasswordVaultV1ContainerAdmission.maximumSuiteStages;
  static const normalizationOffset =
      PasswordVaultV1ContainerAdmission.normalizationOffset;
  static const reservedOffset =
      PasswordVaultV1ContainerAdmission.reservedOffset;
  static const vaultIdOffset = PasswordVaultV1ContainerAdmission.vaultIdOffset;
  static const vaultIdBytes = PasswordVaultV1ContainerAdmission.vaultIdBytes;
  static const saltOffset = PasswordVaultV1ContainerAdmission.saltOffset;
  static const saltBytes = PasswordVaultV1ContainerAdmission.saltBytes;
  static const kdfOffset = PasswordVaultV1ContainerAdmission.kdfOffset;

  static PasswordVaultV1OpenResult create({
    required CryptoNativeCredentialHandle primaryCredential,
    CryptoNativeCredentialHandle? decoyCredential,
    PasswordVaultV1KdfParameters kdf = PasswordVaultV1KdfParameters.standard,
    PasswordVaultV1CryptoSuite? cryptoSuite,
  }) {
    kdf.validateForCurrentDevice();
    final selectedSuite =
        cryptoSuite ?? PasswordVaultV1CryptoSuite.xchacha20Poly1305;
    return PasswordVaultV1OpenResultAdapter.adopt(
      CryptoNative.createPasswordVaultV1(
        primaryCredential: primaryCredential,
        decoyCredential: decoyCredential,
        memoryKib: kdf.memoryKib,
        iterations: kdf.iterations,
        parallelism: kdf.parallelism,
        stages: selectedSuite.stages,
      ),
      selectedSuite,
    );
  }

  static Future<PasswordVaultV1OpenResult> createAsync({
    required CryptoNativeCredentialHandle primaryCredential,
    CryptoNativeCredentialHandle? decoyCredential,
    PasswordVaultV1KdfParameters kdf = PasswordVaultV1KdfParameters.standard,
    PasswordVaultV1CryptoSuite? cryptoSuite,
  }) => PasswordVaultV1KdfWorker.create(
    primaryCredential: primaryCredential,
    decoyCredential: decoyCredential,
    kdf: kdf,
    cryptoSuite: cryptoSuite ?? PasswordVaultV1CryptoSuite.xchacha20Poly1305,
  );

  static PasswordVaultV1OpenResult unlock({
    required Uint8List encryptedContainer,
    required CryptoNativeCredentialHandle credential,
  }) {
    final cryptoSuite = inspectCryptoSuite(encryptedContainer);
    return PasswordVaultV1OpenResultAdapter.adopt(
      CryptoNative.unlockPasswordVaultV1(
        container: encryptedContainer,
        credential: credential,
      ),
      cryptoSuite,
    );
  }

  static Future<PasswordVaultV1OpenResult> unlockAsync({
    required Uint8List encryptedContainer,
    required CryptoNativeCredentialHandle credential,
  }) => PasswordVaultV1KdfWorker.unlock(
    encryptedContainer: encryptedContainer,
    credential: credential,
  );

  static PasswordVaultV1KdfParameters inspectKdfParameters(
    Uint8List encryptedContainer,
  ) {
    PasswordVaultV1ContainerAdmission.requireSupportedHeader(
      encryptedContainer,
    );
    const kdfBytes = 12;
    if (encryptedContainer.length < kdfOffset + kdfBytes) {
      throw const FormatException('Truncated Password Vault v1 header.');
    }
    final data = ByteData.sublistView(encryptedContainer);
    final parameters = PasswordVaultV1KdfParameters(
      memoryKib: data.getUint32(kdfOffset, Endian.little),
      iterations: data.getUint32(kdfOffset + 4, Endian.little),
      parallelism: data.getUint32(kdfOffset + 8, Endian.little),
    );
    parameters.validateForCurrentDevice();
    return parameters;
  }

  static PasswordVaultV1CryptoSuite inspectCryptoSuite(
    Uint8List encryptedContainer,
  ) {
    PasswordVaultV1ContainerAdmission.requireSupportedHeader(
      encryptedContainer,
    );
    final stageCount = encryptedContainer[stageCountOffset];
    if (stageCount <= 0 || stageCount > maximumSuiteStages) {
      throw const FormatException('Invalid Password Vault v1 cipher suite.');
    }
    try {
      return PasswordVaultV1CryptoSuite(
        List<CryptoNativeAeadAlgorithm>.generate(
          stageCount,
          (index) => CryptoNativeAeadAlgorithm.fromId(
            encryptedContainer[stageIdsOffset + index],
          ),
          growable: false,
        ),
      );
    } on ArgumentError {
      throw const FormatException('Invalid Password Vault v1 cipher suite.');
    }
  }
}
