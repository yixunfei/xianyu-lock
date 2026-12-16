import 'dart:typed_data';

import 'password_vault_v1_models.dart';

import 'package:meta/meta.dart';

/// Owns the structural admission rules shared by synchronous and isolate
/// Password Vault v1 entry points.
@internal
final class PasswordVaultV1ContainerAdmission {
  const PasswordVaultV1ContainerAdmission._();

  static const magic = <int>[0x43, 0x56, 0x54, 0x56, 0x4c, 0x54, 0x31];
  static const wireVersion = 1;
  static const currentFormatRevision = 1;
  static const formatRevision = currentFormatRevision;
  static const fixedHeaderBytes = 80;
  static const flagsOffset = 8;
  static const formatRevisionOffset = 9;
  static const stageCountOffset = 10;
  static const stageIdsOffset = 11;
  static const maximumSuiteStages = 8;
  static const normalizationOffset = 19;
  // Kept as an alias for callers that only need to address the fixed header.
  static const reservedOffset = normalizationOffset;
  static const vaultIdOffset = 20;
  static const vaultIdBytes = 16;
  static const saltOffset = 36;
  static const saltBytes = 32;
  static const kdfOffset = 68;

  static void requireSupportedHeader(Uint8List bytes) {
    _requireMagic(bytes);
    const wireVersionOffset = 7;
    if (bytes.length < fixedHeaderBytes ||
        bytes.length > 16 * 1024 * 1024 ||
        bytes[wireVersionOffset] != wireVersion ||
        bytes[flagsOffset] != 3) {
      throw const FormatException(
        'Unsupported Password Vault v1 format revision.',
      );
    }
    final revision = bytes[formatRevisionOffset];
    final normalization = bytes[normalizationOffset];
    final supportedRevision = revision == currentFormatRevision;
    final supportedNormalization = normalization == 1;
    if (!supportedRevision || !supportedNormalization) {
      throw const FormatException(
        'Unsupported Password Vault v1 format revision.',
      );
    }
    final data = ByteData.sublistView(bytes);
    PasswordVaultV1KdfParameters(
      memoryKib: data.getUint32(kdfOffset, Endian.little),
      iterations: data.getUint32(kdfOffset + 4, Endian.little),
      parallelism: data.getUint32(kdfOffset + 8, Endian.little),
    ).validateForCurrentDevice();
    final stageCount = bytes[stageCountOffset];
    if (stageCount == 0 || stageCount > maximumSuiteStages) {
      throw const FormatException('Invalid Password Vault v1 cipher suite.');
    }
    for (var index = stageCount; index < maximumSuiteStages; index += 1) {
      if (bytes[stageIdsOffset + index] != 0) {
        throw const FormatException('Invalid Password Vault v1 cipher suite.');
      }
    }
  }

  static void _requireMagic(Uint8List bytes) {
    if (bytes.length < magic.length) {
      throw const FormatException('Truncated Password Vault v1 container.');
    }
    for (var index = 0; index < magic.length; index += 1) {
      if (bytes[index] != magic[index]) {
        throw const FormatException(
          'Only Password Vault v1 containers are accepted.',
        );
      }
    }
  }
}
