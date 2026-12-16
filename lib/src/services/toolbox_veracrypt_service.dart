import '../features/veracrypt/infrastructure/service/veracrypt_container_creation.dart';
import '../features/veracrypt/infrastructure/service/veracrypt_data_probe.dart';
import '../features/veracrypt/infrastructure/service/veracrypt_foundation.dart';
import '../features/veracrypt/infrastructure/service/veracrypt_header_unlock.dart';
import '../features/veracrypt/infrastructure/service/veracrypt_header_unlock_core.dart';
import '../features/veracrypt/infrastructure/service/veracrypt_inspection.dart';
import '../features/veracrypt/infrastructure/service/veracrypt_policy.dart'
    as policy;
import '../features/veracrypt/infrastructure/service/veracrypt_sessions.dart';
import '../features/veracrypt/infrastructure/service/veracrypt_streaming_creation.dart';

export '../features/veracrypt/infrastructure/service/veracrypt_contracts.dart';
export '../features/veracrypt/infrastructure/service/veracrypt_creation_contracts.dart';
export '../features/veracrypt/infrastructure/creation/veracrypt_container_export_platform.dart';
export 'toolbox_veracrypt_fat32.dart';
export 'toolbox_veracrypt_workspace.dart';

class ToolboxVeraCryptService extends VeraCryptServiceFoundation
    with
        VeraCryptInspection,
        VeraCryptHeaderUnlockCore,
        VeraCryptHeaderUnlock,
        VeraCryptFileHeaderProbes,
        VeraCryptSessionResultFactory,
        VeraCryptFileSessions,
        VeraCryptMemorySessions,
        VeraCryptSessions,
        VeraCryptDataProbe,
        VeraCryptContainerCreation,
        VeraCryptStreamingCreation {
  static const headerSize = policy.veracryptHeaderSize;
  static const saltSize = policy.veracryptSaltSize;
  static const headerAreaSize = policy.veracryptHeaderAreaSize;
  static const dataAreaOffset = policy.veracryptDataAreaOffset;
  static const backupHeaderAreaSize = policy.veracryptBackupHeaderAreaSize;
  static const minContainerBytes = policy.veracryptMinContainerBytes;
  static const maxPreviewHashBytes = policy.veracryptMaxPreviewHashBytes;
  static const maxKeyFileHashBytes = policy.veracryptMaxKeyFileHashBytes;
  static const maxDataProbeBytes = policy.veracryptMaxDataProbeBytes;
  static const maxPimValue = policy.veracryptMaxPimValue;
  static const maxPassphraseBytes = policy.veracryptMaxPassphraseBytes;
  static const maxPimInputCodeUnits = policy.veracryptMaxPimInputCodeUnits;
  static const maxCreateFileCount = policy.veracryptMaxCreateFileCount;
  static const maxCreateFileNameUtf8Bytes =
      policy.veracryptMaxCreateFileNameUtf8Bytes;
  static const maxFat32ClusterChain = policy.veracryptMaxFat32ClusterChain;
  static const maxFat32DirectoryEntries =
      policy.veracryptMaxFat32DirectoryEntries;
  static const maxFat32ReadBytes = policy.veracryptMaxFat32ReadBytes;
  static const maxFat32LongFileNameSlots =
      policy.veracryptMaxFat32LongFileNameSlots;
  static const maxFat32LongFileNameUnits =
      policy.veracryptMaxFat32LongFileNameUnits;
  static const maxFat32DirectoryBytes = policy.veracryptMaxFat32DirectoryBytes;
  static const maxFat32ClusterCount = policy.veracryptMaxFat32ClusterCount;
  static const maxArgon2HeaderUnlockMemoryKiB =
      policy.veracryptMaxArgon2HeaderUnlockMemoryKiB;
  static const candidateCipherChains = policy.veracryptCandidateCipherChains;
  static const candidateKdfs = policy.veracryptCandidateKdfs;
  static const supportMatrix = policy.veracryptSupportMatrix;
  static const candidateKdfLabelKeys = policy.veracryptCandidateKdfLabelKeys;

  static const veracryptHeaderCrypto = policy.veracryptHeaderCrypto;

  static int validateCreateFileNameResource(String name) =>
      policy.veracryptValidateCreateFileNameResource(name);

  static void validateCreateFileSetResource({
    required int fileCount,
    required Iterable<String> names,
  }) {
    policy.veracryptValidateCreateFileSetResource(
      fileCount: fileCount,
      names: names,
    );
  }

  static void veracryptRejectTestOnlyApiInRelease(String apiName) {
    policy.veracryptRejectTestOnlyApiInRelease(apiName);
  }
}
