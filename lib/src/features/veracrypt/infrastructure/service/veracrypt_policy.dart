import '../../../../services/toolbox_veracrypt_crypto.dart';
import 'veracrypt_contracts.dart';

const bool veracryptReleaseMode = bool.fromEnvironment('dart.vm.product');

const int veracryptHeaderSize = 512;
// XTS units are fixed by the format, independently of physical sector size.
const int veracryptEncryptionDataUnitBytes = 512;
const int veracryptSaltSize = 64;
const int veracryptHeaderAreaSize = 64 * 1024;
const int veracryptDataAreaOffset = veracryptHeaderAreaSize * 2;
const int veracryptBackupHeaderAreaSize = veracryptHeaderAreaSize * 2;
const int veracryptHiddenVolumeSmallSizeThreshold = 2 * 1024 * 1024;
const int veracryptHiddenVolumeReservedEndAreaSmall = 4096;
const int veracryptHiddenVolumeReservedEndAreaLarge =
    veracryptBackupHeaderAreaSize;
const int veracryptMinContainerBytes =
    veracryptDataAreaOffset + veracryptBackupHeaderAreaSize;

int veracryptHiddenVolumeReservedEndArea(int hiddenVolumeSize) {
  return hiddenVolumeSize < veracryptHiddenVolumeSmallSizeThreshold
      ? veracryptHiddenVolumeReservedEndAreaSmall
      : veracryptHiddenVolumeReservedEndAreaLarge;
}

const int veracryptMaxPreviewHashBytes = 1024 * 1024;
const int veracryptMaxKeyFileHashBytes = 1024 * 1024;
const int veracryptMaxDataProbeBytes = 4096;
const int veracryptMaxPimValue = 5000;
const int veracryptMaxPassphraseBytes =
    ToolboxVeraCryptHeaderCrypto.maxPassphraseBytes;
const int veracryptMaxPimInputCodeUnits = 16;
const int veracryptMaxCreateFileCount = 512;
const int veracryptMaxCreateFileNameUtf8Bytes = 255;

/// Validates one untrusted provider basename without permissive UTF-8
/// replacement. The cheap code-unit bound runs before trim or encoding.
int veracryptValidateCreateFileNameResource(String name) {
  if (name.isEmpty || name.length > veracryptMaxCreateFileNameUtf8Bytes) {
    throw ArgumentError.value(
      name.length,
      'file.name.codeUnits',
      'VeraCrypt create basename exceeds the resource limit',
    );
  }
  var utf8Length = 0;
  for (var index = 0; index < name.length; index += 1) {
    final codeUnit = name.codeUnitAt(index);
    if (codeUnit == 0 ||
        codeUnit < 0x20 ||
        codeUnit == 0x7f ||
        codeUnit == 0x2f ||
        codeUnit == 0x5c) {
      throw ArgumentError.value(
        index,
        'file.name',
        'VeraCrypt create name is not a valid basename',
      );
    }
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      if (index + 1 >= name.length) {
        throw ArgumentError.value(
          index,
          'file.name',
          'VeraCrypt create name contains malformed UTF-16',
        );
      }
      final low = name.codeUnitAt(index + 1);
      if (low < 0xdc00 || low > 0xdfff) {
        throw ArgumentError.value(
          index,
          'file.name',
          'VeraCrypt create name contains malformed UTF-16',
        );
      }
      utf8Length += 4;
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw ArgumentError.value(
        index,
        'file.name',
        'VeraCrypt create name contains malformed UTF-16',
      );
    } else if (codeUnit <= 0x7f) {
      utf8Length += 1;
    } else if (codeUnit <= 0x7ff) {
      utf8Length += 2;
    } else {
      utf8Length += 3;
    }
    if (utf8Length > veracryptMaxCreateFileNameUtf8Bytes) {
      throw ArgumentError.value(
        utf8Length,
        'file.name.utf8Bytes',
        'VeraCrypt create basename exceeds the resource limit',
      );
    }
  }
  final trimmed = name.trim();
  if (trimmed.isEmpty || trimmed == '.' || trimmed == '..') {
    throw ArgumentError.value(
      name.length,
      'file.name',
      'VeraCrypt create name is not a valid basename',
    );
  }
  return utf8Length;
}

/// Validates provider metadata before any source path is stat'ed or read.
/// [fileCount] is checked before [names] is iterated so 513+ descriptors are
/// rejected in O(1) work regardless of hostile name getters/iterables.
void veracryptValidateCreateFileSetResource({
  required int fileCount,
  required Iterable<String> names,
}) {
  if (fileCount < 0 || fileCount > veracryptMaxCreateFileCount) {
    throw ArgumentError.value(
      fileCount,
      'files.length',
      'exceeds FAT root directory entry capacity',
    );
  }
  var validated = 0;
  for (final name in names) {
    if (validated >= fileCount) {
      throw ArgumentError.value(
        validated + 1,
        'names.length',
        'does not match files.length',
      );
    }
    veracryptValidateCreateFileNameResource(name);
    validated += 1;
  }
  if (validated != fileCount) {
    throw ArgumentError.value(
      validated,
      'names.length',
      'does not match files.length',
    );
  }
}

// Read-only FAT32 browse/export defensive limits (PLAN_349).
/// Upper bound on a single FAT cluster chain length we will follow.
const int veracryptMaxFat32ClusterChain = 1 << 16; // 65536 clusters
/// Upper bound on directory entries scanned per directory.
const int veracryptMaxFat32DirectoryEntries = 1 << 14; // 16384
/// Upper bound on bytes returned by a single read-only file read.
const int veracryptMaxFat32ReadBytes = 64 * 1024 * 1024; // 64 MiB
/// FAT long-file-name limit: 20 slots * 13 UTF-16 code units, capped at 255.
const int veracryptMaxFat32LongFileNameSlots = 20;
const int veracryptMaxFat32LongFileNameUnits = 255;

/// Upper bound on directory bytes materialized from a cluster chain.
const int veracryptMaxFat32DirectoryBytes =
    veracryptMaxFat32DirectoryEntries * 32;

/// Upper bound on FAT32 cluster count we treat as plausibly sane.
const int veracryptMaxFat32ClusterCount = 1 << 24; // ~16.7M clusters
/// Upper bound for automatic Argon2id header-unlock attempts on mobile.
const int veracryptMaxArgon2HeaderUnlockMemoryKiB = 128 * 1024;

const ToolboxVeraCryptHeaderCrypto veracryptHeaderCrypto =
    ToolboxVeraCryptHeaderCrypto();

const List<ToolboxVeraCryptCipherChain> veracryptCandidateCipherChains =
    <ToolboxVeraCryptCipherChain>[
      ToolboxVeraCryptCipherChain.aes,
      ToolboxVeraCryptCipherChain.serpent,
      ToolboxVeraCryptCipherChain.twofish,
      ToolboxVeraCryptCipherChain.camellia,
      ToolboxVeraCryptCipherChain.kuznyechik,
      ToolboxVeraCryptCipherChain.aesTwofish,
      ToolboxVeraCryptCipherChain.aesTwofishSerpent,
      ToolboxVeraCryptCipherChain.serpentAes,
      ToolboxVeraCryptCipherChain.serpentTwofishAes,
      ToolboxVeraCryptCipherChain.twofishSerpent,
      ToolboxVeraCryptCipherChain.camelliaKuznyechik,
      ToolboxVeraCryptCipherChain.kuznyechikTwofish,
      ToolboxVeraCryptCipherChain.camelliaSerpent,
      ToolboxVeraCryptCipherChain.kuznyechikAes,
      ToolboxVeraCryptCipherChain.kuznyechikSerpentCamellia,
    ];

const List<ToolboxVeraCryptKdf> veracryptCandidateKdfs = <ToolboxVeraCryptKdf>[
  ToolboxVeraCryptKdf.pbkdf2Sha512,
  ToolboxVeraCryptKdf.pbkdf2Sha256,
  ToolboxVeraCryptKdf.pbkdf2Whirlpool,
  ToolboxVeraCryptKdf.pbkdf2Blake2s,
  ToolboxVeraCryptKdf.pbkdf2Streebog,
  ToolboxVeraCryptKdf.argon2id,
];

const List<ToolboxVeraCryptFeatureSupport> veracryptSupportMatrix =
    <ToolboxVeraCryptFeatureSupport>[
      ToolboxVeraCryptFeatureSupport(
        labelKey: 'toolbox.crypto.veracrypt.support.feature.cipher_chains',
        category: ToolboxVeraCryptFeatureCategory.cipher,
        level: ToolboxVeraCryptSupportLevel.partial,
        noteKey: 'toolbox.crypto.veracrypt.note.cipher_chains_supported',
      ),
      ToolboxVeraCryptFeatureSupport(
        labelKey: 'toolbox.crypto.veracrypt.support.feature.kdf_primary',
        category: ToolboxVeraCryptFeatureCategory.kdf,
        level: ToolboxVeraCryptSupportLevel.partial,
        noteKey: 'toolbox.crypto.veracrypt.note.kdf_primary_supported',
      ),
      ToolboxVeraCryptFeatureSupport(
        labelKey: 'toolbox.crypto.veracrypt.support.feature.fat32_read_only',
        category: ToolboxVeraCryptFeatureCategory.filesystem,
        level: ToolboxVeraCryptSupportLevel.partial,
        noteKey: 'toolbox.crypto.veracrypt.note.fat32_partial',
      ),
      ToolboxVeraCryptFeatureSupport(
        labelKey: 'toolbox.crypto.veracrypt.support.feature.create_container',
        category: ToolboxVeraCryptFeatureCategory.workflow,
        level: ToolboxVeraCryptSupportLevel.partial,
        noteKey: 'toolbox.crypto.veracrypt.note.create_container_partial',
      ),
    ];

const List<String> veracryptCandidateKdfLabelKeys = <String>[
  'toolbox.crypto.veracrypt.kdf.pbkdf2_all',
  'toolbox.crypto.veracrypt.kdf.argon2id',
  'toolbox.crypto.veracrypt.kdf.pim_keyfile_mix',
];

void veracryptRejectTestOnlyApiInRelease(String apiName) {
  if (veracryptReleaseMode) {
    throw UnsupportedError('$apiName is not available in release builds.');
  }
}

void veracryptRejectTestingKdfOverridesInRelease({
  required int? iterationOverrideForTesting,
  required int? argon2MemoryKiBOverrideForTesting,
}) {
  if (!veracryptReleaseMode) {
    return;
  }
  if (iterationOverrideForTesting != null ||
      argon2MemoryKiBOverrideForTesting != null) {
    throw UnsupportedError(
      'VeraCrypt testing KDF overrides are not available in release builds.',
    );
  }
}
