import 'dart:typed_data';

import '../../../../core/security/opaque_crypto_key.dart';
import '../../../../core/security/sensitive_bytes.dart';

import '../../../../services/toolbox_veracrypt_crypto.dart';

class ToolboxVeraCryptCancellationToken {
  bool _cancelled = false;

  bool get isCancelled => _cancelled;

  void cancel() {
    _cancelled = true;
  }

  void throwIfCancelled() {
    if (_cancelled) {
      throw const ToolboxVeraCryptOperationCancelledException();
    }
  }
}

class ToolboxVeraCryptOperationCancelledException implements Exception {
  const ToolboxVeraCryptOperationCancelledException();

  @override
  String toString() => 'VeraCrypt operation cancelled';
}

enum ToolboxVeraCryptVolumeTarget { normal, hidden }

class ToolboxVeraCryptUnlockOptions {
  const ToolboxVeraCryptUnlockOptions({
    required this.candidateKdfs,
    required this.candidateCipherChains,
    required this.tryBackupHeader,
  });

  static const ToolboxVeraCryptUnlockOptions fast =
      ToolboxVeraCryptUnlockOptions(
        candidateKdfs: <ToolboxVeraCryptKdf>[ToolboxVeraCryptKdf.pbkdf2Sha512],
        candidateCipherChains: <ToolboxVeraCryptCipherChain>[
          ToolboxVeraCryptCipherChain.aes,
        ],
        tryBackupHeader: false,
      );

  static const ToolboxVeraCryptUnlockOptions compatible =
      ToolboxVeraCryptUnlockOptions(
        candidateKdfs: <ToolboxVeraCryptKdf>[
          ToolboxVeraCryptKdf.pbkdf2Sha512,
          ToolboxVeraCryptKdf.pbkdf2Sha256,
          ToolboxVeraCryptKdf.pbkdf2Whirlpool,
          ToolboxVeraCryptKdf.pbkdf2Blake2s,
          ToolboxVeraCryptKdf.pbkdf2Streebog,
          ToolboxVeraCryptKdf.argon2id,
        ],
        candidateCipherChains: <ToolboxVeraCryptCipherChain>[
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
        ],
        tryBackupHeader: true,
      );

  final List<ToolboxVeraCryptKdf> candidateKdfs;
  final List<ToolboxVeraCryptCipherChain> candidateCipherChains;
  final bool tryBackupHeader;

  ToolboxVeraCryptUnlockOptions withBackupHeader(bool enabled) {
    return ToolboxVeraCryptUnlockOptions(
      candidateKdfs: candidateKdfs,
      candidateCipherChains: candidateCipherChains,
      tryBackupHeader: enabled,
    );
  }
}

enum ToolboxVeraCryptReadiness {
  noFile,
  tooSmall,
  inspectOnly,
  readyForHeaderUnlock,
}

extension ToolboxVeraCryptReadinessInfo on ToolboxVeraCryptReadiness {
  String get id {
    return switch (this) {
      ToolboxVeraCryptReadiness.noFile => 'no_file',
      ToolboxVeraCryptReadiness.tooSmall => 'too_small',
      ToolboxVeraCryptReadiness.inspectOnly => 'inspect_only',
      ToolboxVeraCryptReadiness.readyForHeaderUnlock =>
        'ready_for_header_unlock',
    };
  }
}

enum ToolboxVeraCryptContainerKind {
  veracrypt,
  trueCryptLegacy,
  extensionless,
  reviewExtension,
}

extension ToolboxVeraCryptContainerKindInfo on ToolboxVeraCryptContainerKind {
  String get id {
    return switch (this) {
      ToolboxVeraCryptContainerKind.veracrypt => 'veracrypt',
      ToolboxVeraCryptContainerKind.trueCryptLegacy => 'truecrypt_legacy',
      ToolboxVeraCryptContainerKind.extensionless => 'extensionless',
      ToolboxVeraCryptContainerKind.reviewExtension => 'review_extension',
    };
  }

  String get labelKey {
    return switch (this) {
      ToolboxVeraCryptContainerKind.veracrypt =>
        'toolbox.crypto.veracrypt.container_kind_hc',
      ToolboxVeraCryptContainerKind.trueCryptLegacy =>
        'toolbox.crypto.veracrypt.container_kind_tc',
      ToolboxVeraCryptContainerKind.extensionless =>
        'toolbox.crypto.veracrypt.container_kind_extensionless',
      ToolboxVeraCryptContainerKind.reviewExtension =>
        'toolbox.crypto.veracrypt.container_kind_review',
    };
  }

  String get noteKey {
    return switch (this) {
      ToolboxVeraCryptContainerKind.veracrypt =>
        'toolbox.crypto.veracrypt.note.extension_hc',
      ToolboxVeraCryptContainerKind.trueCryptLegacy =>
        'toolbox.crypto.veracrypt.note.extension_tc',
      ToolboxVeraCryptContainerKind.extensionless =>
        'toolbox.crypto.veracrypt.note.extensionless',
      ToolboxVeraCryptContainerKind.reviewExtension =>
        'toolbox.crypto.veracrypt.note.extension_review',
    };
  }

  bool get isExpectedContainerName {
    return switch (this) {
      ToolboxVeraCryptContainerKind.veracrypt ||
      ToolboxVeraCryptContainerKind.trueCryptLegacy ||
      ToolboxVeraCryptContainerKind.extensionless => true,
      ToolboxVeraCryptContainerKind.reviewExtension => false,
    };
  }
}

enum ToolboxVeraCryptHeaderWindowKind {
  primary,
  hiddenCandidate,
  backup,
  hiddenBackupCandidate,
}

extension ToolboxVeraCryptHeaderWindowKindInfo
    on ToolboxVeraCryptHeaderWindowKind {
  ToolboxVeraCryptVolumeTarget get volumeTarget {
    return switch (this) {
      ToolboxVeraCryptHeaderWindowKind.primary ||
      ToolboxVeraCryptHeaderWindowKind.backup =>
        ToolboxVeraCryptVolumeTarget.normal,
      ToolboxVeraCryptHeaderWindowKind.hiddenCandidate ||
      ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate =>
        ToolboxVeraCryptVolumeTarget.hidden,
    };
  }

  bool get isBackup {
    return switch (this) {
      ToolboxVeraCryptHeaderWindowKind.backup ||
      ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate => true,
      ToolboxVeraCryptHeaderWindowKind.primary ||
      ToolboxVeraCryptHeaderWindowKind.hiddenCandidate => false,
    };
  }

  String get id {
    return switch (this) {
      ToolboxVeraCryptHeaderWindowKind.primary => 'primary',
      ToolboxVeraCryptHeaderWindowKind.hiddenCandidate => 'hidden_candidate',
      ToolboxVeraCryptHeaderWindowKind.backup => 'backup',
      ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate =>
        'hidden_backup_candidate',
    };
  }

  String get labelKey {
    return switch (this) {
      ToolboxVeraCryptHeaderWindowKind.primary =>
        'toolbox.crypto.veracrypt.primary_header',
      ToolboxVeraCryptHeaderWindowKind.hiddenCandidate =>
        'toolbox.crypto.veracrypt.hidden_header',
      ToolboxVeraCryptHeaderWindowKind.backup =>
        'toolbox.crypto.veracrypt.standard_backup_header',
      ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate =>
        'toolbox.crypto.veracrypt.hidden_backup_header',
    };
  }
}

enum ToolboxVeraCryptSupportLevel { planned, partial, unsupported }

extension ToolboxVeraCryptSupportLevelInfo on ToolboxVeraCryptSupportLevel {
  String get id {
    return switch (this) {
      ToolboxVeraCryptSupportLevel.planned => 'planned',
      ToolboxVeraCryptSupportLevel.partial => 'partial',
      ToolboxVeraCryptSupportLevel.unsupported => 'unsupported',
    };
  }
}

enum ToolboxVeraCryptFeatureCategory { cipher, kdf, filesystem, workflow }

extension ToolboxVeraCryptFeatureCategoryInfo
    on ToolboxVeraCryptFeatureCategory {
  String get id {
    return switch (this) {
      ToolboxVeraCryptFeatureCategory.cipher => 'cipher',
      ToolboxVeraCryptFeatureCategory.kdf => 'kdf',
      ToolboxVeraCryptFeatureCategory.filesystem => 'filesystem',
      ToolboxVeraCryptFeatureCategory.workflow => 'workflow',
    };
  }
}

enum ToolboxVeraCryptPimStatus { none, valid, invalid }

extension ToolboxVeraCryptPimStatusInfo on ToolboxVeraCryptPimStatus {
  String get id {
    return switch (this) {
      ToolboxVeraCryptPimStatus.none => 'none',
      ToolboxVeraCryptPimStatus.valid => 'valid',
      ToolboxVeraCryptPimStatus.invalid => 'invalid',
    };
  }
}

class ToolboxVeraCryptFeatureSupport {
  const ToolboxVeraCryptFeatureSupport({
    required this.labelKey,
    required this.category,
    required this.level,
    required this.noteKey,
  });

  final String labelKey;
  final ToolboxVeraCryptFeatureCategory category;
  final ToolboxVeraCryptSupportLevel level;
  final String noteKey;
}

class ToolboxVeraCryptHeaderWindow {
  const ToolboxVeraCryptHeaderWindow({
    required this.kind,
    required this.offset,
    required this.bytesAvailable,
    required this.expectedBytes,
    required this.saltFingerprint,
  });

  final ToolboxVeraCryptHeaderWindowKind kind;
  final int? offset;
  final int bytesAvailable;
  final int expectedBytes;
  final String saltFingerprint;

  bool get isReadable => offset != null && bytesAvailable > 0;

  bool get isComplete => bytesAvailable == expectedBytes;

  bool get hasSaltFingerprint => saltFingerprint.isNotEmpty;
}

class ToolboxVeraCryptKeyFileInspectionResult {
  const ToolboxVeraCryptKeyFileInspectionResult({
    required this.fileName,
    required this.fileSize,
    required this.bytesHashed,
    required this.maxBytesHashed,
    required this.sha256Preview,
    required this.veracryptKeyfilePool,
    required this.veracryptLegacyKeyfilePool,
  });

  final String fileName;
  final int fileSize;
  final int bytesHashed;
  final int maxBytesHashed;
  final String sha256Preview;
  final Uint8List? veracryptKeyfilePool;
  final Uint8List? veracryptLegacyKeyfilePool;

  bool get isEmpty => fileSize == 0;

  bool get isTruncated => fileSize > bytesHashed;

  bool get hasVeraCryptKeyfilePool =>
      veracryptKeyfilePool != null &&
      veracryptKeyfilePool!.length ==
          ToolboxVeraCryptHeaderCrypto.keyfilePoolSize;

  Uint8List? poolForPasswordLength(int passwordBytes) {
    if (passwordBytes <= ToolboxVeraCryptHeaderCrypto.legacyKeyfilePoolSize) {
      return veracryptLegacyKeyfilePool;
    }
    return veracryptKeyfilePool;
  }

  /// Best-effort overwrite of keyfile-derived pools owned by this result.
  /// Dart runtimes may retain copies, so this only shortens exposure for the
  /// buffers that remain under this object's control.
  void disposeSensitive() {
    wipeSensitiveListBestEffort(veracryptKeyfilePool);
    veracryptLegacyKeyfilePool?.fillRange(
      0,
      veracryptLegacyKeyfilePool!.length,
      0,
    );
  }
}

class ToolboxVeraCryptUnlockMaterialSummary {
  const ToolboxVeraCryptUnlockMaterialSummary({
    required this.hasPassphrase,
    required this.pimStatus,
    required this.hasKeyFile,
    required this.keyFile,
    required this.candidateKdfLabelKeys,
    required this.notes,
  });

  final bool hasPassphrase;
  // [H-02] passphraseLength removed — exposing passphrase byte/rune count
  // through the summary object leaks information about the passphrase even when
  // the passphrase itself is not stored. UI progress hints that need a length
  // indicator should compute it locally and discard it without going through
  // the service layer.
  final ToolboxVeraCryptPimStatus pimStatus;
  final bool hasKeyFile;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final List<String> candidateKdfLabelKeys;
  final List<String> notes;

  bool get hasAnySecretMaterial => hasPassphrase || hasKeyFile;

  bool get canAttemptFutureHeaderUnlock {
    return hasAnySecretMaterial &&
        pimStatus != ToolboxVeraCryptPimStatus.invalid;
  }
}

class ToolboxVeraCryptInspectionResult {
  const ToolboxVeraCryptInspectionResult({
    required this.fileName,
    required this.fileSize,
    required this.containerKind,
    required this.containerExtension,
    required this.headerWindows,
    required this.minContainerBytes,
    required this.readiness,
    required this.sha256Preview,
    required this.notes,
    required this.supportMatrix,
  });

  final String fileName;
  final int fileSize;
  final ToolboxVeraCryptContainerKind containerKind;
  final String containerExtension;
  final List<ToolboxVeraCryptHeaderWindow> headerWindows;
  final int minContainerBytes;
  final ToolboxVeraCryptReadiness readiness;
  final String sha256Preview;
  final List<String> notes;
  final List<ToolboxVeraCryptFeatureSupport> supportMatrix;

  int get headerBytesAvailable =>
      _window(ToolboxVeraCryptHeaderWindowKind.primary).bytesAvailable;
  int get hiddenHeaderBytesAvailable =>
      _window(ToolboxVeraCryptHeaderWindowKind.hiddenCandidate).bytesAvailable;
  int get backupHeaderBytesAvailable =>
      _window(ToolboxVeraCryptHeaderWindowKind.backup).bytesAvailable;
  int get hiddenBackupHeaderBytesAvailable =>
      _window(ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate)
          .bytesAvailable;

  int get primaryHeaderOffset =>
      _window(ToolboxVeraCryptHeaderWindowKind.primary).offset ?? 0;
  int? get hiddenHeaderOffset =>
      _window(ToolboxVeraCryptHeaderWindowKind.hiddenCandidate).offset;
  int? get backupHeaderOffset =>
      _window(ToolboxVeraCryptHeaderWindowKind.backup).offset;
  int? get hiddenBackupHeaderOffset =>
      _window(ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate).offset;

  bool get hasPrimaryHeader =>
      headerBytesAvailable == ToolboxVeraCryptHeaderCrypto.headerSize;
  bool get hasHiddenHeader =>
      hiddenHeaderBytesAvailable == ToolboxVeraCryptHeaderCrypto.headerSize;
  bool get hasBackupHeader =>
      backupHeaderBytesAvailable == ToolboxVeraCryptHeaderCrypto.headerSize;
  bool get hasHiddenBackupHeader =>
      hiddenBackupHeaderBytesAvailable ==
      ToolboxVeraCryptHeaderCrypto.headerSize;

  bool get extensionLooksCompatible => containerKind.isExpectedContainerName;

  ToolboxVeraCryptHeaderWindow _window(ToolboxVeraCryptHeaderWindowKind kind) {
    return headerWindows.singleWhere((window) => window.kind == kind);
  }
}

enum ToolboxVeraCryptHeaderUnlockStatus {
  resourceLimited,
  success,
  missingHeader,
  missingMaterial,
  invalidPim,
  unsupportedMaterial,
  failed,
}

extension ToolboxVeraCryptHeaderUnlockStatusInfo
    on ToolboxVeraCryptHeaderUnlockStatus {
  String get id {
    return switch (this) {
      ToolboxVeraCryptHeaderUnlockStatus.resourceLimited => 'resource_limited',
      ToolboxVeraCryptHeaderUnlockStatus.success => 'success',
      ToolboxVeraCryptHeaderUnlockStatus.missingHeader => 'missing_header',
      ToolboxVeraCryptHeaderUnlockStatus.missingMaterial => 'missing_material',
      ToolboxVeraCryptHeaderUnlockStatus.invalidPim => 'invalid_pim',
      ToolboxVeraCryptHeaderUnlockStatus.unsupportedMaterial =>
        'unsupported_material',
      ToolboxVeraCryptHeaderUnlockStatus.failed => 'failed',
    };
  }

  String get labelKey {
    return switch (this) {
      ToolboxVeraCryptHeaderUnlockStatus.resourceLimited =>
        'toolbox.crypto.veracrypt.note.resource_limited',
      ToolboxVeraCryptHeaderUnlockStatus.success =>
        'toolbox.crypto.veracrypt.header_unlock_status_success',
      ToolboxVeraCryptHeaderUnlockStatus.missingHeader =>
        'toolbox.crypto.veracrypt.header_unlock_status_missing_header',
      ToolboxVeraCryptHeaderUnlockStatus.missingMaterial =>
        'toolbox.crypto.veracrypt.header_unlock_status_missing_material',
      ToolboxVeraCryptHeaderUnlockStatus.invalidPim =>
        'toolbox.crypto.veracrypt.header_unlock_status_invalid_pim',
      ToolboxVeraCryptHeaderUnlockStatus.unsupportedMaterial =>
        'toolbox.crypto.veracrypt.header_unlock_status_unsupported_material',
      ToolboxVeraCryptHeaderUnlockStatus.failed =>
        'toolbox.crypto.veracrypt.header_unlock_status_failed',
    };
  }
}

class ToolboxVeraCryptHeaderUnlockResult {
  final CryptoNativeMemoryProtection? workspaceProtection;

  const ToolboxVeraCryptHeaderUnlockResult({
    this.workspaceProtection,
    required this.status,
    required this.headerWindowKind,
    required this.attemptedKdfs,
    required this.notes,
    this.decodedHeader,
  });

  final ToolboxVeraCryptHeaderUnlockStatus status;
  final ToolboxVeraCryptHeaderWindowKind headerWindowKind;
  final List<ToolboxVeraCryptKdf> attemptedKdfs;
  final List<String> notes;
  final ToolboxVeraCryptDecodedHeader? decodedHeader;

  bool get success => status == ToolboxVeraCryptHeaderUnlockStatus.success;
}

enum ToolboxVeraCryptDataProbeStatus {
  resourceLimited,
  success,
  missingHeader,
  missingMaterial,
  invalidPim,
  unsupportedMaterial,
  unlockFailed,
  unsupportedLayout,
}

extension ToolboxVeraCryptDataProbeStatusInfo
    on ToolboxVeraCryptDataProbeStatus {
  String get labelKey {
    return switch (this) {
      ToolboxVeraCryptDataProbeStatus.resourceLimited =>
        'toolbox.crypto.veracrypt.note.resource_limited',
      ToolboxVeraCryptDataProbeStatus.success =>
        'toolbox.crypto.veracrypt.data_probe_status_success',
      ToolboxVeraCryptDataProbeStatus.missingHeader =>
        'toolbox.crypto.veracrypt.data_probe_status_missing_header',
      ToolboxVeraCryptDataProbeStatus.missingMaterial =>
        'toolbox.crypto.veracrypt.data_probe_status_missing_material',
      ToolboxVeraCryptDataProbeStatus.invalidPim =>
        'toolbox.crypto.veracrypt.data_probe_status_invalid_pim',
      ToolboxVeraCryptDataProbeStatus.unsupportedMaterial =>
        'toolbox.crypto.veracrypt.data_probe_status_unsupported_material',
      ToolboxVeraCryptDataProbeStatus.unlockFailed =>
        'toolbox.crypto.veracrypt.data_probe_status_unlock_failed',
      ToolboxVeraCryptDataProbeStatus.unsupportedLayout =>
        'toolbox.crypto.veracrypt.data_probe_status_unsupported_layout',
    };
  }
}

class ToolboxVeraCryptDataProbeResult {
  const ToolboxVeraCryptDataProbeResult({
    required this.status,
    required this.headerUnlockResult,
    required this.notes,
    this.decodedHeader,
    this.dataOffset,
    this.bytesRead = 0,
    this.decryptedSha256 = '',
    this.plaintextHexPreview = '',
    this.dataUnitStart = 0,
    this.dataUnitCount = 0,
    this.likelyFat32BootSector = false,
  });

  final ToolboxVeraCryptDataProbeStatus status;
  final ToolboxVeraCryptHeaderUnlockResult headerUnlockResult;
  final ToolboxVeraCryptDecodedHeader? decodedHeader;
  final int? dataOffset;
  final int bytesRead;
  final String decryptedSha256;
  final String plaintextHexPreview;
  final int dataUnitStart;
  final int dataUnitCount;
  final bool likelyFat32BootSector;
  final List<String> notes;

  bool get success => status == ToolboxVeraCryptDataProbeStatus.success;
}
