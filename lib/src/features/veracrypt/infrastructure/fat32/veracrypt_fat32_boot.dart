import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import '../service/veracrypt_contracts.dart'
    show ToolboxVeraCryptCancellationToken;
import '../service/veracrypt_policy.dart';
import 'veracrypt_data_area_session.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';
import 'veracrypt_fat32_volume.dart';
import 'veracrypt_fat32_volume_base.dart';

typedef _FatBootParameters = ({
  int bytesPerSector,
  int sectorsPerCluster,
  int reservedSectorCount,
  int numFats,
  int rootEntryCount,
  int totalSectors,
  int sectorsPerFat,
  int rootCluster,
  bool fat32StyleBpb,
});

typedef _FatGeometry = ({
  ToolboxVeraCryptFatType fatType,
  int rootDirectorySectors,
  int clusterCount,
  int bytesPerCluster,
});

Future<ToolboxVeraCryptFat32Volume> openVeraCryptFat32Volume(
  VeraCryptDataAreaSession session, {
  int fatSectorCacheBudgetBytes =
      VeraCryptFat32VolumeBase.defaultFatSectorCacheBudgetBytes,
  int maxFatSectorReadsPerOperation =
      VeraCryptFat32VolumeBase.defaultMaxFatSectorReadsPerOperation,
  int maxExtentReadsPerOperation =
      VeraCryptFat32VolumeBase.defaultMaxExtentReadsPerOperation,
  int maxExtentReadBytes = VeraCryptFat32VolumeBase.defaultMaxExtentReadBytes,
  ToolboxVeraCryptCancellationToken? cancellationToken,
}) async {
  cancellationToken?.throwIfCancelled();
  final boot = session.hasByteSource
      ? session.readDataAreaBytesSync(offsetInDataArea: 0, length: 512)
      : await session.readDataAreaBytes(offsetInDataArea: 0, length: 512);
  try {
    cancellationToken?.throwIfCancelled();
    _validateFatBootSignature(boot);
    final parameters = _readFatBootParameters(boot);
    _validateFatBootParameters(parameters);
    final geometry = _deriveFatGeometry(
      session,
      parameters,
      fatSectorCacheBudgetBytes: fatSectorCacheBudgetBytes,
      maxFatSectorReadsPerOperation: maxFatSectorReadsPerOperation,
      maxExtentReadsPerOperation: maxExtentReadsPerOperation,
      maxExtentReadBytes: maxExtentReadBytes,
    );
    cancellationToken?.throwIfCancelled();
    return ToolboxVeraCryptFat32Volume.internal(
      session: session,
      fatType: geometry.fatType,
      bytesPerSector: parameters.bytesPerSector,
      sectorsPerCluster: parameters.sectorsPerCluster,
      reservedSectorCount: parameters.reservedSectorCount,
      numFats: parameters.numFats,
      sectorsPerFat: parameters.sectorsPerFat,
      rootEntryCount: parameters.rootEntryCount,
      rootDirectorySectors: geometry.rootDirectorySectors,
      rootCluster: geometry.fatType == ToolboxVeraCryptFatType.fat32
          ? parameters.rootCluster
          : 0,
      clusterCount: geometry.clusterCount,
      bytesPerCluster: geometry.bytesPerCluster,
      veracryptFatSectorCacheBudgetBytes: fatSectorCacheBudgetBytes,
      veracryptMaxFatSectorReadsPerOperation: maxFatSectorReadsPerOperation,
      veracryptMaxExtentReadsPerOperation: maxExtentReadsPerOperation,
      veracryptMaxExtentReadBytes: maxExtentReadBytes,
    );
  } finally {
    wipeSensitiveListBestEffort(boot);
  }
}

void _validateFatBootSignature(Uint8List boot) {
  if (boot.length < 512 || !(boot[510] == 0x55 && boot[511] == 0xaa)) {
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.missingBootSector,
    );
  }
}

_FatBootParameters _readFatBootParameters(Uint8List boot) {
  final rootEntryCount = boot[17] | (boot[18] << 8);
  final totalSectors16 = boot[19] | (boot[20] << 8);
  final sectorsPerFat16 = boot[22] | (boot[23] << 8);
  final totalSectors32 =
      boot[32] | (boot[33] << 8) | (boot[34] << 16) | (boot[35] << 24);
  final sectorsPerFat32 =
      boot[36] | (boot[37] << 8) | (boot[38] << 16) | (boot[39] << 24);
  final fat32StyleBpb = rootEntryCount == 0 && sectorsPerFat16 == 0;
  return (
    bytesPerSector: boot[11] | (boot[12] << 8),
    sectorsPerCluster: boot[13],
    reservedSectorCount: boot[14] | (boot[15] << 8),
    numFats: boot[16],
    rootEntryCount: rootEntryCount,
    totalSectors: totalSectors16 != 0 ? totalSectors16 : totalSectors32,
    sectorsPerFat: fat32StyleBpb ? sectorsPerFat32 : sectorsPerFat16,
    rootCluster:
        boot[44] | (boot[45] << 8) | (boot[46] << 16) | (boot[47] << 24),
    fat32StyleBpb: fat32StyleBpb,
  );
}

void _validateFatBootParameters(_FatBootParameters value) {
  if (value.bytesPerSector == 0 ||
      value.sectorsPerCluster == 0 ||
      value.reservedSectorCount == 0 ||
      value.numFats == 0 ||
      value.totalSectors == 0 ||
      value.sectorsPerFat == 0) {
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.implausibleBpb,
    );
  }
  if (!const <int>{512, 1024, 2048, 4096}.contains(value.bytesPerSector)) {
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.notFat32,
    );
  }
  if (value.sectorsPerCluster & (value.sectorsPerCluster - 1) != 0 ||
      value.sectorsPerCluster > 128 ||
      value.numFats < 1 ||
      value.numFats > 2 ||
      (value.fat32StyleBpb && value.sectorsPerFat == 0) ||
      (!value.fat32StyleBpb && value.rootEntryCount == 0)) {
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.implausibleBpb,
    );
  }
}

_FatGeometry _deriveFatGeometry(
  VeraCryptDataAreaSession session,
  _FatBootParameters value, {
  required int fatSectorCacheBudgetBytes,
  required int maxFatSectorReadsPerOperation,
  required int maxExtentReadsPerOperation,
  required int maxExtentReadBytes,
}) {
  final bytesPerCluster = value.bytesPerSector * value.sectorsPerCluster;
  if (fatSectorCacheBudgetBytes < value.bytesPerSector ||
      maxFatSectorReadsPerOperation <= 0 ||
      maxExtentReadsPerOperation <= 0 ||
      maxExtentReadBytes <= 0) {
    throw ArgumentError('invalid FAT resource budget');
  }
  final volumeSectors = session.encryptedAreaLength ~/ value.bytesPerSector;
  if (value.totalSectors > volumeSectors) {
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.implausibleBpb,
    );
  }
  final rootDirectorySectors =
      ((value.rootEntryCount * 32) + value.bytesPerSector - 1) ~/
      value.bytesPerSector;
  final clusterRegionSector =
      value.reservedSectorCount +
      value.numFats * value.sectorsPerFat +
      rootDirectorySectors;
  if (clusterRegionSector >= value.totalSectors) {
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.implausibleBpb,
    );
  }
  final clusterCount =
      (value.totalSectors - clusterRegionSector) ~/ value.sectorsPerCluster;
  if (clusterCount <= 0 || clusterCount > veracryptMaxFat32ClusterCount) {
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.implausibleBpb,
    );
  }
  final fatType = value.fat32StyleBpb
      ? ToolboxVeraCryptFatType.fat32
      : clusterCount < 4085
      ? ToolboxVeraCryptFatType.fat12
      : ToolboxVeraCryptFatType.fat16;
  if (fatType == ToolboxVeraCryptFatType.fat32 &&
      (value.rootCluster < 2 || value.rootCluster - 2 >= clusterCount)) {
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.implausibleBpb,
    );
  }
  final fatEntryCapacity = switch (fatType) {
    ToolboxVeraCryptFatType.fat12 =>
      (value.sectorsPerFat * value.bytesPerSector * 2) ~/ 3,
    ToolboxVeraCryptFatType.fat16 =>
      (value.sectorsPerFat * value.bytesPerSector) ~/ 2,
    ToolboxVeraCryptFatType.fat32 =>
      (value.sectorsPerFat * value.bytesPerSector) ~/ 4,
  };
  if (clusterCount + 2 > fatEntryCapacity) {
    throw const ToolboxVeraCryptFat32Exception(
      ToolboxVeraCryptFat32ErrorCode.implausibleBpb,
    );
  }
  return (
    fatType: fatType,
    rootDirectorySectors: rootDirectorySectors,
    clusterCount: clusterCount,
    bytesPerCluster: bytesPerCluster,
  );
}
