import 'dart:math' as math;

import '../fat32/veracrypt_fat32_types.dart';
import '../service/veracrypt_creation_contracts.dart';
import '../service/veracrypt_policy.dart';

const int veracryptCreateSectorBytes = 512;

final class VeraCryptCreateVolumePlan {
  const VeraCryptCreateVolumePlan({
    required this.containerSize,
    required this.encryptedAreaLength,
    required this.fatType,
    required this.sectorsPerCluster,
    required this.reservedSectors,
    required this.sectorsPerFat,
    required this.rootEntryCount,
    required this.rootDirectorySectors,
    required this.rootDirectoryClusters,
    required this.clusterCount,
    required this.files,
  });

  final int containerSize;
  final int encryptedAreaLength;
  final ToolboxVeraCryptFatType fatType;
  final int sectorsPerCluster;
  final int reservedSectors;
  final int sectorsPerFat;
  final int rootEntryCount;
  final int rootDirectorySectors;
  final int rootDirectoryClusters;
  final int clusterCount;
  final List<VeraCryptCreateFilePlan> files;

  int get bytesPerCluster => sectorsPerCluster * veracryptCreateSectorBytes;
  int get fatRegionOffset => reservedSectors * veracryptCreateSectorBytes;
  int get rootDirectoryOffset =>
      (reservedSectors + 2 * sectorsPerFat) * veracryptCreateSectorBytes;
  int get clusterRegionOffset =>
      rootDirectoryOffset + rootDirectorySectors * veracryptCreateSectorBytes;
  int get firstFileCluster =>
      fatType == ToolboxVeraCryptFatType.fat32 ? 2 + rootDirectoryClusters : 2;
  int get highestAllocatedCluster {
    for (var index = files.length - 1; index >= 0; index -= 1) {
      final file = files[index];
      if (file.clusterCount > 0) {
        return file.firstCluster + file.clusterCount - 1;
      }
    }
    return fatType == ToolboxVeraCryptFatType.fat32
        ? 1 + rootDirectoryClusters
        : 1;
  }

  int get allocatedDataEnd => files.isEmpty
      ? clusterRegionOffset + rootDirectoryClusters * bytesPerCluster
      : clusterRegionOffset + (highestAllocatedCluster - 1) * bytesPerCluster;
  int get usableBytes =>
      (clusterCount - rootDirectoryClusters) * bytesPerCluster;
  int get freeBytes =>
      usableBytes -
      files.fold<int>(
        0,
        (sum, file) => sum + file.clusterCount * bytesPerCluster,
      );
}

final class VeraCryptCreateFilePlan {
  const VeraCryptCreateFilePlan({
    required this.source,
    required this.displayName,
    required this.shortName,
    required this.shortNameCaseInfo,
    required this.longName,
    required this.directorySlotCount,
    required this.firstCluster,
    required this.clusterCount,
  });

  final ToolboxVeraCryptCreateFileSource source;
  final String displayName;
  final String shortName;
  final int shortNameCaseInfo;
  final String longName;
  final int directorySlotCount;
  final int firstCluster;
  final int clusterCount;
}

final class VeraCryptVolumeLayoutPlanner {
  const VeraCryptVolumeLayoutPlanner();

  VeraCryptCreateVolumePlan plan({
    required int containerSize,
    required List<ToolboxVeraCryptCreateFileSource> files,
  }) {
    final encryptedAreaLength =
        containerSize - veracryptDataAreaOffset - veracryptBackupHeaderAreaSize;
    return planDataArea(
      containerSize: containerSize,
      encryptedAreaLength: encryptedAreaLength,
      files: files,
    );
  }

  VeraCryptCreateVolumePlan planDataArea({
    required int containerSize,
    required int encryptedAreaLength,
    required List<ToolboxVeraCryptCreateFileSource> files,
  }) {
    _validateContainerSize(containerSize);
    veracryptValidateCreateFileSetResource(
      fileCount: files.length,
      names: files.map((file) => file.name),
    );
    if (encryptedAreaLength < veracryptCreateSectorBytes * 16 ||
        encryptedAreaLength % veracryptCreateSectorBytes != 0 ||
        encryptedAreaLength > containerSize) {
      throw ArgumentError.value(
        encryptedAreaLength,
        'encryptedAreaLength',
        'must be a sector-aligned FAT data area within the volume span',
      );
    }
    final totalSectors = encryptedAreaLength ~/ veracryptCreateSectorBytes;
    final names = _planNames(files);
    for (final fatType in _candidateFatTypes(encryptedAreaLength)) {
      for (final sectorsPerCluster in _sectorsPerClusterOptions) {
        final candidate = _tryPlanGeometry(
          containerSize: containerSize,
          encryptedAreaLength: encryptedAreaLength,
          totalSectors: totalSectors,
          fatType: fatType,
          sectorsPerCluster: sectorsPerCluster,
          names: names,
        );
        if (candidate != null) {
          return candidate;
        }
      }
    }
    throw ArgumentError.value(
      containerSize,
      'containerSize',
      'cannot hold a compatible FAT filesystem and the selected files',
    );
  }

  void _validateContainerSize(int containerSize) {
    if (containerSize < 1024 * 1024 ||
        containerSize % veracryptCreateSectorBytes != 0 ||
        containerSize > _maximumContainerBytes) {
      throw ArgumentError.value(
        containerSize,
        'containerSize',
        'must be a 512-byte-aligned value from 1 MiB through 2 TiB',
      );
    }
  }

  VeraCryptCreateVolumePlan? _tryPlanGeometry({
    required int containerSize,
    required int encryptedAreaLength,
    required int totalSectors,
    required ToolboxVeraCryptFatType fatType,
    required int sectorsPerCluster,
    required List<_VeraCryptFileNamePlan> names,
  }) {
    final reservedSectors = fatType == ToolboxVeraCryptFatType.fat32 ? 32 : 1;
    final rootEntryCount = fatType == ToolboxVeraCryptFatType.fat32 ? 0 : 512;
    final rootDirectorySectors =
        (rootEntryCount * 32 + veracryptCreateSectorBytes - 1) ~/
        veracryptCreateSectorBytes;
    final geometry = _solveFatGeometry(
      totalSectors: totalSectors,
      fatType: fatType,
      sectorsPerCluster: sectorsPerCluster,
      reservedSectors: reservedSectors,
      rootDirectorySectors: rootDirectorySectors,
    );
    if (geometry == null ||
        !_validClusterCount(fatType, geometry.clusterCount)) {
      return null;
    }
    final bytesPerCluster = sectorsPerCluster * veracryptCreateSectorBytes;
    final directorySlots = names.fold<int>(
      1,
      (sum, item) => sum + item.directorySlotCount,
    );
    if (rootEntryCount > 0 && directorySlots > rootEntryCount) {
      return null;
    }
    final rootClusters = fatType == ToolboxVeraCryptFatType.fat32
        ? math.max(
            1,
            (directorySlots * 32 + bytesPerCluster - 1) ~/ bytesPerCluster,
          )
        : 0;
    final plannedFiles = _assignClusters(
      names: names,
      bytesPerCluster: bytesPerCluster,
      firstCluster: 2 + rootClusters,
    );
    var highest = fatType == ToolboxVeraCryptFatType.fat32
        ? 1 + rootClusters
        : 1;
    for (final file in plannedFiles) {
      if (file.clusterCount > 0) {
        highest = file.firstCluster + file.clusterCount - 1;
      }
    }
    if (highest > geometry.clusterCount + 1) {
      return null;
    }
    return VeraCryptCreateVolumePlan(
      containerSize: containerSize,
      encryptedAreaLength: encryptedAreaLength,
      fatType: fatType,
      sectorsPerCluster: sectorsPerCluster,
      reservedSectors: reservedSectors,
      sectorsPerFat: geometry.sectorsPerFat,
      rootEntryCount: rootEntryCount,
      rootDirectorySectors: rootDirectorySectors,
      rootDirectoryClusters: rootClusters,
      clusterCount: geometry.clusterCount,
      files: List<VeraCryptCreateFilePlan>.unmodifiable(plannedFiles),
    );
  }
}

final class _VeraCryptFatGeometry {
  const _VeraCryptFatGeometry({
    required this.sectorsPerFat,
    required this.clusterCount,
  });

  final int sectorsPerFat;
  final int clusterCount;
}

_VeraCryptFatGeometry? _solveFatGeometry({
  required int totalSectors,
  required ToolboxVeraCryptFatType fatType,
  required int sectorsPerCluster,
  required int reservedSectors,
  required int rootDirectorySectors,
}) {
  var sectorsPerFat = 1;
  for (var attempt = 0; attempt < 32; attempt += 1) {
    final dataSectors =
        totalSectors -
        reservedSectors -
        rootDirectorySectors -
        2 * sectorsPerFat;
    if (dataSectors <= 0) {
      return null;
    }
    final clusterCount = dataSectors ~/ sectorsPerCluster;
    final fatBytes = switch (fatType) {
      ToolboxVeraCryptFatType.fat12 => ((clusterCount + 2) * 3 + 1) ~/ 2,
      ToolboxVeraCryptFatType.fat16 => (clusterCount + 2) * 2,
      ToolboxVeraCryptFatType.fat32 => (clusterCount + 2) * 4,
    };
    final required =
        (fatBytes + veracryptCreateSectorBytes - 1) ~/
        veracryptCreateSectorBytes;
    if (required == sectorsPerFat) {
      return _VeraCryptFatGeometry(
        sectorsPerFat: required,
        clusterCount: clusterCount,
      );
    }
    sectorsPerFat = required;
  }
  return null;
}

List<_VeraCryptFileNamePlan> _planNames(
  List<ToolboxVeraCryptCreateFileSource> sources,
) {
  final displayNames = sources
      .map((source) => _fatDisplayName(source.name).toUpperCase())
      .toList();
  if (displayNames.toSet().length != displayNames.length) {
    throw ArgumentError('Initial FAT filenames collide ignoring case.');
  }
  // Reserve all display names before allocating aliases, including names that
  // appear later in the input list.
  final usedShortNames = <String>{...displayNames};
  final planned = <_VeraCryptFileNamePlan>[];
  for (var index = 0; index < sources.length; index++) {
    usedShortNames.remove(displayNames[index]);
    final plan = _VeraCryptFileNamePlan.fromSource(
      sources[index],
      usedShortNames,
    );
    usedShortNames.add(displayNames[index]);
    planned.add(plan);
  }
  return planned;
}

List<VeraCryptCreateFilePlan> _assignClusters({
  required List<_VeraCryptFileNamePlan> names,
  required int bytesPerCluster,
  required int firstCluster,
}) {
  var nextCluster = firstCluster;
  final files = <VeraCryptCreateFilePlan>[];
  for (final name in names) {
    final clusterCount =
        (name.source.size + bytesPerCluster - 1) ~/ bytesPerCluster;
    files.add(
      VeraCryptCreateFilePlan(
        source: name.source,
        displayName: name.displayName,
        shortName: name.shortName,
        shortNameCaseInfo: name.shortNameCaseInfo,
        longName: name.longName,
        directorySlotCount: name.directorySlotCount,
        firstCluster: clusterCount == 0 ? 0 : nextCluster,
        clusterCount: clusterCount,
      ),
    );
    nextCluster += clusterCount;
  }
  return files;
}

final class _VeraCryptFileNamePlan {
  const _VeraCryptFileNamePlan({
    required this.source,
    required this.displayName,
    required this.shortName,
    required this.shortNameCaseInfo,
    required this.longName,
    required this.directorySlotCount,
  });

  factory _VeraCryptFileNamePlan.fromSource(
    ToolboxVeraCryptCreateFileSource source,
    Set<String> usedShortNames,
  ) {
    final displayName = _fatDisplayName(source.name);
    final shortName = _uniqueShortName(displayName, usedShortNames);
    final shortNameCaseInfo = _fatShortNameCaseInfo(displayName, shortName);
    final longName = shortNameCaseInfo == null ? displayName : '';
    final lfnSlots = longName.isEmpty
        ? 0
        : (longName.codeUnits.length + 12) ~/ 13;
    return _VeraCryptFileNamePlan(
      source: source,
      displayName: displayName,
      shortName: shortName,
      shortNameCaseInfo: shortNameCaseInfo ?? 0,
      longName: longName,
      directorySlotCount: 1 + lfnSlots,
    );
  }

  final ToolboxVeraCryptCreateFileSource source;
  final String displayName;
  final String shortName;
  final int shortNameCaseInfo;
  final String longName;
  final int directorySlotCount;
}

int? _fatShortNameCaseInfo(String displayName, String shortName) {
  if (displayName.toUpperCase() != shortName) {
    return null;
  }
  final dot = displayName.lastIndexOf('.');
  final base = dot > 0 ? displayName.substring(0, dot) : displayName;
  final extension = dot > 0 ? displayName.substring(dot + 1) : '';

  int? caseFlag(String part, int lowerFlag) {
    final containsUpper = part != part.toLowerCase();
    final containsLower = part != part.toUpperCase();
    if (containsUpper && containsLower) {
      return null;
    }
    return containsLower ? lowerFlag : 0;
  }

  final baseFlag = caseFlag(base, 0x08);
  final extensionFlag = caseFlag(extension, 0x10);
  if (baseFlag == null || extensionFlag == null) {
    return null;
  }
  return baseFlag | extensionFlag;
}

String _fatDisplayName(String source) {
  final out = StringBuffer();
  for (final rune in source.runes) {
    const forbidden = <int>{
      0x22,
      0x2a,
      0x2f,
      0x3a,
      0x3c,
      0x3e,
      0x3f,
      0x5c,
      0x7c,
    };
    out.writeCharCode(forbidden.contains(rune) || rune < 0x20 ? 0x5f : rune);
  }
  final normalized = out.toString().trim().replaceFirst(RegExp(r'[. ]+$'), '');
  if (normalized.isEmpty || normalized == '.' || normalized == '..') {
    return 'file';
  }
  if (normalized.codeUnits.length > 255) {
    throw ArgumentError.value(
      source,
      'file.name',
      'FAT long name exceeds 255 UTF-16 units',
    );
  }
  return normalized;
}

String _uniqueShortName(String displayName, Set<String> used) {
  final dot = displayName.lastIndexOf('.');
  final rawBase = dot > 0 ? displayName.substring(0, dot) : displayName;
  final rawExtension = dot > 0 ? displayName.substring(dot + 1) : '';
  final base = _shortPart(rawBase, 'FILE');
  final extension = _shortPart(rawExtension, '');
  for (var attempt = 0; attempt < 100000; attempt += 1) {
    final suffix = attempt == 0 ? '' : '~$attempt';
    if (suffix.length >= 8) {
      break;
    }
    final baseLength = math.max(1, 8 - suffix.length);
    final basePart =
        '${base.substring(0, math.min(base.length, baseLength))}$suffix';
    final extPart = extension.substring(0, math.min(3, extension.length));
    final candidate = extPart.isEmpty ? basePart : '$basePart.$extPart';
    if (used.add(candidate)) {
      return candidate;
    }
  }
  throw ArgumentError.value(
    displayName,
    'file.name',
    'cannot allocate a FAT short name',
  );
}

String _shortPart(String value, String fallback) {
  final out = StringBuffer();
  for (final unit in value.toUpperCase().codeUnits) {
    if ((unit >= 0x30 && unit <= 0x39) ||
        (unit >= 0x41 && unit <= 0x5a) ||
        const <int>{0x24, 0x25, 0x27, 0x2d, 0x5f, 0x40, 0x7e}.contains(unit)) {
      out.writeCharCode(unit);
    }
  }
  return out.isEmpty ? fallback : out.toString();
}

bool _validClusterCount(ToolboxVeraCryptFatType type, int count) {
  return switch (type) {
    ToolboxVeraCryptFatType.fat12 => count >= 16 && count < 4085,
    ToolboxVeraCryptFatType.fat16 => count >= 4085 && count < 65525,
    ToolboxVeraCryptFatType.fat32 =>
      count >= 65525 && count <= veracryptMaxFat32ClusterCount,
  };
}

List<ToolboxVeraCryptFatType> _candidateFatTypes(int encryptedAreaLength) {
  if (encryptedAreaLength <= 16 * 1024 * 1024) {
    return ToolboxVeraCryptFatType.values;
  }
  if (encryptedAreaLength <= 2 * 1024 * 1024 * 1024) {
    return const <ToolboxVeraCryptFatType>[
      ToolboxVeraCryptFatType.fat16,
      ToolboxVeraCryptFatType.fat32,
    ];
  }
  return const <ToolboxVeraCryptFatType>[ToolboxVeraCryptFatType.fat32];
}

const List<int> _sectorsPerClusterOptions = <int>[1, 2, 4, 8, 16, 32, 64, 128];
const int _maximumContainerBytes = 0xffffffff * veracryptCreateSectorBytes;
