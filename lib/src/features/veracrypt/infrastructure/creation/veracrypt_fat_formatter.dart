import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import '../fat32/veracrypt_fat32_types.dart';
import '../service/veracrypt_creation_contracts.dart';
import 'veracrypt_volume_layout.dart';

final class VeraCryptFatMetadataSegment {
  const VeraCryptFatMetadataSegment({
    required this.offset,
    required this.bytes,
  });

  final int offset;
  final Uint8List bytes;
}

final class VeraCryptFatFormatImage {
  const VeraCryptFatFormatImage({
    required this.segments,
    required this.createdFiles,
  });

  final List<VeraCryptFatMetadataSegment> segments;
  final List<ToolboxVeraCryptCreatedFileInfo> createdFiles;

  void overlay(Uint8List output, int dataAreaOffset) {
    final outputEnd = dataAreaOffset + output.length;
    for (final segment in segments) {
      final segmentEnd = segment.offset + segment.bytes.length;
      final start = math.max(dataAreaOffset, segment.offset);
      final end = math.min(outputEnd, segmentEnd);
      if (start >= end) {
        continue;
      }
      output.setRange(
        start - dataAreaOffset,
        end - dataAreaOffset,
        segment.bytes,
        start - segment.offset,
      );
    }
  }

  void dispose() {
    for (final segment in segments) {
      wipeSensitiveListBestEffort(segment.bytes);
    }
  }
}

final class VeraCryptFatFormatter {
  const VeraCryptFatFormatter();

  VeraCryptFatFormatImage build({
    required VeraCryptCreateVolumePlan plan,
    required int volumeId,
    DateTime? timestamp,
  }) {
    final reserved = Uint8List(
      plan.reservedSectors * veracryptCreateSectorBytes,
    );
    _writeBootAndReserved(reserved, plan, volumeId);
    final fatPrefix = _buildFatPrefix(plan);
    final directory = _buildRootDirectory(
      plan,
      (timestamp ?? DateTime.now()).toLocal(),
    );
    final fatBytes = plan.sectorsPerFat * veracryptCreateSectorBytes;
    final rootOffset = plan.fatType == ToolboxVeraCryptFatType.fat32
        ? plan.clusterRegionOffset
        : plan.rootDirectoryOffset;
    return VeraCryptFatFormatImage(
      segments: <VeraCryptFatMetadataSegment>[
        VeraCryptFatMetadataSegment(offset: 0, bytes: reserved),
        VeraCryptFatMetadataSegment(
          offset: plan.fatRegionOffset,
          bytes: fatPrefix,
        ),
        VeraCryptFatMetadataSegment(
          offset: plan.fatRegionOffset + fatBytes,
          bytes: Uint8List.fromList(fatPrefix),
        ),
        VeraCryptFatMetadataSegment(offset: rootOffset, bytes: directory),
      ],
      createdFiles: List<ToolboxVeraCryptCreatedFileInfo>.unmodifiable(
        <ToolboxVeraCryptCreatedFileInfo>[
          for (final file in plan.files)
            ToolboxVeraCryptCreatedFileInfo(
              originalName: file.source.name,
              storedName: file.displayName,
              size: file.source.size,
              firstCluster: file.firstCluster,
              clusterCount: file.clusterCount,
            ),
        ],
      ),
    );
  }
}

void _writeBootAndReserved(
  Uint8List bytes,
  VeraCryptCreateVolumePlan plan,
  int volumeId,
) {
  final boot = Uint8List.sublistView(bytes, 0, veracryptCreateSectorBytes);
  if (plan.fatType == ToolboxVeraCryptFatType.fat32) {
    _writeFat32Boot(boot, plan, volumeId);
    _writeFat32FsInfo(bytes, plan);
    bytes.setRange(
      6 * veracryptCreateSectorBytes,
      7 * veracryptCreateSectorBytes,
      boot,
    );
    bytes.setRange(
      7 * veracryptCreateSectorBytes,
      8 * veracryptCreateSectorBytes,
      bytes,
      veracryptCreateSectorBytes,
    );
    return;
  }
  _writeFat16StyleBoot(boot, plan, volumeId);
}

void _writeCommonBpb(
  Uint8List boot,
  VeraCryptCreateVolumePlan plan,
  String oem,
) {
  boot[0] = 0xeb;
  boot[1] = plan.fatType == ToolboxVeraCryptFatType.fat32 ? 0x58 : 0x3c;
  boot[2] = 0x90;
  _writeAscii(boot, 3, oem, 8);
  _writeLe16(boot, 11, veracryptCreateSectorBytes);
  boot[13] = plan.sectorsPerCluster;
  _writeLe16(boot, 14, plan.reservedSectors);
  boot[16] = 2;
  _writeLe16(boot, 17, plan.rootEntryCount);
  final totalSectors = plan.encryptedAreaLength ~/ veracryptCreateSectorBytes;
  if (totalSectors <= 0xffff && plan.fatType != ToolboxVeraCryptFatType.fat32) {
    _writeLe16(boot, 19, totalSectors);
  } else {
    _writeLe32(boot, 32, totalSectors);
  }
  boot[21] = 0xf8;
  _writeLe16(boot, 24, 63);
  _writeLe16(boot, 26, 255);
}

void _writeFat16StyleBoot(
  Uint8List boot,
  VeraCryptCreateVolumePlan plan,
  int volumeId,
) {
  _writeCommonBpb(boot, plan, 'MSDOS5.0');
  _writeLe16(boot, 22, plan.sectorsPerFat);
  boot[36] = 0x80;
  boot[38] = 0x29;
  _writeLe32(boot, 39, volumeId);
  _writeAscii(boot, 43, 'NO NAME', 11);
  _writeAscii(
    boot,
    54,
    plan.fatType == ToolboxVeraCryptFatType.fat12 ? 'FAT12' : 'FAT16',
    8,
  );
  _writeBootSignature(boot);
}

void _writeFat32Boot(
  Uint8List boot,
  VeraCryptCreateVolumePlan plan,
  int volumeId,
) {
  _writeCommonBpb(boot, plan, 'MSWIN4.1');
  _writeLe32(boot, 36, plan.sectorsPerFat);
  _writeLe32(boot, 44, 2);
  _writeLe16(boot, 48, 1);
  _writeLe16(boot, 50, 6);
  boot[64] = 0x80;
  boot[66] = 0x29;
  _writeLe32(boot, 67, volumeId);
  _writeAscii(boot, 71, 'NO NAME', 11);
  _writeAscii(boot, 82, 'FAT32', 8);
  _writeBootSignature(boot);
}

void _writeFat32FsInfo(Uint8List reserved, VeraCryptCreateVolumePlan plan) {
  final offset = veracryptCreateSectorBytes;
  _writeLe32(reserved, offset, 0x41615252);
  _writeLe32(reserved, offset + 484, 0x61417272);
  final allocated =
      plan.rootDirectoryClusters +
      plan.files.fold<int>(0, (sum, file) => sum + file.clusterCount);
  _writeLe32(reserved, offset + 488, plan.clusterCount - allocated);
  _writeLe32(reserved, offset + 492, plan.highestAllocatedCluster + 1);
  _writeLe32(reserved, offset + 508, 0xaa550000);
}

Uint8List _buildFatPrefix(VeraCryptCreateVolumePlan plan) {
  final prefixLength = math.max(12, switch (plan.fatType) {
    ToolboxVeraCryptFatType.fat12 =>
      ((plan.highestAllocatedCluster + 2) * 3 + 1) ~/ 2,
    ToolboxVeraCryptFatType.fat16 => (plan.highestAllocatedCluster + 2) * 2,
    ToolboxVeraCryptFatType.fat32 => (plan.highestAllocatedCluster + 2) * 4,
  });
  final fat = Uint8List(prefixLength);
  _initializeFat(fat, plan.fatType);
  if (plan.fatType == ToolboxVeraCryptFatType.fat32) {
    _writeChain(
      fat,
      plan.fatType,
      firstCluster: 2,
      clusterCount: plan.rootDirectoryClusters,
    );
  }
  for (final file in plan.files) {
    _writeChain(
      fat,
      plan.fatType,
      firstCluster: file.firstCluster,
      clusterCount: file.clusterCount,
    );
  }
  return fat;
}

void _initializeFat(Uint8List fat, ToolboxVeraCryptFatType type) {
  switch (type) {
    case ToolboxVeraCryptFatType.fat12:
      fat.setRange(0, 3, const <int>[0xf8, 0xff, 0xff]);
    case ToolboxVeraCryptFatType.fat16:
      fat.setRange(0, 4, const <int>[0xf8, 0xff, 0xff, 0xff]);
    case ToolboxVeraCryptFatType.fat32:
      _writeLe32(fat, 0, 0x0ffffff8);
      _writeLe32(fat, 4, 0x0fffffff);
  }
}

void _writeChain(
  Uint8List fat,
  ToolboxVeraCryptFatType type, {
  required int firstCluster,
  required int clusterCount,
}) {
  if (clusterCount == 0) {
    return;
  }
  for (var index = 0; index < clusterCount; index += 1) {
    final cluster = firstCluster + index;
    final next = index == clusterCount - 1 ? type.entryMask : cluster + 1;
    _writeFatEntry(fat, type, cluster, next);
  }
}

void _writeFatEntry(
  Uint8List fat,
  ToolboxVeraCryptFatType type,
  int cluster,
  int value,
) {
  switch (type) {
    case ToolboxVeraCryptFatType.fat12:
      final offset = cluster + cluster ~/ 2;
      final current = fat[offset] | (fat[offset + 1] << 8);
      final packed = cluster.isEven
          ? (current & 0xf000) | (value & 0x0fff)
          : (current & 0x000f) | ((value & 0x0fff) << 4);
      fat[offset] = packed & 0xff;
      fat[offset + 1] = (packed >> 8) & 0xff;
    case ToolboxVeraCryptFatType.fat16:
      _writeLe16(fat, cluster * 2, value);
    case ToolboxVeraCryptFatType.fat32:
      _writeLe32(fat, cluster * 4, value & 0x0fffffff);
  }
}

Uint8List _buildRootDirectory(
  VeraCryptCreateVolumePlan plan,
  DateTime timestamp,
) {
  final length = plan.fatType == ToolboxVeraCryptFatType.fat32
      ? plan.rootDirectoryClusters * plan.bytesPerCluster
      : plan.rootEntryCount * 32;
  final directory = Uint8List(length);
  var offset = 0;
  for (final file in plan.files) {
    if (file.longName.isNotEmpty) {
      offset = _writeLongNameSlots(directory, offset, file);
    }
    _writeShortEntry(directory, offset, file, timestamp, plan.fatType);
    offset += 32;
  }
  return directory;
}

int _writeLongNameSlots(
  Uint8List directory,
  int offset,
  VeraCryptCreateFilePlan file,
) {
  final units = file.longName.codeUnits;
  final slotCount = (units.length + 12) ~/ 13;
  final checksum = _shortNameChecksum(_shortNameBytes(file.shortName));
  for (var ordinal = slotCount; ordinal >= 1; ordinal -= 1) {
    final slotUnits = _lfnSlotUnits(units, ordinal - 1);
    directory[offset] = ordinal | (ordinal == slotCount ? 0x40 : 0);
    directory[offset + 11] = 0x0f;
    directory[offset + 13] = checksum;
    _writeLfnUnits(directory, offset, slotUnits);
    offset += 32;
  }
  return offset;
}

List<int> _lfnSlotUnits(List<int> units, int slotIndex) {
  final start = slotIndex * 13;
  final out = List<int>.filled(13, 0xffff);
  final available = math.min(13, units.length - start);
  for (var index = 0; index < available; index += 1) {
    out[index] = units[start + index];
  }
  if (available < 13) {
    out[available] = 0;
  }
  return out;
}

void _writeLfnUnits(Uint8List bytes, int offset, List<int> units) {
  const positions = <int>[1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
  for (var index = 0; index < positions.length; index += 1) {
    _writeLe16(bytes, offset + positions[index], units[index]);
  }
}

void _writeShortEntry(
  Uint8List directory,
  int offset,
  VeraCryptCreateFilePlan file,
  DateTime timestamp,
  ToolboxVeraCryptFatType fatType,
) {
  final shortBytes = _shortNameBytes(file.shortName);
  directory.setRange(offset, offset + 11, shortBytes);
  directory[offset + 11] = 0x20;
  directory[offset + 12] = file.shortNameCaseInfo;
  final fatTime =
      (timestamp.hour << 11) |
      (timestamp.minute << 5) |
      (timestamp.second ~/ 2);
  final year = timestamp.year.clamp(1980, 2107);
  final fatDate = ((year - 1980) << 9) | (timestamp.month << 5) | timestamp.day;
  _writeLe16(directory, offset + 22, fatTime);
  _writeLe16(directory, offset + 24, fatDate);
  if (fatType == ToolboxVeraCryptFatType.fat32) {
    _writeLe16(directory, offset + 20, file.firstCluster >> 16);
  }
  _writeLe16(directory, offset + 26, file.firstCluster);
  _writeLe32(directory, offset + 28, file.source.size);
}

Uint8List _shortNameBytes(String shortName) {
  final result = Uint8List(11)..fillRange(0, 11, 0x20);
  final dot = shortName.indexOf('.');
  final base = dot < 0 ? shortName : shortName.substring(0, dot);
  final extension = dot < 0 ? '' : shortName.substring(dot + 1);
  result.setRange(0, base.length, base.codeUnits);
  result.setRange(8, 8 + extension.length, extension.codeUnits);
  return result;
}

int _shortNameChecksum(Uint8List shortName) {
  var sum = 0;
  for (final byte in shortName) {
    sum = ((((sum & 1) << 7) | (sum >> 1)) + byte) & 0xff;
  }
  return sum;
}

void _writeAscii(Uint8List bytes, int offset, String value, int length) {
  bytes.fillRange(offset, offset + length, 0x20);
  final units = value.codeUnits;
  bytes.setRange(offset, offset + math.min(length, units.length), units);
}

void _writeBootSignature(Uint8List boot) {
  boot[510] = 0x55;
  boot[511] = 0xaa;
}

void _writeLe16(Uint8List bytes, int offset, int value) {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
}

void _writeLe32(Uint8List bytes, int offset, int value) {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
  bytes[offset + 2] = (value >> 16) & 0xff;
  bytes[offset + 3] = (value >> 24) & 0xff;
}
