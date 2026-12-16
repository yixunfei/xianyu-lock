import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/toolbox_veracrypt_crypto.dart';
import '../../../../services/veracrypt_native/veracrypt_native_crypto.dart';
import '../fat32/veracrypt_fat32_types.dart';
import 'veracrypt_contracts.dart';
import 'veracrypt_creation_contracts.dart';
import 'veracrypt_data_probe.dart';
import 'veracrypt_policy.dart';

@internal
mixin VeraCryptContainerCreation on VeraCryptDataProbe {
  Uint8List buildSyntheticAesXtsContainerForTesting({
    required CryptoNativeCredentialHandle credential,
    required ToolboxVeraCryptKdf kdf,
    required Uint8List plaintextDataArea,
    ToolboxVeraCryptCipherChain cipherChain = ToolboxVeraCryptCipherChain.aes,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    int encryptedAreaStart = veracryptDataAreaOffset,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) {
    veracryptRejectTestOnlyApiInRelease(
      'buildSyntheticAesXtsContainerForTesting',
    );
    if (credential.utf8Length == 0 ||
        credential.utf8Length > veracryptMaxPassphraseBytes) {
      throw ArgumentError.value(
        credential.utf8Length,
        'credential',
        'exceeds $veracryptMaxPassphraseBytes-byte VeraCrypt limit',
      );
    }
    const sectorSize = 512;
    if (plaintextDataArea.length < sectorSize ||
        plaintextDataArea.length % sectorSize != 0) {
      throw ArgumentError.value(
        plaintextDataArea.length,
        'plaintextDataArea.length',
      );
    }
    final created = CryptoNative.createVeraCryptSession(
      credential: credential,
      keyFilePool: keyFile?.poolForPasswordLength(credential.utf8Length),
      pim: pim,
      kdfId: kdf.index,
      cipherChainId: cipherChain.index,
      hiddenVolumeSize: 0,
      volumeSize: plaintextDataArea.length,
      encryptedAreaStart: encryptedAreaStart,
      encryptedAreaLength: plaintextDataArea.length,
      sectorSize: sectorSize,
      iterationOverride: iterationOverrideForTesting,
      argon2MemoryKibOverride: argon2MemoryKiBOverrideForTesting,
    );
    final encryptedData = Uint8List.fromList(plaintextDataArea);
    try {
      created.session.cryptInPlace(
        encryptedData,
        dataUnitStart: encryptedAreaStart ~/ sectorSize,
        encrypt: true,
      );
      final backupHeaderOffset = encryptedAreaStart + encryptedData.length;
      final containerSize = math.max(
        veracryptMinContainerBytes,
        backupHeaderOffset + veracryptBackupHeaderAreaSize,
      );
      final container = Uint8List(containerSize);
      _fillSecureRandomRange(container, 0, encryptedAreaStart);
      _fillSecureRandomRange(container, backupHeaderOffset, containerSize);
      container
        ..setRange(0, created.primaryHeader.length, created.primaryHeader)
        ..setRange(
          encryptedAreaStart,
          encryptedAreaStart + encryptedData.length,
          encryptedData,
        )
        ..setRange(
          backupHeaderOffset,
          backupHeaderOffset + created.backupHeader.length,
          created.backupHeader,
        );
      return container;
    } finally {
      created.session.dispose();
      wipeSensitiveListBestEffort(encryptedData);
      wipeSensitiveListBestEffort(created.primaryHeader);
      wipeSensitiveListBestEffort(created.backupHeader);
    }
  }

  ToolboxVeraCryptCreateContainerResult createContainerBytes({
    required CryptoNativeCredentialHandle credential,
    required List<ToolboxVeraCryptCreateFileInput> files,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptKdf kdf = ToolboxVeraCryptKdf.pbkdf2Sha512,
    ToolboxVeraCryptCipherChain cipherChain = ToolboxVeraCryptCipherChain.aes,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) {
    final validated = _validateContainerCreationInputs(
      credential: credential,
      files: files,
      pim: pim,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
    final credentialLength = validated.credentialLength;
    final pimValue = validated.pimValue;

    final plan = _planFatRootContainer(files);
    Uint8List? plaintextDataArea;
    CryptoNativeVeraCryptCreateResult? created;
    Uint8List? container;
    var completed = false;
    try {
      plaintextDataArea = _buildFatRootDataArea(files: files, plan: plan);
      final keyfilePool = keyFile?.poolForPasswordLength(credentialLength);
      created = CryptoNative.createVeraCryptSession(
        credential: credential,
        keyFilePool: keyfilePool,
        pim: pimValue,
        kdfId: kdf.index,
        cipherChainId: cipherChain.index,
        hiddenVolumeSize: 0,
        volumeSize: plaintextDataArea.length,
        encryptedAreaStart: veracryptDataAreaOffset,
        encryptedAreaLength: plaintextDataArea.length,
        sectorSize: _fatBytesPerSector,
        iterationOverride: iterationOverrideForTesting,
        argon2MemoryKibOverride: argon2MemoryKiBOverrideForTesting,
      );
      final backupHeaderOffset =
          veracryptDataAreaOffset + plaintextDataArea.length;
      final containerSize = backupHeaderOffset + veracryptBackupHeaderAreaSize;
      container = Uint8List(containerSize);
      _populateCreatedContainer(
        container: container,
        plaintextDataArea: plaintextDataArea,
        session: created.session,
        primaryHeader: created.primaryHeader,
        backupHeader: created.backupHeader,
        backupHeaderOffset: backupHeaderOffset,
      );
      final result = ToolboxVeraCryptCreateContainerResult(
        containerBytes: container,
        containerSize: container.length,
        encryptedAreaLength: plaintextDataArea.length,
        fatType: plan.fatType,
        files: plan.files,
      );
      completed = true;
      return result;
    } finally {
      wipeSensitiveListBestEffort(plaintextDataArea);
      created?.session.dispose();
      wipeSensitiveListBestEffort(created?.primaryHeader);
      wipeSensitiveListBestEffort(created?.backupHeader);
      if (!completed) {
        wipeSensitiveListBestEffort(container);
      }
    }
  }

  void _populateCreatedContainer({
    required Uint8List container,
    required Uint8List plaintextDataArea,
    required CryptoNativeVeraCryptSession session,
    required Uint8List primaryHeader,
    required Uint8List backupHeader,
    required int backupHeaderOffset,
  }) {
    _fillSecureRandomRange(container, 0, veracryptDataAreaOffset);
    _fillSecureRandomRange(container, backupHeaderOffset, container.length);
    container
      ..setRange(0, primaryHeader.length, primaryHeader)
      ..setRange(
        backupHeaderOffset,
        backupHeaderOffset + backupHeader.length,
        backupHeader,
      );
    final encryptedData = Uint8List.sublistView(
      container,
      veracryptDataAreaOffset,
      backupHeaderOffset,
    );
    encryptedData.setAll(0, plaintextDataArea);
    session.cryptInPlace(
      encryptedData,
      dataUnitStart: veracryptDataAreaOffset ~/ _fatBytesPerSector,
      encrypt: true,
    );
  }

  ({int credentialLength, int pimValue}) _validateContainerCreationInputs({
    required CryptoNativeCredentialHandle credential,
    required List<ToolboxVeraCryptCreateFileInput> files,
    required int pim,
    required int? iterationOverrideForTesting,
    required int? argon2MemoryKiBOverrideForTesting,
  }) {
    veracryptRejectTestingKdfOverridesInRelease(
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
    veracryptValidateCreateFileSetResource(
      fileCount: files.length,
      names: files.map((file) => file.name),
    );
    final credentialLength = credential.utf8Length;
    if (credentialLength == 0 ||
        credentialLength > veracryptMaxPassphraseBytes) {
      throw ArgumentError.value(
        credentialLength,
        'credential',
        'exceeds $veracryptMaxPassphraseBytes-byte VeraCrypt limit',
      );
    }
    if (pim < 0 || pim > veracryptMaxPimValue) {
      throw ArgumentError.value(pim, 'pim', 'invalid VeraCrypt PIM');
    }
    final pimValue = pim;
    var totalPayloadBytes = 0;
    for (final file in files) {
      if (file.bytes.length > veracryptMaxFat32ReadBytes - totalPayloadBytes) {
        throw ArgumentError.value(
          file.bytes.length,
          'file.bytes.length',
          'exceeds mobile VeraCrypt create limit',
        );
      }
      totalPayloadBytes += file.bytes.length;
    }
    return (credentialLength: credentialLength, pimValue: pimValue);
  }

  _VeraCryptFatCreatePlan _planFatRootContainer(
    List<ToolboxVeraCryptCreateFileInput> files,
  ) {
    var requiredClusters = 0;
    for (final sectorsPerCluster in _fatCreateSectorsPerClusterOptions) {
      final bytesPerCluster = _fatBytesPerSector * sectorsPerCluster;
      requiredClusters = 0;
      final assigned = <ToolboxVeraCryptCreatedFileInfo>[];
      var nextCluster = 2;
      final usedNames = <String>{};
      for (var index = 0; index < files.length; index += 1) {
        final input = files[index];
        final clusterCount =
            (input.bytes.length + bytesPerCluster - 1) ~/ bytesPerCluster;
        requiredClusters += clusterCount;
        final storedName = _uniqueShortName(input.name, usedNames);
        assigned.add(
          ToolboxVeraCryptCreatedFileInfo(
            originalName: input.name,
            storedName: storedName,
            size: input.bytes.length,
            firstCluster: clusterCount == 0 ? 0 : nextCluster,
            clusterCount: clusterCount,
          ),
        );
        nextCluster += clusterCount;
      }
      final fatType = requiredClusters < 4085
          ? ToolboxVeraCryptFatType.fat12
          : ToolboxVeraCryptFatType.fat16;
      final minClusterCount = fatType == ToolboxVeraCryptFatType.fat12
          ? 16
          : 4085;
      final clusterCount = math.max(requiredClusters + 16, minClusterCount);
      if (fatType == ToolboxVeraCryptFatType.fat12 && clusterCount > 4084) {
        continue;
      }
      if (clusterCount > 65524) {
        continue;
      }
      final sectorsPerFat = _sectorsPerFat(fatType, clusterCount);
      return _VeraCryptFatCreatePlan(
        fatType: fatType,
        files: assigned,
        clusterCount: clusterCount,
        sectorsPerCluster: sectorsPerCluster,
        sectorsPerFat: sectorsPerFat,
        rootDirectorySectors: _fatRootDirectorySectors,
      );
    }
    throw ArgumentError.value(
      requiredClusters,
      'requiredClusters',
      'FAT root container is too large for this creator',
    );
  }

  Uint8List _buildFatRootDataArea({
    required List<ToolboxVeraCryptCreateFileInput> files,
    required _VeraCryptFatCreatePlan plan,
  }) {
    final totalSectors =
        _fatReservedSectors +
        _fatNumFats * plan.sectorsPerFat +
        plan.rootDirectorySectors +
        plan.clusterCount * plan.sectorsPerCluster;
    final bytes = Uint8List(totalSectors * _fatBytesPerSector);
    _writeFatBootSector(bytes, plan: plan, totalSectors: totalSectors);
    for (var fat = 0; fat < _fatNumFats; fat += 1) {
      final fatOffset =
          (_fatReservedSectors + fat * plan.sectorsPerFat) * _fatBytesPerSector;
      _initializeFat(bytes, fatOffset: fatOffset, fatType: plan.fatType);
      for (final file in plan.files) {
        if (file.clusterCount == 0) {
          continue;
        }
        for (var i = 0; i < file.clusterCount; i += 1) {
          final cluster = file.firstCluster + i;
          final value = i == file.clusterCount - 1
              ? plan.fatType.entryMask
              : cluster + 1;
          _setFatEntry(
            bytes,
            fatOffset: fatOffset,
            fatType: plan.fatType,
            cluster: cluster,
            value: value,
          );
        }
      }
    }

    final rootDirectoryOffset =
        (_fatReservedSectors + _fatNumFats * plan.sectorsPerFat) *
        _fatBytesPerSector;
    for (var index = 0; index < plan.files.length; index += 1) {
      final file = plan.files[index];
      _writeShortDirectoryEntry(
        bytes,
        rootDirectoryOffset + index * 32,
        storedName: file.storedName,
        firstCluster: file.firstCluster,
        size: file.size,
      );
    }

    final clusterRegionOffset =
        rootDirectoryOffset + plan.rootDirectorySectors * _fatBytesPerSector;
    for (var index = 0; index < plan.files.length; index += 1) {
      final file = plan.files[index];
      if (file.clusterCount == 0) {
        continue;
      }
      final input = files[index];
      final fileOffset =
          clusterRegionOffset + (file.firstCluster - 2) * plan.bytesPerCluster;
      bytes.setRange(fileOffset, fileOffset + input.bytes.length, input.bytes);
    }
    return bytes;
  }
}

class _VeraCryptFatCreatePlan {
  const _VeraCryptFatCreatePlan({
    required this.fatType,
    required this.files,
    required this.clusterCount,
    required this.sectorsPerCluster,
    required this.sectorsPerFat,
    required this.rootDirectorySectors,
  });

  final ToolboxVeraCryptFatType fatType;
  final List<ToolboxVeraCryptCreatedFileInfo> files;
  final int clusterCount;
  final int sectorsPerCluster;
  final int sectorsPerFat;
  final int rootDirectorySectors;
  int get bytesPerCluster => _fatBytesPerSector * sectorsPerCluster;
}

const int _fatBytesPerSector = 512;
const List<int> _fatCreateSectorsPerClusterOptions = <int>[
  1,
  2,
  4,
  8,
  16,
  32,
  64,
  128,
];
const int _fatReservedSectors = 1;
const int _fatNumFats = 2;
const int _fatRootEntryCount = 512;
const int _fatRootDirectorySectors =
    ((_fatRootEntryCount * 32) + _fatBytesPerSector - 1) ~/ _fatBytesPerSector;

int _sectorsPerFat(ToolboxVeraCryptFatType fatType, int clusterCount) {
  final entries = clusterCount + 2;
  return switch (fatType) {
    ToolboxVeraCryptFatType.fat12 =>
      ((entries * 3 + 1) ~/ 2 + _fatBytesPerSector - 1) ~/ _fatBytesPerSector,
    ToolboxVeraCryptFatType.fat16 =>
      (entries * 2 + _fatBytesPerSector - 1) ~/ _fatBytesPerSector,
    ToolboxVeraCryptFatType.fat32 =>
      (entries * 4 + _fatBytesPerSector - 1) ~/ _fatBytesPerSector,
  };
}

void _fillSecureRandomRange(Uint8List bytes, int start, int end) {
  if (start < 0 || end < start || end > bytes.length) {
    throw RangeError.range(end, start, bytes.length, 'end');
  }
  if (end == start) {
    return;
  }
  final randomBytes = VeraCryptNativeCrypto.randomBytes(end - start);
  try {
    bytes.setRange(start, end, randomBytes);
  } finally {
    wipeSensitiveListBestEffort(randomBytes);
  }
}

String _uniqueShortName(String originalName, Set<String> usedNames) {
  final cleaned = originalName.split(RegExp(r'[\\/]')).last.trim();
  final dot = cleaned.lastIndexOf('.');
  final rawBase = dot > 0 ? cleaned.substring(0, dot) : cleaned;
  final rawExt = dot > 0 && dot < cleaned.length - 1
      ? cleaned.substring(dot + 1)
      : '';
  final base = _sanitizeShortNamePart(rawBase, fallback: 'FILE');
  final ext = _sanitizeShortNamePart(rawExt, fallback: '');
  for (var attempt = 0; attempt < 1000; attempt += 1) {
    final suffix = attempt == 0 ? '' : '~$attempt';
    final baseLimit = math.max(1, 8 - suffix.length);
    final candidateBase =
        '${base.substring(0, math.min(base.length, baseLimit))}$suffix';
    final candidateExt = ext.substring(0, math.min(ext.length, 3));
    final candidate = candidateExt.isEmpty
        ? candidateBase
        : '$candidateBase.$candidateExt';
    if (usedNames.add(candidate)) {
      return candidate;
    }
  }
  throw ArgumentError.value(originalName, 'name', 'could not create 8.3 name');
}

String _sanitizeShortNamePart(String value, {required String fallback}) {
  final buffer = StringBuffer();
  for (final unit in value.toUpperCase().codeUnits) {
    final isDigit = unit >= 0x30 && unit <= 0x39;
    final isUpper = unit >= 0x41 && unit <= 0x5a;
    if (isDigit || isUpper) {
      buffer.writeCharCode(unit);
    } else if (unit == 0x5f || unit == 0x2d) {
      buffer.writeCharCode(unit);
    }
  }
  final out = buffer.toString();
  return out.isEmpty ? fallback : out;
}

void _writeFatBootSector(
  Uint8List bytes, {
  required _VeraCryptFatCreatePlan plan,
  required int totalSectors,
}) {
  bytes[0] = 0xeb;
  bytes[1] = 0x3c;
  bytes[2] = 0x90;
  const oem = 'MSDOS5.0';
  for (var i = 0; i < oem.length; i += 1) {
    bytes[3 + i] = oem.codeUnitAt(i);
  }
  _writeLeUint16(bytes, 11, _fatBytesPerSector);
  bytes[13] = plan.sectorsPerCluster;
  _writeLeUint16(bytes, 14, _fatReservedSectors);
  bytes[16] = _fatNumFats;
  _writeLeUint16(bytes, 17, _fatRootEntryCount);
  if (totalSectors <= 0xffff) {
    _writeLeUint16(bytes, 19, totalSectors);
  } else {
    _writeLeUint32(bytes, 32, totalSectors);
  }
  bytes[21] = 0xf8;
  _writeLeUint16(bytes, 22, plan.sectorsPerFat);
  _writeLeUint16(bytes, 24, 1);
  _writeLeUint16(bytes, 26, 1);
  bytes[38] = 0x29;
  _writeLeUint32(bytes, 39, 0x43564458);
  const label = 'NO NAME    ';
  for (var i = 0; i < label.length; i += 1) {
    bytes[43 + i] = label.codeUnitAt(i);
  }
  final fatLabel = plan.fatType == ToolboxVeraCryptFatType.fat12
      ? 'FAT12   '
      : 'FAT16   ';
  for (var i = 0; i < fatLabel.length; i += 1) {
    bytes[54 + i] = fatLabel.codeUnitAt(i);
  }
  bytes[510] = 0x55;
  bytes[511] = 0xaa;
}

void _initializeFat(
  Uint8List bytes, {
  required int fatOffset,
  required ToolboxVeraCryptFatType fatType,
}) {
  bytes[fatOffset] = 0xf8;
  switch (fatType) {
    case ToolboxVeraCryptFatType.fat12:
      bytes[fatOffset + 1] = 0xff;
      bytes[fatOffset + 2] = 0xff;
    case ToolboxVeraCryptFatType.fat16:
      bytes[fatOffset + 1] = 0xff;
      bytes[fatOffset + 2] = 0xff;
      bytes[fatOffset + 3] = 0xff;
    case ToolboxVeraCryptFatType.fat32:
      bytes[fatOffset + 1] = 0xff;
      bytes[fatOffset + 2] = 0xff;
      bytes[fatOffset + 3] = 0x0f;
      bytes[fatOffset + 4] = 0xff;
      bytes[fatOffset + 5] = 0xff;
      bytes[fatOffset + 6] = 0xff;
      bytes[fatOffset + 7] = 0x0f;
  }
}

void _setFatEntry(
  Uint8List bytes, {
  required int fatOffset,
  required ToolboxVeraCryptFatType fatType,
  required int cluster,
  required int value,
}) {
  switch (fatType) {
    case ToolboxVeraCryptFatType.fat12:
      final offset = fatOffset + cluster + (cluster ~/ 2);
      // [M-05] FAT12 entries straddle two bytes; check both are in bounds
      // before accessing them to avoid an unchecked RangeError on malformed
      // or intentionally crafted containers.
      if (offset < 0 || offset + 1 >= bytes.length) {
        throw RangeError(
          'FAT12 entry at cluster $cluster (offset $offset) '
          'exceeds buffer length ${bytes.length}',
        );
      }
      final current = bytes[offset] | (bytes[offset + 1] << 8);
      final packed = cluster.isEven
          ? (current & 0xf000) | (value & 0x0fff)
          : (current & 0x000f) | ((value & 0x0fff) << 4);
      bytes[offset] = packed & 0xff;
      bytes[offset + 1] = (packed >> 8) & 0xff;
    case ToolboxVeraCryptFatType.fat16:
      final offset = fatOffset + cluster * 2;
      _writeLeUint16(bytes, offset, value & 0xffff);
    case ToolboxVeraCryptFatType.fat32:
      final offset = fatOffset + cluster * 4;
      _writeLeUint32(bytes, offset, value & 0x0fffffff);
  }
}

void _writeShortDirectoryEntry(
  Uint8List bytes,
  int offset, {
  required String storedName,
  required int firstCluster,
  required int size,
}) {
  final parts = storedName.split('.');
  final base = parts.first;
  final ext = parts.length > 1 ? parts.last : '';
  final nameField = List<int>.filled(11, 0x20);
  for (var i = 0; i < base.length && i < 8; i += 1) {
    nameField[i] = base.codeUnitAt(i);
  }
  for (var i = 0; i < ext.length && i < 3; i += 1) {
    nameField[8 + i] = ext.codeUnitAt(i);
  }
  for (var i = 0; i < nameField.length; i += 1) {
    bytes[offset + i] = nameField[i];
  }
  bytes[offset + 11] = 0x20;
  _writeLeUint16(bytes, offset + 26, firstCluster);
  _writeLeUint32(bytes, offset + 28, size);
}

void _writeLeUint16(Uint8List bytes, int offset, int value) {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
}

void _writeLeUint32(Uint8List bytes, int offset, int value) {
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
  bytes[offset + 2] = (value >> 16) & 0xff;
  bytes[offset + 3] = (value >> 24) & 0xff;
}
