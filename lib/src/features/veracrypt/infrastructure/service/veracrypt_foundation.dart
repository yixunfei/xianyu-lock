import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';

import '../../../../services/toolbox_veracrypt_crypto.dart';
import 'veracrypt_contracts.dart';
import 'veracrypt_policy.dart';

abstract interface class VeraCryptSessionBackend {
  Future<Uint8List> veracryptReadFileWindow(
    RandomAccessFile file, {
    required int fileSize,
    required int? offset,
    required int length,
  });

  Uint8List veracryptReadBytesWindow(
    Uint8List bytes, {
    required int? offset,
    required int length,
  });
}

@internal
abstract class VeraCryptServiceFoundation implements VeraCryptSessionBackend {
  ToolboxVeraCryptInspectionResult veracryptBuildInspectionResult({
    required String fileName,
    required int fileSize,
    required Uint8List primaryHeader,
    required Uint8List hiddenHeader,
    required Uint8List backupHeader,
    required Uint8List hiddenBackupHeader,
    required String sha256Preview,
  }) {
    final containerKind = _containerKindFor(fileName);
    final readiness = _readinessFor(fileSize, containerKind);
    final notes = <String>[
      containerKind.noteKey,
      if (fileSize == 0)
        'toolbox.crypto.veracrypt.note.no_file'
      else if (fileSize < veracryptMinContainerBytes)
        'toolbox.crypto.veracrypt.note.too_small'
      else ...<String>[
        'toolbox.crypto.veracrypt.note.primary_header_present',
        'toolbox.crypto.veracrypt.note.hidden_header_area_present',
        'toolbox.crypto.veracrypt.note.backup_header_present',
        'toolbox.crypto.veracrypt.note.salt_fingerprint_boundary',
        'toolbox.crypto.veracrypt.note.inspect_only_phase',
      ],
      'toolbox.crypto.veracrypt.note.mobile_no_system_mount',
    ];

    return ToolboxVeraCryptInspectionResult(
      fileName: fileName,
      fileSize: fileSize,
      containerKind: containerKind,
      containerExtension: _fileExtensionFor(fileName),
      headerWindows: <ToolboxVeraCryptHeaderWindow>[
        _buildHeaderWindow(
          kind: ToolboxVeraCryptHeaderWindowKind.primary,
          offset: 0,
          bytes: primaryHeader,
        ),
        _buildHeaderWindow(
          kind: ToolboxVeraCryptHeaderWindowKind.hiddenCandidate,
          offset: fileSize >= veracryptHeaderAreaSize + veracryptHeaderSize
              ? veracryptHeaderAreaSize
              : null,
          bytes: hiddenHeader,
        ),
        _buildHeaderWindow(
          kind: ToolboxVeraCryptHeaderWindowKind.backup,
          offset: veracryptBackupHeaderOffsetFor(fileSize),
          bytes: backupHeader,
        ),
        _buildHeaderWindow(
          kind: ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate,
          offset: veracryptHiddenBackupHeaderOffsetFor(fileSize),
          bytes: hiddenBackupHeader,
        ),
      ],
      minContainerBytes: veracryptMinContainerBytes,
      readiness: readiness,
      sha256Preview: sha256Preview,
      notes: notes,
      supportMatrix: veracryptSupportMatrix,
    );
  }

  ToolboxVeraCryptHeaderWindow _buildHeaderWindow({
    required ToolboxVeraCryptHeaderWindowKind kind,
    required int? offset,
    required Uint8List bytes,
  }) {
    return ToolboxVeraCryptHeaderWindow(
      kind: kind,
      offset: offset,
      bytesAvailable: bytes.length,
      expectedBytes: veracryptHeaderSize,
      saltFingerprint: _saltFingerprint(bytes),
    );
  }

  ToolboxVeraCryptReadiness _readinessFor(
    int fileSize,
    ToolboxVeraCryptContainerKind containerKind,
  ) {
    if (fileSize == 0) {
      return ToolboxVeraCryptReadiness.noFile;
    }
    if (fileSize < veracryptMinContainerBytes) {
      return ToolboxVeraCryptReadiness.tooSmall;
    }
    if (!containerKind.isExpectedContainerName) {
      return ToolboxVeraCryptReadiness.inspectOnly;
    }
    return ToolboxVeraCryptReadiness.readyForHeaderUnlock;
  }

  ToolboxVeraCryptContainerKind _containerKindFor(String fileName) {
    final extension = _fileExtensionFor(fileName);
    return switch (extension) {
      '.hc' => ToolboxVeraCryptContainerKind.veracrypt,
      '.tc' => ToolboxVeraCryptContainerKind.trueCryptLegacy,
      '' => ToolboxVeraCryptContainerKind.extensionless,
      _ => ToolboxVeraCryptContainerKind.reviewExtension,
    };
  }

  String _fileExtensionFor(String fileName) {
    final normalized = fileName.replaceAll('\\', '/');
    final baseName = normalized.split('/').last.trim();
    final dotIndex = baseName.lastIndexOf('.');
    if (dotIndex <= 0 || dotIndex == baseName.length - 1) {
      return '';
    }
    return baseName.substring(dotIndex).toLowerCase();
  }

  int? veracryptHiddenHeaderOffsetFor(int fileSize) {
    return fileSize >= veracryptHeaderAreaSize + veracryptHeaderSize
        ? veracryptHeaderAreaSize
        : null;
  }

  int? veracryptBackupHeaderOffsetFor(int fileSize) {
    return fileSize >= veracryptMinContainerBytes
        ? fileSize - veracryptBackupHeaderAreaSize
        : null;
  }

  int? veracryptHiddenBackupHeaderOffsetFor(int fileSize) {
    return fileSize >= veracryptMinContainerBytes
        ? fileSize - veracryptHeaderAreaSize
        : null;
  }

  @override
  Future<Uint8List> veracryptReadFileWindow(
    RandomAccessFile file, {
    required int fileSize,
    required int? offset,
    required int length,
  }) async {
    if (offset == null || length <= 0 || offset >= fileSize) {
      return Uint8List(0);
    }
    final readableLength = math.min(length, fileSize - offset);
    await file.setPosition(offset);
    return file.read(readableLength);
  }

  @override
  Uint8List veracryptReadBytesWindow(
    Uint8List bytes, {
    required int? offset,
    required int length,
  }) {
    if (offset == null || length <= 0 || offset >= bytes.length) {
      return Uint8List(0);
    }
    final end = math.min(bytes.length, offset + length);
    return Uint8List.sublistView(bytes, offset, end);
  }

  String _saltFingerprint(Uint8List headerBytes) {
    if (headerBytes.length < veracryptSaltSize) {
      return '';
    }
    return veracryptHexDigest(
      crypto.sha256
          .convert(Uint8List.sublistView(headerBytes, 0, veracryptSaltSize))
          .bytes,
    );
  }

  String veracryptSha256Preview(Uint8List bytes) {
    if (bytes.isEmpty) {
      return '';
    }
    return veracryptHexDigest(crypto.sha256.convert(bytes).bytes);
  }

  String veracryptHexDigest(List<int> bytes) {
    final buffer = StringBuffer();
    for (final byte in bytes) {
      buffer.write(byte.toRadixString(16).padLeft(2, '0'));
    }
    return buffer.toString();
  }
}

const Set<int> _plausibleVeraCryptSectorSizes = <int>{512, 1024, 2048, 4096};

String? validateVeraCryptDecodedLayout(
  ToolboxVeraCryptDecodedHeader decoded, {
  int? containerSize,
}) {
  final sectorSize = decoded.sectorSize;
  if (!_plausibleVeraCryptSectorSizes.contains(sectorSize)) {
    return 'sectorSize';
  }
  if (decoded.encryptedAreaStart < 0 ||
      decoded.encryptedAreaLength <= 0 ||
      decoded.volumeSize <= 0) {
    return 'encryptedArea';
  }
  if (decoded.encryptedAreaStart % sectorSize != 0 ||
      decoded.encryptedAreaLength % sectorSize != 0 ||
      decoded.volumeSize % sectorSize != 0) {
    return 'alignment';
  }
  if (decoded.encryptedAreaLength < sectorSize ||
      decoded.volumeSize > decoded.encryptedAreaLength) {
    return 'encryptedArea';
  }
  if (containerSize != null) {
    if (containerSize < veracryptMinContainerBytes ||
        decoded.encryptedAreaStart >= containerSize) {
      return 'bounds';
    }
    if (decoded.encryptedAreaStart < veracryptDataAreaOffset) {
      return 'headerOverlap';
    }
    final encryptedAreaEnd =
        decoded.encryptedAreaStart + decoded.encryptedAreaLength;
    final backupHeaderStart = containerSize - veracryptBackupHeaderAreaSize;
    if (encryptedAreaEnd > backupHeaderStart) {
      return 'backupHeaderOverlap';
    }
    final availableBytes = containerSize - decoded.encryptedAreaStart;
    if (decoded.encryptedAreaLength > availableBytes) {
      return 'bounds';
    }
  }
  return null;
}

ToolboxVeraCryptHeaderUnlockResult validateVeraCryptHeaderUnlockLayout(
  ToolboxVeraCryptHeaderUnlockResult result, {
  int? containerSize,
}) {
  final decoded = result.decodedHeader;
  if (!result.success || decoded == null) {
    return result;
  }
  if (validateVeraCryptDecodedLayout(decoded, containerSize: containerSize) ==
      null) {
    return result;
  }
  return ToolboxVeraCryptHeaderUnlockResult(
    status: ToolboxVeraCryptHeaderUnlockStatus.unsupportedMaterial,
    headerWindowKind: result.headerWindowKind,
    attemptedKdfs: result.attemptedKdfs,
    decodedHeader: decoded,
    notes: const <String>[
      'toolbox.crypto.veracrypt.note.data_probe_unsupported_layout',
    ],
  );
}
