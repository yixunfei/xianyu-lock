import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/toolbox_veracrypt_crypto.dart';
import '../fat32/veracrypt_unlocked_session.dart';
import 'veracrypt_contracts.dart';
import 'veracrypt_foundation.dart';
import 'veracrypt_internal_models.dart';
import 'veracrypt_policy.dart';
import 'veracrypt_sessions.dart';

@internal
mixin VeraCryptDataProbe on VeraCryptSessions {
  Future<ToolboxVeraCryptDataProbeResult> probePrimaryDataArea({
    required File file,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptCancellationToken? cancellationToken,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) async {
    final fileSize = await file.length();
    final randomAccessFile = await file.open();
    try {
      final headerBytes = await veracryptReadFileWindow(
        randomAccessFile,
        fileSize: fileSize,
        offset: 0,
        length: veracryptHeaderSize,
      );
      var workProduct = await veracryptAttemptHeaderUnlockSequentially(
        headerBytes: headerBytes,
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        cancellationToken: cancellationToken,
        iterationOverrideForTesting: iterationOverrideForTesting,
        argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      );
      // Fallback to the standard backup header when the primary header is
      // present but failed to decode (corruption/garble). Matches openSession.
      if (workProduct.result.status ==
              ToolboxVeraCryptHeaderUnlockStatus.failed ||
          workProduct.result.status ==
              ToolboxVeraCryptHeaderUnlockStatus.resourceLimited) {
        final backupWorkProduct = await veracryptAttemptBackupHeaderUnlock(
          randomAccessFile: randomAccessFile,
          fileSize: fileSize,
          credential: credential,
          pim: pim,
          keyFile: keyFile,
          cancellationToken: cancellationToken,
          iterationOverrideForTesting: iterationOverrideForTesting,
          argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
        );
        if (backupWorkProduct != null) {
          workProduct.zeroSensitiveBytes();
          workProduct = backupWorkProduct;
        }
      }
      try {
        if (!workProduct.result.success) {
          return _dataProbeResultFromUnlockFailure(workProduct.result);
        }
        return await _probeUnlockedDataAreaFromFile(
          file: randomAccessFile,
          fileSize: fileSize,
          workProduct: workProduct,
        );
      } finally {
        workProduct.zeroSensitiveBytes();
      }
    } finally {
      await randomAccessFile.close();
    }
  }

  /// Probes the first bounded data-area window using an already unlocked
  /// session, avoiding another password KDF. The caller retains ownership of
  /// [session]; this method only clears its temporary plaintext buffer.
  Future<ToolboxVeraCryptDataProbeResult> probeOpenSession({
    required ToolboxVeraCryptUnlockedSession session,
  }) async {
    session.veracryptEnsureOpen();
    final headerUnlockResult = session.headerUnlockResult;
    final decoded = session.veracryptDecodedHeader;
    final layout = _resolveDataProbeLayout(
      decoded: decoded,
      containerSize: session.fileSize,
    );
    if (layout == null) {
      return _unsupportedDataProbeLayout(headerUnlockResult);
    }
    final plaintext = await session.readDataAreaBytes(
      offsetInDataArea: layout.dataOffset - decoded.encryptedAreaStart,
      length: layout.bytesToRead,
    );
    try {
      if (plaintext.length != layout.bytesToRead) {
        return _unsupportedDataProbeLayout(headerUnlockResult);
      }
      return _successfulDataProbeResult(
        plaintext: plaintext,
        headerUnlockResult: headerUnlockResult,
        decodedHeader: decoded,
        dataOffset: layout.dataOffset,
        dataUnitStart: layout.dataUnitStart,
      );
    } finally {
      wipeSensitiveListBestEffort(plaintext);
    }
  }

  ToolboxVeraCryptDataProbeResult probeDataAreaBytes({
    required Uint8List containerBytes,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) {
    final headerBytes = veracryptReadBytesWindow(
      containerBytes,
      offset: 0,
      length: veracryptHeaderSize,
    );
    var workProduct = veracryptAttemptHeaderUnlockBytesInternal(
      headerBytes: headerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
    if (workProduct.result.status ==
            ToolboxVeraCryptHeaderUnlockStatus.failed ||
        workProduct.result.status ==
            ToolboxVeraCryptHeaderUnlockStatus.resourceLimited) {
      final backupWorkProduct = veracryptAttemptBackupHeaderUnlockBytes(
        containerBytes: containerBytes,
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        iterationOverrideForTesting: iterationOverrideForTesting,
        argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      );
      if (backupWorkProduct != null) {
        workProduct.zeroSensitiveBytes();
        workProduct = backupWorkProduct;
      }
    }
    try {
      if (!workProduct.result.success) {
        return _dataProbeResultFromUnlockFailure(workProduct.result);
      }
      return _probeUnlockedDataAreaFromBytes(
        containerBytes: containerBytes,
        workProduct: workProduct,
      );
    } finally {
      workProduct.zeroSensitiveBytes();
    }
  }

  Future<ToolboxVeraCryptDataProbeResult> _probeUnlockedDataAreaFromFile({
    required RandomAccessFile file,
    required int fileSize,
    required VeraCryptHeaderUnlockWorkProduct workProduct,
  }) async {
    final layout = _resolveDataProbeLayout(
      decoded: workProduct.result.decodedHeader,
      containerSize: fileSize,
    );
    if (layout == null) {
      return _unsupportedDataProbeLayout(workProduct.result);
    }
    final encryptedBytes = await veracryptReadFileWindow(
      file,
      fileSize: fileSize,
      offset: layout.dataOffset,
      length: layout.bytesToRead,
    );
    if (encryptedBytes.length != layout.bytesToRead) {
      return _unsupportedDataProbeLayout(workProduct.result);
    }
    return _decryptResolvedDataProbe(
      encryptedBytes: encryptedBytes,
      layout: layout,
      workProduct: workProduct,
    );
  }

  ToolboxVeraCryptDataProbeResult _probeUnlockedDataAreaFromBytes({
    required Uint8List containerBytes,
    required VeraCryptHeaderUnlockWorkProduct workProduct,
  }) {
    final layout = _resolveDataProbeLayout(
      decoded: workProduct.result.decodedHeader,
      containerSize: containerBytes.length,
    );
    if (layout == null) {
      return _unsupportedDataProbeLayout(workProduct.result);
    }
    final encryptedBytes = veracryptReadBytesWindow(
      containerBytes,
      offset: layout.dataOffset,
      length: layout.bytesToRead,
    );
    if (encryptedBytes.length != layout.bytesToRead) {
      return _unsupportedDataProbeLayout(workProduct.result);
    }
    return _decryptResolvedDataProbe(
      encryptedBytes: encryptedBytes,
      layout: layout,
      workProduct: workProduct,
    );
  }

  _VeraCryptDataProbeLayout? _resolveDataProbeLayout({
    required ToolboxVeraCryptDecodedHeader? decoded,
    required int containerSize,
  }) {
    if (decoded == null) {
      return null;
    }
    if (validateVeraCryptDecodedLayout(decoded, containerSize: containerSize) !=
        null) {
      return null;
    }
    final availableBytes = math.min(
      decoded.encryptedAreaLength,
      containerSize - decoded.encryptedAreaStart,
    );
    final boundedBytes = math.min(veracryptMaxDataProbeBytes, availableBytes);
    final bytesToRead =
        (boundedBytes ~/ decoded.sectorSize) * decoded.sectorSize;
    if (bytesToRead < decoded.sectorSize) {
      return null;
    }
    return _VeraCryptDataProbeLayout(
      dataOffset: decoded.encryptedAreaStart,
      bytesToRead: bytesToRead,
      // ENCRYPTION_DATA_UNIT_SIZE is always 512, even on 4-KiB sectors.
      dataUnitStart:
          decoded.encryptedAreaStart ~/ veracryptEncryptionDataUnitBytes,
    );
  }

  ToolboxVeraCryptDataProbeResult _decryptResolvedDataProbe({
    required Uint8List encryptedBytes,
    required _VeraCryptDataProbeLayout layout,
    required VeraCryptHeaderUnlockWorkProduct workProduct,
  }) {
    final plaintext = Uint8List.fromList(encryptedBytes);
    workProduct.cryptInPlace(
      plaintext,
      dataUnitStart: layout.dataUnitStart,
      encrypt: false,
    );
    try {
      return _successfulDataProbeResult(
        plaintext: plaintext,
        headerUnlockResult: workProduct.result,
        decodedHeader: workProduct.result.decodedHeader!,
        dataOffset: layout.dataOffset,
        dataUnitStart: layout.dataUnitStart,
      );
    } finally {
      wipeSensitiveListBestEffort(plaintext);
    }
  }

  ToolboxVeraCryptDataProbeResult _successfulDataProbeResult({
    required Uint8List plaintext,
    required ToolboxVeraCryptHeaderUnlockResult headerUnlockResult,
    required ToolboxVeraCryptDecodedHeader decodedHeader,
    required int dataOffset,
    required int dataUnitStart,
  }) {
    final likelyFat = _looksLikeSupportedFatBootSector(plaintext);
    return ToolboxVeraCryptDataProbeResult(
      status: ToolboxVeraCryptDataProbeStatus.success,
      headerUnlockResult: headerUnlockResult,
      decodedHeader: decodedHeader,
      dataOffset: dataOffset,
      bytesRead: plaintext.length,
      decryptedSha256: veracryptSha256Preview(plaintext),
      plaintextHexPreview: veracryptHexDigest(
        Uint8List.sublistView(plaintext, 0, math.min(64, plaintext.length)),
      ),
      dataUnitStart: dataUnitStart,
      dataUnitCount: plaintext.length ~/ veracryptEncryptionDataUnitBytes,
      likelyFat32BootSector: likelyFat,
      notes: <String>[
        'toolbox.crypto.veracrypt.note.data_probe_success',
        'toolbox.crypto.veracrypt.note.data_probe_boundary',
        if (likelyFat)
          'toolbox.crypto.veracrypt.note.data_probe_fat32_detected'
        else
          'toolbox.crypto.veracrypt.note.data_probe_filesystem_unconfirmed',
      ],
    );
  }

  ToolboxVeraCryptDataProbeResult _dataProbeResultFromUnlockFailure(
    ToolboxVeraCryptHeaderUnlockResult result,
  ) {
    return ToolboxVeraCryptDataProbeResult(
      status: _dataProbeStatusForHeaderUnlock(result.status),
      headerUnlockResult: result,
      notes: result.notes,
    );
  }

  ToolboxVeraCryptDataProbeResult _unsupportedDataProbeLayout(
    ToolboxVeraCryptHeaderUnlockResult headerUnlockResult,
  ) {
    return ToolboxVeraCryptDataProbeResult(
      status: ToolboxVeraCryptDataProbeStatus.unsupportedLayout,
      headerUnlockResult: headerUnlockResult,
      decodedHeader: headerUnlockResult.decodedHeader,
      notes: const <String>[
        'toolbox.crypto.veracrypt.note.data_probe_unsupported_layout',
        'toolbox.crypto.veracrypt.note.data_probe_boundary',
      ],
    );
  }

  ToolboxVeraCryptDataProbeStatus _dataProbeStatusForHeaderUnlock(
    ToolboxVeraCryptHeaderUnlockStatus status,
  ) {
    return switch (status) {
      ToolboxVeraCryptHeaderUnlockStatus.resourceLimited =>
        ToolboxVeraCryptDataProbeStatus.resourceLimited,
      ToolboxVeraCryptHeaderUnlockStatus.success =>
        ToolboxVeraCryptDataProbeStatus.success,
      ToolboxVeraCryptHeaderUnlockStatus.missingHeader =>
        ToolboxVeraCryptDataProbeStatus.missingHeader,
      ToolboxVeraCryptHeaderUnlockStatus.missingMaterial =>
        ToolboxVeraCryptDataProbeStatus.missingMaterial,
      ToolboxVeraCryptHeaderUnlockStatus.invalidPim =>
        ToolboxVeraCryptDataProbeStatus.invalidPim,
      ToolboxVeraCryptHeaderUnlockStatus.unsupportedMaterial =>
        ToolboxVeraCryptDataProbeStatus.unsupportedMaterial,
      ToolboxVeraCryptHeaderUnlockStatus.failed =>
        ToolboxVeraCryptDataProbeStatus.unlockFailed,
    };
  }

  bool _looksLikeSupportedFatBootSector(Uint8List bytes) {
    if (bytes.length < 512) {
      return false;
    }
    final bytesPerSector = bytes[11] | (bytes[12] << 8);
    final plausibleSectorSize =
        bytesPerSector == 512 ||
        bytesPerSector == 1024 ||
        bytesPerSector == 2048 ||
        bytesPerSector == 4096;
    final hasBootSignature = bytes[510] == 0x55 && bytes[511] == 0xaa;
    final rootEntryCount = bytes[17] | (bytes[18] << 8);
    final sectorsPerFat16 = bytes[22] | (bytes[23] << 8);
    final hasFat12Or16Label =
        bytes.length >= 62 && _matchesFatLabel(bytes, offset: 54);
    final hasFat32Label =
        bytes.length >= 90 && _matchesFatLabel(bytes, offset: 82);
    final fat12Or16Bpb = rootEntryCount > 0 && sectorsPerFat16 > 0;
    final fat32Bpb = rootEntryCount == 0 && sectorsPerFat16 == 0;
    return plausibleSectorSize &&
        hasBootSignature &&
        ((fat12Or16Bpb && hasFat12Or16Label) || (fat32Bpb && hasFat32Label));
  }

  bool _matchesFatLabel(Uint8List bytes, {required int offset}) {
    const fatPrefix = <int>[70, 65, 84]; // "FAT"
    return Iterable<int>.generate(fatPrefix.length)
        .every((index) => bytes[offset + index] == fatPrefix[index]);
  }
}

class _VeraCryptDataProbeLayout {
  const _VeraCryptDataProbeLayout({
    required this.dataOffset,
    required this.bytesToRead,
    required this.dataUnitStart,
  });

  final int dataOffset;
  final int bytesToRead;
  final int dataUnitStart;
}
