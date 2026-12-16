import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';

import '../../../../services/toolbox_veracrypt_crypto.dart';
import 'veracrypt_contracts.dart';
import 'veracrypt_foundation.dart';
import 'veracrypt_policy.dart';

@internal
mixin VeraCryptInspection on VeraCryptServiceFoundation {
  Future<ToolboxVeraCryptInspectionResult> inspectFile({
    required File file,
    required String fileName,
    int? fileSize,
  }) async {
    final resolvedSize = fileSize ?? await file.length();
    final randomAccessFile = await file.open();
    try {
      final primaryHeader = await veracryptReadFileWindow(
        randomAccessFile,
        fileSize: resolvedSize,
        offset: 0,
        length: veracryptHeaderSize,
      );
      final hiddenHeader = await veracryptReadFileWindow(
        randomAccessFile,
        fileSize: resolvedSize,
        offset: veracryptHiddenHeaderOffsetFor(resolvedSize),
        length: veracryptHeaderSize,
      );
      final backupHeader = await veracryptReadFileWindow(
        randomAccessFile,
        fileSize: resolvedSize,
        offset: veracryptBackupHeaderOffsetFor(resolvedSize),
        length: veracryptHeaderSize,
      );
      final hiddenBackupHeader = await veracryptReadFileWindow(
        randomAccessFile,
        fileSize: resolvedSize,
        offset: veracryptHiddenBackupHeaderOffsetFor(resolvedSize),
        length: veracryptHeaderSize,
      );
      final previewBytes = await veracryptReadFileWindow(
        randomAccessFile,
        fileSize: resolvedSize,
        offset: 0,
        length: math.min(veracryptMaxPreviewHashBytes, resolvedSize),
      );
      return veracryptBuildInspectionResult(
        fileName: fileName,
        fileSize: resolvedSize,
        primaryHeader: primaryHeader,
        hiddenHeader: hiddenHeader,
        backupHeader: backupHeader,
        hiddenBackupHeader: hiddenBackupHeader,
        sha256Preview: veracryptSha256Preview(previewBytes),
      );
    } finally {
      await randomAccessFile.close();
    }
  }

  ToolboxVeraCryptInspectionResult inspectBytes({
    required Uint8List bytes,
    required String fileName,
  }) {
    final fileSize = bytes.length;
    final primaryHeader = veracryptReadBytesWindow(
      bytes,
      offset: 0,
      length: veracryptHeaderSize,
    );
    final hiddenHeader = veracryptReadBytesWindow(
      bytes,
      offset: veracryptHiddenHeaderOffsetFor(fileSize),
      length: veracryptHeaderSize,
    );
    final backupHeader = veracryptReadBytesWindow(
      bytes,
      offset: veracryptBackupHeaderOffsetFor(fileSize),
      length: veracryptHeaderSize,
    );
    final hiddenBackupHeader = veracryptReadBytesWindow(
      bytes,
      offset: veracryptHiddenBackupHeaderOffsetFor(fileSize),
      length: veracryptHeaderSize,
    );
    final sampleLength = math.min(fileSize, veracryptMaxPreviewHashBytes);
    final sample = sampleLength == 0
        ? Uint8List(0)
        : Uint8List.sublistView(bytes, 0, sampleLength);
    return veracryptBuildInspectionResult(
      fileName: fileName,
      fileSize: fileSize,
      primaryHeader: primaryHeader,
      hiddenHeader: hiddenHeader,
      backupHeader: backupHeader,
      hiddenBackupHeader: hiddenBackupHeader,
      sha256Preview: veracryptSha256Preview(sample),
    );
  }

  Future<ToolboxVeraCryptKeyFileInspectionResult> inspectKeyFile({
    required File file,
    required String fileName,
    int? fileSize,
  }) async {
    final resolvedSize = fileSize ?? await file.length();
    final limit = math.min(resolvedSize, veracryptMaxKeyFileHashBytes);
    final digestSink = _VeraCryptDigestSink();
    final inputSink = crypto.sha256.startChunkedConversion(digestSink);
    final keyfilePool = Uint8List(ToolboxVeraCryptHeaderCrypto.keyfilePoolSize);
    final legacyKeyfilePool = Uint8List(
      ToolboxVeraCryptHeaderCrypto.legacyKeyfilePoolSize,
    );
    final poolState = _VeraCryptKeyfilePoolState(
      keyfilePool: keyfilePool,
      legacyKeyfilePool: legacyKeyfilePool,
    );
    var bytesHashed = 0;
    try {
      await for (final chunk in file.openRead(0, limit)) {
        inputSink.add(chunk);
        for (final byte in chunk) {
          _mixKeyfileByte(poolState, byte);
        }
        bytesHashed += chunk.length;
      }
    } finally {
      inputSink.close();
    }
    return ToolboxVeraCryptKeyFileInspectionResult(
      fileName: fileName,
      fileSize: resolvedSize,
      bytesHashed: bytesHashed,
      maxBytesHashed: veracryptMaxKeyFileHashBytes,
      sha256Preview: bytesHashed == 0 ? '' : digestSink.digest.toString(),
      veracryptKeyfilePool: bytesHashed == 0 ? null : keyfilePool,
      veracryptLegacyKeyfilePool: bytesHashed == 0 ? null : legacyKeyfilePool,
    );
  }

  ToolboxVeraCryptKeyFileInspectionResult inspectKeyFileBytes({
    required Uint8List bytes,
    required String fileName,
  }) {
    final bytesHashed = math.min(bytes.length, veracryptMaxKeyFileHashBytes);
    final sample = bytesHashed == 0
        ? Uint8List(0)
        : Uint8List.sublistView(bytes, 0, bytesHashed);
    return ToolboxVeraCryptKeyFileInspectionResult(
      fileName: fileName,
      fileSize: bytes.length,
      bytesHashed: bytesHashed,
      maxBytesHashed: veracryptMaxKeyFileHashBytes,
      sha256Preview: veracryptSha256Preview(sample),
      veracryptKeyfilePool: sample.isEmpty
          ? null
          : veracryptHeaderCrypto.buildKeyfilePool(
              sample,
              poolSize: ToolboxVeraCryptHeaderCrypto.keyfilePoolSize,
            ),
      veracryptLegacyKeyfilePool: sample.isEmpty
          ? null
          : veracryptHeaderCrypto.buildKeyfilePool(
              sample,
              poolSize: ToolboxVeraCryptHeaderCrypto.legacyKeyfilePoolSize,
            ),
    );
  }

  ToolboxVeraCryptUnlockMaterialSummary summarizeUnlockMaterialPresence({
    required bool hasPassphrase,
    required ToolboxVeraCryptPimStatus pimStatus,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
  }) {
    final hasKeyFile = keyFile != null && !keyFile.isEmpty;

    return ToolboxVeraCryptUnlockMaterialSummary(
      hasPassphrase: hasPassphrase,
      pimStatus: pimStatus,
      hasKeyFile: hasKeyFile,
      keyFile: keyFile,
      candidateKdfLabelKeys: veracryptCandidateKdfLabelKeys,
      notes: <String>[
        if (hasPassphrase)
          'toolbox.crypto.veracrypt.note.passphrase_present'
        else
          'toolbox.crypto.veracrypt.note.passphrase_missing',
        switch (pimStatus) {
          ToolboxVeraCryptPimStatus.none =>
            'toolbox.crypto.veracrypt.note.pim_default',
          ToolboxVeraCryptPimStatus.valid =>
            'toolbox.crypto.veracrypt.note.pim_valid',
          ToolboxVeraCryptPimStatus.invalid =>
            'toolbox.crypto.veracrypt.note.pim_invalid',
        },
        if (keyFile == null)
          'toolbox.crypto.veracrypt.note.keyfile_none'
        else if (keyFile.isEmpty)
          'toolbox.crypto.veracrypt.note.keyfile_empty'
        else
          'toolbox.crypto.veracrypt.note.keyfile_ready',
        if ((hasPassphrase || hasKeyFile) &&
            pimStatus != ToolboxVeraCryptPimStatus.invalid)
          'toolbox.crypto.veracrypt.note.material_header_unlock_ready',
      ],
    );
  }
}

class _VeraCryptDigestSink implements Sink<crypto.Digest> {
  crypto.Digest? _digest;

  crypto.Digest get digest => _digest!;

  @override
  void add(crypto.Digest data) {
    _digest = data;
  }

  @override
  void close() {}
}

class _VeraCryptKeyfilePoolState {
  _VeraCryptKeyfilePoolState({
    required this.keyfilePool,
    required this.legacyKeyfilePool,
  });

  final Uint8List keyfilePool;
  final Uint8List legacyKeyfilePool;
  int crc = 0xffffffff;
  int writePos = 0;
  int legacyWritePos = 0;
}

void _mixKeyfileByte(_VeraCryptKeyfilePoolState state, int byte) {
  state.crc = veracryptHeaderCrypto.updateCrc32(byte, state.crc);
  _mixKeyfilePoolCrcByte(state, (state.crc >> 24) & 0xff);
  _mixKeyfilePoolCrcByte(state, (state.crc >> 16) & 0xff);
  _mixKeyfilePoolCrcByte(state, (state.crc >> 8) & 0xff);
  _mixKeyfilePoolCrcByte(state, state.crc & 0xff);
}

void _mixKeyfilePoolCrcByte(_VeraCryptKeyfilePoolState state, int value) {
  state.keyfilePool[state.writePos] =
      (state.keyfilePool[state.writePos] + value) & 0xff;
  state.writePos =
      (state.writePos + 1) % ToolboxVeraCryptHeaderCrypto.keyfilePoolSize;
  state.legacyKeyfilePool[state.legacyWritePos] =
      (state.legacyKeyfilePool[state.legacyWritePos] + value) & 0xff;
  state.legacyWritePos =
      (state.legacyWritePos + 1) %
      ToolboxVeraCryptHeaderCrypto.legacyKeyfilePoolSize;
}

// ---------------------------------------------------------------------------
// [P-03] Top-level helper for admitted, sequential KDF candidate evaluation
// ---------------------------------------------------------------------------

/// Parameters passed to a single-KDF header-unlock attempt running in an
/// isolate.  All fields must be sendable across isolate boundaries (i.e.
