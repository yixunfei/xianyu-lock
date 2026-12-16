import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:path/path.dart' as path;

import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/toolbox_veracrypt_crypto.dart';
import '../../../../services/veracrypt_native/veracrypt_native_crypto_ffi.dart';
import '../service/veracrypt_creation_contracts.dart';
import '../service/veracrypt_contracts.dart';
import '../service/veracrypt_policy.dart';
import 'veracrypt_create_transaction.dart';
import 'veracrypt_fat_formatter.dart';
import 'veracrypt_hidden_volume_layout.dart';
import 'veracrypt_volume_layout.dart';

final class VeraCryptStreamingVolumeWriter {
  const VeraCryptStreamingVolumeWriter({
    this.layoutPlanner = const VeraCryptVolumeLayoutPlanner(),
    this.hiddenLayoutPlanner = const VeraCryptHiddenVolumeLayoutPlanner(),
    this.fatFormatter = const VeraCryptFatFormatter(),
  });

  static const int ioChunkBytes = 8 * 1024 * 1024;

  final VeraCryptVolumeLayoutPlanner layoutPlanner;
  final VeraCryptHiddenVolumeLayoutPlanner hiddenLayoutPlanner;
  final VeraCryptFatFormatter fatFormatter;
  static const _containerIo = _VeraCryptSequentialContainerIo();

  Future<ToolboxVeraCryptCreateFileResult> create({
    required ToolboxVeraCryptCreateFileRequest request,
    ToolboxVeraCryptCreateCancellationToken? cancellationToken,
    ToolboxVeraCryptCreateProgressCallback? onProgress,
  }) async {
    _report(
      onProgress,
      ToolboxVeraCryptCreateStage.validating,
      request.totalSize,
      0,
    );
    final validated = _validateRequest(request);
    final outerPlan = layoutPlanner.plan(
      containerSize: request.totalSize,
      files: request.files,
    );
    final hiddenPlan = request.hiddenVolume == null
        ? null
        : hiddenLayoutPlanner.plan(
            outerPlan: outerPlan,
            request: request.hiddenVolume!,
          );
    final sources = await _BoundCreationSources.open(
      outerPlan: outerPlan,
      hiddenPlan: hiddenPlan,
    );
    try {
      return await _createPlanned(
        request: request,
        validated: validated,
        outerPlan: outerPlan,
        hiddenPlan: hiddenPlan,
        sources: sources,
        cancellationToken: cancellationToken,
        onProgress: onProgress,
      );
    } finally {
      await sources.dispose();
    }
  }

  Future<ToolboxVeraCryptCreateFileResult> _createPlanned({
    required ToolboxVeraCryptCreateFileRequest request,
    required _ValidatedCreateRequest validated,
    required VeraCryptCreateVolumePlan outerPlan,
    required VeraCryptHiddenVolumePlan? hiddenPlan,
    required _BoundCreationSources sources,
    required ToolboxVeraCryptCreateCancellationToken? cancellationToken,
    required ToolboxVeraCryptCreateProgressCallback? onProgress,
  }) async {
    VeraCryptCreateTransaction? transaction;
    _CreationRuntime? runtime;
    var committed = false;
    try {
      cancellationToken?.throwIfCancelled();
      runtime = await _prepareRuntime(
        cancellationToken: cancellationToken,
        request: request,
        validated: validated,
        outerPlan: outerPlan,
        hiddenPlan: hiddenPlan,
        onProgress: onProgress,
      );
      cancellationToken?.throwIfCancelled();
      transaction = await VeraCryptCreateTransaction.begin(
        request.destinationPath,
      );
      await _containerIo.writeContainer(
        outerPlan: outerPlan,
        hiddenPlan: hiddenPlan,
        outerMaterial: runtime.outerMaterial,
        hiddenMaterial: runtime.hiddenMaterial,
        outerFormatImage: runtime.outerFormatImage,
        hiddenFormatImage: runtime.hiddenFormatImage,
        sources: sources,
        transaction: transaction,
        randomizeFreeSpace: request.format == ToolboxVeraCryptCreateFormat.full,
        cancellationToken: cancellationToken,
        onProgress: onProgress,
      );
      await transaction.seal(
        expectedLength: outerPlan.containerSize,
        cancellationToken: cancellationToken,
      );
      _report(
        onProgress,
        ToolboxVeraCryptCreateStage.verifying,
        outerPlan.containerSize,
        outerPlan.containerSize,
      );
      await _containerIo.verifyPending(
        transaction: transaction,
        outerPlan: outerPlan,
        hiddenPlan: hiddenPlan,
        outerMaterial: runtime.outerMaterial,
        hiddenMaterial: runtime.hiddenMaterial,
      );
      _report(
        onProgress,
        ToolboxVeraCryptCreateStage.committing,
        outerPlan.containerSize,
        outerPlan.containerSize,
      );
      await transaction.commit(
        expectedLength: outerPlan.containerSize,
        cancellationToken: cancellationToken,
      );
      committed = true;
      _report(
        onProgress,
        ToolboxVeraCryptCreateStage.completed,
        outerPlan.containerSize,
        outerPlan.containerSize,
      );
      return _buildResult(
        request: request,
        outerPlan: outerPlan,
        hiddenPlan: hiddenPlan,
        outerFormatImage: runtime.outerFormatImage,
        hiddenFormatImage: runtime.hiddenFormatImage,
      );
    } finally {
      runtime?.dispose();
      if (!committed) {
        await transaction?.abort();
      }
    }
  }

  Future<_CreationRuntime> _prepareRuntime({
    required ToolboxVeraCryptCreateCancellationToken? cancellationToken,
    required ToolboxVeraCryptCreateFileRequest request,
    required _ValidatedCreateRequest validated,
    required VeraCryptCreateVolumePlan outerPlan,
    required VeraCryptHiddenVolumePlan? hiddenPlan,
    required ToolboxVeraCryptCreateProgressCallback? onProgress,
  }) async {
    final outerSpec = _VolumeCreateSpec.outer(request);
    final outerMaterial = await _deriveHeaders(
      outerSpec,
      validated.outer,
      _VolumeHeaderGeometry.outer(outerPlan),
      onProgress,
    );
    _HeaderMaterial? hiddenMaterial;
    VeraCryptFatFormatImage? outerFormatImage;
    VeraCryptFatFormatImage? hiddenFormatImage;
    try {
      cancellationToken?.throwIfCancelled();
      if (hiddenPlan != null) {
        final hiddenSpec = _VolumeCreateSpec.hidden(request.hiddenVolume!);
        hiddenMaterial = await _deriveHeaders(
          hiddenSpec,
          validated.hidden!,
          _VolumeHeaderGeometry.hidden(hiddenPlan),
          onProgress,
        );
        cancellationToken?.throwIfCancelled();
        hiddenFormatImage = fatFormatter.build(
          plan: hiddenPlan.volumePlan,
          volumeId: _randomUint32(),
        );
      }
      outerFormatImage = fatFormatter.build(
        plan: outerPlan,
        volumeId: _randomUint32(),
      );
      return _CreationRuntime(
        outerMaterial: outerMaterial,
        hiddenMaterial: hiddenMaterial,
        outerFormatImage: outerFormatImage,
        hiddenFormatImage: hiddenFormatImage,
      );
    } on Object {
      outerFormatImage?.dispose();
      hiddenFormatImage?.dispose();
      hiddenMaterial?.dispose();
      outerMaterial.dispose();
      rethrow;
    }
  }

  ToolboxVeraCryptCreateFileResult _buildResult({
    required ToolboxVeraCryptCreateFileRequest request,
    required VeraCryptCreateVolumePlan outerPlan,
    required VeraCryptHiddenVolumePlan? hiddenPlan,
    required VeraCryptFatFormatImage outerFormatImage,
    required VeraCryptFatFormatImage? hiddenFormatImage,
  }) {
    final hiddenResult = hiddenPlan == null
        ? null
        : ToolboxVeraCryptHiddenVolumeCreateResult(
            requestedSize: hiddenPlan.requestedSize,
            encryptedAreaStart: hiddenPlan.encryptedAreaStart,
            encryptedAreaLength: hiddenPlan.encryptedAreaLength,
            usableBytes: hiddenPlan.volumePlan.usableBytes,
            fatType: hiddenPlan.volumePlan.fatType,
            files: hiddenFormatImage!.createdFiles,
          );
    return ToolboxVeraCryptCreateFileResult(
      path: request.destinationPath,
      containerSize: outerPlan.containerSize,
      encryptedAreaLength: outerPlan.encryptedAreaLength,
      usableBytes: outerPlan.usableBytes,
      fatType: outerPlan.fatType,
      files: outerFormatImage.createdFiles,
      format: request.format,
      hiddenVolume: hiddenResult,
    );
  }

  _ValidatedCreateRequest _validateRequest(
    ToolboxVeraCryptCreateFileRequest request,
  ) {
    final outer = _validateVolumeSpec(
      _VolumeCreateSpec.outer(request),
      parameterPrefix: '',
    );
    final hiddenRequest = request.hiddenVolume;
    if (hiddenRequest == null) {
      return _ValidatedCreateRequest(outer: outer);
    }
    if (request.format != ToolboxVeraCryptCreateFormat.full) {
      throw ArgumentError.value(
        request.format,
        'format',
        'hidden volumes require full outer-volume randomization',
      );
    }
    if (request.credential.equals(hiddenRequest.credential)) {
      throw ArgumentError(
        'must differ from the outer-volume credential',
        'hiddenVolume.credential',
      );
    }
    final hidden = _validateVolumeSpec(
      _VolumeCreateSpec.hidden(hiddenRequest),
      parameterPrefix: 'hiddenVolume.',
    );
    return _ValidatedCreateRequest(outer: outer, hidden: hidden);
  }

  _ValidatedVolumeSpec _validateVolumeSpec(
    _VolumeCreateSpec spec, {
    required String parameterPrefix,
  }) {
    veracryptRejectTestingKdfOverridesInRelease(
      iterationOverrideForTesting: spec.iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: spec.argon2MemoryKiBOverrideForTesting,
    );
    if (spec.credential.utf8Length == 0) {
      throw ArgumentError.value(
        0,
        '${parameterPrefix}credential',
        'must not be empty',
      );
    }
    final credentialLength = spec.credential.utf8Length;
    if (credentialLength > veracryptMaxPassphraseBytes) {
      throw ArgumentError.value(
        credentialLength,
        '${parameterPrefix}credential',
      );
    }
    if (spec.pim < 0 || spec.pim > veracryptMaxPimValue) {
      throw ArgumentError.value(spec.pim, '${parameterPrefix}pim');
    }
    return _ValidatedVolumeSpec(
      credentialLength: credentialLength,
      pim: spec.pim,
    );
  }

  Future<_HeaderMaterial> _deriveHeaders(
    _VolumeCreateSpec spec,
    _ValidatedVolumeSpec validated,
    _VolumeHeaderGeometry geometry,
    ToolboxVeraCryptCreateProgressCallback? onProgress,
  ) async {
    CryptoNativeVeraCryptCreateResult? created;
    try {
      final keyfilePool = spec.keyFile?.poolForPasswordLength(
        validated.credentialLength,
      );
      _report(
        onProgress,
        ToolboxVeraCryptCreateStage.derivingPrimaryHeader,
        geometry.containerSize,
        0,
      );
      created = await createVeraCryptSessionAsync(
        credential: spec.credential,
        keyFilePool: keyfilePool,
        pim: validated.pim,
        kdfId: spec.kdf.index,
        cipherChainId: spec.cipherChain.index,
        hiddenVolumeSize: geometry.hiddenVolumeSize,
        volumeSize: geometry.encryptedAreaLength,
        encryptedAreaStart: geometry.encryptedAreaStart,
        encryptedAreaLength: geometry.encryptedAreaLength,
        sectorSize: veracryptCreateSectorBytes,
        iterationOverride: spec.iterationOverrideForTesting,
        argon2MemoryKibOverride: spec.argon2MemoryKiBOverrideForTesting,
      );
      _report(
        onProgress,
        ToolboxVeraCryptCreateStage.derivingBackupHeader,
        geometry.containerSize,
        0,
      );
      final material = _HeaderMaterial(
        session: created.session,
        primaryHeader: created.primaryHeader,
        backupHeader: created.backupHeader,
      );
      created = null;
      return material;
    } on Object {
      rethrow;
    } finally {
      created?.session.dispose();
      wipeSensitiveListBestEffort(created?.primaryHeader);
      wipeSensitiveListBestEffort(created?.backupHeader);
    }
  }
}

final class _VeraCryptSequentialContainerIo {
  const _VeraCryptSequentialContainerIo();

  Future<void> writeContainer({
    required VeraCryptCreateVolumePlan outerPlan,
    required VeraCryptHiddenVolumePlan? hiddenPlan,
    required _HeaderMaterial outerMaterial,
    required _HeaderMaterial? hiddenMaterial,
    required VeraCryptFatFormatImage outerFormatImage,
    required VeraCryptFatFormatImage? hiddenFormatImage,
    required _BoundCreationSources sources,
    required VeraCryptCreateTransaction transaction,
    required bool randomizeFreeSpace,
    required ToolboxVeraCryptCreateCancellationToken? cancellationToken,
    required ToolboxVeraCryptCreateProgressCallback? onProgress,
  }) async {
    final hiddenLayer = hiddenPlan == null
        ? null
        : _HiddenWriteLayer(
            plan: hiddenPlan,
            formatImage: hiddenFormatImage!,
            sources: sources.hidden!,
            session: hiddenMaterial!.session,
          );
    await _writeRandomArea(
      transaction: transaction,
      areaLength: veracryptDataAreaOffset,
      areaGlobalOffset: 0,
      embedded: <_EmbeddedBytes>[
        _EmbeddedBytes(globalOffset: 0, bytes: outerMaterial.primaryHeader),
        if (hiddenMaterial != null)
          _EmbeddedBytes(
            globalOffset: veracryptHeaderAreaSize,
            bytes: hiddenMaterial.primaryHeader,
          ),
      ],
      cancellationToken: cancellationToken,
    );
    await _writeDataArea(
      plan: outerPlan,
      formatImage: outerFormatImage,
      sources: sources.outer,
      hiddenLayer: hiddenLayer,
      transaction: transaction,
      volumeSession: outerMaterial.session,
      randomizeFreeSpace: randomizeFreeSpace,
      cancellationToken: cancellationToken,
      onProgress: onProgress,
    );
    final backupAreaOffset =
        veracryptDataAreaOffset + outerPlan.encryptedAreaLength;
    await _writeRandomArea(
      transaction: transaction,
      areaLength: veracryptBackupHeaderAreaSize,
      areaGlobalOffset: backupAreaOffset,
      embedded: <_EmbeddedBytes>[
        _EmbeddedBytes(
          globalOffset: backupAreaOffset,
          bytes: outerMaterial.backupHeader,
        ),
        if (hiddenMaterial != null)
          _EmbeddedBytes(
            globalOffset: backupAreaOffset + veracryptHeaderAreaSize,
            bytes: hiddenMaterial.backupHeader,
          ),
      ],
      cancellationToken: cancellationToken,
    );
  }

  Future<void> _writeRandomArea({
    required VeraCryptCreateTransaction transaction,
    required int areaLength,
    required int areaGlobalOffset,
    required List<_EmbeddedBytes> embedded,
    required ToolboxVeraCryptCreateCancellationToken? cancellationToken,
  }) async {
    var written = 0;
    while (written < areaLength) {
      cancellationToken?.throwIfCancelled();
      final length = math.min(
        VeraCryptStreamingVolumeWriter.ioChunkBytes,
        areaLength - written,
      );
      final buffer = VeraCryptNativeBuffer(length);
      try {
        await VeraCryptNativeCrypto.fillRandomAsync(buffer);
        for (final segment in embedded) {
          _overlayBytes(
            output: buffer.bytes,
            outputGlobalOffset: areaGlobalOffset + written,
            source: segment.bytes,
            sourceGlobalOffset: segment.globalOffset,
          );
        }
        await transaction.write(buffer);
      } finally {
        buffer.dispose();
      }
      written += length;
    }
  }

  Future<void> _writeDataArea({
    required VeraCryptCreateVolumePlan plan,
    required VeraCryptFatFormatImage formatImage,
    required _BoundSourceSet sources,
    required _HiddenWriteLayer? hiddenLayer,
    required VeraCryptCreateTransaction transaction,
    required CryptoNativeVeraCryptSession volumeSession,
    required bool randomizeFreeSpace,
    required ToolboxVeraCryptCreateCancellationToken? cancellationToken,
    required ToolboxVeraCryptCreateProgressCallback? onProgress,
  }) async {
    var offset = 0;
    final meaningfulEnd = math.min(
      plan.allocatedDataEnd,
      plan.encryptedAreaLength,
    );
    while (offset < plan.encryptedAreaLength) {
      cancellationToken?.throwIfCancelled();
      final boundary = offset < meaningfulEnd
          ? meaningfulEnd
          : plan.encryptedAreaLength;
      final length = math.min(
        VeraCryptStreamingVolumeWriter.ioChunkBytes,
        boundary - offset,
      );
      final buffer = VeraCryptNativeBuffer(length);
      final meaningful = offset < meaningfulEnd;
      try {
        buffer.bytes.fillRange(0, length, 0);
        if (meaningful) {
          formatImage.overlay(buffer.bytes, offset);
          await sources.overlay(buffer.bytes, offset);
          await cryptVeraCryptNativeSessionAsync(
            volumeSession,
            buffer.bytes,
            dataUnitStart:
                (veracryptDataAreaOffset + offset) ~/
                veracryptCreateSectorBytes,
            encrypt: true,
          );
        } else if (randomizeFreeSpace) {
          await VeraCryptNativeCrypto.fillRandomAsync(buffer);
        }
        await hiddenLayer?.overlayEncrypted(
          output: buffer,
          outputGlobalOffset: veracryptDataAreaOffset + offset,
        );
        await transaction.write(buffer);
      } finally {
        buffer.dispose();
      }
      offset += length;
      final stage = !meaningful
          ? ToolboxVeraCryptCreateStage.randomizingFreeSpace
          : sources.hasStarted
          ? ToolboxVeraCryptCreateStage.importingFiles
          : ToolboxVeraCryptCreateStage.formattingFilesystem;
      _report(
        onProgress,
        stage,
        plan.containerSize,
        veracryptDataAreaOffset + offset,
      );
    }
    await sources.finish();
    await hiddenLayer?.finish();
  }

  Future<void> verifyPending({
    required VeraCryptCreateTransaction transaction,
    required VeraCryptCreateVolumePlan outerPlan,
    required VeraCryptHiddenVolumePlan? hiddenPlan,
    required _HeaderMaterial outerMaterial,
    required _HeaderMaterial? hiddenMaterial,
  }) async {
    final reader = transaction;
    {
      await _verifyHeader(reader, 0, outerMaterial.primaryHeader);
      if (hiddenMaterial != null) {
        await _verifyHeader(
          reader,
          veracryptHeaderAreaSize,
          hiddenMaterial.primaryHeader,
        );
      }
      final backupAreaOffset =
          veracryptDataAreaOffset + outerPlan.encryptedAreaLength;
      await _verifyHeader(reader, backupAreaOffset, outerMaterial.backupHeader);
      if (hiddenMaterial != null) {
        await _verifyHeader(
          reader,
          backupAreaOffset + veracryptHeaderAreaSize,
          hiddenMaterial.backupHeader,
        );
      }
      await _verifyBootSector(
        reader,
        veracryptDataAreaOffset,
        outerMaterial.session,
      );
      if (hiddenPlan != null) {
        await _verifyBootSector(
          reader,
          hiddenPlan.encryptedAreaStart,
          hiddenMaterial!.session,
        );
      }
    }
  }

  Future<void> _verifyBootSector(
    VeraCryptCreateTransaction reader,
    int offset,
    CryptoNativeVeraCryptSession session,
  ) async {
    final boot = VeraCryptNativeBuffer(veracryptCreateSectorBytes);
    try {
      await reader.readIntoAt(offset, boot);
      session.cryptInPlace(
        boot.bytes,
        dataUnitStart: offset ~/ veracryptCreateSectorBytes,
        encrypt: false,
      );
      if (boot.bytes[510] != 0x55 || boot.bytes[511] != 0xaa) {
        throw const FileSystemException(
          'VeraCrypt FAT boot signature verification failed.',
        );
      }
    } finally {
      boot.dispose();
    }
  }

  Future<void> _verifyHeader(
    VeraCryptCreateTransaction reader,
    int offset,
    Uint8List expected,
  ) async {
    final actual = VeraCryptNativeBuffer(expected.length);
    try {
      await reader.readIntoAt(offset, actual);
      if (!_constantTimeEquals(actual.bytes, expected)) {
        throw const FileSystemException(
          'VeraCrypt header verification failed.',
        );
      }
    } finally {
      actual.dispose();
    }
  }
}

final class _VolumeCreateSpec {
  const _VolumeCreateSpec({
    required this.credential,
    required this.pim,
    required this.keyFile,
    required this.kdf,
    required this.cipherChain,
    required this.iterationOverrideForTesting,
    required this.argon2MemoryKiBOverrideForTesting,
  });

  factory _VolumeCreateSpec.outer(ToolboxVeraCryptCreateFileRequest request) {
    return _VolumeCreateSpec(
      credential: request.credential,
      pim: request.pim,
      keyFile: request.keyFile,
      kdf: request.kdf,
      cipherChain: request.cipherChain,
      iterationOverrideForTesting: request.iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting:
          request.argon2MemoryKiBOverrideForTesting,
    );
  }

  factory _VolumeCreateSpec.hidden(
    ToolboxVeraCryptHiddenVolumeCreateRequest request,
  ) {
    return _VolumeCreateSpec(
      credential: request.credential,
      pim: request.pim,
      keyFile: request.keyFile,
      kdf: request.kdf,
      cipherChain: request.cipherChain,
      iterationOverrideForTesting: request.iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting:
          request.argon2MemoryKiBOverrideForTesting,
    );
  }

  final CryptoNativeCredentialHandle credential;
  final int pim;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptKdf kdf;
  final ToolboxVeraCryptCipherChain cipherChain;
  final int? iterationOverrideForTesting;
  final int? argon2MemoryKiBOverrideForTesting;
}

final class _VolumeHeaderGeometry {
  const _VolumeHeaderGeometry({
    required this.containerSize,
    required this.hiddenVolumeSize,
    required this.encryptedAreaStart,
    required this.encryptedAreaLength,
  });

  factory _VolumeHeaderGeometry.outer(VeraCryptCreateVolumePlan plan) {
    return _VolumeHeaderGeometry(
      containerSize: plan.containerSize,
      hiddenVolumeSize: 0,
      encryptedAreaStart: veracryptDataAreaOffset,
      encryptedAreaLength: plan.encryptedAreaLength,
    );
  }

  factory _VolumeHeaderGeometry.hidden(VeraCryptHiddenVolumePlan plan) {
    return _VolumeHeaderGeometry(
      containerSize: plan.volumePlan.containerSize,
      hiddenVolumeSize: plan.encryptedAreaLength,
      encryptedAreaStart: plan.encryptedAreaStart,
      encryptedAreaLength: plan.encryptedAreaLength,
    );
  }

  final int containerSize;
  final int hiddenVolumeSize;
  final int encryptedAreaStart;
  final int encryptedAreaLength;
}

final class _ValidatedCreateRequest {
  const _ValidatedCreateRequest({required this.outer, this.hidden});

  final _ValidatedVolumeSpec outer;
  final _ValidatedVolumeSpec? hidden;
}

final class _ValidatedVolumeSpec {
  const _ValidatedVolumeSpec({
    required this.credentialLength,
    required this.pim,
  });

  final int credentialLength;
  final int pim;
}

final class _EmbeddedBytes {
  const _EmbeddedBytes({required this.globalOffset, required this.bytes});

  final int globalOffset;
  final Uint8List bytes;
}

final class _HeaderMaterial {
  const _HeaderMaterial({
    required this.session,
    required this.primaryHeader,
    required this.backupHeader,
  });

  final CryptoNativeVeraCryptSession session;
  final Uint8List primaryHeader;
  final Uint8List backupHeader;

  void dispose() {
    session.dispose();
    for (final bytes in <Uint8List>[primaryHeader, backupHeader]) {
      wipeSensitiveListBestEffort(bytes);
    }
  }
}

final class _CreationRuntime {
  const _CreationRuntime({
    required this.outerMaterial,
    required this.hiddenMaterial,
    required this.outerFormatImage,
    required this.hiddenFormatImage,
  });

  final _HeaderMaterial outerMaterial;
  final _HeaderMaterial? hiddenMaterial;
  final VeraCryptFatFormatImage outerFormatImage;
  final VeraCryptFatFormatImage? hiddenFormatImage;

  void dispose() {
    outerFormatImage.dispose();
    hiddenFormatImage?.dispose();
    outerMaterial.dispose();
    hiddenMaterial?.dispose();
  }
}

final class _HiddenWriteLayer {
  const _HiddenWriteLayer({
    required this.plan,
    required this.formatImage,
    required this.sources,
    required this.session,
  });

  final VeraCryptHiddenVolumePlan plan;
  final VeraCryptFatFormatImage formatImage;
  final _BoundSourceSet sources;
  final CryptoNativeVeraCryptSession session;

  Future<void> overlayEncrypted({
    required VeraCryptNativeBuffer output,
    required int outputGlobalOffset,
  }) async {
    final meaningfulLength = math.min(
      plan.volumePlan.allocatedDataEnd,
      plan.encryptedAreaLength,
    );
    final overlapStart = math.max(outputGlobalOffset, plan.encryptedAreaStart);
    final overlapEnd = math.min(
      outputGlobalOffset + output.length,
      plan.encryptedAreaStart + meaningfulLength,
    );
    if (overlapStart >= overlapEnd) {
      return;
    }
    final overlapLength = overlapEnd - overlapStart;
    if (overlapStart % veracryptCreateSectorBytes != 0 ||
        overlapLength % veracryptCreateSectorBytes != 0) {
      throw StateError('Hidden-volume overlay is not sector aligned.');
    }
    final hidden = VeraCryptNativeBuffer(overlapLength);
    try {
      wipeSensitiveListBestEffort(hidden.bytes);
      final hiddenOffset = overlapStart - plan.encryptedAreaStart;
      formatImage.overlay(hidden.bytes, hiddenOffset);
      await sources.overlay(hidden.bytes, hiddenOffset);
      await cryptVeraCryptNativeSessionAsync(
        session,
        hidden.bytes,
        dataUnitStart: overlapStart ~/ veracryptCreateSectorBytes,
        encrypt: true,
      );
      output.bytes.setRange(
        overlapStart - outputGlobalOffset,
        overlapEnd - outputGlobalOffset,
        hidden.bytes,
      );
    } finally {
      hidden.dispose();
    }
  }

  Future<void> finish() => sources.finish();
}

final class _BoundCreationSources {
  const _BoundCreationSources({required this.outer, required this.hidden});

  final _BoundSourceSet outer;
  final _BoundSourceSet? hidden;

  static Future<_BoundCreationSources> open({
    required VeraCryptCreateVolumePlan outerPlan,
    required VeraCryptHiddenVolumePlan? hiddenPlan,
  }) async {
    final outer = await _BoundSourceSet.open(outerPlan);
    try {
      final hidden = hiddenPlan == null
          ? null
          : await _BoundSourceSet.open(hiddenPlan.volumePlan);
      return _BoundCreationSources(outer: outer, hidden: hidden);
    } on Object {
      await outer.dispose();
      rethrow;
    }
  }

  Future<void> dispose() async {
    await outer.dispose();
    await hidden?.dispose();
  }
}

final class _BoundSourceSet {
  _BoundSourceSet(this.plan, this.sources);

  final VeraCryptCreateVolumePlan plan;
  final List<_BoundSource> sources;
  int _currentIndex = 0;
  bool hasStarted = false;

  static Future<_BoundSourceSet> open(VeraCryptCreateVolumePlan plan) async {
    final sources = <_BoundSource>[];
    try {
      for (final file in plan.files) {
        sources.add(await _BoundSource.bind(file));
      }
      return _BoundSourceSet(plan, sources);
    } on Object {
      for (final source in sources) {
        await source.dispose();
      }
      rethrow;
    }
  }

  Future<void> overlay(Uint8List output, int dataAreaOffset) async {
    final outputEnd = dataAreaOffset + output.length;
    while (_currentIndex < sources.length) {
      final source = sources[_currentIndex];
      final sourceStart = source.file.clusterCount == 0
          ? dataAreaOffset
          : plan.clusterRegionOffset +
                (source.file.firstCluster - 2) * plan.bytesPerCluster;
      final sourceEnd = sourceStart + source.file.source.size;
      if (source.file.source.size == 0) {
        await source.finish();
        _currentIndex += 1;
        continue;
      }
      if (sourceStart >= outputEnd) {
        break;
      }
      if (sourceEnd <= dataAreaOffset) {
        await source.finish();
        _currentIndex += 1;
        continue;
      }
      final overlapStart = math.max(dataAreaOffset, sourceStart);
      final overlapEnd = math.min(outputEnd, sourceEnd);
      if (overlapStart < overlapEnd) {
        hasStarted = true;
        await source.readInto(
          output,
          overlapStart - dataAreaOffset,
          overlapEnd - overlapStart,
        );
      }
      if (overlapEnd == sourceEnd) {
        await source.finish();
        _currentIndex += 1;
      } else {
        break;
      }
    }
  }

  Future<void> finish() async {
    while (_currentIndex < sources.length) {
      final source = sources[_currentIndex];
      if (source.file.source.size != 0) {
        throw const FileSystemException(
          'VeraCrypt source import was incomplete.',
        );
      }
      await source.finish();
      _currentIndex += 1;
    }
  }

  Future<void> dispose() async {
    for (final source in sources) {
      await source.dispose();
    }
  }
}

final class _BoundSource {
  _BoundSource({
    required this.file,
    required this.sourceFile,
    required this.before,
    required this.digestSink,
    required this.digestInput,
  });

  final VeraCryptCreateFilePlan file;
  final File sourceFile;
  final FileStat before;
  final _DigestSink digestSink;
  final ByteConversionSink digestInput;
  RandomAccessFile? _reader;
  int _read = 0;
  bool _finished = false;

  static Future<_BoundSource> bind(VeraCryptCreateFilePlan file) async {
    final sourcePath = path.normalize(File(file.source.path).absolute.path);
    if (!path.isAbsolute(file.source.path) || sourcePath != file.source.path) {
      throw ArgumentError.value(file.source.path, 'file.path');
    }
    final source = File(sourcePath);
    if (await FileSystemEntity.type(sourcePath, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const FileSystemException('VeraCrypt source file is unavailable.');
    }
    final before = await source.stat();
    if (before.size != file.source.size ||
        file.source.expectedSha256.length != 32) {
      throw const FileSystemException('VeraCrypt source metadata changed.');
    }
    final digestSink = _DigestSink();
    return _BoundSource(
      file: file,
      sourceFile: source,
      before: before,
      digestSink: digestSink,
      digestInput: crypto.sha256.startChunkedConversion(digestSink),
    );
  }

  Future<void> readInto(Uint8List output, int start, int length) async {
    if (_finished || length <= 0) {
      throw StateError('VeraCrypt source read state is invalid.');
    }
    _reader ??= await sourceFile.open(mode: FileMode.read);
    var written = 0;
    while (written < length) {
      final read = await _reader!.readInto(
        output,
        start + written,
        start + length,
      );
      if (read <= 0) {
        throw const FileSystemException('VeraCrypt source ended unexpectedly.');
      }
      final view = Uint8List.sublistView(
        output,
        start + written,
        start + written + read,
      );
      digestInput.add(view);
      _read += read;
      written += read;
    }
  }

  Future<void> finish() async {
    if (_finished) {
      return;
    }
    _finished = true;
    digestInput.close();
    await _reader?.close();
    _reader = null;
    final after = await sourceFile.stat();
    if (_read != file.source.size ||
        !_sameStat(before, after) ||
        !_constantTimeEquals(
          Uint8List.fromList(digestSink.digest.bytes),
          file.source.expectedSha256,
        )) {
      throw const FileSystemException(
        'VeraCrypt source changed during import.',
      );
    }
  }

  Future<void> dispose() async {
    try {
      if (!_finished) {
        digestInput.close();
      }
    } on Object {
      // Digest cleanup continues with the source handle.
    }
    await _reader?.close();
    _reader = null;
  }
}

final class _DigestSink implements Sink<crypto.Digest> {
  crypto.Digest? _value;

  crypto.Digest get digest {
    final value = _value;
    if (value == null) {
      throw StateError('VeraCrypt source digest is unavailable.');
    }
    return value;
  }

  @override
  void add(crypto.Digest data) => _value = data;

  @override
  void close() {}
}

void _overlayBytes({
  required Uint8List output,
  required int outputGlobalOffset,
  required Uint8List source,
  required int sourceGlobalOffset,
}) {
  final start = math.max(outputGlobalOffset, sourceGlobalOffset);
  final end = math.min(
    outputGlobalOffset + output.length,
    sourceGlobalOffset + source.length,
  );
  if (start < end) {
    output.setRange(
      start - outputGlobalOffset,
      end - outputGlobalOffset,
      source,
      start - sourceGlobalOffset,
    );
  }
}

void _report(
  ToolboxVeraCryptCreateProgressCallback? callback,
  ToolboxVeraCryptCreateStage stage,
  int totalBytes,
  int processedBytes,
) {
  if (callback == null) {
    return;
  }
  final byteFraction = totalBytes == 0 ? 0.0 : processedBytes / totalBytes;
  final fraction = switch (stage) {
    ToolboxVeraCryptCreateStage.validating => 0.0,
    ToolboxVeraCryptCreateStage.derivingPrimaryHeader => 0.01,
    ToolboxVeraCryptCreateStage.derivingBackupHeader => 0.03,
    ToolboxVeraCryptCreateStage.formattingFilesystem ||
    ToolboxVeraCryptCreateStage.importingFiles ||
    ToolboxVeraCryptCreateStage.randomizingFreeSpace =>
      0.05 + byteFraction * 0.88,
    ToolboxVeraCryptCreateStage.verifying => 0.95,
    ToolboxVeraCryptCreateStage.committing => 0.99,
    ToolboxVeraCryptCreateStage.completed => 1.0,
  };
  callback(
    ToolboxVeraCryptCreateProgress(
      stage: stage,
      processedBytes: processedBytes.clamp(0, totalBytes),
      totalBytes: totalBytes,
      fraction: fraction.clamp(0.0, 1.0),
    ),
  );
}

int _randomUint32() {
  final bytes = VeraCryptNativeCrypto.randomBytes(4);
  try {
    return bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24);
  } finally {
    wipeSensitiveListBestEffort(bytes);
  }
}

bool _sameStat(FileStat left, FileStat right) {
  return left.type == FileSystemEntityType.file &&
      right.type == FileSystemEntityType.file &&
      left.size == right.size &&
      left.modified == right.modified &&
      left.changed == right.changed &&
      left.mode == right.mode;
}

bool _constantTimeEquals(Uint8List left, Uint8List right) {
  var difference = left.length ^ right.length;
  final length = math.min(left.length, right.length);
  for (var index = 0; index < length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}
