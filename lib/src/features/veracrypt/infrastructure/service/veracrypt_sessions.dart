import 'dart:io';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../access/veracrypt_container_access.dart';
import '../access/veracrypt_container_random_access_adapter.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/toolbox_veracrypt_crypto.dart';
import '../fat32/veracrypt_fat32_types.dart';
import '../fat32/veracrypt_unlocked_session.dart';
import 'veracrypt_contracts.dart';
import 'veracrypt_hidden_protection.dart';
import 'veracrypt_foundation.dart';
import 'veracrypt_header_unlock.dart';
import 'veracrypt_internal_models.dart';
import 'veracrypt_policy.dart';

@internal
mixin VeraCryptFileSessions
    on
        VeraCryptHeaderUnlock,
        VeraCryptSessionBackend,
        VeraCryptFileHeaderProbes,
        VeraCryptSessionResultFactory {
  Future<ToolboxVeraCryptHeaderUnlockResult> attemptHeaderUnlock({
    required File file,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptVolumeTarget volumeTarget =
        ToolboxVeraCryptVolumeTarget.normal,
    ToolboxVeraCryptCancellationToken? cancellationToken,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
    ToolboxVeraCryptUnlockOptions unlockOptions =
        ToolboxVeraCryptUnlockOptions.compatible,
  }) async {
    final randomAccessFile = await file.open();
    try {
      final fileSize = await randomAccessFile.length();
      final workProduct = await _attemptTargetHeaderUnlockFromFile(
        randomAccessFile: randomAccessFile,
        fileSize: fileSize,
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        volumeTarget: volumeTarget,
        cancellationToken: cancellationToken,
        iterationOverrideForTesting: iterationOverrideForTesting,
        argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
        unlockOptions: unlockOptions,
      );
      try {
        return validateVeraCryptHeaderUnlockLayout(
          workProduct.result,
          containerSize: fileSize,
        );
      } finally {
        workProduct.zeroSensitiveBytes();
      }
    } finally {
      await randomAccessFile.close();
    }
  }

  /// Opens a read-only stateful session against an on-disk container.
  Future<ToolboxVeraCryptSessionOpenResult> openSession({
    required File file,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptVolumeTarget volumeTarget =
        ToolboxVeraCryptVolumeTarget.normal,
    ToolboxVeraCryptCancellationToken? cancellationToken,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
    ToolboxVeraCryptUnlockOptions unlockOptions =
        ToolboxVeraCryptUnlockOptions.compatible,
  }) {
    return _openSession(
      file: file,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      volumeTarget: volumeTarget,
      cancellationToken: cancellationToken,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      unlockOptions: unlockOptions,
    );
  }

  /// Opens whichever normal or hidden volume matches the supplied material.
  ///
  /// Candidates are interleaved by KDF so a hidden-volume password does not
  /// wait for every KDF to be exhausted against the normal header first.
  Future<ToolboxVeraCryptSessionOpenResult> openAutoSession({
    required File file,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptCancellationToken? cancellationToken,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
    ToolboxVeraCryptUnlockOptions unlockOptions =
        ToolboxVeraCryptUnlockOptions.compatible,
  }) {
    return _openAutoSession(
      file: file,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      cancellationToken: cancellationToken,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      unlockOptions: unlockOptions,
    );
  }

  /// Opens the previously identified volume as a production writable session.
  ///
  /// [volumeTarget] is the authoritative target returned by the successful
  /// auto-unlock flow. Outer writes require an explicit hidden-volume policy.
  Future<ToolboxVeraCryptSessionOpenResult> openWritableSession({
    required File file,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptVolumeTarget volumeTarget =
        ToolboxVeraCryptVolumeTarget.normal,
    VeraCryptHiddenProtection? hiddenProtection,
    bool allowUnprotectedOuterWrites = false,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) => _openWritableSessionFromSingleHandle(
    file: file,
    credential: credential,
    pim: pim,
    keyFile: keyFile,
    volumeTarget: volumeTarget,
    hiddenProtection: hiddenProtection,
    allowUnprotectedOuterWrites: allowUnprotectedOuterWrites,
    cancellationToken: cancellationToken,
  );

  /// Opens a production writable session on one native stable-handle lease.
  ///
  /// Ownership of [lease] transfers to the returned session on success. Every
  /// failure path closes it before returning or rethrowing.
  Future<ToolboxVeraCryptSessionOpenResult> openWritableSessionFromLease({
    required VeraCryptContainerAccessLease lease,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptVolumeTarget volumeTarget =
        ToolboxVeraCryptVolumeTarget.normal,
    VeraCryptHiddenProtection? hiddenProtection,
    bool allowUnprotectedOuterWrites = false,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    VeraCryptLeasedRandomAccessFile? handle;
    try {
      handle = await VeraCryptLeasedRandomAccessFile.open(lease);
      return await _openWritableSessionFromOwnedHandle(
        handle: handle,
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        volumeTarget: volumeTarget,
        hiddenProtection: hiddenProtection,
        allowUnprotectedOuterWrites: allowUnprotectedOuterWrites,
        cancellationToken: cancellationToken,
      );
    } on Object {
      if (handle == null) {
        await lease.close();
      }
      rethrow;
    }
  }

  Future<ToolboxVeraCryptSessionOpenResult> openReadOnlySessionFromLease({
    required VeraCryptContainerAccessLease lease,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptVolumeTarget volumeTarget =
        ToolboxVeraCryptVolumeTarget.normal,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    VeraCryptLeasedRandomAccessFile? handle;
    try {
      handle = await VeraCryptLeasedRandomAccessFile.open(lease);
      return await _openWritableSessionFromOwnedHandle(
        handle: handle,
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        volumeTarget: volumeTarget,
        writable: false,
        cancellationToken: cancellationToken,
      );
    } on Object {
      if (handle == null) {
        await lease.close();
      }
      rethrow;
    }
  }

  Future<ToolboxVeraCryptSessionOpenResult>
  _openWritableSessionFromSingleHandle({
    required File file,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required ToolboxVeraCryptVolumeTarget volumeTarget,
    VeraCryptHiddenProtection? hiddenProtection,
    bool allowUnprotectedOuterWrites = false,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final handle = await file.open(mode: FileMode.append);
    return _openWritableSessionFromOwnedHandle(
      handle: handle,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      volumeTarget: volumeTarget,
      hiddenProtection: hiddenProtection,
      allowUnprotectedOuterWrites: allowUnprotectedOuterWrites,
      cancellationToken: cancellationToken,
    );
  }

  Future<ToolboxVeraCryptSessionOpenResult>
  _openWritableSessionFromOwnedHandle({
    required RandomAccessFile handle,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required ToolboxVeraCryptVolumeTarget volumeTarget,
    VeraCryptHiddenProtection? hiddenProtection,
    bool allowUnprotectedOuterWrites = false,
    int? iterationOverrideForTesting,
    bool writable = true,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    VeraCryptHeaderUnlockWorkProduct? outer;
    var handleTransferred = false;
    try {
      if (writable &&
          volumeTarget == ToolboxVeraCryptVolumeTarget.normal &&
          hiddenProtection == null &&
          !allowUnprotectedOuterWrites) {
        throw const VeraCryptHiddenProtectionException(
          'outer write policy required',
        );
      }
      final fileSize = await handle.length();
      outer = await _attemptTargetHeaderUnlockFromFile(
        randomAccessFile: handle,
        fileSize: fileSize,
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        volumeTarget: volumeTarget,
        cancellationToken: cancellationToken,
        iterationOverrideForTesting: iterationOverrideForTesting,
        argon2MemoryKiBOverrideForTesting: null,
        unlockOptions: ToolboxVeraCryptUnlockOptions.compatible,
      );
      final checked = validateVeraCryptHeaderUnlockLayout(
        outer.result,
        containerSize: fileSize,
      );
      if (!checked.success || checked.decodedHeader == null) {
        final failed = _failedWritableOpen(outer, checked);
        outer = null;
        return failed;
      }
      final protectedRange = hiddenProtection == null
          ? null
          : await _authenticateHiddenProtection(
              handle,
              fileSize,
              hiddenProtection,
              cancellationToken,
              iterationOverrideForTesting,
            );
      if (protectedRange != null &&
          volumeTarget != ToolboxVeraCryptVolumeTarget.normal) {
        throw const VeraCryptHiddenProtectionException(
          'protection requires an outer volume',
        );
      }
      final opened = _materializeSession(
        randomAccessFile: handle,
        fileSize: fileSize,
        workProduct: outer,
        writable: writable,
        protectedRange: protectedRange,
      );
      outer = null;
      handleTransferred = true;
      return opened;
    } finally {
      outer?.zeroSensitiveBytes();
      if (!handleTransferred) {
        try {
          await handle.close();
        } on Object {
          // Preserve the authoritative unlock/protection result.
        }
      }
    }
  }

  ToolboxVeraCryptSessionOpenResult _failedWritableOpen(
    VeraCryptHeaderUnlockWorkProduct workProduct,
    ToolboxVeraCryptHeaderUnlockResult result,
  ) {
    final status = _sessionStatusForHeaderUnlock(result.status);
    workProduct.zeroSensitiveBytes();
    return ToolboxVeraCryptSessionOpenResult(
      status: status,
      headerUnlockResult: result,
    );
  }

  /// Test-only writable session hook for same-size FAT overwrite coverage.
  ///
  /// Production UI code must use [openSession], which is read-only by
  /// construction.
  ///
  /// [H-04] The `@visibleForTesting` annotation causes `flutter analyze` to
  /// emit a lint warning whenever this method is called from outside a
  /// `test/` file. The runtime assert prevents accidental invocation in
  /// release builds even if the lint is suppressed.
  @visibleForTesting
  Future<ToolboxVeraCryptSessionOpenResult> openWritableSessionForTesting({
    required File file,
    required CryptoNativeCredentialHandle? credential,
    VeraCryptHiddenProtection? hiddenProtection,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) async {
    veracryptRejectTestOnlyApiInRelease('openWritableSessionForTesting');
    if (hiddenProtection != null) {
      return _openWritableSessionFromOwnedHandle(
        handle: await file.open(mode: FileMode.append),
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        volumeTarget: ToolboxVeraCryptVolumeTarget.normal,
        cancellationToken: null,
        hiddenProtection: hiddenProtection,
        iterationOverrideForTesting: iterationOverrideForTesting,
      );
    }
    return _openSession(
      file: file,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      writable: true,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
  }

  Future<ToolboxVeraCryptSessionOpenResult> _openSession({
    required File file,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptCancellationToken? cancellationToken,
    ToolboxVeraCryptVolumeTarget volumeTarget =
        ToolboxVeraCryptVolumeTarget.normal,
    bool writable = false,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
    ToolboxVeraCryptUnlockOptions unlockOptions =
        ToolboxVeraCryptUnlockOptions.compatible,
  }) async {
    final randomAccessFile = await file.open(
      // FileMode.append opens without truncating and still permits
      // setPosition-based random writes, unlike FileMode.write.
      mode: writable ? FileMode.append : FileMode.read,
    );
    try {
      final fileSize = await randomAccessFile.length();
      final workProduct = await _attemptTargetHeaderUnlockFromFile(
        randomAccessFile: randomAccessFile,
        fileSize: fileSize,
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        volumeTarget: volumeTarget,
        cancellationToken: cancellationToken,
        iterationOverrideForTesting: iterationOverrideForTesting,
        argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
        unlockOptions: unlockOptions,
      );
      if (!workProduct.result.success) {
        workProduct.zeroSensitiveBytes();
        await randomAccessFile.close();
        return ToolboxVeraCryptSessionOpenResult(
          status: _sessionStatusForHeaderUnlock(workProduct.result.status),
          headerUnlockResult: workProduct.result,
        );
      }
      final layoutCheckedResult = validateVeraCryptHeaderUnlockLayout(
        workProduct.result,
        containerSize: fileSize,
      );
      if (!layoutCheckedResult.success) {
        workProduct.zeroSensitiveBytes();
        await randomAccessFile.close();
        return ToolboxVeraCryptSessionOpenResult(
          status: _sessionStatusForHeaderUnlock(layoutCheckedResult.status),
          headerUnlockResult: layoutCheckedResult,
        );
      }
      return _materializeSession(
        randomAccessFile: randomAccessFile,
        fileSize: fileSize,
        workProduct: workProduct,
        writable: writable,
      );
    } on Object {
      // On any unexpected failure ensure the file handle is not leaked.
      try {
        await randomAccessFile.close();
      } on Object {
        // Best-effort close; the original exception is what matters.
      }
      rethrow;
    }
  }

  Future<ToolboxVeraCryptSessionOpenResult> _openAutoSession({
    required File file,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
    required int? iterationOverrideForTesting,
    required int? argon2MemoryKiBOverrideForTesting,
    required ToolboxVeraCryptUnlockOptions unlockOptions,
  }) async {
    final randomAccessFile = await file.open(mode: FileMode.read);
    try {
      final fileSize = await randomAccessFile.length();
      final workProduct = await _attemptAutoHeaderUnlockFromFile(
        randomAccessFile: randomAccessFile,
        fileSize: fileSize,
        credential: credential,
        pim: pim,
        keyFile: keyFile,
        cancellationToken: cancellationToken,
        iterationOverrideForTesting: iterationOverrideForTesting,
        argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
        unlockOptions: unlockOptions,
      );
      if (!workProduct.result.success) {
        workProduct.zeroSensitiveBytes();
        await randomAccessFile.close();
        return ToolboxVeraCryptSessionOpenResult(
          status: _sessionStatusForHeaderUnlock(workProduct.result.status),
          headerUnlockResult: workProduct.result,
        );
      }
      final checked = validateVeraCryptHeaderUnlockLayout(
        workProduct.result,
        containerSize: fileSize,
      );
      if (!checked.success) {
        workProduct.zeroSensitiveBytes();
        await randomAccessFile.close();
        return ToolboxVeraCryptSessionOpenResult(
          status: _sessionStatusForHeaderUnlock(checked.status),
          headerUnlockResult: checked,
        );
      }
      return _materializeSession(
        randomAccessFile: randomAccessFile,
        fileSize: fileSize,
        workProduct: workProduct,
      );
    } on Object {
      try {
        await randomAccessFile.close();
      } on Object {
        // Preserve the original failure.
      }
      rethrow;
    }
  }
}

@internal
mixin VeraCryptFileHeaderProbes
    on VeraCryptHeaderUnlock, VeraCryptSessionBackend {
  Future<VeraCryptProtectedRange> _authenticateHiddenProtection(
    RandomAccessFile handle,
    int fileSize,
    VeraCryptHiddenProtection protection,
    ToolboxVeraCryptCancellationToken? cancellation,
    int? iterations,
  ) async {
    final hidden = await _attemptTargetHeaderUnlockFromFile(
      randomAccessFile: handle,
      fileSize: fileSize,
      credential: protection.credential,
      pim: protection.pim,
      keyFile: protection.keyFile,
      volumeTarget: ToolboxVeraCryptVolumeTarget.hidden,
      cancellationToken: cancellation,
      iterationOverrideForTesting: iterations,
      argon2MemoryKiBOverrideForTesting: null,
      unlockOptions: ToolboxVeraCryptUnlockOptions.compatible,
    );
    try {
      final checked = validateVeraCryptHeaderUnlockLayout(
        hidden.result,
        containerSize: fileSize,
      );
      final header = checked.decodedHeader;
      if (!checked.success || header == null || header.hiddenVolumeSize <= 0) {
        throw const VeraCryptHiddenProtectionException(
          'hidden header authentication failed',
        );
      }
      return VeraCryptProtectedRange(
        header.encryptedAreaStart,
        header.encryptedAreaLength,
      );
    } finally {
      hidden.zeroSensitiveBytes();
    }
  }

  Future<VeraCryptHeaderUnlockWorkProduct> _attemptAutoHeaderUnlockFromFile({
    required RandomAccessFile randomAccessFile,
    required int fileSize,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
    required int? iterationOverrideForTesting,
    required int? argon2MemoryKiBOverrideForTesting,
    required ToolboxVeraCryptUnlockOptions unlockOptions,
  }) async {
    final windows = _autoHeaderWindows(
      fileSize,
      includeBackup: unlockOptions.tryBackupHeader,
    );
    var resourceLimited = false;
    for (final kdf in unlockOptions.candidateKdfs) {
      for (final window in windows) {
        cancellationToken?.throwIfCancelled();
        final attempt = await _attemptHeaderWindowFromFile(
          randomAccessFile: randomAccessFile,
          fileSize: fileSize,
          offset: window.offset,
          kind: window.kind,
          credential: credential,
          pim: pim,
          keyFile: keyFile,
          cancellationToken: cancellationToken,
          iterationOverrideForTesting: iterationOverrideForTesting,
          argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
          unlockOptions: ToolboxVeraCryptUnlockOptions(
            candidateKdfs: <ToolboxVeraCryptKdf>[kdf],
            candidateCipherChains: unlockOptions.candidateCipherChains,
            tryBackupHeader: false,
          ),
        );
        if (attempt.result.success) {
          return window.kind.isBackup
              ? _annotateBackupResult(attempt)
              : attempt;
        }
        resourceLimited |=
            attempt.result.status ==
            ToolboxVeraCryptHeaderUnlockStatus.resourceLimited;
        if (attempt.result.status !=
                ToolboxVeraCryptHeaderUnlockStatus.failed &&
            attempt.result.status !=
                ToolboxVeraCryptHeaderUnlockStatus.resourceLimited) {
          return attempt;
        }
        attempt.zeroSensitiveBytes();
      }
    }
    return VeraCryptHeaderUnlockWorkProduct(
      result: ToolboxVeraCryptHeaderUnlockResult(
        status: resourceLimited
            ? ToolboxVeraCryptHeaderUnlockStatus.resourceLimited
            : ToolboxVeraCryptHeaderUnlockStatus.failed,
        headerWindowKind: ToolboxVeraCryptHeaderWindowKind.primary,
        attemptedKdfs: List<ToolboxVeraCryptKdf>.unmodifiable(
          unlockOptions.candidateKdfs,
        ),
        notes: <String>[
          if (resourceLimited) 'toolbox.crypto.veracrypt.note.resource_limited',
          'toolbox.crypto.veracrypt.note.header_unlock_failed',
          'toolbox.crypto.veracrypt.note.header_unlock_failed_scope',
        ],
      ),
    );
  }

  List<({int? offset, ToolboxVeraCryptHeaderWindowKind kind})>
  _autoHeaderWindows(int fileSize, {required bool includeBackup}) {
    return <({int? offset, ToolboxVeraCryptHeaderWindowKind kind})>[
      (offset: 0, kind: ToolboxVeraCryptHeaderWindowKind.primary),
      (
        offset: veracryptHiddenHeaderOffsetFor(fileSize),
        kind: ToolboxVeraCryptHeaderWindowKind.hiddenCandidate,
      ),
      if (includeBackup) ...<
        ({int? offset, ToolboxVeraCryptHeaderWindowKind kind})
      >[
        (
          offset: veracryptBackupHeaderOffsetFor(fileSize),
          kind: ToolboxVeraCryptHeaderWindowKind.backup,
        ),
        (
          offset: veracryptHiddenBackupHeaderOffsetFor(fileSize),
          kind: ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate,
        ),
      ],
    ];
  }

  Future<VeraCryptHeaderUnlockWorkProduct> _attemptTargetHeaderUnlockFromFile({
    required RandomAccessFile randomAccessFile,
    required int fileSize,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required ToolboxVeraCryptVolumeTarget volumeTarget,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
    required int? iterationOverrideForTesting,
    required int? argon2MemoryKiBOverrideForTesting,
    required ToolboxVeraCryptUnlockOptions unlockOptions,
  }) async {
    final windows = _headerWindowsForTarget(volumeTarget, fileSize);
    var workProduct = await _attemptHeaderWindowFromFile(
      randomAccessFile: randomAccessFile,
      fileSize: fileSize,
      offset: windows.primaryOffset,
      kind: windows.primaryKind,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      cancellationToken: cancellationToken,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      unlockOptions: unlockOptions,
    );
    if ((workProduct.result.status !=
                ToolboxVeraCryptHeaderUnlockStatus.failed &&
            workProduct.result.status !=
                ToolboxVeraCryptHeaderUnlockStatus.resourceLimited) ||
        !unlockOptions.tryBackupHeader) {
      return workProduct;
    }
    final backup = await _attemptHeaderWindowFromFile(
      randomAccessFile: randomAccessFile,
      fileSize: fileSize,
      offset: windows.backupOffset,
      kind: windows.backupKind,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      cancellationToken: cancellationToken,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      unlockOptions: unlockOptions,
    );
    workProduct.zeroSensitiveBytes();
    workProduct = backup;
    return _annotateBackupResult(workProduct);
  }

  Future<VeraCryptHeaderUnlockWorkProduct> _attemptHeaderWindowFromFile({
    required RandomAccessFile randomAccessFile,
    required int fileSize,
    required int? offset,
    required ToolboxVeraCryptHeaderWindowKind kind,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required ToolboxVeraCryptCancellationToken? cancellationToken,
    required int? iterationOverrideForTesting,
    required int? argon2MemoryKiBOverrideForTesting,
    required ToolboxVeraCryptUnlockOptions unlockOptions,
  }) async {
    final headerBytes = await veracryptReadFileWindow(
      randomAccessFile,
      fileSize: fileSize,
      offset: offset,
      length: veracryptHeaderSize,
    );
    return veracryptAttemptHeaderUnlockSequentially(
      headerBytes: headerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      cancellationToken: cancellationToken,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      candidateKdfs: unlockOptions.candidateKdfs,
      candidateCipherChains: unlockOptions.candidateCipherChains,
      headerWindowKind: kind,
    );
  }

  ({
    int? primaryOffset,
    ToolboxVeraCryptHeaderWindowKind primaryKind,
    int? backupOffset,
    ToolboxVeraCryptHeaderWindowKind backupKind,
  })
  _headerWindowsForTarget(ToolboxVeraCryptVolumeTarget target, int fileSize) {
    return switch (target) {
      ToolboxVeraCryptVolumeTarget.normal => (
        primaryOffset: 0,
        primaryKind: ToolboxVeraCryptHeaderWindowKind.primary,
        backupOffset: veracryptBackupHeaderOffsetFor(fileSize),
        backupKind: ToolboxVeraCryptHeaderWindowKind.backup,
      ),
      ToolboxVeraCryptVolumeTarget.hidden => (
        primaryOffset: veracryptHiddenHeaderOffsetFor(fileSize),
        primaryKind: ToolboxVeraCryptHeaderWindowKind.hiddenCandidate,
        backupOffset: veracryptHiddenBackupHeaderOffsetFor(fileSize),
        backupKind: ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate,
      ),
    };
  }

  /// Reads the standard backup header at the container tail (offset
  /// `fileSize - veracryptBackupHeaderAreaSize`) and attempts to unlock it. Returns null
  /// when the container is too small to host a backup header or the read is
  /// incomplete. Only invoked as a fallback after the primary header failed.
  Future<VeraCryptHeaderUnlockWorkProduct?> veracryptAttemptBackupHeaderUnlock({
    required RandomAccessFile randomAccessFile,
    required int fileSize,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptCancellationToken? cancellationToken,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) async {
    final offset = veracryptBackupHeaderOffsetFor(fileSize);
    if (offset == null) {
      return null;
    }
    final headerBytes = await veracryptReadFileWindow(
      randomAccessFile,
      fileSize: fileSize,
      offset: offset,
      length: veracryptHeaderSize,
    );
    if (headerBytes.length < veracryptHeaderSize) {
      return null;
    }
    final workProduct = await veracryptAttemptHeaderUnlockSequentially(
      headerBytes: headerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      cancellationToken: cancellationToken,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      headerWindowKind: ToolboxVeraCryptHeaderWindowKind.backup,
    );
    return _annotateBackupResult(workProduct);
  }

  /// Appends the backup-fallback note to a successful backup-header unlock so
  /// the UI can distinguish it from a normal primary-header success.
  VeraCryptHeaderUnlockWorkProduct _annotateBackupResult(
    VeraCryptHeaderUnlockWorkProduct workProduct,
  ) {
    final result = workProduct.result;
    if (!result.success) {
      return workProduct;
    }
    return VeraCryptHeaderUnlockWorkProduct(
      result: ToolboxVeraCryptHeaderUnlockResult(
        status: result.status,
        headerWindowKind: result.headerWindowKind,
        attemptedKdfs: result.attemptedKdfs,
        decodedHeader: result.decodedHeader,
        notes: <String>[
          ...result.notes,
          'toolbox.crypto.veracrypt.note.header_unlock_via_backup',
        ],
      ),
      nativeSession: workProduct.takeNativeSession(),
    );
  }
}

@internal
mixin VeraCryptSessionResultFactory on VeraCryptSessionBackend {
  ToolboxVeraCryptSessionOpenResult _materializeSession({
    RandomAccessFile? randomAccessFile,
    Uint8List? byteSource,
    int? fileSize,
    required VeraCryptHeaderUnlockWorkProduct workProduct,
    bool writable = false,
    VeraCryptProtectedRange? protectedRange,
  }) {
    final decoded = workProduct.result.decodedHeader!;
    CryptoNativeVeraCryptSession? nativeSession;
    try {
      nativeSession = workProduct.takeNativeSession();
      final session = ToolboxVeraCryptUnlockedSession.internal(
        service: this,
        randomAccessFile: randomAccessFile,
        byteSource: byteSource,
        fileSize: fileSize ?? byteSource!.length,
        decoded: decoded,
        headerUnlockResult: workProduct.result,
        nativeSession: nativeSession,
        writable: writable,
        protectedRange: protectedRange,
      );
      nativeSession = null;
      return ToolboxVeraCryptSessionOpenResult(
        status: ToolboxVeraCryptSessionStatus.success,
        headerUnlockResult: workProduct.result,
        session: session,
      );
    } finally {
      nativeSession?.dispose();
      workProduct.dispose();
    }
  }

  ToolboxVeraCryptSessionStatus _sessionStatusForHeaderUnlock(
    ToolboxVeraCryptHeaderUnlockStatus status,
  ) {
    return switch (status) {
      ToolboxVeraCryptHeaderUnlockStatus.resourceLimited =>
        ToolboxVeraCryptSessionStatus.resourceLimited,
      ToolboxVeraCryptHeaderUnlockStatus.success =>
        ToolboxVeraCryptSessionStatus.success,
      ToolboxVeraCryptHeaderUnlockStatus.missingHeader =>
        ToolboxVeraCryptSessionStatus.missingHeader,
      ToolboxVeraCryptHeaderUnlockStatus.missingMaterial =>
        ToolboxVeraCryptSessionStatus.missingMaterial,
      ToolboxVeraCryptHeaderUnlockStatus.invalidPim =>
        ToolboxVeraCryptSessionStatus.invalidPim,
      ToolboxVeraCryptHeaderUnlockStatus.unsupportedMaterial =>
        ToolboxVeraCryptSessionStatus.unsupportedMaterial,
      ToolboxVeraCryptHeaderUnlockStatus.failed =>
        ToolboxVeraCryptSessionStatus.unlockFailed,
    };
  }

  /// Tries KDF candidates sequentially after the caller's shared admission.
  ///
  /// The UI owns the single global security-work queue. Keeping this layer
  /// queue-free avoids a second scheduler, hidden CPU fan-out, and lock-order
  /// inversions with file crypto or key-file derivation. Each admitted attempt
  /// still runs outside the UI isolate, but at most one VeraCrypt KDF worker is
  /// live for this operation at a time.
}

@internal
mixin VeraCryptMemorySessions on VeraCryptFileSessions {
  /// In-memory variant of [veracryptAttemptBackupHeaderUnlock] used by tests.
  VeraCryptHeaderUnlockWorkProduct? veracryptAttemptBackupHeaderUnlockBytes({
    required Uint8List containerBytes,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) {
    final offset = veracryptBackupHeaderOffsetFor(containerBytes.length);
    if (offset == null) {
      return null;
    }
    final headerBytes = veracryptReadBytesWindow(
      containerBytes,
      offset: offset,
      length: veracryptHeaderSize,
    );
    if (headerBytes.length < veracryptHeaderSize) {
      return null;
    }
    final workProduct = veracryptAttemptHeaderUnlockBytesInternal(
      headerBytes: headerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      headerWindowKind: ToolboxVeraCryptHeaderWindowKind.backup,
    );
    return _annotateBackupResult(workProduct);
  }

  /// In-memory read-only variant of [openSession] used by tests (no file IO).
  ToolboxVeraCryptSessionOpenResult openSessionFromBytes({
    required Uint8List containerBytes,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptVolumeTarget volumeTarget =
        ToolboxVeraCryptVolumeTarget.normal,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) {
    return _openSessionFromBytes(
      containerBytes: containerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      volumeTarget: volumeTarget,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
  }

  ToolboxVeraCryptSessionOpenResult openWritableSessionFromBytesForTesting({
    required Uint8List containerBytes,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptVolumeTarget volumeTarget =
        ToolboxVeraCryptVolumeTarget.normal,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
  }) {
    veracryptRejectTestOnlyApiInRelease(
      'openWritableSessionFromBytesForTesting',
    );
    return _openSessionFromBytes(
      containerBytes: containerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      volumeTarget: volumeTarget,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      writable: true,
    );
  }

  ToolboxVeraCryptSessionOpenResult _openSessionFromBytes({
    required Uint8List containerBytes,
    required CryptoNativeCredentialHandle? credential,
    int pim = 0,
    ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    ToolboxVeraCryptVolumeTarget volumeTarget =
        ToolboxVeraCryptVolumeTarget.normal,
    int? iterationOverrideForTesting,
    int? argon2MemoryKiBOverrideForTesting,
    bool writable = false,
  }) {
    final workProduct = _attemptTargetHeaderUnlockFromBytes(
      containerBytes: containerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      volumeTarget: volumeTarget,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
    if (!workProduct.result.success) {
      workProduct.zeroSensitiveBytes();
      return ToolboxVeraCryptSessionOpenResult(
        status: _sessionStatusForHeaderUnlock(workProduct.result.status),
        headerUnlockResult: workProduct.result,
      );
    }
    final layoutCheckedResult = validateVeraCryptHeaderUnlockLayout(
      workProduct.result,
      containerSize: containerBytes.length,
    );
    if (!layoutCheckedResult.success) {
      workProduct.zeroSensitiveBytes();
      return ToolboxVeraCryptSessionOpenResult(
        status: _sessionStatusForHeaderUnlock(layoutCheckedResult.status),
        headerUnlockResult: layoutCheckedResult,
      );
    }
    return _materializeSession(
      byteSource: containerBytes,
      workProduct: workProduct,
      writable: writable,
    );
  }

  VeraCryptHeaderUnlockWorkProduct _attemptTargetHeaderUnlockFromBytes({
    required Uint8List containerBytes,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required ToolboxVeraCryptVolumeTarget volumeTarget,
    required int? iterationOverrideForTesting,
    required int? argon2MemoryKiBOverrideForTesting,
  }) {
    final windows = _headerWindowsForTarget(
      volumeTarget,
      containerBytes.length,
    );
    var workProduct = _attemptHeaderWindowFromBytes(
      containerBytes: containerBytes,
      offset: windows.primaryOffset,
      kind: windows.primaryKind,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
    if (workProduct.result.status !=
            ToolboxVeraCryptHeaderUnlockStatus.failed &&
        workProduct.result.status !=
            ToolboxVeraCryptHeaderUnlockStatus.resourceLimited) {
      return workProduct;
    }
    final backup = _attemptHeaderWindowFromBytes(
      containerBytes: containerBytes,
      offset: windows.backupOffset,
      kind: windows.backupKind,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
    );
    workProduct.zeroSensitiveBytes();
    workProduct = backup;
    return _annotateBackupResult(workProduct);
  }

  VeraCryptHeaderUnlockWorkProduct _attemptHeaderWindowFromBytes({
    required Uint8List containerBytes,
    required int? offset,
    required ToolboxVeraCryptHeaderWindowKind kind,
    required CryptoNativeCredentialHandle? credential,
    required int pim,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required int? iterationOverrideForTesting,
    required int? argon2MemoryKiBOverrideForTesting,
  }) {
    final headerBytes = veracryptReadBytesWindow(
      containerBytes,
      offset: offset,
      length: veracryptHeaderSize,
    );
    return veracryptAttemptHeaderUnlockBytesInternal(
      headerBytes: headerBytes,
      credential: credential,
      pim: pim,
      keyFile: keyFile,
      iterationOverrideForTesting: iterationOverrideForTesting,
      argon2MemoryKiBOverrideForTesting: argon2MemoryKiBOverrideForTesting,
      headerWindowKind: kind,
    );
  }
}

@internal
mixin VeraCryptSessions on VeraCryptFileSessions, VeraCryptMemorySessions {}
