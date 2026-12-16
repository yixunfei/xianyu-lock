import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/toolbox_veracrypt_crypto.dart';
import '../service/veracrypt_contracts.dart';
import '../service/veracrypt_policy.dart';
import '../service/veracrypt_hidden_protection.dart';
import '../service/veracrypt_foundation.dart' show VeraCryptSessionBackend;
import 'veracrypt_data_area_session.dart';
import 'veracrypt_fat32_errors.dart';
import 'veracrypt_fat32_types.dart';
import 'veracrypt_fat32_boot.dart';
import 'veracrypt_fat32_volume.dart';
import 'veracrypt_session_lifecycle.dart';
import '../access/veracrypt_container_access.dart';
import '../access/veracrypt_container_random_access_adapter.dart';

class ToolboxVeraCryptSessionOpenResult {
  const ToolboxVeraCryptSessionOpenResult({
    required this.status,
    required this.headerUnlockResult,
    this.session,
  });

  final ToolboxVeraCryptSessionStatus status;
  final ToolboxVeraCryptHeaderUnlockResult headerUnlockResult;
  final ToolboxVeraCryptUnlockedSession? session;

  bool get success =>
      status == ToolboxVeraCryptSessionStatus.success && session != null;
}

class ToolboxVeraCryptUnlockedSession implements VeraCryptDataAreaSession {
  @internal
  ToolboxVeraCryptUnlockedSession.internal({
    required this._service,
    required this._randomAccessFile,
    required this._byteSource,
    required this.fileSize,
    required this._decoded,
    required this._headerUnlockResult,
    required this._nativeSession,
    required this._writable,
    this.protectedRange,
  });

  final VeraCryptSessionBackend _service;
  final RandomAccessFile? _randomAccessFile;
  final Uint8List? _byteSource;
  final int fileSize;
  final CryptoNativeVeraCryptSession _nativeSession;
  final bool _writable;
  bool usesLease(VeraCryptContainerAccessLease lease) =>
      _randomAccessFile is VeraCryptLeasedRandomAccessFile &&
      identical(_randomAccessFile.lease, lease);
  final VeraCryptProtectedRange? protectedRange;
  bool _writeFaulted = false;
  Future<void>? _closeFuture;
  final _lifecycle = VeraCryptSessionLifecycle();
  ToolboxVeraCryptFat32Volume? _fat32Volume;
  Future<ToolboxVeraCryptFat32Volume>? _fat32Opening;
  Future<void> _fileIoTail = Future<void>.value();
  Future<void> _dataWriteTail = Future<void>.value();

  // Mutable so close() can drop volume geometry with the native key session.
  ToolboxVeraCryptDecodedHeader? _decoded;
  ToolboxVeraCryptHeaderUnlockResult? _headerUnlockResult;
  ToolboxVeraCryptDecodedHeader get decodedHeader => _openDecodedHeader();
  ToolboxVeraCryptHeaderUnlockResult get headerUnlockResult {
    _ensureOpen();
    return _headerUnlockResult!;
  }

  ToolboxVeraCryptDecodedHeader _ensureDecoded() {
    final d = _decoded;
    if (d == null) throw StateError('VeraCrypt session is closed');
    return d;
  }

  ToolboxVeraCryptDecodedHeader _openDecodedHeader() {
    _ensureOpen();
    return _ensureDecoded();
  }

  @internal
  void veracryptEnsureOpen() => _ensureOpen();

  @internal
  ToolboxVeraCryptDecodedHeader get veracryptDecodedHeader =>
      _openDecodedHeader();

  /// True when this session reads from an in-memory byte buffer (test path)
  /// rather than a live file handle.
  @override
  bool get hasByteSource => _byteSource != null;

  int get sectorSize => _openDecodedHeader().sectorSize;
  int get encryptedAreaStart => _openDecodedHeader().encryptedAreaStart;
  @override
  int get encryptedAreaLength => _openDecodedHeader().encryptedAreaLength;
  int get volumeSize => _openDecodedHeader().volumeSize;
  @override
  bool get isClosed => _lifecycle.isClosing;
  @override
  bool get isWritable => _writable;

  @override
  void veracryptEnsureLifecycleAccess() => _ensureOpen();

  @override
  Future<T> veracryptRunLifecycleScope<T>(Future<T> Function() action) =>
      _lifecycle.runScope(action);

  /// Reads and trims whole decrypted sectors from the encrypted data area.
  @override
  Future<Uint8List> readDataAreaBytes({
    required int offsetInDataArea,
    required int length,
  }) => _runAsyncOperation(
    () => _readDataAreaBytesActive(
      offsetInDataArea: offsetInDataArea,
      length: length,
    ),
  );

  Future<Uint8List> _readDataAreaBytesActive({
    required int offsetInDataArea,
    required int length,
  }) async {
    final decoded = _ensureDecoded();
    final sector = decoded.sectorSize;
    if (length <= 0) {
      return Uint8List(0);
    }
    RangeError.checkNotNegative(offsetInDataArea, 'offsetInDataArea');
    final availableLength = decoded.encryptedAreaLength - offsetInDataArea;
    if (availableLength <= 0) {
      return Uint8List(0);
    }
    final effectiveLength = math.min(length, availableLength);
    final sectorStart = offsetInDataArea ~/ sector;
    final endByte = offsetInDataArea + effectiveLength;
    final sectorEndExclusive = (endByte + sector - 1) ~/ sector;
    final sectorCount = sectorEndExclusive - sectorStart;
    final byteOffsetInArea = sectorStart * sector;
    final readLength = sectorCount * sector;
    final encrypted = await _readEncrypted(
      offsetInDataArea: byteOffsetInArea,
      length: readLength,
    );
    if (encrypted.isEmpty) {
      return Uint8List(0);
    }
    // XTS numbers absolute 512-byte units, independently of physical sectors.
    final absoluteDataUnitStart =
        (decoded.encryptedAreaStart + byteOffsetInArea) ~/
        veracryptEncryptionDataUnitBytes;
    Uint8List? plaintext;
    try {
      plaintext = Uint8List.fromList(encrypted);
      await cryptVeraCryptNativeSessionAsync(
        _nativeSession,
        plaintext,
        dataUnitStart: absoluteDataUnitStart,
        encrypt: false,
      );
      final trimStart = offsetInDataArea - byteOffsetInArea;
      final trimEnd = trimStart + effectiveLength;
      if (trimStart == 0 && trimEnd == plaintext.length) {
        final result = plaintext;
        plaintext = null;
        return result;
      }
      return Uint8List.fromList(
        Uint8List.sublistView(plaintext, trimStart, trimEnd),
      );
    } finally {
      wipeSensitiveListBestEffort(encrypted);
      wipeSensitiveListBestEffort(plaintext);
    }
  }

  /// Synchronous in-memory variant (only valid for byte-source sessions).
  @override
  Uint8List readDataAreaBytesSync({
    required int offsetInDataArea,
    required int length,
  }) {
    _ensureOpen();
    if (_byteSource == null) {
      throw StateError(
        'readDataAreaBytesSync requires an in-memory byte source',
      );
    }
    final sector = sectorSize;
    if (length <= 0) {
      return Uint8List(0);
    }
    RangeError.checkNotNegative(offsetInDataArea, 'offsetInDataArea');
    final availableLength = encryptedAreaLength - offsetInDataArea;
    if (availableLength <= 0) {
      return Uint8List(0);
    }
    final effectiveLength = math.min(length, availableLength);
    final sectorStart = offsetInDataArea ~/ sector;
    final endByte = offsetInDataArea + effectiveLength;
    final sectorEndExclusive = (endByte + sector - 1) ~/ sector;
    final sectorCount = sectorEndExclusive - sectorStart;
    final byteOffsetInArea = sectorStart * sector;
    final readLength = sectorCount * sector;
    final encrypted = Uint8List.fromList(
      _service.veracryptReadBytesWindow(
        _byteSource,
        offset: encryptedAreaStart + byteOffsetInArea,
        length: readLength,
      ),
    );
    if (encrypted.isEmpty) {
      return Uint8List(0);
    }
    final absoluteDataUnitStart =
        (encryptedAreaStart + byteOffsetInArea) ~/
        veracryptEncryptionDataUnitBytes;
    Uint8List? plaintext;
    try {
      plaintext = Uint8List.fromList(encrypted);
      _nativeSession.cryptInPlace(
        plaintext,
        dataUnitStart: absoluteDataUnitStart,
        encrypt: false,
      );
      final trimStart = offsetInDataArea - byteOffsetInArea;
      final trimEnd = trimStart + effectiveLength;
      if (trimStart == 0 && trimEnd == plaintext.length) {
        final result = plaintext;
        plaintext = null;
        return result;
      }
      return Uint8List.fromList(
        Uint8List.sublistView(plaintext, trimStart, trimEnd),
      );
    } finally {
      wipeSensitiveListBestEffort(encrypted);
      wipeSensitiveListBestEffort(plaintext);
    }
  }

  /// Performs sector-safe plaintext read-modify-write into the data area.
  @override
  Future<ToolboxVeraCryptDataWriteResult> writeDataAreaBytes({
    required int offsetInDataArea,
    required Uint8List bytes,
  }) => _runAsyncOperation(
    () => _serializeDataWrite(
      () => _writeDataAreaBytesActive(
        offsetInDataArea: offsetInDataArea,
        bytes: bytes,
      ),
    ),
  );

  Future<T> _serializeDataWrite<T>(Future<T> Function() action) async {
    final previous = _dataWriteTail;
    final finished = Completer<void>();
    _dataWriteTail = finished.future;
    await previous;
    try {
      // Retain the lock through read/decrypt/patch/encrypt/write/flush. Locking
      // individual file calls permits two patches to use the same old sector.
      // The action also rechecks the write-fault latch after queued failures.
      return await action();
    } finally {
      finished.complete();
    }
  }

  Future<ToolboxVeraCryptDataWriteResult> _writeDataAreaBytesActive({
    required int offsetInDataArea,
    required Uint8List bytes,
  }) async {
    _ensureWritable();
    if (_writeFaulted) {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.commitIndeterminate,
      );
    }
    final decoded = _ensureDecoded();
    final sector = decoded.sectorSize;
    RangeError.checkNotNegative(offsetInDataArea, 'offsetInDataArea');
    if (bytes.isEmpty) {
      return ToolboxVeraCryptDataWriteResult(
        offsetInDataArea: offsetInDataArea,
        bytesWritten: 0,
        sectorSize: sector,
        sectorStart: offsetInDataArea ~/ sector,
        sectorCount: 0,
      );
    }
    final endInDataArea = offsetInDataArea + bytes.length;
    if (endInDataArea > decoded.encryptedAreaLength) {
      throw RangeError.range(
        endInDataArea,
        0,
        decoded.encryptedAreaLength,
        'offsetInDataArea + bytes.length',
      );
    }
    final sectorStart = offsetInDataArea ~/ sector;
    final sectorEndExclusive = (endInDataArea + sector - 1) ~/ sector;
    final sectorCount = sectorEndExclusive - sectorStart;
    final byteOffsetInArea = sectorStart * sector;
    final readLength = sectorCount * sector;
    if (protectedRange?.intersects(
          decoded.encryptedAreaStart + byteOffsetInArea,
          readLength,
        ) ??
        false) {
      throw const VeraCryptHiddenProtectionException(
        'write intersects protected hidden volume',
      );
    }
    final encrypted = await _readEncrypted(
      offsetInDataArea: byteOffsetInArea,
      length: readLength,
    );
    if (encrypted.length != readLength) {
      wipeSensitiveListBestEffort(encrypted);
      throw StateError('short encrypted read during VeraCrypt write');
    }

    final absoluteDataUnitStart =
        (decoded.encryptedAreaStart + byteOffsetInArea) ~/
        veracryptEncryptionDataUnitBytes;
    Uint8List? plaintext;
    Uint8List? encryptedOut;
    try {
      plaintext = Uint8List.fromList(encrypted);
      await cryptVeraCryptNativeSessionAsync(
        _nativeSession,
        plaintext,
        dataUnitStart: absoluteDataUnitStart,
        encrypt: false,
      );
      final trimStart = offsetInDataArea - byteOffsetInArea;
      plaintext.setRange(trimStart, trimStart + bytes.length, bytes);
      encryptedOut = Uint8List.fromList(plaintext);
      await cryptVeraCryptNativeSessionAsync(
        _nativeSession,
        encryptedOut,
        dataUnitStart: absoluteDataUnitStart,
        encrypt: true,
      );
      await _writeEncrypted(
        offsetInDataArea: byteOffsetInArea,
        bytes: encryptedOut,
      );

      return ToolboxVeraCryptDataWriteResult(
        offsetInDataArea: offsetInDataArea,
        bytesWritten: bytes.length,
        sectorSize: sector,
        sectorStart: sectorStart,
        sectorCount: sectorCount,
      );
    } finally {
      wipeSensitiveListBestEffort(encrypted);
      wipeSensitiveListBestEffort(plaintext);
      wipeSensitiveListBestEffort(encryptedOut);
    }
  }

  /// Lazily opens the FAT32 volume view over this session.
  ///
  /// Throws [ToolboxVeraCryptFat32Exception] when the boot sector is missing,
  /// not FAT32, or the BPB is implausible. The returned volume borrows this
  /// session's read primitives and does not copy the key.
  Future<ToolboxVeraCryptFat32Volume> openFat32Volume({
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    _ensureOpen();
    cancellationToken?.throwIfCancelled();
    final existing = _fat32Volume;
    if (existing != null) {
      return existing;
    }
    final opening = _fat32Opening ??= _openSharedFatVolume();
    final opened = await opening;
    cancellationToken?.throwIfCancelled();
    return opened;
  }

  Future<ToolboxVeraCryptFat32Volume> _openSharedFatVolume() async {
    try {
      final opened = await _runAsyncOperation(
        () => openVeraCryptFat32Volume(this),
      );
      if (isClosed) {
        opened.veracryptDisposeFromSession();
        throw StateError('VeraCrypt session is closed');
      }
      _fat32Volume = opened;
      return opened;
    } finally {
      _fat32Opening = null;
    }
  }

  /// Test-only FAT volume hook for exercising resource budgets without
  /// constructing multi-gigabyte hostile images.
  @visibleForTesting
  Future<ToolboxVeraCryptFat32Volume> openFat32VolumeForTesting({
    int fatSectorCacheBudgetBytes =
        ToolboxVeraCryptFat32Volume.defaultFatSectorCacheBudgetBytes,
    int maxFatSectorReadsPerOperation =
        ToolboxVeraCryptFat32Volume.defaultMaxFatSectorReadsPerOperation,
    int maxExtentReadsPerOperation =
        ToolboxVeraCryptFat32Volume.defaultMaxExtentReadsPerOperation,
    int maxExtentReadBytes =
        ToolboxVeraCryptFat32Volume.defaultMaxExtentReadBytes,
  }) async {
    veracryptRejectTestOnlyApiInRelease('openFat32VolumeForTesting');
    _ensureOpen();
    if (_fat32Volume != null) {
      throw StateError('FAT volume is already open');
    }
    final opened = await openVeraCryptFat32Volume(
      this,
      fatSectorCacheBudgetBytes: fatSectorCacheBudgetBytes,
      maxFatSectorReadsPerOperation: maxFatSectorReadsPerOperation,
      maxExtentReadsPerOperation: maxExtentReadsPerOperation,
      maxExtentReadBytes: maxExtentReadBytes,
    );
    if (isClosed) {
      opened.veracryptDisposeFromSession();
      throw StateError('VeraCrypt session is closed');
    }
    _fat32Volume = opened;
    return opened;
  }

  @override
  Future<void> veracryptVerifyBackingLength() =>
      _runAsyncOperation(_verifyBackingLengthActive);

  Future<void> _verifyBackingLengthActive() async {
    try {
      final actualLength = _randomAccessFile == null
          ? _byteSource!.length
          : await _serializeFileIo(_randomAccessFile.length);
      if (actualLength != fileSize) {
        throw const ToolboxVeraCryptFat32Exception(
          ToolboxVeraCryptFat32ErrorCode.ioFailure,
          'container length changed while FAT data was being read',
        );
      }
    } on ToolboxVeraCryptFat32Exception {
      rethrow;
    } on Object {
      throw const ToolboxVeraCryptFat32Exception(
        ToolboxVeraCryptFat32ErrorCode.ioFailure,
        'failed to verify the container length',
      );
    }
  }

  /// Closes the handle and clears key material plus decoded volume geometry.
  Future<void> close() {
    if (_lifecycle.hasActiveScope) {
      return Future<void>.error(
        StateError(
          'Cannot close a VeraCrypt session from its active operation',
        ),
      );
    }
    final existing = _closeFuture;
    if (existing != null) {
      return existing;
    }
    _lifecycle.startClosing();
    final future = _closeResources();
    _closeFuture = future;
    return future;
  }

  Future<void> _closeResources() async {
    await _lifecycle.drain();
    _fat32Volume?.veracryptDisposeFromSession();
    _fat32Volume = null;
    _decoded = null; // [L-03] clear layout metadata reference
    _headerUnlockResult = null;
    Object? failure;
    StackTrace? failureStackTrace;
    try {
      _nativeSession.dispose();
    } catch (error, stackTrace) {
      failure = error;
      failureStackTrace = stackTrace;
    }
    if (_randomAccessFile != null) {
      try {
        await _serializeFileIo(_randomAccessFile.close);
      } catch (error, stackTrace) {
        failure ??= error;
        failureStackTrace ??= stackTrace;
      }
    }
    if (failure != null) {
      Error.throwWithStackTrace(failure, failureStackTrace!);
    }
  }

  Future<T> _runAsyncOperation<T>(Future<T> Function() operation) {
    return _lifecycle.runOperation(operation);
  }

  void _ensureOpen() => _lifecycle.ensureAccess();

  void _ensureWritable() {
    if (!_writable) {
      throw StateError('VeraCrypt session is read-only');
    }
  }
}

extension _EncryptedSessionIo on ToolboxVeraCryptUnlockedSession {
  Future<Uint8List> _readEncrypted({
    required int offsetInDataArea,
    required int length,
  }) async {
    final absoluteOffset =
        _ensureDecoded().encryptedAreaStart + offsetInDataArea;
    if (_randomAccessFile != null) {
      return _serializeFileIo(() {
        return _service.veracryptReadFileWindow(
          _randomAccessFile,
          fileSize: fileSize,
          offset: absoluteOffset,
          length: length,
        );
      });
    }
    return Uint8List.fromList(
      _service.veracryptReadBytesWindow(
        _byteSource!,
        offset: absoluteOffset,
        length: length,
      ),
    );
  }

  Future<void> _writeEncrypted({
    required int offsetInDataArea,
    required Uint8List bytes,
  }) async {
    final absoluteOffset =
        _ensureDecoded().encryptedAreaStart + offsetInDataArea;
    if (_randomAccessFile != null) {
      await _serializeFileIo(() async {
        await _randomAccessFile.setPosition(absoluteOffset);
        try {
          await _randomAccessFile.writeFrom(bytes);
          await _randomAccessFile.flush();
        } on Object {
          _writeFaulted = true;
          rethrow;
        }
      });
      return;
    }
    _byteSource!.setRange(absoluteOffset, absoluteOffset + bytes.length, bytes);
  }

  Future<T> _serializeFileIo<T>(Future<T> Function() action) {
    final previous = _fileIoTail;
    final turnFinished = Completer<void>();
    _fileIoTail = turnFinished.future;
    return (() async {
      await previous;
      try {
        return await action();
      } finally {
        turnFinished.complete();
      }
    })();
  }
}
