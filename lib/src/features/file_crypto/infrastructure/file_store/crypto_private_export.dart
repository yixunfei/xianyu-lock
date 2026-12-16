import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:ffi/ffi.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import '../../../../services/toolbox_crypto_service.dart';
import 'crypto_file_store_contracts.dart';

/// Privacy helpers for encrypted files exported to an app-owned native path.
final class ToolboxCryptoPrivateExport {
  ToolboxCryptoPrivateExport._();

  static final DateTime normalizedTimestamp = DateTime.utc(2000);

  static ToolboxCryptoFileTimeNormalizationCapability
  get timestampNormalizationCapability {
    if (Platform.isWindows) {
      return ToolboxCryptoFileTimeNormalizationCapability.full;
    }
    if (Platform.isAndroid ||
        Platform.isIOS ||
        Platform.isLinux ||
        Platform.isMacOS ||
        Platform.isFuchsia) {
      return ToolboxCryptoFileTimeNormalizationCapability.partial;
    }
    return ToolboxCryptoFileTimeNormalizationCapability.unsupported;
  }

  /// Generates an opaque `.vsc` leaf using 128 bits from the platform CSPRNG.
  static String generateEncryptedFileName() {
    final token = Uint8List(16);
    try {
      final random = CryptoNativeRandom();
      for (var index = 0; index < token.length; index += 1) {
        token[index] = random.nextInt(256);
      }
      final hex = token
          .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
          .join();
      return '$hex.vsc';
    } on Object {
      throw const ToolboxCryptoException(
        'Private export file name could not be generated.',
      );
    } finally {
      wipeSensitiveListBestEffort(token);
    }
  }

  static Future<ToolboxCryptoFileTimeNormalizationCapability>
  normalizeAppOwnedFileTimes(File file) async {
    const failure = ToolboxCryptoException(
      'Private export timestamps could not be normalized.',
    );
    final capability = timestampNormalizationCapability;
    if (capability ==
        ToolboxCryptoFileTimeNormalizationCapability.unsupported) {
      throw const ToolboxCryptoException(
        'Private export timestamp normalization is unsupported.',
      );
    }
    try {
      final appOwnedFile = file.absolute;
      if (await FileSystemEntity.type(appOwnedFile.path, followLinks: false) !=
          FileSystemEntityType.file) {
        throw failure;
      }
      if (Platform.isWindows) {
        _WindowsPrivateExportFileTime.normalize(appOwnedFile.path);
      } else {
        await appOwnedFile.setLastAccessed(normalizedTimestamp);
        await _requireRegularAppOwnedFile(appOwnedFile, failure);
        await appOwnedFile.setLastModified(normalizedTimestamp);
        await _requireRegularAppOwnedFile(appOwnedFile, failure);
      }
      return capability;
    } on ToolboxCryptoException {
      rethrow;
    } on Object {
      throw failure;
    }
  }

  static Future<void> _requireRegularAppOwnedFile(
    File file,
    ToolboxCryptoException failure,
  ) async {
    if (await FileSystemEntity.type(file.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw failure;
    }
  }
}

final class _WindowsFileTime extends ffi.Struct {
  @ffi.Uint32()
  external int lowDateTime;

  @ffi.Uint32()
  external int highDateTime;
}

final class _WindowsFileAttributeTagInfo extends ffi.Struct {
  @ffi.Uint32()
  external int fileAttributes;

  @ffi.Uint32()
  external int reparseTag;
}

typedef _CreateFileWNative = ffi.IntPtr Function(
  ffi.Pointer<Utf16>,
  ffi.Uint32,
  ffi.Uint32,
  ffi.Pointer<ffi.Void>,
  ffi.Uint32,
  ffi.Uint32,
  ffi.IntPtr,
);
typedef _CreateFileWDart = int Function(
  ffi.Pointer<Utf16>,
  int,
  int,
  ffi.Pointer<ffi.Void>,
  int,
  int,
  int,
);
typedef _GetFileTypeNative = ffi.Uint32 Function(ffi.IntPtr file);
typedef _GetFileTypeDart = int Function(int file);
typedef _GetFileInformationByHandleExNative = ffi.Int32 Function(
  ffi.IntPtr,
  ffi.Int32,
  ffi.Pointer<ffi.Void>,
  ffi.Uint32,
);
typedef _GetFileInformationByHandleExDart = int Function(
  int,
  int,
  ffi.Pointer<ffi.Void>,
  int,
);
typedef _SetFileTimeNative = ffi.Int32 Function(
  ffi.IntPtr,
  ffi.Pointer<_WindowsFileTime>,
  ffi.Pointer<_WindowsFileTime>,
  ffi.Pointer<_WindowsFileTime>,
);
typedef _SetFileTimeDart = int Function(
  int,
  ffi.Pointer<_WindowsFileTime>,
  ffi.Pointer<_WindowsFileTime>,
  ffi.Pointer<_WindowsFileTime>,
);
typedef _CloseHandleNative = ffi.Int32 Function(ffi.IntPtr object);
typedef _CloseHandleDart = int Function(int object);

final class _WindowsPrivateExportFileTime {
  _WindowsPrivateExportFileTime._();

  static const int _fileWriteAttributes = 0x00000100;
  static const int _fileShareRead = 0x00000001;
  static const int _fileShareWrite = 0x00000002;
  static const int _fileShareDelete = 0x00000004;
  static const int _openExisting = 3;
  static const int _fileFlagOpenReparsePoint = 0x00200000;
  static const int _invalidHandleValue = -1;
  static const int _fileTypeDisk = 0x0001;
  static const int _fileAttributeDirectory = 0x00000010;
  static const int _fileAttributeReparsePoint = 0x00000400;
  static const int _fileAttributeTagInfoClass = 9;
  static const int _windowsEpochToUnixEpoch100Nanoseconds = 116444736000000000;

  static final ffi.DynamicLibrary _kernel32 = ffi.DynamicLibrary.open(
    'kernel32.dll',
  );
  static final _CreateFileWDart _createFileW = _kernel32
      .lookupFunction<_CreateFileWNative, _CreateFileWDart>('CreateFileW');
  static final _GetFileTypeDart _getFileType = _kernel32
      .lookupFunction<_GetFileTypeNative, _GetFileTypeDart>('GetFileType');
  static final _GetFileInformationByHandleExDart _getFileInformationByHandleEx =
      _kernel32.lookupFunction<
        _GetFileInformationByHandleExNative,
        _GetFileInformationByHandleExDart
      >('GetFileInformationByHandleEx');
  static final _SetFileTimeDart _setFileTime = _kernel32
      .lookupFunction<_SetFileTimeNative, _SetFileTimeDart>('SetFileTime');
  static final _CloseHandleDart _closeHandle = _kernel32
      .lookupFunction<_CloseHandleNative, _CloseHandleDart>('CloseHandle');

  static void normalize(String filePath) {
    final nativePath = filePath.toNativeUtf16(allocator: calloc);
    var handle = _invalidHandleValue;
    try {
      handle = _createFileW(
        nativePath,
        _fileWriteAttributes,
        _fileShareRead | _fileShareWrite | _fileShareDelete,
        ffi.nullptr,
        _openExisting,
        _fileFlagOpenReparsePoint,
        0,
      );
      if (handle == _invalidHandleValue ||
          _getFileType(handle) != _fileTypeDisk) {
        throw StateError('Export is not a regular disk file.');
      }
      _validateRegularFile(handle);
      _setNormalizedTime(handle);
    } finally {
      calloc.free(nativePath);
      if (handle != _invalidHandleValue && _closeHandle(handle) == 0) {
        throw StateError('CloseHandle failed.');
      }
    }
  }

  static void _validateRegularFile(int handle) {
    final fileInfo = calloc<_WindowsFileAttributeTagInfo>();
    try {
      if (_getFileInformationByHandleEx(
            handle,
            _fileAttributeTagInfoClass,
            fileInfo.cast<ffi.Void>(),
            ffi.sizeOf<_WindowsFileAttributeTagInfo>(),
          ) ==
          0) {
        throw StateError('File attribute inspection failed.');
      }
      final blocked = _fileAttributeDirectory | _fileAttributeReparsePoint;
      if ((fileInfo.ref.fileAttributes & blocked) != 0) {
        throw StateError('Export is not a regular file.');
      }
    } finally {
      calloc.free(fileInfo);
    }
  }

  static void _setNormalizedTime(int handle) {
    final timestamp = calloc<_WindowsFileTime>();
    try {
      final ticks =
          ToolboxCryptoPrivateExport
                  .normalizedTimestamp
                  .millisecondsSinceEpoch *
              10000 +
          _windowsEpochToUnixEpoch100Nanoseconds;
      timestamp.ref
        ..lowDateTime = ticks & 0xffffffff
        ..highDateTime = ticks >> 32;
      if (_setFileTime(handle, timestamp, timestamp, timestamp) == 0) {
        throw StateError('SetFileTime failed.');
      }
    } finally {
      calloc.free(timestamp);
    }
  }
}
