import 'dart:io';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import 'crypto_file_store_contracts.dart';
import 'crypto_transactional_writer_base.dart';

@internal
mixin CryptoTransactionalWriterValidation on CryptoTransactionalWriterBase {
  bool cryptoWriterIsSafeLeafName(
    String value, {
    int maximumUtf8Bytes = cryptoWriterMaximumTargetLeafUtf8Bytes,
  }) {
    if (value.isEmpty ||
        value == '.' ||
        value == '..' ||
        value.length > maximumUtf8Bytes ||
        value.endsWith(' ') ||
        value.endsWith('.')) {
      return false;
    }
    var utf8Bytes = 0;
    for (var index = 0; index < value.length; index += 1) {
      final codeUnit = value.codeUnitAt(index);
      if (cryptoWriterIsBlockedFileNameCodeUnit(codeUnit)) {
        return false;
      }
      if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
        if (index + 1 >= value.length) {
          return false;
        }
        final next = value.codeUnitAt(index + 1);
        if (next < 0xdc00 || next > 0xdfff) {
          return false;
        }
        utf8Bytes += 4;
        index += 1;
      } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
        return false;
      } else if (codeUnit <= 0x7f) {
        utf8Bytes += 1;
      } else if (codeUnit <= 0x7ff) {
        utf8Bytes += 2;
      } else {
        utf8Bytes += 3;
      }
      if (utf8Bytes > maximumUtf8Bytes) {
        return false;
      }
    }
    final dot = value.indexOf('.');
    final stem = (dot < 0 ? value : value.substring(0, dot)).toUpperCase();
    if (stem.endsWith(' ') ||
        stem == 'CON' ||
        stem == 'PRN' ||
        stem == 'AUX' ||
        stem == 'NUL' ||
        cryptoWriterWindowsReservedDeviceStem.hasMatch(stem)) {
      return false;
    }
    return true;
  }

  bool cryptoWriterIsBlockedFileNameCodeUnit(int codeUnit) {
    return codeUnit <= 0x1f ||
        (codeUnit >= 0x7f && codeUnit <= 0x9f) ||
        codeUnit == 0x22 ||
        codeUnit == 0x2a ||
        codeUnit == 0x2f ||
        codeUnit == 0x3a ||
        codeUnit == 0x3c ||
        codeUnit == 0x3e ||
        codeUnit == 0x3f ||
        codeUnit == 0x5c ||
        codeUnit == 0x7c ||
        cryptoWriterIsBidiControl(codeUnit);
  }

  bool cryptoWriterIsBidiControl(int codeUnit) {
    return codeUnit == 0x061c ||
        codeUnit == 0x200e ||
        codeUnit == 0x200f ||
        (codeUnit >= 0x202a && codeUnit <= 0x202e) ||
        (codeUnit >= 0x2066 && codeUnit <= 0x2069);
  }

  bool cryptoWriterIsSafeDirectorySegment(String value) {
    return value.length <= 128 && cryptoWriterIsSafeLeafName(value);
  }

  bool cryptoWriterIsSafeAbsoluteTargetPath(String value) {
    if (value.isEmpty ||
        value.length > cryptoWriterMaximumPathCodeUnits ||
        !path.isAbsolute(value) ||
        (Platform.isWindows &&
            (value.startsWith('\\\\?\\') || value.startsWith('\\\\.\\'))) ||
        !cryptoWriterIsSafeLeafName(path.basename(value))) {
      return false;
    }
    final segments = value.split(cryptoWriterPathSeparatorPattern);
    for (final segment in segments) {
      if (segment == '.' || segment == '..') {
        return false;
      }
      if (Platform.isWindows &&
          segment.isNotEmpty &&
          !cryptoWriterWindowsDriveSegment.hasMatch(segment) &&
          !cryptoWriterIsSafeLeafName(segment)) {
        return false;
      }
    }
    return cryptoWriterHasSafePathUnicode(value);
  }

  bool cryptoWriterHasSafePathUnicode(String value) {
    for (var index = 0; index < value.length; index += 1) {
      final codeUnit = value.codeUnitAt(index);
      if (codeUnit <= 0x1f ||
          (codeUnit >= 0x7f && codeUnit <= 0x9f) ||
          cryptoWriterIsBidiControl(codeUnit)) {
        return false;
      }
      if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
        if (index + 1 >= value.length) {
          return false;
        }
        final next = value.codeUnitAt(index + 1);
        if (next < 0xdc00 || next > 0xdfff) {
          return false;
        }
        index += 1;
      } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
        return false;
      }
    }
    return true;
  }

  Future<FileSystemEntityType> cryptoWriterTypeNoFollow(
    String value, {
    required ToolboxCryptoFileWriteError error,
    required String message,
  }) async {
    try {
      return await FileSystemEntity.type(value, followLinks: false);
    } on FileSystemException {
      throw ToolboxCryptoFileWriteException(error, message);
    }
  }
}
