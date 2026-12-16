import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/encoding/bounded_hex.dart';
import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import '../../../../services/crypto_native/crypto_native.dart';
import 'stego_local_index_base.dart';
import 'stego_local_index_contracts.dart';

@internal
mixin StegoLocalIndexUtilities on StegoLocalIndexBase {
  Uint8List stegoIndexParseFingerprint(String sha256Hex, int byteLength) {
    if (byteLength <= 0 || byteLength > stegoIndexMaxGeneration) {
      throw const ToolboxStegoLocalIndexException(
        ToolboxStegoLocalIndexError.invalidInput,
        'Carrier fingerprint input is invalid.',
      );
    }
    final digest = tryDecodeBoundedHex(
      sha256Hex,
      maximumDecodedBytes: 32,
      exactDecodedBytes: 32,
      letterCase: BoundedHexCase.lowercase,
    );
    if (digest == null) {
      throw const ToolboxStegoLocalIndexException(
        ToolboxStegoLocalIndexError.invalidInput,
        'Carrier fingerprint input is invalid.',
      );
    }
    final result = Uint8List(8 + digest.length);
    ByteData.sublistView(result).setUint64(0, byteLength, Endian.big);
    result.setRange(8, result.length, digest);
    stegoIndexWipe(digest);
    return result;
  }

  Uint8List stegoIndexCarrierToken(Uint8List tokenKey, Uint8List fingerprint) {
    final message =
        Uint8List(stegoIndexTokenMessageDomain.length + fingerprint.length)
          ..setRange(
            0,
            stegoIndexTokenMessageDomain.length,
            stegoIndexTokenMessageDomain,
          )
          ..setRange(
            stegoIndexTokenMessageDomain.length,
            stegoIndexTokenMessageDomain.length + fingerprint.length,
            fingerprint,
          );
    try {
      return CryptoNative.hmac(
        algorithm: CryptoNativeHmacAlgorithm.sha256,
        key: tokenKey,
        input: message,
      );
    } finally {
      stegoIndexWipe(message);
    }
  }

  Uint8List stegoIndexDeriveKey(Uint8List masterKey, String domain) {
    final message = Uint8List.fromList(utf8.encode(domain));
    try {
      return CryptoNative.hmac(
        algorithm: CryptoNativeHmacAlgorithm.sha256,
        key: masterKey,
        input: message,
      );
    } finally {
      stegoIndexWipe(message);
    }
  }

  void stegoIndexValidateEntries(List<Uint8List> entries) {
    if (entries.length > stegoIndexMaxEntries) {
      throw const ToolboxStegoLocalIndexException(
        ToolboxStegoLocalIndexError.resourceLimit,
        'Local recognition index entry limit was exceeded.',
      );
    }
    for (var index = 0; index < entries.length; index++) {
      if (entries[index].length != stegoIndexTokenBytes) {
        throw stegoIndexCorrupt();
      }
      for (var other = 0; other < index; other++) {
        if (stegoIndexConstantTimeEquals(entries[index], entries[other])) {
          throw stegoIndexCorrupt();
        }
      }
    }
  }

  bool stegoIndexEntryListsEqual(List<Uint8List> left, List<Uint8List> right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index++) {
      if (left[index].length != right[index].length) {
        return false;
      }
      for (var byte = 0; byte < left[index].length; byte++) {
        difference |= left[index][byte] ^ right[index][byte];
      }
    }
    return difference == 0;
  }

  bool stegoIndexConstantTimeEquals(List<int> left, List<int> right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index++) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }

  bool stegoIndexConstantTimeNullableEquals(Uint8List? left, Uint8List right) =>
      left != null && stegoIndexConstantTimeEquals(left, right);

  bool stegoIndexAllZero(Uint8List source, int start, int end) {
    if (start < 0 || end < start || end > source.length) {
      return false;
    }
    var difference = 0;
    for (var index = start; index < end; index++) {
      difference |= source[index];
    }
    return difference == 0;
  }

  bool stegoIndexRangeEquals(Uint8List source, int offset, Uint8List expected) {
    if (offset < 0 || offset + expected.length > source.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < expected.length; index++) {
      difference |= source[offset + index] ^ expected[index];
    }
    return difference == 0;
  }

  Uint8List stegoIndexRandomBytes(int length) {
    final result = Uint8List(length);
    do {
      for (var index = 0; index < result.length; index++) {
        result[index] = stegoIndexSecureRandom.nextInt(256);
      }
    } while (result.every((byte) => byte == 0));
    return result;
  }

  String stegoIndexHex(Uint8List bytes) {
    final result = encodeLowerHex(bytes);
    stegoIndexWipe(bytes);
    return result;
  }

  File stegoIndexSlotFile(Directory directory, int slot) => File(
    path.join(
      directory.path,
      slot == 0 ? stegoIndexSlotAFileName : stegoIndexSlotBFileName,
    ),
  );

  ToolboxStegoLocalIndexException stegoIndexCorrupt() =>
      const ToolboxStegoLocalIndexException(
        ToolboxStegoLocalIndexError.corrupt,
        'Local recognition index is corrupt or failed authentication.',
      );

  ToolboxStegoLocalIndexException stegoIndexUnavailable() =>
      const ToolboxStegoLocalIndexException(
        ToolboxStegoLocalIndexError.unavailable,
        'Local recognition storage is unavailable.',
      );

  ToolboxStegoLocalIndexException stegoIndexWriteFailed() =>
      const ToolboxStegoLocalIndexException(
        ToolboxStegoLocalIndexError.writeFailed,
        'Local recognition index transaction failed verification.',
      );

  void stegoIndexWipe(Uint8List? bytes) {
    wipeSensitiveListBestEffort(bytes);
  }
}

final class StegoIndexProtectedStoreBudgetExhaustedBeforeStart
    implements Exception {}

final class StegoIndexProtectedStoreCallBudget {
  StegoIndexProtectedStoreCallBudget(this.limit)
    : _stopwatch = Stopwatch()..start();

  static const int _maximumReconciliationReserveMicros = 500000;

  final Duration limit;
  final Stopwatch _stopwatch;

  Duration get remaining => limit - _stopwatch.elapsed;

  Duration get reconciliationReserve {
    final remainingMicros = remaining.inMicroseconds;
    if (remainingMicros <= 1) {
      return Duration.zero;
    }
    return Duration(
      microseconds: math.min(
        _maximumReconciliationReserveMicros,
        remainingMicros ~/ 4,
      ),
    );
  }

  Future<T> run<T>(
    Future<T> Function() operation, {
    Duration reserveAfter = Duration.zero,
  }) {
    final allowed = remaining - reserveAfter;
    if (allowed <= Duration.zero) {
      return Future<T>.error(
        StegoIndexProtectedStoreBudgetExhaustedBeforeStart(),
      );
    }
    return operation().timeout(allowed);
  }
}

enum StegoIndexProtectedStoreWriteResult {
  written,
  conflict,
  indeterminate,
  unavailable,
}

final class StegoIndexProtectedStoreRead {
  const StegoIndexProtectedStoreRead._({
    required this.rawBytes,
    required this.masterKey,
  });

  const StegoIndexProtectedStoreRead.missing()
    : this._(rawBytes: null, masterKey: null);

  StegoIndexProtectedStoreRead.found(this.rawBytes, this.masterKey);

  final Uint8List? rawBytes;
  final Uint8List? masterKey;

  void wipe() {
    wipeSensitiveListBestEffort(rawBytes);
    wipeSensitiveListBestEffort(masterKey);
  }
}

final class StegoIndexSnapshot {
  StegoIndexSnapshot({
    required this.slot,
    required this.generation,
    required this.entries,
  });

  final int slot;
  final int generation;
  final List<Uint8List> entries;

  void wipe() {
    for (final entry in entries) {
      wipeSensitiveListBestEffort(entry);
    }
    entries.clear();
  }
}
