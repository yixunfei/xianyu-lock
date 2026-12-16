import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:meta/meta.dart';

import 'stego_local_index_base.dart';
import 'stego_local_index_filesystem.dart';
import 'stego_local_index_utilities.dart';

@internal
mixin StegoLocalIndexProtectedStore on StegoLocalIndexFilesystem {
  Future<Uint8List?> stegoIndexLoadExistingKey() async {
    final budget = StegoIndexProtectedStoreCallBudget(
      stegoIndexProtectedStoreCallBudget,
    );
    final read = await stegoIndexReadProtectedMasterKey(budget);
    try {
      final key = read.masterKey;
      return key == null ? null : Uint8List.fromList(key);
    } finally {
      read.wipe();
    }
  }

  Future<Uint8List> stegoIndexLoadOrCreateKey(Directory directory) async {
    final budget = StegoIndexProtectedStoreCallBudget(
      stegoIndexProtectedStoreCallBudget,
    );
    for (
      var attempt = 0;
      attempt < stegoIndexProtectedMaxCasAttempts;
      attempt++
    ) {
      final read = await stegoIndexReadProtectedMasterKey(budget);
      Uint8List? candidateKey;
      Uint8List? candidateRecord;
      try {
        if (read.masterKey != null) {
          return Uint8List.fromList(read.masterKey!);
        }
        if (await stegoIndexHasSlot(directory)) {
          throw stegoIndexCorrupt();
        }
        candidateKey = stegoIndexRandomBytes(stegoIndexKeyBytes);
        candidateRecord = stegoIndexEncodeProtectedMasterKey(candidateKey);
        var writeResult = await stegoIndexCompareAndWriteProtectedRecord(
          budget: budget,
          expected: read.rawBytes,
          value: candidateRecord,
        );
        if (writeResult == StegoIndexProtectedStoreWriteResult.indeterminate) {
          writeResult = await stegoIndexReconcileProtectedWrite(
            budget: budget,
            candidateRecord: candidateRecord,
          );
        }
        if (writeResult == StegoIndexProtectedStoreWriteResult.written) {
          final result = candidateKey;
          candidateKey = null;
          return result;
        }
        if (writeResult == StegoIndexProtectedStoreWriteResult.unavailable ||
            writeResult == StegoIndexProtectedStoreWriteResult.indeterminate) {
          throw stegoIndexUnavailable();
        }
      } finally {
        read.wipe();
        stegoIndexWipe(candidateRecord);
        stegoIndexWipe(candidateKey);
      }
    }
    throw stegoIndexUnavailable();
  }

  Future<bool> stegoIndexClearProtectedMasterKey() async {
    final budget = StegoIndexProtectedStoreCallBudget(
      stegoIndexProtectedStoreCallBudget,
    );
    var removedSensitiveState = false;
    // Windows retains current and previous A/B values, so two distinct CAS
    // tombstones are required to evict an active key from both slots.
    for (var round = 0; round < 2; round++) {
      var completed = false;
      for (
        var attempt = 0;
        attempt < stegoIndexProtectedMaxCasAttempts;
        attempt++
      ) {
        final raw = await stegoIndexReadProtectedRawRecord(budget);
        Uint8List? tombstone;
        try {
          if (raw == null) {
            return removedSensitiveState;
          }
          if (round == 0 && stegoIndexProtectedRecordHasSensitiveState(raw)) {
            removedSensitiveState = true;
          }
          tombstone = stegoIndexEncodeProtectedMasterKey(null);
          var writeResult = await stegoIndexCompareAndWriteProtectedRecord(
            budget: budget,
            expected: raw,
            value: tombstone,
          );
          if (writeResult ==
              StegoIndexProtectedStoreWriteResult.indeterminate) {
            writeResult = await stegoIndexReconcileProtectedWrite(
              budget: budget,
              candidateRecord: tombstone,
            );
          }
          if (writeResult == StegoIndexProtectedStoreWriteResult.written) {
            completed = true;
            break;
          }
          if (writeResult == StegoIndexProtectedStoreWriteResult.unavailable ||
              writeResult ==
                  StegoIndexProtectedStoreWriteResult.indeterminate) {
            throw stegoIndexUnavailable();
          }
        } finally {
          stegoIndexWipe(raw);
          stegoIndexWipe(tombstone);
        }
      }
      if (!completed) {
        throw stegoIndexUnavailable();
      }
    }
    return removedSensitiveState;
  }

  Future<StegoIndexProtectedStoreRead> stegoIndexReadProtectedMasterKey(
    StegoIndexProtectedStoreCallBudget budget,
  ) async {
    final raw = await stegoIndexReadProtectedRawRecord(budget);
    if (raw == null) {
      return const StegoIndexProtectedStoreRead.missing();
    }
    if (raw.length != stegoIndexProtectedRecordBytes) {
      stegoIndexWipe(raw);
      throw stegoIndexUnavailable();
    }
    try {
      return StegoIndexProtectedStoreRead.found(
        raw,
        stegoIndexDecodeProtectedMasterKey(raw),
      );
    } on Object {
      stegoIndexWipe(raw);
      throw stegoIndexUnavailable();
    }
  }

  Future<Uint8List?> stegoIndexReadProtectedRawRecord(
    StegoIndexProtectedStoreCallBudget budget,
  ) async {
    Object? value;
    try {
      value = await budget.run(
        () => stegoIndexProtectedStoreChannel.invokeMethod<Object?>(
          'read',
          <String, Object>{'storageKey': stegoIndexProtectedStorageKey},
        ),
      );
    } on MissingPluginException {
      throw stegoIndexUnavailable();
    } on PlatformException {
      throw stegoIndexUnavailable();
    } on TimeoutException {
      throw stegoIndexUnavailable();
    } on Object {
      throw stegoIndexUnavailable();
    }
    if (value == null) {
      return null;
    }
    if (value is! Uint8List) {
      throw stegoIndexUnavailable();
    }
    try {
      if (value.length > stegoIndexProtectedMaxChannelBytes) {
        throw stegoIndexUnavailable();
      }
      return Uint8List.fromList(value);
    } finally {
      stegoIndexWipe(value);
    }
  }

  Future<StegoIndexProtectedStoreWriteResult>
  stegoIndexCompareAndWriteProtectedRecord({
    required StegoIndexProtectedStoreCallBudget budget,
    required Uint8List? expected,
    required Uint8List value,
  }) async {
    if (value.length != stegoIndexProtectedRecordBytes ||
        value.length > stegoIndexProtectedMaxChannelBytes ||
        (expected != null &&
            expected.length > stegoIndexProtectedMaxChannelBytes)) {
      return StegoIndexProtectedStoreWriteResult.unavailable;
    }
    var invocationStarted = false;
    try {
      final result = await budget.run(() {
        invocationStarted = true;
        return stegoIndexProtectedStoreChannel.invokeMethod<Object?>(
          'compareAndWrite',
          <String, Object?>{
            'storageKey': stegoIndexProtectedStorageKey,
            'expectedPresent': expected != null,
            'expectedBytes': expected,
            'valueBytes': value,
          },
        );
      }, reserveAfter: budget.reconciliationReserve);
      return switch (result) {
        'written' => StegoIndexProtectedStoreWriteResult.written,
        'conflict' => StegoIndexProtectedStoreWriteResult.conflict,
        _ => StegoIndexProtectedStoreWriteResult.indeterminate,
      };
    } on StegoIndexProtectedStoreBudgetExhaustedBeforeStart {
      return StegoIndexProtectedStoreWriteResult.unavailable;
    } on MissingPluginException {
      return StegoIndexProtectedStoreWriteResult.unavailable;
    } on TimeoutException {
      return invocationStarted
          ? StegoIndexProtectedStoreWriteResult.indeterminate
          : StegoIndexProtectedStoreWriteResult.unavailable;
    } on Object {
      return invocationStarted
          ? StegoIndexProtectedStoreWriteResult.indeterminate
          : StegoIndexProtectedStoreWriteResult.unavailable;
    }
  }

  Future<StegoIndexProtectedStoreWriteResult>
  stegoIndexReconcileProtectedWrite({
    required StegoIndexProtectedStoreCallBudget budget,
    required Uint8List candidateRecord,
  }) async {
    final read = await stegoIndexReadProtectedMasterKey(budget);
    try {
      return stegoIndexConstantTimeNullableEquals(
            read.rawBytes,
            candidateRecord,
          )
          ? StegoIndexProtectedStoreWriteResult.written
          : StegoIndexProtectedStoreWriteResult.conflict;
    } finally {
      read.wipe();
    }
  }

  Uint8List stegoIndexEncodeProtectedMasterKey(Uint8List? masterKey) {
    if (masterKey != null &&
        (masterKey.length != stegoIndexKeyBytes ||
            masterKey.every((byte) => byte == 0))) {
      throw stegoIndexCorrupt();
    }
    final result = Uint8List(stegoIndexProtectedRecordBytes);
    final data = ByteData.sublistView(result);
    result.setRange(0, 8, stegoIndexProtectedRecordMagic);
    data.setUint64(8, stegoIndexProtectedRecordVersion, Endian.big);
    result[16] = masterKey == null ? 0 : 1;
    final recordId = stegoIndexRandomBytes(32);
    try {
      result.setRange(32, 64, recordId);
    } finally {
      stegoIndexWipe(recordId);
    }
    if (masterKey != null) {
      result.setRange(64, 96, masterKey);
    }
    result.setRange(96, 128, stegoIndexProtectedRecordDomainDigest);
    return result;
  }

  Uint8List? stegoIndexDecodeProtectedMasterKey(Uint8List record) {
    if (record.length != stegoIndexProtectedRecordBytes ||
        !stegoIndexRangeEquals(record, 0, stegoIndexProtectedRecordMagic) ||
        ByteData.sublistView(record).getUint64(8, Endian.big) !=
            stegoIndexProtectedRecordVersion ||
        (record[16] != 0 && record[16] != 1) ||
        !stegoIndexAllZero(record, 17, 32) ||
        stegoIndexAllZero(record, 32, 64) ||
        !stegoIndexRangeEquals(
          record,
          96,
          stegoIndexProtectedRecordDomainDigest,
        ) ||
        !stegoIndexAllZero(record, 128, stegoIndexProtectedRecordBytes)) {
      throw const FormatException('Invalid protected master-key record.');
    }
    final active = record[16] == 1;
    if (active == stegoIndexAllZero(record, 64, 96)) {
      throw const FormatException('Invalid protected master-key state.');
    }
    return active ? Uint8List.fromList(record.sublist(64, 96)) : null;
  }

  bool stegoIndexProtectedRecordHasSensitiveState(Uint8List record) {
    if (record.length != stegoIndexProtectedRecordBytes) {
      return true;
    }
    Uint8List? key;
    try {
      key = stegoIndexDecodeProtectedMasterKey(record);
      return key != null;
    } on Object {
      return true;
    } finally {
      stegoIndexWipe(key);
    }
  }
}
