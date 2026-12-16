import 'dart:io';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import 'stego_local_index_base.dart';
import 'stego_local_index_contracts.dart';
import 'stego_local_index_protected_store.dart';
import 'stego_local_index_utilities.dart';

@internal
mixin StegoLocalIndexSnapshotTransaction on StegoLocalIndexProtectedStore {
  Future<StegoIndexSnapshot?> stegoIndexLoadCurrentSnapshot(
    Directory directory,
    Uint8List aesKey,
  ) async {
    final candidates = <StegoIndexSnapshot>[];
    var present = 0;
    for (var slot = 0; slot < 2; slot++) {
      final file = stegoIndexSlotFile(directory, slot);
      final type = await FileSystemEntity.type(file.path, followLinks: false);
      if (type == FileSystemEntityType.notFound) {
        continue;
      }
      present++;
      if (type != FileSystemEntityType.file) {
        continue;
      }
      try {
        final encoded = await stegoIndexReadBounded(file);
        try {
          candidates.add(
            stegoIndexDecodeSlot(encoded, aesKey, expectedSlot: slot),
          );
        } finally {
          stegoIndexWipe(encoded);
        }
      } on ToolboxStegoLocalIndexException {
        // A second authenticated slot can recover an interrupted/corrupt write.
      }
    }
    if (candidates.isEmpty) {
      if (present == 0) {
        return null;
      }
      throw stegoIndexCorrupt();
    }
    if (candidates.length == 2) {
      final difference = (candidates[0].generation - candidates[1].generation)
          .abs();
      if (difference != 1) {
        for (final candidate in candidates) {
          candidate.wipe();
        }
        throw stegoIndexCorrupt();
      }
    }
    candidates.sort((a, b) => b.generation.compareTo(a.generation));
    final current = candidates.removeAt(0);
    for (final stale in candidates) {
      stale.wipe();
    }
    return current;
  }

  Uint8List stegoIndexEncodeSlot({
    required int slot,
    required int generation,
    required List<Uint8List> entries,
    required Uint8List aesKey,
  }) {
    stegoIndexValidateEntries(entries);
    // Fixed-size plaintext hides the token count from the encrypted slot size.
    final payload = Uint8List(stegoIndexPayloadBytes);
    final payloadData = ByteData.sublistView(payload);
    payloadData.setUint64(0, generation, Endian.big);
    payloadData.setUint16(8, entries.length, Endian.big);
    var offset = 10;
    for (final entry in entries) {
      payload.setRange(offset, offset + stegoIndexTokenBytes, entry);
      offset += stegoIndexTokenBytes;
    }
    final nonce = stegoIndexRandomBytes(stegoIndexNonceBytes);
    final cipherLength = payload.length + (stegoIndexTagBits ~/ 8);
    final header = Uint8List(stegoIndexHeaderBytes);
    header.setRange(0, stegoIndexMagic.length, stegoIndexMagic);
    header[stegoIndexMagic.length] = slot;
    final headerData = ByteData.sublistView(header);
    headerData.setUint64(9, generation, Endian.big);
    header.setRange(17, 17 + nonce.length, nonce);
    headerData.setUint16(29, cipherLength, Endian.big);
    Uint8List? cipherText;
    try {
      cipherText = CryptoNative.processAead(
        algorithm: CryptoNativeAeadAlgorithm.aes256Gcm,
        encrypt: true,
        key: aesKey,
        nonce: nonce,
        associatedData: header,
        input: payload,
      );
      if (cipherText.length != cipherLength) {
        throw stegoIndexWriteFailed();
      }
      final encoded = Uint8List(header.length + cipherText.length)
        ..setRange(0, header.length, header)
        ..setRange(
          header.length,
          header.length + cipherText.length,
          cipherText,
        );
      if (encoded.length > stegoIndexMaxFileBytes) {
        stegoIndexWipe(encoded);
        throw const ToolboxStegoLocalIndexException(
          ToolboxStegoLocalIndexError.resourceLimit,
          'Local recognition index exceeds its size limit.',
        );
      }
      return encoded;
    } finally {
      stegoIndexWipe(cipherText);
      stegoIndexWipe(payload);
      stegoIndexWipe(nonce);
      stegoIndexWipe(header);
    }
  }

  StegoIndexSnapshot stegoIndexDecodeSlot(
    Uint8List encoded,
    Uint8List aesKey, {
    required int expectedSlot,
  }) {
    if (encoded.length < stegoIndexHeaderBytes + 16 ||
        encoded.length > stegoIndexMaxFileBytes ||
        !stegoIndexRangeEquals(encoded, 0, stegoIndexMagic)) {
      throw stegoIndexCorrupt();
    }
    final slot = encoded[8];
    final data = ByteData.sublistView(encoded);
    final generation = data.getUint64(9, Endian.big);
    final cipherLength = data.getUint16(29, Endian.big);
    if (slot != expectedSlot ||
        slot < 0 ||
        slot > 1 ||
        generation <= 0 ||
        generation > stegoIndexMaxGeneration ||
        generation.isOdd != (slot == 0) ||
        cipherLength < 26 ||
        encoded.length != stegoIndexHeaderBytes + cipherLength) {
      throw stegoIndexCorrupt();
    }
    final header = Uint8List.fromList(
      encoded.sublist(0, stegoIndexHeaderBytes),
    );
    final nonce = Uint8List.fromList(encoded.sublist(17, 29));
    final cipherText = Uint8List.fromList(
      encoded.sublist(stegoIndexHeaderBytes),
    );
    Uint8List? payload;
    final entries = <Uint8List>[];
    try {
      try {
        payload = CryptoNative.processAead(
          algorithm: CryptoNativeAeadAlgorithm.aes256Gcm,
          encrypt: false,
          key: aesKey,
          nonce: nonce,
          associatedData: header,
          input: cipherText,
        );
      } on Object {
        throw stegoIndexCorrupt();
      }
      if (payload.length != stegoIndexPayloadBytes) {
        throw stegoIndexCorrupt();
      }
      final payloadData = ByteData.sublistView(payload);
      final repeatedGeneration = payloadData.getUint64(0, Endian.big);
      final count = payloadData.getUint16(8, Endian.big);
      if (repeatedGeneration != generation ||
          count == 0 ||
          count > stegoIndexMaxEntries ||
          payload.length != stegoIndexPayloadBytes) {
        throw stegoIndexCorrupt();
      }
      var offset = 10;
      for (var index = 0; index < count; index++) {
        final token = Uint8List.fromList(
          payload.sublist(offset, offset + stegoIndexTokenBytes),
        );
        if (entries.any(
          (entry) => stegoIndexConstantTimeEquals(entry, token),
        )) {
          stegoIndexWipe(token);
          throw stegoIndexCorrupt();
        }
        entries.add(token);
        offset += stegoIndexTokenBytes;
      }
      for (var index = offset; index < payload.length; index++) {
        if (payload[index] != 0) {
          throw stegoIndexCorrupt();
        }
      }
      return StegoIndexSnapshot(
        slot: slot,
        generation: generation,
        entries: entries,
      );
    } catch (_) {
      for (final entry in entries) {
        stegoIndexWipe(entry);
      }
      rethrow;
    } finally {
      stegoIndexWipe(payload);
      stegoIndexWipe(cipherText);
      stegoIndexWipe(nonce);
      stegoIndexWipe(header);
    }
  }

  Future<void> stegoIndexWriteSlotTransaction({
    required Directory directory,
    required File target,
    required Uint8List encoded,
    required Uint8List aesKey,
    required int expectedSlot,
    required int expectedGeneration,
    required List<Uint8List> expectedEntries,
  }) async {
    File? pending;
    try {
      pending = await stegoIndexNewPendingFile(directory, kind: 'index');
      await stegoIndexWriteExclusive(pending, encoded);
      await Future<void>.sync(
        () => afterPendingWriteForTesting?.call(pending!),
      );
      await stegoIndexVerifySlotFile(
        file: pending,
        aesKey: aesKey,
        expectedSlot: expectedSlot,
        expectedGeneration: expectedGeneration,
        expectedEntries: expectedEntries,
      );
      await stegoIndexReplaceInactiveSlot(pending, target);
      pending = null;
      await stegoIndexVerifySlotFile(
        file: target,
        aesKey: aesKey,
        expectedSlot: expectedSlot,
        expectedGeneration: expectedGeneration,
        expectedEntries: expectedEntries,
      );
    } on ToolboxStegoLocalIndexException {
      rethrow;
    } on FileSystemException {
      throw stegoIndexWriteFailed();
    } finally {
      if (pending != null) {
        await stegoIndexDeleteRegularFileBestEffort(pending);
      }
    }
  }

  Future<void> stegoIndexVerifySlotFile({
    required File file,
    required Uint8List aesKey,
    required int expectedSlot,
    required int expectedGeneration,
    required List<Uint8List> expectedEntries,
  }) async {
    final persisted = await stegoIndexReadBounded(file);
    StegoIndexSnapshot? decoded;
    try {
      decoded = stegoIndexDecodeSlot(
        persisted,
        aesKey,
        expectedSlot: expectedSlot,
      );
      if (decoded.generation != expectedGeneration ||
          !stegoIndexEntryListsEqual(decoded.entries, expectedEntries)) {
        throw stegoIndexWriteFailed();
      }
    } finally {
      decoded?.wipe();
      stegoIndexWipe(persisted);
    }
  }

  Future<void> stegoIndexReplaceInactiveSlot(File pending, File target) async {
    final targetType = await FileSystemEntity.type(
      target.path,
      followLinks: false,
    );
    if (targetType != FileSystemEntityType.notFound &&
        targetType != FileSystemEntityType.file) {
      throw stegoIndexCorrupt();
    }
    try {
      await pending.rename(target.path);
      return;
    } on FileSystemException {
      if (targetType != FileSystemEntityType.file) {
        rethrow;
      }
    }
    final currentType = await FileSystemEntity.type(
      target.path,
      followLinks: false,
    );
    if (currentType != FileSystemEntityType.file) {
      throw stegoIndexCorrupt();
    }
    await target.delete();
    await pending.rename(target.path);
  }
}
