import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../core/security/sensitive_bytes.dart';
import 'cipher_vault_settings_repository.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

/// A bounded, two-slot store for non-secret application preferences.
///
/// Default KDF and security-strength selections are not secrets, but a torn or
/// redirected write can silently change the defaults used by later tools. The
/// store therefore keeps the last two complete generations, writes only the
/// inactive slot through an exclusive/non-truncating leaf, and adopts a slot
/// only after its complete binary envelope and SHA-256 checksum are verified.
///
/// The checksum detects corruption and torn writes; it is not an
/// authentication code. A process with the ability to rewrite application
/// storage can calculate a new checksum. Pure Dart also cannot close
/// hard-link, inode, parent-swap, or `openat2(O_NOFOLLOW)` races against a root
/// adversary. Platform protected storage and the app's explicit weak-setting
/// confirmations remain separate trust boundaries.
final class CipherVaultSettingsStore implements CipherVaultSettingsRepository {
  CipherVaultSettingsStore({
    Future<Directory> Function()? directoryProvider,
    String slotNamePrefix = 'cipher_vault_settings',
  }) : _directoryProvider = directoryProvider ?? getApplicationSupportDirectory,
       _slotAName = slotNamePrefix == _defaultSlotNamePrefix
           ? _defaultSlotAName
           : '$slotNamePrefix.a.cvs',
       _slotBName = slotNamePrefix == _defaultSlotNamePrefix
           ? _defaultSlotBName
           : '$slotNamePrefix.b.cvs' {
    if (!RegExp(r'^[a-z0-9_]{1,48}$').hasMatch(slotNamePrefix)) {
      throw ArgumentError.value(slotNamePrefix, 'slotNamePrefix');
    }
  }

  static const int maximumPayloadBytes = 32 * 1024;
  static const int maximumFileBytes =
      _headerBytes + maximumPayloadBytes + _digestBytes;
  static const int ioChunkBytes = 16 * 1024;
  static const int maximumGeneration = 0x1fffffffffffff;

  static const String _defaultSlotNamePrefix = 'cipher_vault_settings';
  static const String _defaultSlotAName = 'cipher_vault_settings.a.cvs';
  static const String _defaultSlotBName = 'cipher_vault_settings.b.cvs';

  static const int _formatVersion = 1;
  static const int _headerBytes = 22;
  static const int _digestBytes = 32;
  static final Uint8List _magic = Uint8List.fromList(ascii.encode('CVTSET01'));

  final Future<Directory> Function() _directoryProvider;
  final String _slotAName;
  final String _slotBName;
  Future<void> _writeTail = Future<void>.value();

  /// Returns the newest unambiguous, fully verified payload.
  ///
  /// Missing/corrupt individual slots are ignored. Equal generations with
  /// different authenticated envelopes are rejected as an ambiguous fork.
  @override
  Future<Map<String, Object?>?> read() async {
    await _writeTail;
    final directory = await _requireDirectory();
    final slots = await _readSlots(directory);
    final selected = _selectNewest(slots.$1, slots.$2);
    return selected == null
        ? null
        : Map<String, Object?>.unmodifiable(selected.payload);
  }

  /// Serializes a payload immediately, then queues its two-slot commit.
  ///
  /// Encoding before enqueueing prevents a caller from mutating a retained map
  /// while an earlier save is still in progress.
  @override
  Future<void> write(Map<String, Object?> payload) {
    final payloadBytes = _encodePayload(payload);
    final operation = _writeTail.then<void>((_) => _writeEncoded(payloadBytes));
    _writeTail = operation.then<void>(
      (_) {},
      onError: (Object _, StackTrace stackTrace) {},
    );
    return operation.whenComplete(() => _wipe(payloadBytes));
  }

  Future<void> _writeEncoded(Uint8List payloadBytes) async {
    final directory = await _requireDirectory();
    final slots = await _readSlots(directory);
    final current = _selectNewest(slots.$1, slots.$2);
    if (current != null && current.generation >= maximumGeneration) {
      throw const FileSystemException(
        'Cipher Vault settings generation is exhausted.',
      );
    }
    final generation = (current?.generation ?? 0) + 1;
    final targetName = current == null || identical(current, slots.$2)
        ? _slotAName
        : _slotBName;
    final target = File(path.join(directory.path, targetName));
    final encoded = _encodeEnvelope(
      generation: generation,
      payloadBytes: payloadBytes,
    );
    try {
      await _prepareAbsentLeaf(target);
      await target.create(exclusive: true);
      if (await FileSystemEntity.type(target.path, followLinks: false) !=
              FileSystemEntityType.file ||
          await target.length() != 0) {
        throw const FileSystemException(
          'Cipher Vault settings leaf changed after creation.',
        );
      }

      RandomAccessFile? handle;
      try {
        // Append is deliberately non-truncating. A create-to-open swap with a
        // non-empty victim is rejected before the first byte is written.
        handle = await target.open(mode: FileMode.append);
        final handleLength = await handle.length();
        final pathType = await FileSystemEntity.type(
          target.path,
          followLinks: false,
        );
        final pathLength = pathType == FileSystemEntityType.file
            ? await target.length()
            : -1;
        if (handleLength != 0 ||
            pathType != FileSystemEntityType.file ||
            pathLength != 0) {
          throw const FileSystemException(
            'Cipher Vault settings leaf changed before writing.',
          );
        }
        var offset = 0;
        while (offset < encoded.length) {
          final end = math.min(offset + ioChunkBytes, encoded.length);
          await handle.writeFrom(encoded, offset, end);
          offset = end;
        }
        await handle.flush();
        if (await handle.length() != encoded.length) {
          throw const FileSystemException(
            'Cipher Vault settings write length changed.',
          );
        }
        await handle.close();
        handle = null;
      } finally {
        await handle?.close();
      }

      final verified = await _readSlot(target);
      if (verified == null ||
          verified.generation != generation ||
          !_constantTimeEquals(verified.digest, _digestOfEnvelope(encoded))) {
        throw const FileSystemException(
          'Cipher Vault settings write could not be verified.',
        );
      }
    } finally {
      _wipe(encoded);
    }
  }

  Future<Directory> _requireDirectory() async {
    final provided = await _directoryProvider();
    final directory = provided.absolute;
    if (directory.path.isEmpty ||
        await FileSystemEntity.type(directory.path, followLinks: false) !=
            FileSystemEntityType.directory) {
      throw const FileSystemException(
        'Cipher Vault settings directory is invalid.',
      );
    }
    return directory;
  }

  Future<(_SettingsSlot?, _SettingsSlot?)> _readSlots(
    Directory directory,
  ) async {
    final first = await _readSlot(File(path.join(directory.path, _slotAName)));
    final second = await _readSlot(File(path.join(directory.path, _slotBName)));
    return (first, second);
  }

  _SettingsSlot? _selectNewest(_SettingsSlot? first, _SettingsSlot? second) {
    if (first == null) {
      return second;
    }
    if (second == null) {
      return first;
    }
    if (first.generation == second.generation) {
      if (!_constantTimeEquals(first.digest, second.digest)) {
        throw const FormatException(
          'Cipher Vault settings generations are ambiguous.',
        );
      }
      return first;
    }
    return first.generation > second.generation ? first : second;
  }

  Future<_SettingsSlot?> _readSlot(File file) async {
    Uint8List? bytes;
    RandomAccessFile? handle;
    try {
      if (await FileSystemEntity.type(file.path, followLinks: false) !=
          FileSystemEntityType.file) {
        return null;
      }
      final initialLength = await file.length();
      if (initialLength < _headerBytes + _digestBytes ||
          initialLength > maximumFileBytes) {
        return null;
      }
      handle = await file.open(mode: FileMode.read);
      if (await handle.length() != initialLength) {
        throw const FileSystemException(
          'Cipher Vault settings slot changed while opening.',
        );
      }
      bytes = Uint8List(initialLength);
      var offset = 0;
      while (offset < bytes.length) {
        final end = math.min(offset + ioChunkBytes, bytes.length);
        final read = await handle.readInto(bytes, offset, end);
        if (read <= 0) {
          throw const FileSystemException(
            'Cipher Vault settings slot ended unexpectedly.',
          );
        }
        offset += read;
      }
      if (await handle.length() != initialLength) {
        throw const FileSystemException(
          'Cipher Vault settings slot changed while reading.',
        );
      }
      await handle.close();
      handle = null;
      if (await FileSystemEntity.type(file.path, followLinks: false) !=
              FileSystemEntityType.file ||
          await file.length() != initialLength) {
        throw const FileSystemException(
          'Cipher Vault settings slot changed after reading.',
        );
      }
      return _decodeEnvelope(bytes);
    } on FormatException {
      return null;
    } finally {
      await handle?.close();
      _wipe(bytes);
    }
  }

  Future<void> _prepareAbsentLeaf(File target) async {
    final type = await FileSystemEntity.type(target.path, followLinks: false);
    switch (type) {
      case FileSystemEntityType.notFound:
        return;
      case FileSystemEntityType.file:
        await target.delete();
      case FileSystemEntityType.link:
        await Link(target.path).delete();
      case FileSystemEntityType.directory:
      case FileSystemEntityType.pipe:
      case FileSystemEntityType.unixDomainSock:
        throw const FileSystemException(
          'Cipher Vault settings leaf has an unsafe type.',
        );
    }
    if (await FileSystemEntity.type(target.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw const FileSystemException(
        'Cipher Vault settings leaf could not be replaced safely.',
      );
    }
  }

  static Uint8List _encodePayload(Map<String, Object?> payload) {
    final encoded = Uint8List.fromList(utf8.encode(jsonEncode(payload)));
    if (encoded.isEmpty || encoded.length > maximumPayloadBytes) {
      _wipe(encoded);
      throw const FormatException('Cipher Vault settings payload is invalid.');
    }
    return encoded;
  }

  static Uint8List _encodeEnvelope({
    required int generation,
    required Uint8List payloadBytes,
  }) {
    if (generation < 1 ||
        generation > maximumGeneration ||
        payloadBytes.isEmpty ||
        payloadBytes.length > maximumPayloadBytes) {
      throw const FormatException('Cipher Vault settings envelope is invalid.');
    }
    final output = Uint8List(_headerBytes + payloadBytes.length + _digestBytes);
    final data = ByteData.sublistView(output);
    output.setRange(0, _magic.length, _magic);
    data
      ..setUint16(8, _formatVersion, Endian.big)
      ..setUint64(10, generation, Endian.big)
      ..setUint32(18, payloadBytes.length, Endian.big);
    output.setRange(
      _headerBytes,
      _headerBytes + payloadBytes.length,
      payloadBytes,
    );
    final digest = crypto.sha256
        .convert(Uint8List.sublistView(output, 0, output.length - _digestBytes))
        .bytes;
    output.setRange(output.length - _digestBytes, output.length, digest);
    return output;
  }

  static _SettingsSlot _decodeEnvelope(Uint8List bytes) {
    if (bytes.length < _headerBytes + _digestBytes ||
        bytes.length > maximumFileBytes ||
        !_constantTimeEquals(
          Uint8List.sublistView(bytes, 0, _magic.length),
          _magic,
        )) {
      throw const FormatException('Cipher Vault settings envelope is invalid.');
    }
    final data = ByteData.sublistView(bytes);
    final generation = data.getUint64(10, Endian.big);
    final payloadLength = data.getUint32(18, Endian.big);
    if (data.getUint16(8, Endian.big) != _formatVersion ||
        generation < 1 ||
        generation > maximumGeneration ||
        payloadLength < 1 ||
        payloadLength > maximumPayloadBytes ||
        bytes.length != _headerBytes + payloadLength + _digestBytes) {
      throw const FormatException('Cipher Vault settings envelope is invalid.');
    }
    final digestOffset = bytes.length - _digestBytes;
    final expected = crypto.sha256
        .convert(Uint8List.sublistView(bytes, 0, digestOffset))
        .bytes;
    final actual = Uint8List.fromList(
      Uint8List.sublistView(bytes, digestOffset, bytes.length),
    );
    if (!_constantTimeEquals(expected, actual)) {
      _wipe(actual);
      throw const FormatException('Cipher Vault settings checksum is invalid.');
    }
    final payloadText = utf8.decode(
      Uint8List.sublistView(bytes, _headerBytes, digestOffset),
      allowMalformed: false,
    );
    final decoded = jsonDecode(payloadText);
    if (decoded is! Map<String, Object?>) {
      _wipe(actual);
      throw const FormatException('Cipher Vault settings payload is invalid.');
    }
    return _SettingsSlot(
      generation: generation,
      payload: Map<String, Object?>.unmodifiable(decoded),
      digest: actual,
    );
  }

  static Uint8List _digestOfEnvelope(Uint8List encoded) {
    return Uint8List.fromList(
      Uint8List.sublistView(
        encoded,
        encoded.length - _digestBytes,
        encoded.length,
      ),
    );
  }

  static bool _constantTimeEquals(List<int> left, List<int> right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index += 1) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }

  static void _wipe(Uint8List? bytes) {
    wipeSensitiveListBestEffort(bytes);
  }
}

final class _SettingsSlot {
  const _SettingsSlot({
    required this.generation,
    required this.payload,
    required this.digest,
  });

  final int generation;
  final Map<String, Object?> payload;
  final Uint8List digest;
}
