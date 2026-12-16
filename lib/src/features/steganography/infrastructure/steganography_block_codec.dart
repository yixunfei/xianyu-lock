import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';
import 'steganography_binary_codec.dart';
import 'steganography_wire_format.dart';

/// Frames one AEAD-authenticated steganography payload envelope.
///
/// The trailing digest is a public, unkeyed format checksum. It detects
/// accidental corruption and rejects malformed framing early, but it does not
/// authenticate the block. Payload authenticity is provided only by the AEAD
/// envelope carried inside this block.
final class SteganographyBlockCodec {
  const SteganographyBlockCodec();

  static final List<int> _magic = ascii.encode(
    SteganographyWireFormat.blockMagic,
  );
  static const int magicLength = 4;
  static const int currentVersion = SteganographyWireFormat.blockVersion;
  static const int headerLength = magicLength + 1 + 1 + 4;
  static const int formatChecksumLength = 16;
  static const int maximumBodyBytes =
      SteganographyLimits.maxTailCarrierBytes -
      headerLength -
      formatChecksumLength;

  Uint8List encode(Uint8List bodyBytes) {
    _validateBodyLength(bodyBytes.length);
    final lengthBytes = encodeUint32BigEndian(bodyBytes.length);
    final prefixLength = headerLength + bodyBytes.length;
    final block = Uint8List(prefixLength + formatChecksumLength);
    var offset = 0;
    block.setRange(offset, offset + _magic.length, _magic);
    offset += _magic.length;
    block[offset++] = currentVersion;
    block[offset++] = SteganographyWireFormat.blockFlags;
    block.setRange(offset, offset + lengthBytes.length, lengthBytes);
    offset += lengthBytes.length;
    block.setRange(offset, offset + bodyBytes.length, bodyBytes);
    final prefix = Uint8List.sublistView(block, 0, prefixLength);
    block.setRange(prefixLength, block.length, _formatChecksum(prefix));
    return block;
  }

  Uint8List bodyBytesView(Uint8List block) {
    if (!startsWithBytes(block, _magic)) {
      throw const ToolboxSteganographyException(
        'Hidden payload header is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return _checkedBodyBytesView(block);
  }

  Uint8List _checkedBodyBytesView(Uint8List block) {
    if (block.length < headerLength + formatChecksumLength) {
      throw const ToolboxSteganographyException(
        'Hidden payload header is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    if (block[magicLength] != currentVersion ||
        block[magicLength + 1] != SteganographyWireFormat.blockFlags) {
      throw const ToolboxSteganographyException(
        'Unsupported hidden payload block version.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final bodyLength = readUint32BigEndian(block, magicLength + 2);
    final bodyOffset = headerLength;
    final checksumOffset = bodyOffset + bodyLength;
    if (bodyLength <= 0 ||
        bodyLength > maximumBodyBytes ||
        checksumOffset + formatChecksumLength != block.length) {
      throw const ToolboxSteganographyException(
        'Hidden payload length is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final prefix = Uint8List.sublistView(block, 0, checksumOffset);
    final expectedChecksum = _formatChecksum(prefix);
    final actualChecksum = Uint8List.sublistView(block, checksumOffset);
    if (!constantTimeBytesEqual(actualChecksum, expectedChecksum)) {
      throw const ToolboxSteganographyException(
        'Hidden payload format checksum failed.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return Uint8List.sublistView(block, bodyOffset, checksumOffset);
  }

  Uint8List _formatChecksum(Uint8List prefixBytes) {
    final output = _BlockDigestSink();
    final input = sha256.startChunkedConversion(output);
    input.add(utf8.encode(SteganographyWireFormat.blockChecksumDomain));
    input.add(const <int>[0]);
    input.add(prefixBytes);
    input.close();
    return Uint8List.fromList(
      output.value.bytes.sublist(0, formatChecksumLength),
    );
  }

  void _validateBodyLength(int bodyLength) {
    if (bodyLength <= 0 || bodyLength > maximumBodyBytes) {
      throw const ToolboxSteganographyException(
        'Hidden payload body exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }
}

final class _BlockDigestSink implements Sink<Digest> {
  late Digest value;

  @override
  void add(Digest data) => value = data;

  @override
  void close() {}
}
