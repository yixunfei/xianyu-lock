import 'dart:typed_data';

import '../domain/steganography_models.dart';
import 'steganography_binary_codec.dart';
import 'steganography_wire_format.dart';

/// Framing that remains inside the payload AEAD ciphertext.
///
/// The outer steganography block deliberately contains only the opaque crypto
/// envelope. This prevents it from disclosing the payload kind, filename, or
/// media type before the credential has completed full authentication.
final class SteganographyPrivatePayloadCodec {
  const SteganographyPrivatePayloadCodec();

  static const int _headerLength = 8;
  static const int _reserved = 0;

  int sealedLength(int payloadBytes) {
    _validatePayloadBytes(payloadBytes);
    return _headerLength + payloadBytes;
  }

  Uint8List encode({
    required ToolboxSteganographyPayloadKind payloadKind,
    required Uint8List payloadBytes,
  }) {
    final length = sealedLength(payloadBytes.length);
    final output = Uint8List(length);
    output[0] = SteganographyWireFormat.payloadVersion;
    output[1] = payloadKind.formatCode;
    output[2] = _reserved;
    output[3] = _reserved;
    output.setRange(
      4,
      _headerLength,
      encodeUint32BigEndian(payloadBytes.length),
    );
    output.setRange(_headerLength, output.length, payloadBytes);
    return output;
  }

  SteganographyPrivatePayload decode(Uint8List sealedBytes) {
    if (sealedBytes.length < _headerLength ||
        sealedBytes[0] != SteganographyWireFormat.payloadVersion ||
        sealedBytes[2] != _reserved ||
        sealedBytes[3] != _reserved) {
      throw _invalid();
    }
    final payloadKind = switch (sealedBytes[1]) {
      1 => ToolboxSteganographyPayloadKind.text,
      2 => ToolboxSteganographyPayloadKind.file,
      _ => throw _invalid(),
    };
    final payloadLength = readUint32BigEndian(sealedBytes, 4);
    if (payloadLength <= 0 ||
        payloadLength != sealedBytes.length - _headerLength) {
      throw _invalid();
    }
    return SteganographyPrivatePayload(
      payloadKind: payloadKind,
      bytes: Uint8List.fromList(sealedBytes.sublist(_headerLength)),
    );
  }

  void _validatePayloadBytes(int length) {
    if (length <= 0 || length > 16 * 1024 * 1024) {
      throw const ToolboxSteganographyException(
        'Private payload exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  ToolboxSteganographyException _invalid() =>
      const ToolboxSteganographyException(
        'Authenticated private payload is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
}

final class SteganographyPrivatePayload {
  const SteganographyPrivatePayload({
    required this.payloadKind,
    required this.bytes,
  });

  final ToolboxSteganographyPayloadKind payloadKind;
  final Uint8List bytes;
}
