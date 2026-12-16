import 'dart:convert';
import 'dart:typed_data';

import '../domain/steganography_models.dart';
import 'steganography_block_codec.dart';
import 'steganography_wire_format.dart';

/// Opaque outer wrapper around the project crypto envelope.
///
/// Payload type and file metadata are deliberately framed inside the AEAD
/// plaintext or the crypto envelope's encrypted metadata. This wrapper has no
/// public type tags, names, media types, or metadata lengths.
final class SteganographyPayloadEnvelopeCodec {
  const SteganographyPayloadEnvelopeCodec({
    required this.maxCryptoEnvelopeBytes,
    required this.maxAdditionalAuthenticatedDataBytes,
  }) : assert(maxCryptoEnvelopeBytes > 0),
       assert(maxAdditionalAuthenticatedDataBytes > 0);

  static const int currentVersion = SteganographyWireFormat.payloadVersion;
  static const int maxMetadataUtf8Bytes = 4096;

  final int maxCryptoEnvelopeBytes;
  final int maxAdditionalAuthenticatedDataBytes;

  Uint8List encode({required Uint8List cryptoEnvelopeBytes}) {
    _validateCryptoEnvelopeLength(cryptoEnvelopeBytes.length);
    return Uint8List.fromList(cryptoEnvelopeBytes);
  }

  SteganographyDecodedPayloadEnvelope decode(Uint8List bodyBytes) {
    _validateCryptoEnvelopeLength(bodyBytes.length);
    return SteganographyDecodedPayloadEnvelope(
      payloadVersion: currentVersion,
      cryptoEnvelopeBytes: Uint8List.fromList(bodyBytes),
    );
  }

  /// A stable public AEAD context. Sensitive payload fields must not be added
  /// here because they are intentionally unavailable before authentication.
  Uint8List buildOpaqueAad() {
    final bytes = utf8.encode(SteganographyWireFormat.payloadAadDomain);
    if (bytes.length > maxAdditionalAuthenticatedDataBytes) {
      throw const ToolboxSteganographyException(
        'Hidden payload metadata is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return Uint8List.fromList(bytes);
  }

  int estimateSealedBlockLength({required int cryptoEnvelopeBytes}) {
    _validateCryptoEnvelopeLength(cryptoEnvelopeBytes);
    return SteganographyBlockCodec.headerLength +
        cryptoEnvelopeBytes +
        SteganographyBlockCodec.formatChecksumLength;
  }

  void validateMetadata(String? value, {required String errorMessage}) {
    if (value == null) return;
    try {
      _validatedUtf8Length(value, maxMetadataUtf8Bytes);
    } on ToolboxSteganographyException {
      throw ToolboxSteganographyException(
        errorMessage,
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  void _validateCryptoEnvelopeLength(int length) {
    if (length <= 0 || length > maxCryptoEnvelopeBytes) {
      throw const ToolboxSteganographyException(
        'Crypto envelope is too large.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }
}

final class SteganographyDecodedPayloadEnvelope {
  const SteganographyDecodedPayloadEnvelope({
    required this.payloadVersion,
    required this.cryptoEnvelopeBytes,
  });

  final int payloadVersion;
  final Uint8List cryptoEnvelopeBytes;

  ToolboxSteganographyPayloadKind? get payloadKind => null;
  String? get fileName => null;
  String? get mediaType => null;
}

int _validatedUtf8Length(String value, int maximumBytes) {
  if (value.length > maximumBytes) {
    throw const ToolboxSteganographyException(
      'Secret text exceeds the UTF-8 resource limit.',
    );
  }
  try {
    final length = utf8.encode(value).length;
    if (length > maximumBytes) {
      throw const ToolboxSteganographyException(
        'Secret text exceeds the UTF-8 resource limit.',
      );
    }
    return length;
  } on ArgumentError {
    throw const ToolboxSteganographyException(
      'Secret text contains invalid Unicode.',
    );
  }
}
