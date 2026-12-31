import '../../../core/encoding/plaintext_utf8.dart';

import 'dart:convert';

import 'package:flutter/foundation.dart';

import '../../../core/encoding/canonical_base64.dart';
import '../../../core/security/sensitive_bytes.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../application/dense_text_service.dart';
import '../domain/dense_text_crypto_options.dart';
import '../domain/dense_text_models.dart';
import 'dense_text_codec.dart';
import 'dense_text_envelope.dart';

final class NativeDenseTextService implements DenseTextService {
  const NativeDenseTextService();

  @override
  Future<DenseTextResult> transform({
    required DenseTextOperation operation,
    required String input,
    required String cover,
    required DenseTextEncoding encoding,
    CryptoNativeCredentialHandle? credential,
    DenseTextCryptoOptions options = const DenseTextCryptoOptions(),
  }) async {
    DenseTextLimits.textBytes(input, operation.maximumInputBytes);
    if (!operation.extracts && encoding == DenseTextEncoding.invisible) {
      DenseTextCodec.validateCover(cover);
    }
    if (operation.needsCredential && credential == null) {
      throw const DenseTextException(DenseTextFailure.empty);
    }
    final request = _DenseTextRequest(
      operation,
      input,
      cover,
      encoding,
      options,
    );
    // The caller owns the duplicated handle until the worker has exited.
    // No password bytes or finalizer ownership are transferred.
    if (!operation.needsCredential) return compute(_transformPublic, request);
    final lease = credential!.duplicate();
    try {
      if (operation.extracts) {
        return await compute(_openProtected, (request, lease));
      }
      final plaintext = utf8.encode(input);
      try {
        final envelope = await compute(_sealProtected, (
          plaintext,
          lease,
          options,
        ));
        final publicRequest = _DenseTextRequest(
          operation,
          '',
          cover,
          encoding,
          options,
        );
        return await compute(_encodeCarrier, (
          publicRequest,
          envelope,
          plaintext.length,
        ));
      } finally {
        wipeSensitiveBytes(plaintext);
      }
    } on ToolboxCryptoAuthenticationException {
      throw const DenseTextException(DenseTextFailure.authentication);
    } on CryptoNativeException catch (error) {
      if (error.code == CryptoNative.authenticationFailedCode) {
        throw const DenseTextException(DenseTextFailure.authentication);
      }
      rethrow;
    } on FormatException {
      throw const DenseTextException(DenseTextFailure.malformed);
    } finally {
      lease.dispose();
    }
  }
}

DenseTextResult _openProtected(
  (_DenseTextRequest, CryptoNativeCredentialHandle) input,
) {
  final (request, lease) = input;
  return _extract(request, lease, DenseTextCodec.decode(request.input));
}

Uint8List _sealProtected(
  (Uint8List, CryptoNativeCredentialHandle, DenseTextCryptoOptions) input,
) {
  final (bytes, lease, options) = input;
  try {
    return DenseTextEnvelope.seal(bytes, lease, options: options);
  } finally {
    wipeSensitiveBytes(bytes);
  }
}

final class _DenseTextRequest {
  const _DenseTextRequest(
    this.operation,
    this.input,
    this.cover,
    this.encoding,
    this.options,
  );
  final DenseTextOperation operation;
  final String input;
  final String cover;
  final DenseTextEncoding encoding;
  final DenseTextCryptoOptions options;
}

DenseTextResult _transformPublic(_DenseTextRequest request) {
  try {
    if (request.operation.extracts) {
      return _extract(request, null, DenseTextCodec.decode(request.input));
    }
    canonicalBase64DecodedLength(
      request.input,
      maximumDecodedBytes: DenseTextLimits.envelopeBytes,
    );
    final envelope = base64Decode(request.input);
    DenseTextEnvelope.inspect(envelope);
    return _encodeCarrier((request, envelope, envelope.length));
  } on FormatException {
    throw const DenseTextException(DenseTextFailure.malformed);
  }
}

DenseTextResult _encodeCarrier((_DenseTextRequest, Uint8List, int) product) {
  final (request, envelope, payloadBytes) = product;
  final text = DenseTextCodec.encode(
    envelope,
    request.encoding,
    cover: request.cover,
  );
  return DenseTextResult(
    text: text,
    payloadBytes: payloadBytes,
    cipherBytes: envelope.length,
    outputBytes: DenseTextLimits.textBytes(text, DenseTextLimits.inputBytes),
    encoding: request.encoding,
    operation: request.operation,
  );
}

DenseTextResult _extract(
  _DenseTextRequest request,
  CryptoNativeCredentialHandle? credential,
  (Uint8List, DenseTextEncoding) decoded,
) {
  final (envelope, encoding) = decoded;
  final cost = DenseTextEnvelope.inspect(envelope);
  if (request.operation == DenseTextOperation.extractCiphertext) {
    final text = base64Encode(envelope);
    return DenseTextResult(
      text: text,
      payloadBytes: envelope.length,
      cipherBytes: envelope.length,
      outputBytes: text.length,
      encoding: encoding,
      operation: request.operation,
    );
  }
  // The UI reserves the maximum of the three admitted shared KDF profiles.
  final plaintext = DenseTextEnvelope.open(
    envelope,
    credential!,
    confirmedKdfCost: cost,
  );
  try {
    final text = decodePlaintextUtf8(plaintext);
    return DenseTextResult(
      text: text,
      payloadBytes: plaintext.length,
      cipherBytes: envelope.length,
      outputBytes: plaintext.length,
      encoding: encoding,
      operation: request.operation,
    );
  } finally {
    wipeSensitiveBytes(plaintext);
  }
}
