import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../core/security/sensitive_bytes.dart';
import '../domain/steganography_models.dart';
import 'position_sequences.dart';
import 'steganography_binary_codec.dart';
import 'steganography_wire_format.dart';

/// Versioned ordered HMAC cascade used by steganography wire domains.
final class SteganographyPrfSuite {
  const SteganographyPrfSuite();

  /// Resource-policy ceiling, not a cryptographic limitation. Production
  /// Dart public-policy permutation requests currently consume only
  /// [PublicPolicyFeistelPermutation.roundMaterialBytes]. Secret position
  /// material remains inside native opaque sessions.
  static const int maximumOutputBytes = 1024;

  Uint8List derive({
    required ToolboxSteganographyLocatorAlgorithm algorithm,
    required CryptoNativeKeyHandle key,
    required String domain,
    required Uint8List context,
    required int length,
  }) {
    if (key.length <= 0 ||
        domain.isEmpty ||
        length <= 0 ||
        length > maximumOutputBytes) {
      throw const ToolboxSteganographyException(
        'Stego PRF parameters are invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final domainBytes = utf8.encode(domain);
    final output = Uint8List(length);
    var outputOffset = 0;
    var counter = 0;
    while (outputOffset < output.length) {
      Uint8List state = Uint8List.fromList(<int>[
        ...ascii.encode(SteganographyWireFormat.prfSuiteDomain),
        0,
        algorithm.formatCode,
        ...encodeUint32BigEndian(domainBytes.length),
        ...domainBytes,
        ...encodeUint32BigEndian(context.length),
        ...context,
        ...encodeUint64BigEndian(counter),
      ]);
      var layer = 0;
      for (final primitive in _primitives(algorithm)) {
        final layerInput = Uint8List.fromList(<int>[
          ...ascii.encode(SteganographyWireFormat.prfSuiteLayerDomain),
          0,
          algorithm.formatCode,
          primitive.wireCode,
          layer,
          ...encodeUint32BigEndian(state.length),
          ...state,
        ]);
        final previous = state;
        try {
          state = _primitiveHmac(primitive, key, layerInput);
        } finally {
          wipeSensitiveBytes(previous);
          wipeSensitiveBytes(layerInput);
        }
        layer += 1;
      }
      try {
        final take = math.min(state.length, output.length - outputOffset);
        output.setRange(outputOffset, outputOffset + take, state);
        outputOffset += take;
      } finally {
        wipeSensitiveBytes(state);
      }
      counter += 1;
    }
    return output;
  }

  PublicPolicyRoundMaterial publicPolicyRoundMaterial(
    Uint8List seed,
    ToolboxSteganographyLocatorAlgorithm algorithm,
  ) {
    return (context) => deriveFromBytesForTesting(
      algorithm: algorithm,
      key: seed,
      domain: SteganographyWireFormat.publicPolicyRoundMaterialDomain,
      context: context,
      length: PublicPolicyFeistelPermutation.roundMaterialBytes,
    );
  }

  Uint8List deriveFromBytesForTesting({
    required ToolboxSteganographyLocatorAlgorithm algorithm,
    required Uint8List key,
    required String domain,
    required Uint8List context,
    required int length,
  }) {
    if (key.isEmpty ||
        domain.isEmpty ||
        length <= 0 ||
        length > maximumOutputBytes) {
      throw const ToolboxSteganographyException(
        'Stego PRF parameters are invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final domainBytes = utf8.encode(domain);
    final output = Uint8List(length);
    var outputOffset = 0;
    var counter = 0;
    while (outputOffset < output.length) {
      Uint8List state = Uint8List.fromList(<int>[
        ...ascii.encode(SteganographyWireFormat.prfSuiteDomain),
        0,
        algorithm.formatCode,
        ...encodeUint32BigEndian(domainBytes.length),
        ...domainBytes,
        ...encodeUint32BigEndian(context.length),
        ...context,
        ...encodeUint64BigEndian(counter),
      ]);
      var layer = 0;
      for (final primitive in _primitives(algorithm)) {
        final layerInput = Uint8List.fromList(<int>[
          ...ascii.encode(SteganographyWireFormat.prfSuiteLayerDomain),
          0,
          algorithm.formatCode,
          primitive.wireCode,
          layer,
          ...encodeUint32BigEndian(state.length),
          ...state,
        ]);
        final previous = state;
        try {
          state = _primitiveHmacBytesForTesting(primitive, key, layerInput);
        } finally {
          wipeSensitiveBytes(previous);
          wipeSensitiveBytes(layerInput);
        }
        layer += 1;
      }
      try {
        final take = math.min(state.length, output.length - outputOffset);
        output.setRange(outputOffset, outputOffset + take, state);
        outputOffset += take;
      } finally {
        wipeSensitiveBytes(state);
      }
      counter += 1;
    }
    return output;
  }

  List<_SteganographyPrfPrimitive> _primitives(
    ToolboxSteganographyLocatorAlgorithm algorithm,
  ) {
    return switch (algorithm) {
      ToolboxSteganographyLocatorAlgorithm.sha256 =>
        const <_SteganographyPrfPrimitive>[_SteganographyPrfPrimitive.sha256],
      ToolboxSteganographyLocatorAlgorithm.sha512 =>
        const <_SteganographyPrfPrimitive>[_SteganographyPrfPrimitive.sha512],
      ToolboxSteganographyLocatorAlgorithm.sm3 =>
        const <_SteganographyPrfPrimitive>[_SteganographyPrfPrimitive.sm3],
      ToolboxSteganographyLocatorAlgorithm.sha256Sm3 =>
        const <_SteganographyPrfPrimitive>[
          _SteganographyPrfPrimitive.sha256,
          _SteganographyPrfPrimitive.sm3,
        ],
      ToolboxSteganographyLocatorAlgorithm.sha512Sm3 =>
        const <_SteganographyPrfPrimitive>[
          _SteganographyPrfPrimitive.sha512,
          _SteganographyPrfPrimitive.sm3,
        ],
      ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3 =>
        const <_SteganographyPrfPrimitive>[
          _SteganographyPrfPrimitive.sha256,
          _SteganographyPrfPrimitive.sha512,
          _SteganographyPrfPrimitive.sm3,
        ],
    };
  }

  Uint8List _primitiveHmac(
    _SteganographyPrfPrimitive primitive,
    CryptoNativeKeyHandle key,
    Uint8List input,
  ) {
    final algorithm = switch (primitive) {
      _SteganographyPrfPrimitive.sha256 => CryptoNativeHmacAlgorithm.sha256,
      _SteganographyPrfPrimitive.sha512 => CryptoNativeHmacAlgorithm.sha512,
      _SteganographyPrfPrimitive.sm3 => CryptoNativeHmacAlgorithm.sm3,
    };
    try {
      return CryptoNativeProtectedKey.hmac(
        algorithm: algorithm,
        key: key,
        input: input,
      );
    } on Object {
      throw const ToolboxSteganographyException(
        'Stego PRF calculation failed.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  Uint8List _primitiveHmacBytesForTesting(
    _SteganographyPrfPrimitive primitive,
    Uint8List key,
    Uint8List input,
  ) {
    final algorithm = switch (primitive) {
      _SteganographyPrfPrimitive.sha256 => CryptoNativeHmacAlgorithm.sha256,
      _SteganographyPrfPrimitive.sha512 => CryptoNativeHmacAlgorithm.sha512,
      _SteganographyPrfPrimitive.sm3 => CryptoNativeHmacAlgorithm.sm3,
    };
    return CryptoNative.hmac(algorithm: algorithm, key: key, input: input);
  }
}

enum _SteganographyPrfPrimitive {
  sha256(1),
  sha512(2),
  sm3(3);

  const _SteganographyPrfPrimitive(this.wireCode);

  final int wireCode;
}
