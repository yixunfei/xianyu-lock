import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/crypto/crypto_types.dart';
import '../root_key_derivation.dart';
import '../recipient_envelope_codec.dart';
import 'crypto_service_base.dart';
import 'crypto_service_contracts.dart';
import 'crypto_service_opaque_envelope.dart';

import 'package:meta/meta.dart';

@internal
mixin CryptoServiceInspection on CryptoServiceOpaqueEnvelope {
  ToolboxCryptoKdfResourceEstimate inspectEnvelopeKdfResource(
    Uint8List envelopeBytes,
  ) {
    if (envelopeBytes.isEmpty ||
        envelopeBytes.length > cryptoMaxEnvelopeBytes) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
    final recipientCodec = RecipientEnvelopeCodec(cryptoAsymmetricEngine);
    if (recipientCodec.isRecipientEnvelope(envelopeBytes)) {
      final parsed = recipientCodec.decode(envelopeBytes);
      try {
        return inspectEnvelopeKdfResource(parsed.innerEnvelope);
      } finally {
        parsed.wipe();
      }
    }
    if (!cryptoIsOpaqueEnvelopeV1(envelopeBytes)) {
      throw const ToolboxCryptoException('Unsupported crypto version.');
    }
    final magicLength = cryptoOpaqueEnvelopeMagic.length;
    final fixedKdfEnd = magicLength + 1 + 12;
    if (envelopeBytes.length < fixedKdfEnd) {
      throw const ToolboxCryptoException('Unsupported crypto version.');
    }
    final versionOffset = magicLength;
    if (cryptoReadEnvelopeByte(envelopeBytes, versionOffset) !=
        cryptoFormatVersion) {
      throw const ToolboxCryptoException('Unsupported crypto version.');
    }
    final kdfOffset = versionOffset + 1;
    final settings = KdfSettings(
      memoryKib: cryptoReadEnvelopeUint32(envelopeBytes, kdfOffset),
      iterations: cryptoReadEnvelopeUint32(envelopeBytes, kdfOffset + 4),
      parallelism: cryptoReadEnvelopeUint32(envelopeBytes, kdfOffset + 8),
    );
    cryptoKdf.validate(settings);
    return ToolboxCryptoKdfResourceEstimate.internal(
      memoryKib: settings.memoryKib,
      iterations: settings.iterations,
      parallelism: settings.parallelism,
      estimatedMemoryBytes: settings.estimatedMemoryBytes,
    );
  }

  @visibleForTesting
  void validateCurrentStageProfileForTesting({
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoKeyBits keyBits,
    required List<({String id, int keyBits, int nonceBytes})> stages,
  }) {
    final stageMaps = <Map<String, Object?>>[
      for (final stage in stages)
        <String, Object?>{
          'id': stage.id,
          'nonce': base64Encode(Uint8List(stage.nonceBytes)),
          'keyBits': stage.keyBits,
        },
    ];
    cryptoValidateCurrentStageProfile(
      algorithm: algorithm,
      keyBits: keyBits,
      stageMaps: stageMaps,
    );
  }
}
