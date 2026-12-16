import 'dart:convert';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';

import '../../../core/crypto/crypto_types.dart';
import '../../../services/crypto_native/crypto_native.dart';
import 'asymmetric_crypto_engine.dart';
import 'asymmetric_recipient_cipher.dart';

const int recipientEnvelopeVersion = 1;
const int recipientEnvelopeMaximumHeaderBytes = 16 * 1024;
final Uint8List recipientEnvelopeMagic = Uint8List.fromList(
  ascii.encode('CVTRCP01'),
);
final Uint8List _recipientKeyCapsuleMarker = Uint8List.fromList(
  ascii.encode('cipher-vault/recipient-key-capsule/v1'),
);

final class RecipientKeyCapsuleContext {
  RecipientKeyCapsuleContext({
    required this.secret,
    required this.envelopeBytes,
    required this.algorithm,
  });

  final Uint8List secret;
  final Uint8List envelopeBytes;
  final ToolboxCryptoAsymmetricAlgorithm algorithm;

  void wipe() {
    wipeSensitiveListBestEffort(secret);
    wipeSensitiveListBestEffort(envelopeBytes);
  }
}

final class RecoveredRecipientKeySecret {
  RecoveredRecipientKeySecret({required this.secret, required this.algorithm});

  final Uint8List secret;
  final ToolboxCryptoAsymmetricAlgorithm algorithm;

  void wipe() => wipeSensitiveListBestEffort(secret);
}

final class RecipientEnvelopeEncryptionContext {
  RecipientEnvelopeEncryptionContext({
    required this.secret,
    required this.headerBytes,
    required this.capsule,
  });

  final Uint8List secret;
  final Uint8List headerBytes;
  final AsymmetricRecipientCapsule capsule;

  void wipe() {
    wipeSensitiveListBestEffort(secret);
    wipeSensitiveListBestEffort(headerBytes);
    capsule.wipe();
  }
}

final class ParsedRecipientEnvelope {
  ParsedRecipientEnvelope({
    required this.headerBytes,
    required this.capsule,
    required this.innerEnvelope,
  });

  final Uint8List headerBytes;
  final AsymmetricRecipientCapsule capsule;
  final Uint8List innerEnvelope;

  void wipe({bool wipeInnerEnvelope = true}) {
    wipeSensitiveListBestEffort(headerBytes);
    capsule.wipe();
    if (wipeInnerEnvelope) {
      wipeSensitiveListBestEffort(innerEnvelope);
    }
  }
}

final class RecipientEnvelopeCodec {
  const RecipientEnvelopeCodec(this.engine);

  final AsymmetricCryptoEngine engine;

  RecipientKeyCapsuleContext createKeyCapsule(String publicKeyPem) {
    final context = prepare(publicKeyPem);
    Uint8List? encoded;
    try {
      encoded = encode(
        headerBytes: context.headerBytes,
        innerEnvelope: _recipientKeyCapsuleMarker,
      );
      return RecipientKeyCapsuleContext(
        secret: Uint8List.fromList(context.secret),
        envelopeBytes: encoded,
        algorithm: context.capsule.algorithm,
      );
    } finally {
      context.wipe();
    }
  }

  int estimateKeyCapsuleLength(String publicKeyPem) {
    final capsule = createKeyCapsule(publicKeyPem);
    try {
      return capsule.envelopeBytes.length;
    } finally {
      capsule.wipe();
    }
  }

  RecoveredRecipientKeySecret recoverKeyCapsuleWithNativeKey({
    required Uint8List envelopeBytes,
    required CryptoNativeAsymmetricKey privateKey,
  }) {
    final parsed = decode(envelopeBytes);
    try {
      if (!_constantTimeEquals(
        parsed.innerEnvelope,
        _recipientKeyCapsuleMarker,
      )) {
        throw const ToolboxCryptoException('Recipient key capsule is invalid.');
      }
      return RecoveredRecipientKeySecret(
        secret: recoverSecretWithNativeKey(
          envelope: parsed,
          privateKey: privateKey,
        ),
        algorithm: parsed.capsule.algorithm,
      );
    } finally {
      parsed.wipe();
    }
  }

  RecipientEnvelopeEncryptionContext prepare(String publicKeyPem) {
    final prepared = engine.prepareRecipientSecret(publicKeyText: publicKeyPem);
    Uint8List? headerBytes;
    var capsuleAdopted = false;
    try {
      headerBytes = Uint8List.fromList(
        utf8.encode(
          jsonEncode(<String, Object?>{
            'format': 'cipher_vault_recipient_envelope_v1',
            'version': recipientEnvelopeVersion,
            'recipient': prepared.capsule.toJson(),
          }),
        ),
      );
      if (headerBytes.isEmpty ||
          headerBytes.length > recipientEnvelopeMaximumHeaderBytes) {
        throw const ToolboxCryptoException(
          'Recipient envelope header is too large.',
        );
      }
      final result = RecipientEnvelopeEncryptionContext(
        secret: Uint8List.fromList(prepared.secret),
        headerBytes: headerBytes,
        capsule: prepared.capsule,
      );
      capsuleAdopted = true;
      headerBytes = null;
      return result;
    } finally {
      wipeSensitiveListBestEffort(prepared.secret);
      if (!capsuleAdopted) {
        prepared.capsule.wipe();
      }
      wipeSensitiveListBestEffort(headerBytes);
    }
  }

  Uint8List bindAdditionalAuthenticatedData(
    Uint8List headerBytes,
    Uint8List? callerData,
  ) {
    final callerLength = callerData?.length ?? 0;
    final output = Uint8List(4 + headerBytes.length + callerLength);
    ByteData.sublistView(output).setUint32(0, headerBytes.length, Endian.big);
    output.setRange(4, 4 + headerBytes.length, headerBytes);
    if (callerData != null) {
      output.setRange(4 + headerBytes.length, output.length, callerData);
    }
    return output;
  }

  Uint8List encode({
    required Uint8List headerBytes,
    required Uint8List innerEnvelope,
  }) {
    if (headerBytes.isEmpty ||
        headerBytes.length > recipientEnvelopeMaximumHeaderBytes ||
        innerEnvelope.isEmpty) {
      throw const ToolboxCryptoException('Recipient envelope is invalid.');
    }
    final output = Uint8List(
      recipientEnvelopeMagic.length +
          4 +
          headerBytes.length +
          innerEnvelope.length,
    );
    final data = ByteData.sublistView(output);
    output.setRange(0, recipientEnvelopeMagic.length, recipientEnvelopeMagic);
    data.setUint32(
      recipientEnvelopeMagic.length,
      headerBytes.length,
      Endian.big,
    );
    final headerOffset = recipientEnvelopeMagic.length + 4;
    output.setRange(
      headerOffset,
      headerOffset + headerBytes.length,
      headerBytes,
    );
    output.setRange(
      headerOffset + headerBytes.length,
      output.length,
      innerEnvelope,
    );
    return output;
  }

  bool isRecipientEnvelope(Uint8List bytes) {
    if (bytes.length < recipientEnvelopeMagic.length + 5) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < recipientEnvelopeMagic.length; index += 1) {
      difference |= bytes[index] ^ recipientEnvelopeMagic[index];
    }
    return difference == 0;
  }

  ParsedRecipientEnvelope decode(Uint8List bytes) {
    if (!isRecipientEnvelope(bytes)) {
      throw const ToolboxCryptoException(
        'A recipient-key encrypted envelope is required.',
      );
    }
    final data = ByteData.sublistView(bytes);
    final headerLength = data.getUint32(
      recipientEnvelopeMagic.length,
      Endian.big,
    );
    final headerOffset = recipientEnvelopeMagic.length + 4;
    if (headerLength <= 0 ||
        headerLength > recipientEnvelopeMaximumHeaderBytes ||
        headerOffset + headerLength >= bytes.length) {
      throw const ToolboxCryptoException('Recipient envelope is invalid.');
    }
    final headerBytes = Uint8List.fromList(
      Uint8List.sublistView(bytes, headerOffset, headerOffset + headerLength),
    );
    final innerEnvelope = Uint8List.fromList(
      Uint8List.sublistView(bytes, headerOffset + headerLength, bytes.length),
    );
    try {
      final decoded = jsonDecode(
        utf8.decode(headerBytes, allowMalformed: false),
      );
      if (decoded is! Map<String, Object?> ||
          decoded['format'] != 'cipher_vault_recipient_envelope_v1' ||
          decoded['version'] != recipientEnvelopeVersion ||
          decoded['recipient'] is! Map<String, Object?>) {
        throw const FormatException();
      }
      final capsule = engine.recipientCapsuleFromJson(
        decoded['recipient']! as Map<String, Object?>,
      );
      return ParsedRecipientEnvelope(
        headerBytes: headerBytes,
        capsule: capsule,
        innerEnvelope: innerEnvelope,
      );
    } on ToolboxCryptoException {
      _wipe(headerBytes);
      _wipe(innerEnvelope);
      rethrow;
    } on Object {
      _wipe(headerBytes);
      _wipe(innerEnvelope);
      throw const ToolboxCryptoException('Recipient envelope is invalid.');
    }
  }

  Uint8List recoverSecretWithNativeKey({
    required ParsedRecipientEnvelope envelope,
    required CryptoNativeAsymmetricKey privateKey,
  }) {
    return engine.recoverRecipientSecretWithNativeKey(
      key: privateKey,
      capsule: envelope.capsule,
    );
  }

  void _wipe(Uint8List bytes) {
    wipeSensitiveListBestEffort(bytes);
  }

  bool _constantTimeEquals(List<int> left, List<int> right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index += 1) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }
}
