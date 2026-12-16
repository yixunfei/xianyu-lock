import 'dart:typed_data';

import '../../../core/crypto/crypto_types.dart';
import '../../../services/crypto_native/crypto_native.dart';

const int maxSymmetricCryptoStageCount = 8;

typedef CryptoStage = SymmetricCryptoStage;

/// Returns the wire-stable ordered stage catalog for an envelope algorithm.
List<SymmetricCryptoStage> stagesFor(
  ToolboxCryptoAlgorithm algorithm, {
  List<ToolboxCryptoCascadeCipher>? cascade,
  ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
}) {
  final selected = algorithm == ToolboxCryptoAlgorithm.customCascade
      ? _validatedCustomCascade(cascade)
      : algorithm.predefinedStages;
  return selected
      .map((cipher) => _stageForCascadeCipher(cipher, keyBits.bytes))
      .toList(growable: false);
}

List<ToolboxCryptoCascadeCipher> _validatedCustomCascade(
  List<ToolboxCryptoCascadeCipher>? cascade,
) {
  final selected = (cascade == null || cascade.isEmpty)
      ? const <ToolboxCryptoCascadeCipher>[ToolboxCryptoCascadeCipher.aes]
      : cascade;
  if (selected.length > maxSymmetricCryptoStageCount ||
      selected.toSet().length != selected.length) {
    throw const ToolboxCryptoException(
      'Custom cascade must contain unique ordered stages.',
    );
  }
  return List<ToolboxCryptoCascadeCipher>.unmodifiable(selected);
}

SymmetricCryptoStage _stageForCascadeCipher(
  ToolboxCryptoCascadeCipher cipher,
  int keyBytes,
) {
  return switch (cipher) {
    ToolboxCryptoCascadeCipher.aes => SymmetricCryptoStage.aesGcm(
      keyBytes: keyBytes,
    ),
    ToolboxCryptoCascadeCipher.xchacha20 =>
      SymmetricCryptoStage.xchacha20Poly1305(keyBytes: keyBytes),
    ToolboxCryptoCascadeCipher.twofish => SymmetricCryptoStage.twofishGcm(
      keyBytes: keyBytes,
    ),
    ToolboxCryptoCascadeCipher.camellia => SymmetricCryptoStage.camelliaGcm(
      keyBytes: keyBytes,
    ),
    ToolboxCryptoCascadeCipher.serpent => SymmetricCryptoStage.serpentGcm(
      keyBytes: keyBytes,
    ),
    ToolboxCryptoCascadeCipher.kuznyechik => SymmetricCryptoStage.kuznyechikGcm(
      keyBytes: keyBytes,
    ),
    ToolboxCryptoCascadeCipher.sm4 => const SymmetricCryptoStage.sm4Gcm(),
  };
}

void validateSymmetricKeyBits(ToolboxCryptoKeyBits keyBits) {
  if (keyBits.bits > 256) {
    throw const ToolboxCryptoException(
      'AEAD encryption supports a maximum 256-bit cipher key.',
    );
  }
}

int stageKeyBytes(List<SymmetricCryptoStage> stages, int maximumBytes) {
  var length = 0;
  for (final stage in stages) {
    if (stage.keyBytes <= 0 || length > maximumBytes - stage.keyBytes) {
      throw const ToolboxCryptoException('Crypto key material is invalid.');
    }
    length += stage.keyBytes;
  }
  return length;
}

int estimatedSymmetricCipherBytes({
  required int plainBytes,
  required List<SymmetricCryptoStage> stages,
  required int paddingLength,
}) {
  return plainBytes + 13 + paddingLength + (stages.length * 16);
}

bool sameStageSequence(
  List<SymmetricCryptoStage> left,
  List<SymmetricCryptoStage> right,
) {
  if (left.length != right.length) {
    return false;
  }
  for (var index = 0; index < left.length; index += 1) {
    if (left[index].id != right[index].id ||
        left[index].keyBytes != right[index].keyBytes ||
        left[index].nonceBytes != right[index].nonceBytes) {
      return false;
    }
  }
  return true;
}

SymmetricCryptoStage stageFromId(String id, {int? keyBytes}) {
  if (id == 'sm4_gcm') {
    if (keyBytes != null && keyBytes != 16) {
      throw const ToolboxCryptoException('Unsupported encryption stage.');
    }
    return const SymmetricCryptoStage.sm4Gcm();
  }
  final stages = <SymmetricCryptoStage>[
    SymmetricCryptoStage.aesGcm(keyBytes: keyBytes ?? 32),
    SymmetricCryptoStage.xchacha20Poly1305(keyBytes: keyBytes ?? 32),
    SymmetricCryptoStage.camelliaGcm(keyBytes: keyBytes ?? 32),
    SymmetricCryptoStage.twofishGcm(keyBytes: keyBytes ?? 32),
    SymmetricCryptoStage.serpentGcm(keyBytes: keyBytes ?? 32),
    SymmetricCryptoStage.kuznyechikGcm(keyBytes: keyBytes ?? 32),
  ];
  for (final stage in stages) {
    if (stage.id == id) {
      return stage;
    }
  }
  throw const ToolboxCryptoException('Unsupported encryption stage.');
}

final class SymmetricCryptoStage {
  const SymmetricCryptoStage({
    required this.id,
    required this.keyBytes,
    required this.nonceBytes,
    required this.nativeAlgorithm,
  });

  const SymmetricCryptoStage.aesGcm({int keyBytes = 32})
    : this(
        id: 'aes_gcm',
        keyBytes: keyBytes,
        nonceBytes: 12,
        nativeAlgorithm: CryptoNativeAeadAlgorithm.aes256Gcm,
      );

  const SymmetricCryptoStage.xchacha20Poly1305({int keyBytes = 32})
    : this(
        id: 'xchacha20_poly1305',
        keyBytes: keyBytes,
        nonceBytes: 24,
        nativeAlgorithm: CryptoNativeAeadAlgorithm.xchacha20Poly1305,
      );

  const SymmetricCryptoStage.camelliaGcm({int keyBytes = 32})
    : this(
        id: 'camellia_gcm',
        keyBytes: keyBytes,
        nonceBytes: 12,
        nativeAlgorithm: CryptoNativeAeadAlgorithm.camellia256Gcm,
      );

  const SymmetricCryptoStage.twofishGcm({int keyBytes = 32})
    : this(
        id: 'twofish_gcm',
        keyBytes: keyBytes,
        nonceBytes: 12,
        nativeAlgorithm: CryptoNativeAeadAlgorithm.twofish256Gcm,
      );

  const SymmetricCryptoStage.serpentGcm({int keyBytes = 32})
    : this(
        id: 'serpent_gcm',
        keyBytes: keyBytes,
        nonceBytes: 12,
        nativeAlgorithm: CryptoNativeAeadAlgorithm.serpent256Gcm,
      );

  const SymmetricCryptoStage.kuznyechikGcm({int keyBytes = 32})
    : this(
        id: 'kuznyechik_gcm',
        keyBytes: keyBytes,
        nonceBytes: 12,
        nativeAlgorithm: CryptoNativeAeadAlgorithm.kuznyechikGcm,
      );

  const SymmetricCryptoStage.sm4Gcm()
    : this(
        id: 'sm4_gcm',
        keyBytes: 16,
        nonceBytes: 12,
        nativeAlgorithm: CryptoNativeAeadAlgorithm.sm4Gcm,
      );

  final String id;
  final int keyBytes;
  final int nonceBytes;
  final CryptoNativeAeadAlgorithm nativeAlgorithm;

  Uint8List transform({
    required bool encrypt,
    required Uint8List input,
    required CryptoNativeKeyHandle key,
    required int keyOffset,
    required Uint8List nonce,
    required ToolboxCryptoStrength strength,
    required Uint8List associatedData,
  }) => _nativeAeadTransform(
    algorithm: nativeAlgorithm,
    encrypt: encrypt,
    input: input,
    key: key,
    keyOffset: keyOffset,
    nonce: nonce,
    associatedData: associatedData,
  );
}

Uint8List symmetricAes256GcmTransform({
  required bool encrypt,
  required Uint8List input,
  required CryptoNativeKeyHandle key,
  int keyOffset = 0,
  required Uint8List nonce,
  required Uint8List associatedData,
}) => _nativeAeadTransform(
  algorithm: CryptoNativeAeadAlgorithm.aes256Gcm,
  encrypt: encrypt,
  input: input,
  key: key,
  keyOffset: keyOffset,
  nonce: nonce,
  associatedData: associatedData,
);

Uint8List _nativeAeadTransform({
  required CryptoNativeAeadAlgorithm algorithm,
  required bool encrypt,
  required Uint8List input,
  required CryptoNativeKeyHandle key,
  required int keyOffset,
  required Uint8List nonce,
  required Uint8List associatedData,
}) {
  try {
    return CryptoNativeProtectedKey.processAead(
      algorithm: algorithm,
      encrypt: encrypt,
      key: key,
      keyOffset: keyOffset,
      nonce: nonce,
      associatedData: associatedData,
      input: input,
    );
  } on CryptoNativeException catch (error) {
    if (!encrypt && error.isAuthenticationFailure) {
      throw const ToolboxCryptoAuthenticationException();
    }
    throw const ToolboxCryptoException('Encryption engine error.');
  } on Object {
    if (!encrypt) {
      throw const ToolboxCryptoAuthenticationException();
    }
    throw const ToolboxCryptoException('Encryption engine error.');
  }
}
