import '../../../core/security/sensitive_bytes.dart';

import 'asymmetric_page_dependencies.dart';

enum AsymmetricToolMode { generate, signVerify, recipientEncrypt }

const int asymmetricAdmissionReserveBytes = 64 * 1024 * 1024;
const int asymmetricInputCopies = 4;
int asymmetricAdmissionSequence = 0;

String nextAsymmetricAdmissionOperationId(String action) {
  asymmetricAdmissionSequence += 1;
  return 'asymmetric-$action-$asymmetricAdmissionSequence';
}

ToolboxSecurityWorkSpec buildAsymmetricWorkSpec({
  required String operationId,
  required int messageBytes,
  required int jsonCharacters,
}) {
  if (messageBytes < 0 ||
      messageBytes > ToolboxCryptoService.maxAsymmetricTextUtf8Bytes ||
      jsonCharacters < 0 ||
      jsonCharacters > ToolboxCryptoService.maxAsymmetricJsonCharacters * 2) {
    throw const ToolboxCryptoException(
      'Asymmetric resource estimate is invalid.',
    );
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        asymmetricAdmissionReserveBytes +
        messageBytes * asymmetricInputCopies +
        jsonCharacters * asymmetricInputCopies,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

@visibleForTesting
ToolboxSecurityWorkSpec buildAsymmetricWorkSpecForTesting({
  required String operationId,
  required int messageBytes,
  required int jsonCharacters,
}) => buildAsymmetricWorkSpec(
  operationId: operationId,
  messageBytes: messageBytes,
  jsonCharacters: jsonCharacters,
);

class AsymmetricAdmissionHooksForTesting {
  const AsymmetricAdmissionHooksForTesting({
    this.onInputEncoded,
    this.onRequestConstructed,
  });

  final VoidCallback? onInputEncoded;
  final VoidCallback? onRequestConstructed;
}

typedef AsymmetricCredentialPromptForTesting =
    Future<CryptoNativeCredentialHandle?> Function({
      required bool confirmation,
    });

class AsymmetricVerifyRequest {
  const AsymmetricVerifyRequest({
    required this.bytes,
    required this.publicKeyText,
    required this.signatureText,
  });

  final Uint8List bytes;
  final String publicKeyText;
  final String signatureText;
}

ToolboxCryptoAsymmetricVerifyResult runAsymmetricVerify(
  AsymmetricVerifyRequest request,
) {
  try {
    return ToolboxCryptoService().verifyBytes(
      bytes: request.bytes,
      publicKeyText: request.publicKeyText,
      signatureText: request.signatureText,
    );
  } finally {
    wipeSensitiveListBestEffort(request.bytes);
  }
}

class AsymmetricEncryptRequest {
  const AsymmetricEncryptRequest({
    required this.plainBytes,
    required this.publicKeyText,
  });

  final Uint8List plainBytes;
  final String publicKeyText;
}

ToolboxCryptoAsymmetricCipherResult runAsymmetricEncrypt(
  AsymmetricEncryptRequest request,
) {
  try {
    return ToolboxCryptoService().encryptBytesWithPublicKey(
      plainBytes: request.plainBytes,
      publicKeyText: request.publicKeyText,
    );
  } finally {
    wipeSensitiveListBestEffort(request.plainBytes);
  }
}

typedef AsymmetricSignWorkerForTesting =
    Future<ToolboxCryptoAsymmetricSignatureResult> Function({
      required Uint8List bytes,
    });
typedef AsymmetricVerifyWorkerForTesting =
    Future<ToolboxCryptoAsymmetricVerifyResult> Function({
      required Uint8List bytes,
      required String publicKeyText,
      required String signatureText,
    });
typedef AsymmetricEncryptWorkerForTesting =
    Future<ToolboxCryptoAsymmetricCipherResult> Function({
      required Uint8List plainBytes,
      required String publicKeyText,
    });
typedef AsymmetricDecryptWorkerForTesting = Future<Uint8List> Function({
  required String cipherText,
});
typedef AsymmetricGenerateWorkerForTesting =
    Future<CryptoNativeAsymmetricKey> Function({
      required ToolboxCryptoAsymmetricAlgorithm algorithm,
    });
