import '../../../core/security/sensitive_bytes.dart';

import 'hmac_page_dependencies.dart';

const Color hmacPageAccent = Color(0xFF8A5A2B);
const int hmacMaxSynchronousSizeDisplayCodeUnits = 64 * 1024;

enum HmacInputMode { text, file }

const int hmacAdmissionReserveBytes = 16 * 1024 * 1024;
const int hmacInputCopies = 4;
const int hmacKeyCopies = 4;
int hmacAdmissionSequence = 0;

String nextHmacAdmissionOperationId() {
  hmacAdmissionSequence += 1;
  return 'hmac-calculate-$hmacAdmissionSequence';
}

ToolboxSecurityWorkSpec buildHmacWorkSpec({
  required String operationId,
  required int inputBytes,
  required int keyBytes,
}) {
  if (inputBytes <= 0 ||
      inputBytes > ToolboxCryptoExtraService.maxHmacInputBytes ||
      keyBytes <= 0 ||
      keyBytes > ToolboxCryptoExtraService.maxHmacKeyBytes) {
    throw const ToolboxCryptoExtraException(
      'HMAC resource estimate is invalid.',
    );
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        hmacAdmissionReserveBytes +
        inputBytes * hmacInputCopies +
        keyBytes * hmacKeyCopies,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

@visibleForTesting
ToolboxSecurityWorkSpec buildHmacWorkSpecForTesting({
  required String operationId,
  required int inputBytes,
  required int keyBytes,
}) => buildHmacWorkSpec(
  operationId: operationId,
  inputBytes: inputBytes,
  keyBytes: keyBytes,
);

class HmacAdmissionHooksForTesting {
  const HmacAdmissionHooksForTesting({
    this.onInputCopied,
    this.onRequestConstructed,
  });

  final VoidCallback? onInputCopied;
  final VoidCallback? onRequestConstructed;
}

class HmacBytesRequest {
  const HmacBytesRequest({
    required this.inputBytes,
    required this.secret,
    required this.algorithm,
  });

  final Uint8List inputBytes;
  final String secret;
  final ToolboxCryptoHmacAlgorithm algorithm;
}

ToolboxCryptoHmacResult runHmacBytes(HmacBytesRequest request) {
  try {
    return ToolboxCryptoExtraService().calculateHmac(
      inputBytes: request.inputBytes,
      secret: request.secret,
      algorithm: request.algorithm,
    );
  } finally {
    wipeSensitiveListBestEffort(request.inputBytes);
  }
}

typedef ToolboxHmacWorkerForTesting = Future<ToolboxCryptoHmacResult> Function({
  required Uint8List inputBytes,
  required String secret,
  required ToolboxCryptoHmacAlgorithm algorithm,
});

typedef ToolboxHmacFilePickerForTesting =
    Future<List<PlatformFile>?> Function();

String friendlyHmacCryptoExtraError(BuildContext context, Object error) {
  if (error is ToolboxCryptoExtraException) {
    return error.message;
  }
  return cryptoToolText(
    context,
    'toolbox.crypto.error.operation_failed_redacted',
  );
}
