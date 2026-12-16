import '../../../core/security/sensitive_bytes.dart';

import 'shamir_page_dependencies.dart';

const int shamirSecurityMib = 1024 * 1024;
const int shamirSecurityFixedPeakBytes = 16 * shamirSecurityMib;
const int shamirSplitInputCopyMultiplier = 4;
const int shamirSplitShareTextBytesPerCharacter = 6;
const int shamirSplitSharePayloadCopyMultiplier = 3;
const int shamirRecoverInputBytesPerCharacter = 8;
const int shamirRecoverDecodedShareCopyMultiplier = 4;
const int shamirRecoverSecretCopyMultiplier = 4;
int shamirSecurityOperationSequence = 0;

String nextShamirSecurityOperationId(String kind) {
  shamirSecurityOperationSequence += 1;
  return 'shamir.$kind.$shamirSecurityOperationSequence';
}

ToolboxSecurityWorkSpec buildShamirSplitWorkSpec({
  required String operationId,
  required bool saltedPassword,
  required int primaryUtf8Bytes,
  required int saltUtf8Bytes,
  required int shareCount,
}) {
  final maximumPrimaryBytes = saltedPassword
      ? ToolboxCryptoExtraService.maxShamirPasswordUtf8Bytes
      : ToolboxCryptoExtraService.maxShamirSecretBytes;
  if (primaryUtf8Bytes <= 0 || primaryUtf8Bytes > maximumPrimaryBytes) {
    throw ArgumentError.value(primaryUtf8Bytes, 'primaryUtf8Bytes');
  }
  if (saltUtf8Bytes < 0 ||
      saltUtf8Bytes > ToolboxCryptoExtraService.maxShamirSaltUtf8Bytes ||
      (saltedPassword && saltUtf8Bytes == 0) ||
      (!saltedPassword && saltUtf8Bytes != 0)) {
    throw ArgumentError.value(saltUtf8Bytes, 'saltUtf8Bytes');
  }
  if (shareCount < ToolboxCryptoExtraService.minShamirThreshold ||
      shareCount > ToolboxCryptoExtraService.maxShamirShareCount) {
    throw ArgumentError.value(shareCount, 'shareCount');
  }
  final inputPeak =
      (primaryUtf8Bytes + saltUtf8Bytes) * shamirSplitInputCopyMultiplier;
  final shareTextPeak =
      ToolboxCryptoExtraService.maxShamirShareTextCharacters *
      shareCount *
      shamirSplitShareTextBytesPerCharacter;
  final sharePayloadPeak =
      ToolboxCryptoExtraService.maxShamirSharePayloadBytes *
      shareCount *
      shamirSplitSharePayloadCopyMultiplier;
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    // Covers request/isolate copies, Argon2id or polynomial scratch, raw
    // share payloads, ASCII share strings, the isolate result, and a fixed
    // runtime/provider margin. This is additional transient memory, not RSS.
    estimatedAdditionalPeakBytes:
        shamirSecurityFixedPeakBytes +
        inputPeak +
        shareTextPeak +
        sharePayloadPeak +
        (saltedPassword
            ? ToolboxCryptoExtraService.saltedPasswordMemoryKib * 1024
            : 0),
    memoryHardBytes: saltedPassword
        ? ToolboxCryptoExtraService.saltedPasswordMemoryKib * 1024
        : 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildShamirRecoverWorkSpec({
  required String operationId,
  required int inputCharacters,
  required int lineCount,
}) {
  if (inputCharacters <= 0 ||
      inputCharacters >
          ToolboxCryptoExtraService.maxShamirRecoveryInputCharacters) {
    throw ArgumentError.value(inputCharacters, 'inputCharacters');
  }
  if (lineCount <= 0 ||
      lineCount > ToolboxCryptoExtraService.maxShamirRecoveryInputLines) {
    throw ArgumentError.value(lineCount, 'lineCount');
  }
  final inputPeak = inputCharacters * shamirRecoverInputBytesPerCharacter;
  final decodedSharePeak =
      ToolboxCryptoExtraService.maxShamirSharePayloadBytes *
      lineCount *
      shamirRecoverDecodedShareCopyMultiplier;
  final recoveredSecretPeak =
      ToolboxCryptoExtraService.maxShamirSecretBytes *
      shamirRecoverSecretCopyMultiplier;
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    // Includes the controller text, canonical substring list, isolate message,
    // decoded shares, bounded combination work, recovered result copies, and
    // a fixed runtime/provider margin.
    estimatedAdditionalPeakBytes:
        shamirSecurityFixedPeakBytes +
        inputPeak +
        decodedSharePeak +
        ToolboxCryptoExtraService.maxShamirRecoveryWorkUnits +
        recoveredSecretPeak,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

Future<T> scheduleShamirSecurityWork<T>({
  required ToolboxSecurityWorkAdmissionController controller,
  required ToolboxSecurityWorkSpec spec,
  required FutureOr<T> Function() body,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  FutureOr<void> Function(T result)? disposeCancelledResult,
}) {
  return controller.schedule<T>(
    spec: spec,
    body: body,
    cancellationToken: cancellationToken,
    disposeCancelledResult: disposeCancelledResult,
  );
}

@visibleForTesting
ToolboxSecurityWorkSpec buildShamirSplitWorkSpecForTesting({
  required String operationId,
  required bool saltedPassword,
  required int primaryUtf8Bytes,
  required int saltUtf8Bytes,
  required int shareCount,
}) => buildShamirSplitWorkSpec(
  operationId: operationId,
  saltedPassword: saltedPassword,
  primaryUtf8Bytes: primaryUtf8Bytes,
  saltUtf8Bytes: saltUtf8Bytes,
  shareCount: shareCount,
);

@visibleForTesting
ToolboxSecurityWorkSpec buildShamirRecoverWorkSpecForTesting({
  required String operationId,
  required int inputCharacters,
  required int lineCount,
}) => buildShamirRecoverWorkSpec(
  operationId: operationId,
  inputCharacters: inputCharacters,
  lineCount: lineCount,
);

@visibleForTesting
Future<T> scheduleShamirSecurityWorkForTesting<T>({
  required ToolboxSecurityWorkAdmissionController controller,
  required ToolboxSecurityWorkSpec spec,
  required FutureOr<T> Function() body,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  FutureOr<void> Function(T result)? disposeCancelledResult,
}) => scheduleShamirSecurityWork<T>(
  controller: controller,
  spec: spec,
  body: body,
  cancellationToken: cancellationToken,
  disposeCancelledResult: disposeCancelledResult,
);

String? shamirSecurityWorkErrorKey(Object error) {
  if (error is ToolboxSecurityWorkResourceLimitException) {
    return 'toolbox.crypto.otp.auth_error_resource';
  }
  if (error is ToolboxSecurityWorkDuplicateOperationException ||
      error is ToolboxSecurityWorkCancelledException) {
    return 'toolbox.crypto.error.operation_failed_redacted';
  }
  return null;
}

@visibleForTesting
String? shamirSecurityWorkErrorKeyForTesting(Object error) =>
    shamirSecurityWorkErrorKey(error);

const int shamirNumericInputCodeUnits = 2;

int parseShamirNumericResource(String value, {required bool threshold}) {
  if (value.isEmpty || value.length > shamirNumericInputCodeUnits) {
    throw ToolboxCryptoExtraException(
      threshold
          ? 'Threshold must be between 2 and 10.'
          : 'Share count must be between threshold and 16.',
    );
  }
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    if (codeUnit < 0x30 || codeUnit > 0x39) {
      throw ToolboxCryptoExtraException(
        threshold
            ? 'Threshold must be between 2 and 10.'
            : 'Share count must be between threshold and 16.',
      );
    }
  }
  if (value.length > 1 && value.codeUnitAt(0) == 0x30) {
    throw ToolboxCryptoExtraException(
      threshold
          ? 'Threshold must be between 2 and 10.'
          : 'Share count must be between threshold and 16.',
    );
  }
  final parsed = int.parse(value);
  if (threshold) {
    if (parsed < ToolboxCryptoExtraService.minShamirThreshold ||
        parsed > ToolboxCryptoExtraService.maxShamirThreshold) {
      throw const ToolboxCryptoExtraException(
        'Threshold must be between 2 and 10.',
      );
    }
  } else if (parsed < ToolboxCryptoExtraService.minShamirThreshold ||
      parsed > ToolboxCryptoExtraService.maxShamirShareCount) {
    throw const ToolboxCryptoExtraException(
      'Share count must be between threshold and 16.',
    );
  }
  return parsed;
}

final class ShamirRecoveryInputDescriptor {
  const ShamirRecoveryInputDescriptor({
    required this.characters,
    required this.lineCount,
  });

  final int characters;
  final int lineCount;
}

ShamirRecoveryInputDescriptor inspectShamirRecoveryInputResource(
  String value, {
  int maximumLineCharacters =
      ToolboxCryptoExtraService.maxShamirShareTextCharacters,
  int maximumLines = ToolboxCryptoExtraService.maxShamirRecoveryInputLines,
}) {
  if (maximumLineCharacters <= 0 ||
      maximumLineCharacters >
          ToolboxCryptoExtraService.maxShamirShareTextCharacters) {
    throw ArgumentError.value(maximumLineCharacters, 'maximumLineCharacters');
  }
  if (maximumLines <= 0 ||
      maximumLines > ToolboxCryptoExtraService.maxShamirRecoveryInputLines) {
    throw ArgumentError.value(maximumLines, 'maximumLines');
  }
  final maximumTotalCharacters =
      maximumLineCharacters * maximumLines + (maximumLines - 1) * 2;
  if (value.isEmpty) {
    throw const ToolboxCryptoExtraException('No shares were provided.');
  }
  if (value.length > maximumTotalCharacters) {
    throw const ToolboxCryptoExtraException('Share input is too large.');
  }

  var lineCharacters = 0;
  var lineCount = 1;
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    if (codeUnit == 0x0d || codeUnit == 0x0a) {
      if (lineCharacters == 0) {
        throw const ToolboxCryptoExtraException('Share format is invalid.');
      }
      lineCharacters = 0;
      lineCount += 1;
      if (lineCount > maximumLines) {
        throw const ToolboxCryptoExtraException(
          'Too many shares were provided.',
        );
      }
      if (codeUnit == 0x0d &&
          index + 1 < value.length &&
          value.codeUnitAt(index + 1) == 0x0a) {
        index += 1;
      }
      continue;
    }
    if (codeUnit < 0x21 || codeUnit > 0x7e) {
      throw const ToolboxCryptoExtraException('Share format is invalid.');
    }
    lineCharacters += 1;
    if (lineCharacters > maximumLineCharacters) {
      throw const ToolboxCryptoExtraException('Share text is too large.');
    }
  }
  if (lineCharacters == 0) {
    throw const ToolboxCryptoExtraException('Share format is invalid.');
  }
  return ShamirRecoveryInputDescriptor(
    characters: value.length,
    lineCount: lineCount,
  );
}

List<String> parseShamirRecoveryInputResource(
  String value, {
  int maximumLineCharacters =
      ToolboxCryptoExtraService.maxShamirShareTextCharacters,
  int maximumLines = ToolboxCryptoExtraService.maxShamirRecoveryInputLines,
}) {
  if (maximumLineCharacters <= 0 ||
      maximumLineCharacters >
          ToolboxCryptoExtraService.maxShamirShareTextCharacters) {
    throw ArgumentError.value(maximumLineCharacters, 'maximumLineCharacters');
  }
  if (maximumLines <= 0 ||
      maximumLines > ToolboxCryptoExtraService.maxShamirRecoveryInputLines) {
    throw ArgumentError.value(maximumLines, 'maximumLines');
  }
  final maximumTotalCharacters =
      maximumLineCharacters * maximumLines + (maximumLines - 1) * 2;
  if (value.isEmpty) {
    throw const ToolboxCryptoExtraException('No shares were provided.');
  }
  if (value.length > maximumTotalCharacters) {
    throw const ToolboxCryptoExtraException('Share input is too large.');
  }

  var lineCharacters = 0;
  var lineCount = 1;
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    if (codeUnit == 0x0d || codeUnit == 0x0a) {
      if (lineCharacters == 0) {
        throw const ToolboxCryptoExtraException('Share format is invalid.');
      }
      lineCharacters = 0;
      lineCount += 1;
      if (lineCount > maximumLines) {
        throw const ToolboxCryptoExtraException(
          'Too many shares were provided.',
        );
      }
      if (codeUnit == 0x0d &&
          index + 1 < value.length &&
          value.codeUnitAt(index + 1) == 0x0a) {
        index += 1;
      }
      continue;
    }
    if (codeUnit < 0x21 || codeUnit > 0x7e) {
      throw const ToolboxCryptoExtraException('Share format is invalid.');
    }
    lineCharacters += 1;
    if (lineCharacters > maximumLineCharacters) {
      throw const ToolboxCryptoExtraException('Share text is too large.');
    }
  }
  if (lineCharacters == 0) {
    throw const ToolboxCryptoExtraException('Share format is invalid.');
  }

  final service = ToolboxCryptoExtraService();
  final lines = <String>[];
  var lineStart = 0;
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    if (codeUnit != 0x0d && codeUnit != 0x0a) {
      continue;
    }
    final canonicalLine = value.substring(lineStart, index);
    service.validateShamirShareTextResource(
      canonicalLine,
      maximumCharacters: maximumLineCharacters,
    );
    lines.add(canonicalLine);
    if (codeUnit == 0x0d &&
        index + 1 < value.length &&
        value.codeUnitAt(index + 1) == 0x0a) {
      index += 1;
    }
    lineStart = index + 1;
  }
  final lastLine = value.substring(lineStart);
  service.validateShamirShareTextResource(
    lastLine,
    maximumCharacters: maximumLineCharacters,
  );
  lines.add(lastLine);
  return lines;
}

@visibleForTesting
List<String> parseShamirRecoveryInputResourceForTesting(
  String value, {
  int maximumLineCharacters =
      ToolboxCryptoExtraService.maxShamirShareTextCharacters,
  int maximumLines = ToolboxCryptoExtraService.maxShamirRecoveryInputLines,
}) => parseShamirRecoveryInputResource(
  value,
  maximumLineCharacters: maximumLineCharacters,
  maximumLines: maximumLines,
);

bool isWeakShamirText(String value, int utf8Bytes) {
  if (utf8Bytes < 16) {
    return true;
  }
  final distinct = <int>[];
  for (var index = 0; index < value.length && distinct.length < 4; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    if (!distinct.contains(codeUnit)) {
      distinct.add(codeUnit);
    }
  }
  if (distinct.length < 4) {
    return true;
  }
  if (value.length <= 64) {
    final normalized = value.toLowerCase();
    return normalized.contains('password') ||
        normalized.contains('123456') ||
        normalized.contains('qwerty');
  }
  return false;
}

class ShamirSplitRequest {
  const ShamirSplitRequest({
    required this.source,
    required this.secret,
    required this.salt,
    required this.threshold,
    required this.shareCount,
  });

  final ShamirSplitSource source;
  final String secret;
  final String salt;
  final int threshold;
  final int shareCount;
}

class ShamirSplitWorkerResult {
  const ShamirSplitWorkerResult({
    required this.result,
    required this.definitionFingerprint,
  });

  final ToolboxCryptoShamirSplitResult result;
  final String? definitionFingerprint;
}

ToolboxCryptoShamirSplitResult shamirSplitResultForUi(
  ToolboxCryptoShamirSplitResult result,
) {
  try {
    return ToolboxCryptoShamirSplitResult(
      threshold: result.threshold,
      shareCount: result.shareCount,
      secretBytes: result.secretBytes,
      setId: result.setId,
      shares: <ToolboxCryptoShamirShare>[
        for (final share in result.shares)
          ToolboxCryptoShamirShare(
            threshold: share.threshold,
            index: share.index,
            bytes: Uint8List(0),
            text: share.text,
            fingerprint: share.fingerprint,
            setId: share.setId,
          ),
      ],
    );
  } finally {
    for (final share in result.shares) {
      wipeSensitiveListBestEffort(share.bytes);
    }
  }
}

ShamirSplitWorkerResult runShamirTextSplit(ShamirSplitRequest request) {
  if (request.source != ShamirSplitSource.text || request.salt.isNotEmpty) {
    throw const ToolboxCryptoExtraException('Shamir split request is invalid.');
  }
  final service = ToolboxCryptoExtraService();
  service.validateShamirSecretTextResource(request.secret);
  final secretBytes = Uint8List.fromList(utf8.encode(request.secret));
  try {
    return ShamirSplitWorkerResult(
      result: shamirSplitResultForUi(
        service.splitShamirSecret(
          secretBytes: secretBytes,
          threshold: request.threshold,
          shareCount: request.shareCount,
        ),
      ),
      definitionFingerprint: null,
    );
  } finally {
    wipeSensitiveListBestEffort(secretBytes);
  }
}

ShamirSplitWorkerResult runShamirSaltedPasswordSplit(
  ShamirSplitRequest request,
  CryptoNativeCredentialHandle credential,
) {
  if (request.source != ShamirSplitSource.saltedPassword ||
      request.secret.isNotEmpty) {
    throw const ToolboxCryptoExtraException('Shamir split request is invalid.');
  }
  final service = ToolboxCryptoExtraService();
  service.validateShamirSaltTextResource(request.salt);
  ToolboxCryptoSaltedPasswordDefinition? definition;
  try {
    definition = service.defineSaltedPassword(
      credential: credential,
      salt: request.salt,
    );
    return ShamirSplitWorkerResult(
      result: shamirSplitResultForUi(
        service.splitShamirSecret(
          secretBytes: definition.definitionBytes,
          threshold: request.threshold,
          shareCount: request.shareCount,
        ),
      ),
      definitionFingerprint: definition.fingerprint,
    );
  } finally {
    definition?.dispose();
  }
}

ToolboxCryptoShamirRecoverResult runShamirRecover(List<String> shares) {
  return ToolboxCryptoExtraService().recoverShamirSecret(shareTexts: shares);
}

enum ShamirMode { split, recover }

enum ShamirSplitSource { text, saltedPassword }

typedef ShamirSplitWorkerForTesting =
    Future<ToolboxCryptoShamirSplitResult> Function({
      required bool saltedPassword,
      required String secret,
      required CryptoNativeCredentialHandle? credential,
      required String salt,
      required int threshold,
      required int shareCount,
    });
typedef ShamirRecoverWorkerForTesting =
    Future<ToolboxCryptoShamirRecoverResult> Function({
      required List<String> shares,
    });

String shamirFriendlyCryptoExtraError(BuildContext context, Object error) {
  if (error is CryptoNativeException && error.isMemoryLockUnavailable) {
    return cryptoToolText(
      context,
      'toolbox.crypto.secure_input.error.memory_protection',
    );
  }
  if (error is ToolboxCryptoExtraException) {
    return error.message;
  }
  return cryptoToolText(
    context,
    'toolbox.crypto.error.operation_failed_redacted',
  );
}
