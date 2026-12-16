import 'dart:math' as math;

import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';

const int _fixedReserveBytes = 16 * 1024 * 1024;
const int _memoryFallbackAdditionalSourceCopies = 3;
const int _memoryFallbackOutputCopies = 2;
const int _additionalKeyFileCopies = 2;
const int _webReadSourceCopies = 2;
const int _publicShareReserveBytes = 8 * 1024 * 1024;
const int _maxExactInteger = 0x1fffffffffffff;

int _admissionSequence = 0;

int fileCryptoKdfMemoryBytes(ToolboxCryptoStrength strength) {
  return ToolboxCryptoFileStreamService()
      .kdfCostForStrength(strength)
      .estimatedMemoryBytes;
}

String nextFileCryptoAdmissionOperationId(String action) {
  _admissionSequence += 1;
  return 'file-$action-$_admissionSequence';
}

ToolboxSecurityWorkSpec buildFileCryptoWorkSpec({
  required String operationId,
  required int kdfMemoryBytes,
  required int sourceLength,
  required int residentSourceBytes,
  required int residentOutputBytes,
  required int keyFileBytes,
  required bool memoryFallback,
  int? estimatedWorkerOutputBytes,
}) {
  if (kdfMemoryBytes <= 0) {
    throw ArgumentError.value(kdfMemoryBytes, 'kdfMemoryBytes');
  }
  if (sourceLength <= 0 ||
      sourceLength > ToolboxCryptoService.maxEnvelopeBytes) {
    throw ArgumentError.value(sourceLength, 'sourceLength');
  }
  if (residentSourceBytes < 0 || residentSourceBytes > sourceLength) {
    throw ArgumentError.value(residentSourceBytes, 'residentSourceBytes');
  }
  if (memoryFallback && residentSourceBytes != sourceLength) {
    throw ArgumentError.value(
      residentSourceBytes,
      'residentSourceBytes',
      'A memory fallback must reserve its complete resident source.',
    );
  }
  if (residentOutputBytes < 0 ||
      residentOutputBytes > ToolboxCryptoService.maxEnvelopeBytes) {
    throw ArgumentError.value(residentOutputBytes, 'residentOutputBytes');
  }
  if (keyFileBytes < 0 || keyFileBytes > ToolboxCryptoService.maxKeyFileBytes) {
    throw ArgumentError.value(keyFileBytes, 'keyFileBytes');
  }
  final workerOutputBytes = estimatedWorkerOutputBytes ?? sourceLength;
  if (workerOutputBytes <= 0 ||
      workerOutputBytes > ToolboxCryptoService.maxEnvelopeBytes) {
    throw ArgumentError.value(
      estimatedWorkerOutputBytes,
      'estimatedWorkerOutputBytes',
    );
  }

  final estimatedAdditionalPeakBytes =
      kdfMemoryBytes +
      _fixedReserveBytes +
      residentSourceBytes +
      (memoryFallback
          ? sourceLength * _memoryFallbackAdditionalSourceCopies +
                workerOutputBytes * _memoryFallbackOutputCopies
          : 0) +
      residentOutputBytes +
      keyFileBytes * (1 + _additionalKeyFileCopies);
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: estimatedAdditionalPeakBytes,
    memoryHardBytes: kdfMemoryBytes,
    cpuSlots: 1,
  );
}

int maximumFileCryptoWebSourceBytes({
  required ToolboxSecurityWorkAdmissionController controller,
  required int kdfMemoryBytes,
  required int formatMaximumBytes,
  required int residentOutputBytes,
  required int keyFileBytes,
}) {
  if (kdfMemoryBytes <= 0) {
    throw ArgumentError.value(kdfMemoryBytes, 'kdfMemoryBytes');
  }
  if (formatMaximumBytes <= 0 ||
      formatMaximumBytes > ToolboxCryptoService.maxEnvelopeBytes) {
    throw ArgumentError.value(formatMaximumBytes, 'formatMaximumBytes');
  }
  if (residentOutputBytes < 0 ||
      residentOutputBytes > ToolboxCryptoService.maxEnvelopeBytes) {
    throw ArgumentError.value(residentOutputBytes, 'residentOutputBytes');
  }
  if (keyFileBytes < 0 || keyFileBytes > ToolboxCryptoService.maxKeyFileBytes) {
    throw ArgumentError.value(keyFileBytes, 'keyFileBytes');
  }
  if (controller.memoryHardLaneCount <= 0 || controller.totalCpuSlots <= 0) {
    return 0;
  }
  final fixedAndRetained =
      kdfMemoryBytes +
      _fixedReserveBytes +
      residentOutputBytes +
      keyFileBytes * (1 + _additionalKeyFileCopies);
  if (fixedAndRetained >= controller.totalTransientBudgetBytes) {
    return 0;
  }
  final available = controller.totalTransientBudgetBytes - fixedAndRetained;
  final maximumByBudget =
      available ~/
      (1 + _memoryFallbackAdditionalSourceCopies + _memoryFallbackOutputCopies);
  return math.min(formatMaximumBytes, maximumByBudget);
}

int requireFileCryptoWebPermanentFit({
  required ToolboxSecurityWorkAdmissionController controller,
  required int kdfMemoryBytes,
  required int formatMaximumBytes,
  required int declaredLength,
  required int residentOutputBytes,
  required int keyFileBytes,
}) {
  if (controller.memoryHardLaneCount <= 0) {
    throw const ToolboxSecurityWorkResourceLimitException(
      ToolboxSecurityWorkResourceLimit.memoryHardLaneBudget,
    );
  }
  if (controller.totalCpuSlots <= 0) {
    throw const ToolboxSecurityWorkResourceLimitException(
      ToolboxSecurityWorkResourceLimit.cpuSlotBudget,
    );
  }
  final maximum = maximumFileCryptoWebSourceBytes(
    controller: controller,
    kdfMemoryBytes: kdfMemoryBytes,
    formatMaximumBytes: formatMaximumBytes,
    residentOutputBytes: residentOutputBytes,
    keyFileBytes: keyFileBytes,
  );
  if (maximum <= 0 || declaredLength > maximum) {
    throw const ToolboxSecurityWorkResourceLimitException(
      ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
    );
  }
  return maximum;
}

ToolboxSecurityWorkSpec buildFileCryptoWebPrefixWorkSpec({
  required String operationId,
}) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: _fixedReserveBytes,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildFileCryptoWebReadWorkSpec({
  required String operationId,
  required int maximumReadBytes,
  required int residentOutputBytes,
  required int keyFileBytes,
}) {
  if (maximumReadBytes <= 0 ||
      maximumReadBytes > ToolboxCryptoService.maxEnvelopeBytes) {
    throw ArgumentError.value(maximumReadBytes, 'maximumReadBytes');
  }
  if (residentOutputBytes < 0 ||
      residentOutputBytes > ToolboxCryptoService.maxEnvelopeBytes) {
    throw ArgumentError.value(residentOutputBytes, 'residentOutputBytes');
  }
  if (keyFileBytes < 0 || keyFileBytes > ToolboxCryptoService.maxKeyFileBytes) {
    throw ArgumentError.value(keyFileBytes, 'keyFileBytes');
  }
  if (maximumReadBytes >
      (_maxExactInteger -
              _fixedReserveBytes -
              residentOutputBytes -
              keyFileBytes) ~/
          _webReadSourceCopies) {
    throw ArgumentError.value(
      maximumReadBytes,
      'maximumReadBytes',
      'File Crypto Web read admission arithmetic overflow',
    );
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        _fixedReserveBytes +
        maximumReadBytes * _webReadSourceCopies +
        residentOutputBytes +
        keyFileBytes,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildFileCryptoExportWorkSpec({
  required String operationId,
}) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: _fixedReserveBytes,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildFileCryptoPublicShareWorkSpec({
  required String operationId,
  required int bytes,
  required int residentCopyBytes,
}) {
  if (bytes <= 0 ||
      bytes > ToolboxCryptoService.maxEnvelopeBytes ||
      residentCopyBytes < 0 ||
      residentCopyBytes > bytes) {
    throw ArgumentError.value(bytes, 'bytes');
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        _publicShareReserveBytes + residentCopyBytes * 2,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}
