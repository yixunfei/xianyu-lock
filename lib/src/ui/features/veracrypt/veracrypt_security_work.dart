import 'veracrypt_page_dependencies.dart';

const int _veraCryptKdfAdmissionReserveBytes = 16 * 1024 * 1024;
const int _veraCryptCreateAdmissionReserveBytes = 32 * 1024 * 1024;
const int _veraCryptFatDirectoryAdmissionBytes = 32 * 1024 * 1024;
const int _veraCryptFatStreamAdmissionBytes = 24 * 1024 * 1024;
const int _veraCryptFatWebMaterializedCopies = 3;
const int _veraCryptAdmissionMaxExactInteger = 0x1fffffffffffff;
int _veraCryptAdmissionSequence = 0;

int? parseVeraCryptPimInput(String text) {
  if (text.length > ToolboxVeraCryptService.maxPimInputCodeUnits) {
    return null;
  }
  final normalized = text.trim();
  if (normalized.isEmpty) {
    return 0;
  }
  for (final unit in normalized.codeUnits) {
    if (unit < 0x30 || unit > 0x39) {
      return null;
    }
  }
  final value = int.tryParse(normalized);
  return value != null &&
          value > 0 &&
          value <= ToolboxVeraCryptService.maxPimValue
      ? value
      : null;
}

int veraCryptPimValueForAdmission(int pim) {
  if (pim < 0 || pim > ToolboxVeraCryptService.maxPimValue) {
    throw ArgumentError.value(pim, 'pim', 'invalid PIM');
  }
  return pim;
}

int veraCryptUnlockMemoryHardBytes(int pim) {
  final pimValue = veraCryptPimValueForAdmission(pim);
  final memoryKiB = ToolboxVeraCryptKdf.argon2id.memoryKiBForPim(pimValue);
  // The service deliberately skips automatic Argon2 candidates above this
  // format/tool policy cap. Do not reserve memory for work that will not run.
  if (memoryKiB > ToolboxVeraCryptService.maxArgon2HeaderUnlockMemoryKiB) {
    return 0;
  }
  return memoryKiB * 1024;
}

int veraCryptCreateMemoryHardBytes({
  required ToolboxVeraCryptKdf kdf,
  required int pim,
}) {
  if (kdf != ToolboxVeraCryptKdf.argon2id) {
    veraCryptPimValueForAdmission(pim);
    return 0;
  }
  final pimValue = veraCryptPimValueForAdmission(pim);
  return kdf.memoryKiBForPim(pimValue) * 1024;
}

String nextVeraCryptAdmissionOperationId(String action) {
  _veraCryptAdmissionSequence += 1;
  return 'veracrypt-$action-$_veraCryptAdmissionSequence';
}

ToolboxSecurityWorkSpec buildVeraCryptUnlockWorkSpec({
  required String operationId,
  required int pim,
}) {
  final memoryHardBytes = veraCryptUnlockMemoryHardBytes(pim);
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        memoryHardBytes + _veraCryptKdfAdmissionReserveBytes,
    memoryHardBytes: memoryHardBytes,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildVeraCryptCreateWorkSpec({
  required String operationId,
  required int sourceLength,
  required int pim,
  required ToolboxVeraCryptKdf kdf,
}) {
  if (sourceLength < 0 ||
      sourceLength > ToolboxVeraCryptService.maxFat32ReadBytes) {
    throw ArgumentError.value(sourceLength, 'sourceLength');
  }
  final memoryHardBytes = veraCryptCreateMemoryHardBytes(kdf: kdf, pim: pim);
  // Streaming creation keeps one 8 MiB native I/O buffer plus bounded FAT
  // metadata, KDF memory, isolate/runtime state, and small header buffers. It
  // never materializes source files or the output container in Dart memory.
  final estimatedAdditionalPeakBytes =
      memoryHardBytes + _veraCryptCreateAdmissionReserveBytes;
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: estimatedAdditionalPeakBytes,
    memoryHardBytes: memoryHardBytes,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildVeraCryptFatDirectoryWorkSpec({
  required String operationId,
}) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    // Covers the 512 KiB raw directory, up to 16,384 materialized entries and
    // names, FAT-chain/extents metadata, the FAT cache, and runtime overhead.
    estimatedAdditionalPeakBytes: _veraCryptFatDirectoryAdmissionBytes,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildVeraCryptFatStreamWorkSpec({
  required String operationId,
}) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    // Streamed preview/export retains only bounded extents (1 MiB each), FAT
    // chain/cache metadata, digest state, and transaction scratch. It does not
    // reserve the complete file because each plaintext chunk is wiped before
    // the next extent is consumed.
    estimatedAdditionalPeakBytes: _veraCryptFatStreamAdmissionBytes,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

int checkedVeraCryptFatWebAdmissionBytes(int readLength) {
  if (readLength < 0 ||
      readLength > ToolboxVeraCryptService.maxFat32ReadBytes) {
    throw ArgumentError.value(readLength, 'readLength');
  }
  if (readLength >
      (_veraCryptAdmissionMaxExactInteger -
              _veraCryptFatStreamAdmissionBytes) ~/
          _veraCryptFatWebMaterializedCopies) {
    throw ArgumentError.value(
      readLength,
      'readLength',
      'VeraCrypt Web export admission arithmetic overflow',
    );
  }
  return _veraCryptFatStreamAdmissionBytes +
      readLength * _veraCryptFatWebMaterializedCopies;
}

ToolboxSecurityWorkSpec buildVeraCryptFatWebWorkSpec({
  required String operationId,
  required int readLength,
}) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    // Web/mobile providers require a complete plaintext buffer. Reserve that
    // buffer, the save/plugin input, and one defensive runtime copy in addition
    // to streamed FAT scratch. Desktop export stays on the bounded stream path.
    estimatedAdditionalPeakBytes: checkedVeraCryptFatWebAdmissionBytes(
      readLength,
    ),
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

Future<T> scheduleVeraCryptSecurityWork<T>({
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
ToolboxSecurityWorkSpec buildVeraCryptUnlockWorkSpecForTesting({
  required String operationId,
  required int pim,
}) => buildVeraCryptUnlockWorkSpec(operationId: operationId, pim: pim);

@visibleForTesting
ToolboxSecurityWorkSpec buildVeraCryptCreateWorkSpecForTesting({
  required String operationId,
  required int sourceLength,
  required int pim,
  ToolboxVeraCryptKdf kdf = ToolboxVeraCryptKdf.pbkdf2Sha512,
}) => buildVeraCryptCreateWorkSpec(
  operationId: operationId,
  sourceLength: sourceLength,
  pim: pim,
  kdf: kdf,
);

@visibleForTesting
ToolboxSecurityWorkSpec buildVeraCryptFatDirectoryWorkSpecForTesting({
  required String operationId,
}) => buildVeraCryptFatDirectoryWorkSpec(operationId: operationId);

@visibleForTesting
ToolboxSecurityWorkSpec buildVeraCryptFatStreamWorkSpecForTesting({
  required String operationId,
}) => buildVeraCryptFatStreamWorkSpec(operationId: operationId);

@visibleForTesting
ToolboxSecurityWorkSpec buildVeraCryptFatWebWorkSpecForTesting({
  required String operationId,
  required int readLength,
}) => buildVeraCryptFatWebWorkSpec(
  operationId: operationId,
  readLength: readLength,
);

@visibleForTesting
Future<T> scheduleVeraCryptSecurityWorkForTesting<T>({
  required ToolboxSecurityWorkAdmissionController controller,
  required ToolboxSecurityWorkSpec spec,
  required FutureOr<T> Function() body,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  FutureOr<void> Function(T result)? disposeCancelledResult,
}) => scheduleVeraCryptSecurityWork<T>(
  controller: controller,
  spec: spec,
  body: body,
  cancellationToken: cancellationToken,
  disposeCancelledResult: disposeCancelledResult,
);
