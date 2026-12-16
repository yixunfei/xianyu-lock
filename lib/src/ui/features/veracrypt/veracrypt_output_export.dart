import '../../../core/security/sensitive_bytes.dart';

import 'package:path/path.dart' as path;

import '../../../services/toolbox_crypto_file_store.dart';
import 'veracrypt_page_dependencies.dart';

class VeraCryptOpenedFatRoot {
  const VeraCryptOpenedFatRoot({
    required this.volume,
    required this.root,
    required this.index,
  });

  final ToolboxVeraCryptFat32Volume volume;
  final ToolboxVeraCryptFat32DirectoryResult root;
  final ToolboxVeraCryptDirectoryIndex index;
}

class VeraCryptNativeExportWorkResult {
  const VeraCryptNativeExportWorkResult({required this.committed});

  final bool committed;
}

Future<Uint8List> materializeVeraCryptProviderFatExport({
  required ToolboxVeraCryptFat32Volume volume,
  required ToolboxVeraCryptFat32Entry entry,
  required String expectedSha256,
  required ToolboxVeraCryptCancellationToken cancellationToken,
}) async {
  Uint8List? materializedBytes;
  try {
    cancellationToken.throwIfCancelled();
    final result = await volume.readFile(
      entry: entry,
      cancellationToken: cancellationToken,
      expectedSha256: expectedSha256,
    );
    materializedBytes = result.bytes;
    cancellationToken.throwIfCancelled();
    final ownedBytes = materializedBytes;
    materializedBytes = null;
    return ownedBytes;
  } finally {
    final sensitiveBytes = materializedBytes;
    wipeSensitiveListBestEffort(sensitiveBytes);
  }
}

Future<ToolboxPickerSaveResult> saveOwnedVeraCryptBytesPurposeBound({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required String dialogTitle,
  required String fileName,
  required String extension,
  required Uint8List ownedBytes,
  required List<String> fallbackSegments,
  required String fallbackFileName,
  required bool Function() isCurrent,
  CryptoSavePickerForTesting? pickerForTesting,
  CryptoLocalSaveForTesting? localSaveForTesting,
  bool? platformWritesBytesForTesting,
  bool? webDownloadForTesting,
  Duration pickerTimeout = const Duration(seconds: 60),
  Duration adoptionTimeout = const Duration(seconds: 10),
}) async {
  try {
    return await saveCryptoBytesPurposeBound(
      interactionCoordinator: interactionCoordinator,
      useAndroidDocumentSave: true,
      requireProviderReadback: true,
      purpose: purpose,
      dialogTitle: dialogTitle,
      fileName: fileName,
      extension: extension,
      bytes: ownedBytes,
      fallbackSegments: fallbackSegments,
      fallbackFileName: fallbackFileName,
      isCurrent: isCurrent,
      pickerForTesting: pickerForTesting,
      localSaveForTesting: localSaveForTesting,
      platformWritesBytesForTesting: platformWritesBytesForTesting,
      webDownloadForTesting: webDownloadForTesting,
      allowReplacingSelectedFile: false,
      pickerTimeout: pickerTimeout,
      adoptionTimeout: adoptionTimeout,
    );
  } finally {
    // This helper takes ownership without copying. Provider/native writers may
    // borrow the exact buffer only until their Future settles; every terminal
    // outcome, including cancellation and indeterminate commit, wipes it.
    wipeSensitiveListBestEffort(ownedBytes);
  }
}

Future<String> saveOwnedVeraCryptBytesToSelectedPath({
  required String destinationPath,
  required Uint8List ownedBytes,
  required bool Function() isCurrent,
  CryptoLocalSaveForTesting? localSaveForTesting,
}) async {
  void checkpoint() {
    if (!isCurrent()) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  try {
    checkpoint();
    validateCryptoProviderPathResource(destinationPath);
    if (!path.isAbsolute(destinationPath)) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Selected output path is invalid.',
      );
    }
    final absolutePath = path.normalize(File(destinationPath).absolute.path);
    final savedPath = localSaveForTesting != null
        ? await localSaveForTesting(
            pickedPath: absolutePath,
            bytes: ownedBytes,
            cancellationCheckpoint: checkpoint,
          )
        : (await ToolboxCryptoTransactionalFileWriter().writeNew(
            target: File(absolutePath),
            bytes: ownedBytes,
            cancellationCheckpoint: checkpoint,
          )).outputPath;
    if (savedPath == null || savedPath.trim().isEmpty) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.commitIndeterminate,
        'Output commit could not be confirmed; inspect it before retrying.',
      );
    }
    validateCryptoProviderPathResource(savedPath);
    return path.basename(savedPath);
  } finally {
    wipeSensitiveListBestEffort(ownedBytes);
  }
}

@visibleForTesting
Future<ToolboxPickerSaveResult> saveOwnedVeraCryptBytesPurposeBoundForTesting({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required Uint8List ownedBytes,
  required bool Function() isCurrent,
  required CryptoSavePickerForTesting picker,
  CryptoLocalSaveForTesting? localSave,
  bool platformWritesBytes = false,
  bool webDownload = false,
  Duration pickerTimeout = const Duration(seconds: 60),
  Duration adoptionTimeout = const Duration(seconds: 10),
}) {
  return saveOwnedVeraCryptBytesPurposeBound(
    interactionCoordinator: interactionCoordinator,
    purpose: purpose,
    dialogTitle: 'VeraCrypt test save',
    fileName: 'veracrypt-test.hc',
    extension: 'hc',
    ownedBytes: ownedBytes,
    fallbackSegments: const <String>['cipher_vault', 'veracrypt_test_exports'],
    fallbackFileName: 'veracrypt-test.hc',
    isCurrent: isCurrent,
    pickerForTesting: picker,
    localSaveForTesting: localSave,
    platformWritesBytesForTesting: platformWritesBytes,
    webDownloadForTesting: webDownload,
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
  );
}

// Darwin cannot publish an anonymous Linux inode or use Windows
// delete-on-close. Keep incomplete plaintext out of user-selected folders.
// Publication remains exclusive and fails closed across filesystems.
Future<Directory> _privateExportStaging() async {
  final cache = await getTemporaryDirectory();
  final root = await cache.resolveSymbolicLinks();
  final directory = Directory(path.join(root, 'cvt_pending_fat_exports'));
  await directory.create();
  if (await FileSystemEntity.type(directory.path, followLinks: false) !=
          FileSystemEntityType.directory ||
      !path.equals(await directory.resolveSymbolicLinks(), directory.path)) {
    throw const FileSystemException('Invalid export cache directory');
  }
  return directory;
}

Future<VeraCryptNativeExportWorkResult> runVeraCryptNativeFatExport({
  required ToolboxVeraCryptFat32Volume volume,
  required ToolboxVeraCryptFat32Entry entry,
  required File destination,
  required String expectedSha256,
  required ToolboxVeraCryptCancellationToken cancellationToken,
}) async {
  ToolboxVeraCryptFat32ExportTransaction? transaction;
  try {
    cancellationToken.throwIfCancelled();
    final staging = Platform.isMacOS || Platform.isIOS
        ? await _privateExportStaging()
        : null;
    cancellationToken.throwIfCancelled();
    transaction = await ToolboxVeraCryptFat32ExportTransaction.begin(
      destination: destination,
      appOwnedStaging: staging,
    );
    cancellationToken.throwIfCancelled();
    final summary = await volume.readFileChunks(
      entry: entry,
      cancellationToken: cancellationToken,
      expectedSha256: expectedSha256,
      onChunk: transaction.writeChunk,
    );
    cancellationToken.throwIfCancelled();
    await transaction.commit(
      expectedLength: summary.bytesRead,
      cancellationToken: cancellationToken,
    );
    return const VeraCryptNativeExportWorkResult(committed: true);
  } finally {
    // The root admission permit remains held while an interrupted transaction
    // closes its handle and removes its provisional plaintext sidecar. Once a
    // rename has committed, abort is intentionally an idempotent no-op.
    await transaction?.abort();
  }
}

bool sameVeraCryptExportPath(String left, String right) {
  final normalizedLeft = path.normalize(path.absolute(left));
  final normalizedRight = path.normalize(path.absolute(right));
  if (!kIsWeb && Platform.isWindows) {
    return normalizedLeft.toLowerCase() == normalizedRight.toLowerCase();
  }
  return normalizedLeft == normalizedRight;
}

Future<File> _availableVeraCryptFallbackDestination({
  required Directory directory,
  required String fileName,
}) async {
  final extension = path.extension(fileName);
  final stem = extension.isEmpty
      ? fileName
      : fileName.substring(0, fileName.length - extension.length);
  for (var index = 0; index <= 100; index += 1) {
    final candidateName = index == 0 ? fileName : '$stem ($index)$extension';
    final candidate = File(path.join(directory.path, candidateName));
    if (await FileSystemEntity.type(candidate.path, followLinks: false) ==
        FileSystemEntityType.notFound) {
      return candidate;
    }
  }
  throw StateError('no unused VeraCrypt export filename is available');
}

Directory _veraCryptFallbackExportDirectory(Directory appDocuments) {
  return Directory(
    path.join(appDocuments.path, 'crypto_security', 'veracrypt_export'),
  );
}

Future<File?> resolveVeraCryptNativeFatExportDestination({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required String dialogTitle,
  required String fileName,
  required String extension,
  required bool Function() isCurrent,
  CryptoSavePathPickerForTesting? pickerForTesting,
  Directory? fallbackDirectoryForTesting,
  Duration pickerTimeout = const Duration(seconds: 60),
  Duration adoptionTimeout = const Duration(seconds: 10),
}) async {
  final selected = await pickCryptoSavePathPurposeBound(
    interactionCoordinator: interactionCoordinator,
    purpose: purpose,
    dialogTitle: dialogTitle,
    fileName: fileName,
    extension: extension,
    isCurrent: isCurrent,
    pickerForTesting: pickerForTesting,
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
  );
  if (selected.outcome == ToolboxPickerSavePathOutcome.cancelledBeforeCommit) {
    return null;
  }
  if (!isCurrent()) {
    throw const ToolboxSecurityWorkCancelledException();
  }
  if (selected.outcome == ToolboxPickerSavePathOutcome.selected) {
    final selectedPath = selected.path!;
    validateCryptoProviderPathResource(selectedPath);
    if (!path.isAbsolute(selectedPath)) {
      throw const ToolboxCryptoException('Selected save path is invalid.');
    }
    final absolutePath = path.normalize(File(selectedPath).absolute.path);
    validateCryptoProviderPathResource(absolutePath);
    return File(absolutePath);
  }
  if (selected.outcome != ToolboxPickerSavePathOutcome.fallbackRequired) {
    throw StateError('Unexpected VeraCrypt save-path picker outcome');
  }

  final exportDirectory =
      fallbackDirectoryForTesting ??
      _veraCryptFallbackExportDirectory(
        await getApplicationDocumentsDirectory(),
      );
  if (!isCurrent()) {
    throw const ToolboxSecurityWorkCancelledException();
  }
  if (!await exportDirectory.exists()) {
    await exportDirectory.create(recursive: true);
  }
  if (!isCurrent()) {
    throw const ToolboxSecurityWorkCancelledException();
  }
  if (await FileSystemEntity.type(exportDirectory.path, followLinks: false) !=
      FileSystemEntityType.directory) {
    throw StateError('VeraCrypt fallback export directory is invalid');
  }
  await ToolboxVeraCryptFat32ExportTransaction.cleanupStalePendingExports(
    directory: exportDirectory,
    minimumAge: const Duration(minutes: 15),
  );
  if (!isCurrent()) {
    throw const ToolboxSecurityWorkCancelledException();
  }
  final safeFileName = sanitizeCryptoFallbackFileName(fileName);
  final destination = await _availableVeraCryptFallbackDestination(
    directory: exportDirectory,
    fileName: safeFileName,
  );
  if (!isCurrent()) {
    throw const ToolboxSecurityWorkCancelledException();
  }
  final normalizedDirectory = path.normalize(exportDirectory.absolute.path);
  final normalizedDestination = path.normalize(destination.absolute.path);
  if (!path.isWithin(normalizedDirectory, normalizedDestination)) {
    throw StateError('sanitized FAT export path escaped export directory');
  }
  return File(normalizedDestination);
}

@visibleForTesting
Future<String?> resolveVeraCryptNativeFatExportDestinationForTesting({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required bool Function() isCurrent,
  required CryptoSavePathPickerForTesting picker,
  required Directory fallbackDirectory,
  String fileName = 'veracrypt-export.bin',
  Duration pickerTimeout = const Duration(seconds: 60),
  Duration adoptionTimeout = const Duration(seconds: 10),
}) async {
  final destination = await resolveVeraCryptNativeFatExportDestination(
    interactionCoordinator: interactionCoordinator,
    purpose: 'veracrypt-fat-native-export-test',
    dialogTitle: 'VeraCrypt test export',
    fileName: fileName,
    extension: path.extension(fileName).replaceFirst('.', '').trim().isEmpty
        ? 'bin'
        : path.extension(fileName).replaceFirst('.', ''),
    isCurrent: isCurrent,
    pickerForTesting: picker,
    fallbackDirectoryForTesting: fallbackDirectory,
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
  );
  return destination?.path;
}

Future<void> cleanupStaleVeraCryptFallbackExports() async {
  if (kIsWeb) {
    return;
  }
  if (Platform.isMacOS || Platform.isIOS) {
    try {
      await ToolboxVeraCryptFat32ExportTransaction.cleanupStalePendingExports(
        directory: await _privateExportStaging(),
        minimumAge: const Duration(minutes: 15),
      );
    } on Object {
      // A cache error must not prevent recovery of older fallback exports.
    }
  }
  try {
    final documents = await getApplicationDocumentsDirectory();
    final exportDirectory = _veraCryptFallbackExportDirectory(documents);
    await ToolboxVeraCryptFat32ExportTransaction.cleanupStalePendingExports(
      directory: exportDirectory,
      minimumAge: const Duration(minutes: 15),
    );
  } on Object {
    // Recovery cleanup is best effort and never broadens beyond the canonical
    // app-owned export directory and pending filename.
  }
}
