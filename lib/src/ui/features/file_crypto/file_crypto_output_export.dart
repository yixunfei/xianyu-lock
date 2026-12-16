import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import 'file_crypto_export_contracts.dart';
import 'file_crypto_export_transaction.dart';
import 'file_crypto_page_dependencies.dart';

Future<String> createFileCryptoTemporaryTarget(String _) async {
  if (kIsWeb) {
    throw const ToolboxCryptoException('Output file cannot be created.');
  }
  return (await fileCryptoTempSession()).newOpaqueTarget();
}

Future<void> deleteFileCryptoTemporaryOutput(String? outputPath) async {
  try {
    await deleteFileCryptoTemporaryOutputStrict(outputPath);
  } on Object {
    // Cache cleanup is best-effort; never delete outside the dedicated root.
  }
}

Future<void> deleteFileCryptoTemporaryOutputStrict(String? outputPath) async {
  if (kIsWeb || outputPath == null || outputPath.trim().isEmpty) {
    return;
  }
  await (await fileCryptoTempSession()).deleteOwnedFile(outputPath);
}

String? fileCryptoDisplayedSavePath(String? savedPath) {
  if (savedPath == null) {
    return null;
  }
  return path.basename(savedPath);
}

Future<ToolboxPickerSavePathResult> resolveFileCryptoTemporaryExportTarget({
  required String dialogTitle,
  required String fileName,
  required String extension,
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required bool Function() isCurrent,
  FileCryptoSavePickerForTesting? savePicker,
  Directory? fallbackExportDirectoryForTesting,
  Future<bool> Function()? authorizeAfterPicker,
  Duration pickerTimeout = const Duration(seconds: 60),
  Duration adoptionTimeout = const Duration(seconds: 10),
}) async {
  if (kIsWeb) {
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }
  final usesPlatformPathPicker = !Platform.isAndroid && !Platform.isIOS;
  if (usesPlatformPathPicker) {
    final selectedResult = await pickCryptoSavePathPurposeBound(
      interactionCoordinator: interactionCoordinator,
      purpose: 'file-crypto-temporary-output-export',
      dialogTitle: dialogTitle,
      fileName: fileName,
      extension: extension,
      isCurrent: isCurrent,
      pickerForTesting: savePicker == null
          ? null
          : ({required dialogTitle, required fileName, required extension}) =>
                savePicker(),
      pickerTimeout: pickerTimeout,
      adoptionTimeout: adoptionTimeout,
    );
    if (selectedResult.outcome ==
        ToolboxPickerSavePathOutcome.cancelledBeforeCommit) {
      return selectedResult;
    }
    if (authorizeAfterPicker != null && !await authorizeAfterPicker()) {
      return const ToolboxPickerSavePathResult(
        outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
    }
    if (!isCurrent()) {
      return const ToolboxPickerSavePathResult(
        outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
    }
    if (selectedResult.outcome == ToolboxPickerSavePathOutcome.selected) {
      final selectedPath = selectedResult.path!;
      validateCryptoProviderPathResource(selectedPath);
      if (!path.isAbsolute(selectedPath)) {
        throw const ToolboxCryptoException('Selected save path is invalid.');
      }
      final absolutePath = path.normalize(File(selectedPath).absolute.path);
      validateCryptoProviderPathResource(absolutePath);
      return ToolboxPickerSavePathResult(
        outcome: ToolboxPickerSavePathOutcome.selected,
        path: absolutePath,
      );
    }
    if (selectedResult.outcome !=
        ToolboxPickerSavePathOutcome.fallbackRequired) {
      throw StateError('Unexpected File Crypto save-path picker outcome');
    }
  }

  if (!isCurrent()) {
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }
  final exportDirectory =
      fallbackExportDirectoryForTesting ??
      Directory(
        path.join(
          (await getApplicationDocumentsDirectory()).path,
          'cipher_vault',
          'files',
        ),
      );
  if (!isCurrent()) {
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }
  if (!await exportDirectory.exists()) {
    await exportDirectory.create(recursive: true);
  }
  if (!isCurrent()) {
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }
  if (await FileSystemEntity.type(exportDirectory.path, followLinks: false) !=
      FileSystemEntityType.directory) {
    throw const ToolboxCryptoException('Output directory is invalid.');
  }
  final targetPath = await _unusedFileCryptoExportPath(
    exportDirectory,
    fileName,
  );
  if (!isCurrent()) {
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }
  final normalizedDirectory = path.normalize(exportDirectory.absolute.path);
  final normalizedTarget = path.normalize(File(targetPath).absolute.path);
  if (!path.isWithin(normalizedDirectory, normalizedTarget)) {
    throw const ToolboxCryptoException('Output file path is invalid.');
  }
  return ToolboxPickerSavePathResult(
    outcome: ToolboxPickerSavePathOutcome.selected,
    path: normalizedTarget,
  );
}

@visibleForTesting
Future<ToolboxPickerSavePathResult>
resolveFileCryptoTemporaryExportTargetForTesting({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required bool Function() isCurrent,
  required FileCryptoSavePickerForTesting savePicker,
  required Directory fallbackExportDirectory,
  Future<bool> Function()? authorizeAfterPicker,
  Duration pickerTimeout = const Duration(seconds: 60),
  Duration adoptionTimeout = const Duration(seconds: 10),
}) {
  return resolveFileCryptoTemporaryExportTarget(
    dialogTitle: 'File Crypto test export',
    fileName: 'file-crypto-export.bin',
    extension: 'bin',
    interactionCoordinator: interactionCoordinator,
    isCurrent: isCurrent,
    savePicker: savePicker,
    fallbackExportDirectoryForTesting: fallbackExportDirectory,
    authorizeAfterPicker: authorizeAfterPicker,
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
  );
}

Future<String> _unusedFileCryptoExportPath(
  Directory directory,
  String preferredName,
) async {
  final safeName = sanitizeCryptoFallbackFileName(preferredName);
  final extension = path.extension(safeName);
  final baseName = path.basenameWithoutExtension(safeName);
  for (var index = 0; index < 10000; index += 1) {
    final suffix = index == 0 ? '' : '_$index';
    final candidate = File(
      path.join(directory.path, '$baseName$suffix$extension'),
    );
    if (await FileSystemEntity.type(candidate.path, followLinks: false) ==
        FileSystemEntityType.notFound) {
      return candidate.path;
    }
  }
  throw const ToolboxCryptoException('Output file cannot be created.');
}

Future<FileCryptoExportCopyResult> scheduleFileCryptoExportCopy({
  required ToolboxSecurityWorkAdmissionController controller,
  required String sourcePath,
  required String targetPath,
  required String expectedSha256,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  bool normalizePrivateTimestamps = false,
  FileCryptoExportHooksForTesting? hooks,
  FutureOr<void> Function(FileCryptoExportCopyResultForTesting result)?
  disposeCancelledResultForTesting,
}) async {
  FileCryptoExportCopyResult? committedAfterCancellation;
  try {
    return await controller.schedule<FileCryptoExportCopyResult>(
      spec: buildFileCryptoExportWorkSpec(
        operationId: nextFileCryptoAdmissionOperationId('export-copy'),
      ),
      cancellationToken: cancellationToken,
      body: () => copyFileCryptoOutputBounded(
        sourcePath: sourcePath,
        targetPath: targetPath,
        expectedSha256: expectedSha256,
        normalizePrivateTimestamps: normalizePrivateTimestamps,
        cancellationToken: cancellationToken,
        hooks: hooks,
      ),
      disposeCancelledResult: (cancelledResult) async {
        if (cancelledResult.committed) {
          // A rename that really completed is an irreversible success even if
          // lifecycle cancellation raced with the body result. Preserve that
          // fact so the caller never reports a retryable export failure.
          committedAfterCancellation = cancelledResult;
        }
        final disposer = disposeCancelledResultForTesting;
        if (disposer != null) {
          await disposer(
            FileCryptoExportCopyResultForTesting(
              targetPath: cancelledResult.targetPath,
              committed: cancelledResult.committed,
            ),
          );
        }
      },
    );
  } on ToolboxSecurityWorkCancelledException {
    final committed = committedAfterCancellation;
    if (committed != null) {
      return committed;
    }
    rethrow;
  }
}
