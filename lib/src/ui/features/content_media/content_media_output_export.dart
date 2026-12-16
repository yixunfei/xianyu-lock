import 'package:path/path.dart' as path;

import 'content_media_page_dependencies.dart';

Future<ContentMediaExportResultForTesting> writeContentMediaExportBytes({
  required Uint8List bytes,
  required String dialogTitle,
  required String fileName,
  required String extension,
  required List<String> fallbackSegments,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required bool Function() isCurrent,
}) async {
  throwIfContentMediaWorkCancelled(cancellationToken);
  final saveResult = await saveCryptoBytesPurposeBound(
    interactionCoordinator: interactionCoordinator,
    useAndroidDocumentSave: true,
    purpose: purpose,
    dialogTitle: dialogTitle,
    fileName: fileName,
    extension: extension,
    bytes: bytes,
    fallbackSegments: fallbackSegments,
    fallbackFileName: fileName,
    isCurrent: () => !cancellationToken.isCancelled && isCurrent(),
    pickerTimeout: contentMediaPickerInteractionTimeout,
    adoptionTimeout: contentMediaPickerAdoptionTimeout,
    localSaveForTesting:
        ({
          required pickedPath,
          required bytes,
          required cancellationCheckpoint,
        }) async {
          cancellationCheckpoint();
          throwIfContentMediaWorkCancelled(cancellationToken);
          final targetPath = await resolveContentMediaNativeExportTarget(
            pickedPath: pickedPath,
            fallbackSegments: fallbackSegments,
            fallbackFileName: fileName,
            cancellationToken: cancellationToken,
          );
          cancellationCheckpoint();
          final localResult = await writeContentMediaNativeExport(
            bytes: bytes,
            targetPath: targetPath,
            cancellationToken: cancellationToken,
          );
          return localResult.committed ? targetPath : null;
        },
  );
  return switch (saveResult.outcome) {
    ToolboxPickerSaveOutcome.cancelledBeforeCommit =>
      const ContentMediaExportResultForTesting.cancelled(),
    ToolboxPickerSaveOutcome.indeterminate =>
      const ContentMediaExportResultForTesting(
        savedPath: null,
        committed: true,
        cancelledByUser: false,
        indeterminate: true,
      ),
    ToolboxPickerSaveOutcome.committed => ContentMediaExportResultForTesting(
      savedPath: saveResult.displayedName,
      committed: true,
      cancelledByUser: false,
    ),
  };
}

Future<String> resolveContentMediaNativeExportTarget({
  required String? pickedPath,
  required List<String> fallbackSegments,
  required String fallbackFileName,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
}) async {
  throwIfContentMediaWorkCancelled(cancellationToken);
  if (pickedPath != null) {
    return validateContentMediaExportTargetPath(
      pickedPath,
      requireAbsent: true,
      cancellationToken: cancellationToken,
    );
  }
  if (kIsWeb) {
    throw const ToolboxContentMediaException('Export target is unavailable.');
  }

  final appDirectory = (await getApplicationDocumentsDirectory()).absolute;
  throwIfContentMediaWorkCancelled(cancellationToken);
  await validateContentMediaExportDirectory(
    appDirectory,
    cancellationToken: cancellationToken,
  );
  var exportDirectory = appDirectory;
  for (final rawSegment in fallbackSegments) {
    if (rawSegment.isEmpty ||
        rawSegment.length > 64 ||
        sanitizeCryptoFallbackFileName(rawSegment) != rawSegment) {
      throw const ToolboxContentMediaException('Export directory is invalid.');
    }
    final next = Directory(path.join(exportDirectory.path, rawSegment));
    final type = await FileSystemEntity.type(next.path, followLinks: false);
    throwIfContentMediaWorkCancelled(cancellationToken);
    if (type == FileSystemEntityType.notFound) {
      await next.create();
      throwIfContentMediaWorkCancelled(cancellationToken);
    } else if (type != FileSystemEntityType.directory) {
      throw const ToolboxContentMediaException('Export directory is invalid.');
    }
    await validateContentMediaExportDirectory(
      next,
      cancellationToken: cancellationToken,
    );
    exportDirectory = next;
  }

  final safeName = sanitizeCryptoFallbackFileName(fallbackFileName);
  final extension = path.extension(safeName);
  final stem = path.basenameWithoutExtension(safeName);
  for (var suffix = 0; suffix < 10000; suffix += 1) {
    throwIfContentMediaWorkCancelled(cancellationToken);
    final candidateName = suffix == 0 ? safeName : '$stem-$suffix$extension';
    final candidate = path.join(exportDirectory.path, candidateName);
    final type = await FileSystemEntity.type(candidate, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      return validateContentMediaExportTargetPath(
        candidate,
        requireAbsent: true,
        cancellationToken: cancellationToken,
      );
    }
  }
  throw const ToolboxContentMediaException('Export target is unavailable.');
}

Future<void> commitFinalContentMedia({
  required ToolboxSecurityWorkAdmissionController controller,
  required Uint8List bytes,
  required String target,
  required ToolboxSecurityWorkCancellationToken cancellation,
  required void Function() ensureCurrent,
}) async {
  final saved = await scheduleContentMediaExport(
    controller: controller,
    operationId: nextContentMediaAdmissionOperationId('last-decrypt-export'),
    sourceBytes: bytes,
    cancellationToken: cancellation,
    ensureCurrent: ensureCurrent,
    exportOperation: (bytes) => writeContentMediaNativeExport(
      bytes: bytes,
      targetPath: target,
      cancellationToken: cancellation,
    ),
  );
  if (!saved.committed) throw const ToolboxSecurityWorkCancelledException();
}
