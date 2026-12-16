import 'dart:async';
import 'dart:io';
import 'dart:math' show min;

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_crypto_file_store.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import 'crypto_android_document_save.dart';
import 'crypto_open_picker.dart';

const int _cryptoFallbackFileNameMaxLength = 180;
const int _cryptoFallbackExtensionMaxLength = 32;
const String _cryptoFallbackDefaultFileName = 'cipher_vault_export.bin';

const Set<String> _cryptoWindowsReservedBaseNames = <String>{
  'CON',
  'PRN',
  'AUX',
  'NUL',
  'COM1',
  'COM2',
  'COM3',
  'COM4',
  'COM5',
  'COM6',
  'COM7',
  'COM8',
  'COM9',
  'LPT1',
  'LPT2',
  'LPT3',
  'LPT4',
  'LPT5',
  'LPT6',
  'LPT7',
  'LPT8',
  'LPT9',
  'CONIN\$',
  'CONOUT\$',
};

final RegExp _cryptoPathSeparatorPattern = RegExp(r'[\\/]+');
final RegExp _cryptoWindowsInvalidFileNameCharsPattern = RegExp(r'[<>:"|?*]');
final RegExp _cryptoTrailingWindowsDotsAndSpacesPattern = RegExp(r'[. ]+$');

typedef CryptoSavePickerForTesting = Future<String?> Function({
  required String dialogTitle,
  required String fileName,
  required String extension,
  required Uint8List? bytes,
});

typedef CryptoProviderSaveVerifier = Future<bool> Function(
  String destination,
  Uint8List expected,
  bool Function() isCurrent,
);

typedef CryptoSavePathPickerForTesting = Future<String?> Function({
  required String dialogTitle,
  required String fileName,
  required String extension,
});

typedef CryptoLocalSaveForTesting = Future<String?> Function({
  required String? pickedPath,
  required Uint8List bytes,
  required void Function() cancellationCheckpoint,
});

sealed class _CryptoSavePickerOutcome {
  const _CryptoSavePickerOutcome();
}

final class _CryptoSavePickerValue extends _CryptoSavePickerOutcome {
  const _CryptoSavePickerValue(this.path);

  final String? path;
}

final class _CryptoSavePickerError extends _CryptoSavePickerOutcome {
  const _CryptoSavePickerError(this.error, this.stackTrace);

  final Object error;
  final StackTrace stackTrace;
}

final class _CryptoSavePickerCancelled extends _CryptoSavePickerOutcome {
  const _CryptoSavePickerCancelled();
}

final class _CryptoSavePickerTimedOut extends _CryptoSavePickerOutcome {
  const _CryptoSavePickerTimedOut();
}

final class _CryptoSavePickerUnimplemented extends _CryptoSavePickerOutcome {
  const _CryptoSavePickerUnimplemented();
}

/// Adopts a path-only save destination through a single-use picker identity.
///
/// This helper never supplies output bytes to the platform picker. Therefore
/// cancellation, timeout, replacement, and hard lifecycle boundaries are
/// always known to occur before a write commit. The selected path remains
/// operation-local and must be consumed by a transactional writer.
Future<ToolboxPickerSavePathResult> pickCryptoSavePathPurposeBound({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required String dialogTitle,
  required String fileName,
  required String extension,
  required bool Function() isCurrent,
  CryptoSavePathPickerForTesting? pickerForTesting,
  Duration pickerTimeout = cryptoKeyFilePickerTimeout,
  Duration adoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
}) async {
  if (pickerTimeout <= Duration.zero ||
      pickerTimeout > cryptoKeyFilePickerTimeout) {
    throw ArgumentError.value(pickerTimeout, 'pickerTimeout');
  }
  if (adoptionTimeout <= Duration.zero ||
      adoptionTimeout > cryptoKeyFilePickerTimeout) {
    throw ArgumentError.value(adoptionTimeout, 'adoptionTimeout');
  }
  ToolboxCryptoService.validateKeyFileNameResource(fileName);
  final safeFileName = sanitizeCryptoFallbackFileName(fileName);
  final safeExtension = sanitizeCryptoExtension(extension);
  if (!isCurrent()) {
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }
  if (!kIsWeb && (Platform.isAndroid || Platform.isIOS)) {
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.fallbackRequired,
    );
  }

  late final ToolboxPickerInteraction interaction;
  try {
    interaction = interactionCoordinator.begin(purpose: purpose);
  } on StateError {
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }

  final picker =
      pickerForTesting ??
      ({
        required String dialogTitle,
        required String fileName,
        required String extension,
      }) => FilePicker.saveFile(
        lockParentWindow: true,
        dialogTitle: dialogTitle,
        fileName: fileName,
        type: FileType.custom,
        allowedExtensions: <String>[extension],
        bytes: null,
      );
  final pickerFuture = Future<String?>.sync(
    () => picker(
      dialogTitle: dialogTitle,
      fileName: safeFileName,
      extension: safeExtension,
    ),
  );
  final timeoutCompleter = Completer<_CryptoSavePickerOutcome>();
  final timeoutTimer = Timer(
    pickerTimeout,
    () => timeoutCompleter.complete(const _CryptoSavePickerTimedOut()),
  );
  late final _CryptoSavePickerOutcome pickerOutcome;
  try {
    pickerOutcome = await Future.any(<Future<_CryptoSavePickerOutcome>>[
      pickerFuture.then<_CryptoSavePickerOutcome>(
        _CryptoSavePickerValue.new,
        onError: (Object error, StackTrace stackTrace) =>
            error is UnimplementedError
            ? const _CryptoSavePickerUnimplemented()
            : _CryptoSavePickerError(error, stackTrace),
      ),
      interaction.whenCancelled.then<_CryptoSavePickerOutcome>(
        (_) => const _CryptoSavePickerCancelled(),
      ),
      timeoutCompleter.future,
    ]);
  } finally {
    timeoutTimer.cancel();
  }

  if (pickerOutcome is _CryptoSavePickerCancelled) {
    _ignoreLateCryptoSavePickerResult(pickerFuture);
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }
  if (pickerOutcome is _CryptoSavePickerTimedOut) {
    interactionCoordinator.cancel(
      interaction,
      reason: ToolboxPickerCancellationReason.pickerTimedOut,
    );
    _ignoreLateCryptoSavePickerResult(pickerFuture);
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }
  if (pickerOutcome is _CryptoSavePickerError) {
    final stale =
        interaction.isCancelled ||
        !identical(interactionCoordinator.active, interaction);
    interactionCoordinator.cancel(interaction);
    if (stale) {
      return const ToolboxPickerSavePathResult(
        outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
    }
    Error.throwWithStackTrace(pickerOutcome.error, pickerOutcome.stackTrace);
  }

  final fallbackRequired = pickerOutcome is _CryptoSavePickerUnimplemented;
  final selectedPath = pickerOutcome is _CryptoSavePickerValue
      ? pickerOutcome.path
      : null;
  if (!interactionCoordinator.markPickerReturned(interaction)) {
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }
  final adoptable = await interactionCoordinator.waitUntilAdoptable(
    interaction,
    timeout: adoptionTimeout,
  );
  if (!adoptable ||
      !isCurrent() ||
      !interactionCoordinator.beginProviderMaterialization(interaction)) {
    interactionCoordinator.cancel(interaction);
    return const ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
  }

  try {
    validateCryptoProviderPathResource(selectedPath);
    if (!isCurrent() ||
        !interactionCoordinator.isCurrentMaterialization(interaction)) {
      interactionCoordinator.cancel(interaction);
      return const ToolboxPickerSavePathResult(
        outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
    }
    if (fallbackRequired) {
      interactionCoordinator.complete(interaction);
      return const ToolboxPickerSavePathResult(
        outcome: ToolboxPickerSavePathOutcome.fallbackRequired,
      );
    }
    if (selectedPath == null || selectedPath.trim().isEmpty) {
      interactionCoordinator.complete(interaction);
      return const ToolboxPickerSavePathResult(
        outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
    }
    if (selectedPath.trim() != selectedPath) {
      throw const ToolboxCryptoException('Selected save path is invalid.');
    }
    if (!interactionCoordinator.complete(interaction)) {
      return const ToolboxPickerSavePathResult(
        outcome: ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
    }
    return ToolboxPickerSavePathResult(
      outcome: ToolboxPickerSavePathOutcome.selected,
      path: selectedPath,
    );
  } on Object {
    interactionCoordinator.cancel(interaction);
    rethrow;
  }
}

Future<bool> _verifySavedBytes(
  String destination,
  Uint8List expected,
  bool Function() isCurrent,
) async {
  if (!isCurrent() ||
      !path.isAbsolute(destination) ||
      await FileSystemEntity.type(destination, followLinks: false) !=
          FileSystemEntityType.file) {
    return false;
  }
  final file = await File(destination).open();
  final chunk = Uint8List(min(64 * 1024, expected.length));
  try {
    if (await file.length() != expected.length) return false;
    var offset = 0;
    while (offset < expected.length) {
      if (!isCurrent()) return false;
      final count = await file.readInto(
        chunk,
        0,
        min(chunk.length, expected.length - offset),
      );
      if (count == 0 || !isCurrent()) return false;
      for (var i = 0; i < count; i++) {
        if (chunk[i] != expected[offset + i]) return false;
      }
      offset += count;
    }
    return await file.readByte() == -1 && isCurrent();
  } finally {
    wipeSensitiveBytes(chunk);
    await file.close();
  }
}

Future<ToolboxPickerSaveResult> saveCryptoBytesPurposeBound({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required String dialogTitle,
  required String fileName,
  required String extension,
  required Uint8List bytes,
  required List<String> fallbackSegments,
  required String fallbackFileName,
  required bool Function() isCurrent,
  CryptoSavePickerForTesting? pickerForTesting,
  CryptoLocalSaveForTesting? localSaveForTesting,
  bool? platformWritesBytesForTesting,
  bool? webDownloadForTesting,
  CryptoProviderSaveVerifier? verifyProviderSave,
  bool requireProviderReadback = false,
  bool useAndroidDocumentSave = false,
  bool allowReplacingSelectedFile = true,
  bool allowLocalFallback = true,
  Duration pickerTimeout = cryptoKeyFilePickerTimeout,
  Duration adoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
}) async {
  if (bytes.isEmpty) {
    throw const ToolboxCryptoFileWriteException(
      ToolboxCryptoFileWriteError.persistedBytesChanged,
      'Output bytes are empty.',
    );
  }
  if (pickerTimeout <= Duration.zero ||
      pickerTimeout > cryptoKeyFilePickerTimeout) {
    throw ArgumentError.value(pickerTimeout, 'pickerTimeout');
  }
  if (adoptionTimeout <= Duration.zero ||
      adoptionTimeout > cryptoKeyFilePickerTimeout) {
    throw ArgumentError.value(adoptionTimeout, 'adoptionTimeout');
  }
  ToolboxCryptoService.validateKeyFileNameResource(fileName);
  ToolboxCryptoService.validateKeyFileNameResource(fallbackFileName);
  final safeFileName = sanitizeCryptoFallbackFileName(fileName);
  final safeExtension = sanitizeCryptoExtension(extension);
  final platformWritesBytes =
      platformWritesBytesForTesting ?? cryptoPickerWritesSaveBytes;
  final isWebDownload = webDownloadForTesting ?? kIsWeb;

  if (!isCurrent()) {
    return const ToolboxPickerSaveResult(
      outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
      displayedName: null,
      platformCopyIrrevocable: false,
    );
  }
  late final ToolboxPickerInteraction interaction;
  try {
    interaction = interactionCoordinator.begin(purpose: purpose);
  } on StateError {
    return const ToolboxPickerSaveResult(
      outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
      displayedName: null,
      platformCopyIrrevocable: false,
    );
  }

  // A desktop local writer also exists in production (content media). It
  // must never switch an Android export back to the eager byte picker.
  if (useAndroidDocumentSave &&
      cryptoPickerSupportsDeferredAndroidSave &&
      pickerForTesting == null &&
      platformWritesBytesForTesting == null &&
      webDownloadForTesting == null &&
      verifyProviderSave == null) {
    return const CryptoAndroidDocumentSave().save(
      coordinator: interactionCoordinator,
      interaction: interaction,
      fileName: safeFileName,
      bytes: bytes,
      isCurrent: isCurrent,
      pickerTimeout: pickerTimeout,
      adoptionTimeout: adoptionTimeout,
    );
  }

  var platformCopyIrrevocable = false;
  final picker =
      pickerForTesting ??
      ({
        required String dialogTitle,
        required String fileName,
        required String extension,
        required Uint8List? bytes,
      }) => FilePicker.saveFile(
        lockParentWindow: true,
        dialogTitle: dialogTitle,
        fileName: fileName,
        type: FileType.custom,
        allowedExtensions: <String>[extension],
        bytes: bytes,
      );
  final pickerFuture = Future<String?>.sync(() {
    platformCopyIrrevocable = platformWritesBytes;
    return picker(
      dialogTitle: dialogTitle,
      fileName: safeFileName,
      extension: safeExtension,
      bytes: platformWritesBytes ? bytes : null,
    );
  });
  final timeoutCompleter = Completer<_CryptoSavePickerOutcome>();
  final timeoutTimer = Timer(
    pickerTimeout,
    () => timeoutCompleter.complete(const _CryptoSavePickerTimedOut()),
  );
  late final _CryptoSavePickerOutcome outcome;
  try {
    outcome = await Future.any(<Future<_CryptoSavePickerOutcome>>[
      pickerFuture.then<_CryptoSavePickerOutcome>(
        _CryptoSavePickerValue.new,
        onError: (Object error, StackTrace stackTrace) =>
            error is UnimplementedError
            ? const _CryptoSavePickerUnimplemented()
            : _CryptoSavePickerError(error, stackTrace),
      ),
      interaction.whenCancelled.then<_CryptoSavePickerOutcome>(
        (_) => const _CryptoSavePickerCancelled(),
      ),
      timeoutCompleter.future,
    ]);
  } finally {
    timeoutTimer.cancel();
  }

  ToolboxPickerSaveResult cancelledOrIndeterminate() {
    return ToolboxPickerSaveResult(
      outcome: platformCopyIrrevocable
          ? ToolboxPickerSaveOutcome.indeterminate
          : ToolboxPickerSaveOutcome.cancelledBeforeCommit,
      displayedName: null,
      platformCopyIrrevocable: platformCopyIrrevocable,
    );
  }

  if (outcome is _CryptoSavePickerCancelled) {
    _ignoreLateCryptoSavePickerResult(pickerFuture);
    return cancelledOrIndeterminate();
  }
  if (outcome is _CryptoSavePickerTimedOut) {
    interactionCoordinator.cancel(
      interaction,
      reason: ToolboxPickerCancellationReason.pickerTimedOut,
    );
    _ignoreLateCryptoSavePickerResult(pickerFuture);
    return cancelledOrIndeterminate();
  }
  if (outcome is _CryptoSavePickerError) {
    final stale =
        interaction.isCancelled ||
        !identical(interactionCoordinator.active, interaction);
    interactionCoordinator.cancel(interaction);
    if (platformCopyIrrevocable || stale) {
      return cancelledOrIndeterminate();
    }
    Error.throwWithStackTrace(outcome.error, outcome.stackTrace);
  }

  final useFallback = outcome is _CryptoSavePickerUnimplemented;
  if (useFallback && !allowLocalFallback) {
    interactionCoordinator.cancel(interaction);
    throw UnsupportedError('An explicit save destination is required.');
  }
  if (useFallback) {
    // A platform that explicitly reports the API as unimplemented did not
    // accept a provider copy. Continue through the app-owned transactional
    // fallback without claiming an irreversible platform boundary.
    platformCopyIrrevocable = false;
  }
  final pickedPath = outcome is _CryptoSavePickerValue ? outcome.path : null;
  if (!interactionCoordinator.markPickerReturned(interaction)) {
    return cancelledOrIndeterminate();
  }
  final adoptable = await interactionCoordinator.waitUntilAdoptable(
    interaction,
    timeout: adoptionTimeout,
  );
  if (!adoptable || !isCurrent()) {
    interactionCoordinator.cancel(interaction);
    return cancelledOrIndeterminate();
  }
  if (!interactionCoordinator.beginProviderMaterialization(interaction)) {
    return cancelledOrIndeterminate();
  }

  try {
    validateCryptoProviderPathResource(pickedPath);
  } on Object {
    interactionCoordinator.cancel(interaction);
    if (platformCopyIrrevocable) {
      return cancelledOrIndeterminate();
    }
    rethrow;
  }

  if (platformCopyIrrevocable) {
    var committed =
        isWebDownload || (pickedPath != null && pickedPath.isNotEmpty);
    // The deferred Android writer already verifies the actual destination.
    // An eager picker can instead return a path before its copy is readable.
    final verify =
        verifyProviderSave ??
        (requireProviderReadback ? _verifySavedBytes : null);
    if (committed && verify != null) {
      try {
        committed =
            pickedPath != null &&
            await verify(
              pickedPath,
              bytes,
              () =>
                  isCurrent() &&
                  interactionCoordinator.isCurrentMaterialization(interaction),
            ).timeout(const Duration(seconds: 30));
      } on Object {
        committed = false;
      }
      committed =
          committed &&
          isCurrent() &&
          interactionCoordinator.isCurrentMaterialization(interaction);
    }
    interactionCoordinator.complete(interaction);
    return ToolboxPickerSaveResult(
      outcome: committed
          ? ToolboxPickerSaveOutcome.committed
          : ToolboxPickerSaveOutcome.indeterminate,
      displayedName: committed && pickedPath != null
          ? _cryptoDisplayedSaveName(pickedPath)
          : null,
      platformCopyIrrevocable: true,
    );
  }

  if (!useFallback && (pickedPath == null || pickedPath.trim().isEmpty)) {
    interactionCoordinator.complete(interaction);
    return const ToolboxPickerSaveResult(
      outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
      displayedName: null,
      platformCopyIrrevocable: false,
    );
  }

  void checkpoint() {
    if (!isCurrent() ||
        !interactionCoordinator.isCurrentMaterialization(interaction)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  try {
    checkpoint();
    final savedPath = localSaveForTesting != null
        ? await localSaveForTesting(
            pickedPath: useFallback ? null : pickedPath,
            bytes: bytes,
            cancellationCheckpoint: checkpoint,
          )
        : await persistCryptoBytesAfterTypedSaveSelection(
            pickedPath: useFallback ? null : pickedPath,
            fallbackRequired: useFallback,
            bytes: bytes,
            fallbackSegments: fallbackSegments,
            fallbackFileName: fallbackFileName,
            allowReplacingSelectedFile: allowReplacingSelectedFile,
            cancellationCheckpoint: checkpoint,
          );
    if (savedPath == null) {
      interactionCoordinator.cancel(interaction);
      return const ToolboxPickerSaveResult(
        outcome: ToolboxPickerSaveOutcome.indeterminate,
        displayedName: null,
        platformCopyIrrevocable: false,
      );
    }
    // The transactional writer deliberately performs no cancellation check
    // after its rename boundary. Even if lifecycle cancellation won the race,
    // a returned path is a committed result and must stay non-retryable.
    interactionCoordinator.complete(interaction);
    return ToolboxPickerSaveResult(
      outcome: ToolboxPickerSaveOutcome.committed,
      displayedName: _cryptoDisplayedSaveName(savedPath),
      platformCopyIrrevocable: false,
    );
  } on ToolboxSecurityWorkCancelledException {
    interactionCoordinator.cancel(interaction);
    return const ToolboxPickerSaveResult(
      outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
      displayedName: null,
      platformCopyIrrevocable: false,
    );
  } on ToolboxCryptoFileWriteException catch (error) {
    interactionCoordinator.cancel(interaction);
    if (error.code == ToolboxCryptoFileWriteError.commitIndeterminate) {
      return const ToolboxPickerSaveResult(
        outcome: ToolboxPickerSaveOutcome.indeterminate,
        displayedName: null,
        platformCopyIrrevocable: false,
      );
    }
    rethrow;
  } on Object {
    if (interaction.isCancelled || !isCurrent()) {
      return const ToolboxPickerSaveResult(
        outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
        displayedName: null,
        platformCopyIrrevocable: false,
      );
    }
    interactionCoordinator.cancel(interaction);
    rethrow;
  }
}

void _ignoreLateCryptoSavePickerResult(Future<String?> pickerFuture) {
  unawaited(
    pickerFuture.then<void>(
      (_) {},
      onError: (Object _, StackTrace _) {
        // A stale platform error must not overwrite the replacement
        // interaction or become an unhandled asynchronous error.
      },
    ),
  );
}

String _cryptoDisplayedSaveName(String fullPath) {
  validateCryptoProviderPathResource(fullPath);
  final basename = _cryptoUntrustedBasename(fullPath);
  return sanitizeCryptoFallbackFileName(basename);
}

@visibleForTesting
Future<ToolboxPickerSaveResult> saveCryptoBytesPurposeBoundForTesting({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required Uint8List bytes,
  required bool Function() isCurrent,
  required CryptoSavePickerForTesting picker,
  CryptoLocalSaveForTesting? localSave,
  bool platformWritesBytes = false,
  bool webDownload = false,
  Duration pickerTimeout = cryptoKeyFilePickerTimeout,
  Duration adoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
}) {
  return saveCryptoBytesPurposeBound(
    interactionCoordinator: interactionCoordinator,
    purpose: purpose,
    dialogTitle: 'test-save',
    fileName: 'test-output.bin',
    extension: 'bin',
    bytes: bytes,
    fallbackSegments: const <String>['cipher_vault', 'tests'],
    fallbackFileName: 'test-output.bin',
    isCurrent: isCurrent,
    pickerForTesting: picker,
    localSaveForTesting: localSave,
    platformWritesBytesForTesting: platformWritesBytes,
    webDownloadForTesting: webDownload,
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
  );
}

@visibleForTesting
Future<ToolboxPickerSavePathResult> pickCryptoSavePathPurposeBoundForTesting({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required bool Function() isCurrent,
  required CryptoSavePathPickerForTesting picker,
  Duration pickerTimeout = cryptoKeyFilePickerTimeout,
  Duration adoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
}) {
  return pickCryptoSavePathPurposeBound(
    interactionCoordinator: interactionCoordinator,
    purpose: purpose,
    dialogTitle: 'test-save-path',
    fileName: 'test-output.bin',
    extension: 'bin',
    isCurrent: isCurrent,
    pickerForTesting: picker,
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
  );
}

Future<String?> persistCryptoBytesAfterTypedSaveSelection({
  required String? pickedPath,
  required bool fallbackRequired,
  required Uint8List bytes,
  required List<String> fallbackSegments,
  required String fallbackFileName,
  bool allowReplacingSelectedFile = true,
  void Function()? cancellationCheckpoint,
}) async {
  validateCryptoProviderPathResource(pickedPath);
  if (fallbackRequired && pickedPath != null) {
    throw ArgumentError.value(
      pickedPath,
      'pickedPath',
      'An app-owned fallback cannot also use a selected provider path.',
    );
  }
  if (!fallbackRequired && (pickedPath == null || pickedPath.trim().isEmpty)) {
    throw const ToolboxCryptoFileWriteException(
      ToolboxCryptoFileWriteError.invalidDirectory,
      'A typed selected save path is required.',
    );
  }
  if (!fallbackRequired) {
    final selectedPath = pickedPath!;
    if (cryptoPickerWritesSaveBytes) {
      // On mobile/Web the picker receives `bytes` and owns the irreversible
      // provider/download commit. Once it returns a path, do not apply a late
      // lifecycle checkpoint that could falsely report a retryable failure.
      return selectedPath;
    }
    cancellationCheckpoint?.call();
    final target = File(selectedPath).absolute;
    final targetType = await FileSystemEntity.type(
      target.path,
      followLinks: false,
    );
    cancellationCheckpoint?.call();
    final writer = ToolboxCryptoTransactionalFileWriter();
    final result = targetType == FileSystemEntityType.notFound
        ? await writer.writeNew(
            target: target,
            bytes: bytes,
            cancellationCheckpoint: cancellationCheckpoint,
          )
        : targetType == FileSystemEntityType.file && allowReplacingSelectedFile
        ? await writer.writeReplacing(
            target: target,
            bytes: bytes,
            cancellationCheckpoint: cancellationCheckpoint,
          )
        : targetType == FileSystemEntityType.file
        ? throw const ToolboxCryptoFileWriteException(
            ToolboxCryptoFileWriteError.outputCannotBeCreated,
            'Selected output path already exists.',
          )
        : throw const ToolboxCryptoFileWriteException(
            ToolboxCryptoFileWriteError.outputCannotBeCreated,
            'Selected output path is not a regular file.',
          );
    return result.outputPath;
  }
  if (kIsWeb) {
    // A Web download may already have been initiated by the picker even though
    // the browser does not disclose a local path.
    return null;
  }
  cancellationCheckpoint?.call();
  final appDir = await getApplicationDocumentsDirectory();
  cancellationCheckpoint?.call();
  final writer = ToolboxCryptoTransactionalFileWriter();
  final exportDir = await writer.ensureDirectoryChain(
    root: appDir,
    segments: fallbackSegments,
    cancellationCheckpoint: cancellationCheckpoint,
  );
  final safeFallbackFileName = sanitizeCryptoFallbackFileName(fallbackFileName);
  final result = await writer.writeUnique(
    directory: exportDir,
    preferredFileName: safeFallbackFileName,
    bytes: bytes,
    cancellationCheckpoint: cancellationCheckpoint,
  );
  return result.outputPath;
}

/// Transactionally copies an already materialized file to a typed save path.
/// The source is streamed in fixed-size chunks and is never loaded as one
/// buffer. Selected-file replacement uses a sibling backup for rollback.
Future<String?> persistCryptoFileAfterTypedSaveSelection({
  required String? pickedPath,
  required bool fallbackRequired,
  required String sourcePath,
  required List<String> fallbackSegments,
  required String fallbackFileName,
  required int maximumBytes,
  void Function()? cancellationCheckpoint,
}) async {
  validateCryptoProviderPathResource(pickedPath);
  validateCryptoProviderPathResource(sourcePath);
  if (fallbackRequired && pickedPath != null) {
    throw ArgumentError.value(pickedPath, 'pickedPath');
  }
  final source = File(sourcePath).absolute;
  if (await FileSystemEntity.type(source.path, followLinks: false) !=
      FileSystemEntityType.file) {
    throw const ToolboxCryptoException('File-backed output is unavailable.');
  }
  final sourceLength = await source.length();
  validateCryptoPickedFileSize(sourceLength, maximumBytes);
  cancellationCheckpoint?.call();

  late final File target;
  if (fallbackRequired) {
    final appDirectory = await getApplicationDocumentsDirectory();
    final writer = ToolboxCryptoTransactionalFileWriter();
    final directory = await writer.ensureDirectoryChain(
      root: appDirectory,
      segments: fallbackSegments,
      cancellationCheckpoint: cancellationCheckpoint,
    );
    target = await _uniqueCryptoFileTarget(
      directory,
      sanitizeCryptoFallbackFileName(fallbackFileName),
    );
  } else {
    if (pickedPath == null || pickedPath.trim().isEmpty) {
      throw const ToolboxCryptoException('A save path is required.');
    }
    target = File(pickedPath).absolute;
  }
  if (path.equals(source.path, target.path)) {
    throw const ToolboxCryptoException('Source and output paths must differ.');
  }
  await _copyCryptoFileTransactionally(
    source: source,
    sourceLength: sourceLength,
    target: target,
    cancellationCheckpoint: cancellationCheckpoint,
  );
  return target.path;
}

Future<File> _uniqueCryptoFileTarget(
  Directory directory,
  String fileName,
) async {
  final extension = path.extension(fileName);
  final base = path.basenameWithoutExtension(fileName);
  for (var index = 0; index < 10000; index += 1) {
    final suffix = index == 0 ? '' : '_$index';
    final candidate = File(path.join(directory.path, '$base$suffix$extension'));
    if (await FileSystemEntity.type(candidate.path, followLinks: false) ==
        FileSystemEntityType.notFound) {
      return candidate;
    }
  }
  throw const ToolboxCryptoException('A unique output path cannot be created.');
}

/// Reserves no bytes and returns an unoccupied app-document path for a
/// path-only native writer. The writer must still use exclusive creation to
/// close the race between this lookup and the eventual commit.
Future<String> uniqueCryptoFallbackPath({
  required List<String> segments,
  required String fileName,
  void Function()? cancellationCheckpoint,
}) async {
  cancellationCheckpoint?.call();
  final appDirectory = await getApplicationDocumentsDirectory();
  final writer = ToolboxCryptoTransactionalFileWriter();
  final directory = await writer.ensureDirectoryChain(
    root: appDirectory,
    segments: segments,
    cancellationCheckpoint: cancellationCheckpoint,
  );
  cancellationCheckpoint?.call();
  final target = await _uniqueCryptoFileTarget(
    directory,
    sanitizeCryptoFallbackFileName(fileName),
  );
  cancellationCheckpoint?.call();
  return target.path;
}

Future<void> _copyCryptoFileTransactionally({
  required File source,
  required int sourceLength,
  required File target,
  void Function()? cancellationCheckpoint,
}) async {
  final parentType = await FileSystemEntity.type(
    target.parent.path,
    followLinks: false,
  );
  final targetType = await FileSystemEntity.type(
    target.path,
    followLinks: false,
  );
  if (parentType != FileSystemEntityType.directory ||
      (targetType != FileSystemEntityType.notFound &&
          targetType != FileSystemEntityType.file)) {
    throw const ToolboxCryptoException('Selected output path is invalid.');
  }
  final pending = File('${target.path}.pending.${_cryptoRandomSuffix()}');
  File? backup;
  var ownsPending = false;
  var committed = false;
  try {
    await pending.create(exclusive: true);
    ownsPending = true;
    final input = await source.open(mode: FileMode.read);
    RandomAccessFile? output;
    try {
      output = await pending.open(mode: FileMode.append);
      var remaining = sourceLength;
      while (remaining > 0) {
        cancellationCheckpoint?.call();
        final chunk = await input.read(
          remaining < 1024 * 1024 ? remaining : 1024 * 1024,
        );
        if (chunk.isEmpty) {
          throw const ToolboxCryptoException(
            'File-backed output is incomplete.',
          );
        }
        await output.writeFrom(chunk);
        remaining -= chunk.length;
      }
      if (await input.readByte() != -1) {
        throw const ToolboxCryptoException('File-backed output changed.');
      }
      await output.flush();
    } finally {
      try {
        await output?.close();
      } finally {
        await input.close();
      }
    }
    if (await pending.length() != sourceLength) {
      throw const ToolboxCryptoException('File-backed output is incomplete.');
    }
    cancellationCheckpoint?.call();
    if (await FileSystemEntity.type(target.path, followLinks: false) !=
        targetType) {
      throw const ToolboxCryptoException(
        'Selected output changed during export.',
      );
    }
    if (targetType == FileSystemEntityType.file) {
      backup = await target.rename(
        '${target.path}.backup.${_cryptoRandomSuffix()}',
      );
    }
    try {
      cancellationCheckpoint?.call();
      if (await FileSystemEntity.type(target.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        throw const ToolboxCryptoException(
          'Selected output changed during export.',
        );
      }
      await pending.rename(target.path);
      committed = true;
    } catch (_) {
      if (backup != null &&
          await FileSystemEntity.type(target.path, followLinks: false) ==
              FileSystemEntityType.notFound) {
        await backup.rename(target.path);
        backup = null;
      }
      rethrow;
    }
  } finally {
    if (!committed && ownsPending) {
      await _deleteCryptoLeafBestEffort(pending);
    }
    // A failed rollback can leave the backup as the user's only original.
    if (committed && backup != null) {
      await _deleteCryptoLeafBestEffort(backup);
    }
  }
}

String _cryptoRandomSuffix() {
  final bytes = randomCryptoBytes(12);
  try {
    return bytes.map((value) => value.toRadixString(16).padLeft(2, '0')).join();
  } finally {
    wipeCryptoBytes(bytes);
  }
}

Future<void> _deleteCryptoLeafBestEffort(File file) async {
  try {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.file) await file.delete();
    if (type == FileSystemEntityType.link) await Link(file.path).delete();
  } on Object {
    // Transaction cleanup is best effort and never follows links.
  }
}

bool get cryptoPickerWritesSaveBytes {
  if (kIsWeb) {
    return true;
  }
  return Platform.isAndroid || Platform.isIOS;
}

bool get cryptoPickerSupportsDeferredAndroidSave =>
    !kIsWeb && Platform.isAndroid;

/// For callers opting into the two-stage Android writer, only eager providers
/// receive payload bytes while the destination dialog is still open.
bool get cryptoPickerSubmitsBytesDuringSelection =>
    cryptoPickerWritesSaveBytes && !cryptoPickerSupportsDeferredAndroidSave;

String sanitizeCryptoFallbackFileName(String fallbackFileName) {
  var fileName = _cryptoUntrustedBasename(fallbackFileName);
  fileName = _stripCryptoControlCharacters(fileName);
  fileName = fileName.replaceAll(_cryptoPathSeparatorPattern, '');
  fileName = fileName.replaceAll(_cryptoWindowsInvalidFileNameCharsPattern, '');
  fileName = fileName.trim().replaceAll(
    _cryptoTrailingWindowsDotsAndSpacesPattern,
    '',
  );
  if (_isCryptoEmptyFileName(fileName)) {
    return _cryptoFallbackDefaultFileName;
  }
  fileName = _avoidCryptoWindowsReservedFileName(fileName);
  fileName = _limitCryptoFileNameLength(fileName);
  if (_isCryptoEmptyFileName(fileName)) {
    return _cryptoFallbackDefaultFileName;
  }
  return fileName;
}

String cryptoExtensionForUntrustedFileName(String fileName) {
  final safeFileName = sanitizeCryptoFallbackFileName(fileName);
  return sanitizeCryptoExtension(path.extension(safeFileName));
}

String _cryptoUntrustedBasename(String fileName) {
  final normalized = fileName.trim().replaceAll('\\', '/');
  if (normalized.isEmpty) {
    return '';
  }
  final segments = normalized
      .split('/')
      .where((segment) => segment.isNotEmpty)
      .toList(growable: false);
  if (segments.isEmpty) {
    return '';
  }
  return segments.last;
}

String _stripCryptoControlCharacters(String value) {
  final buffer = StringBuffer();
  for (final rune in value.runes) {
    if (!_isCryptoControlRune(rune)) {
      buffer.writeCharCode(rune);
    }
  }
  return buffer.toString();
}

bool _isCryptoControlRune(int rune) {
  return rune <= 0x1F || (rune >= 0x7F && rune <= 0x9F);
}

bool _isCryptoEmptyFileName(String fileName) {
  return fileName.isEmpty || fileName == '.' || fileName == '..';
}

String _avoidCryptoWindowsReservedFileName(String fileName) {
  final extension = path.extension(fileName);
  final baseName = extension.isEmpty
      ? fileName
      : fileName.substring(0, fileName.length - extension.length);
  final windowsBaseName = baseName
      .replaceAll(_cryptoTrailingWindowsDotsAndSpacesPattern, '')
      .toUpperCase();
  if (!_cryptoWindowsReservedBaseNames.contains(windowsBaseName)) {
    return fileName;
  }
  return '_$fileName';
}

String _limitCryptoFileNameLength(String fileName) {
  if (fileName.length <= _cryptoFallbackFileNameMaxLength) {
    return fileName;
  }
  var extension = path.extension(fileName);
  if (extension.length > _cryptoFallbackExtensionMaxLength) {
    extension = '';
  }
  final baseName = extension.isEmpty
      ? fileName
      : fileName.substring(0, fileName.length - extension.length);
  final maxBaseNameLength = _cryptoFallbackFileNameMaxLength - extension.length;
  if (maxBaseNameLength <= 0) {
    return _cryptoFallbackDefaultFileName;
  }
  final truncatedBaseName = _truncateCryptoString(
    baseName,
    maxBaseNameLength,
  ).trim().replaceAll(_cryptoTrailingWindowsDotsAndSpacesPattern, '');
  if (_isCryptoEmptyFileName(truncatedBaseName)) {
    return _cryptoFallbackDefaultFileName;
  }
  return '$truncatedBaseName$extension';
}

String sanitizeCryptoExtension(String extension) {
  var safeExtension = _cryptoUntrustedBasename(extension);
  safeExtension = _stripCryptoControlCharacters(safeExtension);
  safeExtension = safeExtension.replaceAll(_cryptoPathSeparatorPattern, '');
  safeExtension = safeExtension.replaceAll(
    _cryptoWindowsInvalidFileNameCharsPattern,
    '',
  );
  safeExtension = safeExtension.trim();
  while (safeExtension.startsWith('.')) {
    safeExtension = safeExtension.substring(1);
  }
  final lastDotIndex = safeExtension.lastIndexOf('.');
  if (lastDotIndex >= 0) {
    safeExtension = safeExtension.substring(lastDotIndex + 1);
  }
  safeExtension = _truncateCryptoString(
    safeExtension,
    _cryptoFallbackExtensionMaxLength,
  ).trim();
  if (safeExtension.isEmpty) {
    return 'bin';
  }
  return safeExtension;
}

String _truncateCryptoString(String value, int maxLength) {
  if (value.length <= maxLength) {
    return value;
  }
  final buffer = StringBuffer();
  var length = 0;
  for (final rune in value.runes) {
    final character = String.fromCharCode(rune);
    if (length + character.length > maxLength) {
      break;
    }
    buffer.write(character);
    length += character.length;
  }
  return buffer.toString();
}
