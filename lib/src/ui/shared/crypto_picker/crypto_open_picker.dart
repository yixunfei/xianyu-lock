import 'dart:async';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/crypto_native/crypto_native_random.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../crypto_tool_widgets.dart';
import 'crypto_picker_formatters.dart';

export 'crypto_picker_platform_policy.dart';

/// Keeps paste/select-all editing affordances while removing copy, cut, share,
/// web-search, lookup and platform/custom actions (including Android
/// PROCESS_TEXT) from sensitive input menus.
///
/// This reduces accidental exfiltration but cannot protect against a malicious
/// IME, accessibility service, hardware-keyboard hook, compromised framework or
/// OS. Those actors can observe text before this menu policy is applied.
Widget sensitiveTextFieldContextMenuBuilder(
  BuildContext context,
  EditableTextState editableTextState,
) => cryptoToolSensitiveTextFieldContextMenuBuilder(context, editableTextState);

@visibleForTesting
List<ContextMenuButtonItem> sensitiveTextFieldContextMenuItemsForTesting(
  Iterable<ContextMenuButtonItem> items,
) => cryptoToolSensitiveTextFieldContextMenuItems(items);

void wipeCryptoBytes(Uint8List? bytes) {
  wipeSensitiveBytes(bytes);
}

void wipeCryptoKeyFileInputs(Iterable<ToolboxCryptoKeyFileInput> entries) {
  for (final entry in entries) {
    entry.wipe();
  }
}

void wipeCryptoListBestEffort(List<int>? bytes) {
  wipeSensitiveListBestEffort(bytes);
}

void wipeCryptoPlatformFileBytes(PlatformFile file) {
  wipeCryptoListBestEffort(file.bytes);
}

Uint8List randomCryptoBytes(int length) {
  final random = CryptoNativeRandom();
  return Uint8List.fromList(
    List<int>.generate(length, (_) => random.nextInt(256)),
  );
}

class CryptoPickedFile {
  const CryptoPickedFile({
    required this.name,
    required this.bytes,
    this.path,
    this.extension,
  });

  final String name;
  final Uint8List bytes;
  final String? path;
  final String? extension;
}

/// A path-backed picker result for large, non-secret media. The carrier body
/// is never copied into a Dart byte buffer. [ownedByApp] is true only for a
/// provider stream materialized into the app temporary directory.
final class CryptoPickedPathFile {
  const CryptoPickedPathFile({
    required this.name,
    required this.path,
    required this.length,
    required this.extension,
    required this.ownedByApp,
  });

  final String name;
  final String path;
  final int length;
  final String? extension;
  final bool ownedByApp;

  Future<void> dispose() async {
    if (!ownedByApp) return;
    try {
      await File(path).delete();
    } on Object {
      // Temporary-file cleanup is best effort; the path is app-owned and can
      // be reclaimed by the OS cache policy if a provider crashes.
    }
  }
}

Future<Directory> cryptoTemporaryDirectory() async {
  try {
    return await getTemporaryDirectory();
  } on MissingPluginException {
    return Directory.systemTemp;
  } on UnimplementedError {
    return Directory.systemTemp;
  }
}

Future<CryptoPickedFile> materializeCryptoPickedFile(
  PlatformFile file, {
  required int maxBytes,
}) async {
  // Content providers and Web tests are not constrained by host filesystem
  // basename rules. Bound and validate metadata before any trim, extension
  // split, status rendering, JSON encoding, or payload read.
  try {
    ToolboxCryptoService.validateKeyFileNameResource(file.name);
    final bytes = await readCryptoPlatformFile(file, maxBytes: maxBytes);
    final validatedExtension = path.extension(file.name);
    return CryptoPickedFile(
      name: file.name,
      bytes: bytes,
      path: file.path,
      extension: validatedExtension.isEmpty
          ? null
          : validatedExtension.substring(1),
    );
  } finally {
    // Name validation precedes the reader's own ownership guard. Keep the
    // outer guard so hostile metadata still wipes already-resident bytes.
    wipeCryptoPlatformFileBytes(file);
  }
}

@visibleForTesting
Future<({String name, Uint8List bytes, String? path, String? extension})>
materializeCryptoPickedFileForTesting(
  PlatformFile file, {
  required int maxBytes,
}) async {
  final result = await materializeCryptoPickedFile(file, maxBytes: maxBytes);
  return (
    name: result.name,
    bytes: result.bytes,
    path: result.path,
    extension: result.extension,
  );
}

typedef CryptoPlatformFilesPickerForTesting =
    Future<List<PlatformFile>?> Function();

typedef CryptoPurposeBoundPickerMaterializer<T> = FutureOr<T?> Function(
  List<PlatformFile> files,
  CryptoProviderReadBudget providerReadBudget,
);

sealed class _CryptoPurposeBoundPickerOutcome {
  const _CryptoPurposeBoundPickerOutcome();
}

final class _CryptoPurposeBoundPickerResult
    extends _CryptoPurposeBoundPickerOutcome {
  const _CryptoPurposeBoundPickerResult(this.files);

  final List<PlatformFile>? files;
}

final class _CryptoPurposeBoundPickerError
    extends _CryptoPurposeBoundPickerOutcome {
  const _CryptoPurposeBoundPickerError(this.error, this.stackTrace);

  final Object error;
  final StackTrace stackTrace;
}

final class _CryptoPurposeBoundPickerCancelled
    extends _CryptoPurposeBoundPickerOutcome {
  const _CryptoPurposeBoundPickerCancelled();
}

final class _CryptoPurposeBoundPickerTimedOut
    extends _CryptoPurposeBoundPickerOutcome {
  const _CryptoPurposeBoundPickerTimedOut();
}

Future<_CryptoPurposeBoundPickerOutcome>
_waitForCryptoPurposeBoundPickerOutcome({
  required Future<List<PlatformFile>?> pickerFuture,
  required ToolboxPickerInteraction interaction,
  required Duration pickerTimeout,
}) async {
  final timeoutCompleter = Completer<_CryptoPurposeBoundPickerOutcome>();
  final timeoutTimer = Timer(
    pickerTimeout,
    () => timeoutCompleter.complete(const _CryptoPurposeBoundPickerTimedOut()),
  );
  try {
    return await Future.any(<Future<_CryptoPurposeBoundPickerOutcome>>[
      pickerFuture.then<_CryptoPurposeBoundPickerOutcome>(
        _CryptoPurposeBoundPickerResult.new,
        onError: (Object error, StackTrace stackTrace) =>
            _CryptoPurposeBoundPickerError(error, stackTrace),
      ),
      interaction.whenCancelled.then<_CryptoPurposeBoundPickerOutcome>(
        (_) => const _CryptoPurposeBoundPickerCancelled(),
      ),
      timeoutCompleter.future,
    ]);
  } finally {
    timeoutTimer.cancel();
  }
}

Future<List<PlatformFile>> _adoptCryptoPurposeBoundPickerFiles({
  required _CryptoPurposeBoundPickerOutcome outcome,
  required Future<List<PlatformFile>?> pickerFuture,
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
  required Duration adoptionTimeout,
}) async {
  if (outcome is _CryptoPurposeBoundPickerCancelled) {
    _wipeLateCryptoPickerResult(pickerFuture);
    throw const ToolboxSecurityWorkCancelledException();
  }
  if (outcome is _CryptoPurposeBoundPickerTimedOut) {
    interactionCoordinator.cancel(
      interaction,
      reason: ToolboxPickerCancellationReason.pickerTimedOut,
    );
    _wipeLateCryptoPickerResult(pickerFuture);
    throw const ToolboxCryptoException(
      'File picker exceeded its safe interaction deadline.',
    );
  }
  if (outcome is _CryptoPurposeBoundPickerError) {
    if (interaction.isCancelled ||
        !identical(interactionCoordinator.active, interaction)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    interactionCoordinator.cancel(interaction);
    Error.throwWithStackTrace(outcome.error, outcome.stackTrace);
  }
  final files =
      (outcome as _CryptoPurposeBoundPickerResult).files ??
      const <PlatformFile>[];
  if (!interactionCoordinator.markPickerReturned(interaction)) {
    _wipeCryptoPickerFiles(files);
    throw const ToolboxSecurityWorkCancelledException();
  }
  final adoptable = await interactionCoordinator.waitUntilAdoptable(
    interaction,
    timeout: adoptionTimeout,
  );
  if (!adoptable ||
      !interactionCoordinator.beginProviderMaterialization(interaction)) {
    _wipeCryptoPickerFiles(files);
    throw const ToolboxSecurityWorkCancelledException();
  }
  return files;
}

/// Runs one untrusted platform picker through a non-reusable interaction
/// capability before allowing provider materialization.
///
/// A successful [materialize] callback must return app-owned data. Any
/// resident provider bytes are wiped after the callback settles, regardless of
/// whether the interaction completes, is replaced, times out, or loses trust.
Future<T?> runPurposeBoundCryptoOpenPicker<T>({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required CryptoPlatformFilesPickerForTesting picker,
  required CryptoPurposeBoundPickerMaterializer<T> materialize,
  required void Function(T value) disposeMaterialized,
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

  late final ToolboxPickerInteraction interaction;
  try {
    interaction = interactionCoordinator.begin(purpose: purpose);
  } on StateError {
    throw const ToolboxSecurityWorkCancelledException();
  }
  final pickerFuture = Future<List<PlatformFile>?>.sync(picker);
  final outcome = await _waitForCryptoPurposeBoundPickerOutcome(
    pickerFuture: pickerFuture,
    interaction: interaction,
    pickerTimeout: pickerTimeout,
  );
  final files = await _adoptCryptoPurposeBoundPickerFiles(
    outcome: outcome,
    pickerFuture: pickerFuture,
    interactionCoordinator: interactionCoordinator,
    interaction: interaction,
    adoptionTimeout: adoptionTimeout,
  );

  T? materialized;
  try {
    materialized = await Future<T?>.sync(
      () => materialize(
        files,
        CryptoProviderReadBudget(
          isCancelled: () =>
              !interactionCoordinator.isCurrentMaterialization(interaction),
          whenCancelled: interaction.whenCancelled,
        ),
      ),
    );
    if (!interactionCoordinator.complete(interaction)) {
      final stale = materialized;
      materialized = null;
      if (stale != null) {
        disposeMaterialized(stale);
      }
      throw const ToolboxSecurityWorkCancelledException();
    }
    return materialized;
  } catch (error, stackTrace) {
    final stale = materialized;
    materialized = null;
    if (stale != null) {
      disposeMaterialized(stale);
    }
    if (interaction.isCancelled ||
        !interactionCoordinator.isCurrentMaterialization(interaction)) {
      Error.throwWithStackTrace(
        const ToolboxSecurityWorkCancelledException(),
        stackTrace,
      );
    }
    interactionCoordinator.cancel(interaction);
    Error.throwWithStackTrace(error, stackTrace);
  } finally {
    _wipeCryptoPickerFiles(files);
  }
}

Future<CryptoPickedFile?> pickCryptoFilePurposeBound({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required int maxBytes,
  List<String>? allowedExtensions,
  FileType? pickerType,
  CryptoPlatformFilesPickerForTesting? pickerForTesting,
  Duration pickerTimeout = cryptoKeyFilePickerTimeout,
  Duration adoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
}) {
  final effectivePickerType =
      pickerType ??
      (allowedExtensions == null ? FileType.any : FileType.custom);
  if (allowedExtensions != null && effectivePickerType != FileType.custom) {
    throw ArgumentError.value(
      pickerType,
      'pickerType',
      'Allowed extensions require FileType.custom.',
    );
  }
  final normalizedExtensions = allowedExtensions
      ?.map((value) => value.toLowerCase())
      .toSet();
  return runPurposeBoundCryptoOpenPicker<CryptoPickedFile>(
    interactionCoordinator: interactionCoordinator,
    purpose: purpose,
    picker:
        pickerForTesting ??
        () async {
          final picked = await FilePicker.pickFiles(
            lockParentWindow: true,
            allowMultiple: false,
            type: effectivePickerType,
            allowedExtensions: effectivePickerType == FileType.custom
                ? allowedExtensions
                : null,
            withData: false,
            withReadStream: true,
          );
          return picked?.files;
        },
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
    materialize: (files, providerReadBudget) async {
      if (files.isEmpty) {
        return null;
      }
      if (files.length != 1) {
        throw const ToolboxCryptoException(
          'File picker returned an invalid selection count.',
        );
      }
      final file = files.single;
      ToolboxCryptoService.validateKeyFileNameResource(file.name);
      final extension = path.extension(file.name);
      final normalizedExtension = extension.isEmpty
          ? null
          : extension.substring(1).toLowerCase();
      if (normalizedExtensions != null &&
          (normalizedExtension == null ||
              !normalizedExtensions.contains(normalizedExtension))) {
        throw const ToolboxCryptoException(
          'Selected file extension is invalid.',
        );
      }
      Uint8List? bytes;
      try {
        bytes = await readCryptoPlatformFile(
          file,
          maxBytes: maxBytes,
          providerReadBudget: providerReadBudget,
        );
        return CryptoPickedFile(
          name: file.name,
          bytes: bytes,
          path: file.path,
          extension: normalizedExtension,
        );
      } catch (_) {
        wipeCryptoBytes(bytes);
        rethrow;
      }
    },
    disposeMaterialized: (file) => wipeCryptoBytes(file.bytes),
  );
}

/// Picks a path-backed media source without materializing the carrier body.
/// Providers that expose only a content stream are copied in bounded chunks to
/// an app-owned temporary file so all four native platforms share the same
/// random-access backend. Set [allowProviderMaterialization] to false for
/// secrets that must never enter a Dart byte buffer or provider stream.
Future<CryptoPickedPathFile?> pickCryptoFilePathPurposeBound({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required int maxBytes,
  Map<String, int>? extensionMaxBytes,
  List<String>? allowedExtensions,
  FileType? pickerType,
  bool allowProviderMaterialization = true,
  CryptoPlatformFilesPickerForTesting? pickerForTesting,
  Duration pickerTimeout = cryptoKeyFilePickerTimeout,
  Duration adoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
}) {
  final effectivePickerType =
      pickerType ??
      (allowedExtensions == null ? FileType.any : FileType.custom);
  if (allowedExtensions != null && effectivePickerType != FileType.custom) {
    throw ArgumentError.value(
      pickerType,
      'pickerType',
      'Allowed extensions require FileType.custom.',
    );
  }
  final normalizedExtensions = allowedExtensions
      ?.map((value) => value.toLowerCase())
      .toSet();
  return runPurposeBoundCryptoOpenPicker<CryptoPickedPathFile>(
    interactionCoordinator: interactionCoordinator,
    purpose: purpose,
    picker:
        pickerForTesting ??
        () async {
          final picked = await FilePicker.pickFiles(
            lockParentWindow: true,
            allowMultiple: false,
            type: effectivePickerType,
            allowedExtensions: effectivePickerType == FileType.custom
                ? allowedExtensions
                : null,
            withData: false,
            withReadStream: true,
          );
          return picked?.files;
        },
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
    materialize: (files, providerReadBudget) async {
      if (files.length != 1) {
        if (files.isEmpty) return null;
        throw const ToolboxCryptoException(
          'File picker returned an invalid selection count.',
        );
      }
      final file = files.single;
      ToolboxCryptoService.validateKeyFileNameResource(file.name);
      final extension = path.extension(file.name);
      final normalizedExtension = extension.isEmpty
          ? null
          : extension.substring(1).toLowerCase();
      if (normalizedExtensions != null &&
          (normalizedExtension == null ||
              !normalizedExtensions.contains(normalizedExtension))) {
        throw const ToolboxCryptoException(
          'Selected file extension is invalid.',
        );
      }
      final effectiveMaxBytes = normalizedExtension == null
          ? maxBytes
          : extensionMaxBytes?[normalizedExtension] ?? maxBytes;
      if (effectiveMaxBytes <= 0 || effectiveMaxBytes > maxBytes) {
        throw ArgumentError.value(effectiveMaxBytes, 'extensionMaxBytes');
      }
      return _materializeCryptoPickedPathFile(
        file,
        maxBytes: effectiveMaxBytes,
        providerReadBudget: providerReadBudget,
        normalizedExtension: normalizedExtension,
        allowProviderMaterialization: allowProviderMaterialization,
      );
    },
    disposeMaterialized: (file) => unawaited(file.dispose()),
  );
}

Future<CryptoPickedPathFile> _materializeCryptoPickedPathFile(
  PlatformFile file, {
  required int maxBytes,
  required CryptoProviderReadBudget providerReadBudget,
  required String? normalizedExtension,
  required bool allowProviderMaterialization,
}) async {
  final filePath = file.path;
  validateCryptoProviderPathResource(filePath);
  if (!kIsWeb && filePath != null && filePath.trim().isNotEmpty) {
    final type = await providerReadBudget.waitFor<FileSystemEntityType>(
      FileSystemEntity.type(filePath, followLinks: false),
      timeoutMessage:
          'Selected file provider timed out before opening the file.',
    );
    if (type == FileSystemEntityType.file) {
      final length = await providerReadBudget.waitFor<int>(
        File(filePath).length(),
        timeoutMessage:
            'Selected file provider timed out before reporting its length.',
      );
      validateCryptoPickedFileSize(length, maxBytes);
      return CryptoPickedPathFile(
        name: file.name,
        path: File(filePath).absolute.path,
        length: length,
        extension: normalizedExtension,
        ownedByApp: false,
      );
    }
  }
  if (!allowProviderMaterialization) {
    throw const ToolboxCryptoException(
      'Selected file provider does not expose a native file path.',
    );
  }

  final temporaryDirectory = await providerReadBudget.waitFor<Directory>(
    cryptoTemporaryDirectory(),
    timeoutMessage: 'Selected file provider timed out before creating a file.',
  );
  final temporary = File(
    path.join(
      temporaryDirectory.path,
      '.cipher-vault-stego-${randomCryptoBytes(12).map((value) => value.toRadixString(16).padLeft(2, '0')).join()}.tmp',
    ),
  );
  var committed = false;
  try {
    final output = await temporary.open(mode: FileMode.write);
    var length = 0;
    try {
      final resident = file.bytes;
      if (resident != null) {
        providerReadBudget.throwIfCancelled();
        validateCryptoPickedFileSize(resident.length, maxBytes);
        await output.writeFrom(resident);
        length = resident.length;
      } else if (file.readStream != null) {
        length = await _copyCryptoStreamToFileBounded(
          file.readStream!,
          output,
          maxBytes: maxBytes,
          providerReadBudget: providerReadBudget,
        );
      } else {
        throw const ToolboxCryptoException('Selected file cannot be read.');
      }
    } finally {
      await output.close();
      wipeCryptoPlatformFileBytes(file);
    }
    validateCryptoPickedFileSize(length, maxBytes);
    committed = true;
    return CryptoPickedPathFile(
      name: file.name,
      path: temporary.absolute.path,
      length: length,
      extension: normalizedExtension,
      ownedByApp: true,
    );
  } finally {
    if (!committed) {
      try {
        await temporary.delete();
      } on Object {
        // Best effort cleanup on provider cancellation or malformed data.
      }
    }
  }
}

Future<int> _copyCryptoStreamToFileBounded(
  Stream<List<int>> stream,
  RandomAccessFile output, {
  required int maxBytes,
  required CryptoProviderReadBudget providerReadBudget,
}) async {
  final iterator = StreamIterator<List<int>>(stream);
  var total = 0;
  try {
    while (await providerReadBudget.waitFor<bool>(
      iterator.moveNext(),
      timeoutMessage:
          'Selected file provider timed out before making progress.',
    )) {
      final chunk = iterator.current;
      try {
        providerReadBudget.consumeEvent();
        if (chunk.length > maxBytes - total) {
          throw ToolboxCryptoException(
            'Selected file is too large. Limit: ${formatCryptoBytes(maxBytes)}.',
          );
        }
        if (chunk.isNotEmpty) {
          await output.writeFrom(chunk);
          total += chunk.length;
        }
      } finally {
        wipeCryptoListBestEffort(chunk);
      }
    }
    return total;
  } finally {
    try {
      await iterator.cancel().timeout(providerReadBudget.cancelCleanupTimeout);
    } on Object {
      // Cancellation is bounded to prevent a hostile provider from retaining
      // the picker operation indefinitely.
    }
  }
}

typedef CryptoKeyFilePickerForTesting = Future<List<PlatformFile>?> Function();

ToolboxPickerHostLifecycle cryptoPickerHostLifecycle(AppLifecycleState state) {
  return switch (state) {
    AppLifecycleState.resumed => ToolboxPickerHostLifecycle.resumed,
    AppLifecycleState.inactive => ToolboxPickerHostLifecycle.inactive,
    AppLifecycleState.hidden => ToolboxPickerHostLifecycle.hidden,
    AppLifecycleState.paused => ToolboxPickerHostLifecycle.paused,
    AppLifecycleState.detached => ToolboxPickerHostLifecycle.detached,
  };
}

const Duration cryptoKeyFilePickerTimeout = Duration(seconds: 60);
const Duration cryptoKeyFilePickerAdoptionTimeout = Duration(seconds: 10);

sealed class _CryptoKeyFilePickerOutcome {
  const _CryptoKeyFilePickerOutcome();
}

final class _CryptoKeyFilePickerResult extends _CryptoKeyFilePickerOutcome {
  const _CryptoKeyFilePickerResult(this.files);

  final List<PlatformFile>? files;
}

final class _CryptoKeyFilePickerError extends _CryptoKeyFilePickerOutcome {
  const _CryptoKeyFilePickerError(this.error, this.stackTrace);

  final Object error;
  final StackTrace stackTrace;
}

final class _CryptoKeyFilePickerCancelled extends _CryptoKeyFilePickerOutcome {
  const _CryptoKeyFilePickerCancelled();
}

final class _CryptoKeyFilePickerTimedOut extends _CryptoKeyFilePickerOutcome {
  const _CryptoKeyFilePickerTimedOut();
}

Future<_CryptoKeyFilePickerOutcome> _waitForCryptoKeyFilePickerOutcome({
  required Future<List<PlatformFile>?> pickerFuture,
  required ToolboxPickerInteraction interaction,
  required Duration pickerTimeout,
}) async {
  final timeoutCompleter = Completer<_CryptoKeyFilePickerOutcome>();
  final timeoutTimer = Timer(
    pickerTimeout,
    () => timeoutCompleter.complete(const _CryptoKeyFilePickerTimedOut()),
  );
  try {
    return await Future.any(<Future<_CryptoKeyFilePickerOutcome>>[
      pickerFuture.then<_CryptoKeyFilePickerOutcome>(
        _CryptoKeyFilePickerResult.new,
        onError: (Object error, StackTrace stackTrace) =>
            _CryptoKeyFilePickerError(error, stackTrace),
      ),
      interaction.whenCancelled.then<_CryptoKeyFilePickerOutcome>(
        (_) => const _CryptoKeyFilePickerCancelled(),
      ),
      timeoutCompleter.future,
    ]);
  } finally {
    timeoutTimer.cancel();
  }
}

Future<List<PlatformFile>> _adoptCryptoKeyFilePickerFiles({
  required _CryptoKeyFilePickerOutcome outcome,
  required Future<List<PlatformFile>?> pickerFuture,
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
  required Duration adoptionTimeout,
}) async {
  if (outcome is _CryptoKeyFilePickerCancelled) {
    _wipeLateCryptoPickerResult(pickerFuture);
    throw const ToolboxSecurityWorkCancelledException();
  }
  if (outcome is _CryptoKeyFilePickerTimedOut) {
    interactionCoordinator.cancel(
      interaction,
      reason: ToolboxPickerCancellationReason.pickerTimedOut,
    );
    _wipeLateCryptoPickerResult(pickerFuture);
    throw const ToolboxCryptoException(
      'File picker exceeded its safe interaction deadline.',
    );
  }
  if (outcome is _CryptoKeyFilePickerError) {
    if (interaction.isCancelled ||
        !identical(interactionCoordinator.active, interaction)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    interactionCoordinator.cancel(interaction);
    Error.throwWithStackTrace(outcome.error, outcome.stackTrace);
  }
  final files =
      (outcome as _CryptoKeyFilePickerResult).files ?? const <PlatformFile>[];
  if (!interactionCoordinator.markPickerReturned(interaction)) {
    _wipeCryptoPickerFiles(files);
    throw const ToolboxSecurityWorkCancelledException();
  }
  final adoptable = await interactionCoordinator.waitUntilAdoptable(
    interaction,
    timeout: adoptionTimeout,
  );
  if (!adoptable ||
      !interactionCoordinator.beginProviderMaterialization(interaction)) {
    _wipeCryptoPickerFiles(files);
    throw const ToolboxSecurityWorkCancelledException();
  }
  return files;
}

Future<List<ToolboxCryptoKeyFileInput>> pickCryptoKeyFileInputs({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
  CryptoKeyFilePickerForTesting? pickerForTesting,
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
  if (!identical(interactionCoordinator.active, interaction) ||
      interaction.phase != ToolboxPickerInteractionPhase.invokingPicker) {
    throw const ToolboxSecurityWorkCancelledException();
  }

  final pickerFuture = Future<List<PlatformFile>?>.sync(() async {
    final testingPicker = pickerForTesting;
    if (testingPicker != null) {
      return testingPicker();
    }
    final picked = await FilePicker.pickFiles(
      lockParentWindow: true,
      allowMultiple: true,
      type: FileType.any,
      withData: false,
      withReadStream: true,
    );
    return picked?.files;
  });
  final outcome = await _waitForCryptoKeyFilePickerOutcome(
    pickerFuture: pickerFuture,
    interaction: interaction,
    pickerTimeout: pickerTimeout,
  );
  final files = await _adoptCryptoKeyFilePickerFiles(
    outcome: outcome,
    pickerFuture: pickerFuture,
    interactionCoordinator: interactionCoordinator,
    interaction: interaction,
    adoptionTimeout: adoptionTimeout,
  );

  List<ToolboxCryptoKeyFileInput>? entries;
  try {
    entries = files.isEmpty
        ? const <ToolboxCryptoKeyFileInput>[]
        : await _materializeCryptoKeyFileInputs(
            files,
            providerReadBudget: CryptoProviderReadBudget(
              isCancelled: () =>
                  !interactionCoordinator.isCurrentMaterialization(interaction),
              whenCancelled: interaction.whenCancelled,
            ),
          );
    if (!interactionCoordinator.complete(interaction)) {
      wipeCryptoKeyFileInputs(entries);
      throw const ToolboxSecurityWorkCancelledException();
    }
    return entries;
  } catch (error, stackTrace) {
    if (interaction.isCancelled ||
        !interactionCoordinator.isCurrentMaterialization(interaction)) {
      wipeCryptoKeyFileInputs(entries ?? const <ToolboxCryptoKeyFileInput>[]);
      Error.throwWithStackTrace(
        const ToolboxSecurityWorkCancelledException(),
        stackTrace,
      );
    }
    interactionCoordinator.cancel(interaction);
    Error.throwWithStackTrace(error, stackTrace);
  }
}

@visibleForTesting
Future<List<ToolboxCryptoKeyFileInput>> pickCryptoKeyFileInputsForTesting({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
  required CryptoKeyFilePickerForTesting picker,
  Duration pickerTimeout = cryptoKeyFilePickerTimeout,
  Duration adoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
}) {
  return pickCryptoKeyFileInputs(
    interactionCoordinator: interactionCoordinator,
    interaction: interaction,
    pickerForTesting: picker,
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
  );
}

void _wipeLateCryptoPickerResult(Future<List<PlatformFile>?> pickerFuture) {
  unawaited(
    pickerFuture.then<void>(
      (files) => _wipeCryptoPickerFiles(files ?? const <PlatformFile>[]),
      onError: (Object _, StackTrace _) {
        // A stale platform/provider error must not become an unhandled error or
        // overwrite the status of the replacement picker interaction.
      },
    ),
  );
}

void _wipeCryptoPickerFiles(Iterable<PlatformFile> files) {
  for (final file in files) {
    wipeCryptoPlatformFileBytes(file);
  }
}

Future<List<ToolboxCryptoKeyFileInput>> _materializeCryptoKeyFileInputs(
  List<PlatformFile> files, {
  int maximumFiles = ToolboxCryptoService.maxCombinedKeyFileCount,
  int maximumFileBytes = ToolboxCryptoService.maxKeyFileBytes,
  int maximumCombinedBytes = ToolboxCryptoService.maxCombinedKeyFileBytes,
  int maximumNameCodeUnits = ToolboxCryptoService.maxKeyFileNameCodeUnits,
  int maximumNameUtf8Bytes = ToolboxCryptoService.maxKeyFileNameUtf8Bytes,
  void Function(ToolboxCryptoKeyFileInput entry)? onEntryMaterialized,
  CryptoProviderReadBudget? providerReadBudget,
}) async {
  final entries = <ToolboxCryptoKeyFileInput>[];
  try {
    if (maximumFiles <= 0 ||
        maximumFiles > ToolboxCryptoService.maxCombinedKeyFileCount) {
      throw ArgumentError.value(maximumFiles, 'maximumFiles');
    }
    if (maximumFileBytes < ToolboxCryptoService.minKeyFileBytes ||
        maximumFileBytes > ToolboxCryptoService.maxKeyFileBytes) {
      throw ArgumentError.value(maximumFileBytes, 'maximumFileBytes');
    }
    if (maximumCombinedBytes < ToolboxCryptoService.minKeyFileBytes ||
        maximumCombinedBytes > ToolboxCryptoService.maxCombinedKeyFileBytes) {
      throw ArgumentError.value(maximumCombinedBytes, 'maximumCombinedBytes');
    }
    if (maximumNameCodeUnits <= 0 ||
        maximumNameCodeUnits > ToolboxCryptoService.maxKeyFileNameCodeUnits) {
      throw ArgumentError.value(maximumNameCodeUnits, 'maximumNameCodeUnits');
    }
    if (maximumNameUtf8Bytes <= 0 ||
        maximumNameUtf8Bytes > ToolboxCryptoService.maxKeyFileNameUtf8Bytes) {
      throw ArgumentError.value(maximumNameUtf8Bytes, 'maximumNameUtf8Bytes');
    }
    if (files.length > maximumFiles) {
      throw const ToolboxCryptoException('Too many key files were selected.');
    }

    final readBudget = providerReadBudget ?? CryptoProviderReadBudget();
    var actualTotalBytes = 0;
    for (final file in files) {
      readBudget.throwIfCancelled();
      ToolboxCryptoService.validateKeyFileNameResource(
        file.name,
        maximumCodeUnits: maximumNameCodeUnits,
        maximumUtf8Bytes: maximumNameUtf8Bytes,
      );
      Uint8List? rawBytes;
      ToolboxCryptoKeyFileInput? uncommittedEntry;
      try {
        rawBytes = await readCryptoPlatformFile(
          file,
          maxBytes: maximumFileBytes,
          providerReadBudget: readBudget,
        );
        readBudget.throwIfCancelled();
        if (rawBytes.length < ToolboxCryptoService.minKeyFileBytes) {
          throw const ToolboxCryptoException(
            'Key file length must be between 32 bytes and 1 MB.',
          );
        }
        if (rawBytes.length > maximumCombinedBytes - actualTotalBytes) {
          throw const ToolboxCryptoException(
            'Combined key files are too large.',
          );
        }
        uncommittedEntry = ToolboxCryptoKeyFileInput(
          name: file.name,
          bytes: rawBytes,
        );
        entries.add(uncommittedEntry);
        final entry = uncommittedEntry;
        uncommittedEntry = null;
        actualTotalBytes += rawBytes.length;
        onEntryMaterialized?.call(entry);
        readBudget.throwIfCancelled();
      } finally {
        wipeCryptoBytes(uncommittedEntry?.bytes);
        wipeCryptoBytes(rawBytes);
      }
    }
    readBudget.throwIfCancelled();
    return entries;
  } catch (_) {
    wipeCryptoKeyFileInputs(entries);
    rethrow;
  } finally {
    for (final file in files) {
      wipeCryptoPlatformFileBytes(file);
    }
  }
}

@visibleForTesting
Future<List<ToolboxCryptoKeyFileInput>>
materializeCryptoKeyFileInputsForTesting(
  List<PlatformFile> files, {
  int maximumFiles = ToolboxCryptoService.maxCombinedKeyFileCount,
  int maximumFileBytes = ToolboxCryptoService.maxKeyFileBytes,
  int maximumCombinedBytes = ToolboxCryptoService.maxCombinedKeyFileBytes,
  int maximumNameCodeUnits = ToolboxCryptoService.maxKeyFileNameCodeUnits,
  int maximumNameUtf8Bytes = ToolboxCryptoService.maxKeyFileNameUtf8Bytes,
  void Function(ToolboxCryptoKeyFileInput entry)? onEntryMaterialized,
  int maximumProviderEvents = _cryptoProviderMaximumReadEvents,
  Duration providerIdleTimeout = _cryptoProviderIdleTimeout,
  Duration providerTotalTimeout = _cryptoProviderTotalTimeout,
  Duration providerCancelCleanupTimeout = _cryptoProviderCancelCleanupTimeout,
  bool Function()? isCancelled,
  Future<void>? whenCancelled,
}) {
  return _materializeCryptoKeyFileInputs(
    files,
    maximumFiles: maximumFiles,
    maximumFileBytes: maximumFileBytes,
    maximumCombinedBytes: maximumCombinedBytes,
    maximumNameCodeUnits: maximumNameCodeUnits,
    maximumNameUtf8Bytes: maximumNameUtf8Bytes,
    onEntryMaterialized: onEntryMaterialized,
    providerReadBudget: CryptoProviderReadBudget(
      maximumEvents: maximumProviderEvents,
      idleTimeout: providerIdleTimeout,
      totalTimeout: providerTotalTimeout,
      cancelCleanupTimeout: providerCancelCleanupTimeout,
      isCancelled: isCancelled,
      whenCancelled: whenCancelled,
    ),
  );
}

Future<Uint8List> readCryptoPlatformFile(
  PlatformFile file, {
  required int maxBytes,
  CryptoProviderReadBudget? providerReadBudget,
}) async {
  final readBudget = providerReadBudget ?? CryptoProviderReadBudget();
  try {
    final filePath = file.path;
    validateCryptoProviderPathResource(filePath);
    final bytes = file.bytes;
    if (bytes != null) {
      // A descriptor exposing both sources is admitted through exactly one
      // bounded source. Prefer the already-resident bytes and never subscribe
      // to the stream, avoiding a provider-controlled third full copy.
      readBudget.throwIfCancelled();
      validateCryptoPickedFileSize(bytes.length, maxBytes);
      return Uint8List.fromList(bytes);
    }
    final readStream = file.readStream;
    if (readStream != null) {
      return await _readCryptoStreamBytesBounded(
        readStream,
        maxBytes: maxBytes,
        providerReadBudget: readBudget,
      );
    }
    if (!kIsWeb && filePath != null && filePath.trim().isNotEmpty) {
      final sourceType = await readBudget.waitFor<FileSystemEntityType>(
        FileSystemEntity.type(filePath, followLinks: false),
        timeoutMessage:
            'Selected file provider timed out before opening the file.',
      );
      if (sourceType != FileSystemEntityType.file) {
        throw const ToolboxCryptoException(
          'Selected file provider did not return a regular file.',
        );
      }
      final source = File(filePath);
      final diskLength = await readBudget.waitFor<int>(
        source.length(),
        timeoutMessage:
            'Selected file provider timed out before reporting its length.',
      );
      validateCryptoPickedFileSize(diskLength, maxBytes);
      return await _readCryptoStreamBytesBounded(
        source.openRead(),
        maxBytes: maxBytes,
        providerReadBudget: readBudget,
      );
    }
    throw const ToolboxCryptoException('Selected file cannot be read.');
  } finally {
    wipeCryptoPlatformFileBytes(file);
  }
}

const int _cryptoProviderMaximumReadEvents = 8192;
const int _cryptoProviderMaximumPathUnits = 4096;
const Duration _cryptoProviderIdleTimeout = Duration(seconds: 5);
const Duration _cryptoProviderTotalTimeout = Duration(seconds: 60);
const Duration _cryptoProviderCancelCleanupTimeout = Duration(seconds: 2);

final class CryptoProviderReadBudget {
  CryptoProviderReadBudget({
    this.maximumEvents = _cryptoProviderMaximumReadEvents,
    this.idleTimeout = _cryptoProviderIdleTimeout,
    this.totalTimeout = _cryptoProviderTotalTimeout,
    this.cancelCleanupTimeout = _cryptoProviderCancelCleanupTimeout,
    this.isCancelled,
    this.whenCancelled,
  }) : _clock = Stopwatch()..start() {
    if (maximumEvents <= 0 ||
        maximumEvents > 1 << 20 ||
        idleTimeout <= Duration.zero ||
        totalTimeout < idleTimeout ||
        totalTimeout > const Duration(minutes: 10) ||
        cancelCleanupTimeout <= Duration.zero ||
        cancelCleanupTimeout > _cryptoProviderCancelCleanupTimeout) {
      throw ArgumentError('Invalid provider read budget.');
    }
  }

  final int maximumEvents;
  final Duration idleTimeout;
  final Duration totalTimeout;
  final Duration cancelCleanupTimeout;
  final bool Function()? isCancelled;
  final Future<void>? whenCancelled;
  final Stopwatch _clock;
  int _events = 0;

  Duration nextWait() {
    throwIfCancelled();
    final remaining = totalTimeout - _clock.elapsed;
    if (remaining <= Duration.zero) {
      throw const ToolboxCryptoException(
        'Selected file provider exceeded the read deadline.',
      );
    }
    return remaining < idleTimeout ? remaining : idleTimeout;
  }

  void consumeEvent() {
    throwIfCancelled();
    _events += 1;
    if (_events > maximumEvents) {
      throw const ToolboxCryptoException(
        'Selected file provider produced too many chunks.',
      );
    }
  }

  void throwIfCancelled() {
    if (isCancelled?.call() == true) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  Future<T> waitFor<T>(
    Future<T> operation, {
    required String timeoutMessage,
  }) async {
    final wait = nextWait();
    final timeoutCompleter = Completer<_CryptoProviderWaitOutcome<T>>();
    final timeoutTimer = Timer(
      wait,
      () => timeoutCompleter.complete(_CryptoProviderWaitTimeout<T>()),
    );
    final cancellation = whenCancelled;
    late final _CryptoProviderWaitOutcome<T> outcome;
    try {
      outcome = await Future.any(<Future<_CryptoProviderWaitOutcome<T>>>[
        operation.then<_CryptoProviderWaitOutcome<T>>(
          _CryptoProviderWaitValue<T>.new,
          onError: (Object error, StackTrace stackTrace) =>
              _CryptoProviderWaitError<T>(error, stackTrace),
        ),
        if (cancellation != null)
          cancellation.then<_CryptoProviderWaitOutcome<T>>(
            (_) => _CryptoProviderWaitCancelled<T>(),
          ),
        timeoutCompleter.future,
      ]);
    } finally {
      timeoutTimer.cancel();
    }
    if (outcome is _CryptoProviderWaitCancelled<T>) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    if (outcome is _CryptoProviderWaitTimeout<T>) {
      throwIfCancelled();
      throw ToolboxCryptoException(timeoutMessage);
    }
    if (outcome is _CryptoProviderWaitError<T>) {
      throwIfCancelled();
      Error.throwWithStackTrace(outcome.error, outcome.stackTrace);
    }
    throwIfCancelled();
    return (outcome as _CryptoProviderWaitValue<T>).value;
  }
}

sealed class _CryptoProviderWaitOutcome<T> {
  const _CryptoProviderWaitOutcome();
}

final class _CryptoProviderWaitValue<T> extends _CryptoProviderWaitOutcome<T> {
  const _CryptoProviderWaitValue(this.value);

  final T value;
}

final class _CryptoProviderWaitError<T> extends _CryptoProviderWaitOutcome<T> {
  const _CryptoProviderWaitError(this.error, this.stackTrace);

  final Object error;
  final StackTrace stackTrace;
}

final class _CryptoProviderWaitCancelled<T>
    extends _CryptoProviderWaitOutcome<T> {
  const _CryptoProviderWaitCancelled();
}

final class _CryptoProviderWaitTimeout<T>
    extends _CryptoProviderWaitOutcome<T> {
  const _CryptoProviderWaitTimeout();
}

void validateCryptoProviderPathResource(String? value) {
  if (value == null) {
    return;
  }
  if (value.length > _cryptoProviderMaximumPathUnits) {
    throw const ToolboxCryptoException(
      'Selected file provider path is too large.',
    );
  }
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    if (codeUnit <= 0x1f ||
        (codeUnit >= 0x7f && codeUnit <= 0x9f) ||
        (codeUnit >= 0x202a && codeUnit <= 0x202e) ||
        (codeUnit >= 0x2066 && codeUnit <= 0x2069)) {
      throw const ToolboxCryptoException(
        'Selected file provider path is invalid.',
      );
    }
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      if (index + 1 >= value.length) {
        throw const ToolboxCryptoException(
          'Selected file provider path is invalid.',
        );
      }
      final next = value.codeUnitAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw const ToolboxCryptoException(
          'Selected file provider path is invalid.',
        );
      }
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw const ToolboxCryptoException(
        'Selected file provider path is invalid.',
      );
    }
  }
}

void validateCryptoPickedFileSize(int size, int maxBytes) {
  if (size <= 0) {
    throw const ToolboxCryptoException('Selected file is empty.');
  }
  if (size > maxBytes) {
    throw ToolboxCryptoException(
      'Selected file is too large. Limit: ${formatCryptoBytes(maxBytes)}.',
    );
  }
}

Future<Uint8List> _readCryptoStreamBytesBounded(
  Stream<List<int>> stream, {
  required int maxBytes,
  CryptoProviderReadBudget? providerReadBudget,
}) async {
  final readBudget = providerReadBudget ?? CryptoProviderReadBudget();
  // Reject a queued/lifecycle-cancelled operation before subscribing to an
  // untrusted provider stream.
  readBudget.nextWait();
  final ownedChunks = <Uint8List>[];
  final iterator = StreamIterator<List<int>>(stream);
  var total = 0;
  var drainLateMoveNextBeforeCancel = false;
  try {
    while (true) {
      late final bool hasNext;
      final moveNext = iterator.moveNext();
      try {
        hasNext = await readBudget.waitFor<bool>(
          moveNext,
          timeoutMessage:
              'Selected file provider timed out before making progress.',
        );
      } catch (_) {
        drainLateMoveNextBeforeCancel = true;
        _wipeLateCryptoProviderChunk(moveNext, iterator);
        rethrow;
      }
      if (!hasNext) {
        break;
      }
      final chunk = iterator.current;
      try {
        readBudget.consumeEvent();
        if (chunk.length > maxBytes - total) {
          throw ToolboxCryptoException(
            'Selected file is too large. Limit: '
            '${formatCryptoBytes(maxBytes)}.',
          );
        }
        if (chunk.isNotEmpty) {
          final owned = Uint8List.fromList(chunk);
          ownedChunks.add(owned);
          total += owned.length;
        }
      } finally {
        wipeCryptoListBestEffort(chunk);
      }
    }
    if (total <= 0) {
      throw const ToolboxCryptoException('Selected file is empty.');
    }
    final result = Uint8List(total);
    var offset = 0;
    for (final chunk in ownedChunks) {
      result.setRange(offset, offset + chunk.length, chunk);
      offset += chunk.length;
    }
    return result;
  } finally {
    // Secret-owned buffers are wiped before waiting on a provider-controlled
    // onCancel Future. A hostile cleanup callback cannot extend retention.
    for (final chunk in ownedChunks) {
      wipeCryptoBytes(chunk);
    }
    ownedChunks.clear();
    if (drainLateMoveNextBeforeCancel) {
      // Give a moveNext that settled in the cancellation microtask one chance
      // to expose and wipe its provider-owned current chunk before
      // StreamIterator.cancel revokes current. This does not wait for an idle
      // deadline and retains no app-owned secret chunks.
      await Future<void>.delayed(Duration.zero);
    }
    try {
      await iterator.cancel().timeout(readBudget.cancelCleanupTimeout);
    } on Object {
      // A hostile provider may ignore cancellation. Cleanup is bounded so the
      // app can fail closed without retaining the UI operation indefinitely.
    }
  }
}

void _wipeLateCryptoProviderChunk(
  Future<bool> moveNext,
  StreamIterator<List<int>> iterator,
) {
  unawaited(
    moveNext.then<void>(
      (hasNext) {
        if (!hasNext) {
          return;
        }
        try {
          wipeCryptoListBestEffort(iterator.current);
        } on Object {
          // A hostile iterator may revoke current during cancellation. The
          // provider-owned late buffer is then no longer reachable by Dart.
        }
      },
      onError: (Object _, StackTrace _) {
        // The primary cancellation/timeout has already been reported.
      },
    ),
  );
}
