import 'dart:math' as math;

import 'package:path/path.dart' as path;

import '../../../services/picker_cache_copy.dart';
import 'file_crypto_android_content_uri.dart';
import 'file_crypto_android_document_picker.dart';
import 'file_crypto_page_dependencies.dart';
import '../../../core/io/document_source_failure.dart';

const Duration _fileCryptoWebProviderIdleTimeout = Duration(seconds: 15);
const Duration _fileCryptoWebProviderCleanupTimeout = Duration(seconds: 2);
const Duration _fileCryptoPickerInteractionTimeout = Duration(seconds: 60);
const Duration _fileCryptoPickerAdoptionTimeout = Duration(seconds: 10);

@visibleForTesting
Duration fileCryptoProviderStreamTimeoutForBytes(int bytes) {
  if (bytes <= 0) {
    throw ArgumentError.value(bytes, 'bytes');
  }
  const minimum = Duration(seconds: 90);
  const maximum = Duration(minutes: 10);
  const minimumBytesPerSecond = 512 * 1024;
  const setupAllowanceSeconds = 30;
  final transferSeconds =
      (bytes + minimumBytesPerSecond - 1) ~/ minimumBytesPerSecond;
  final estimated = Duration(seconds: transferSeconds + setupAllowanceSeconds);
  if (estimated < minimum) return minimum;
  if (estimated > maximum) return maximum;
  return estimated;
}

class FileCryptoPickedSource {
  const FileCryptoPickedSource({
    required this.name,
    required this.length,
    required this.path,
    required this.bytes,
    this.ownedTemporaryPath = false,
  });

  final String name;
  final int length;
  final String? path;
  final Uint8List? bytes;
  final bool ownedTemporaryPath;

  Future<void> dispose() async {
    wipeCryptoListBestEffort(bytes);
    if (ownedTemporaryPath && path != null) {
      await (await fileCryptoTempSession()).deleteOwnedFile(path);
    }
  }
}

class FileCryptoSourceDescriptor {
  const FileCryptoSourceDescriptor({
    required this.name,
    required this.declaredLength,
    required this.path,
    required this.readStream,
    required this.providerBytes,
    this.ownedTemporaryPath = false,
  });

  final String name;
  final int declaredLength;
  final String? path;
  final Stream<List<int>>? readStream;
  final Uint8List? providerBytes;
  final bool ownedTemporaryPath;

  bool get requiresAdmittedRead => path == null;

  void discardProviderBytes() {
    wipeCryptoListBestEffort(providerBytes);
  }

  Future<void> dispose() async {
    discardProviderBytes();
    if (ownedTemporaryPath && path != null) {
      await (await fileCryptoTempSession()).deleteOwnedFile(path);
    }
  }

  FileCryptoPickedSource toPickedSource() {
    final resolvedPath = path;
    if (resolvedPath == null) {
      throw StateError(
        'Web File Crypto source has not been admitted and read.',
      );
    }
    return FileCryptoPickedSource(
      name: name,
      length: declaredLength,
      path: resolvedPath,
      bytes: null,
      ownedTemporaryPath: ownedTemporaryPath,
    );
  }
}

sealed class _FileCryptoRawPickerSelection {
  const _FileCryptoRawPickerSelection();

  void wipeProviderBytes();
}

final class _FileCryptoTestingPickerSelection
    extends _FileCryptoRawPickerSelection {
  const _FileCryptoTestingPickerSelection(this.source);

  final FileCryptoTestingSource source;

  @override
  void wipeProviderBytes() {
    wipeCryptoListBestEffort(source.bytesToWipeOnDiscard);
  }
}

final class _FileCryptoPlatformPickerSelection
    extends _FileCryptoRawPickerSelection {
  const _FileCryptoPlatformPickerSelection(this.file);

  final PlatformFile file;

  @override
  void wipeProviderBytes() {
    wipeCryptoPlatformFileBytes(file);
    unawaited(takePickerCacheCopy(file)?.dispose());
  }
}

final class _FileCryptoAndroidPickerSelection
    extends _FileCryptoRawPickerSelection {
  const _FileCryptoAndroidPickerSelection(this.document);

  final FileCryptoAndroidPickedDocument document;

  @override
  void wipeProviderBytes() {}
}

sealed class _FileCryptoPickerOutcome {
  const _FileCryptoPickerOutcome();
}

final class _FileCryptoPickerResult extends _FileCryptoPickerOutcome {
  const _FileCryptoPickerResult(this.selection);

  final _FileCryptoRawPickerSelection? selection;
}

final class _FileCryptoPickerError extends _FileCryptoPickerOutcome {
  const _FileCryptoPickerError(this.error, this.stackTrace);

  final Object error;
  final StackTrace stackTrace;
}

final class _FileCryptoPickerCancelled extends _FileCryptoPickerOutcome {
  const _FileCryptoPickerCancelled();
}

final class _FileCryptoPickerTimedOut extends _FileCryptoPickerOutcome {
  const _FileCryptoPickerTimedOut();
}

Future<FileCryptoSourceDescriptor?> pickFileCryptoSourceDescriptor({
  required int maxBytes,
  required List<String>? allowedExtensions,
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
  FileCryptoSourcePickerForTesting? sourcePickerForTesting,
  Duration pickerTimeout = _fileCryptoPickerInteractionTimeout,
  Duration adoptionTimeout = _fileCryptoPickerAdoptionTimeout,
}) async {
  _validateFileCryptoPickerRequest(
    interactionCoordinator: interactionCoordinator,
    interaction: interaction,
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
  );
  final pickerFuture = _invokeFileCryptoPicker(
    allowedExtensions: allowedExtensions,
    sourcePickerForTesting: sourcePickerForTesting,
    interactionCoordinator: interactionCoordinator,
    interaction: interaction,
  );
  final outcome = await _awaitFileCryptoPickerOutcome(
    pickerFuture: pickerFuture,
    interaction: interaction,
    pickerTimeout: pickerTimeout,
  );
  return _adoptFileCryptoPickerOutcome(
    outcome: outcome,
    pickerFuture: pickerFuture,
    maxBytes: maxBytes,
    interactionCoordinator: interactionCoordinator,
    interaction: interaction,
    adoptionTimeout: adoptionTimeout,
  );
}

void _validateFileCryptoPickerRequest({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
  required Duration pickerTimeout,
  required Duration adoptionTimeout,
}) {
  if (pickerTimeout <= Duration.zero ||
      pickerTimeout > _fileCryptoPickerInteractionTimeout ||
      adoptionTimeout <= Duration.zero ||
      adoptionTimeout > _fileCryptoPickerInteractionTimeout ||
      !identical(interactionCoordinator.active, interaction) ||
      interaction.phase != ToolboxPickerInteractionPhase.invokingPicker) {
    throw const ToolboxSecurityWorkCancelledException();
  }
}

Future<_FileCryptoRawPickerSelection?> _invokeFileCryptoPicker({
  required List<String>? allowedExtensions,
  required FileCryptoSourcePickerForTesting? sourcePickerForTesting,
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
}) {
  return Future<_FileCryptoRawPickerSelection?>.sync(() async {
    final testingPicker = sourcePickerForTesting;
    if (testingPicker != null) {
      final source = await testingPicker();
      return source == null ? null : _FileCryptoTestingPickerSelection(source);
    }
    if (!kIsWeb && Platform.isAndroid) {
      final document = await FileCryptoAndroidDocumentPicker().pick(
        allowedExtensions: allowedExtensions,
        isCancelled: () =>
            !interactionCoordinator.isCurrentMaterialization(interaction) &&
            interaction.phase != ToolboxPickerInteractionPhase.invokingPicker,
        whenCancelled: interaction.whenCancelled,
      );
      return document == null
          ? null
          : _FileCryptoAndroidPickerSelection(document);
    }
    final file = await pickScopedPlatformFile(
      type: allowedExtensions == null ? FileType.any : FileType.custom,
      allowedExtensions: allowedExtensions,
    );
    return file == null ? null : _FileCryptoPlatformPickerSelection(file);
  });
}

Future<_FileCryptoPickerOutcome> _awaitFileCryptoPickerOutcome({
  required Future<_FileCryptoRawPickerSelection?> pickerFuture,
  required ToolboxPickerInteraction interaction,
  required Duration pickerTimeout,
}) async {
  final timeoutCompleter = Completer<_FileCryptoPickerOutcome>();
  final timeoutTimer = Timer(
    pickerTimeout,
    () => timeoutCompleter.complete(const _FileCryptoPickerTimedOut()),
  );
  try {
    return await Future.any(<Future<_FileCryptoPickerOutcome>>[
      pickerFuture.then<_FileCryptoPickerOutcome>(
        _FileCryptoPickerResult.new,
        onError: (Object error, StackTrace stackTrace) =>
            _FileCryptoPickerError(error, stackTrace),
      ),
      interaction.whenCancelled.then<_FileCryptoPickerOutcome>(
        (_) => const _FileCryptoPickerCancelled(),
      ),
      timeoutCompleter.future,
    ]);
  } finally {
    timeoutTimer.cancel();
  }
}

Future<FileCryptoSourceDescriptor?> _adoptFileCryptoPickerOutcome({
  required _FileCryptoPickerOutcome outcome,
  required Future<_FileCryptoRawPickerSelection?> pickerFuture,
  required int maxBytes,
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
  required Duration adoptionTimeout,
}) async {
  if (outcome is _FileCryptoPickerCancelled) {
    _wipeLateFileCryptoPickerSelection(pickerFuture);
    throw const ToolboxSecurityWorkCancelledException();
  }
  if (outcome is _FileCryptoPickerTimedOut) {
    interactionCoordinator.cancel(
      interaction,
      reason: ToolboxPickerCancellationReason.pickerTimedOut,
    );
    _wipeLateFileCryptoPickerSelection(pickerFuture);
    throw DocumentSourceFailure.pickerTimedOut;
  }
  final selection = outcome is _FileCryptoPickerResult
      ? outcome.selection
      : null;
  if (!interactionCoordinator.markPickerReturned(interaction)) {
    selection?.wipeProviderBytes();
    throw const ToolboxSecurityWorkCancelledException();
  }
  if (!await interactionCoordinator.waitUntilAdoptable(
        interaction,
        timeout: adoptionTimeout,
      ) ||
      !interactionCoordinator.beginProviderMaterialization(interaction)) {
    selection?.wipeProviderBytes();
    throw const ToolboxSecurityWorkCancelledException();
  }
  if (outcome is _FileCryptoPickerError) {
    interactionCoordinator.cancel(interaction);
    Error.throwWithStackTrace(outcome.error, outcome.stackTrace);
  }
  if (selection == null) {
    interactionCoordinator.complete(interaction);
    return null;
  }
  try {
    return switch (selection) {
      _FileCryptoTestingPickerSelection testing =>
        _materializeFileCryptoTestingDescriptor(
          testing.source,
          maxBytes: maxBytes,
        ),
      _FileCryptoPlatformPickerSelection platform =>
        await _materializeFileCryptoPlatformDescriptor(
          platform.file,
          maxBytes: maxBytes,
          interactionCoordinator: interactionCoordinator,
          interaction: interaction,
        ),
      _FileCryptoAndroidPickerSelection android =>
        await _materializeAndroidPickedDocumentDescriptor(
          document: android.document,
          maxBytes: maxBytes,
          interactionCoordinator: interactionCoordinator,
          interaction: interaction,
        ),
    };
  } catch (error, stackTrace) {
    selection.wipeProviderBytes();
    if (!interactionCoordinator.isCurrentMaterialization(interaction)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    interactionCoordinator.cancel(interaction);
    Error.throwWithStackTrace(error, stackTrace);
  }
}

void _wipeLateFileCryptoPickerSelection(
  Future<_FileCryptoRawPickerSelection?> pickerFuture,
) {
  unawaited(
    pickerFuture.then<void>(
      (selection) => selection?.wipeProviderBytes(),
      onError: (Object _, StackTrace _) {},
    ),
  );
}

String _validatedFileCryptoProviderName(String name) {
  ToolboxCryptoService.validateKeyFileNameResource(name);
  if (path.basename(name) != name) {
    throw const ToolboxCryptoException('Selected file name is invalid.');
  }
  return name;
}

FileCryptoSourceDescriptor _materializeFileCryptoTestingDescriptor(
  FileCryptoTestingSource source, {
  required int maxBytes,
}) {
  final name = _validatedFileCryptoProviderName(source.name);
  validateCryptoPickedFileSize(source.declaredLength, maxBytes);
  return FileCryptoSourceDescriptor(
    name: name,
    declaredLength: source.declaredLength,
    path: null,
    readStream: source.readStream,
    providerBytes: null,
  );
}

Future<FileCryptoSourceDescriptor> _materializeFileCryptoPlatformDescriptor(
  PlatformFile file, {
  required int maxBytes,
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
}) async {
  final name = _validatedFileCryptoProviderName(file.name);
  final readBudget = CryptoProviderReadBudget(
    isCancelled: () =>
        !interactionCoordinator.isCurrentMaterialization(interaction),
    whenCancelled: interaction.whenCancelled,
  );
  final rawPath = file.path;
  validateCryptoProviderPathResource(rawPath);
  if (!kIsWeb && rawPath != null && rawPath.isNotEmpty) {
    if (rawPath != rawPath.trim()) {
      throw const ToolboxCryptoException('Selected file path is invalid.');
    }
    final parsedUri = Uri.tryParse(rawPath);
    if (Platform.isAndroid && parsedUri?.scheme.toLowerCase() == 'content') {
      return _materializeAndroidContentUriDescriptor(
        file: file,
        name: name,
        uri: rawPath,
        maxBytes: maxBytes,
        interactionCoordinator: interactionCoordinator,
        interaction: interaction,
      );
    }
    final localPath = parsedUri?.scheme.toLowerCase() == 'file'
        ? parsedUri!.toFilePath(windows: Platform.isWindows)
        : rawPath;
    if (!path.isAbsolute(localPath)) {
      if (file.bytes != null) {
        return _materializeFileCryptoProviderDescriptor(
          file: file,
          name: name,
          maxBytes: maxBytes,
          cancellationCheckpoint: readBudget.throwIfCancelled,
        );
      }
      wipeCryptoPlatformFileBytes(file);
      throw const ToolboxCryptoException('Selected file cannot be read.');
    }
    try {
      final absolutePath = path.normalize(File(localPath).absolute.path);
      validateCryptoProviderPathResource(absolutePath);
      final sourceType = await readBudget.waitFor<FileSystemEntityType>(
        FileSystemEntity.type(absolutePath, followLinks: false),
        timeoutMessage: 'Selected file metadata timed out.',
      );
      if (sourceType != FileSystemEntityType.file) {
        throw const ToolboxCryptoException('Selected file cannot be read.');
      }
      final diskLength = await readBudget.waitFor<int>(
        File(absolutePath).length(),
        timeoutMessage: 'Selected file metadata timed out.',
      );
      validateCryptoPickedFileSize(diskLength, maxBytes);
      if (file.size > 0 && diskLength != file.size) {
        throw const ToolboxCryptoException(
          'Input file changed before the operation started.',
        );
      }
      final copy = takePickerCacheCopy(file);
      try {
        return FileCryptoSourceDescriptor(
          name: name,
          declaredLength: diskLength,
          path: copy == null
              ? absolutePath
              : await copy.moveToSession(await fileCryptoTempSession()),
          readStream: null,
          providerBytes: null,
          ownedTemporaryPath: copy != null,
        );
      } finally {
        if (copy != null) await copy.dispose();
      }
    } finally {
      wipeCryptoPlatformFileBytes(file);
    }
  }
  if (!kIsWeb && file.bytes == null && file.readStream == null) {
    wipeCryptoPlatformFileBytes(file);
    throw const ToolboxCryptoException('Selected file cannot be read.');
  }
  return _materializeFileCryptoProviderDescriptor(
    file: file,
    name: name,
    maxBytes: maxBytes,
    cancellationCheckpoint: readBudget.throwIfCancelled,
  );
}

Future<FileCryptoSourceDescriptor> _materializeAndroidPickedDocumentDescriptor({
  required FileCryptoAndroidPickedDocument document,
  required int maxBytes,
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
}) async {
  final name = _validatedFileCryptoProviderName(document.name);
  if (document.declaredBytes > maxBytes) {
    throw DocumentSourceFailure.tooLarge;
  }
  final materialized = await FileCryptoAndroidContentUriMaterializer()
      .materialize(
        uri: document.uri,
        declaredBytes: document.declaredBytes,
        maximumBytes: maxBytes,
        isCancelled: () =>
            !interactionCoordinator.isCurrentMaterialization(interaction),
        whenCancelled: interaction.whenCancelled,
      );
  return FileCryptoSourceDescriptor(
    name: name,
    declaredLength: materialized.length,
    path: materialized.path,
    readStream: null,
    providerBytes: null,
    ownedTemporaryPath: true,
  );
}

Future<FileCryptoSourceDescriptor> _materializeAndroidContentUriDescriptor({
  required PlatformFile file,
  required String name,
  required String uri,
  required int maxBytes,
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required ToolboxPickerInteraction interaction,
}) async {
  FileCryptoAndroidMaterializedSource? materialized;
  var adopted = false;
  try {
    if (file.size > 0) {
      validateCryptoPickedFileSize(file.size, maxBytes);
    }
    materialized = await FileCryptoAndroidContentUriMaterializer().materialize(
      uri: uri,
      declaredBytes: file.size,
      maximumBytes: maxBytes,
      isCancelled: () =>
          !interactionCoordinator.isCurrentMaterialization(interaction),
      whenCancelled: interaction.whenCancelled,
    );
    validateCryptoPickedFileSize(materialized.length, maxBytes);
    adopted = true;
    return FileCryptoSourceDescriptor(
      name: name,
      declaredLength: materialized.length,
      path: materialized.path,
      readStream: null,
      providerBytes: null,
      ownedTemporaryPath: true,
    );
  } finally {
    wipeCryptoPlatformFileBytes(file);
    if (!adopted) {
      await materialized?.dispose();
    }
  }
}

FileCryptoSourceDescriptor _materializeFileCryptoProviderDescriptor({
  required PlatformFile file,
  required String name,
  required int maxBytes,
  required void Function() cancellationCheckpoint,
}) {
  final providerBytes = file.bytes;
  if (providerBytes != null) {
    try {
      validateCryptoPickedFileSize(providerBytes.length, maxBytes);
      if (file.size > 0 && providerBytes.length != file.size) {
        throw const ToolboxCryptoException(
          'Input file changed before the operation started.',
        );
      }
      cancellationCheckpoint();
      return FileCryptoSourceDescriptor(
        name: name,
        declaredLength: providerBytes.length,
        path: null,
        readStream: null,
        providerBytes: providerBytes,
      );
    } catch (error, stackTrace) {
      wipeCryptoPlatformFileBytes(file);
      Error.throwWithStackTrace(error, stackTrace);
    }
  }
  final readStream = file.readStream;
  if (readStream == null) {
    throw const ToolboxCryptoException('Selected file cannot be read.');
  }
  validateCryptoPickedFileSize(file.size, maxBytes);
  cancellationCheckpoint();
  return FileCryptoSourceDescriptor(
    name: name,
    declaredLength: file.size,
    path: null,
    readStream: readStream,
    providerBytes: null,
  );
}

Future<FileCryptoPickedSource> readAdmittedFileCryptoWebSource({
  required ToolboxSecurityWorkAdmissionController controller,
  required FileCryptoSourceDescriptor descriptor,
  required bool encrypting,
  required ToolboxCryptoStrength selectedEncryptStrength,
  required int residentOutputBytes,
  required int keyFileBytes,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  FileCryptoAdmissionHooksForTesting? hooks,
  ValueChanged<FileCryptoWebSourceReader?>? onReaderChanged,
  Duration providerIdleTimeout = _fileCryptoWebProviderIdleTimeout,
  Duration? providerTotalTimeout,
  Duration providerCleanupTimeout = _fileCryptoWebProviderCleanupTimeout,
}) async {
  if (!descriptor.requiresAdmittedRead) {
    throw ArgumentError(
      'Path-backed descriptors do not require a provider read.',
    );
  }
  final providerBytes = descriptor.providerBytes;
  try {
    final preflight = _preflightFileCryptoWebRead(
      controller: controller,
      descriptor: descriptor,
      encrypting: encrypting,
      selectedEncryptStrength: selectedEncryptStrength,
      residentOutputBytes: residentOutputBytes,
      keyFileBytes: keyFileBytes,
    );
    final sourceStream =
        descriptor.readStream ?? Stream<List<int>>.value(providerBytes!);
    final reader = FileCryptoWebSourceReader(
      sourceStream,
      hooks: hooks,
      idleTimeout: providerIdleTimeout,
      totalTimeout:
          providerTotalTimeout ??
          fileCryptoProviderStreamTimeoutForBytes(descriptor.declaredLength),
      cleanupTimeout: providerCleanupTimeout,
    );
    onReaderChanged?.call(reader);
    try {
      final maximumReadBytes = encrypting
          ? preflight.maximumReadBytes
          : await _resolveFileCryptoWebReadLimit(
              controller: controller,
              descriptor: descriptor,
              reader: reader,
              initialMaximumReadBytes: preflight.maximumReadBytes,
              formatMaximumBytes: preflight.formatMaximumBytes,
              residentOutputBytes: residentOutputBytes,
              keyFileBytes: keyFileBytes,
              cancellationToken: cancellationToken,
            );
      final bytes = await _readFileCryptoWebBytes(
        controller: controller,
        descriptor: descriptor,
        reader: reader,
        maximumReadBytes: maximumReadBytes,
        residentOutputBytes: residentOutputBytes,
        keyFileBytes: keyFileBytes,
        cancellationToken: cancellationToken,
      );
      return FileCryptoPickedSource(
        name: descriptor.name,
        length: bytes.length,
        path: null,
        bytes: bytes,
      );
    } finally {
      // Page-owned material must not remain live while an untrusted provider's
      // cancellation callback is settling (or deliberately never settles).
      reader.wipe();
      await reader.cancel();
      onReaderChanged?.call(null);
    }
  } finally {
    // Some Web picker implementations materialize PlatformFile.bytes despite
    // withData:false. We cannot reclaim provider/plugin copies, but every
    // buffer reference handed to this page is wiped on preflight rejection,
    // queued cancellation, running cancellation, and success.
    wipeCryptoListBestEffort(providerBytes);
  }
}

({int formatMaximumBytes, int maximumReadBytes}) _preflightFileCryptoWebRead({
  required ToolboxSecurityWorkAdmissionController controller,
  required FileCryptoSourceDescriptor descriptor,
  required bool encrypting,
  required ToolboxCryptoStrength selectedEncryptStrength,
  required int residentOutputBytes,
  required int keyFileBytes,
}) {
  final formatMaximumBytes = encrypting
      ? ToolboxCryptoService.maxPlainBytes
      : ToolboxCryptoService.maxEnvelopeBytes;
  validateCryptoPickedFileSize(descriptor.declaredLength, formatMaximumBytes);
  if (!encrypting &&
      descriptor.declaredLength <
          ToolboxCryptoFileStreamService.headerInspectionBytes) {
    throw const ToolboxCryptoException('Crypto envelope is invalid.');
  }
  final kdfMemoryBytes = fileCryptoKdfMemoryBytes(
    encrypting ? selectedEncryptStrength : ToolboxCryptoStrength.standard,
  );
  return (
    formatMaximumBytes: formatMaximumBytes,
    maximumReadBytes: requireFileCryptoWebPermanentFit(
      controller: controller,
      kdfMemoryBytes: kdfMemoryBytes,
      formatMaximumBytes: formatMaximumBytes,
      declaredLength: descriptor.declaredLength,
      residentOutputBytes: residentOutputBytes,
      keyFileBytes: keyFileBytes,
    ),
  );
}

Future<int> _resolveFileCryptoWebReadLimit({
  required ToolboxSecurityWorkAdmissionController controller,
  required FileCryptoSourceDescriptor descriptor,
  required FileCryptoWebSourceReader reader,
  required int initialMaximumReadBytes,
  required int formatMaximumBytes,
  required int residentOutputBytes,
  required int keyFileBytes,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
}) async {
  final kdfCost = await controller.schedule<ToolboxCryptoFileKdfCost>(
    spec: buildFileCryptoWebPrefixWorkSpec(
      operationId: nextFileCryptoAdmissionOperationId('web-pick-prefix'),
    ),
    cancellationToken: cancellationToken,
    body: () => _inspectFileCryptoWebPrefix(
      reader: reader,
      maximumReadBytes: initialMaximumReadBytes,
      cancellationToken: cancellationToken,
    ),
  );
  final maximumReadBytes = requireFileCryptoWebPermanentFit(
    controller: controller,
    kdfMemoryBytes: kdfCost.estimatedMemoryBytes,
    formatMaximumBytes: formatMaximumBytes,
    declaredLength: descriptor.declaredLength,
    residentOutputBytes: residentOutputBytes,
    keyFileBytes: keyFileBytes,
  );
  if (reader.bufferedBytes > maximumReadBytes) {
    throw const ToolboxCryptoException('Selected file is too large.');
  }
  return maximumReadBytes;
}

Future<ToolboxCryptoFileKdfCost> _inspectFileCryptoWebPrefix({
  required FileCryptoWebSourceReader reader,
  required int maximumReadBytes,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
}) async {
  final prefix = await reader.readPrefix(
    ToolboxCryptoFileStreamService.headerInspectionBytes,
    maximumBufferedBytes: maximumReadBytes,
    cancellationToken: cancellationToken,
  );
  try {
    return ToolboxCryptoFileStreamService().inspectHeaderPrefix(prefix);
  } finally {
    wipeCryptoBytes(prefix);
  }
}

Future<Uint8List> _readFileCryptoWebBytes({
  required ToolboxSecurityWorkAdmissionController controller,
  required FileCryptoSourceDescriptor descriptor,
  required FileCryptoWebSourceReader reader,
  required int maximumReadBytes,
  required int residentOutputBytes,
  required int keyFileBytes,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
}) {
  return controller.schedule<Uint8List>(
    spec: buildFileCryptoWebReadWorkSpec(
      operationId: nextFileCryptoAdmissionOperationId('web-pick-read'),
      maximumReadBytes: maximumReadBytes,
      residentOutputBytes: residentOutputBytes,
      keyFileBytes: keyFileBytes,
    ),
    cancellationToken: cancellationToken,
    body: () => reader.readAll(
      maximumBytes: maximumReadBytes,
      expectedDeclaredLength: descriptor.declaredLength,
      cancellationToken: cancellationToken,
    ),
    disposeCancelledResult: wipeCryptoBytes,
  );
}

@visibleForTesting
Future<Uint8List> readFileCryptoWebSourceForTesting({
  required ToolboxSecurityWorkAdmissionController controller,
  required Stream<List<int>> stream,
  required int declaredLength,
  required bool encrypting,
  required ToolboxCryptoStrength strength,
  ToolboxSecurityWorkCancellationToken? cancellationToken,
  int residentOutputBytes = 0,
  int keyFileBytes = 0,
  FileCryptoAdmissionHooksForTesting? hooks,
  Duration providerIdleTimeout = _fileCryptoWebProviderIdleTimeout,
  Duration? providerTotalTimeout,
  Duration providerCleanupTimeout = _fileCryptoWebProviderCleanupTimeout,
}) async {
  final picked = await readAdmittedFileCryptoWebSource(
    controller: controller,
    descriptor: FileCryptoSourceDescriptor(
      name: 'testing-source.bin',
      declaredLength: declaredLength,
      path: null,
      readStream: stream,
      providerBytes: null,
    ),
    encrypting: encrypting,
    selectedEncryptStrength: strength,
    residentOutputBytes: residentOutputBytes,
    keyFileBytes: keyFileBytes,
    cancellationToken:
        cancellationToken ?? ToolboxSecurityWorkCancellationToken(),
    hooks: hooks,
    providerIdleTimeout: providerIdleTimeout,
    providerTotalTimeout: providerTotalTimeout,
    providerCleanupTimeout: providerCleanupTimeout,
  );
  return picked.bytes!;
}

enum _FileCryptoWebMoveOutcomeKind { event, done, cancelled, timedOut }

final class _FileCryptoWebMoveOutcome {
  const _FileCryptoWebMoveOutcome.event(this.chunk)
    : kind = _FileCryptoWebMoveOutcomeKind.event;

  const _FileCryptoWebMoveOutcome.done()
    : kind = _FileCryptoWebMoveOutcomeKind.done,
      chunk = null;

  const _FileCryptoWebMoveOutcome.cancelled()
    : kind = _FileCryptoWebMoveOutcomeKind.cancelled,
      chunk = null;

  const _FileCryptoWebMoveOutcome.timedOut()
    : kind = _FileCryptoWebMoveOutcomeKind.timedOut,
      chunk = null;

  final _FileCryptoWebMoveOutcomeKind kind;
  final List<int>? chunk;
}

class FileCryptoWebSourceReader {
  factory FileCryptoWebSourceReader(
    Stream<List<int>> stream, {
    FileCryptoAdmissionHooksForTesting? hooks,
    required Duration idleTimeout,
    required Duration totalTimeout,
    required Duration cleanupTimeout,
  }) {
    if (idleTimeout <= Duration.zero ||
        totalTimeout <= Duration.zero ||
        cleanupTimeout <= Duration.zero ||
        idleTimeout > totalTimeout) {
      throw ArgumentError('Invalid File Crypto provider time budget.');
    }
    return FileCryptoWebSourceReader._(
      stream,
      hooks: hooks,
      idleTimeout: idleTimeout,
      totalTimeout: totalTimeout,
      cleanupTimeout: cleanupTimeout,
    );
  }

  FileCryptoWebSourceReader._(
    Stream<List<int>> stream, {
    required this.hooks,
    required this.idleTimeout,
    required this.totalTimeout,
    required this.cleanupTimeout,
  }) : _stream = stream,
       _totalStopwatch = Stopwatch();

  final Stream<List<int>> _stream;
  final FileCryptoAdmissionHooksForTesting? hooks;
  final Duration idleTimeout;
  final Duration totalTimeout;
  final Duration cleanupTimeout;
  final Stopwatch _totalStopwatch;
  final Completer<void> _cancelledSignal = Completer<void>();
  final List<Uint8List> _ownedChunks = <Uint8List>[];
  StreamSubscription<List<int>>? _subscription;
  Completer<List<int>?>? _pendingProviderEvent;
  int _length = 0;
  int _eventCount = 0;
  int _emptyEvents = 0;
  bool _done = false;
  bool _cancelled = false;
  bool _readReported = false;
  bool _subscriptionStarted = false;
  bool _pauseAfterListen = false;
  bool _sourceDone = false;
  bool _sourceFailed = false;
  Future<void>? _cancelFuture;

  int get bufferedBytes => _length;

  Future<Uint8List> readPrefix(
    int requiredBytes, {
    required int maximumBufferedBytes,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  }) async {
    if (requiredBytes <= 0 || requiredBytes > maximumBufferedBytes) {
      throw ArgumentError.value(requiredBytes, 'requiredBytes');
    }
    try {
      while (_length < requiredBytes && !_done) {
        await _readNext(
          maximumBytes: maximumBufferedBytes,
          cancellationToken: cancellationToken,
        );
      }
      _throwIfCancelled(cancellationToken);
      if (_length < requiredBytes) {
        throw const ToolboxCryptoException('Crypto envelope is invalid.');
      }
      final prefix = Uint8List(requiredBytes);
      var writeOffset = 0;
      for (final chunk in _ownedChunks) {
        if (writeOffset >= requiredBytes) {
          break;
        }
        final copyLength = math.min(chunk.length, requiredBytes - writeOffset);
        prefix.setRange(writeOffset, writeOffset + copyLength, chunk);
        writeOffset += copyLength;
      }
      return prefix;
    } on Object {
      // Never retain a prefix or buffered provider copy while hostile
      // cancellation cleanup is allowed its bounded grace period.
      wipe();
      await cancel();
      rethrow;
    }
  }

  Future<Uint8List> readAll({
    required int maximumBytes,
    required int expectedDeclaredLength,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  }) async {
    Uint8List? output;
    try {
      if (expectedDeclaredLength <= 0 ||
          expectedDeclaredLength > maximumBytes ||
          _length > expectedDeclaredLength) {
        throw const ToolboxCryptoException('Selected file is too large.');
      }
      output = Uint8List(expectedDeclaredLength);
      var offset = 0;
      for (final chunk in _ownedChunks) {
        if (chunk.length > output.length - offset) {
          throw const ToolboxCryptoException(
            'Input file changed before the operation started.',
          );
        }
        output.setRange(offset, offset + chunk.length, chunk);
        offset += chunk.length;
        wipeCryptoBytes(chunk);
      }
      _ownedChunks.clear();
      _length = offset;
      while (!_done) {
        offset = await _readNextIntoOutput(
          output,
          offset,
          maximumBytes: maximumBytes,
          cancellationToken: cancellationToken,
        );
      }
      _throwIfCancelled(cancellationToken);
      if (_length <= 0) {
        throw const ToolboxCryptoException('Selected file is empty.');
      }
      if (_length != expectedDeclaredLength) {
        throw const ToolboxCryptoException(
          'Input file changed before the operation started.',
        );
      }
      final result = output;
      output = null;
      return result;
    } on Object {
      wipeCryptoBytes(output);
      wipe();
      await cancel();
      rethrow;
    }
  }

  Future<void> _readNext({
    required int maximumBytes,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  }) async {
    final chunk = await _readProviderEventBounded(cancellationToken);
    if (chunk == null) {
      _done = true;
      return;
    }
    try {
      // The event may have won the wait just before cancellation. Adopt it
      // only inside this wipe-protected scope so no provider bytes escape.
      _throwIfCancelled(cancellationToken);
      _recordWebStreamEvent();
      if (chunk.isEmpty) {
        _emptyEvents += 1;
        if (_emptyEvents >
            ToolboxCryptoFileStreamService.maxConsecutiveEmptyStreamEvents) {
          throw const ToolboxCryptoException('Selected file cannot be read.');
        }
        return;
      }
      _emptyEvents = 0;
      if (chunk.length > ToolboxCryptoFileStreamService.maxStreamEventBytes ||
          _length > maximumBytes ||
          chunk.length > maximumBytes - _length) {
        throw const ToolboxCryptoException('Selected file is too large.');
      }
      final owned = Uint8List.fromList(chunk);
      try {
        hooks?.onWebOwnedChunk?.call(owned);
        _ownedChunks.add(owned);
        _length += owned.length;
      } on Object {
        wipeCryptoBytes(owned);
        rethrow;
      }
    } finally {
      wipeCryptoListBestEffort(chunk);
    }
  }

  Future<int> _readNextIntoOutput(
    Uint8List output,
    int offset, {
    required int maximumBytes,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  }) async {
    final chunk = await _readProviderEventBounded(cancellationToken);
    if (chunk == null) {
      _done = true;
      return offset;
    }
    try {
      _throwIfCancelled(cancellationToken);
      _recordWebStreamEvent();
      if (chunk.isEmpty) {
        _emptyEvents += 1;
        if (_emptyEvents >
            ToolboxCryptoFileStreamService.maxConsecutiveEmptyStreamEvents) {
          throw const ToolboxCryptoException('Selected file cannot be read.');
        }
        return offset;
      }
      _emptyEvents = 0;
      if (chunk.length > ToolboxCryptoFileStreamService.maxStreamEventBytes ||
          offset > maximumBytes ||
          chunk.length > maximumBytes - offset ||
          offset > output.length ||
          chunk.length > output.length - offset) {
        throw const ToolboxCryptoException('Selected file is too large.');
      }
      final nextOffset = offset + chunk.length;
      output.setRange(offset, nextOffset, chunk);
      final ownedView = Uint8List.sublistView(output, offset, nextOffset);
      hooks?.onWebOwnedChunk?.call(ownedView);
      _length = nextOffset;
      return nextOffset;
    } finally {
      wipeCryptoListBestEffort(chunk);
    }
  }

  void _recordWebStreamEvent() {
    _eventCount += 1;
    if (_eventCount > ToolboxCryptoFileStreamService.maxStreamEvents) {
      throw const ToolboxCryptoException('Selected file cannot be read.');
    }
  }

  Future<List<int>?> _readProviderEventBounded(
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) async {
    _throwIfCancelled(cancellationToken);
    if (!_totalStopwatch.isRunning) {
      _totalStopwatch.start();
    }
    final remaining = totalTimeout - _totalStopwatch.elapsed;
    if (remaining <= Duration.zero) {
      throw const ToolboxCryptoException('Selected file read timed out.');
    }
    if (!_readReported) {
      _readReported = true;
      hooks?.onWebStreamRead?.call();
    }

    var abandoned = false;
    var eventSettled = false;
    List<int>? settledEvent;
    var lateEventWiped = false;

    void wipeLateEvent() {
      final event = settledEvent;
      if (lateEventWiped || !eventSettled || event == null) {
        return;
      }
      lateEventWiped = true;
      wipeCryptoListBestEffort(event);
    }

    final providerOutcome = _nextProviderEvent()
        .then<_FileCryptoWebMoveOutcome>((event) {
          eventSettled = true;
          settledEvent = event;
          hooks?.onWebMoveNextSettled?.call();
          if (abandoned) {
            wipeLateEvent();
          }
          return event == null
              ? const _FileCryptoWebMoveOutcome.done()
              : _FileCryptoWebMoveOutcome.event(event);
        });
    final timeoutOutcome = Completer<_FileCryptoWebMoveOutcome>();
    final waitLimit = remaining < idleTimeout ? remaining : idleTimeout;
    final timeoutTimer = Timer(waitLimit, () {
      timeoutOutcome.complete(const _FileCryptoWebMoveOutcome.timedOut());
    });

    try {
      final outcome = await Future.any<_FileCryptoWebMoveOutcome>(
        <Future<_FileCryptoWebMoveOutcome>>[
          providerOutcome,
          _cancelledSignal.future.then(
            (_) => const _FileCryptoWebMoveOutcome.cancelled(),
          ),
          cancellationToken.whenCancelled.then(
            (_) => const _FileCryptoWebMoveOutcome.cancelled(),
          ),
          timeoutOutcome.future,
        ],
      );
      switch (outcome.kind) {
        case _FileCryptoWebMoveOutcomeKind.event:
          return outcome.chunk!;
        case _FileCryptoWebMoveOutcomeKind.done:
          return null;
        case _FileCryptoWebMoveOutcomeKind.cancelled:
          abandoned = true;
          wipeLateEvent();
          throw const ToolboxSecurityWorkCancelledException();
        case _FileCryptoWebMoveOutcomeKind.timedOut:
          abandoned = true;
          wipeLateEvent();
          throw const ToolboxCryptoException('Selected file read timed out.');
      }
    } on Object catch (error, stackTrace) {
      abandoned = true;
      wipeLateEvent();
      if (_cancelled || cancellationToken.isCancelled) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      Error.throwWithStackTrace(error, stackTrace);
    } finally {
      timeoutTimer.cancel();
    }
  }

  Future<List<int>?> _nextProviderEvent() {
    if (_cancelled) {
      return Future<List<int>?>.error(
        const ToolboxSecurityWorkCancelledException(),
        StackTrace.current,
      );
    }
    if (_sourceFailed) {
      return Future<List<int>?>.error(
        const ToolboxCryptoException('Selected file cannot be read.'),
        StackTrace.current,
      );
    }
    if (_sourceDone) {
      return Future<List<int>?>.value();
    }
    final previous = _pendingProviderEvent;
    if (previous != null && !previous.isCompleted) {
      return Future<List<int>?>.error(
        StateError('File Crypto provider read is already pending.'),
        StackTrace.current,
      );
    }

    final pending = Completer<List<int>?>();
    _pendingProviderEvent = pending;
    try {
      if (!_subscriptionStarted) {
        _subscriptionStarted = true;
        final active = _stream.listen(
          _handleProviderData,
          onError: _handleProviderError,
          onDone: _handleProviderDone,
          // Page-owned buffers are wiped before explicit bounded cleanup.
          // Automatic cancellation would reverse that security boundary.
          cancelOnError: false,
        );
        _subscription = active;
        if (_pauseAfterListen) {
          _pauseAfterListen = false;
          active.pause();
        }
      } else {
        _subscription?.resume();
      }
    } on Object {
      _sourceFailed = true;
      if (!pending.isCompleted) {
        pending.completeError(
          const ToolboxCryptoException('Selected file cannot be read.'),
          StackTrace.current,
        );
      }
    }
    return pending.future.whenComplete(() {
      if (identical(_pendingProviderEvent, pending)) {
        _pendingProviderEvent = null;
      }
    });
  }

  void _handleProviderData(List<int> event) {
    if (_cancelled || _sourceDone || _sourceFailed) {
      wipeCryptoListBestEffort(event);
      return;
    }
    final pending = _pendingProviderEvent;
    if (pending == null || pending.isCompleted) {
      // A provider that ignores backpressure is not allowed to accumulate a
      // queue. Wipe the unsolicited event and fail the next/current read.
      wipeCryptoListBestEffort(event);
      _sourceFailed = true;
      return;
    }
    try {
      final active = _subscription;
      if (active == null) {
        _pauseAfterListen = true;
      } else {
        active.pause();
      }
    } on Object {
      wipeCryptoListBestEffort(event);
      _sourceFailed = true;
      pending.completeError(
        const ToolboxCryptoException('Selected file cannot be read.'),
        StackTrace.current,
      );
      return;
    }
    pending.complete(event);
  }

  void _handleProviderError(Object error, StackTrace stackTrace) {
    _sourceFailed = true;
    final pending = _pendingProviderEvent;
    if (pending != null && !pending.isCompleted) {
      pending.completeError(
        const ToolboxCryptoException('Selected file cannot be read.'),
        StackTrace.current,
      );
    }
  }

  void _handleProviderDone() {
    _sourceDone = true;
    final pending = _pendingProviderEvent;
    if (pending != null && !pending.isCompleted) {
      pending.complete(null);
    }
  }

  void _throwIfCancelled(
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) {
    if (_cancelled || cancellationToken.isCancelled) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  void requestCancellation() {
    _cancelled = true;
    _done = true;
    if (!_cancelledSignal.isCompleted) {
      _cancelledSignal.complete();
    }
    final pending = _pendingProviderEvent;
    if (pending != null && !pending.isCompleted) {
      pending.complete(null);
    }
    // Buffered chunks are page-owned and can be wiped synchronously. A local
    // readAll output is wiped by its catch block when this signal wins.
    wipe();
  }

  Future<void> cancel() {
    requestCancellation();
    return _cancelFuture ??= () async {
      try {
        await _subscription?.cancel().timeout(cleanupTimeout);
      } on Object {
        // Provider cancellation errors/timeouts are untrusted and redacted.
        // The callback remains installed so any late event is still wiped,
        // but the provider cannot retain the shared admission permit.
      }
    }();
  }

  void wipe() {
    for (final chunk in _ownedChunks) {
      wipeCryptoBytes(chunk);
    }
    _ownedChunks.clear();
    _length = 0;
  }
}
