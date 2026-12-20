import 'package:path/path.dart' as path;

import 'veracrypt_page_contracts.dart';
import 'veracrypt_page_dependencies.dart';

const int _maximumManagementFiles = 4096;
const int _maximumManagementDirectories = 4096;
const int _maximumManagementDepth = 64;
const Duration _managementPickerTimeout = Duration(seconds: 60);
const Duration _managementAdoptionTimeout = Duration(seconds: 10);

final class VeraCryptManagementPickedFile {
  const VeraCryptManagementPickedFile({
    required this.absolutePath,
    required this.name,
    this.relativeParentSegments = const <String>[],
  });
  final String absolutePath;
  final String name;
  final List<String> relativeParentSegments;
}

final class VeraCryptManagementFolderPlan {
  const VeraCryptManagementFolderPlan({
    required this.rootAbsolutePath,
    required this.files,
    required this.relativeDirectories,
  });
  final String rootAbsolutePath;
  final List<VeraCryptManagementPickedFile> files;
  final List<List<String>> relativeDirectories;
}

Future<List<VeraCryptManagementPickedFile>?>
pickVeraCryptManagementFilesPurposeBound({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required bool allowMultiple,
  required String excludedContainerPath,
  VeraCryptOpenPickerForTesting? pickerForTesting,
  Duration pickerTimeout = _managementPickerTimeout,
  Duration adoptionTimeout = _managementAdoptionTimeout,
  ToolboxVeraCryptManagementTrace? trace,
}) {
  return runPurposeBoundCryptoOpenPicker<List<VeraCryptManagementPickedFile>>(
    interactionCoordinator: interactionCoordinator,
    purpose: purpose,
    picker: () => _pickManagementFiles(
      purpose: purpose,
      allowMultiple: allowMultiple,
      pickerForTesting: pickerForTesting,
    ),
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
    disposeMaterialized: (_) {},
    materialize: (files, providerReadBudget) => _materializeManagementFiles(
      files,
      providerReadBudget,
      allowMultiple: allowMultiple,
      excludedContainerPath: excludedContainerPath,
      trace: trace,
    ),
  );
}

Future<List<VeraCryptManagementPickedFile>?> _materializeManagementFiles(
  List<PlatformFile> files,
  CryptoProviderReadBudget providerReadBudget, {
  required bool allowMultiple,
  required String excludedContainerPath,
  required ToolboxVeraCryptManagementTrace? trace,
}) async {
  trace?.event(
    phase: 'file_picker_materialization',
    status: 'started',
    data: <String, Object?>{'providerItemCount': files.length},
  );
  if (files.isEmpty) return null;
  if ((!allowMultiple && files.length != 1) ||
      files.length > _maximumManagementFiles) {
    throw const ToolboxCryptoException(
      'The VeraCrypt import selection count is invalid.',
    );
  }
  final selected = <VeraCryptManagementPickedFile>[];
  final seenPaths = <String>{};
  final excludedIdentity = _platformPathIdentity(
    _normalizeAbsoluteProviderPath(excludedContainerPath),
  );
  for (final indexed in files.indexed) {
    final sourceIndex = indexed.$1;
    final file = indexed.$2;
    providerReadBudget.throwIfCancelled();
    final absolutePath = _normalizeAbsoluteProviderPath(file.path);
    if (_platformPathIdentity(absolutePath) == excludedIdentity) {
      trace?.event(
        phase: 'file_picker_item',
        status: 'rejected_container_source',
        data: <String, Object?>{'sourceIndex': sourceIndex},
      );
      throw const ToolboxCryptoException(
        'The active VeraCrypt container cannot be imported into itself.',
      );
    }
    final type = await providerReadBudget.waitFor<FileSystemEntityType>(
      FileSystemEntity.type(absolutePath, followLinks: false),
      timeoutMessage: 'Selected file metadata timed out.',
    );
    if (type != FileSystemEntityType.file) {
      throw const ToolboxCryptoException(
        'A selected import source is not a regular file.',
      );
    }
    final length = await _validateManagementSize(
      absolutePath,
      providerReadBudget,
      expected: file.size,
    );
    final name = path.basename(absolutePath);
    _validateManagementName(name);
    if (!seenPaths.add(_platformPathIdentity(absolutePath))) {
      throw const ToolboxCryptoException(
        'The same import source was selected more than once.',
      );
    }
    selected.add(
      VeraCryptManagementPickedFile(absolutePath: absolutePath, name: name),
    );
    trace?.event(
      phase: 'file_picker_item',
      status: 'validated',
      data: <String, Object?>{
        'sourceIndex': sourceIndex,
        'providerBytes': file.size,
        'sourceBytes': length,
      },
    );
  }
  trace?.event(
    phase: 'file_picker_materialization',
    status: 'completed',
    data: <String, Object?>{'sourceCount': selected.length},
  );
  return List<VeraCryptManagementPickedFile>.unmodifiable(selected);
}

String _platformPathIdentity(String absolutePath) {
  return defaultTargetPlatform == TargetPlatform.windows
      ? absolutePath.toUpperCase()
      : absolutePath;
}

Future<List<PlatformFile>?> _pickManagementFiles({
  required String purpose,
  required bool allowMultiple,
  required VeraCryptOpenPickerForTesting? pickerForTesting,
}) async {
  if (pickerForTesting != null) {
    return pickerForTesting(purpose: purpose, allowMultiple: allowMultiple);
  }
  final result = await FilePicker.pickFiles(
    lockParentWindow: true,
    type: FileType.any,
    withData: false,
    withReadStream: false,
    allowMultiple: allowMultiple,
  );
  return result?.files;
}

Future<VeraCryptManagementFolderPlan?>
pickVeraCryptManagementFolderPurposeBound({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required String excludedContainerPath,
  Future<String?> Function()? directoryPickerForTesting,
  Duration pickerTimeout = _managementPickerTimeout,
  Duration adoptionTimeout = _managementAdoptionTimeout,
  ToolboxVeraCryptManagementTrace? trace,
}) async {
  late final ToolboxPickerInteraction interaction;
  try {
    trace?.event(phase: 'folder_picker_interaction', status: 'starting');
    interaction = interactionCoordinator.begin(purpose: purpose);
  } on StateError {
    trace?.event(phase: 'folder_picker_interaction', status: 'rejected');
    throw const ToolboxSecurityWorkCancelledException();
  }
  final selectedPath = await _pickManagementDirectory(
    interactionCoordinator,
    interaction,
    directoryPickerForTesting ??
        () => FilePicker.getDirectoryPath(lockParentWindow: true),
    timeout: pickerTimeout,
    trace: trace,
  );
  if (!interactionCoordinator.markPickerReturned(interaction)) {
    throw const ToolboxSecurityWorkCancelledException();
  }
  trace?.event(
    phase: 'folder_picker_provider',
    status: 'returned',
    data: <String, Object?>{'selectionPresent': selectedPath != null},
  );
  trace?.event(phase: 'folder_picker_adoption', status: 'waiting');
  final adoptable = await interactionCoordinator.waitUntilAdoptable(
    interaction,
    timeout: adoptionTimeout,
  );
  if (!adoptable ||
      !interactionCoordinator.beginProviderMaterialization(interaction)) {
    interactionCoordinator.cancel(interaction);
    throw const ToolboxSecurityWorkCancelledException();
  }
  trace?.event(phase: 'folder_picker_adoption', status: 'completed');
  if (selectedPath == null) {
    interactionCoordinator.complete(interaction);
    return null;
  }
  try {
    final budget = CryptoProviderReadBudget(
      maximumEvents:
          (_maximumManagementFiles + _maximumManagementDirectories) * 4,
      totalTimeout: const Duration(minutes: 5),
      isCancelled: () =>
          !interactionCoordinator.isCurrentMaterialization(interaction),
      whenCancelled: interaction.whenCancelled,
    );
    trace?.event(phase: 'folder_enumeration', status: 'started');
    final plan = await _enumerateManagementFolder(
      selectedPath,
      budget,
      excludedContainerPath: excludedContainerPath,
      trace: trace,
    );
    if (!interactionCoordinator.complete(interaction)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    trace?.event(
      phase: 'folder_enumeration',
      status: 'completed',
      data: <String, Object?>{
        'sourceCount': plan.files.length,
        'directoryCount': plan.relativeDirectories.length,
      },
    );
    return plan;
  } catch (error, stackTrace) {
    final cancelled =
        interaction.isCancelled ||
        !interactionCoordinator.isCurrentMaterialization(interaction);
    interactionCoordinator.cancel(interaction);
    Error.throwWithStackTrace(
      cancelled ? const ToolboxSecurityWorkCancelledException() : error,
      stackTrace,
    );
  }
}

Future<String?> _pickManagementDirectory(
  ToolboxPickerInteractionCoordinator coordinator,
  ToolboxPickerInteraction interaction,
  Future<String?> Function() picker, {
  required Duration timeout,
  required ToolboxVeraCryptManagementTrace? trace,
}) async {
  trace?.event(phase: 'folder_picker_provider', status: 'waiting');
  try {
    return await Future.any<String?>([
      Future<String?>.sync(picker),
      interaction.whenCancelled.then((_) => null),
    ]).timeout(timeout);
  } on TimeoutException {
    trace?.event(phase: 'folder_picker_provider', status: 'timed_out');
    coordinator.cancel(
      interaction,
      reason: ToolboxPickerCancellationReason.pickerTimedOut,
    );
    throw const ToolboxSecurityWorkCancelledException();
  } on Object {
    if (interaction.isCancelled) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    trace?.event(phase: 'folder_picker_provider', status: 'failed');
    coordinator.cancel(interaction);
    rethrow;
  }
}

Future<VeraCryptManagementFolderPlan> _enumerateManagementFolder(
  String rawRoot,
  CryptoProviderReadBudget budget, {
  required String excludedContainerPath,
  required ToolboxVeraCryptManagementTrace? trace,
}) async {
  final root = _normalizeAbsoluteProviderPath(rawRoot);
  final excludedIdentity = _platformPathIdentity(
    _normalizeAbsoluteProviderPath(excludedContainerPath),
  );
  if (await budget.waitFor<FileSystemEntityType>(
        FileSystemEntity.type(root, followLinks: false),
        timeoutMessage: 'Selected folder metadata timed out.',
      ) !=
      FileSystemEntityType.directory) {
    throw const ToolboxCryptoException(
      'The selected import folder is not a regular directory.',
    );
  }
  final rootName = path.basename(root);
  _validateManagementName(rootName);
  final files = <VeraCryptManagementPickedFile>[];
  final directories = <List<String>>[
    List<String>.unmodifiable(<String>[rootName]),
  ];
  final pending = <_ManagementDirectoryToScan>[
    _ManagementDirectoryToScan(absolutePath: root, relativeSegments: const []),
  ];
  while (pending.isNotEmpty) {
    budget.throwIfCancelled();
    final current = pending.removeLast();
    await _scanManagementDirectory(
      root: root,
      rootName: rootName,
      current: current,
      excludedIdentity: excludedIdentity,
      budget: budget,
      files: files,
      directories: directories,
      pending: pending,
      trace: trace,
    );
  }
  files.sort((left, right) => left.absolutePath.compareTo(right.absolutePath));
  directories.sort((left, right) {
    final depth = left.length.compareTo(right.length);
    return depth != 0
        ? depth
        : left.join('\u0000').compareTo(right.join('\u0000'));
  });
  return VeraCryptManagementFolderPlan(
    rootAbsolutePath: root,
    files: List<VeraCryptManagementPickedFile>.unmodifiable(files),
    relativeDirectories: List<List<String>>.unmodifiable(directories),
  );
}

Future<void> _scanManagementDirectory({
  required String root,
  required String rootName,
  required _ManagementDirectoryToScan current,
  required String excludedIdentity,
  required CryptoProviderReadBudget budget,
  required List<VeraCryptManagementPickedFile> files,
  required List<List<String>> directories,
  required List<_ManagementDirectoryToScan> pending,
  required ToolboxVeraCryptManagementTrace? trace,
}) async {
  final iterator = StreamIterator<FileSystemEntity>(
    Directory(current.absolutePath).list(followLinks: false),
  );
  try {
    while (await budget.waitFor<bool>(
      iterator.moveNext(),
      timeoutMessage: 'Selected folder enumeration timed out.',
    )) {
      budget.consumeEvent();
      final entity = iterator.current;
      final absolutePath = path.normalize(entity.absolute.path);
      if (!path.isWithin(root, absolutePath)) {
        throw const ToolboxCryptoException(
          'The selected folder contains an unsafe path.',
        );
      }
      final name = path.basename(absolutePath);
      _validateManagementName(name);
      if (_platformPathIdentity(absolutePath) == excludedIdentity) {
        trace?.event(
          phase: 'folder_enumeration_item',
          status: 'rejected_container_source',
          data: <String, Object?>{'sourceIndex': files.length},
        );
        throw const ToolboxCryptoException(
          'The active VeraCrypt container cannot be imported into itself.',
        );
      }
      final type = await budget.waitFor<FileSystemEntityType>(
        FileSystemEntity.type(absolutePath, followLinks: false),
        timeoutMessage: 'Selected folder metadata timed out.',
      );
      final relative = <String>[...current.relativeSegments, name];
      if (type == FileSystemEntityType.directory) {
        if (relative.length + 1 > _maximumManagementDepth ||
            directories.length >= _maximumManagementDirectories) {
          throw const ToolboxCryptoException(
            'The selected folder exceeds the safe directory limit.',
          );
        }
        directories.add(
          List<String>.unmodifiable(<String>[rootName, ...relative]),
        );
        pending.add(
          _ManagementDirectoryToScan(
            absolutePath: absolutePath,
            relativeSegments: List<String>.unmodifiable(relative),
          ),
        );
        trace?.event(
          phase: 'folder_enumeration_item',
          status: 'directory_found',
          data: <String, Object?>{
            'directoryCount': directories.length,
            'relativeDepth': relative.length + 1,
          },
        );
      } else if (type == FileSystemEntityType.file) {
        if (files.length >= _maximumManagementFiles) {
          throw const ToolboxCryptoException(
            'The selected folder exceeds the safe file limit.',
          );
        }
        await _validateManagementSize(absolutePath, budget);
        files.add(
          VeraCryptManagementPickedFile(
            absolutePath: absolutePath,
            name: name,
            relativeParentSegments: List<String>.unmodifiable(<String>[
              rootName,
              ...current.relativeSegments,
            ]),
          ),
        );
        trace?.event(
          phase: 'folder_enumeration_item',
          status: 'file_found',
          data: <String, Object?>{'sourceIndex': files.length - 1},
        );
      } else {
        throw const ToolboxCryptoException(
          'The selected folder contains a link or unsupported entry.',
        );
      }
    }
  } finally {
    await iterator.cancel();
  }
}

Future<void> validateVeraCryptManagementFolderSource(
  VeraCryptManagementFolderPlan plan,
  VeraCryptManagementPickedFile source,
) async {
  final root = plan.rootAbsolutePath;
  if (!path.isWithin(root, source.absolutePath)) {
    throw const ToolboxCryptoException(
      'The import source is no longer inside the selected folder.',
    );
  }
  var current = root;
  if (await FileSystemEntity.type(current, followLinks: false) !=
      FileSystemEntityType.directory) {
    throw const ToolboxCryptoException(
      'The selected import folder changed before it was opened.',
    );
  }
  final relative = path.relative(path.dirname(source.absolutePath), from: root);
  if (relative != '.') {
    for (final segment in path.split(relative)) {
      current = path.join(current, segment);
      if (await FileSystemEntity.type(current, followLinks: false) !=
          FileSystemEntityType.directory) {
        throw const ToolboxCryptoException(
          'The selected import folder contains an unsafe path.',
        );
      }
    }
  }
  if (await FileSystemEntity.type(source.absolutePath, followLinks: false) !=
      FileSystemEntityType.file) {
    throw const ToolboxCryptoException(
      'An import source changed before it was opened.',
    );
  }
}

String _normalizeAbsoluteProviderPath(String? rawPath) {
  validateCryptoProviderPathResource(rawPath);
  if (rawPath == null ||
      rawPath.isEmpty ||
      rawPath != rawPath.trim() ||
      !path.isAbsolute(rawPath)) {
    throw const ToolboxCryptoException('Selected path is invalid.');
  }
  final absolutePath = path.normalize(File(rawPath).absolute.path);
  validateCryptoProviderPathResource(absolutePath);
  return absolutePath;
}

Future<int> _validateManagementSize(
  String absolutePath,
  CryptoProviderReadBudget budget, {
  int expected = 0,
}) async {
  final length = await budget.waitFor<int>(
    File(absolutePath).length(),
    timeoutMessage: 'Selected file metadata timed out.',
  );
  if (length < 0 ||
      length > ToolboxVeraCryptImportSource.maximumFileBytes ||
      (expected > 0 && expected != length)) {
    throw const ToolboxCryptoException(
      'A selected import source changed or exceeds the FAT limit.',
    );
  }
  return length;
}

void _validateManagementName(String name) {
  if (!ToolboxVeraCryptImportSource.validComponent(name)) {
    throw const ToolboxCryptoException(
      'A selected import source name is invalid for FAT.',
    );
  }
}

final class _ManagementDirectoryToScan {
  const _ManagementDirectoryToScan({
    required this.absolutePath,
    required this.relativeSegments,
  });
  final String absolutePath;
  final List<String> relativeSegments;
}
