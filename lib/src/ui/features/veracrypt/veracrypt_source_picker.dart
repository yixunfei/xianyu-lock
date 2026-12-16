import 'dart:math' as math;

import '../../../core/security/sensitive_bytes.dart';

import 'package:path/path.dart' as path;

import 'veracrypt_container_access.dart';
import 'veracrypt_page_contracts.dart';
import 'veracrypt_page_dependencies.dart';

const Duration _veraCryptOpenPickerTimeout = Duration(seconds: 60);
const Duration _veraCryptOpenPickerAdoptionTimeout = Duration(seconds: 10);

final class VeraCryptOpenFileDescriptor {
  const VeraCryptOpenFileDescriptor({
    required this.name,
    required this.path,
    required this.size,
    required this.writeCapability,
  });

  final String name;
  final String path;
  final int size;
  final VeraCryptContainerWriteCapability writeCapability;
}

final class VeraCryptCreateSourceSelection {
  const VeraCryptCreateSourceSelection({
    required this.sources,
    required this.selectedCount,
  });

  final List<VeraCryptCreateSource> sources;
  final int selectedCount;

  void disposeSensitive() {
    for (final source in sources) {
      source.disposeSensitive();
    }
  }
}

Future<VeraCryptOpenFileDescriptor?> pickVeraCryptOpenFilePurposeBound({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  VeraCryptOpenPickerForTesting? pickerForTesting,
  Duration pickerTimeout = _veraCryptOpenPickerTimeout,
  Duration adoptionTimeout = _veraCryptOpenPickerAdoptionTimeout,
}) {
  return runPurposeBoundCryptoOpenPicker<VeraCryptOpenFileDescriptor>(
    interactionCoordinator: interactionCoordinator,
    purpose: purpose,
    picker: () async {
      final testingPicker = pickerForTesting;
      if (testingPicker != null) {
        return testingPicker(purpose: purpose, allowMultiple: false);
      }
      final result = await FilePicker.pickFiles(
        lockParentWindow: true,
        type: FileType.any,
        withData: false,
        withReadStream: false,
        allowMultiple: false,
      );
      return result?.files;
    },
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
    disposeMaterialized: (_) {},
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
      final rawPath = file.path;
      validateCryptoProviderPathResource(rawPath);
      if (rawPath == null ||
          rawPath.isEmpty ||
          rawPath != rawPath.trim() ||
          !path.isAbsolute(rawPath)) {
        throw const ToolboxCryptoException('Selected file path is invalid.');
      }
      final absolutePath = path.normalize(File(rawPath).absolute.path);
      validateCryptoProviderPathResource(absolutePath);
      final type = await providerReadBudget.waitFor<FileSystemEntityType>(
        FileSystemEntity.type(absolutePath, followLinks: false),
        timeoutMessage: 'Selected file metadata timed out.',
      );
      if (type != FileSystemEntityType.file) {
        throw const ToolboxCryptoException('Selected file cannot be read.');
      }
      final actualSize = await providerReadBudget.waitFor<int>(
        File(absolutePath).length(),
        timeoutMessage: 'Selected file metadata timed out.',
      );
      providerReadBudget.throwIfCancelled();
      if (actualSize < 0 || (file.size > 0 && file.size != actualSize)) {
        throw const ToolboxCryptoException(
          'Input file changed before the operation started.',
        );
      }
      final nativeStableHandleAvailable =
          await _veraCryptNativeStableHandleAvailable(
            absolutePath,
            providerReadBudget,
          );
      return VeraCryptOpenFileDescriptor(
        name: file.name,
        path: absolutePath,
        size: actualSize,
        writeCapability: resolveVeraCryptContainerWriteCapability(
          isWeb: kIsWeb,
          platform: defaultTargetPlatform,
          nativeStableHandleAvailable: nativeStableHandleAvailable,
        ),
      );
    },
  );
}

Future<bool> _veraCryptNativeStableHandleAvailable(
  String absolutePath,
  CryptoProviderReadBudget providerReadBudget,
) async {
  if (kIsWeb || defaultTargetPlatform != TargetPlatform.windows) {
    return false;
  }
  try {
    final capabilities = await providerReadBudget
        .waitFor<VeraCryptContainerAccessCapabilities>(
          MethodChannelVeraCryptContainerAccess().negotiate(),
          timeoutMessage: 'Container write capability negotiation timed out.',
        );
    if (!capabilities.supported || capabilities.platform != 'windows') {
      return false;
    }
    final access = MethodChannelVeraCryptContainerAccess();
    final leaseFuture = access.openExistingWritable(absolutePath);
    late final VeraCryptContainerAccessLease lease;
    try {
      lease = await providerReadBudget.waitFor<VeraCryptContainerAccessLease>(
        leaseFuture,
        timeoutMessage: 'Container write preflight timed out.',
      );
    } on Object {
      unawaited(
        leaseFuture.then<void>(
          (lateLease) => lateLease.close(),
          onError: (Object _, StackTrace _) {},
        ),
      );
      rethrow;
    }
    try {
      await providerReadBudget.waitFor<VeraCryptContainerIdentity>(
        lease.verifyIdentity(),
        timeoutMessage: 'Container identity preflight timed out.',
      );
      return true;
    } finally {
      await providerReadBudget.waitFor<void>(
        lease.close(),
        timeoutMessage: 'Container write preflight cleanup timed out.',
      );
    }
  } on Object {
    providerReadBudget.throwIfCancelled();
    return false;
  }
}

Future<VeraCryptCreateSourceSelection?> pickVeraCryptCreateSourcesPurposeBound({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  VeraCryptOpenPickerForTesting? pickerForTesting,
  Duration pickerTimeout = _veraCryptOpenPickerTimeout,
  Duration adoptionTimeout = _veraCryptOpenPickerAdoptionTimeout,
}) {
  return runPurposeBoundCryptoOpenPicker<VeraCryptCreateSourceSelection>(
    interactionCoordinator: interactionCoordinator,
    purpose: purpose,
    picker: () async {
      final testingPicker = pickerForTesting;
      if (testingPicker != null) {
        return testingPicker(purpose: purpose, allowMultiple: true);
      }
      final result = await FilePicker.pickFiles(
        lockParentWindow: true,
        type: FileType.any,
        withData: false,
        withReadStream: false,
        allowMultiple: true,
      );
      return result?.files;
    },
    pickerTimeout: pickerTimeout,
    adoptionTimeout: adoptionTimeout,
    disposeMaterialized: (selection) => selection.disposeSensitive(),
    materialize: (files, providerReadBudget) async {
      if (files.isEmpty) {
        return null;
      }
      validateVeraCryptCreateSourceMetadata(
        fileCount: files.length,
        names: files.map((file) => file.name),
      );
      final sources = <VeraCryptCreateSource>[];
      var completed = false;
      var totalBytes = 0;
      try {
        for (final file in files) {
          providerReadBudget.throwIfCancelled();
          final rawPath = file.path;
          validateCryptoProviderPathResource(rawPath);
          if (rawPath == null || rawPath.isEmpty) {
            continue;
          }
          if (rawPath != rawPath.trim() || !path.isAbsolute(rawPath)) {
            throw const ToolboxCryptoException(
              'Selected file path is invalid.',
            );
          }
          final absolutePath = path.normalize(File(rawPath).absolute.path);
          validateCryptoProviderPathResource(absolutePath);
          final source = await _bindVeraCryptCreateSource(
            path: absolutePath,
            name: file.name,
            providerSize: file.size,
            maxBytes: ToolboxVeraCryptService.maxFat32ReadBytes - totalBytes,
            providerReadBudget: providerReadBudget,
          );
          totalBytes += source.size;
          sources.add(source);
        }
        providerReadBudget.throwIfCancelled();
        completed = true;
        return VeraCryptCreateSourceSelection(
          sources: List<VeraCryptCreateSource>.unmodifiable(sources),
          selectedCount: files.length,
        );
      } finally {
        if (!completed) {
          for (final source in sources) {
            source.disposeSensitive();
          }
        }
      }
    },
  );
}

Future<VeraCryptCreateSource> _bindVeraCryptCreateSource({
  required String path,
  required String name,
  required int providerSize,
  required int maxBytes,
  required CryptoProviderReadBudget providerReadBudget,
}) async {
  final file = File(path);
  RandomAccessFile? reader;
  Uint8List? boundDigest;
  ByteConversionSink? digestInput;
  var digestClosed = false;
  var completed = false;
  try {
    final beforeStat = await _statVeraCryptCreateSource(
      file: file,
      path: path,
      providerReadBudget: providerReadBudget,
    );
    reader = await providerReadBudget.waitFor<RandomAccessFile>(
      file.open(mode: FileMode.read),
      timeoutMessage: 'Selected file open timed out.',
    );
    final length = await providerReadBudget.waitFor<int>(
      reader.length(),
      timeoutMessage: 'Selected file metadata timed out.',
    );
    if (length < 0 ||
        length != beforeStat.size ||
        (providerSize > 0 && providerSize != length) ||
        length > maxBytes ||
        length > ToolboxVeraCryptService.maxFat32ReadBytes) {
      throw const ToolboxCryptoException(
        'Selected source files exceed the safe processing limit.',
      );
    }

    final digestSink = _VeraCryptCreateDigestSink();
    digestInput = sha256.startChunkedConversion(digestSink);
    await _hashVeraCryptCreateSource(
      reader: reader,
      length: length,
      digestInput: digestInput,
      providerReadBudget: providerReadBudget,
    );
    final finalLength = await providerReadBudget.waitFor<int>(
      reader.length(),
      timeoutMessage: 'Selected file metadata timed out.',
    );
    final trailingByte = await providerReadBudget.waitFor<int>(
      reader.readByte(),
      timeoutMessage: 'Selected file read timed out.',
    );
    digestInput.close();
    digestClosed = true;

    final afterType = await providerReadBudget.waitFor<FileSystemEntityType>(
      FileSystemEntity.type(path, followLinks: false),
      timeoutMessage: 'Selected file metadata timed out.',
    );
    final afterStat = await providerReadBudget.waitFor<FileStat>(
      file.stat(),
      timeoutMessage: 'Selected file metadata timed out.',
    );
    providerReadBudget.throwIfCancelled();
    if (finalLength != length ||
        trailingByte != -1 ||
        afterType != FileSystemEntityType.file ||
        !_sameVeraCryptCreateFileStat(beforeStat, afterStat)) {
      throw const ToolboxCryptoException(
        'Selected source file changed while it was being inspected.',
      );
    }
    boundDigest = Uint8List.fromList(digestSink.digest.bytes);
    await reader.close();
    reader = null;
    final result = VeraCryptCreateSource(
      path: path,
      name: name,
      size: length,
      expectedSha256: boundDigest,
    );
    completed = true;
    return result;
  } finally {
    if (!digestClosed) {
      digestInput?.close();
    }
    if (!completed) {
      wipeSensitiveListBestEffort(boundDigest);
    }
    await reader?.close();
  }
}

Future<FileStat> _statVeraCryptCreateSource({
  required File file,
  required String path,
  required CryptoProviderReadBudget providerReadBudget,
}) async {
  final type = await providerReadBudget.waitFor<FileSystemEntityType>(
    FileSystemEntity.type(path, followLinks: false),
    timeoutMessage: 'Selected file metadata timed out.',
  );
  if (type != FileSystemEntityType.file) {
    throw const ToolboxCryptoException('Selected file cannot be read.');
  }
  final stat = await providerReadBudget.waitFor<FileStat>(
    file.stat(),
    timeoutMessage: 'Selected file metadata timed out.',
  );
  if (stat.type != FileSystemEntityType.file) {
    throw const ToolboxCryptoException('Selected file cannot be read.');
  }
  return stat;
}

Future<void> _hashVeraCryptCreateSource({
  required RandomAccessFile reader,
  required int length,
  required ByteConversionSink digestInput,
  required CryptoProviderReadBudget providerReadBudget,
}) async {
  final scratch = Uint8List(math.min(math.max(length, 1), 64 * 1024));
  try {
    var offset = 0;
    while (offset < length) {
      providerReadBudget.consumeEvent();
      final read = await providerReadBudget.waitFor<int>(
        reader.readInto(scratch, 0, math.min(scratch.length, length - offset)),
        timeoutMessage: 'Selected file read timed out.',
      );
      if (read <= 0) {
        throw const ToolboxCryptoException(
          'Selected source file changed while it was being inspected.',
        );
      }
      digestInput.add(Uint8List.sublistView(scratch, 0, read));
      offset += read;
    }
  } finally {
    wipeSensitiveListBestEffort(scratch);
  }
}

@visibleForTesting
Future<Uint8List> bindVeraCryptCreateSourceDigestForTesting({
  required String path,
  required String name,
  required int providerSize,
  required int maxBytes,
}) async {
  final source = await _bindVeraCryptCreateSource(
    path: path,
    name: name,
    providerSize: providerSize,
    maxBytes: maxBytes,
    providerReadBudget: CryptoProviderReadBudget(),
  );
  try {
    return Uint8List.fromList(source.expectedSha256);
  } finally {
    source.disposeSensitive();
  }
}

bool _sameVeraCryptCreateFileStat(FileStat before, FileStat after) {
  return before.type == FileSystemEntityType.file &&
      after.type == FileSystemEntityType.file &&
      before.size == after.size &&
      before.modified == after.modified &&
      before.changed == after.changed &&
      before.mode == after.mode;
}

final class _VeraCryptCreateDigestSink implements Sink<Digest> {
  Digest? _digest;

  Digest get digest {
    final value = _digest;
    if (value == null) {
      throw StateError('VeraCrypt create digest is not available.');
    }
    return value;
  }

  @override
  void add(Digest data) {
    _digest = data;
  }

  @override
  void close() {}
}

final class VeraCryptKdfCancellation {
  final ToolboxSecurityWorkCancellationToken admission =
      ToolboxSecurityWorkCancellationToken();
  final ToolboxVeraCryptCancellationToken service =
      ToolboxVeraCryptCancellationToken();

  void cancel() {
    // Remove queued work synchronously before asking an already-running service
    // worker to discard its late result.
    admission.cancel();
    service.cancel();
  }
}

final class VeraCryptFatIoCancellation {
  final ToolboxSecurityWorkCancellationToken admission =
      ToolboxSecurityWorkCancellationToken();
  final ToolboxVeraCryptCancellationToken service =
      ToolboxVeraCryptCancellationToken();

  void cancel() {
    // A queued operation is removed before any volume read/decrypt/hash body
    // can start. A running operation then observes the service token at its
    // next bounded read or commit boundary while the root permit remains held.
    admission.cancel();
    service.cancel();
  }
}

class VeraCryptCreateSource {
  const VeraCryptCreateSource({
    required this.path,
    required this.name,
    required this.size,
    required this.expectedSha256,
  });

  final String path;
  final String name;
  final int size;
  final Uint8List expectedSha256;

  void disposeSensitive() {
    wipeSensitiveListBestEffort(expectedSha256);
  }
}

void validateVeraCryptCreateSourceMetadata({
  required int fileCount,
  required Iterable<String> names,
}) {
  ToolboxVeraCryptService.validateCreateFileSetResource(
    fileCount: fileCount,
    names: names,
  );
}

@visibleForTesting
void validateVeraCryptCreateSourceMetadataForTesting({
  required int fileCount,
  required Iterable<String> names,
}) {
  validateVeraCryptCreateSourceMetadata(fileCount: fileCount, names: names);
}

@visibleForTesting
Uint8List readVeraCryptCreateSourceBoundedForTesting({
  required String path,
  required int expectedSize,
  required int maxBytes,
  required Uint8List expectedSha256,
}) {
  return _readVeraCryptCreateSourceBounded(
    VeraCryptCreateSource(
      path: path,
      name: 'test-source.bin',
      size: expectedSize,
      expectedSha256: expectedSha256,
    ),
    maxBytes: maxBytes,
  );
}

Uint8List _readVeraCryptCreateSourceBounded(
  VeraCryptCreateSource source, {
  required int maxBytes,
}) {
  RandomAccessFile? reader;
  ByteConversionSink? digestInput;
  Uint8List? actualDigest;
  Uint8List? output;
  var digestClosed = false;
  var completed = false;
  try {
    if (source.expectedSha256.length != 32 ||
        FileSystemEntity.typeSync(source.path, followLinks: false) !=
            FileSystemEntityType.file) {
      throw ArgumentError.value(
        source.path,
        'source',
        'VeraCrypt create source identity is invalid',
      );
    }
    final file = File(source.path);
    final beforeStat = file.statSync();
    if (beforeStat.type != FileSystemEntityType.file) {
      throw ArgumentError.value(
        source.path,
        'source',
        'VeraCrypt create source is not a regular file',
      );
    }
    reader = file.openSync(mode: FileMode.read);
    final length = reader.lengthSync();
    if (length < 0 ||
        length != source.size ||
        length != beforeStat.size ||
        length > maxBytes ||
        length > ToolboxVeraCryptService.maxFat32ReadBytes) {
      throw ArgumentError.value(
        length,
        'sourceBytes',
        'VeraCrypt create source changed or exceeds the mobile limit',
      );
    }
    output = Uint8List(length);
    final digestSink = _VeraCryptCreateDigestSink();
    digestInput = sha256.startChunkedConversion(digestSink);
    var offset = 0;
    while (offset < output.length) {
      final read = reader.readIntoSync(
        output,
        offset,
        math.min(offset + 64 * 1024, output.length),
      );
      if (read <= 0) {
        throw StateError('VeraCrypt create source was truncated while read');
      }
      digestInput.add(Uint8List.sublistView(output, offset, offset + read));
      offset += read;
    }
    final finalLength = reader.lengthSync();
    final trailingByte = reader.readByteSync();
    digestInput.close();
    digestClosed = true;
    actualDigest = Uint8List.fromList(digestSink.digest.bytes);
    final afterType = FileSystemEntity.typeSync(
      source.path,
      followLinks: false,
    );
    final afterStat = file.statSync();
    if (finalLength != length ||
        trailingByte != -1 ||
        afterType != FileSystemEntityType.file ||
        !_sameVeraCryptCreateFileStat(beforeStat, afterStat) ||
        !_constantTimeVeraCryptCreateDigestEquals(
          source.expectedSha256,
          actualDigest,
        )) {
      throw StateError('VeraCrypt create source changed while read');
    }
    reader.closeSync();
    reader = null;
    completed = true;
    return output;
  } finally {
    if (!digestClosed) {
      digestInput?.close();
    }
    wipeSensitiveListBestEffort(actualDigest);
    if (!completed) {
      wipeSensitiveListBestEffort(output);
    }
    reader?.closeSync();
  }
}

bool _constantTimeVeraCryptCreateDigestEquals(
  Uint8List expected,
  Uint8List actual,
) {
  if (expected.length != actual.length) {
    return false;
  }
  var difference = 0;
  for (var index = 0; index < expected.length; index += 1) {
    difference |= expected[index] ^ actual[index];
  }
  return difference == 0;
}
