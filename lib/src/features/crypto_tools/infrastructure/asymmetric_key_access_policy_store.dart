import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';

import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

abstract interface class ToolboxAsymmetricKeyAccessPolicyStore {
  Future<bool> isOnboardingComplete();

  Future<void> markOnboardingComplete();
}

final class FileToolboxAsymmetricKeyAccessPolicyStore
    implements ToolboxAsymmetricKeyAccessPolicyStore {
  FileToolboxAsymmetricKeyAccessPolicyStore({
    Future<Directory> Function()? directoryProvider,
    this.pendingTokenForTesting,
    this.beforePendingOpenForTesting,
  }) : _directoryProvider = directoryProvider ?? getApplicationSupportDirectory;

  static const int _maximumPolicyBytes = 4096;
  static const int _ioChunkBytes = 1024;
  static const String _directoryName = 'asymmetric_keys';
  static const String _fileName = 'access_policy_v1.json';
  static final Random _secureRandom = Random.secure();

  final Future<Directory> Function() _directoryProvider;
  final String Function()? pendingTokenForTesting;
  final FutureOr<void> Function(File pending)? beforePendingOpenForTesting;
  Future<void> _writeTail = Future<void>.value();

  @override
  Future<bool> isOnboardingComplete() async {
    await _writeTail;
    final file = await _policyFile(createDirectory: false);
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      return false;
    }
    if (type != FileSystemEntityType.file) {
      throw const ToolboxAsymmetricKeyAccessPolicyException(
        'Key manager access policy is invalid.',
      );
    }
    return _readPolicy(file);
  }

  Future<bool> _readPolicy(File file) async {
    final bytes = await _readBounded(file);
    try {
      final decoded = jsonDecode(utf8.decode(bytes, allowMalformed: false));
      if (decoded is! Map<String, Object?> ||
          decoded.length != 2 ||
          decoded['version'] != 1 ||
          decoded['onboardingComplete'] is! bool) {
        throw const ToolboxAsymmetricKeyAccessPolicyException(
          'Key manager access policy is invalid.',
        );
      }
      return decoded['onboardingComplete'] as bool;
    } on ToolboxAsymmetricKeyAccessPolicyException {
      rethrow;
    } on Object {
      throw const ToolboxAsymmetricKeyAccessPolicyException(
        'Key manager access policy is invalid.',
      );
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  @override
  Future<void> markOnboardingComplete() {
    final operation = _writeTail.then<void>((_) async {
      final file = await _policyFile(createDirectory: true);
      final bytes = Uint8List.fromList(
        utf8.encode(
          '${jsonEncode(<String, Object?>{'version': 1, 'onboardingComplete': true})}\n',
        ),
      );
      try {
        await _replaceFile(file, bytes);
      } finally {
        wipeSensitiveListBestEffort(bytes);
      }
    });
    _writeTail = operation.then<void>(
      (_) {},
      onError: (Object _, StackTrace _) {},
    );
    return operation;
  }

  Future<File> _policyFile({required bool createDirectory}) async {
    final root = await _directoryProvider();
    final directory = Directory(path.join(root.path, _directoryName));
    if (createDirectory) {
      await directory.create(recursive: true);
    }
    return File(path.join(directory.path, _fileName));
  }

  Future<Uint8List> _readBounded(File file) async {
    final length = await file.length();
    if (length <= 0 || length > _maximumPolicyBytes) {
      throw const ToolboxAsymmetricKeyAccessPolicyException(
        'Key manager access policy is invalid.',
      );
    }
    final bytes = await file.readAsBytes();
    if (bytes.length != length) {
      wipeSensitiveListBestEffort(bytes);
      throw const ToolboxAsymmetricKeyAccessPolicyException(
        'Key manager access policy changed while it was read.',
      );
    }
    return bytes;
  }

  Future<void> _replaceFile(File file, Uint8List bytes) async {
    final existingType = await FileSystemEntity.type(
      file.path,
      followLinks: false,
    );
    if (existingType == FileSystemEntityType.file) {
      if (await _readPolicy(file)) {
        return;
      }
      throw const ToolboxAsymmetricKeyAccessPolicyException(
        'Key manager access policy cannot be replaced safely.',
      );
    }
    if (existingType != FileSystemEntityType.notFound) {
      throw const ToolboxAsymmetricKeyAccessPolicyException(
        'Key manager access policy is invalid.',
      );
    }

    final pending = _newPendingFile(file);
    var pendingCreated = false;
    try {
      await pending.create(exclusive: true);
      pendingCreated = true;
      await _writePending(pending, bytes);
      await _verifyPersistedBytes(pending, bytes);

      final targetType = await FileSystemEntity.type(
        file.path,
        followLinks: false,
      );
      if (targetType == FileSystemEntityType.file) {
        if (await _readPolicy(file)) {
          return;
        }
        throw const ToolboxAsymmetricKeyAccessPolicyException(
          'Key manager access policy changed while it was saved.',
        );
      }
      if (targetType != FileSystemEntityType.notFound) {
        throw const ToolboxAsymmetricKeyAccessPolicyException(
          'Key manager access policy changed while it was saved.',
        );
      }

      try {
        await pending.rename(file.path);
        pendingCreated = false;
      } on FileSystemException {
        // A second process may have committed the same monotonic marker after
        // the target check. Accept only an independently verified true marker.
        if (await FileSystemEntity.type(file.path, followLinks: false) ==
                FileSystemEntityType.file &&
            await _readPolicy(file)) {
          return;
        }
        rethrow;
      }
      await _verifyPersistedBytes(file, bytes);
    } on ToolboxAsymmetricKeyAccessPolicyException {
      rethrow;
    } on Object {
      throw const ToolboxAsymmetricKeyAccessPolicyException(
        'Key manager access policy could not be saved.',
      );
    } finally {
      if (pendingCreated) {
        await _deletePendingLeafBestEffort(pending);
      }
    }
  }

  File _newPendingFile(File target) {
    final token = pendingTokenForTesting?.call() ?? _newRandomToken();
    if (!RegExp(r'^[a-f0-9]{32}$').hasMatch(token)) {
      throw const ToolboxAsymmetricKeyAccessPolicyException(
        'Key manager access policy pending token is invalid.',
      );
    }
    return File('${target.path}.$token.pending');
  }

  String _newRandomToken() {
    final buffer = StringBuffer();
    for (var index = 0; index < 16; index += 1) {
      buffer.write(
        _secureRandom.nextInt(256).toRadixString(16).padLeft(2, '0'),
      );
    }
    return buffer.toString();
  }

  Future<void> _writePending(File pending, Uint8List bytes) async {
    if (await FileSystemEntity.type(pending.path, followLinks: false) !=
            FileSystemEntityType.file ||
        await pending.length() != 0) {
      throw const ToolboxAsymmetricKeyAccessPolicyException(
        'Key manager access policy pending file changed before writing.',
      );
    }
    await Future<void>.sync(() => beforePendingOpenForTesting?.call(pending));

    RandomAccessFile? output;
    try {
      // Append is intentionally non-truncating. If the exclusively-created
      // leaf is exchanged for a symlink, opening it cannot truncate a victim
      // before the independent path and length checks reject the exchange.
      output = await pending.open(mode: FileMode.append);
      final openedLength = await output.length();
      final pathType = await FileSystemEntity.type(
        pending.path,
        followLinks: false,
      );
      final pathLength = pathType == FileSystemEntityType.file
          ? await pending.length()
          : -1;
      if (openedLength != 0 ||
          pathType != FileSystemEntityType.file ||
          pathLength != 0) {
        throw const ToolboxAsymmetricKeyAccessPolicyException(
          'Key manager access policy pending file changed before writing.',
        );
      }
      var offset = 0;
      while (offset < bytes.length) {
        final end = min(offset + _ioChunkBytes, bytes.length);
        await output.writeFrom(bytes, offset, end);
        offset = end;
      }
      await output.flush();
      if (await output.length() != bytes.length) {
        throw const ToolboxAsymmetricKeyAccessPolicyException(
          'Key manager access policy pending write could not be verified.',
        );
      }
      await output.close();
      output = null;
    } finally {
      await output?.close();
    }
  }

  Future<void> _verifyPersistedBytes(File file, Uint8List expected) async {
    final actual = await _readBounded(file);
    try {
      if (!_bytesEqual(actual, expected)) {
        throw const ToolboxAsymmetricKeyAccessPolicyException(
          'Key manager access policy persisted bytes changed.',
        );
      }
    } finally {
      wipeSensitiveListBestEffort(actual);
    }
  }

  bool _bytesEqual(Uint8List left, Uint8List right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index += 1) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }

  Future<void> _deletePendingLeafBestEffort(File pending) async {
    try {
      final type = await FileSystemEntity.type(
        pending.path,
        followLinks: false,
      );
      if (type == FileSystemEntityType.file) {
        await pending.delete();
      } else if (type == FileSystemEntityType.link) {
        await Link(pending.path).delete();
      }
    } on Object {
      // A failed save is already reported. A raced cleanup must not mask it.
    }
  }
}

final class ToolboxAsymmetricKeyAccessPolicyException implements Exception {
  const ToolboxAsymmetricKeyAccessPolicyException(this.message);

  final String message;

  @override
  String toString() => message;
}
