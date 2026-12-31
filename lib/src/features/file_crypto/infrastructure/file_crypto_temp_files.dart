import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_crypto_temp_session_store.dart';

Future<ToolboxCryptoTempSessionLease>? _sessionFuture;
bool _sessionReady = false;
Future<Directory> Function()? _temporaryDirectoryProviderForTesting;

Future<ToolboxCryptoTempSessionLease> fileCryptoTempSession() {
  final existing = _sessionFuture;
  if (existing != null) {
    // Share a single pending result, including initialization failures.
    // Only a previously opened lease needs a filesystem availability check.
    return _sessionReady ? _reuseOrRenew(existing) : existing;
  }
  _sessionReady = false;
  late final Future<ToolboxCryptoTempSessionLease> future;
  future =
      () async {
        final temporaryDirectory =
            await (_temporaryDirectoryProviderForTesting ??
                getTemporaryDirectory)();
        // Android's path provider and native cacheDir may use different aliases
        // (/data/data versus /data/user/0). Bind the lease to the canonical OS
        // temp root so native result equality and owned-file cleanup agree.
        final canonicalTemporaryPath = await temporaryDirectory
            .resolveSymbolicLinks();
        final root = Directory(
          path.join(
            canonicalTemporaryPath,
            'cipher_vault',
            'file_crypto_sessions',
          ),
        );
        final lease = await const ToolboxCryptoTempSessionStore().open(root);
        if (identical(_sessionFuture, future)) _sessionReady = true;
        return lease;
      }().catchError((Object error, StackTrace stackTrace) {
        if (identical(_sessionFuture, future)) {
          _sessionFuture = null;
        }
        Error.throwWithStackTrace(error, stackTrace);
      });
  _sessionFuture = future;
  return future;
}

Future<ToolboxCryptoTempSessionLease> _reuseOrRenew(
  Future<ToolboxCryptoTempSessionLease> existing,
) async {
  final current = await existing;
  final available = await current.isAvailable();
  if (!identical(_sessionFuture, existing)) return fileCryptoTempSession();
  if (available) return current;
  _sessionFuture = null;
  // Start the new initializer before yielding. Other callers join that future.
  // Never delete a path which may have been recreated by someone else.
  final renewed = fileCryptoTempSession();
  try {
    return await renewed;
  } finally {
    await current.dispose(deleteSession: false);
  }
}

@visibleForTesting
Future<void> configureFileCryptoTempSessionForTesting({
  Future<Directory> Function()? temporaryDirectoryProvider,
}) async {
  final previous = _sessionFuture;
  _sessionFuture = null;
  try {
    final lease = await previous;
    await lease?.dispose();
  } on Object {
    // A failed initializer owns no live lease.
  }
  _temporaryDirectoryProviderForTesting = temporaryDirectoryProvider;
}

void primeFileCryptoTempSessionsAtStartup() {
  unawaited(_primeFileCryptoTempSession());
}

Future<void> _primeFileCryptoTempSession() async {
  try {
    await fileCryptoTempSession();
    if (!kIsWeb && (Platform.isAndroid || Platform.isIOS)) {
      final appDirectory = await getApplicationDocumentsDirectory();
      await cleanupFileCryptoMobileExportPending(
        Directory(path.join(appDirectory.path, 'cipher_vault', 'files')),
      );
    }
  } on Object {
    // Startup cleanup is best-effort; the real operation reports failures.
  }
}

Future<void> cleanupFileCryptoMobileExportPending(Directory directory) async {
  if (!await directory.exists() ||
      await FileSystemEntity.type(directory.path, followLinks: false) !=
          FileSystemEntityType.directory) {
    return;
  }
  final pendingDirectory = Directory(path.join(directory.path, '.cvt-pending'));
  if (await FileSystemEntity.type(pendingDirectory.path, followLinks: false) !=
      FileSystemEntityType.directory) {
    return;
  }
  final pendingName = RegExp(r'^\.cvt-pending-[0-9a-f]{32}$');
  var inspectedEntries = 0;
  var canonicalCandidates = 0;
  await for (final entity in pendingDirectory.list(followLinks: false)) {
    if (inspectedEntries >= 1024 || canonicalCandidates >= 256) {
      break;
    }
    inspectedEntries += 1;
    if (!pendingName.hasMatch(path.basename(entity.path))) {
      continue;
    }
    canonicalCandidates += 1;
    if (entity is File &&
        await FileSystemEntity.type(entity.path, followLinks: false) ==
            FileSystemEntityType.file) {
      await deleteFileCryptoOutputBestEffort(entity);
    }
  }
}

Future<File> fileCryptoMobilePendingFile({
  required File target,
  required String token,
}) async {
  if (!RegExp(r'^[0-9a-f]{32}$').hasMatch(token)) {
    throw const ToolboxCryptoException('Output file cannot be created.');
  }
  final pendingDirectory = Directory(
    path.join(target.parent.path, '.cvt-pending'),
  );
  final before = await FileSystemEntity.type(
    pendingDirectory.path,
    followLinks: false,
  );
  if (before == FileSystemEntityType.notFound) {
    await pendingDirectory.create();
  } else if (before != FileSystemEntityType.directory) {
    throw const ToolboxCryptoException('Output file cannot be created.');
  }
  if (await FileSystemEntity.type(pendingDirectory.path, followLinks: false) !=
      FileSystemEntityType.directory) {
    throw const ToolboxCryptoException('Output file cannot be created.');
  }
  return File(path.join(pendingDirectory.path, '.cvt-pending-$token'));
}

Future<void> deleteFileCryptoOutputBestEffort(File file) async {
  try {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.file) {
      await file.delete();
    } else if (type == FileSystemEntityType.link) {
      await Link(file.path).delete();
    }
  } on Object {
    // Never reopen a path after deletion fails; it may have been replaced.
  }
}

Future<void> cleanupFileCryptoMobileExportPendingForTesting(
  Directory directory,
) => cleanupFileCryptoMobileExportPending(directory);

Future<File> fileCryptoMobilePendingFileForTesting({
  required File target,
  required String token,
}) => fileCryptoMobilePendingFile(target: target, token: token);
