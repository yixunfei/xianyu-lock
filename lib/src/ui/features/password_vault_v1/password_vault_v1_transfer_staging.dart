import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../../../services/toolbox_crypto_file_store.dart';
import '../../../services/toolbox_crypto_temp_session_store.dart';

abstract interface class PasswordVaultV1StagedImport {
  File get source;
  bool get isDisposed;
  Future<bool> dispose();
}

/// One app-owned, opaque staging file used to retain source CAS semantics for
/// encrypted imports selected through a mobile content provider.
final class _PlatformPasswordVaultV1StagedImport
    implements PasswordVaultV1StagedImport {
  _PlatformPasswordVaultV1StagedImport({
    required this.source,
    required this._lease,
  });

  @override
  final File source;
  ToolboxCryptoTempSessionLease? _lease;

  @override
  bool get isDisposed => _lease == null;

  /// Removes the staged ciphertext and releases the crash-cleanup lease.
  ///
  /// Physical erasure cannot be proven on flash or copy-on-write storage. A
  /// `false` result means unlinking could not be confirmed and bounded crash
  /// cleanup must retry it on a later session open.
  @override
  Future<bool> dispose() async {
    final lease = _lease;
    if (lease == null) {
      return true;
    }
    _lease = null;
    var removed = true;
    try {
      await lease.deleteOwnedFile(source.path);
    } on Object {
      removed = false;
    } finally {
      await lease.dispose();
    }
    return removed;
  }
}

abstract interface class PasswordVaultV1ImportStager {
  Future<PasswordVaultV1StagedImport> stage(Uint8List encryptedContainer);
}

/// Materializes provider-owned encrypted bytes beneath an opaque, leased
/// application temp directory so the Store can enforce source-version CAS.
final class PlatformPasswordVaultV1ImportStager
    implements PasswordVaultV1ImportStager {
  PlatformPasswordVaultV1ImportStager({
    Future<Directory> Function()? temporaryDirectoryProvider,
    ToolboxCryptoTempSessionStore? sessionStore,
    ToolboxCryptoTransactionalFileWriter? writer,
  }) : _temporaryDirectoryProvider =
           temporaryDirectoryProvider ?? getTemporaryDirectory,
       _sessionStore = sessionStore ?? const ToolboxCryptoTempSessionStore(),
       _writer = writer ?? ToolboxCryptoTransactionalFileWriter();

  final Future<Directory> Function() _temporaryDirectoryProvider;
  final ToolboxCryptoTempSessionStore _sessionStore;
  final ToolboxCryptoTransactionalFileWriter _writer;

  @override
  Future<PasswordVaultV1StagedImport> stage(
    Uint8List encryptedContainer,
  ) async {
    if (encryptedContainer.isEmpty ||
        encryptedContainer.length > 16 * 1024 * 1024) {
      throw ArgumentError.value(
        encryptedContainer.length,
        'encryptedContainer',
      );
    }
    ToolboxCryptoTempSessionLease? lease;
    try {
      final temporaryDirectory = await _temporaryDirectoryProvider();
      final root = Directory(
        path.join(
          temporaryDirectory.absolute.path,
          'cipher_vault',
          'password_vault_import_sessions',
        ),
      );
      lease = await _sessionStore.open(root);
      final target = File(await lease.newOpaqueTarget());
      final written = await _writer.writeNew(
        target: target,
        bytes: encryptedContainer,
      );
      final staged = _PlatformPasswordVaultV1StagedImport(
        source: File(written.outputPath),
        lease: lease,
      );
      lease = null;
      return staged;
    } finally {
      await lease?.dispose();
    }
  }
}
