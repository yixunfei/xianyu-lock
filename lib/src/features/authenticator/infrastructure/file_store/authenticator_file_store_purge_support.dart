import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import 'authenticator_file_store_contracts.dart';
import 'authenticator_file_store_internal.dart';
import 'authenticator_file_store_sidecars.dart';

@internal
mixin AuthenticatorFileStorePurgeSupport on AuthenticatorFileStoreSidecars {
  Future<List<AuthenticatorRecoverySidecar>>
  authFileInspectCanonicalSidecarsForPurge(
    File target, {
    ToolboxAuthenticatorRepositoryFileVersion? historyTarget,
  }) async {
    final files = await authFileSidecarFiles(target);
    files.sort(
      (left, right) =>
          path.basename(left.path).compareTo(path.basename(right.path)),
    );
    final output = <AuthenticatorRecoverySidecar>[];
    for (final file in files) {
      final kind = authFileSidecarKind(target, file);
      if (kind == null ||
          await FileSystemEntity.type(file.path, followLinks: false) !=
              FileSystemEntityType.file) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator recovery sidecar changed while purge was pending.',
        );
      }
      final length = await file.length();
      if (length < 0 ||
          await FileSystemEntity.type(file.path, followLinks: false) !=
              FileSystemEntityType.file) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator recovery sidecar changed while purge was pending.',
        );
      }
      output.add(
        AuthenticatorRecoverySidecar(file: file, kind: kind, length: length),
      );
    }
    if (historyTarget == null) return output;
    final history = <AuthenticatorRecoverySidecar>[];
    final budget = AuthenticatorRecoveryScanBudget(maxRecoveryScanBytes);
    DateTime? newest;
    bool keepManaged = false;
    int keep = -1;
    for (final item in output) {
      if (item.kind !=
          ToolboxAuthenticatorRepositoryRecoveryCandidateKind.recovery) {
        continue;
      }
      final version = await authFileReadVersion(
        item.file,
        recoveryBudget: budget,
      );
      final modified = await item.file.lastModified();
      // A verified predecessor is newer than a legacy copy even if the clock
      // moved backwards or a copied file has a future timestamp.
      final managed = authFileIsManagedRecovery(
        target,
        item.file,
        version,
        historyTarget,
      );
      if (newest == null ||
          (managed && !keepManaged) ||
          (managed == keepManaged && modified.isAfter(newest))) {
        newest = modified;
        keepManaged = managed;
        keep = history.length;
      }
      history.add(
        AuthenticatorRecoverySidecar(
          file: item.file,
          kind: item.kind,
          length: version.length,
          version: version,
        ),
      );
    }
    if (keep >= 0) history.removeAt(keep);
    return history;
  }

  ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope
  authFileBuildPurgeScope({
    required File target,
    required ToolboxAuthenticatorRepositoryFileVersion targetVersion,
    required List<AuthenticatorRecoverySidecar> sidecars,
  }) {
    var sidecarBytes = 0;
    for (final sidecar in sidecars) {
      if (sidecar.length < 0 ||
          sidecarBytes > 0x7fffffffffffffff - sidecar.length) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator recovery purge scope exceeds the safety limit.',
        );
      }
      sidecarBytes += sidecar.length;
    }
    return ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope(
      targetVersion: targetVersion,
      canonicalSidecarCount: sidecars.length,
      canonicalSidecarBytes: sidecarBytes,
      canonicalInventorySha256: authFileCanonicalInventorySha256(
        target: target,
        sidecars: sidecars,
      ),
    );
  }

  String authFileCanonicalInventorySha256({
    required File target,
    required List<AuthenticatorRecoverySidecar> sidecars,
  }) {
    final ordered = List<AuthenticatorRecoverySidecar>.of(sidecars)
      ..sort(
        (left, right) => path
            .basename(left.file.path)
            .compareTo(path.basename(right.file.path)),
      );
    final input = BytesBuilder(copy: false);
    void addUint32(int value) {
      if (value < 0 || value > 0xffffffff) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator recovery purge scope exceeds the safety limit.',
        );
      }
      input.add(
        (ByteData(4)..setUint32(0, value, Endian.big)).buffer.asUint8List(),
      );
    }

    void addUint64(int value) {
      if (value < 0 || value > 0x7fffffffffffffff) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit,
          'Authenticator recovery purge scope exceeds the safety limit.',
        );
      }
      input.add(
        (ByteData(8)..setUint64(0, value, Endian.big)).buffer.asUint8List(),
      );
    }

    void addText(String value) {
      final encoded = utf8.encode(value);
      addUint32(encoded.length);
      input.add(encoded);
    }

    addText('CVT/Authenticator/canonical-sidecar-purge-scope/v1');
    addText(path.basename(target.path));
    addUint32(ordered.length);
    for (final sidecar in ordered) {
      final currentKind = authFileSidecarKind(target, sidecar.file);
      if (currentKind == null || currentKind != sidecar.kind) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator recovery sidecar is no longer canonical.',
        );
      }
      addText(path.basename(sidecar.file.path));
      addUint32(switch (sidecar.kind) {
        ToolboxAuthenticatorRepositoryRecoveryCandidateKind.pending => 1,
        ToolboxAuthenticatorRepositoryRecoveryCandidateKind.recovery => 2,
        ToolboxAuthenticatorRepositoryRecoveryCandidateKind.failedCommit => 3,
      });
      addUint64(sidecar.length);
      if (sidecar.version case final version?) addText(version.sha256Hex);
    }
    return sha256.convert(input.takeBytes()).toString();
  }

  Future<AuthenticatorCanonicalSidecarPurgeSummary>
  authFilePurgeCanonicalSidecarsUnlocked(
    File target, {
    required List<AuthenticatorRecoverySidecar> initialSidecars,
    ToolboxAuthenticatorRepositoryFileVersion? historyTarget,
    bool Function()? isCurrent,
  }) async {
    var deletedCount = 0;
    var deletedBytes = 0;
    for (var index = 0; index < initialSidecars.length; index += 1) {
      final sidecar = initialSidecars[index];
      await Future<void>.sync(
        () => beforeSidecarDeleteForTesting?.call(sidecar.file, index),
      );
      if (historyTarget != null &&
          (!(await authFileReadVersion(target)).matches(historyTarget) ||
              !(await authFileReadVersion(sidecar.file))
                  .matches(sidecar.version!))) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator history changed during cleanup.',
        );
      }
      if (authFileSidecarKind(target, sidecar.file) != sidecar.kind ||
          await FileSystemEntity.type(sidecar.file.path, followLinks: false) !=
              FileSystemEntityType.file ||
          await sidecar.file.length() != sidecar.length ||
          await FileSystemEntity.type(sidecar.file.path, followLinks: false) !=
              FileSystemEntityType.file) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator recovery sidecar changed while purge was pending.',
        );
      }
      if (isCurrent?.call() == false) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator cleanup is no longer authorized.',
        );
      }
      await sidecar.file.delete();
      if (await FileSystemEntity.type(sidecar.file.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.writeFailed,
          'Authenticator recovery sidecar could not be purged safely.',
        );
      }
      deletedCount += 1;
      deletedBytes += sidecar.length;
      await Future<void>.sync(
        () => afterSidecarDeleteForTesting?.call(sidecar.file, index),
      );
    }
    final residual = await authFileInspectCanonicalSidecarsForPurge(
      target,
      historyTarget: historyTarget,
    );
    final residualBytes = residual.fold<int>(
      0,
      (sum, item) => sum + item.length,
    );
    if (residual.isNotEmpty) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.writeFailed,
        'Authenticator recovery sidecar purge left an app-managed copy.',
      );
    }
    return AuthenticatorCanonicalSidecarPurgeSummary(
      deletedCount: deletedCount,
      deletedBytes: deletedBytes,
      residualCount: residual.length,
      residualBytes: residualBytes,
    );
  }
}
