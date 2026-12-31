import 'dart:io';

import 'package:flutter/material.dart';

import '../../../features/authenticator/infrastructure/authenticator_v1_repository.dart';
import '../../../features/authenticator/infrastructure/authenticator_v1_store.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_authenticator_repository_file_store.dart';
import 'authenticator_v1_rollback_coordinator.dart';

final class AuthenticatorCommittedNeedsReview implements Exception {
  const AuthenticatorCommittedNeedsReview();
}

final class AuthenticatorV1Location {
  const AuthenticatorV1Location({
    required this.file,
    required this.repositoryExists,
    this.recoveryCount = 0,
    this.unfinished = 0,
    this.canCleanHistory = false,
  });

  final File file;
  final bool repositoryExists;
  final int recoveryCount;
  final int unfinished;
  final bool canCleanHistory;
  bool get needsRecovery => !repositoryExists && recoveryCount > 0;
}

final class AuthenticatorV1Workspace {
  AuthenticatorV1Workspace({
    required this.file,
    required this.version,
    required this.session,
    required this.trust,
    required this.workspaceProtection,
  }) : accounts = session.accounts();

  final File file;
  ToolboxAuthenticatorRepositoryFileVersion version;
  final AuthenticatorV1Session session;
  final CryptoNativeMemoryProtection workspaceProtection;
  AuthenticatorV1RollbackTrust trust;
  List<AuthenticatorV1Account> accounts;

  bool get isClosed => session.isClosed;
  bool get canWrite =>
      !isClosed &&
      (trust == AuthenticatorV1RollbackTrust.trusted ||
          trust == AuthenticatorV1RollbackTrust.degraded);

  void refreshAccounts() {
    accounts = session.accounts();
  }

  void close() => session.dispose();
}

/// Owns the transactional relationship between one Rust session, its exact
/// file version, and the Authenticator-specific rollback high-water mark.
final class AuthenticatorV1PersistenceCoordinator {
  AuthenticatorV1PersistenceCoordinator({
    AuthenticatorV1Store? store,
    AuthenticatorV1RollbackCoordinator? rollback,
  }) : _store = store ?? AuthenticatorV1Store(),
       _rollback = rollback ?? AuthenticatorV1RollbackCoordinator();

  final AuthenticatorV1Store _store;
  final AuthenticatorV1RollbackCoordinator _rollback;
  AuthenticatorV1Store get recoveryStore => _store;

  Future<AuthenticatorV1Location> locate() async {
    final file = await _store.resolveFile();
    try {
      final inventory = await _store.inventory(file);
      return AuthenticatorV1Location(
        file: file,
        repositoryExists: inventory.exists,
        recoveryCount: inventory.count,
        unfinished: inventory.unfinished,
        canCleanHistory: inventory.canClean,
      );
    } on Object {
      if (!await _store.exists(file)) rethrow;
      // A damaged inventory must not prevent opening the primary repository.
      return AuthenticatorV1Location(file: file, repositoryExists: true);
    }
  }

  Future<AuthenticatorV1LoadedRepository> load(File file) => _store.read(file);

  Future<AuthenticatorV1Workspace> create({
    required CryptoNativeCredentialHandle credential,
    required File file,
  }) async {
    AuthenticatorV1OpenResult? opened;
    try {
      opened = await AuthenticatorV1Repository.createAsync(
        credential: credential,
      );
      final encrypted = await opened.session.serializeEncryptedContainerAsync();
      final written = await _store.create(
        file: file,
        encryptedContainer: encrypted,
      );
      try {
        final rollback = await _rollback.synchronizeCommitted(
          session: opened.session,
          version: written.version,
        );
        if (rollback.trust == AuthenticatorV1RollbackTrust.readOnly ||
            rollback.trust == AuthenticatorV1RollbackTrust.denied) {
          throw StateError(
            'Authenticator rollback anchor rejected the new repository.',
          );
        }
        final workspace = AuthenticatorV1Workspace(
          file: file,
          version: written.version,
          session: opened.session,
          workspaceProtection: opened.workspaceProtection,
          trust: rollback.trust,
        );
        opened = null;
        return workspace;
      } on Object {
        throw const AuthenticatorCommittedNeedsReview();
      }
    } finally {
      opened?.session.dispose();
    }
  }

  Future<AuthenticatorV1Workspace> unlock({
    required BuildContext context,
    required CryptoNativeCredentialHandle credential,
    required AuthenticatorV1LoadedRepository loaded,
  }) async {
    AuthenticatorV1OpenResult? opened;
    try {
      opened = await AuthenticatorV1Repository.unlockAsync(
        encryptedContainer: loaded.bytes,
        credential: credential,
      );
      if (!context.mounted) {
        throw StateError('Authenticator page was closed during unlock.');
      }
      final rollback = await _rollback.admitUnlock(
        context: context,
        session: opened.session,
        version: loaded.version,
      );
      if (rollback.trust == AuthenticatorV1RollbackTrust.denied) {
        throw const AuthenticatorV1TrustRejected();
      }
      final workspace = AuthenticatorV1Workspace(
        file: loaded.file,
        version: loaded.version,
        session: opened.session,
        workspaceProtection: opened.workspaceProtection,
        trust: rollback.trust,
      );
      opened = null;
      return workspace;
    } finally {
      opened?.session.dispose();
    }
  }

  Future<void> upsert({
    required AuthenticatorV1Workspace workspace,
    required AuthenticatorV1AccountDraft draft,
    AuthenticatorV1Account? existing,
  }) async {
    _requireWritable(workspace);
    try {
      workspace.session.upsert(existing: existing, draft: draft);
      await _commit(workspace);
    } on Object {
      workspace.close();
      rethrow;
    }
  }

  Future<void> remove({
    required AuthenticatorV1Workspace workspace,
    required AuthenticatorV1Account account,
  }) async {
    _requireWritable(workspace);
    try {
      workspace.session.remove(account.id);
      await _commit(workspace);
    } on Object {
      workspace.close();
      rethrow;
    }
  }

  /// The code remains native-only and is returned only after the incremented
  /// counter has passed the exact-version transactional commit.
  Future<CryptoNativeCredentialHandle> consumeHotp({
    required AuthenticatorV1Workspace workspace,
    required AuthenticatorV1Account account,
  }) async {
    _requireWritable(workspace);
    CryptoNativeCredentialHandle? code;
    try {
      code = workspace.session.consumeHotp(account);
      await _commit(workspace);
      final committed = code;
      code = null;
      return committed;
    } on Object {
      workspace.close();
      rethrow;
    } finally {
      code?.dispose();
    }
  }

  Future<void> rewrapCredential({
    required AuthenticatorV1Workspace workspace,
    required CryptoNativeCredentialHandle credential,
  }) async {
    _requireWritable(workspace);
    try {
      workspace.session.rewrapCredential(credential);
      await _commit(workspace);
    } on Object {
      workspace.close();
      rethrow;
    }
  }

  Future<AuthenticatorV1RollbackTrust> reanchor({
    required BuildContext context,
    required AuthenticatorV1Workspace workspace,
  }) async {
    final result = await _rollback.reanchorAuthenticated(
      context: context,
      session: workspace.session,
      version: workspace.version,
    );
    workspace.trust = result.trust;
    return result.trust;
  }

  Future<bool> authorizeAction({
    required BuildContext context,
    required AuthenticatorV1Workspace workspace,
    required bool write,
  }) async {
    switch (workspace.trust) {
      case AuthenticatorV1RollbackTrust.trusted:
        return true;
      case AuthenticatorV1RollbackTrust.degraded:
        return _rollback.confirmDegradedAction(context);
      case AuthenticatorV1RollbackTrust.readOnly:
        return !write;
      case AuthenticatorV1RollbackTrust.denied:
        return false;
    }
  }

  Future<void> _commit(AuthenticatorV1Workspace workspace) async {
    final encrypted = await workspace.session
        .serializeEncryptedContainerAsync();
    final written = await _store.update(
      file: workspace.file,
      encryptedContainer: encrypted,
      expectedSource: workspace.version,
    );
    try {
      workspace.version = written.version;
      workspace.refreshAccounts();
      final rollback = await _rollback.synchronizeCommitted(
        session: workspace.session,
        version: workspace.version,
      );
      workspace.trust = rollback.trust;
      if (rollback.trust == AuthenticatorV1RollbackTrust.readOnly ||
          rollback.trust == AuthenticatorV1RollbackTrust.denied) {
        throw StateError(
          'Authenticator rollback anchor rejected the committed lineage.',
        );
      }
    } on Object {
      workspace.close();
      throw const AuthenticatorCommittedNeedsReview();
    }
  }

  void _requireWritable(AuthenticatorV1Workspace workspace) {
    if (!workspace.canWrite) {
      throw StateError('Authenticator workspace is not writable.');
    }
  }
}

final class AuthenticatorV1TrustRejected implements Exception {
  const AuthenticatorV1TrustRejected();
}
