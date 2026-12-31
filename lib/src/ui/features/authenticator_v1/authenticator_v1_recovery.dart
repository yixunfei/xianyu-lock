import 'dart:io';

import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/material.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../../../features/authenticator/infrastructure/authenticator_v1_repository.dart';
import '../../../features/authenticator/infrastructure/authenticator_v1_store.dart';
import '../../../services/authentication_attempt_limiter.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/password_vault_v1/password_vault_v1_native.dart';
import '../../../services/toolbox_authenticator_repository_file_store.dart';
import '../../shared/crypto_tool_widgets.dart';
import 'authenticator_v1_persistence_coordinator.dart';
import 'authenticator_v1_rollback_coordinator.dart';

String authenticatorV1OperationErrorKey(Object error) {
  if (error is AuthenticatorCommittedNeedsReview) {
    return 'toolbox.crypto.otp.auth_committed_review';
  }
  if (error is ToolboxAuthenticatorRepositoryFileStoreException &&
      error.code ==
          ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit) {
    return 'toolbox.crypto.otp.auth_recovery_full';
  }
  if (error is CryptoNativeException && error.isMemoryLockUnavailable) {
    return 'toolbox.crypto.secure_input.error.memory_protection';
  }
  return 'toolbox.crypto.otp.auth_error_unknown';
}

class AuthenticatorV1LockedActions extends StatelessWidget {
  const AuthenticatorV1LockedActions({
    required this.location,
    required this.busy,
    required this.retry,
    required this.unlock,
    required this.create,
    required this.review,
    this.archive,
    super.key,
  });
  final AuthenticatorV1Location? location;
  final bool busy;
  final VoidCallback retry;
  final VoidCallback unlock;
  final VoidCallback create;
  final VoidCallback review;
  final VoidCallback? archive;

  @override
  Widget build(BuildContext context) {
    final (id, icon, label, action) = switch (location) {
      null => ('retry', Icons.refresh, 'toolbox.crypto.otp.auth_retry', retry),
      AuthenticatorV1Location(repositoryExists: true) => (
        'unlock',
        Icons.lock_open_rounded,
        'toolbox.crypto.otp.auth_unlock_action',
        unlock,
      ),
      AuthenticatorV1Location(needsRecovery: true) => (
        'restore',
        Icons.restore,
        'toolbox.crypto.otp.auth_review_recovery_action',
        review,
      ),
      _ => (
        'create',
        Icons.add_moderator_rounded,
        'toolbox.crypto.otp.auth_create_action',
        create,
      ),
    };
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        FilledButton.icon(
          key: ValueKey('authenticator_v1_$id'),
          onPressed: busy ? null : action,
          icon: Icon(icon),
          label: Text(cryptoToolText(context, label)),
        ),
        if (location case final record? when record.recoveryCount > 0) ...[
          const SizedBox(height: 8),
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.otp.auth_recovery_count',
              params: {'count': record.recoveryCount},
            ),
          ),
          if (record.unfinished > 0 && archive != null)
            TextButton(
              key: const ValueKey('authenticator_v1_archive_unfinished'),
              onPressed: busy ? null : archive,
              child: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.otp.auth_archive',
                  params: {'count': record.unfinished},
                ),
              ),
            ),
          if (record.repositoryExists && record.canCleanHistory)
            TextButton(
              key: const ValueKey('authenticator_v1_review_history'),
              onPressed: busy ? null : review,
              child: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.otp.auth_cleanup_history_title',
                ),
              ),
            ),
        ],
      ],
    );
  }
}

/// Selection, consent and native authentication all refer to the same exact
/// file version. Restoration never unlocks the account list or resets trust.
final class AuthenticatorV1Recovery {
  AuthenticatorV1Recovery({
    required this.persistence,
    required this.attempts,
    required this.attemptKey,
    required this.isCurrent,
    required this.ensureProtection,
    required this.prompt,
    required this.reportError,
  });
  final AuthenticatorV1PersistenceCoordinator persistence;
  final AuthenticationAttemptLimiter attempts;
  final String attemptKey;
  final bool Function() isCurrent;
  final Future<bool> Function(PasswordVaultV1KdfParameters) ensureProtection;
  final Future<CryptoNativeCredentialHandle?> Function(String title) prompt;
  final void Function(String) reportError;

  Future<int?> archive(
    BuildContext context,
    AuthenticatorV1Location location,
  ) async {
    final store = persistence.recoveryStore;
    final reviewed = <ToolboxAuthenticatorRepositoryRecoveryCandidate>[];
    for (final candidate in await store.candidates(location.file)) {
      if (candidate.kind ==
          ToolboxAuthenticatorRepositoryRecoveryCandidateKind.recovery) {
        continue;
      }
      if (candidate.version == null) {
        if (await File(candidate.path).length() != 0) continue;
      } else if (!location.repositoryExists) {
        continue;
      }
      reviewed.add(candidate);
    }
    if (!context.mounted || !isCurrent()) return null;
    if (reviewed.isEmpty) {
      reportError('toolbox.crypto.otp.auth_no_usable_recovery');
      return null;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialog) => AlertDialog(
        scrollable: true,
        content: Text(
          cryptoToolText(
            dialog,
            'toolbox.crypto.otp.auth_archive_body',
            params: {
              'count': reviewed.length,
              'bytes': reviewed.fold<int>(
                0,
                (n, item) => n + (item.version?.length ?? 0),
              ),
            },
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialog, false),
            child: Text(MaterialLocalizations.of(dialog).cancelButtonLabel),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialog, true),
            child: Text(MaterialLocalizations.of(dialog).okButtonLabel),
          ),
        ],
      ),
    );
    if (confirmed != true || !context.mounted || !isCurrent()) return null;
    final loaded = location.repositoryExists
        ? await store.read(location.file)
        : null;
    try {
      if (!context.mounted || !isCurrent()) return null;
      if (loaded != null &&
          !await _authenticate(context, loaded, cleanup: true)) {
        return null;
      }
      await store.archiveUnfinished(
        file: location.file,
        reviewed: reviewed,
        authenticatedTarget: loaded?.version,
        userAuthorized: true,
        isCurrent: isCurrent,
      );
      return reviewed.length;
    } finally {
      wipeSensitiveBytes(loaded?.bytes);
    }
  }

  Future<int?> review(
    BuildContext context,
    AuthenticatorV1Location location,
  ) async {
    final file = location.file;
    final store = persistence.recoveryStore;
    final history = location.repositoryExists
        ? await store.cleanupScope(file)
        : null;
    final count = history?.canonicalSidecarCount;
    if (!context.mounted || !isCurrent()) return null;
    if (count == 0) return 0;
    final candidate = history == null ? await _choose(context, file) : null;
    if (history == null && candidate == null) return null;
    if (!context.mounted || !isCurrent()) return null;
    if (!await _confirm(context, history) || !context.mounted || !isCurrent()) {
      return null;
    }
    final loaded = await store.read(
      candidate == null ? file : File(candidate.path),
    );
    try {
      final version = candidate?.version ?? history!.targetVersion;
      if (!loaded.version.matches(version)) {
        throw const FileSystemException('Authenticator selection changed.');
      }
      if (!context.mounted || !isCurrent()) return null;
      if (!await _authenticate(context, loaded, cleanup: history != null) ||
          !isCurrent()) {
        return null;
      }
      // The file store rechecks the version under both locks, including
      // between the initial validation and the final promotion.
      void check(List<int> bytes) {
        if (!isCurrent() || !listEquals(loaded.bytes, bytes)) {
          throw const FileSystemException('Authenticator selection changed.');
        }
      }

      if (history != null) {
        await store.cleanHistory(
          file: file,
          reviewed: history,
          authenticate: check,
          userAuthorized: true,
          isCurrent: isCurrent,
        );
        return history.canonicalSidecarCount;
      }
      await store.restoreMissing(
        file: file,
        reviewed: candidate!,
        authenticate: check,
        userAuthorized: true,
        isCurrent: isCurrent,
      );
      return 1;
    } finally {
      wipeSensitiveBytes(loaded.bytes);
    }
  }

  Future<bool> _authenticate(
    BuildContext context,
    AuthenticatorV1LoadedRepository loaded, {
    required bool cleanup,
  }) async {
    final remaining = await attempts.remainingForKey(attemptKey);
    if (!context.mounted || !isCurrent()) return false;
    if (remaining != null) {
      reportError('toolbox.crypto.otp.auth_error_authentication');
      return false;
    }
    final kdf = AuthenticatorV1Repository.inspectKdfParameters(loaded.bytes);
    if (!await ensureProtection(kdf) || !isCurrent()) return false;
    final credential = await prompt(
      cleanup
          ? 'toolbox.crypto.otp.auth_recovery_purge_password_title'
          : 'toolbox.crypto.otp.auth_recovery_password_title',
    );
    if (credential == null) return false;
    try {
      if (!context.mounted || !isCurrent()) return false;
      if (cleanup) {
        final workspace = await persistence.unlock(
          context: context,
          credential: credential,
          loaded: loaded,
        );
        try {
          if (!context.mounted || !isCurrent()) return false;
          if (workspace.trust == AuthenticatorV1RollbackTrust.readOnly) {
            reportError('toolbox.crypto.otp.auth_rollback_detected_title');
            return false;
          }
        } finally {
          workspace.close();
        }
      } else {
        final opened = await AuthenticatorV1Repository.unlockAsync(
          encryptedContainer: loaded.bytes,
          credential: credential,
        );
        opened.session.dispose();
      }
      await attempts.registerSuccess(attemptKey);
      return true;
    } on CryptoNativeException catch (error) {
      if (!error.isAuthenticationFailure) rethrow;
      await attempts.registerFailure(attemptKey);
      if (isCurrent()) {
        reportError('toolbox.crypto.otp.auth_error_authentication');
      }
      return false;
    } on AuthenticatorV1TrustRejected {
      if (isCurrent()) {
        reportError('toolbox.crypto.otp.auth_rollback_detected_title');
      }
      return false;
    } on AuthenticatorV1ConfirmationCancelled {
      return false;
    } finally {
      credential.dispose();
    }
  }

  Future<ToolboxAuthenticatorRepositoryRecoveryCandidate?> _choose(
    BuildContext context,
    File file,
  ) async {
    final candidates = (await persistence.recoveryStore.candidates(file))
        .where((item) => item.version != null)
        .toList();
    if (!context.mounted || !isCurrent()) return null;
    if (candidates.isEmpty) {
      reportError('toolbox.crypto.otp.auth_no_usable_recovery');
      return null;
    }
    return showDialog<ToolboxAuthenticatorRepositoryRecoveryCandidate>(
      context: context,
      builder: (dialog) => SimpleDialog(
        title: Text(
          cryptoToolText(
            dialog,
            'toolbox.crypto.otp.auth_recovery_dialog_title',
          ),
        ),
        children: [
          for (final candidate in candidates)
            ListTile(
              onTap: () => Navigator.pop(dialog, candidate),
              title: Text(
                cryptoToolText(dialog, switch (candidate.kind) {
                  ToolboxAuthenticatorRepositoryRecoveryCandidateKind.pending =>
                    'toolbox.crypto.otp.auth_recovery_kind_pending',
                  ToolboxAuthenticatorRepositoryRecoveryCandidateKind
                      .recovery =>
                    'toolbox.crypto.otp.auth_recovery_kind_recovery',
                  ToolboxAuthenticatorRepositoryRecoveryCandidateKind
                      .failedCommit =>
                    'toolbox.crypto.otp.auth_recovery_kind_failed',
                }),
              ),
              subtitle: Text(
                cryptoToolText(
                  dialog,
                  'toolbox.crypto.otp.auth_recovery_candidate_detail',
                  params: {
                    'size': candidate.version!.length,
                    'digest': candidate.version!.sha256Hex.substring(0, 12),
                  },
                ),
              ),
            ),
          TextButton(
            onPressed: () => Navigator.pop(dialog),
            child: Text(MaterialLocalizations.of(dialog).cancelButtonLabel),
          ),
        ],
      ),
    );
  }

  Future<bool> _confirm(
    BuildContext context,
    ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope? history,
  ) async =>
      await showDialog<bool>(
        context: context,
        builder: (dialog) => AlertDialog(
          scrollable: true,
          title: Text(
            cryptoToolText(
              dialog,
              history == null
                  ? 'toolbox.crypto.otp.auth_recovery_warning_title'
                  : 'toolbox.crypto.otp.auth_cleanup_history_title',
            ),
          ),
          content: Text(
            history == null
                ? cryptoToolText(
                    dialog,
                    'toolbox.crypto.otp.auth_recovery_warning_body',
                  )
                : cryptoToolText(
                    dialog,
                    'toolbox.crypto.otp.auth_cleanup_history_body',
                    params: {
                      'count': history.canonicalSidecarCount,
                      'bytes': history.canonicalSidecarBytes,
                    },
                  ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialog, false),
              child: Text(MaterialLocalizations.of(dialog).cancelButtonLabel),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(dialog, true),
              child: Text(
                cryptoToolText(
                  dialog,
                  history == null
                      ? 'toolbox.crypto.otp.auth_recovery_promote_action'
                      : 'toolbox.crypto.otp.auth_recovery_purge_confirm_action',
                ),
              ),
            ),
          ],
        ),
      ) ??
      false;
}

Widget authenticatorTrustBanner(
  BuildContext context,
  AuthenticatorV1Workspace workspace,
  VoidCallback? reanchor,
) {
  if (workspace.trust == AuthenticatorV1RollbackTrust.trusted) {
    return const SizedBox.shrink();
  }
  final readOnly = workspace.trust == AuthenticatorV1RollbackTrust.readOnly;
  return Card(
    color: Theme.of(context).colorScheme.errorContainer,
    child: Padding(
      padding: const EdgeInsets.all(12),
      child: Row(
        children: <Widget>[
          const Icon(Icons.warning_amber_rounded),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              cryptoToolText(
                context,
                readOnly
                    ? 'toolbox.crypto.otp.auth_trust_untrusted_banner'
                    : 'toolbox.crypto.otp.auth_trust_unavailable_banner',
                params: <String, Object?>{
                  'risk': cryptoToolText(
                    context,
                    'toolbox.crypto.otp.auth_rollback_detected_title',
                  ),
                },
              ),
            ),
          ),
          if (readOnly)
            TextButton(
              onPressed: reanchor,
              child: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.otp.auth_rollback_reanchor_action',
                ),
              ),
            ),
        ],
      ),
    ),
  );
}
