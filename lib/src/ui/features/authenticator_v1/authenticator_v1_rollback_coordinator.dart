import 'package:flutter/material.dart';

import '../../../features/authenticator/infrastructure/authenticator_v1_repository.dart';
import '../../../services/toolbox_authenticator_repository_file_store.dart';
import '../../../services/toolbox_password_vault_rollback_anchor.dart';
import '../../shared/crypto_tool_widgets.dart';

enum AuthenticatorV1RollbackTrust { trusted, degraded, readOnly, denied }

final class AuthenticatorV1ConfirmationCancelled implements Exception {
  const AuthenticatorV1ConfirmationCancelled();
}

final class AuthenticatorV1RollbackDecision {
  const AuthenticatorV1RollbackDecision({
    required this.trust,
    required this.identity,
  });

  final AuthenticatorV1RollbackTrust trust;
  final ToolboxPasswordVaultRollbackAnchorIdentity identity;
}

/// Applies the shared authenticated-lineage CAS policy through the dedicated
/// Authenticator namespace. Repository authentication always precedes these
/// checks; the anchor is a freshness signal, not an authenticity substitute.
final class AuthenticatorV1RollbackCoordinator {
  AuthenticatorV1RollbackCoordinator({
    ToolboxPasswordVaultRollbackAnchorService? service,
  }) : _service =
           service ??
           ToolboxPasswordVaultRollbackAnchorService(
             namespace: ToolboxRollbackAnchorNamespace.authenticator,
           );

  final ToolboxPasswordVaultRollbackAnchorService _service;

  ToolboxPasswordVaultRollbackAnchorIdentity identityFor({
    required AuthenticatorV1Session session,
    required ToolboxAuthenticatorRepositoryFileVersion version,
  }) {
    final lineage = session.lineage();
    if (lineage.partitionLength <= 0 ||
        lineage.partitionLength > version.length) {
      throw const FormatException(
        'Authenticator v1 authenticated partition extent is invalid.',
      );
    }
    return ToolboxPasswordVaultRollbackAnchorIdentity(
      formatVersion:
          ToolboxPasswordVaultRollbackAnchorIdentity.supportedFormatVersion,
      vaultId: lineage.vaultId,
      viewId: lineage.viewId,
      generation: lineage.generation,
      credentialGeneration: lineage.credentialGeneration,
      length: lineage.partitionLength,
      commitIdHex: lineage.commitIdHex,
      parentCommitIdHex: lineage.parentCommitIdHex,
      partitionRootHex: lineage.partitionRootHex,
    );
  }

  Future<AuthenticatorV1RollbackDecision> admitUnlock({
    required BuildContext context,
    required AuthenticatorV1Session session,
    required ToolboxAuthenticatorRepositoryFileVersion version,
  }) async {
    final identity = identityFor(session: session, version: version);
    final checked = await _service.check(identity);
    if (!context.mounted) {
      return _decision(AuthenticatorV1RollbackTrust.denied, identity);
    }
    switch (checked.verdict) {
      case ToolboxPasswordVaultRollbackVerdict.current:
        return _decision(AuthenticatorV1RollbackTrust.trusted, identity);
      case ToolboxPasswordVaultRollbackVerdict.credentialForward:
      case ToolboxPasswordVaultRollbackVerdict.directForward:
        return _advance(identity);
      case ToolboxPasswordVaultRollbackVerdict.missing:
        await confirmUnknownHistory(
          context: context,
          unavailable: false,
          candidate: identity,
        );
        return _advance(identity);
      case ToolboxPasswordVaultRollbackVerdict.rollback:
      case ToolboxPasswordVaultRollbackVerdict.fork:
      case ToolboxPasswordVaultRollbackVerdict.gap:
        final accepted = await _confirm(
          context: context,
          titleKey: 'toolbox.crypto.otp.auth_rollback_detected_title',
          bodyKey: 'toolbox.crypto.otp.auth_rollback_detected_body',
          candidate: identity,
          trusted: checked.trustedAnchor,
          confirmKey: 'toolbox.crypto.otp.auth_rollback_continue_untrusted',
        );
        return _decision(
          accepted
              ? AuthenticatorV1RollbackTrust.readOnly
              : AuthenticatorV1RollbackTrust.denied,
          identity,
        );
      case ToolboxPasswordVaultRollbackVerdict.unavailable:
        await confirmUnknownHistory(
          context: context,
          unavailable: true,
          candidate: identity,
        );
        return _decision(AuthenticatorV1RollbackTrust.degraded, identity);
    }
  }

  Future<void> confirmUnknownHistory({
    required BuildContext context,
    required bool unavailable,
    required ToolboxPasswordVaultRollbackAnchorIdentity candidate,
  }) async {
    final accepted = await _confirm(
      context: context,
      titleKey: unavailable
          ? 'toolbox.crypto.otp.auth_rollback_unavailable_title'
          : 'toolbox.crypto.otp.auth_rollback_missing_title',
      bodyKey: unavailable
          ? 'toolbox.crypto.otp.auth_rollback_unavailable_body'
          : 'toolbox.crypto.otp.auth_rollback_missing_body',
      candidate: candidate,
    );
    if (!accepted) throw const AuthenticatorV1ConfirmationCancelled();
  }

  Future<AuthenticatorV1RollbackDecision> synchronizeCommitted({
    required AuthenticatorV1Session session,
    required ToolboxAuthenticatorRepositoryFileVersion version,
  }) => _advance(identityFor(session: session, version: version));

  Future<AuthenticatorV1RollbackDecision> reanchorAuthenticated({
    required BuildContext context,
    required AuthenticatorV1Session session,
    required ToolboxAuthenticatorRepositoryFileVersion version,
  }) async {
    final identity = identityFor(session: session, version: version);
    final checked = await _service.check(identity);
    if (!context.mounted) {
      return _decision(AuthenticatorV1RollbackTrust.denied, identity);
    }
    final accepted = await _confirm(
      context: context,
      titleKey: 'toolbox.crypto.otp.auth_rollback_reanchor_title',
      bodyKey: 'toolbox.crypto.otp.auth_rollback_reanchor_body',
      confirmKey: 'toolbox.crypto.otp.auth_rollback_reanchor_action',
      candidate: identity,
      trusted: checked.trustedAnchor,
    );
    if (!accepted) {
      return _decision(AuthenticatorV1RollbackTrust.readOnly, identity);
    }
    final result = await _service.forceReplaceAuthenticated(
      identity,
      userAuthorized: true,
    );
    final trusted =
        result.anchorAdvanced ||
        result.verdict == ToolboxPasswordVaultRollbackVerdict.current;
    return _decision(
      trusted
          ? AuthenticatorV1RollbackTrust.trusted
          : AuthenticatorV1RollbackTrust.readOnly,
      identity,
    );
  }

  Future<bool> confirmDegradedAction(BuildContext context) => _confirm(
    context: context,
    titleKey: 'toolbox.crypto.otp.auth_rollback_unavailable_title',
    bodyKey: 'toolbox.crypto.otp.auth_trust_unavailable_banner',
  );

  Future<AuthenticatorV1RollbackDecision> _advance(
    ToolboxPasswordVaultRollbackAnchorIdentity identity,
  ) async {
    final result = await _service.checkAndAdvance(identity);
    final trusted = switch (result.verdict) {
      ToolboxPasswordVaultRollbackVerdict.current => true,
      ToolboxPasswordVaultRollbackVerdict.missing ||
      ToolboxPasswordVaultRollbackVerdict.credentialForward ||
      ToolboxPasswordVaultRollbackVerdict.directForward =>
        result.anchorAdvanced,
      _ => false,
    };
    final trust = trusted
        ? AuthenticatorV1RollbackTrust.trusted
        : result.verdict == ToolboxPasswordVaultRollbackVerdict.unavailable
        ? AuthenticatorV1RollbackTrust.degraded
        : AuthenticatorV1RollbackTrust.readOnly;
    return _decision(trust, identity);
  }

  AuthenticatorV1RollbackDecision _decision(
    AuthenticatorV1RollbackTrust trust,
    ToolboxPasswordVaultRollbackAnchorIdentity identity,
  ) => AuthenticatorV1RollbackDecision(trust: trust, identity: identity);

  Future<bool> _confirm({
    required BuildContext context,
    required String titleKey,
    required String bodyKey,
    String confirmKey = 'toolbox.crypto.otp.auth_rollback_continue',
    ToolboxPasswordVaultRollbackAnchorIdentity? candidate,
    ToolboxPasswordVaultRollbackAnchorIdentity? trusted,
  }) async {
    final candidateSummary = candidate == null
        ? ''
        : _summary(context, candidate);
    final trustedSummary = trusted == null ? '-' : _summary(context, trusted);
    return await showDialog<bool>(
          context: context,
          barrierDismissible: false,
          builder: (dialogContext) => AlertDialog(
            title: Text(cryptoToolText(dialogContext, titleKey)),
            content: Text(
              cryptoToolText(
                dialogContext,
                bodyKey,
                params: <String, Object?>{
                  'candidate': candidateSummary,
                  'trusted': trustedSummary,
                },
              ),
            ),
            actions: <Widget>[
              TextButton(
                onPressed: () => Navigator.of(dialogContext).pop(false),
                child: Text(
                  MaterialLocalizations.of(dialogContext).cancelButtonLabel,
                ),
              ),
              FilledButton(
                onPressed: () => Navigator.of(dialogContext).pop(true),
                child: Text(cryptoToolText(dialogContext, confirmKey)),
              ),
            ],
          ),
        ) ??
        false;
  }

  String _summary(
    BuildContext context,
    ToolboxPasswordVaultRollbackAnchorIdentity identity,
  ) => cryptoToolText(
    context,
    'toolbox.crypto.otp.auth_rollback_identity_summary',
    params: <String, Object?>{
      'generation': identity.generation,
      'credential_revision': identity.credentialGeneration,
      'bytes': identity.length,
      'identity': identity.vaultId.substring(0, 8),
      'commit': identity.commitIdHex.substring(0, 12),
      'file_hash': identity.partitionRootHex.substring(0, 12),
    },
  );
}
