import 'package:flutter/material.dart';

import '../../../services/password_vault_v1/password_vault_v1_models.dart';
import '../../../services/toolbox_password_vault_file_store.dart';
import '../../../services/toolbox_password_vault_rollback_anchor.dart';
import '../../shared/crypto_tool_widgets.dart';

enum PasswordVaultV1RollbackTrust { trusted, degraded, readOnly, denied }

final class PasswordVaultV1RollbackDecision {
  const PasswordVaultV1RollbackDecision({
    required this.trust,
    required this.identity,
  });

  final PasswordVaultV1RollbackTrust trust;
  final ToolboxPasswordVaultRollbackAnchorIdentity identity;
}

final class PasswordVaultV1ImportRollbackAdmission {
  const PasswordVaultV1ImportRollbackAdmission({
    required this.decision,
    required this.requiresForcedReanchor,
  });

  final PasswordVaultV1RollbackDecision decision;

  /// The authenticated candidate was a rollback, fork, or lineage gap. A
  /// replacement may proceed only after a separate destructive confirmation,
  /// and the device anchor can be force-replaced only after file commit.
  final bool requiresForcedReanchor;
}

final class PasswordVaultV1RollbackCoordinator {
  PasswordVaultV1RollbackCoordinator({
    ToolboxPasswordVaultRollbackAnchorService? service,
  }) : _service = service ?? ToolboxPasswordVaultRollbackAnchorService();

  final ToolboxPasswordVaultRollbackAnchorService _service;

  ToolboxPasswordVaultRollbackAnchorIdentity identityFor({
    required PasswordVaultV1Session session,
    required ToolboxPasswordVaultFileVersion version,
  }) {
    final lineage = session.lineage();
    return identityForLineage(lineage: lineage, version: version);
  }

  ToolboxPasswordVaultRollbackAnchorIdentity identityForLineage({
    required PasswordVaultV1Lineage lineage,
    required ToolboxPasswordVaultFileVersion version,
  }) {
    if (lineage.partitionLength <= 0 ||
        lineage.partitionLength > version.length) {
      throw const FormatException(
        'Password Vault v1 partition extent is invalid.',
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

  /// Checks an already native-authenticated import without advancing the
  /// anchor before its encrypted file transaction commits.
  Future<PasswordVaultV1ImportRollbackAdmission> admitAuthenticatedImport({
    required BuildContext context,
    required PasswordVaultV1Lineage lineage,
    required ToolboxPasswordVaultFileVersion version,
  }) async {
    final identity = identityForLineage(lineage: lineage, version: version);
    final checked = await _service.check(identity);
    if (!context.mounted) {
      return _importAdmission(identity, PasswordVaultV1RollbackTrust.denied);
    }
    switch (checked.verdict) {
      case ToolboxPasswordVaultRollbackVerdict.current:
      case ToolboxPasswordVaultRollbackVerdict.credentialForward:
      case ToolboxPasswordVaultRollbackVerdict.directForward:
        return _importAdmission(identity, PasswordVaultV1RollbackTrust.trusted);
      case ToolboxPasswordVaultRollbackVerdict.missing:
        final accepted = await _confirm(
          context: context,
          titleKey: 'toolbox.crypto.password_vault.rollback_missing_title',
          bodyKey: 'toolbox.crypto.password_vault.rollback_missing_body',
          candidate: identity,
        );
        return _importAdmission(
          identity,
          accepted
              ? PasswordVaultV1RollbackTrust.trusted
              : PasswordVaultV1RollbackTrust.denied,
        );
      case ToolboxPasswordVaultRollbackVerdict.rollback:
      case ToolboxPasswordVaultRollbackVerdict.fork:
      case ToolboxPasswordVaultRollbackVerdict.gap:
        final accepted = await _confirm(
          context: context,
          titleKey: 'toolbox.crypto.password_vault.rollback_detected_title',
          bodyKey: 'toolbox.crypto.password_vault.rollback_detected_body',
          candidate: identity,
          trusted: checked.trustedAnchor,
        );
        return _importAdmission(
          identity,
          accepted
              ? PasswordVaultV1RollbackTrust.readOnly
              : PasswordVaultV1RollbackTrust.denied,
          requiresForcedReanchor: accepted,
        );
      case ToolboxPasswordVaultRollbackVerdict.unavailable:
        final accepted = await _confirm(
          context: context,
          titleKey: 'toolbox.crypto.password_vault.rollback_unavailable_title',
          bodyKey: 'toolbox.crypto.password_vault.rollback_unavailable_body',
          candidate: identity,
        );
        return _importAdmission(
          identity,
          accepted
              ? PasswordVaultV1RollbackTrust.degraded
              : PasswordVaultV1RollbackTrust.denied,
        );
    }
  }

  /// Synchronizes the device anchor after an authenticated import commit.
  Future<PasswordVaultV1RollbackDecision> synchronizeImported({
    required PasswordVaultV1ImportRollbackAdmission admission,
    required ToolboxPasswordVaultFileVersion version,
    required bool destructiveReplacementAuthorized,
  }) async {
    final identity = admission.decision.identity;
    if (identity.length > version.length) {
      throw const FormatException(
        'Password Vault v1 imported partition extent is invalid.',
      );
    }
    if (!admission.requiresForcedReanchor) {
      return _advance(identity);
    }
    if (!destructiveReplacementAuthorized) {
      return PasswordVaultV1RollbackDecision(
        trust: PasswordVaultV1RollbackTrust.readOnly,
        identity: identity,
      );
    }
    final replaced = await _service.forceReplaceAuthenticated(
      identity,
      userAuthorized: true,
    );
    final trusted =
        replaced.anchorAdvanced ||
        replaced.verdict == ToolboxPasswordVaultRollbackVerdict.current;
    return PasswordVaultV1RollbackDecision(
      trust: trusted
          ? PasswordVaultV1RollbackTrust.trusted
          : PasswordVaultV1RollbackTrust.readOnly,
      identity: identity,
    );
  }

  PasswordVaultV1ImportRollbackAdmission _importAdmission(
    ToolboxPasswordVaultRollbackAnchorIdentity identity,
    PasswordVaultV1RollbackTrust trust, {
    bool requiresForcedReanchor = false,
  }) => PasswordVaultV1ImportRollbackAdmission(
    decision: PasswordVaultV1RollbackDecision(trust: trust, identity: identity),
    requiresForcedReanchor: requiresForcedReanchor,
  );

  Future<PasswordVaultV1RollbackDecision> admitUnlock({
    required BuildContext context,
    required PasswordVaultV1Session session,
    required ToolboxPasswordVaultFileVersion version,
  }) async {
    final identity = identityFor(session: session, version: version);
    final checked = await _service.check(identity);
    if (!context.mounted) {
      return PasswordVaultV1RollbackDecision(
        trust: PasswordVaultV1RollbackTrust.denied,
        identity: identity,
      );
    }
    switch (checked.verdict) {
      case ToolboxPasswordVaultRollbackVerdict.current:
        return PasswordVaultV1RollbackDecision(
          trust: PasswordVaultV1RollbackTrust.trusted,
          identity: identity,
        );
      case ToolboxPasswordVaultRollbackVerdict.credentialForward:
      case ToolboxPasswordVaultRollbackVerdict.directForward:
        return _advance(identity);
      case ToolboxPasswordVaultRollbackVerdict.missing:
        final accepted = await _confirm(
          context: context,
          titleKey: 'toolbox.crypto.password_vault.rollback_missing_title',
          bodyKey: 'toolbox.crypto.password_vault.rollback_missing_body',
          candidate: identity,
        );
        return accepted
            ? _advance(identity)
            : PasswordVaultV1RollbackDecision(
                trust: PasswordVaultV1RollbackTrust.denied,
                identity: identity,
              );
      case ToolboxPasswordVaultRollbackVerdict.rollback:
      case ToolboxPasswordVaultRollbackVerdict.fork:
      case ToolboxPasswordVaultRollbackVerdict.gap:
        final accepted = await _confirm(
          context: context,
          titleKey: 'toolbox.crypto.password_vault.rollback_detected_title',
          bodyKey: 'toolbox.crypto.password_vault.rollback_detected_body',
          candidate: identity,
          trusted: checked.trustedAnchor,
        );
        return PasswordVaultV1RollbackDecision(
          trust: accepted
              ? PasswordVaultV1RollbackTrust.readOnly
              : PasswordVaultV1RollbackTrust.denied,
          identity: identity,
        );
      case ToolboxPasswordVaultRollbackVerdict.unavailable:
        final accepted = await _confirm(
          context: context,
          titleKey: 'toolbox.crypto.password_vault.rollback_unavailable_title',
          bodyKey: 'toolbox.crypto.password_vault.rollback_unavailable_body',
          candidate: identity,
        );
        return PasswordVaultV1RollbackDecision(
          trust: accepted
              ? PasswordVaultV1RollbackTrust.degraded
              : PasswordVaultV1RollbackTrust.denied,
          identity: identity,
        );
    }
  }

  Future<PasswordVaultV1RollbackDecision> synchronizeCommitted({
    required PasswordVaultV1Session session,
    required ToolboxPasswordVaultFileVersion version,
  }) {
    return _advance(identityFor(session: session, version: version));
  }

  Future<PasswordVaultV1RollbackDecision> reanchorAuthenticated({
    required BuildContext context,
    required PasswordVaultV1Session session,
    required ToolboxPasswordVaultFileVersion version,
  }) async {
    final identity = identityFor(session: session, version: version);
    final checked = await _service.check(identity);
    if (!context.mounted) {
      return PasswordVaultV1RollbackDecision(
        trust: PasswordVaultV1RollbackTrust.denied,
        identity: identity,
      );
    }
    final authorized = await _confirm(
      context: context,
      titleKey: 'toolbox.crypto.password_vault.rollback_reanchor_title',
      bodyKey: 'toolbox.crypto.password_vault.rollback_reanchor_body',
      confirmKey: 'toolbox.crypto.password_vault.rollback_reanchor_action',
      candidate: identity,
      trusted: checked.trustedAnchor,
    );
    if (!authorized) {
      return PasswordVaultV1RollbackDecision(
        trust: PasswordVaultV1RollbackTrust.readOnly,
        identity: identity,
      );
    }
    final replaced = await _service.forceReplaceAuthenticated(
      identity,
      userAuthorized: true,
    );
    final trusted =
        replaced.anchorAdvanced ||
        replaced.verdict == ToolboxPasswordVaultRollbackVerdict.current;
    return PasswordVaultV1RollbackDecision(
      trust: trusted
          ? PasswordVaultV1RollbackTrust.trusted
          : PasswordVaultV1RollbackTrust.readOnly,
      identity: identity,
    );
  }

  Future<PasswordVaultV1RollbackDecision> _advance(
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
        ? PasswordVaultV1RollbackTrust.trusted
        : result.verdict == ToolboxPasswordVaultRollbackVerdict.unavailable
        ? PasswordVaultV1RollbackTrust.degraded
        : PasswordVaultV1RollbackTrust.readOnly;
    return PasswordVaultV1RollbackDecision(trust: trust, identity: identity);
  }

  Future<bool> confirmDegradedAction(BuildContext context) {
    return _confirm(
      context: context,
      titleKey: 'toolbox.crypto.password_vault.rollback_unavailable_title',
      bodyKey: 'toolbox.crypto.password_vault.rollback_unavailable_body',
    );
  }

  Future<bool> _confirm({
    required BuildContext context,
    required String titleKey,
    required String bodyKey,
    String confirmKey = 'toolbox.crypto.password_vault.rollback_continue',
    ToolboxPasswordVaultRollbackAnchorIdentity? candidate,
    ToolboxPasswordVaultRollbackAnchorIdentity? trusted,
  }) async {
    final candidateSummary = candidate == null
        ? ''
        : _summary(context, candidate);
    final trustedSummary = trusted == null
        ? cryptoToolText(
            context,
            'toolbox.crypto.password_vault.rollback_reanchor_no_trusted',
          )
        : _summary(context, trusted);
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
  ) {
    return cryptoToolText(
      context,
      'toolbox.crypto.password_vault.rollback_identity_summary',
      params: <String, Object?>{
        'generation': identity.generation,
        'credential_generation': identity.credentialGeneration,
        'bytes': identity.length,
        'commit_id': identity.commitIdHex.substring(0, 12),
        'partition_root': identity.partitionRootHex.substring(0, 12),
      },
    );
  }
}
