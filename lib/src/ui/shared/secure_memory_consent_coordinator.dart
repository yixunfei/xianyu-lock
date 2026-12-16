import 'dart:async';
import 'dart:isolate';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../services/crypto_native/crypto_native.dart';
import '../../services/secure_input/high_risk_session_policy.dart';
import '../../services/toolbox_secure_secret.dart';
import 'crypto_picker/crypto_picker_formatters.dart';
import 'crypto_tool_widgets.dart';

// Only process-wide explicit consent is shared. Probe results and actual
// workspace reports belong to one controller and never grant future access.
final _processConsent = ValueNotifier<bool>(false);

Future<ToolboxSecureMemoryRisk> _probeNativeWorkspace(int kib) => Isolate.run(
  () => ToolboxSecureSecretService().probeArgon2Workspace(memoryKib: kib),
);

final class SecureMemoryConsentController {
  SecureMemoryConsentController({
    ToolboxSecureMemoryService? service,
    this.sessionScoped = false,
  }) : _service = service ?? ToolboxSecureSecretService(),
       degradedProtectionAuthorized =
           service == null || service is ToolboxSecureSecretService
           ? _processConsent
           : ValueNotifier(false);

  final ToolboxSecureMemoryService _service;
  final bool sessionScoped;
  final _reportRevision = ValueNotifier(0);
  final ValueNotifier<bool> degradedProtectionAuthorized;
  final bestEffortWorkspaceProtection = ValueNotifier(false);
  ToolboxSecureMemoryRisk? _workspaceProbe;
  ToolboxSecureMemoryRisk? _pendingProbe;
  bool _hasActualWorkspace = false;
  bool _explained = false;
  int _epoch = 0;

  void reportWorkspace(CryptoNativeMemoryProtection protection) {
    _hasActualWorkspace = true;
    _workspaceProbe = _pendingProbe;
    _pendingProbe = null;
    bestEffortWorkspaceProtection.value =
        protection == CryptoNativeMemoryProtection.unlockedNoDump;
    if (!bestEffortWorkspaceProtection.value) {
      _workspaceProbe = null;
    }
    _reportRevision.value++;
  }

  void clearWorkspace() {
    _epoch++;
    _workspaceProbe = null;
    _pendingProbe = null;
    _hasActualWorkspace = false;
    bestEffortWorkspaceProtection.value = false;
  }

  Future<bool> ensureProtection({
    required BuildContext context,
    required int credentialBytes,
    required int argon2MemoryKib,
    int? knownCredentialBytes,
  }) => _ensure(
    context,
    credentialBytes,
    argon2MemoryKib,
    knownCredentialBytes,
    requireKdf: true,
  );

  Future<bool> ensureCredentialProtection({
    required BuildContext context,
    required int credentialBytes,
    int? knownCredentialBytes,
  }) => _ensure(context, credentialBytes, 0, knownCredentialBytes);

  Future<bool> ensureCredentialAndOptionalKdfProtection({
    required BuildContext context,
    required int credentialBytes,
    required int argon2MemoryKib,
    int? knownCredentialBytes,
  }) {
    if (argon2MemoryKib < 0) {
      throw ArgumentError.value(argon2MemoryKib, 'argon2MemoryKib');
    }
    return _ensure(
      context,
      credentialBytes,
      argon2MemoryKib,
      knownCredentialBytes,
    );
  }

  Future<bool> _ensure(
    BuildContext context,
    int maximum,
    int kib,
    int? known, {
    bool requireKdf = false,
  }) async {
    if (kIsWeb ||
        maximum <= 0 ||
        kib < 0 ||
        requireKdf && kib == 0 ||
        known != null && (known < 0 || known > maximum)) {
      return false;
    }
    final epoch = ++_epoch;
    if (kib > 0) _pendingProbe = null;
    if (!_hasActualWorkspace) {
      bestEffortWorkspaceProtection.value = false;
      _workspaceProbe = null;
    }
    final android = defaultTargetPlatform == TargetPlatform.android;
    final bytes = known != null && known > 0
        ? known
        : android && _service is ToolboxSecureSecretService
        ? CryptoNative.credentialEditReserve(maximum)
        : maximum;
    if (bytes <= 0 || bytes > maximum) return false;
    final strict = HighRiskSessionPolicy.enabled || android;
    bool valid() => context.mounted && _epoch == epoch;
    final risks = await _probe(bytes, kib, strict, valid);
    if (!context.mounted || !valid()) return false;
    if (risks.isEmpty) return true;
    if (strict ||
        risks.any(
          (r) => r.protection == CryptoNativeMemoryProtection.unlockedNoDump,
        )) {
      unawaited(
        showDialog<void>(
          context: context,
          builder: (_) => _SecureMemoryRiskDialog(risks: risks, blocked: true),
        ),
      );
      return false;
    }
    final accepted = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _SecureMemoryRiskDialog(risks: risks),
    );
    if (accepted != true || !valid() || HighRiskSessionPolicy.enabled) {
      return false;
    }
    try {
      _service.authorizeDegradedProtectionForCurrentSession();
      degradedProtectionAuthorized.value = true;
      final remaining = await _probe(bytes, kib, strict, valid);
      if (valid() && remaining.isEmpty) return true;
    } on Object {
      // An uncertain authorization must be revoked as well.
      degradedProtectionAuthorized.value = true;
    }
    revoke();
    return false;
  }

  Future<List<ToolboxSecureMemoryRisk>> _probe(
    int bytes,
    int kib,
    bool strict,
    bool Function() valid,
  ) async {
    final credential = _service.probeCredentialMemory(bytes: bytes);
    final risks = <ToolboxSecureMemoryRisk>[];
    if (credential.protection != CryptoNativeMemoryProtection.locked &&
        (strict ||
            credential.protection !=
                CryptoNativeMemoryProtection.unlockedWithSessionConsent)) {
      risks.add(credential);
    }
    if (kib > 0 && (risks.isEmpty || !strict)) {
      final workspace = _service is ToolboxSecureSecretService
          ? await _probeNativeWorkspace(kib)
          : _service.probeArgon2Workspace(memoryKib: kib);
      if (!valid()) return risks;
      if (workspace.requiresExplicitConsent ||
          strict &&
              workspace.protection ==
                  CryptoNativeMemoryProtection.unlockedWithSessionConsent) {
        risks.add(workspace);
      }
      if (risks.isEmpty) _pendingProbe = workspace;
      if (!_hasActualWorkspace && risks.isEmpty) {
        _workspaceProbe = workspace;
        bestEffortWorkspaceProtection.value =
            !sessionScoped &&
            workspace.protection == CryptoNativeMemoryProtection.unlockedNoDump;
      }
    }
    return risks;
  }

  bool revoke() {
    clearWorkspace();
    if (!degradedProtectionAuthorized.value || kIsWeb) return true;
    try {
      _service.revokeDegradedProtectionForCurrentSession();
      degradedProtectionAuthorized.value = false;
      return true;
    } on Object {
      return false;
    }
  }
}

class SecureMemoryDegradedBanner extends StatelessWidget {
  const SecureMemoryDegradedBanner({
    required this.controller,
    required this.onRevoke,
    super.key,
  });

  final SecureMemoryConsentController controller;
  final VoidCallback onRevoke;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: Listenable.merge(<Listenable>[
        controller.degradedProtectionAuthorized,
        controller.bestEffortWorkspaceProtection,
        controller._reportRevision,
      ]),
      builder: (context, _) {
        final authorized = controller.degradedProtectionAuthorized.value;
        final workspaceBestEffort =
            controller.bestEffortWorkspaceProtection.value;
        if (!authorized && !workspaceBestEffort) {
          return const SizedBox.shrink();
        }
        if (!authorized) {
          final detail = controller._workspaceProbe;
          final expand = !controller._explained;
          controller._explained = true;
          return ExpansionTile(
            key: const ValueKey<String>('secure_memory_degraded_banner'),
            initiallyExpanded: expand,
            leading: const Icon(Icons.info_outline),
            title: Text(
              cryptoToolText(
                context,
                controller._hasActualWorkspace
                    ? 'toolbox.crypto.password_vault.memory_workspace_summary'
                    : 'toolbox.crypto.password_vault.memory_workspace_probe',
              ),
            ),
            childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
            children: [
              Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.password_vault.memory_lock_workspace_banner',
                ),
              ),
              if (detail != null &&
                  detail.failureReason !=
                      CryptoNativeMemoryLockFailureReason.none &&
                  detail.protection ==
                      CryptoNativeMemoryProtection.unlockedNoDump)
                _SecureMemoryRiskDetails(risk: detail, informational: true),
            ],
          );
        }
        return MaterialBanner(
          key: const ValueKey<String>('secure_memory_degraded_banner'),
          leading: const Icon(Icons.warning_amber_rounded),
          content: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.memory_lock_banner',
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: onRevoke,
              child: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.password_vault.memory_lock_revoke',
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

class _SecureMemoryRiskDialog extends StatelessWidget {
  const _SecureMemoryRiskDialog({required this.risks, this.blocked = false});
  final bool blocked;

  final List<ToolboxSecureMemoryRisk> risks;

  @override
  Widget build(BuildContext context) {
    final regionNames = risks
        .map(
          (risk) => cryptoToolText(context, switch (risk.category) {
            ToolboxSecureMemoryCategory.credentialOrKey =>
              'toolbox.crypto.password_vault.memory_lock_region_secret',
            ToolboxSecureMemoryCategory.argon2Workspace =>
              'toolbox.crypto.password_vault.memory_lock_region_kdf',
          }),
        )
        .join(', ');
    return PopScope(
      canPop: blocked,
      child: AlertDialog(
        key: ValueKey<String>(
          blocked
              ? 'secure_memory_blocked'
              : 'secure_memory_lock_failure_dialog',
        ),
        title: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.memory_lock_title',
          ),
        ),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 640),
          child: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                Text(
                  cryptoToolText(
                    context,
                    blocked
                        ? 'toolbox.crypto.password_vault.memory_lock_blocked'
                        : 'toolbox.crypto.password_vault.memory_lock_body',
                    params: <String, Object?>{'regions': regionNames},
                  ),
                ),
                const SizedBox(height: 16),
                Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.memory_lock_diagnostic',
                  ),
                  style: Theme.of(context).textTheme.titleSmall,
                ),
                const SizedBox(height: 8),
                for (final risk in risks) ...<Widget>[
                  _SecureMemoryRiskDetails(risk: risk),
                  const SizedBox(height: 10),
                ],
                if (!blocked)
                  Text(
                    cryptoToolText(context, _solutionKey(risks)),
                    style: Theme.of(context).textTheme.bodyMedium
                        ?.copyWith(fontWeight: FontWeight.w600),
                  ),
              ],
            ),
          ),
        ),
        actions: <Widget>[
          TextButton(
            key: const ValueKey<String>('secure_memory_lock_cancel'),
            onPressed: () => Navigator.of(context).pop(false),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.password_vault.cancel'),
            ),
          ),
          if (!blocked)
            FilledButton(
              key: const ValueKey<String>('secure_memory_lock_continue'),
              onPressed: () => Navigator.of(context).pop(true),
              child: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.password_vault.rollback_continue',
                ),
              ),
            ),
        ],
      ),
    );
  }

  String _solutionKey(List<ToolboxSecureMemoryRisk> risks) {
    if (risks.any(
      (risk) =>
          risk.failureReason ==
          CryptoNativeMemoryLockFailureReason.managedLockLimitExceeded,
    )) {
      return 'toolbox.crypto.password_vault.memory_lock_solution_limit';
    }
    return switch (defaultTargetPlatform) {
      TargetPlatform.windows =>
        'toolbox.crypto.password_vault.memory_lock_solution_windows',
      TargetPlatform.linux || TargetPlatform.macOS =>
        'toolbox.crypto.password_vault.memory_lock_solution_unix',
      TargetPlatform.android || TargetPlatform.iOS || TargetPlatform.fuchsia =>
        'toolbox.crypto.password_vault.memory_lock_solution_mobile',
    };
  }
}

class _SecureMemoryRiskDetails extends StatelessWidget {
  const _SecureMemoryRiskDetails({
    required this.risk,
    this.informational = false,
  });
  final bool informational;

  final ToolboxSecureMemoryRisk risk;

  @override
  Widget build(BuildContext context) {
    final colorScheme = Theme.of(context).colorScheme;
    final region = cryptoToolText(context, switch (risk.category) {
      ToolboxSecureMemoryCategory.credentialOrKey =>
        'toolbox.crypto.password_vault.memory_lock_region_secret',
      ToolboxSecureMemoryCategory.argon2Workspace =>
        'toolbox.crypto.password_vault.memory_lock_region_kdf',
    });
    final metrics = <String>[
      cryptoToolText(
        context,
        'toolbox.crypto.password_vault.memory_lock_requested',
        params: <String, Object?>{
          'bytes': formatCryptoBytes(risk.requestedBytes),
        },
      ),
      if (defaultTargetPlatform == TargetPlatform.android &&
          risk.workingSetMaximumBytes > 0)
        cryptoToolText(
          context,
          'toolbox.crypto.password_vault.memory_android_limit',
          params: {'limit': formatCryptoBytes(risk.workingSetMaximumBytes)},
        )
      else if (risk.workingSetMinimumBytes > 0 ||
          risk.workingSetMaximumBytes > 0)
        cryptoToolText(
          context,
          'toolbox.crypto.password_vault.memory_lock_working_set',
          params: <String, Object?>{
            'minimum': formatCryptoBytes(risk.workingSetMinimumBytes),
            'maximum': formatCryptoBytes(risk.workingSetMaximumBytes),
          },
        ),
      if (risk.attemptedMinimumBytes > 0)
        cryptoToolText(
          context,
          'toolbox.crypto.password_vault.memory_lock_attempted',
          params: <String, Object?>{
            'target': formatCryptoBytes(risk.attemptedMinimumBytes),
          },
        ),
      if (risk.osErrorCode > 0)
        cryptoToolText(
          context,
          'toolbox.crypto.password_vault.memory_lock_os_error',
          params: <String, Object?>{'code': risk.osErrorCode},
        ),
    ].join('\n');
    return DecoratedBox(
      decoration: BoxDecoration(
        color: informational
            ? colorScheme.surfaceContainerLow
            : colorScheme.errorContainer.withValues(alpha: 0.35),
        borderRadius: BorderRadius.circular(12),
        border: informational
            ? null
            : Border.all(color: colorScheme.error.withValues(alpha: 0.25)),
      ),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(region, style: Theme.of(context).textTheme.titleSmall),
            const SizedBox(height: 4),
            Text(cryptoToolText(context, _reasonKey(risk.failureReason))),
            const SizedBox(height: 4),
            SelectableText(
              metrics,
              style: Theme.of(context).textTheme.bodySmall
                  ?.copyWith(fontFamily: 'monospace'),
            ),
          ],
        ),
      ),
    );
  }

  String _reasonKey(CryptoNativeMemoryLockFailureReason reason) {
    return switch (reason) {
      CryptoNativeMemoryLockFailureReason.none ||
      CryptoNativeMemoryLockFailureReason.lockCallFailed =>
        'toolbox.crypto.password_vault.memory_lock_reason_lock_call',
      CryptoNativeMemoryLockFailureReason.platformUnsupported =>
        'toolbox.crypto.password_vault.memory_lock_reason_unsupported',
      CryptoNativeMemoryLockFailureReason.workingSetQueryFailed =>
        'toolbox.crypto.password_vault.memory_lock_reason_working_set_query',
      CryptoNativeMemoryLockFailureReason.managedLockLimitExceeded =>
        'toolbox.crypto.password_vault.memory_lock_reason_limit',
      CryptoNativeMemoryLockFailureReason.workingSetAdjustmentFailed =>
        'toolbox.crypto.password_vault.memory_lock_reason_working_set_adjust',
      CryptoNativeMemoryLockFailureReason.lockRetryFailed =>
        'toolbox.crypto.password_vault.memory_lock_reason_retry',
    };
  }
}
