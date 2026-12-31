import 'dart:async';
import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../../app/cipher_vault_settings_controller.dart';
import '../../../features/authenticator/infrastructure/authenticator_v1_repository.dart';
import '../../../features/authenticator/infrastructure/authenticator_v1_store.dart';
import '../../../services/authentication_attempt_limiter.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/password_vault_v1/password_vault_v1_native.dart';
import '../../../services/toolbox_native_prompt_interaction.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../../services/toolbox_secure_secret.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/native_credential_prompt_copy.dart';
import '../../shared/secure_memory_consent_coordinator.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';
import '../../shared/sensitive_ui_operation_epoch.dart';
import 'authenticator_v1_account_card.dart';
import 'authenticator_v1_dialogs.dart';
import 'authenticator_v1_display_policy.dart';
import 'authenticator_v1_persistence_coordinator.dart';
import 'authenticator_v1_recovery.dart';
import 'authenticator_v1_rollback_coordinator.dart';

class AuthenticatorV1Page extends StatefulWidget {
  const AuthenticatorV1Page({
    this.persistence,
    this.secureSecretService,
    this.consentController,
    this.attemptLimiter,
    super.key,
  });
  final AuthenticatorV1PersistenceCoordinator? persistence;
  final ToolboxSecureSecretService? secureSecretService;
  final SecureMemoryConsentController? consentController;
  final AuthenticationAttemptLimiter? attemptLimiter;
  @override
  State<AuthenticatorV1Page> createState() => _AuthenticatorV1PageState();
}

class _AuthenticatorV1PageState extends _AuthenticatorV1PageStateBase
    with
        _AuthenticatorV1PagePresentation,
        _AuthenticatorV1PageRepositoryOperations,
        _AuthenticatorV1PageAccountOperations,
        _AuthenticatorV1PageSecurityOperations {}

abstract class _AuthenticatorV1PageStateBase extends State<AuthenticatorV1Page>
    with WidgetsBindingObserver {
  final Color _accent = const Color(0xFF2F6F5E);
  final int _maximumMasterCredentialBytes = 64 * 1024;
  final int _maximumSeedBytes = authenticatorV1MaximumBase32Utf8Bytes;
  final int _maximumIssuerBytes = authenticatorV1MaximumIssuerUtf8Bytes;
  final int _maximumAccountNameBytes =
      authenticatorV1MaximumAccountNameUtf8Bytes;
  final Duration _clipboardTtl = const Duration(seconds: 30);
  final Duration _revealTtl = const Duration(seconds: 30);
  final Duration _autoLockDelay = const Duration(minutes: 2);
  final String _attemptKey = 'primary_repository';
  late final AuthenticatorV1PersistenceCoordinator _persistence;
  late final ToolboxSecureSecretService _secureSecret;
  late final SensitiveClipboardCoordinator _clipboard;
  late final SecureMemoryConsentController _consent;
  late final AuthenticationAttemptLimiter _attemptLimiter;
  late final ToolboxNativePromptInteractionCoordinator _nativePromptCoordinator;
  final ToolboxNativePromptSoftBoundaryGuard _nativePromptBoundaryGuard =
      ToolboxNativePromptSoftBoundaryGuard();
  final SensitiveUiOperationEpoch _operationEpoch = SensitiveUiOperationEpoch();
  final TextEditingController _searchController = TextEditingController();
  AuthenticatorV1Location? _location;
  AuthenticatorV1Workspace? _workspace;
  Timer? _autoLockTimer;
  bool _loading = true;
  bool _busy = false;
  bool _unsupported = false;
  ToolboxSecureSecretCapabilities? _secureInputFailure;
  bool _confirmNewEncryptionCredentials = false;
  int _nativeMaximumUtf8Bytes = 0;
  String? _statusKey;
  String? _errorKey;
  Map<String, Object?>? _errorParams;
  Map<String, Object?>? _statusParams;
  bool get _unlocked => _workspace != null && !_workspace!.isClosed;
  Future<void> _initialize();
  Future<void> _create();
  Future<void> _unlock();
  Future<void> _addAccount();
  Future<void> _editAccount(AuthenticatorV1Account? existing);
  Future<void> _deleteAccount(AuthenticatorV1Account account);
  Future<void> _revealIdentity(
    AuthenticatorV1Account account, {
    bool issuer = false,
  });
  Future<void> _revealCode(AuthenticatorV1Account account);
  Future<void> _copyCode(AuthenticatorV1Account account);
  Future<void> _changeCredential();
  Future<void> _reanchor();
  Future<CryptoNativeCredentialHandle?> _promptConfirmedCredential();
  Future<CryptoNativeCredentialHandle?> _promptCredential({
    required String titleKey,
    required String messageKey,
    required int maximumBytes,
    String confirmKey = 'toolbox.crypto.otp.auth_review_save_action',
    bool allowEmpty = false,
  });
  Future<bool> _ensureKdfProtection(PasswordVaultV1KdfParameters kdf);
  Future<bool> _ensureCredentialProtection(int bytes);
  Future<bool> _authorize({
    required AuthenticatorV1Workspace workspace,
    required bool write,
  });
  List<AuthenticatorV1Account> _filteredAccounts(
    List<AuthenticatorV1Account> accounts,
  );
  Future<void> _runBusy(Future<void> Function() action);
  void _adoptWorkspace(AuthenticatorV1Workspace workspace);
  void _refreshWorkspace();
  void _scheduleAutoLock();
  void _lock({bool silent = false});
  void _failClosedForBoundary();
  bool _isOperationCurrent(
    int operationEpoch, {
    AuthenticatorV1Workspace? workspace,
  });
  void _revokeConsentAndLock();
  void _setBusy(bool value);
  void _setStatus(String key, {Map<String, Object?>? params});
  void _setError(String key);
  @override
  void initState() {
    super.initState();
    _persistence =
        widget.persistence ?? AuthenticatorV1PersistenceCoordinator();
    final configuredSecureSecret = widget.secureSecretService;
    _nativePromptCoordinator =
        configuredSecureSecret?.promptInteractionCoordinator ??
        ToolboxNativePromptInteractionCoordinator();
    _secureSecret = (configuredSecureSecret ?? ToolboxSecureSecretService())
        .withPromptInteractionCoordinator(_nativePromptCoordinator);
    _clipboard = SensitiveClipboardCoordinator();
    _consent =
        widget.consentController ??
        SecureMemoryConsentController(sessionScoped: true);
    _attemptLimiter =
        widget.attemptLimiter ??
        AuthenticationAttemptLimiter(namespace: 'authenticator_v1_unlock');
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      _nativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycle),
      );
      _operationEpoch.setLifecycleActive(
        lifecycle == AppLifecycleState.resumed,
      );
    }
    unawaited(_initialize());
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _confirmNewEncryptionCredentials =
        CipherVaultSettingsScope.maybeOf(context)
            ?.confirmNewEncryptionCredentials ??
        false;
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _nativePromptCoordinator.updateLifecycle(nativePromptHostLifecycle(state));
    final controlledPrompt = isControlledNativePromptSoftBoundary(
      _nativePromptCoordinator.active,
    );
    _operationEpoch.setLifecycleActive(
      state == AppLifecycleState.resumed,
      preserveGeneration: controlledPrompt,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: _nativePromptCoordinator,
      guard: _nativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !_nativePromptCoordinator.hostReady &&
          !_nativePromptBoundaryGuard.hasControlledBoundary(
            _nativePromptCoordinator,
          ),
      onAbandoned: _failClosedForBoundary,
    );
    if (preserveForNativePrompt) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      _failClosedForBoundary();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    _nativePromptCoordinator.updateViewFocused(focused);
    final controlledPrompt = isControlledNativePromptSoftBoundary(
      _nativePromptCoordinator.active,
    );
    _operationEpoch.setViewFocused(
      focused,
      preserveGeneration: controlledPrompt,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: focused,
      coordinator: _nativePromptCoordinator,
      guard: _nativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !_nativePromptCoordinator.hostReady &&
          !_nativePromptBoundaryGuard.hasControlledBoundary(
            _nativePromptCoordinator,
          ),
      onAbandoned: _failClosedForBoundary,
    );
    if (preserveForNativePrompt) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      _failClosedForBoundary();
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _nativePromptBoundaryGuard.dispose();
    _nativePromptCoordinator.dispose();
    _operationEpoch.dispose();
    _autoLockTimer?.cancel();
    _workspace?.close();
    _searchController.dispose();
    _clipboard.dispose();
    _consent.revoke();
    super.dispose();
  }
}

mixin _AuthenticatorV1PagePresentation on _AuthenticatorV1PageStateBase {
  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        SecureMemoryDegradedBanner(
          controller: _consent,
          onRevoke: _revokeConsentAndLock,
        ),
        if (_busy) const LinearProgressIndicator(),
        if (_busy || _consent.degradedProtectionAuthorized.value)
          const SizedBox(height: 12),
        if (_loading)
          const Center(child: CircularProgressIndicator())
        else if (_unsupported)
          _unsupportedCard(context)
        else if (_unlocked)
          _unlockedWorkspace(context)
        else
          _lockedWorkspace(context),
      ],
    );
  }

  Widget _unsupportedCard(BuildContext context) => Card(
    key: const ValueKey<String>('authenticator_v1_native_required'),
    child: Padding(
      padding: const EdgeInsets.all(16),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(Icons.block_rounded, color: Theme.of(context).colorScheme.error),
          const SizedBox(width: 12),
          Expanded(
            child: Text(
              _secureInputFailure == null
                  ? cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.v1_native_required',
                    )
                  : nativeCredentialCapabilitiesFailureMessage(
                      context,
                      _secureInputFailure!,
                    ),
            ),
          ),
        ],
      ),
    ),
  );
  Future<void> _retry() async {
    setState(() => _loading = true);
    await _initialize();
  }

  Widget _lockedWorkspace(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: <Widget>[
      _statusCard(context),
      const SizedBox(height: 12),
      Card(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                cryptoToolText(context, 'toolbox.crypto.otp.auth_locked_title'),
                style: Theme.of(context).textTheme.titleMedium,
              ),
              const SizedBox(height: 8),
              Text(
                cryptoToolText(context, 'toolbox.crypto.otp.auth_locked_body'),
              ),
              const SizedBox(height: 16),
              AuthenticatorV1LockedActions(
                location: _location,
                busy: _busy,
                retry: _retry,
                unlock: _unlock,
                create: _create,
                review: _reviewRecovery,
                archive: () => _reviewRecovery(archive: true),
              ),
            ],
          ),
        ),
      ),
      const SizedBox(height: 12),
      Text(
        cryptoToolText(
          context,
          'toolbox.crypto.otp.auth_untrusted_device_boundary',
        ),
      ),
    ],
  );
  Widget _unlockedWorkspace(BuildContext context) {
    final workspace = _workspace!;
    final accounts = _filteredAccounts(workspace.accounts);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        authenticatorTrustBanner(context, workspace, _busy ? null : _reanchor),
        _statusCard(context),
        const SizedBox(height: 12),
        _workspaceHeader(context, workspace),
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey<String>('authenticator_v1_search'),
          controller: _searchController,
          autocorrect: false,
          enableSuggestions: false,
          enableIMEPersonalizedLearning: false,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.otp.auth_search_label',
            ),
            prefixIcon: const Icon(Icons.search_rounded),
          ),
          onChanged: (_) => setState(() {}),
        ),
        const SizedBox(height: 12),
        if (accounts.isEmpty && _searchController.text.trim().isNotEmpty)
          Text(cryptoToolText(context, 'toolbox.crypto.otp.auth_search_empty'))
        else if (accounts.isEmpty)
          _emptyCard(context)
        else
          ...accounts.map(
            (account) => Padding(
              padding: const EdgeInsets.only(bottom: 12),
              child: AuthenticatorV1AccountCard(
                account: account,
                busy: _busy,
                readOnly: !workspace.canWrite,
                onRevealIdentity: () => _revealIdentity(account),
                onRevealIssuer: () => _revealIdentity(account, issuer: true),
                onReveal: () => _revealCode(account),
                onCopy: () => _copyCode(account),
                onEdit: () => _editAccount(account),
                onDelete: () => _deleteAccount(account),
              ),
            ),
          ),
      ],
    );
  }

  Widget _workspaceHeader(
    BuildContext context,
    AuthenticatorV1Workspace workspace,
  ) => Card(
    child: Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            cryptoToolText(context, 'toolbox.crypto.otp.auth_unlocked_title'),
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: 6),
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.otp.auth_unlocked_body',
              params: <String, Object?>{'count': workspace.accounts.length},
            ),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              FilledButton.icon(
                onPressed: _busy || !workspace.canWrite ? null : _addAccount,
                icon: const Icon(Icons.add_rounded),
                label: Text(
                  cryptoToolText(context, 'toolbox.crypto.otp.auth_add_action'),
                ),
              ),
              OutlinedButton.icon(
                onPressed: _busy || !workspace.canWrite
                    ? null
                    : _changeCredential,
                icon: const Icon(Icons.password_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.otp.auth_change_password_action',
                  ),
                ),
              ),
              OutlinedButton.icon(
                onPressed: _busy ? null : _lock,
                icon: const Icon(Icons.lock_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.otp.auth_lock_action',
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    ),
  );
  Widget _emptyCard(BuildContext context) => Card(
    child: Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            cryptoToolText(context, 'toolbox.crypto.otp.auth_empty_title'),
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: 6),
          Text(cryptoToolText(context, 'toolbox.crypto.otp.auth_empty_body')),
        ],
      ),
    ),
  );
  Widget _statusCard(BuildContext context) {
    final key = _errorKey ?? _statusKey;
    if (key == null) {
      return const SizedBox.shrink();
    }
    return Card(
      color: _errorKey == null
          ? _accent.withValues(alpha: 0.08)
          : Theme.of(context).colorScheme.errorContainer,
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Text(
          cryptoToolText(
            context,
            key,
            params: _errorKey == null ? _statusParams : _errorParams,
          ),
        ),
      ),
    );
  }

  Future<void> _reviewRecovery({bool archive = false}) async {
    final location = _location;
    if (location == null || _busy) return;
    final epoch = _operationEpoch.begin();
    bool current() => _isOperationCurrent(epoch);
    final recovery = AuthenticatorV1Recovery(
      persistence: _persistence,
      attempts: _attemptLimiter,
      attemptKey: _attemptKey,
      isCurrent: current,
      ensureProtection: _ensureKdfProtection,
      reportError: _setError,
      prompt: (title) => _promptCredential(
        titleKey: title,
        messageKey: 'toolbox.crypto.otp.auth_unlock_body',
        confirmKey: location.needsRecovery
            ? 'toolbox.crypto.otp.auth_recovery_promote_action'
            : 'toolbox.crypto.otp.auth_recovery_purge_confirm_action',
        maximumBytes: _maximumMasterCredentialBytes,
      ),
    );
    await _runBusy(() async {
      try {
        final count = archive
            ? await recovery.archive(context, location)
            : await recovery.review(context, location);
        if (count == null || !current()) return;
        if (archive) {
          _setStatus(
            'toolbox.crypto.otp.auth_archived',
            params: {'count': count},
          );
        } else if (location.needsRecovery) {
          _setStatus('toolbox.crypto.otp.auth_recovery_promoted');
        } else {
          _setStatus(
            'toolbox.crypto.otp.auth_cleanup_history_done',
            params: {'count': count},
          );
        }
      } finally {
        final latest = await _persistence.locate();
        if (current()) _location = latest;
      }
    });
  }
}

mixin _AuthenticatorV1PageRepositoryOperations
    on _AuthenticatorV1PageStateBase {
  @override
  Future<void> _initialize() async {
    if (kIsWeb) {
      _finishInitialization(unsupported: true);
      return;
    }
    try {
      final capabilities = await _secureSecret.capabilities();
      if (!capabilities.available || capabilities.maximumUtf8Bytes <= 0) {
        _finishInitialization(
          unsupported: true,
          secureInputFailure: capabilities,
        );
        return;
      }
      final location = await _persistence.locate();
      if (!mounted) {
        return;
      }
      setState(() {
        _nativeMaximumUtf8Bytes = capabilities.maximumUtf8Bytes;
        _location = location;
        _errorKey = null;
        _errorParams = null;
        _loading = false;
      });
    } on Object {
      _finishInitialization();
      _setError('toolbox.crypto.otp.auth_error_storage');
    }
  }

  void _finishInitialization({
    bool unsupported = false,
    ToolboxSecureSecretCapabilities? secureInputFailure,
  }) {
    if (!mounted) {
      return;
    }
    setState(() {
      _loading = false;
      _unsupported = unsupported;
      _secureInputFailure = secureInputFailure;
    });
  }

  @override
  Future<void> _create() async {
    final operationEpoch = _operationEpoch.begin();
    final location = _location;
    if (location == null ||
        location.repositoryExists ||
        location.needsRecovery ||
        !await _ensureKdfProtection(AuthenticatorV1Repository.defaultKdf)) {
      return;
    }
    if (!_isOperationCurrent(operationEpoch)) {
      return;
    }
    final credential = await _promptConfirmedCredential();
    if (credential == null || !_isOperationCurrent(operationEpoch)) {
      credential?.dispose();
      return;
    }
    try {
      await _runBusy(() async {
        late final AuthenticatorV1Workspace workspace;
        try {
          workspace = await _persistence.create(
            credential: credential,
            file: location.file,
          );
        } on Object {
          // The file may already exist even if synchronizing its anchor failed.
          if (mounted) {
            _location = null;
            _location = await _persistence.locate();
          }
          rethrow;
        }
        _location = AuthenticatorV1Location(
          file: location.file,
          repositoryExists: true,
        );
        if (!_isOperationCurrent(operationEpoch)) {
          workspace.close();
          return;
        }
        _adoptWorkspace(workspace);
        _setStatus('toolbox.crypto.otp.auth_created');
      });
    } finally {
      credential.dispose();
    }
  }

  @override
  Future<void> _unlock() async {
    final operationEpoch = _operationEpoch.begin();
    try {
      final remaining = await _attemptLimiter.remainingForKey(_attemptKey);
      if (!_isOperationCurrent(operationEpoch)) {
        return;
      }
      if (remaining != null) {
        _setError('toolbox.crypto.otp.auth_error_authentication');
        return;
      }
      final location = _location;
      if (location == null) {
        return;
      }
      final loaded = await _persistence.load(location.file);
      final kdf = AuthenticatorV1Repository.inspectKdfParameters(loaded.bytes);
      if (!await _ensureKdfProtection(kdf)) {
        return;
      }
      if (!_isOperationCurrent(operationEpoch)) {
        return;
      }
      final credential = await _promptCredential(
        titleKey: 'toolbox.crypto.otp.auth_unlock_title',
        messageKey: 'toolbox.crypto.otp.auth_unlock_body',
        maximumBytes: _maximumMasterCredentialBytes,
      );
      if (credential == null || !_isOperationCurrent(operationEpoch)) {
        credential?.dispose();
        return;
      }
      try {
        await _unlockLoaded(loaded, credential, operationEpoch);
      } finally {
        credential.dispose();
      }
    } on Object {
      if (_isOperationCurrent(operationEpoch)) {
        _setError('toolbox.crypto.otp.auth_error_storage');
      }
    }
  }

  Future<void> _unlockLoaded(
    AuthenticatorV1LoadedRepository loaded,
    CryptoNativeCredentialHandle credential,
    int operationEpoch,
  ) async {
    _setBusy(true);
    AuthenticatorV1Workspace? pending;
    try {
      pending = await _persistence.unlock(
        context: context,
        credential: credential,
        loaded: loaded,
      );
      if (!_isOperationCurrent(operationEpoch)) return;
      await _attemptLimiter.registerSuccess(_attemptKey);
      if (!_isOperationCurrent(operationEpoch)) return;
      _adoptWorkspace(pending);
      pending = null;
      _setStatus('toolbox.crypto.otp.auth_unlocked');
    } on CryptoNativeException catch (error) {
      if (error.isAuthenticationFailure) {
        await _attemptLimiter.registerFailure(_attemptKey);
        _setError('toolbox.crypto.otp.auth_error_authentication');
      } else {
        _setError(
          error.isMemoryLockUnavailable
              ? 'toolbox.crypto.secure_input.error.memory_protection'
              : 'toolbox.crypto.otp.auth_error_corrupt',
        );
      }
    } on AuthenticatorV1ConfirmationCancelled {
      if (_isOperationCurrent(operationEpoch)) {
        _setStatus('toolbox.crypto.otp.auth_locked');
      }
      return;
    } on AuthenticatorV1TrustRejected {
      _setError('toolbox.crypto.otp.auth_rollback_detected_title');
    } finally {
      pending?.close();
      _setBusy(false);
    }
  }
}

mixin _AuthenticatorV1PageAccountOperations on _AuthenticatorV1PageStateBase {
  @override
  Future<void> _addAccount() => _editAccount(null);
  @override
  Future<void> _editAccount(AuthenticatorV1Account? existing) async {
    final operationEpoch = _operationEpoch.begin();
    final workspace = _workspace;
    if (workspace == null ||
        !await _authorize(workspace: workspace, write: true)) {
      return;
    }
    if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
      return;
    }
    if (!mounted) {
      return;
    }
    final form = await showAuthenticatorV1AccountDialog(
      context,
      existing: existing,
    );
    if (form == null ||
        !_isOperationCurrent(operationEpoch, workspace: workspace)) {
      return;
    }
    if (!await _ensureCredentialProtection(_maximumSeedBytes)) {
      return;
    }
    if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
      return;
    }
    final AuthenticatorV1AccountDraft? prepared;
    try {
      prepared = await _prepareAccountEdit(
        form: form,
        existing: existing,
        workspace: workspace,
        operationEpoch: operationEpoch,
      );
    } on Object catch (error) {
      if (_isOperationCurrent(operationEpoch, workspace: workspace)) {
        _setError(authenticatorV1OperationErrorKey(error));
      }
      return;
    }
    final draft = prepared;
    if (draft == null) return;
    try {
      await _runBusy(() async {
        if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
          return;
        }
        await _persistence.upsert(
          workspace: workspace,
          existing: existing,
          draft: draft,
        );
        if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
          return;
        }
        _refreshWorkspace();
        _setStatus(
          existing == null
              ? 'toolbox.crypto.otp.auth_account_added'
              : 'toolbox.crypto.otp.auth_account_updated',
        );
      });
    } finally {
      draft.accountName.dispose();
      draft.issuer?.dispose();
      draft.base32Secret.dispose();
    }
  }

  Future<AuthenticatorV1AccountDraft?> _prepareAccountEdit({
    required AuthenticatorV1AccountFormDraft form,
    required int operationEpoch,
    required AuthenticatorV1Account? existing,
    required AuthenticatorV1Workspace workspace,
  }) async {
    CryptoNativeCredentialHandle? issuer;
    CryptoNativeCredentialHandle? accountName;
    CryptoNativeCredentialHandle? seed;
    try {
      issuer = form.replaceIdentity
          ? await _promptCredential(
              titleKey: 'toolbox.crypto.otp.manual_issuer',
              messageKey: 'toolbox.crypto.otp.manual_issuer_hint',
              maximumBytes: _maximumIssuerBytes,
              allowEmpty: true,
            )
          : workspace.session.retainIssuerForUpdate(existing!);
      if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
        return null;
      }
      if (form.replaceIdentity && issuer == null) return null;
      if (issuer?.utf8Length == 0) {
        issuer!.dispose();
        issuer = null;
      }
      accountName = form.replaceIdentity
          ? await _promptCredential(
              titleKey: 'toolbox.crypto.otp.manual_account',
              messageKey: 'toolbox.crypto.otp.manual_account_hint',
              maximumBytes: _maximumAccountNameBytes,
            )
          : workspace.session.retainAccountNameForUpdate(existing!);
      if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
        return null;
      }
      if (accountName == null) return null;
      seed = form.replaceSeed
          ? await _promptCredential(
              titleKey: 'toolbox.crypto.otp.manual_seed',
              messageKey: 'toolbox.crypto.otp.manual_seed_hint',
              maximumBytes: _maximumSeedBytes,
            )
          : workspace.session.retainSeedForUpdate(existing!);
      if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
        return null;
      }
      if (seed == null) return null;
      final draft = AuthenticatorV1AccountDraft(
        type: form.type,
        issuer: issuer,
        accountName: accountName,
        algorithm: form.algorithm,
        digits: form.digits,
        periodSeconds: form.periodSeconds,
        counter: form.counter,
        base32Secret: seed,
      );
      issuer = accountName = seed = null;
      return draft;
    } finally {
      accountName?.dispose();
      issuer?.dispose();
      seed?.dispose();
    }
  }

  @override
  Future<void> _deleteAccount(AuthenticatorV1Account account) async {
    final operationEpoch = _operationEpoch.begin();
    final workspace = _workspace;
    if (workspace == null ||
        !await _authorize(workspace: workspace, write: true) ||
        !_isOperationCurrent(operationEpoch, workspace: workspace)) {
      return;
    }
    if (!mounted) {
      return;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(context, 'toolbox.crypto.otp.auth_delete_title'),
        ),
        content: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.otp.auth_delete_body',
            params: <String, Object?>{'account': account.displayLabel},
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(MaterialLocalizations.of(context).cancelButtonLabel),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.otp.auth_delete_action'),
            ),
          ),
        ],
      ),
    );
    if (confirmed != true ||
        !_isOperationCurrent(operationEpoch, workspace: workspace)) {
      return;
    }
    await _runBusy(() async {
      await _persistence.remove(workspace: workspace, account: account);
      if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
        return;
      }
      if (!mounted) {
        return;
      }
      _refreshWorkspace();
      _setStatus('toolbox.crypto.otp.auth_account_deleted');
    });
  }

  @override
  Future<void> _revealIdentity(
    AuthenticatorV1Account account, {
    bool issuer = false,
  }) async {
    final operationEpoch = _operationEpoch.begin();
    final workspace = _workspace;
    if (workspace == null ||
        !await _ensureCredentialProtection(
          issuer ? _maximumIssuerBytes : _maximumAccountNameBytes,
        ) ||
        !await _authorize(workspace: workspace, write: false)) {
      return;
    }
    if (!mounted ||
        !_isOperationCurrent(operationEpoch, workspace: workspace)) {
      return;
    }
    CryptoNativeCredentialHandle? identity;
    try {
      _setBusy(true);
      identity = issuer
          ? workspace.session.retainIssuerForUpdate(account)
          : workspace.session.retainAccountNameForUpdate(account);
      if (identity == null) return;
      final result = await _secureSecret.revealCredential(
        identity,
        ToolboxSecureSecretReveal(
          title: cryptoToolText(
            context,
            issuer
                ? 'toolbox.crypto.otp.manual_issuer'
                : 'toolbox.crypto.password_vault.v1_record_username',
          ),
          dismissLabel: MaterialLocalizations.of(context).closeButtonLabel,
          maximumDuration: _revealTtl,
        ),
      );
      if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
        return;
      }
      if (!result.completed &&
          result.status != ToolboxSecureSecretActionStatus.cancelled) {
        _setError('toolbox.crypto.otp.auth_error_unknown');
      }
    } on Object {
      _setError('toolbox.crypto.otp.auth_error_unknown');
    } finally {
      identity?.dispose();
      _setBusy(false);
      _scheduleAutoLock();
    }
  }

  @override
  Future<void> _revealCode(AuthenticatorV1Account account) =>
      _runCodeAction(account, copy: false);
  @override
  Future<void> _copyCode(AuthenticatorV1Account account) =>
      _runCodeAction(account, copy: true);
  Duration? _codeLifetime(
    AuthenticatorV1Account account,
    DateTime timestamp,
    bool copy,
  ) {
    if (account.type == AuthenticatorV1Type.hotp) {
      return copy ? _clipboardTtl : _revealTtl;
    }
    final remaining = authenticatorTotpLifetime(
      timestamp: timestamp,
      periodSeconds: account.periodSeconds!,
      maximum: copy ? _clipboardTtl : _revealTtl,
    );
    if (remaining == null) _setStatus('toolbox.crypto.otp.auth_totp_wait');
    return remaining;
  }

  bool _canGenerateCode(AuthenticatorV1Account account) {
    if (account.hotpExhausted) {
      _setError('toolbox.crypto.otp.auth_hotp_exhausted');
      return false;
    }
    if (account.type == AuthenticatorV1Type.totp &&
        (account.periodSeconds ?? 0) < authenticatorMinimumDisplayPeriod) {
      _setStatus('toolbox.crypto.otp.display_period');
      return false;
    }
    return true;
  }

  Future<void> _runCodeAction(
    AuthenticatorV1Account account, {
    required bool copy,
  }) async {
    final operationEpoch = _operationEpoch.begin();
    final workspace = _workspace;
    final write = account.type == AuthenticatorV1Type.hotp;
    if (!_canGenerateCode(account)) return;
    if (workspace == null ||
        !await _ensureCredentialProtection(_maximumSeedBytes) ||
        !await _authorize(workspace: workspace, write: write)) {
      return;
    }
    if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
      return;
    }
    if (write &&
        (!mounted || !await confirmAuthenticatorHotp(context, account))) {
      return;
    }
    if (!mounted ||
        !_isOperationCurrent(operationEpoch, workspace: workspace)) {
      return;
    }
    final copyAuthorization = copy
        ? await _clipboard.authorizeHandleOnlyCopy(
            context: context,
            contentClass: ToolboxClipboardContentClass.otp,
            ttl: _clipboardTtl,
            allowOtpSessionRemember: true,
            isCurrent: () =>
                _isOperationCurrent(operationEpoch, workspace: workspace),
          )
        : null;
    if (copy && copyAuthorization == null) {
      return;
    }
    if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
      return;
    }
    final timestamp = DateTime.now().toUtc();
    final lifetime = _codeLifetime(account, timestamp, copy);
    if (lifetime == null) return;
    copyAuthorization?.limitTtl(lifetime);
    CryptoNativeCredentialHandle? code;
    try {
      _setBusy(true);
      code = write
          ? await _persistence.consumeHotp(
              workspace: workspace,
              account: account,
            )
          : workspace.session.generateTotp(account, timestamp: timestamp);
      if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
        return;
      }
      if (!mounted) {
        return;
      }
      _refreshWorkspace();
      if (!mounted) {
        return;
      }
      final dismissLabel = MaterialLocalizations.of(context).closeButtonLabel;
      final result = copy
          ? await _secureSecret.copyCredentialToClipboardWithExitAuthorization(
              code,
              authorization: copyAuthorization!,
            )
          : await _secureSecret.revealCredential(
              code,
              ToolboxSecureSecretReveal(
                title: account.displayLabel,
                dismissLabel: dismissLabel,
                maximumDuration: lifetime,
              ),
            );
      if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
        return;
      }
      _handleCodeActionResult(
        result,
        hotp: write,
        copied: copy,
        consumedCounter: write ? account.counter : null,
      );
    } on Object catch (error) {
      _setError(authenticatorV1OperationErrorKey(error));
      if (workspace.isClosed) {
        _lock(silent: true);
      }
    } finally {
      code?.dispose();
      _setBusy(false);
      _scheduleAutoLock();
    }
  }

  void _handleCodeActionResult(
    ToolboxSecureSecretActionResult result, {
    required bool hotp,
    required bool copied,
    required int? consumedCounter,
  }) {
    if (result.completed) {
      _setStatus(
        copied
            ? 'toolbox.crypto.otp.copied'
            : hotp
            ? 'toolbox.crypto.otp.auth_hotp_committed'
            : 'toolbox.crypto.otp.auth_unlocked',
        params: hotp && !copied
            ? <String, Object?>{'counter': consumedCounter!}
            : null,
      );
      return;
    }
    final error = authenticatorActionError(result.status, hotp: hotp);
    if (error != null) _setError(error);
    if (hotp) _lock(silent: true);
  }

  @override
  Future<void> _changeCredential() async {
    final operationEpoch = _operationEpoch.begin();
    final workspace = _workspace;
    if (workspace == null ||
        !await _authorize(workspace: workspace, write: true) ||
        !await _ensureKdfProtection(AuthenticatorV1Repository.defaultKdf)) {
      return;
    }
    if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
      return;
    }
    final credential = await _promptConfirmedCredential();
    if (credential == null ||
        !_isOperationCurrent(operationEpoch, workspace: workspace)) {
      credential?.dispose();
      return;
    }
    try {
      await _runBusy(() async {
        await _persistence.rewrapCredential(
          workspace: workspace,
          credential: credential,
        );
        if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
          return;
        }
        _refreshWorkspace();
        _setStatus('toolbox.crypto.otp.auth_password_changed');
      });
    } finally {
      credential.dispose();
    }
  }

  @override
  Future<void> _reanchor() async {
    final operationEpoch = _operationEpoch.begin();
    final workspace = _workspace;
    if (workspace == null) {
      return;
    }
    await _runBusy(() async {
      await _persistence.reanchor(context: context, workspace: workspace);
      if (!_isOperationCurrent(operationEpoch, workspace: workspace)) {
        return;
      }
      _refreshWorkspace();
    });
  }
}

mixin _AuthenticatorV1PageSecurityOperations on _AuthenticatorV1PageStateBase {
  @override
  Future<CryptoNativeCredentialHandle?> _promptConfirmedCredential() async {
    CryptoNativeCredentialHandle? first;
    CryptoNativeCredentialHandle? second;
    var retainFirst = false;
    try {
      first = await _promptCredential(
        titleKey: 'toolbox.crypto.otp.auth_password_label',
        messageKey: 'toolbox.crypto.otp.auth_create_body',
        maximumBytes: _maximumMasterCredentialBytes,
      );
      if (first == null) {
        return null;
      }
      final strength = CryptoNative.credentialStrength(first);
      if (!mounted) {
        return null;
      }
      if (strength.index < CryptoNativeCredentialStrength.reasonable.index &&
          !await confirmCryptoToolWeakPassphraseRisk(context)) {
        return null;
      }
      if (!_confirmNewEncryptionCredentials) {
        retainFirst = true;
        return first;
      }
      second = await _promptCredential(
        titleKey: 'toolbox.crypto.otp.auth_password_confirm_label',
        messageKey: 'toolbox.crypto.otp.auth_create_body',
        maximumBytes: _maximumMasterCredentialBytes,
      );
      if (second == null) {
        return null;
      }
      if (!first.equals(second)) {
        _setError('toolbox.crypto.otp.auth_password_mismatch');
        return null;
      }
      retainFirst = true;
      return first;
    } finally {
      second?.dispose();
      if (!retainFirst) {
        first?.dispose();
      }
    }
  }

  @override
  Future<CryptoNativeCredentialHandle?> _promptCredential({
    required String titleKey,
    required String messageKey,
    required int maximumBytes,
    String confirmKey = 'toolbox.crypto.otp.auth_review_save_action',
    bool allowEmpty = false,
  }) async {
    final boundedMaximum = math.min(maximumBytes, _nativeMaximumUtf8Bytes);
    if (boundedMaximum <= 0) {
      return null;
    }
    final result = await _secureSecret.promptCredential(
      ToolboxSecureSecretPrompt(
        title: cryptoToolText(context, titleKey),
        message: cryptoToolText(context, messageKey),
        confirmLabel: cryptoToolText(context, confirmKey),
        cancelLabel: MaterialLocalizations.of(context).cancelButtonLabel,
        invalidLabel: cryptoToolText(
          context,
          'toolbox.crypto.otp.auth_error_resource',
        ),
        maximumUtf8Bytes: boundedMaximum,
        allowEmpty: allowEmpty,
      ),
    );
    if (result.status == ToolboxSecureSecretStatus.accepted) {
      return result.credential;
    }
    if (result.status != ToolboxSecureSecretStatus.cancelled) {
      _setCredentialInputError(result);
    }
    return null;
  }

  void _setCredentialInputError(ToolboxSecureSecretResult result) {
    if (!mounted) {
      return;
    }
    setState(() {
      _errorKey = nativeCredentialInputFailureKey(result);
      _errorParams = nativeCredentialInputFailureParams(result);
      _statusKey = null;
      _statusParams = null;
    });
  }

  @override
  Future<bool> _ensureKdfProtection(PasswordVaultV1KdfParameters kdf) async {
    try {
      return await _consent.ensureProtection(
        context: context,
        credentialBytes: math.min(
          _maximumMasterCredentialBytes,
          _nativeMaximumUtf8Bytes,
        ),
        argon2MemoryKib: kdf.memoryKib,
      );
    } on Object {
      _setError('toolbox.crypto.otp.auth_error_resource');
      return false;
    }
  }

  @override
  Future<bool> _ensureCredentialProtection(int bytes) async {
    try {
      return await _consent.ensureCredentialProtection(
        context: context,
        credentialBytes: math.min(bytes, _nativeMaximumUtf8Bytes),
      );
    } on Object {
      _setError('toolbox.crypto.otp.auth_error_resource');
      return false;
    }
  }

  @override
  Future<bool> _authorize({
    required AuthenticatorV1Workspace workspace,
    required bool write,
  }) async {
    final allowed = await _persistence.authorizeAction(
      context: context,
      workspace: workspace,
      write: write,
    );
    if (!allowed &&
        write &&
        mounted &&
        workspace.trust != AuthenticatorV1RollbackTrust.degraded) {
      _setError('toolbox.crypto.otp.auth_rollback_detected_title');
    }
    return allowed;
  }

  @override
  List<AuthenticatorV1Account> _filteredAccounts(
    List<AuthenticatorV1Account> accounts,
  ) {
    return filterAuthenticatorAccounts(accounts, _searchController.text);
  }

  @override
  Future<void> _runBusy(Future<void> Function() action) async {
    _setBusy(true);
    try {
      await action();
    } on Object catch (error) {
      _setError(authenticatorV1OperationErrorKey(error));
      if (_workspace?.isClosed == true) {
        _lock(silent: true);
      }
    } finally {
      _setBusy(false);
      _scheduleAutoLock();
    }
  }

  @override
  void _adoptWorkspace(AuthenticatorV1Workspace workspace) {
    _workspace?.close();
    if (!mounted) {
      workspace.close();
      return;
    }
    _consent.reportWorkspace(workspace.workspaceProtection);
    setState(() => _workspace = workspace);
    _scheduleAutoLock();
  }

  @override
  void _refreshWorkspace() {
    if (!mounted) {
      return;
    }
    setState(() {});
  }

  @override
  void _scheduleAutoLock() {
    _autoLockTimer?.cancel();
    if (_unlocked) {
      _autoLockTimer = Timer(_autoLockDelay, _lock);
    }
  }

  @override
  void _lock({bool silent = false}) {
    _consent.clearWorkspace();
    _operationEpoch.invalidate();
    _autoLockTimer?.cancel();
    _autoLockTimer = null;
    final workspace = _workspace;
    _workspace = null;
    workspace?.close();
    if (!mounted) {
      return;
    }
    _searchController.clear();
    if (workspace != null) {
      unawaited(_refreshLockedLocation(_operationEpoch.capture()));
    }
    setState(() {
      if (!silent) {
        _statusKey = 'toolbox.crypto.otp.auth_locked';
        _statusParams = null;
        _errorKey = null;
        _errorParams = null;
      }
    });
  }

  Future<void> _refreshLockedLocation(int epoch) async {
    try {
      final location = await _persistence.locate();
      if (mounted && epoch == _operationEpoch.capture() && !_unlocked) {
        setState(() => _location = location);
      }
    } on Object {
      // Keep the last usable location if another writer is still committing.
    }
  }

  @override
  void _failClosedForBoundary() {
    _lock(silent: true);
  }

  @override
  bool _isOperationCurrent(
    int operationEpoch, {
    AuthenticatorV1Workspace? workspace,
  }) {
    if (!mounted || !_operationEpoch.accepts(operationEpoch)) {
      return false;
    }
    return workspace == null ||
        (identical(_workspace, workspace) && !workspace.isClosed);
  }

  @override
  void _revokeConsentAndLock() {
    if (_consent.revoke()) {
      _lock();
    } else {
      _setError('toolbox.crypto.otp.auth_error_unknown');
    }
  }

  @override
  void _setBusy(bool value) {
    if (mounted) {
      setState(() => _busy = value);
    }
  }

  @override
  void _setStatus(String key, {Map<String, Object?>? params}) {
    if (mounted) {
      setState(() {
        _statusKey = key;
        _statusParams = params;
        _errorKey = null;
        _errorParams = null;
      });
    }
  }

  @override
  void _setError(String key) {
    if (mounted) {
      setState(() {
        _errorKey = key;
        _errorParams = null;
        _statusKey = null;
        _statusParams = null;
      });
    }
  }
}
