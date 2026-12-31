import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../../app/cipher_vault_settings_controller.dart';
import '../../../services/password_vault_v1/password_vault_v1_native.dart';
import '../../../services/password_vault_v1/password_vault_v1_recipient_transfer.dart';
import '../../../services/password_vault_v1/password_vault_v1_record_query.dart';
import '../../../services/password_vault_v1/password_vault_v1_security_settings.dart';
import '../../../features/password_vault/infrastructure/password_vault_v1_store.dart';
import '../../../services/authentication_attempt_limiter.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/password_vault_biometric_binding.dart';
import '../../../services/secure_input/controlled_external_operation_domain.dart';
import '../../../services/toolbox_password_vault_file_store.dart';
import '../../../services/toolbox_password_vault_rollback_anchor.dart';
import '../../../services/toolbox_native_prompt_interaction.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_secure_secret.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../pages/toolbox/toolbox_ui_components.dart';
import '../../pages/toolbox_tool_shell.dart';
import '../../shared/crypto_picker/crypto_open_picker.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/native_credential_prompt_copy.dart';
import '../../shared/native_private_key_credential_coordinator.dart';
import '../../shared/secure_memory_consent_coordinator.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';
import '../../shared/sensitive_ui_operation_epoch.dart';
import 'password_vault_v1_add_record_button.dart';
import 'password_vault_v1_access_authorization_controller.dart';
import 'password_vault_v1_create_dialog.dart';
import 'password_vault_v1_create_operation_coordinator.dart';
import 'password_vault_v1_data_entry_session_controller.dart';
import 'password_vault_v1_biometric_identity_policy.dart';
import 'password_vault_v1_commit_coordinator.dart';
import 'password_vault_v1_dialog_models.dart';
import 'password_vault_v1_error_mapper.dart';
import 'password_vault_v1_idle_lock_controller.dart';
import 'password_vault_v1_rollback_coordinator.dart';
import 'password_vault_v1_transfer_policy.dart';
import 'password_vault_v1_transfer_staging.dart';
import 'password_vault_v1_page_biometrics.dart';
import 'password_vault_v1_page_data_entry.dart';
import 'password_vault_v1_page_feedback.dart';
import 'password_vault_v1_page_lifecycle.dart';
import 'password_vault_v1_page_locked_workspace.dart';
import 'password_vault_v1_trust_banner.dart';
import 'password_vault_v1_page_management.dart';
import 'password_vault_v1_page_mutations.dart';
import 'password_vault_v1_page_plain_import.dart';
import 'password_vault_v1_page_record_editor.dart';
import 'password_vault_v1_page_records.dart';
import 'password_vault_v1_page_security.dart';
import 'password_vault_v1_page_state.dart';
import 'password_vault_v1_page_transfer.dart';
import 'password_vault_v1_page_workspace.dart';

export 'password_vault_v1_page_locked_workspace.dart'
    show PasswordVaultV1LockedVaultTile;
export 'password_vault_v1_page_workspace.dart'
    show PasswordVaultV1ResponsiveWorkspaceLayout;

class PasswordVaultV1Page extends StatefulWidget {
  const PasswordVaultV1Page({
    this.store,
    this.secureSecretService,
    this.consentController,
    this.attemptLimiter,
    this.rollbackAnchorService,
    this.biometricBindingService,
    this.securitySettingsStore,
    this.importStager,
    this.managedKeyRepositoryForTesting,
    this.onManageKeys,
    super.key,
  });

  final PasswordVaultV1Store? store;
  final ToolboxSecureSecretService? secureSecretService;
  final SecureMemoryConsentController? consentController;
  final AuthenticationAttemptLimiter? attemptLimiter;
  final ToolboxPasswordVaultRollbackAnchorService? rollbackAnchorService;
  final PasswordVaultBiometricBindingService? biometricBindingService;
  final PasswordVaultV1SecuritySettingsStore? securitySettingsStore;
  final PasswordVaultV1ImportStager? importStager;
  final ToolboxAsymmetricKeyRepository? managedKeyRepositoryForTesting;
  final VoidCallback? onManageKeys;

  @override
  State<PasswordVaultV1Page> createState() => _PasswordVaultV1PageState();
}

class _PasswordVaultV1PageState
    extends PasswordVaultV1PageState<PasswordVaultV1Page>
    with
        WidgetsBindingObserver,
        PasswordVaultV1PageLifecycle<PasswordVaultV1Page>,
        PasswordVaultV1PageLayout<PasswordVaultV1Page>,
        PasswordVaultV1PageFeedback<PasswordVaultV1Page>,
        PasswordVaultV1PageMutations<PasswordVaultV1Page>,
        PasswordVaultV1PageBiometrics<PasswordVaultV1Page>,
        PasswordVaultV1PageBiometricUnlock<PasswordVaultV1Page>,
        PasswordVaultV1PageSecurity<PasswordVaultV1Page>,
        PasswordVaultV1PageDataEntry<PasswordVaultV1Page>,
        PasswordVaultV1PageRecordEditor<PasswordVaultV1Page>,
        PasswordVaultV1PageRecords<PasswordVaultV1Page>,
        PasswordVaultV1PagePlainImport<PasswordVaultV1Page>,
        PasswordVaultV1PageManagement<PasswordVaultV1Page>,
        PasswordVaultV1PageRecoveryManagement<PasswordVaultV1Page>,
        PasswordVaultV1PageTransferLifecycle<PasswordVaultV1Page>,
        PasswordVaultV1PageTransferExport<PasswordVaultV1Page>,
        PasswordVaultV1PageTransfer<PasswordVaultV1Page>,
        PasswordVaultV1PageWorkspace<PasswordVaultV1Page>,
        PasswordVaultV1PageLockedWorkspace<PasswordVaultV1Page>,
        PasswordVaultV1PageSessionOperations<PasswordVaultV1Page>,
        PasswordVaultV1PagePersistenceOperations<PasswordVaultV1Page> {
  @override
  final Color passwordVaultV1Accent = const Color(0xFF7A3F4D);
  @override
  final int passwordVaultV1MaximumSecretBytes = 64 * 1024;
  @override
  final int passwordVaultV1MaximumRecipientTransferBytes = 20 * 1024 * 1024;
  @override
  final Duration passwordVaultV1RevealTtl = const Duration(seconds: 30);

  @override
  late final PasswordVaultV1Store passwordVaultV1Store;
  @override
  late final ToolboxSecureSecretService passwordVaultV1SecureSecret;
  @override
  late final SensitiveClipboardCoordinator passwordVaultV1Clipboard;
  @override
  late final SecureMemoryConsentController passwordVaultV1Consent;
  @override
  late final AuthenticationAttemptLimiter passwordVaultV1AttemptLimiter;
  @override
  late final PasswordVaultV1RollbackCoordinator
  passwordVaultV1RollbackCoordinator;
  @override
  late final ToolboxNativePromptInteractionCoordinator
  passwordVaultV1NativePromptCoordinator;
  late final ToolboxExternalOperationDomain
  passwordVaultV1ExternalOperationDomain;
  @override
  late final PasswordVaultV1ImportStager passwordVaultV1ImportStager;
  @override
  late final PasswordVaultBiometricBindingService
  passwordVaultV1BiometricBinding;
  @override
  late final PasswordVaultV1SecuritySettingsStore
  passwordVaultV1SecuritySettingsStore;
  @override
  late final PasswordVaultV1RecipientTransferCodec
  passwordVaultV1RecipientTransferCodec;
  @override
  late final NativePrivateKeyCredentialCoordinator
  passwordVaultV1PrivateKeyCredential;
  @override
  final PasswordVaultV1CommitCoordinator passwordVaultV1CommitCoordinator =
      const PasswordVaultV1CommitCoordinator();
  @override
  final PasswordVaultV1CreateOperationCoordinator
  passwordVaultV1CreateOperationCoordinator =
      const PasswordVaultV1CreateOperationCoordinator();
  @override
  final PasswordVaultV1ErrorMapper passwordVaultV1ErrorMapper =
      const PasswordVaultV1ErrorMapper();
  @override
  final PasswordVaultV1BiometricIdentityPolicy
  passwordVaultV1BiometricIdentityPolicy =
      const PasswordVaultV1BiometricIdentityPolicy();
  @override
  final PasswordVaultV1PageMutationCoordinator
  passwordVaultV1MutationCoordinator = PasswordVaultV1PageMutationCoordinator();
  @override
  final ToolboxNativePromptSoftBoundaryGuard
  passwordVaultV1NativePromptBoundaryGuard =
      ToolboxNativePromptSoftBoundaryGuard();
  @override
  late final ToolboxPickerInteractionCoordinator
  passwordVaultV1TransferPickerCoordinator;
  @override
  final ToolboxPickerSoftBoundaryGuard
  passwordVaultV1TransferPickerBoundaryGuard = ToolboxPickerSoftBoundaryGuard();
  @override
  final PasswordVaultV1TransferPolicy passwordVaultV1TransferPolicy =
      const PasswordVaultV1TransferPolicy();
  @override
  final SensitiveUiOperationEpoch passwordVaultV1OperationEpoch =
      SensitiveUiOperationEpoch();
  @override
  final ValueNotifier<bool> passwordVaultV1SessionActiveNotifier =
      ValueNotifier<bool>(false);
  @override
  final PasswordVaultV1IdleLockController passwordVaultV1IdleLockController =
      PasswordVaultV1IdleLockController();
  @override
  final PasswordVaultV1AccessAuthorizationController
  passwordVaultV1AccessAuthorizationController =
      PasswordVaultV1AccessAuthorizationController();
  @override
  final PasswordVaultV1DataEntrySessionController
  passwordVaultV1DataEntrySessionController =
      PasswordVaultV1DataEntrySessionController();

  @override
  List<PasswordVaultV1LocalEntry> passwordVaultV1Vaults = const [];
  @override
  List<PasswordVaultV1CatalogStorageItem> passwordVaultV1StorageItems =
      const [];
  @override
  Map<String, PasswordVaultBiometricBindingStatus>
  passwordVaultV1BiometricBindings = const {};
  @override
  List<PasswordVaultV1RecordMetadata> passwordVaultV1Records = const [];
  @override
  String passwordVaultV1RecordQuery = '';
  @override
  PasswordVaultV1RecordSort passwordVaultV1RecordSort =
      PasswordVaultV1RecordSort.updatedDescending;
  @override
  PasswordVaultV1LocalEntry? passwordVaultV1ActiveEntry;
  @override
  ToolboxPasswordVaultFileVersion? passwordVaultV1ActiveVersion;
  @override
  PasswordVaultV1Session? passwordVaultV1Session;
  @override
  PasswordVaultV1View? passwordVaultV1ActiveView;
  @override
  PasswordVaultV1KdfParameters passwordVaultV1ActiveKdf =
      PasswordVaultV1KdfParameters.standard;
  @override
  PasswordVaultV1CryptoSuite passwordVaultV1ActiveCryptoSuite =
      PasswordVaultV1CryptoSuite.xchacha20Poly1305;
  @override
  PasswordVaultV1SecuritySettings passwordVaultV1SecuritySettings =
      PasswordVaultV1SecuritySettings.defaults;
  @override
  bool passwordVaultV1Loading = true;
  @override
  bool passwordVaultV1Busy = false;
  @override
  int passwordVaultV1BusyDepth = 0;
  @override
  bool passwordVaultV1Unsupported = false;
  @override
  ToolboxSecureSecretCapabilities? passwordVaultV1SecureInputFailure;
  @override
  bool passwordVaultV1ConfirmNewEncryptionCredentials = false;
  @override
  PasswordVaultBiometricCapability passwordVaultV1BiometricCapability =
      const PasswordVaultBiometricCapability(
        available: false,
        securityLevel: PasswordVaultBiometricSecurityLevel.unknown,
      );
  @override
  PasswordVaultV1RollbackTrust passwordVaultV1RollbackTrust =
      PasswordVaultV1RollbackTrust.denied;
  @override
  PasswordVaultV1UserStatus? passwordVaultV1LastStatus;
  @override
  String? passwordVaultV1BusyMessage;

  @override
  bool get passwordVaultV1Unlocked => passwordVaultV1Session != null;

  @override
  bool get passwordVaultV1DataEntrySessionActive =>
      passwordVaultV1DataEntrySessionController.isActive;

  @override
  ToolboxAsymmetricKeyRepository?
  get passwordVaultV1ManagedKeyRepositoryForTesting =>
      widget.managedKeyRepositoryForTesting;

  @override
  VoidCallback? get passwordVaultV1OnManageKeys => widget.onManageKeys;

  @override
  void passwordVaultV1UpdateState(VoidCallback update) {
    setState(update);
  }

  @override
  void initState() {
    super.initState();
    passwordVaultV1Store = widget.store ?? PasswordVaultV1Store();
    final configuredSecureSecret = widget.secureSecretService;
    final configuredPromptCoordinator =
        configuredSecureSecret?.promptInteractionCoordinator;
    passwordVaultV1ExternalOperationDomain =
        configuredPromptCoordinator?.operationDomain ??
        ToolboxExternalOperationDomain(
          scope: 'password-vault-v1',
          allowsConcurrentOperations: false,
        );
    passwordVaultV1NativePromptCoordinator =
        configuredPromptCoordinator ??
        ToolboxNativePromptInteractionCoordinator(
          operationDomain: passwordVaultV1ExternalOperationDomain,
        );
    passwordVaultV1TransferPickerCoordinator =
        createCryptoPickerInteractionCoordinator(
          operationDomain: passwordVaultV1ExternalOperationDomain,
        );
    passwordVaultV1SecureSecret =
        (configuredSecureSecret ?? ToolboxSecureSecretService())
            .withPromptInteractionCoordinator(
              passwordVaultV1NativePromptCoordinator,
            );
    passwordVaultV1Clipboard = SensitiveClipboardCoordinator();
    passwordVaultV1BiometricBinding =
        widget.biometricBindingService ??
        PlatformPasswordVaultBiometricBindingService(
          promptInteractionCoordinator: passwordVaultV1NativePromptCoordinator,
        );
    passwordVaultV1SecuritySettingsStore =
        widget.securitySettingsStore ?? PasswordVaultV1SecuritySettingsStore();
    passwordVaultV1ImportStager =
        widget.importStager ?? PlatformPasswordVaultV1ImportStager();
    passwordVaultV1Consent =
        widget.consentController ??
        SecureMemoryConsentController(sessionScoped: true);
    passwordVaultV1RecipientTransferCodec =
        PasswordVaultV1RecipientTransferCodec();
    passwordVaultV1PrivateKeyCredential = NativePrivateKeyCredentialCoordinator(
      service: passwordVaultV1SecureSecret,
      memoryConsent: passwordVaultV1Consent,
    );
    passwordVaultV1AttemptLimiter =
        widget.attemptLimiter ??
        AuthenticationAttemptLimiter(namespace: 'password_vault_v1_unlock');
    passwordVaultV1RollbackCoordinator = PasswordVaultV1RollbackCoordinator(
      service: widget.rollbackAnchorService,
    );
    WidgetsBinding.instance.addObserver(this);
    passwordVaultV1DataEntrySessionController.addListener(
      _passwordVaultV1HandleDataEntrySessionChanged,
    );
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      passwordVaultV1NativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycle),
      );
      passwordVaultV1TransferPickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
      passwordVaultV1OperationEpoch.setLifecycleActive(
        lifecycle == AppLifecycleState.resumed,
      );
    }
    unawaited(passwordVaultV1Initialize());
  }

  void _passwordVaultV1HandleDataEntrySessionChanged() {
    if (mounted) {
      setState(() {});
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    passwordVaultV1ConfirmNewEncryptionCredentials =
        CipherVaultSettingsScope.maybeOf(context)
            ?.confirmNewEncryptionCredentials ??
        false;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    passwordVaultV1DataEntrySessionController.removeListener(
      _passwordVaultV1HandleDataEntrySessionChanged,
    );
    unawaited(passwordVaultV1SecureSecret.clearOwnedClipboard());
    passwordVaultV1Clipboard.dispose();
    passwordVaultV1MutationCoordinator.dispose();
    passwordVaultV1NativePromptBoundaryGuard.dispose();
    passwordVaultV1NativePromptCoordinator.dispose();
    passwordVaultV1TransferPickerBoundaryGuard.dispose();
    passwordVaultV1TransferPickerCoordinator.dispose();
    passwordVaultV1ExternalOperationDomain.dispose();
    passwordVaultV1OperationEpoch.dispose();
    passwordVaultV1IdleLockController.dispose();
    passwordVaultV1AccessAuthorizationController.dispose();
    passwordVaultV1DataEntrySessionController.dispose();
    passwordVaultV1SessionActiveNotifier.value = false;
    passwordVaultV1Session?.dispose();
    passwordVaultV1Consent.revoke();
    passwordVaultV1SessionActiveNotifier.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      contentMaxWidth: passwordVaultV1Unlocked ? 1160 : 600,
      showPageHeader: !passwordVaultV1Unlocked,
      title: cryptoToolText(context, 'toolbox.crypto.password_vault.title'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.password_vault.v1_page_subtitle',
      ),
      appBarActions: <Widget>[
        if (passwordVaultV1Unlocked)
          IconButton(
            tooltip: cryptoToolText(
              context,
              'toolbox.crypto.password_vault.quick_lock',
            ),
            onPressed: passwordVaultV1Busy ? null : passwordVaultV1LockVault,
            icon: const Icon(Icons.lock_rounded),
          ),
        IconButton(
          tooltip: MaterialLocalizations.of(context)
              .refreshIndicatorSemanticLabel,
          onPressed:
              passwordVaultV1Busy || passwordVaultV1DataEntrySessionActive
              ? null
              : passwordVaultV1LoadVaults,
          icon: const Icon(Icons.refresh_rounded),
        ),
      ],
      bodyOverlay: passwordVaultV1Busy
          ? CryptoBusyBodyOverlay(
              message:
                  passwordVaultV1BusyMessage ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
              accent: passwordVaultV1Accent,
            )
          : null,
      floatingActionButton: passwordVaultV1Unlocked
          ? PasswordVaultV1AddRecordButton(
              onPressed:
                  passwordVaultV1Busy ||
                      passwordVaultV1Records.length >=
                          PasswordVaultV1Limits.maximumRecords
                  ? null
                  : () => passwordVaultV1EditRecord(),
              label: cryptoToolText(
                context,
                'toolbox.crypto.password_vault.add_entry',
              ),
            )
          : null,
      child: Listener(
        behavior: HitTestBehavior.translucent,
        onPointerDown: (_) => passwordVaultV1RegisterVaultActivity(),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            SecureMemoryDegradedBanner(
              controller: passwordVaultV1Consent,
              onRevoke: passwordVaultV1RevokeConsentAndLock,
            ),
            if (passwordVaultV1Unlocked &&
                passwordVaultV1RollbackTrust !=
                    PasswordVaultV1RollbackTrust.trusted &&
                passwordVaultV1RollbackTrust !=
                    PasswordVaultV1RollbackTrust.denied) ...<Widget>[
              const SizedBox(height: 10),
              PasswordVaultV1TrustBanner(
                trust: passwordVaultV1RollbackTrust,
                onReanchor: passwordVaultV1Busy
                    ? null
                    : passwordVaultV1ReanchorCurrent,
              ),
            ],
            if (passwordVaultV1Consent.degradedProtectionAuthorized.value)
              const SizedBox(height: 10),
            if (passwordVaultV1LastStatus != null) ...<Widget>[
              passwordVaultV1BuildPersistentStatus(
                context,
                passwordVaultV1LastStatus!,
              ),
              const SizedBox(height: 10),
            ],
            if (passwordVaultV1Loading)
              const Center(child: CircularProgressIndicator())
            else if (passwordVaultV1Unsupported)
              passwordVaultV1BuildUnsupportedCard(context)
            else if (passwordVaultV1Unlocked)
              passwordVaultV1BuildWorkspace(context)
            else
              passwordVaultV1BuildLockedWorkspace(context),
          ],
        ),
      ),
    );
  }
}

mixin PasswordVaultV1PageLayout<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  Widget passwordVaultV1BuildUnsupportedCard(BuildContext context) {
    return ToolboxSurfaceCard(
      key: const ValueKey<String>('password_vault_v1_native_required'),
      borderColor: Theme.of(context).colorScheme.error.withValues(alpha: 0.45),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(Icons.block_rounded, color: Theme.of(context).colorScheme.error),
          const SizedBox(width: 12),
          Expanded(
            child: Text(
              passwordVaultV1SecureInputFailure == null
                  ? cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.v1_native_required',
                    )
                  : nativeCredentialCapabilitiesFailureMessage(
                      context,
                      passwordVaultV1SecureInputFailure!,
                    ),
            ),
          ),
        ],
      ),
    );
  }

  @override
  Widget passwordVaultV1SectionCard({
    required BuildContext context,
    required IconData icon,
    required Widget child,
    String? title,
    String? titleKey,
  }) {
    final resolvedTitle = title ?? cryptoToolText(context, titleKey!);
    return ToolboxSurfaceCard(
      borderColor: passwordVaultV1Accent.withValues(alpha: 0.25),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(icon, color: passwordVaultV1Accent),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  resolvedTitle,
                  style: Theme.of(context).textTheme.titleMedium
                      ?.copyWith(fontWeight: FontWeight.w800),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          child,
        ],
      ),
    );
  }
}

mixin PasswordVaultV1PageSessionOperations<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  Future<void> passwordVaultV1Initialize() async {
    if (kIsWeb) {
      passwordVaultV1FinishInitialization(unsupported: true);
      return;
    }
    try {
      final capabilities = await passwordVaultV1SecureSecret.capabilities();
      if (!capabilities.available || capabilities.maximumUtf8Bytes <= 0) {
        passwordVaultV1FinishInitialization(
          unsupported: true,
          secureInputFailure: capabilities,
        );
        return;
      }
      passwordVaultV1SecuritySettings =
          await passwordVaultV1SecuritySettingsStore.load();
      passwordVaultV1BiometricCapability = await passwordVaultV1BiometricBinding
          .capability();
      await passwordVaultV1LoadVaults();
    } on Object catch (error) {
      passwordVaultV1FinishInitialization();
      passwordVaultV1ShowError(error);
    }
  }

  void passwordVaultV1FinishInitialization({
    bool unsupported = false,
    ToolboxSecureSecretCapabilities? secureInputFailure,
  }) {
    if (!mounted) {
      return;
    }
    passwordVaultV1UpdateState(() {
      passwordVaultV1Loading = false;
      passwordVaultV1Unsupported = unsupported;
      passwordVaultV1SecureInputFailure = secureInputFailure;
    });
  }

  int _vaultListRequest = 0;

  @override
  Future<void> passwordVaultV1LoadVaults() async {
    final request = ++_vaultListRequest;
    try {
      final inventory = await passwordVaultV1Store.inspectCatalogStorage();
      final entries = inventory.items
          .where(
            (item) =>
                item.status == PasswordVaultV1LocalStorageStatus.available,
          )
          .map((item) => item.entry)
          .toList(growable: false);
      final biometricBindings = await passwordVaultV1InspectBiometricBindings(
        entries,
      );
      if (!mounted || request != _vaultListRequest) {
        return;
      }
      passwordVaultV1UpdateState(() {
        passwordVaultV1Vaults = entries;
        passwordVaultV1StorageItems = inventory.items;
        passwordVaultV1BiometricBindings = biometricBindings;
        passwordVaultV1Loading = false;
      });
    } on Object catch (error) {
      if (!mounted || request != _vaultListRequest) return;
      passwordVaultV1UpdateState(() => passwordVaultV1Loading = false);
      passwordVaultV1ShowError(error);
    }
  }

  @override
  Future<void> passwordVaultV1CreateVault() async {
    final operationEpoch = passwordVaultV1OperationEpoch.begin();
    passwordVaultV1Consent.clearWorkspace();
    final draft = await showPasswordVaultV1CreateDialog(
      context,
      biometricAvailable: passwordVaultV1BiometricStrongBindingAvailable,
      managedKeyRepository: passwordVaultV1ManagedKeyRepositoryForTesting,
      onManageKeys: passwordVaultV1OnManageKeys,
    );
    if (draft == null ||
        !mounted ||
        !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
      return;
    }
    if (!await passwordVaultV1EnsureKdfProtection(draft.kdf)) {
      return;
    }
    if (!passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
      return;
    }
    final primary = await passwordVaultV1PromptConfirmedCredential(
      decoy: false,
    );
    if (primary == null ||
        !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
      primary?.dispose();
      return;
    }
    CryptoNativeCredentialHandle? decoy;
    try {
      if (draft.createDecoyView) {
        decoy = await passwordVaultV1PromptConfirmedCredential(decoy: true);
        if (decoy == null ||
            !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
          return;
        }
        if (primary.equals(decoy)) {
          passwordVaultV1ShowMessage(
            'toolbox.crypto.password_vault.v1_decoy_must_differ',
            kind: PasswordVaultV1StatusKind.failure,
          );
          return;
        }
      }
      await passwordVaultV1CreateVaultWithCredentials(
        draft,
        primary,
        decoy,
        operationEpoch,
      );
    } finally {
      decoy?.dispose();
      primary.dispose();
    }
  }

  Future<void> passwordVaultV1CreateVaultWithCredentials(
    PasswordVaultV1CreateDraft draft,
    CryptoNativeCredentialHandle primary,
    CryptoNativeCredentialHandle? decoy,
    int operationEpoch,
  ) async {
    passwordVaultV1BeginBusy(
      'toolbox.crypto.password_vault.unlock_deriving_key',
    );
    PasswordVaultV1OpenResult? opened;
    PasswordVaultV1CreatedContainer? created;
    PasswordVaultV1CreatePreparation<PasswordVaultV1OpenResult>? preparation;
    try {
      await Future<void>.delayed(Duration.zero);
      if (!passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        return;
      }
      preparation = await passwordVaultV1CreateOperationCoordinator
          .prepare<PasswordVaultV1OpenResult>(
            derive: () => ToolboxPasswordVaultV1.createAsync(
              primaryCredential: primary,
              decoyCredential: decoy,
              kdf: draft.kdf,
              cryptoSuite: draft.cryptoSuite,
            ),
            serialize: (createdSession) =>
                createdSession.session.serializeEncryptedContainerAsync(),
            isCurrent: () =>
                mounted &&
                passwordVaultV1OperationEpoch.accepts(operationEpoch),
            disposeRejected: (createdSession) =>
                createdSession.session.dispose(),
          );
      if (preparation == null) {
        return;
      }
      final createdSession = preparation.session;
      opened = createdSession;
      final encrypted = preparation.encryptedContainer;
      final transaction = await passwordVaultV1CommitCoordinator
          .commit<PasswordVaultV1RollbackDecision>(
            commitFile: () =>
                passwordVaultV1CreateOperationCoordinator.commitIfCurrent(
                  isCurrent: () =>
                      mounted &&
                      passwordVaultV1OperationEpoch.accepts(operationEpoch),
                  commit: () async {
                    created = await passwordVaultV1Store.create(
                      displayName: draft.displayName,
                      passwordHint: draft.hint,
                      encryptedContainer: encrypted,
                    );
                    return created!.commit;
                  },
                ),
            synchronizeAnchor: (commit) =>
                passwordVaultV1RollbackCoordinator.synchronizeCommitted(
                  session: createdSession.session,
                  version: commit.version,
                ),
            isAnchorSynchronized: (decision) =>
                decision.trust == PasswordVaultV1RollbackTrust.trusted,
          );
      if (!transaction.fileWasCommitted) {
        passwordVaultV1ShowCommitStatuses(
          transaction,
          successKey: 'toolbox.crypto.password_vault.create_success',
        );
        return;
      }
      await passwordVaultV1CompleteCreatedVault(
        draft: draft,
        primary: primary,
        created: created!,
        createdSession: createdSession,
        encrypted: encrypted,
        transaction: transaction,
        operationEpoch: operationEpoch,
        releaseOpenedSession: () => opened = null,
      );
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      preparation?.disposeEncryptedContainer();
      opened?.session.dispose();
      passwordVaultV1EndBusy();
    }
  }

  Future<void> passwordVaultV1CompleteCreatedVault({
    required PasswordVaultV1CreateDraft draft,
    required CryptoNativeCredentialHandle primary,
    required PasswordVaultV1CreatedContainer created,
    required PasswordVaultV1OpenResult createdSession,
    required Uint8List encrypted,
    required PasswordVaultV1CommitResult<PasswordVaultV1RollbackDecision>
    transaction,
    required int operationEpoch,
    required VoidCallback releaseOpenedSession,
  }) async {
    final rollback = transaction.anchor;
    if (draft.enableBiometricUnlock &&
        rollback?.trust == PasswordVaultV1RollbackTrust.trusted &&
        mounted &&
        passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
      await passwordVaultV1PerformBiometricEnrollment(
        created.entry,
        createdSession.session.lineage(),
        primary,
      );
    }
    await passwordVaultV1LoadVaults();
    final canRetainSession =
        rollback?.trust == PasswordVaultV1RollbackTrust.trusted ||
        rollback?.trust == PasswordVaultV1RollbackTrust.degraded;
    var retainedSession = false;
    if (canRetainSession &&
        mounted &&
        passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
      try {
        passwordVaultV1AdoptOpenedSession(
          opened: createdSession,
          entry: created.entry,
          version: transaction.fileCommit!.version,
          kdf: draft.kdf,
          rollbackTrust: rollback!.trust,
        );
        releaseOpenedSession();
        retainedSession = true;
      } on Object {
        passwordVaultV1LockVault(silent: true);
      }
    }
    final initialShareRecipient = draft.initialShareRecipient;
    if (initialShareRecipient != null &&
        mounted &&
        passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
      try {
        await passwordVaultV1SaveRecipientProtectedCopy(
          encryptedContainer: encrypted,
          recipient: initialShareRecipient,
          suggestedFileName: 'password-vault-${created.entry.vaultId}.vspvault',
          purpose: 'password-vault-v1-create-share',
          isCurrent: () =>
              mounted && passwordVaultV1OperationEpoch.accepts(operationEpoch),
        );
      } on Object catch (error) {
        passwordVaultV1ShowError(error);
      }
    }
    passwordVaultV1ShowCommitStatuses(
      transaction,
      successKey: 'toolbox.crypto.password_vault.create_success',
      includeSuccess: retainedSession,
    );
    if (!retainedSession && transaction.anchorWasSynchronized) {
      passwordVaultV1ShowUserStatus(
        passwordVaultV1ErrorMapper.committedSessionLocked(),
      );
    }
  }

  @override
  Future<void> passwordVaultV1UnlockVault(
    PasswordVaultV1LocalEntry entry,
  ) async {
    final operationEpoch = passwordVaultV1OperationEpoch.begin();
    passwordVaultV1Consent.clearWorkspace();
    final remaining = await passwordVaultV1AttemptLimiter.remainingForKey(
      entry.vaultId,
    );
    if (!passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
      return;
    }
    if (remaining != null) {
      passwordVaultV1ShowLockout(remaining);
      return;
    }
    passwordVaultV1BeginBusy(
      'toolbox.crypto.password_vault.unlock_loading_entries',
    );
    try {
      final loaded = await passwordVaultV1Store.read(entry);
      final kdf = ToolboxPasswordVaultV1.inspectKdfParameters(loaded.bytes);
      passwordVaultV1EndBusy();
      if (!await passwordVaultV1EnsureKdfProtection(kdf)) {
        return;
      }
      if (!passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        return;
      }
      final credential = await passwordVaultV1PromptCredential(
        titleKey: 'toolbox.crypto.password_vault.v1_unlock_prompt_title',
        messageKey: 'toolbox.crypto.password_vault.v1_unlock_prompt_body',
      );
      if (credential == null ||
          !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        credential?.dispose();
        return;
      }
      try {
        final current = await passwordVaultV1Store.read(entry);
        if (!current.version.matches(loaded.version) ||
            !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
          if (passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
            passwordVaultV1ShowMessage(
              'toolbox.crypto.password_vault.error_file_conflict',
              kind: PasswordVaultV1StatusKind.failure,
            );
          }
          return;
        }
        await passwordVaultV1UnlockLoaded(
          entry,
          current,
          kdf,
          credential,
          operationEpoch,
        );
      } finally {
        credential.dispose();
      }
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      passwordVaultV1EndBusy();
    }
  }

  Future<void> passwordVaultV1UnlockLoaded(
    PasswordVaultV1LocalEntry entry,
    PasswordVaultV1LoadedContainer loaded,
    PasswordVaultV1KdfParameters kdf,
    CryptoNativeCredentialHandle credential,
    int operationEpoch,
  ) async {
    passwordVaultV1BeginBusy(
      'toolbox.crypto.password_vault.unlock_deriving_key',
    );
    PasswordVaultV1OpenResult? opened;
    try {
      await Future<void>.delayed(Duration.zero);
      if (!passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        return;
      }
      opened = await ToolboxPasswordVaultV1.unlockAsync(
        encryptedContainer: loaded.bytes,
        credential: credential,
      );
      await passwordVaultV1AttemptLimiter.registerSuccess(entry.vaultId);
      passwordVaultV1EndBusy();
      if (!mounted || !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        return;
      }
      final rollback = await passwordVaultV1RollbackCoordinator.admitUnlock(
        context: context,
        session: opened.session,
        version: loaded.version,
      );
      if (rollback.trust == PasswordVaultV1RollbackTrust.denied) {
        return;
      }
      if (!passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        return;
      }
      passwordVaultV1AdoptOpenedSession(
        opened: opened,
        entry: entry,
        version: loaded.version,
        kdf: kdf,
        rollbackTrust: rollback.trust,
      );
      opened = null;
      passwordVaultV1ReportUnlocked(rollback.trust);
    } on CryptoNativeException catch (error) {
      if (error.isAuthenticationFailure) {
        final status = await passwordVaultV1AttemptLimiter.registerFailure(
          entry.vaultId,
        );
        if (status.remaining != null) {
          passwordVaultV1ShowLockout(status.remaining!);
        } else {
          passwordVaultV1ShowMessage(
            'toolbox.crypto.password_vault.v1_authentication_failed',
            kind: PasswordVaultV1StatusKind.failure,
          );
        }
      } else {
        passwordVaultV1ShowError(error);
      }
    } finally {
      opened?.session.dispose();
      passwordVaultV1EndBusy();
    }
  }

  @override
  void passwordVaultV1AdoptOpenedSession({
    required PasswordVaultV1OpenResult opened,
    required PasswordVaultV1LocalEntry entry,
    required ToolboxPasswordVaultFileVersion version,
    required PasswordVaultV1KdfParameters kdf,
    required PasswordVaultV1RollbackTrust rollbackTrust,
  }) {
    passwordVaultV1DataEntrySessionController.end(
      PasswordVaultV1DataEntrySessionEndReason.identityChanged,
    );
    passwordVaultV1MutationCoordinator.invalidate();
    passwordVaultV1InvalidateSecretAuthorization();
    passwordVaultV1Session?.dispose();
    final records = opened.session.records();
    if (!mounted) {
      opened.session.dispose();
      return;
    }
    passwordVaultV1Consent.reportWorkspace(opened.workspaceProtection);
    passwordVaultV1UpdateState(() {
      passwordVaultV1Session = opened.session;
      passwordVaultV1ActiveEntry = entry;
      passwordVaultV1ActiveVersion = version;
      passwordVaultV1ActiveView = opened.view;
      passwordVaultV1ActiveKdf = kdf;
      passwordVaultV1ActiveCryptoSuite = opened.cryptoSuite;
      passwordVaultV1RollbackTrust = rollbackTrust;
      passwordVaultV1Records = records;
    });
    passwordVaultV1SessionActiveNotifier.value = true;
    passwordVaultV1ScheduleIdleLock();
  }
}

mixin PasswordVaultV1PagePersistenceOperations<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<CryptoNativeCredentialHandle?>
  passwordVaultV1PromptConfirmedCredential({required bool decoy}) async {
    CryptoNativeCredentialHandle? first;
    CryptoNativeCredentialHandle? second;
    var retainFirst = false;
    try {
      first = await passwordVaultV1PromptCredential(
        titleKey: decoy
            ? 'toolbox.crypto.password_vault.v1_decoy_prompt_title'
            : 'toolbox.crypto.password_vault.v1_primary_prompt_title',
        messageKey: decoy
            ? 'toolbox.crypto.password_vault.v1_decoy_prompt_body'
            : 'toolbox.crypto.password_vault.v1_primary_prompt_body',
      );
      if (first == null) {
        return null;
      }
      if (!await passwordVaultV1ApproveNewCredentialStrength(first)) {
        return null;
      }
      if (!passwordVaultV1ConfirmNewEncryptionCredentials) {
        retainFirst = true;
        return first;
      }
      second = await passwordVaultV1PromptCredential(
        titleKey: 'toolbox.crypto.password_vault.v1_confirm_prompt_title',
        messageKey: decoy
            ? 'toolbox.crypto.password_vault.v1_confirm_decoy_prompt_body'
            : 'toolbox.crypto.password_vault.v1_confirm_primary_prompt_body',
      );
      if (second == null) {
        return null;
      }
      if (!first.equals(second)) {
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.v1_credential_mismatch',
          kind: PasswordVaultV1StatusKind.failure,
        );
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
  Future<CryptoNativeCredentialHandle?> passwordVaultV1PromptCredential({
    required String titleKey,
    required String messageKey,
    String confirmLabelKey = 'toolbox.crypto.password_vault.v1_native_confirm',
    int? maximumUtf8Bytes,
    bool allowEmpty = false,
  }) async {
    final maximum = maximumUtf8Bytes ?? passwordVaultV1MaximumSecretBytes;
    if (maximum <= 0 || maximum > passwordVaultV1MaximumSecretBytes) {
      throw ArgumentError.value(maximum, 'maximumUtf8Bytes');
    }
    final result = await passwordVaultV1SecureSecret.promptCredential(
      ToolboxSecureSecretPrompt(
        title: cryptoToolText(context, titleKey),
        message: cryptoToolText(context, messageKey),
        confirmLabel: cryptoToolText(context, confirmLabelKey),
        cancelLabel: cryptoToolText(
          context,
          'toolbox.crypto.password_vault.cancel',
        ),
        invalidLabel: cryptoToolText(
          context,
          'toolbox.crypto.password_vault.v1_native_invalid',
        ),
        maximumUtf8Bytes: maximum,
        allowEmpty: allowEmpty,
      ),
    );
    if (result.status == ToolboxSecureSecretStatus.accepted) {
      return result.credential;
    }
    if (result.status != ToolboxSecureSecretStatus.cancelled) {
      passwordVaultV1ShowMessage(
        nativeCredentialInputFailureKey(result),
        params: nativeCredentialInputFailureParams(result),
        kind: PasswordVaultV1StatusKind.failure,
      );
    }
    return null;
  }

  @override
  Future<bool> passwordVaultV1EnsureKdfProtection(
    PasswordVaultV1KdfParameters kdf,
  ) async {
    try {
      return await passwordVaultV1Consent.ensureProtection(
        context: context,
        credentialBytes: passwordVaultV1MaximumSecretBytes,
        argon2MemoryKib: kdf.memoryKib,
      );
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
      return false;
    }
  }

  @override
  Future<bool> passwordVaultV1EnsureCredentialProtection() async {
    try {
      return await passwordVaultV1Consent.ensureCredentialProtection(
        context: context,
        credentialBytes: passwordVaultV1MaximumSecretBytes,
      );
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
      return false;
    }
  }

  @override
  Future<bool> passwordVaultV1AuthorizeRollbackAction({
    required bool write,
  }) async {
    switch (passwordVaultV1RollbackTrust) {
      case PasswordVaultV1RollbackTrust.trusted:
        return true;
      case PasswordVaultV1RollbackTrust.degraded:
        return mounted &&
            await passwordVaultV1RollbackCoordinator.confirmDegradedAction(
              context,
            );
      case PasswordVaultV1RollbackTrust.readOnly:
        if (!write) {
          return true;
        }
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.rollback_untrusted_read_only',
          kind: PasswordVaultV1StatusKind.warning,
        );
        return false;
      case PasswordVaultV1RollbackTrust.denied:
        return false;
    }
  }

  @override
  Future<void> passwordVaultV1ReanchorCurrent() async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    final session = passwordVaultV1Session;
    if (session == null || !mounted) {
      return;
    }
    passwordVaultV1BeginBusy('toolbox.crypto.common.working');
    try {
      await passwordVaultV1MutationCoordinator
          .run<PasswordVaultV1RollbackDecision>(
            capture: () => passwordVaultV1CaptureMutationContext(session),
            isCurrent: passwordVaultV1IsMutationLeaseCurrent,
            operation: (lease) =>
                passwordVaultV1RollbackCoordinator.reanchorAuthenticated(
                  context: context,
                  session: lease.session,
                  version: lease.version,
                ),
            apply: (lease, decision, isCurrent) {
              if (!isCurrent || !mounted) {
                return;
              }
              passwordVaultV1UpdateState(
                () => passwordVaultV1RollbackTrust = decision.trust,
              );
              passwordVaultV1ShowMessage(
                decision.trust == PasswordVaultV1RollbackTrust.trusted
                    ? 'toolbox.crypto.password_vault.rollback_reanchor_success'
                    : 'toolbox.crypto.password_vault.rollback_reanchor_failed',
                kind: decision.trust == PasswordVaultV1RollbackTrust.trusted
                    ? PasswordVaultV1StatusKind.success
                    : PasswordVaultV1StatusKind.failure,
              );
            },
          );
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      passwordVaultV1EndBusy();
    }
  }

  @override
  void passwordVaultV1OnRecordAction(
    String action,
    PasswordVaultV1RecordMetadata record,
  ) {
    switch (action) {
      case 'edit':
        unawaited(passwordVaultV1EditRecord(record));
      case 'delete':
        unawaited(passwordVaultV1DeleteRecord(record).then<void>((_) {}));
    }
  }
}
