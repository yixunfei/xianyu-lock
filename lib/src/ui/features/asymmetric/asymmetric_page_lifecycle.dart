import 'dart:async';
import 'dart:ui' as ui;

import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageLifecycle<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    asymmetricMode = widget.initialMode;
    asymmetricKeyRepository =
        widget.keyRepositoryForTesting ?? ToolboxAsymmetricKeyRepository();
    asymmetricKeyAuthenticator =
        widget.keyAuthenticatorForTesting ??
        createToolboxAsymmetricKeyAuthenticator();
    asymmetricAccessPolicyStore =
        widget.accessPolicyStoreForTesting ??
        FileToolboxAsymmetricKeyAccessPolicyStore();
    asymmetricSecureSecretService = ToolboxSecureSecretService(
      promptInteractionCoordinator: asymmetricNativePromptCoordinator,
    );
    asymmetricAccessPromptGuard = ToolboxAsymmetricKeyAuthenticationGuard(
      asymmetricKeyAuthenticator,
      asymmetricLockAccessForBoundary,
      focusRecovery: widget.accessFocusRecoveryForTesting,
      persistPromptAcrossBackgrounding:
          shouldPersistToolboxAsymmetricKeyAuthenticationAcrossBackgrounding(
            highRiskMode: HighRiskSessionPolicy.enabled,
            requested: widget.persistAccessPromptAcrossBackgroundingForTesting,
          ),
      operationDomain: asymmetricExternalOperationDomain,
    );
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      asymmetricNativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycle),
      );
      asymmetricPickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        unawaited(asymmetricInitializeAccessGate());
      }
    });
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    asymmetricConfirmNewCredentials =
        CipherVaultSettingsScope.maybeOf(context)
            ?.confirmNewEncryptionCredentials ??
        false;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    asymmetricCancelActiveAsymmetricAdmission();
    asymmetricOperationEpoch.dispose();
    asymmetricPublicKeyController.clear();
    asymmetricMessageController.clear();
    asymmetricSignatureController.clear();
    asymmetricCipherController.clear();
    asymmetricKeyNameController.clear();
    asymmetricImportKeyController.clear();
    replaceAsymmetricPrivateKeyHandle(null);
    asymmetricKeyPair = null;
    asymmetricPlainOutput = null;
    asymmetricClipboardClearer.dispose();
    asymmetricPublicKeyController.dispose();
    asymmetricMessageController.dispose();
    asymmetricSignatureController.dispose();
    asymmetricCipherController.dispose();
    asymmetricKeyNameController.dispose();
    asymmetricImportKeyController.dispose();
    asymmetricNativePromptCoordinator.dispose();
    asymmetricNativePromptBoundaryGuard.dispose();
    asymmetricPickerCoordinator.dispose();
    asymmetricPickerBoundaryGuard.dispose();
    asymmetricAccessPromptGuard.dispose();
    asymmetricExternalOperationDomain.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    final authenticationPromptLease =
        (state == AppLifecycleState.inactive &&
            (asymmetricAccessPromptGuard.isPromptActive ||
                asymmetricAccessPromptGuard.preservesReturnedPromptFocus)) ||
        (state != AppLifecycleState.resumed &&
            asymmetricAccessPromptGuard.preservesPromptAcrossBackgrounding);
    final nativePromptLease =
        state == AppLifecycleState.inactive &&
        isControlledNativePromptSoftBoundary(
          asymmetricNativePromptCoordinator.active,
        );
    final pickerPromptLease = asymmetricPickerCoordinator
        .preservesPendingPickerAcross(cryptoPickerHostLifecycle(state));
    if (!nativePromptLease && !pickerPromptLease) {
      asymmetricAccessPromptGuard.handleLifecycleState(state);
    }
    asymmetricNativePromptCoordinator.updateLifecycle(
      nativePromptHostLifecycle(state),
    );
    asymmetricPickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    if (authenticationPromptLease && !nativePromptLease && !pickerPromptLease) {
      FocusManager.instance.primaryFocus?.unfocus();
      return;
    }
    final preserveNativeGeneration = isControlledNativePromptSoftBoundary(
      asymmetricNativePromptCoordinator.active,
    );
    final preservePickerGeneration = isControlledPickerSoftBoundary(
      asymmetricPickerCoordinator.active,
    );
    asymmetricOperationEpoch.setLifecycleActive(
      state == AppLifecycleState.resumed,
      preserveGeneration: preserveNativeGeneration || preservePickerGeneration,
    );
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      asymmetricPickerCoordinator,
    ];
    final preserveForPicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: asymmetricPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted && !asymmetricOperationEpoch.isActive,
      onAbandoned: asymmetricLockAccessForBoundary,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: asymmetricNativePromptCoordinator,
      guard: asymmetricNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted && !asymmetricOperationEpoch.isActive,
      onAbandoned: asymmetricLockAccessForBoundary,
    );
    if (preserveForNativePrompt || preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      asymmetricLockAccessForBoundary();
    } else if (state == AppLifecycleState.resumed &&
        !asymmetricAccessUnlocked &&
        asymmetricAccessStatus != AsymmetricAccessStatus.authenticating) {
      // Retry reconciles the durable policy with the UI state. Do not use the
      // cached setup flag here: it may lag a committed policy write.
      unawaited(asymmetricRetryAccessAuthentication());
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    final authenticationPromptLease =
        !focused &&
        (asymmetricAccessPromptGuard.isPromptActive ||
            asymmetricAccessPromptGuard.preservesReturnedPromptFocus);
    final nativePromptLease =
        !focused &&
        isControlledNativePromptSoftBoundary(
          asymmetricNativePromptCoordinator.active,
        );
    final pickerFocusLease =
        !focused &&
        isControlledPickerSoftBoundary(asymmetricPickerCoordinator.active);
    if (!nativePromptLease && !pickerFocusLease) {
      asymmetricAccessPromptGuard.handleViewFocus(focused);
    }
    asymmetricNativePromptCoordinator.updateViewFocused(focused);
    asymmetricPickerCoordinator.updateViewFocused(focused);
    if (authenticationPromptLease && !nativePromptLease && !pickerFocusLease) {
      FocusManager.instance.primaryFocus?.unfocus();
      return;
    }
    final preserveNativeGeneration = isControlledNativePromptSoftBoundary(
      asymmetricNativePromptCoordinator.active,
    );
    final preservePickerGeneration = isControlledPickerSoftBoundary(
      asymmetricPickerCoordinator.active,
    );
    asymmetricOperationEpoch.setViewFocused(
      focused,
      preserveGeneration: preserveNativeGeneration || preservePickerGeneration,
    );
    final preserveForPicker = preserveSensitiveUiForPickerFocus(
      focused: focused,
      guard: asymmetricPickerBoundaryGuard,
      coordinators: <ToolboxPickerInteractionCoordinator>[
        asymmetricPickerCoordinator,
      ],
      shouldClearAfterAbandonment: () =>
          mounted && !asymmetricOperationEpoch.isActive,
      onAbandoned: asymmetricLockAccessForBoundary,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: focused,
      coordinator: asymmetricNativePromptCoordinator,
      guard: asymmetricNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted && !asymmetricOperationEpoch.isActive,
      onAbandoned: asymmetricLockAccessForBoundary,
    );
    if (preserveForNativePrompt || preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      asymmetricLockAccessForBoundary();
    }
  }

  @override
  Widget build(BuildContext context) {
    if (!asymmetricAccessUnlocked) {
      return CipherVaultToolPage(
        clearOnRetainedBlur: asymmetricLockAccessForBoundary,
        title: cryptoToolText(context, 'toolbox.crypto.asymmetric.title'),
        subtitle: cryptoToolText(context, 'toolbox.crypto.asymmetric.subtitle'),
        child: asymmetricBuildAccessGatePanel(context),
      );
    }
    return CipherVaultToolPage(
      clearOnRetainedBlur: asymmetricLockAccessForBoundary,
      title: cryptoToolText(context, 'toolbox.crypto.asymmetric.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.asymmetric.subtitle'),
      appBarActions: <Widget>[
        IconButton(
          tooltip: cryptoToolText(
            context,
            'toolbox.crypto.asymmetric.access_lock_button',
          ),
          onPressed: asymmetricBusy ? null : asymmetricLockAccessForBoundary,
          icon: const Icon(Icons.lock_rounded),
        ),
      ],
      bodyOverlay: asymmetricBusy
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('asymmetric_busy_overlay'),
              message:
                  asymmetricStatusMessage ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          if (asymmetricAccessNoticeKey != null) ...<Widget>[
            CryptoToolPreviewFrame(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const Icon(Icons.info_outline_rounded),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      cryptoToolText(context, asymmetricAccessNoticeKey!),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 14),
          ],
          asymmetricBuildStageCard(context),
          const SizedBox(height: 14),
          asymmetricBuildModePanel(context),
          const SizedBox(height: 14),
          asymmetricBuildManagedKeyPanel(context),
          const SizedBox(height: 14),
          switch (asymmetricMode) {
            AsymmetricToolMode.generate => asymmetricBuildGeneratePanel(
              context,
            ),
            AsymmetricToolMode.signVerify => asymmetricBuildSignVerifyPanel(
              context,
            ),
            AsymmetricToolMode.recipientEncrypt =>
              asymmetricBuildRecipientPanel(context),
          },
          const SizedBox(height: 14),
          asymmetricBuildKeyTextPanel(context),
        ],
      ),
    );
  }
}
